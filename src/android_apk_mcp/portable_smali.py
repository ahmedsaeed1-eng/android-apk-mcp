"""Export whole classes in Smali syntax for the supported standard DEX subset."""

from __future__ import annotations

import json
import mmap
import os
import re
from bisect import bisect_right
from collections import Counter
from contextlib import contextmanager
from html import escape
from pathlib import Path
from urllib.parse import quote

from .dex_inventory import _classes, _definitions, _input_issue, dex_scan_limits
from .dex_reader import MAX_INSTRUCTIONS, DexError, _code, _Dex, _signed
from .portable_browser import _page, _relative
from .portable_classes import METHOD_FLAGS, _class_path
from .portable_limits import view_factor
from .portable_smali_payloads import payload_labels, payload_lines
from .project_decompile import _deadline
from .release_analysis import DEX
from .smali_metadata import NAME, OBJECT, TYPE, ClassMetadata, _checked, _literal, _ref

CLASS_FLAGS = {key: METHOD_FLAGS[key] for key in (1, 0x10, 0x400, 0x1000)}
CLASS_FLAGS.update({0x200: "interface", 0x2000: "annotation", 0x4000: "enum"})
FIELD_FLAGS = {key: METHOD_FLAGS[key] for key in (1, 2, 4, 8, 0x10, 0x1000)}
FIELD_FLAGS.update({0x40: "volatile", 0x80: "transient", 0x4000: "enum"})
MAX_OUTPUT = 64 * 1024**2
MAX_CLASS_BYTES = 2 * 1024**2
MAX_INPUT_TOTAL = 256 * 1024**2
MAX_CLASSES = 10_000


def _flags(word, known):
    if word & ~sum(known):
        raise DexError("unsupported_access_flags")
    return "".join(text + " " for bit, text in known.items() if word & bit)


def _operands(dex, row, registers):
    op, words = row["opcode"], row["units"]
    byte = words[0] >> 8
    a, b = byte & 15, byte >> 4

    def v(i):
        if i >= registers:
            raise DexError("invalid_register")
        return f"v{i}"

    if row.get("payload"):
        raise DexError("unsupported_payload")
    if op in {0, 0x0E}:
        return ""
    if 1 <= op <= 9:
        variant = (op - 1) % 3
        left, right = (
            (a, b) if variant == 0 else (byte, words[1]) if variant == 1 else (words[1], words[2])
        )
        return f"{v(left)}, {v(right)}"
    if 0x0A <= op <= 0x11 or op in {0x1D, 0x1E, 0x27}:
        return v(byte)
    if 0x12 <= op <= 0x19:
        if op == 0x12:
            return f"{v(a)}, {_signed(b,4)}"
        value = sum(word << (16 * i) for i, word in enumerate(words[1:]))
        value = _signed(value, 16 * (len(words) - 1))
        if op == 0x15:
            value <<= 16
        if op == 0x19:
            value <<= 48
        return f"{v(byte)}, {value}{'L' if op in {0x18, 0x19} else ''}"
    if op in {0x1A, 0x1B}:
        index = words[1] | (words[2] << 16 if op == 0x1B else 0)
        return f"{v(byte)}, {_literal(dex.name(index))}"
    if op in {0x1C, 0x1F, 0x22}:
        return f"{v(byte)}, {_checked(dex.type_name(words[1]), TYPE)}"
    if op in {0x20, 0x23}:
        return f"{v(a)}, {v(b)}, {_checked(dex.type_name(words[1]), TYPE)}"
    if op == 0x21 or 0x7B <= op <= 0x8F or 0xB0 <= op <= 0xCF:
        return f"{v(a)}, {v(b)}"
    if 0x28 <= op <= 0x2A:
        return f":pc_{row['target']:x}"
    if 0x32 <= op <= 0x3D:
        args = f"{v(a)}, {v(b)}" if op <= 0x37 else v(byte)
        return f"{args}, :pc_{row['target']:x}"
    if 0x2D <= op <= 0x31 or 0x44 <= op <= 0x51 or 0x90 <= op <= 0xAF:
        return f"{v(byte)}, {v(words[1] & 255)}, {v(words[1] >> 8)}"
    if 0x52 <= op <= 0x6D:
        args = f"{v(a)}, {v(b)}" if op <= 0x5F else v(byte)
        return f"{args}, {_ref(dex,'fields',words[1])}"
    if op in {0x24, 0x25} or 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
        if op == 0x24 or 0x6E <= op <= 0x72:
            if b > 5:
                raise DexError("invalid_array_count" if op == 0x24 else "invalid_invoke_count")
            indexes = [(words[2] >> (4 * i)) & 15 for i in range(4)] + [a]
            args = ", ".join(v(i) for i in indexes[:b])
        else:
            args = f"{v(words[2])} .. {v(words[2]+byte-1)}" if byte else ""
        if op in {0x24, 0x25}:
            target = _checked(dex.type_name(words[1]), TYPE)
            if not target.startswith("[") or target in {"[D", "[J"}:
                raise DexError("invalid_filled_array_type")
        else:
            target = _ref(dex, "methods", words[1])
        return "{" + args + "}, " + target
    if 0xD0 <= op <= 0xD7:
        return f"{v(a)}, {v(b)}, {_signed(words[1],16)}"
    if 0xD8 <= op <= 0xE2:
        return f"{v(byte)}, {v(words[1] & 255)}, {_signed(words[1] >> 8,8)}"
    raise DexError("unsupported_opcode_" + row["mnemonic"])


def _debug_lines(dex, offset, signature, static, instructions, units, deadline, event_limit):
    """Recover parameter names and line/marker positions on actual instruction boundaries."""
    params = []
    positions = {}
    counts = Counter()
    if not offset:
        return params, positions, counts
    line, offset = dex.uleb(offset)
    n, offset = dex.uleb(offset)
    types = re.findall(TYPE, signature[1 : signature.index(")")])
    if n != len(types):
        raise DexError("debug_parameter_count")
    p = 0 if static else 1
    for typ in types:
        name, offset = dex.uleb(offset)
        if name:
            params.append(f"    .param p{p}, {_literal(dex.name(name-1))}")
        p += 2 if typ in {"J", "D"} else 1
    starts = [row["offset"] for row in instructions]
    boundaries = set(starts) | {units}
    address = 0
    for step in range(event_limit):
        if step % 128 == 0:
            _deadline(deadline)
        dex.check_data(offset, 1)
        op = dex.data[offset]
        offset += 1
        if op == 0:
            return params, positions, counts
        if op == 1:
            delta, offset = dex.uleb(offset)
            address += delta
        elif op == 2:
            delta, offset = dex.sleb(offset)
            line += delta
        elif op in {7, 8}:
            if address not in boundaries:
                raise DexError("unaligned_debug_address")
            positions.setdefault(address, []).append(
                "    .prologue" if op == 7 else "    .epilogue"
            )
        elif op >= 10:
            address += (op - 10) // 15
            line += -4 + (op - 10) % 15
            if not 0 <= line <= 0x7FFFFFFF:
                raise DexError("invalid_debug_position")
            if address in boundaries:
                positions.setdefault(address, []).append(f"    .line {line}")
            elif address > units:
                # R8 can share a position table between methods of different sizes.
                counts["trailing_line_positions"] += 1
            else:
                # Smali cannot assemble a directive inside a multi-unit instruction.
                # Retain its exact coordinate as text without moving the directive.
                start = starts[bisect_right(starts, address) - 1]
                positions.setdefault(start, []).append(
                    f"    # DEX debug line {line} at code-unit offset 0x{address:x}"
                )
                counts["interior_line_positions"] += 1
        else:
            raise DexError("unsupported_debug_local_or_file")
        if address > 0xFFFFFFFF:
            raise DexError("debug_address_overflow")
    raise DexError("debug_event_limit")


def _method(
    dex,
    definition,
    version,
    deadline,
    instruction_limit=MAX_INSTRUCTIONS,
    progress=None,
    metadata=None,
):
    name = _checked(dex.name(definition.name), NAME + "|<init>|<clinit>")
    sig = _checked(dex.descriptor(definition.signature), rf"\((?:{TYPE})*\)(?:V|{TYPE})")
    flags = definition.access_flags
    yield f".method {_flags(flags, METHOD_FLAGS)}{name}{sig}"
    key = (definition.signature, definition.name)
    params_offset = 0
    if metadata is not None:
        yield from metadata.annotations(metadata.methods.pop(key, 0), "    ")
        params_offset = metadata.parameters.pop(key, 0)
    if bool(flags & (0x100 | 0x400)) == bool(definition.code_offset):
        raise DexError("inconsistent_code_presence")
    if definition.code_offset:
        offset = definition.code_offset
        dex.check_data(offset, 16)
        _, _, _, tries, debug, size = dex.unpack("4H2I", offset)
        if not size:
            raise DexError("empty_code_item")
        result = _code(
            dex,
            offset,
            version,
            instruction_limit,
            instruction_limit,
            switch_limit=instruction_limit,
        )
        if result["status"] != "complete":
            raise DexError(result.get("diagnostic", "partial_instructions"))
        instructions = result["instructions"]
        labels = {r["target"] for r in instructions if "target" in r}
        switches = payload_labels(instructions, labels)
        handlers = {h["offset"]: h["catches"] for h in result.get("exception_handlers", ())}
        regions = result.get("exception_regions", ())
        if tries and result.get("exception_table_status") != "complete":
            raise DexError("incomplete_exception_table")
        for region in regions:
            labels.update((region["start"], region["end"]))
        for catches in handlers.values():
            labels.update(clause["target"] for clause in catches)
        yield f"    .registers {result['registers']}"
        params, positions, counts = _debug_lines(
            dex, debug, sig, flags & 8, instructions, size, deadline, 2 * instruction_limit
        )
        if params_offset:
            yield from metadata.parameter_lines(params_offset, params, sig, flags & 8)
        else:
            yield from params
        if counts:
            yield (
                f"    # Partial .line metadata. Original DEX debug_info_item at byte offset "
                f"0x{debug:x}. {counts['interior_line_positions']} positions inside instructions "
                f"and {counts['trailing_line_positions']} beyond this method."
            )
            if progress is not None:
                progress["partial_debug_methods"] = 1 + progress.get("partial_debug_methods", 0)
                for key, count in counts.items():
                    progress[key] = count + progress.get(key, 0)
        for row in instructions:
            yield from positions.get(row["offset"], ())
            if row["offset"] in labels:
                yield f"    :pc_{row['offset']:x}"
            if row.get("payload") or "payload_target" in row:
                yield from payload_lines(
                    dex, offset + 16, row, switches, result["registers"], deadline
                )
                continue
            operands = _operands(dex, row, result["registers"])
            yield ("    " + row["mnemonic"] + " " + operands).rstrip()
        yield from positions.get(size, ())
        if size in labels:
            yield f"    :pc_{size:x}"
        for region in regions:
            bounds = f"{{:pc_{region['start']:x} .. :pc_{region['end']:x}}}"
            for clause in handlers[region["handler_offset"]]:
                directive = (
                    ".catchall"
                    if clause["type"] is None
                    else ".catch " + _checked(clause["type"], OBJECT)
                )
                yield f"    {directive} {bounds} :pc_{clause['target']:x}"
    elif params_offset:
        yield from metadata.parameter_lines(params_offset, [], sig, flags & 8)
    yield ".end method"


def _class_lines(
    dex, index, type_id, data_offset, owner, version, deadline, progress, instruction_limit
):
    _, flags, parent, interfaces, source, annotations, _, values = dex.unpack(
        "8I", dex.item("classes", index)
    )
    metadata = ClassMetadata(dex, type_id, annotations, values, data_offset, deadline)
    yield f".class {_flags(flags, CLASS_FLAGS)}{owner}"
    if parent == 0xFFFFFFFF:
        if owner != "Ljava/lang/Object;":
            raise DexError("unsupported_missing_superclass")
    else:
        yield f".super {_checked(dex.type_name(parent), OBJECT)}"
    if source != 0xFFFFFFFF:
        yield ".source " + _literal(dex.name(source))
    if interfaces:
        dex.check_data(interfaces, 4)
        (count,) = dex.unpack("I", interfaces)
        if count > 1024:
            raise DexError("interface_limit")
        dex.check_data(interfaces + 4, count * 2)
        for type_index in dex.unpack(f"{count}H", interfaces + 4):
            yield f".implements {_checked(dex.type_name(type_index), OBJECT)}"
    yield from metadata.annotations(metadata.class_offset)
    for item in _definitions(dex, [(type_id, data_offset)], deadline):
        _deadline(deadline)
        if item.kind == "field":
            name = _checked(dex.name(item.name), NAME)
            typ = _checked(dex.type_name(item.signature), TYPE)
            suffix = metadata.field_suffix(item, typ)
            yield f".field {_flags(item.access_flags, FIELD_FLAGS)}{name}:{typ}{suffix}"
            field_annotations = metadata.fields.pop((item.signature, item.name), 0)
            if field_annotations:
                yield from metadata.annotations(field_annotations, "    ")
                yield ".end field"
        elif item.kind == "method":
            yield ""
            progress["method"] = dex.name(item.name) + dex.descriptor(item.signature)
            yield from _method(dex, item, version, deadline, instruction_limit, progress, metadata)
            progress["decoded_methods"] += 1
            progress.pop("method")
    metadata.finished()


@contextmanager
def _mapped_dex(path: Path, expected_bytes: int):
    with path.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size != expected_bytes:
            raise ValueError("Staged DEX length differs from its verified inventory.")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            yield raw


def write_smali(
    root: Path, extraction: dict, deadline: float, *, profile: str = "standard"
) -> dict:
    """Emit whole class bodies and track DEX line positions outside Smali boundaries."""
    scale = view_factor(profile)
    limits = dex_scan_limits(profile)
    (root / "smali").mkdir()
    generated = skipped = scanned = consumed = size = 0
    reasons = Counter()
    partial_debug_classes = 0
    batches = []
    links = []
    pages = []

    def flush_links():
        if links:
            number = len(pages) + 1
            page = f"smali-{number:04d}.html"
            (root / page).write_text(
                _page(
                    "Smali classes",
                    '<nav><a href="smali.html">Native Smali</a></nav><ul>'
                    + "".join(links)
                    + "</ul>",
                ),
                encoding="utf-8",
            )
            pages.append(f'<li><a href="{page}">Class list {number}</a></li>')
            links.clear()

    with (root / "smali.ndjson").open("x", encoding="utf-8") as out:
        for entry in extraction["files"]:
            if not DEX.fullmatch(entry["member"]):
                continue
            _deadline(deadline)
            dex_report = {
                "split": entry["split"],
                "member": entry["member"],
                "generated": 0,
                "partial_debug_classes": 0,
                "skipped": 0,
            }
            batches.append(dex_report)
            if (
                entry["bytes"] > limits.dex_bytes
                or consumed + entry["bytes"] > MAX_INPUT_TOTAL * scale
            ):
                dex_report["reason"] = "dex_input_limit"
                continue
            if not entry["bytes"]:
                dex_report["reason"] = "malformed_dex"
                continue
            source_path = _relative(root, entry["path"])
            with _mapped_dex(source_path, entry["bytes"]) as raw:
                consumed += len(raw)
                try:
                    if issue := _input_issue(raw, max_bytes=limits.dex_bytes):
                        raise DexError(issue)
                    dex = _Dex(raw, large_references=profile == "large")
                    dex.tables["fields"] = dex.table(80, 8)
                    classes = _classes(dex, deadline)
                except DexError as exc:
                    dex_report["reason"] = str(exc)
                    continue
                dex_report["declared_classes"] = len(classes)
                for index, (type_index, data_offset) in enumerate(classes):
                    _deadline(deadline)
                    if scanned >= MAX_CLASSES * scale:
                        dex_report["unexamined"] = len(classes) - index
                        break
                    scanned += 1
                    owner = None
                    progress = {"decoded_methods": 0}
                    rec = {"split": entry["split"], "member": entry["member"], "class_index": index}
                    try:
                        owner = _checked(dex.type_name(type_index), OBJECT)
                        lines = bytearray()
                        for line in _class_lines(
                            dex,
                            index,
                            type_index,
                            data_offset,
                            owner,
                            raw[4:7].decode(),
                            deadline,
                            progress,
                            limits.method_instructions,
                        ):
                            encoded = (line + "\n").encode("utf-8")
                            if len(lines) + len(encoded) > min(
                                MAX_CLASS_BYTES * scale, MAX_OUTPUT * scale - size
                            ):
                                raise DexError("output_budget")
                            lines.extend(encoded)
                    except DexError as exc:
                        reason = str(exc)
                        rec.update(status="skipped", reason=reason)
                        reasons[reason] += 1
                        skipped += 1
                        dex_report["skipped"] += 1
                    else:
                        sub = _class_path(
                            "dex-" + str(len(batches)), entry["member"], owner, scanned
                        )
                        path = Path("smali", *sub.parts[1:]).with_suffix(".smali")
                        target = root / path
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with target.open("xb") as stream:
                            stream.write(lines)
                        size += len(lines)
                        generated += 1
                        dex_report["generated"] += 1
                        rec.update(
                            status="generated", path=path.as_posix(), debug_positions="preserved"
                        )
                        detail = ""
                        if progress.get("partial_debug_methods"):
                            partial_debug_classes += 1
                            dex_report["partial_debug_classes"] += 1
                            rec["debug_positions"] = "partial"
                            detail = " · partial .line metadata"
                        links.append(
                            f'<li><a href="{quote(path.as_posix())}">{escape(owner)}</a> · {escape(entry["split"] or "base")} / {escape(entry["member"])}{detail}</li>'
                        )
                        if len(links) == 200:
                            flush_links()
                    rec.update(progress)
                    out.write(
                        json.dumps({**rec, "descriptor": owner}, separators=(",", ":")) + "\n"
                    )
    if pages:
        flush_links()
    info = {
        "smali_generated_classes": generated,
        "smali_partial_debug_classes": partial_debug_classes,
        "smali_classes_with_all_line_positions": generated - partial_debug_classes,
        "smali_skipped_classes": skipped,
        "smali_unexamined_classes": sum(b.get("unexamined", 0) for b in batches),
        "smali_unread_dex": sum("reason" in b for b in batches),
        "smali_dex": batches,
        "smali_skip_reasons": dict(reasons),
    }
    (root / "smali-coverage.json").write_text(
        json.dumps(info, ensure_ascii=True, indent=2) + "\n", encoding="utf-8"
    )
    intro = (
        '<nav><a href="index.html">Project</a></nav><h1>Native Smali export</h1>'
        f"<p>{generated:,} class files emitted · {skipped:,} examined classes skipped · "
        f"{info['smali_unexamined_classes']:,} classes beyond the scan limit · "
        f"{info['smali_unread_dex']:,} DEX files unavailable.</p>"
        f"<p>{partial_debug_classes:,} emitted classes contain partial .line metadata. "
        "Comments identify original DEX debug streams and line positions inside instructions. "
        "The packaged DEX preserves the full debug streams.</p>"
        "<p>Classes containing unsupported metadata or instructions are recorded in coverage. "
        "Assembly is a separate validation step.</p>"
        '<p><a href="smali-coverage.json">Coverage by DEX</a> · <a href="smali.ndjson" download>Class results (NDJSON)</a></p>'
    )
    (root / "smali.html").write_text(
        _page("Native Smali", intro + "<ul>" + "".join(pages or links) + "</ul>"), encoding="utf-8"
    )
    return info
