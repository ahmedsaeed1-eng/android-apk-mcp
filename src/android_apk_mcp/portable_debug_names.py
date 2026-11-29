"""Show names and register scopes recorded in standard DEX debug_info_item streams."""

from __future__ import annotations

import json
import mmap
import re
from collections import Counter
from html import escape
from pathlib import Path

from .dex_inventory import _classes, _definitions, _identifier, _input_issue, dex_scan_limits
from .dex_reader import DexError, _Dex
from .portable_browser import _page, _relative
from .portable_limits import view_factor
from .project_decompile import _deadline
from .release_analysis import DEX

PARAM_TYPE = re.compile(r"\[*(?:[BCDFIJSZ]|L[^;]+;)")
EVENT_LIMIT = 16_384
RANGE_LIMIT = 4_096
OUTPUT_BYTES = 32 * 1024**2


def _debug_item(dex, offset, types, static, registers, incoming, units, deadline):
    if incoming > registers or incoming != int(not static) + sum(
        2 if t in {"D", "J"} else 1 for t in types
    ):
        raise DexError("invalid_parameter_registers")
    _, offset = dex.uleb(offset)
    n, offset = dex.uleb(offset)
    if n != len(types):
        raise DexError("invalid_debug_parameter_count")
    params = []
    scopes = []
    source_changes = []
    active = {}
    previous = {}
    pc = 0

    def close(reg, end):
        local, start = active.pop(reg)
        previous[reg] = local
        if local["name"] is not None and end > start:
            if len(scopes) >= RANGE_LIMIT:
                raise DexError("debug_scope_limit")
            scopes.append({**local, "register": reg, "start": start, "end": end})

    def begin(reg, local):
        width = 2 if local["type"] in {"D", "J"} else 1
        if reg + width > registers:
            raise DexError("invalid_local_register")
        # A write into either half of a wide variable changes its live range.
        for slot in range(max(0, reg - 1), reg + width):
            if slot not in active:
                continue
            if slot >= reg or active[slot][0]["type"] in {"D", "J"}:
                close(slot, pc)
        active[reg] = (local, pc)

    def read_optional(resolver):
        nonlocal offset
        index, offset = dex.uleb(offset)
        return resolver(index - 1) if index else None

    reg = registers - incoming
    if not static:
        begin(reg, {"name": None, "type": None, "origin": "receiver"})
        reg += 1
    for i, typ in enumerate(types):
        name = read_optional(dex.name)
        params.append({"index": i, "type": typ, "register": reg, "name": name})
        begin(reg, {"name": name, "type": typ, "origin": "parameter"})
        reg += 2 if typ in {"D", "J"} else 1

    for step in range(EVENT_LIMIT):
        if step % 128 == 0:
            _deadline(deadline)
        dex.check_data(offset, 1)
        op = dex.data[offset]
        offset += 1
        # Optimizers can share a position table across several bodies. Its
        # trailing line positions can exceed this particular body's size.
        # Only in-body local and filename events describe this method.
        if op in {3, 4, 5, 6, 9} and pc > units:
            raise DexError("debug_event_outside_code")
        if op == 0:
            for reg in list(active):
                close(reg, units)
            scopes.sort(key=lambda s: (s["start"], s["register"], s["end"]))
            return params, scopes, source_changes
        if op == 1:
            diff, offset = dex.uleb(offset)
            pc += diff
        elif op == 2:
            _, offset = dex.sleb(offset)
        elif op in {3, 4, 5, 6}:
            reg, offset = dex.uleb(offset)
            if reg >= registers:
                raise DexError("invalid_debug_register")
            if op in {3, 4}:
                local = {
                    "origin": "start_local",
                    "name": read_optional(dex.name),
                    "type": read_optional(dex.type_name),
                }
                if op == 4:
                    local["signature"] = read_optional(dex.name)
                begin(reg, local)
            elif op == 5:
                if reg not in active:
                    raise DexError("end_of_inactive_local")
                close(reg, pc)
            else:
                if reg in active or reg not in previous:
                    raise DexError("restart_without_ended_local")
                begin(reg, previous[reg])
        elif op == 9:
            if len(source_changes) >= RANGE_LIMIT:
                raise DexError("debug_source_file_limit")
            source_changes.append({"at": pc, "file": read_optional(dex.name)})
        elif op >= 10:
            pc += (op - 10) // 15
        # DBG_SET_PROLOGUE_END and DBG_SET_EPILOGUE_BEGIN carry no operands.
        if pc > 0xFFFFFFFF:
            raise DexError("debug_address_overflow")
    raise DexError("debug_event_limit")


def _method_names(dex, method, deadline):
    off = method.code_offset
    if off % 4:
        raise DexError("unaligned_code_item")
    dex.check_data(off, 16)
    registers, incoming, _, _, debug, size = dex.unpack("4H2I", off)
    dex.check_data(off + 16, size * 2)
    if not debug:
        return None
    descriptor = dex.descriptor(method.signature)
    param_part = descriptor[1 : descriptor.index(")")]
    types = PARAM_TYPE.findall(param_part)
    if "".join(types) != param_part:
        raise DexError("invalid_debug_prototype")
    params, scopes, source_changes = _debug_item(
        dex, debug, types, bool(method.access_flags & 8), registers, incoming, size, deadline
    )
    return {
        "method": _identifier(dex, method, dex.type_name(method.owner)),
        "debug_info_offset": debug,
        "parameters": params,
        "scopes": scopes,
        "source_file_changes": source_changes,
    }


def write_debug_names(
    root: Path, extraction: dict, deadline: float, *, profile: str = "large"
) -> dict:
    factor = view_factor(profile)
    limits = dex_scan_limits(profile)
    counts = Counter(
        dict.fromkeys(
            (
                "dex_files",
                "examined_bodies",
                "without_debug_info",
                "unnamed_methods",
                "methods_written",
                "named_parameters",
                "named_ranges",
                "invalid_methods",
                "omitted_methods",
                "incomplete_dex_files",
            ),
            0,
        )
    )
    pages = []
    current = []
    page_bytes = total = 0
    diagnostics = Counter()

    def flush():
        nonlocal page_bytes
        sequence = len(pages) + 1
        filename = f"debug-names-{sequence:04d}.html"
        page = '<nav><a href="debug-names.html">DEX debug names</a></nav>'
        (root / filename).write_text(
            _page("DEX debug names", page + "".join(current)), encoding="utf-8"
        )
        pages.append(f'<li><a href="{filename}">Methods · page {sequence}</a></li>')
        current.clear()
        page_bytes = 0

    with (root / "debug-names.ndjson").open("xb") as output:
        for file in extraction["files"]:
            _deadline(deadline)
            if not DEX.fullmatch(file["member"]):
                continue
            counts["dex_files"] += 1
            try:
                size = file["bytes"]
                if not 0 < size <= limits.dex_bytes:
                    raise DexError("dex_size_limit_or_empty")
                with _relative(root, file["path"]).open("rb") as stream:
                    with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                        if issue := _input_issue(data, max_bytes=limits.dex_bytes):
                            raise DexError(issue)
                        dex = _Dex(data)
                        dex.tables["fields"] = dex.table(80, 8)
                        methods = _definitions(dex, _classes(dex, deadline), deadline)
                        class_index = -1
                        for method in methods:
                            if method.kind == "class":
                                class_index += 1
                                (source_index,) = dex.unpack(
                                    "I", dex.item("classes", class_index) + 16
                                )
                                class_source = None
                                if source_index != 0xFFFFFFFF:
                                    try:
                                        class_source = dex.name(source_index)
                                    except DexError:
                                        diagnostics["invalid_class_source_index_or_name"] += 1
                                continue
                            if method.kind != "method" or not method.code_offset:
                                continue
                            counts["examined_bodies"] += 1
                            try:
                                record = _method_names(dex, method, deadline)
                            except DexError as error:
                                counts["invalid_methods"] += 1
                                diagnostics[str(error)] += 1
                                continue
                            if record is None:
                                counts["without_debug_info"] += 1
                                continue
                            params = [p for p in record["parameters"] if p["name"] is not None]
                            if not params and not record["scopes"]:
                                counts["unnamed_methods"] += 1
                                continue
                            record.update(
                                class_source_file=class_source,
                                split=file["split"],
                                member=file["member"],
                                dex_sha256=file["sha256"],
                            )
                            encoded = (
                                json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
                            ).encode()
                            if total + len(encoded) > OUTPUT_BYTES * factor:
                                counts["omitted_methods"] += 1
                                continue
                            output.write(encoded)
                            total += len(encoded)
                            counts["methods_written"] += 1
                            counts["named_parameters"] += len(params)
                            counts["named_ranges"] += len(record["scopes"])
                            display = [
                                f"parameter {p['index']} · v{p['register']} · {p['name']}"
                                for p in params
                            ]
                            display.extend(
                                f"[{s['start']}, {s['end']}) · v{s['register']} · {s['name']}"
                                for s in record["scopes"]
                            )
                            if class_source is not None:
                                display.append(f"Class source filename · {class_source}")
                            for change in record["source_file_changes"]:
                                label = (
                                    change["file"]
                                    if change["file"] is not None
                                    else "(unspecified)"
                                )
                                display.append(f"Source filename at {change['at']} · {label}")
                            html = (
                                f"<article><b>{escape(record['method'])}</b>"
                                f"<small>{escape(file['split'] or 'base')} / {escape(file['member'])}</small>"
                                f"<pre>{escape(chr(10).join(display))}</pre></article>"
                            )
                            current.append(html)
                            page_bytes += len(html)
                            if len(current) >= 100 or page_bytes >= 256 * 1024:
                                flush()
            except DexError as error:
                counts["incomplete_dex_files"] += 1
                diagnostics[str(error)] += 1
    if current:
        flush()
    summary = {**counts, "diagnostics": dict(diagnostics)}
    intro = (
        '<nav><a href="index.html">Project</a></nav><h1>DEX debug names</h1>'
        f"<p>{counts['named_parameters']:,} named parameters and {counts['named_ranges']:,} "
        f"named register ranges recorded across {counts['methods_written']:,} methods.</p>"
        "<p>Names come from packaged debug metadata and may already have been renamed. "
        "Ranges use the start and exclusive end offsets in 16-bit DEX code units.</p>"
        f"<p>{counts['without_debug_info']:,} bodies had no debug stream. "
        f"{counts['invalid_methods']:,} streams could not be decoded. "
        f"{counts['omitted_methods']:,} methods exceeded the report budget. "
        f"{counts['incomplete_dex_files']:,} DEX scans were incomplete.</p>"
        '<p><a href="debug-names.ndjson" download>Download debug records</a></p>'
    )
    (root / "debug-names.html").write_text(
        _page("DEX debug names", intro + "<ul>" + "".join(pages) + "</ul>"), encoding="utf-8"
    )
    return summary
