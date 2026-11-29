"""Export human-readable, class-scoped listings of the recovered DEX definitions."""

from __future__ import annotations

import hashlib
import json
import re
from html import escape
from itertools import groupby
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .portable_extract import DOS_DEVICE
from .portable_limits import view_factor
from .project_decompile import _deadline, iter_project_items

MAX_CLASS_FILES = 10_000
MAX_LISTING_BYTES = 64 * 1024**2
MAX_CLASS_BYTES = 2 * 1024**2
PAGE_CLASSES = 160
TRUNCATED = b"\n[Listing truncated by the portable output limit.]\n"
COMPONENT = re.compile(r"[a-zA-Z0-9_$-]{1,50}")
METHOD_FLAGS = {
    0x1: "public",
    0x2: "private",
    0x4: "protected",
    0x8: "static",
    0x10: "final",
    0x20: "synchronized",
    0x40: "bridge",
    0x80: "varargs",
    0x100: "native",
    0x400: "abstract",
    0x800: "strictfp",
    0x1000: "synthetic",
    0x10000: "constructor",
    0x20000: "declared-synchronized",
}


def _safe_token(value: str) -> bool:
    return bool(COMPONENT.fullmatch(value)) and not DOS_DEVICE.fullmatch(value)


def _class_path(split_dir: str, member: str, descriptor: str, number: int) -> Path:
    dex = member if re.fullmatch(r"classes[0-9]{0,9}\.dex", member) else "~" + _hash(member)
    parts = descriptor.removeprefix("L").removesuffix(";").split("/")
    package, simple = parts[:-1], parts[-1]
    if len("/".join(package)) > 92 or len(package) > 12 or not all(map(_safe_token, package)):
        package = ["~packages", _hash("/".join(package))]
    filename = simple if _safe_token(simple) else "class"
    return Path("classes", split_dir, dex, *package, f"{filename}~{number:05d}.txt")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def _definition_key(row: dict) -> tuple:
    identifier = row["identifier"]
    # A descriptor terminates at its first semicolon; a method's parameter or return
    # types can contain further descriptors.
    owner = identifier if row["kind"] == "class" else identifier.partition(";->")[0] + ";"
    return row["split"], row["member"], owner


def _lines(inventory: Path, row: dict):
    kind = row["kind"]
    if kind == "class":
        return
    identifier = row["identifier"]
    if kind == "field":
        yield f"field {identifier}"
        return
    yield ""
    yield f"method {identifier}"
    if not row.get("path"):
        yield f"  [{row['status']}] {row.get('reason', '')}".rstrip()
        return

    artifact = _relative(inventory, row["path"])
    with artifact.open(encoding="utf-8") as stream:
        method = json.load(stream)
    ir = method["ir"]
    if "access_flags" in method:
        flags = method["access_flags"]
        names = " ".join(name for bit, name in METHOD_FLAGS.items() if flags & bit)
        yield f"  access 0x{flags:x} {names}".rstrip()
    yield f"  [{ir['status']}] {row.get('reason', '')}".rstrip()
    for note in ir.get("limitations", ()):
        yield f"  {note}"
    if "exception_table_status" in ir:
        yield f"  exception table: {ir['exception_table_status']}"
    for region in ir.get("exception_regions", ()):
        yield f"  try [{region['start']:04x}, {region['end']:04x}) -> handler@{region['handler_offset']}"
    for handler in ir.get("exception_handlers", ()):
        for clause in handler["catches"]:
            yield f"    handler@{handler['offset']} catch {clause['type'] or '*'} -> {clause['target']:04x}"
    for block in ir["blocks"]:
        yield f"  {block['label']}:"
        for instruction in block["instructions"]:
            tag = "[bytecode] " if instruction["kind"] == "bytecode" else ""
            yield f"    {instruction['offset']:04x}  {tag}{instruction['text']}"
        if block.get("successors"):
            yield "    next " + ", ".join(block["successors"])
        if "exception_handler_offset" in block:
            yield f"    exception handler@{block['exception_handler_offset']}"


def _write_listing(path, header, definitions, inventory, limit, deadline):
    path.parent.mkdir(exist_ok=True, parents=True)
    with path.open("xb") as stream:
        stream.write(header)
        for row in definitions:
            _deadline(deadline)
            for line in _lines(inventory, row):
                data = (line + "\n").encode("utf-8")
                if stream.tell() + len(data) + len(TRUNCATED) > limit:
                    stream.write(TRUNCATED)
                    return stream.tell(), True
                stream.write(data)
        return stream.tell(), False


def _write_index(root, entries, omitted, truncated):
    entries.sort(key=lambda r: (r["descriptor"], r["split"] or "", r["member"]))
    pages = []
    for start in range(0, len(entries), PAGE_CLASSES):
        chunk = entries[start : start + PAGE_CLASSES]
        filename = f"classes-{len(pages) + 1:04d}.html"
        links = ['<nav><a href="classes.html">All classes</a></nav><h1>DEX classes</h1><ul>']
        for row in chunk:
            origin = escape(f"{row['split'] or 'base'} / {row['member']}")
            link = quote(row["path"])
            detail = " · listing truncated" if row["truncated"] else ""
            links.append(
                f'<li><a href="{link}"><code>{escape(row["descriptor"])}</code></a>'
                f" · {origin}{detail}</li>"
            )
        (root / filename).write_text(
            _page("DEX classes", "".join(links) + "</ul>"), encoding="utf-8"
        )
        label = escape(chunk[0]["descriptor"]) + " … " + escape(chunk[-1]["descriptor"])
        pages.append(f'<li><a href="{filename}">{label}</a></li>')
    header = (
        '<nav><a href="index.html">Project</a></nav><h1>Class listings</h1>'
        f"<p>{len(entries):,} listings from indexed DEX definitions · "
        f"{omitted:,} omitted · {truncated:,} truncated by export limits.</p>"
        "<p>Each plain-text listing includes recovered register instructions and method-level recovery "
        'status. <a href="decoded/coverage.json">DEX coverage</a></p>'
        '<p><a href="classes.ndjson" download>Class paths (NDJSON)</a> · <a href="classes-omissions.ndjson" download>Omitted classes and reasons (NDJSON)</a></p>'
    )
    (root / "classes.html").write_text(
        _page("Class listings", header + "<ul>" + "".join(pages) + "</ul>"), encoding="utf-8"
    )


def write_classes(
    root: Path, inventory: Path, deadline: float, *, profile: str = "standard"
) -> dict:
    """Write bounded listings for indexed classes in a fresh, private portable project."""
    _deadline(deadline)
    scale = view_factor(profile)
    (root / "classes").mkdir()
    splits = {}
    entries = []
    total = omitted = truncated = 0
    rows = (
        row for row in iter_project_items(inventory) if row["kind"] in {"class", "method", "field"}
    )
    with (
        (root / "classes.ndjson").open("x", encoding="utf-8") as mapping,
        (root / "classes-omissions.ndjson").open("x", encoding="utf-8") as omissions,
    ):
        for (split, member, owner), definitions in groupby(rows, key=_definition_key):
            _deadline(deadline)
            if split not in splits:
                if split is None:
                    splits[split] = "base"
                else:
                    suffix = f"-{split}" if _safe_token(split) else ""
                    splits[split] = f"split-{len(splits) + 1:03d}{suffix}"
            header = (
                f"class {owner}\nsplit {split or 'base'}\ndex {member}\n"
                "Offsets are in 16-bit DEX code units.\n\n"
            ).encode("utf-8")
            limit = min(MAX_CLASS_BYTES * scale, MAX_LISTING_BYTES * scale - total)
            if len(entries) >= MAX_CLASS_FILES * scale or len(header) + len(TRUNCATED) > limit:
                reason = (
                    "class_count_limit"
                    if len(entries) >= MAX_CLASS_FILES * scale
                    else "class_byte_budget"
                )
                omissions.write(
                    json.dumps(dict(split=split, member=member, descriptor=owner, reason=reason))
                    + "\n"
                )
                omitted += 1
                continue
            relative = _class_path(splits[split], member, owner, len(entries) + 1)
            size, cut = _write_listing(
                root / relative, header, definitions, inventory, limit, deadline
            )
            total += size
            truncated += cut
            entry = dict(
                split=split,
                member=member,
                descriptor=owner,
                path=relative.as_posix(),
                truncated=cut,
            )
            mapping.write(json.dumps(entry, separators=(",", ":")) + "\n")
            entries.append(entry)
    _write_index(root, entries, omitted, truncated)
    return {
        "class_listings": len(entries),
        "omitted_class_listings": omitted,
        "truncated_class_listings": truncated,
    }
