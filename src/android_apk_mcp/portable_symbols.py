"""Browse named ELF symbols and dynamic dependencies in a portable APK export."""

from __future__ import annotations

import json
import struct
from collections import defaultdict
from html import escape
from pathlib import Path
from urllib.parse import quote

from .elf_identity import read_elf_identity
from .native_analysis import (
    MAX_LIBRARIES,
    MAX_STRING_TABLE,
    NATIVE_MEMBER,
    SHT_DYNSYM,
    SHT_STRTAB,
    SHT_SYMTAB,
    ElfError,
    ElfReader,
    _read_elf,
    _string,
)
from .native_demangle import demangle_itanium
from .portable_browser import _page, _relative
from .portable_limits import view_factor
from .portable_search import SearchIndex
from .project_decompile import _deadline

PAGE_ROWS = 200
MAX_TABLE_ENTRIES = 256_000
MAX_READ_BYTES = 64 * 1024**2
MAX_LIBRARY_OUTPUT = 16 * 1024**2
MAX_SYMBOL_OUTPUT = 64 * 1024**2
KINDS = {1: "object", 2: "function", 6: "tls_object", 10: "indirect_function"}
BINDINGS = {0: "local", 1: "global", 2: "weak", 10: "gnu_unique"}
VISIBILITIES = ("default", "internal", "hidden", "protected")


def _json_line(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def _table_rows(path, detail, deadline, remaining, factor):
    sections = detail["sections"]
    wide = detail["elf_class"] == 64
    endian = "<" if detail["endianness"] == "little" else ">"
    layout = struct.Struct(endian + ("IBBHQQ" if wide else "IIIBBH"))
    with path.open("rb") as stream:
        reader = ElfReader(stream)
        for table_id, fallback in ((SHT_DYNSYM, ".dynsym"), (SHT_SYMTAB, ".symtab")):
            for table_number, table in enumerate(sections, 1):
                if table["type_id"] != table_id:
                    continue
                _deadline(deadline)
                stride = table["entry_size"]
                link = table["link"]
                if stride != layout.size or table["size"] % stride or not 0 < link <= len(sections):
                    raise ElfError("Invalid ELF symbol table layout or string-table link.")
                strings = sections[link - 1]
                if strings["type_id"] != SHT_STRTAB:
                    raise ElfError("Invalid ELF symbol string-table type.")
                count = table["size"] // stride
                if not count:
                    continue
                if strings["size"] > min(MAX_STRING_TABLE * factor, remaining["bytes"]):
                    raise ElfError("ELF symbol string-table byte limit reached.")
                remaining["bytes"] -= strings["size"]
                names = reader.read(strings["offset"], strings["size"])
                cursor = 0
                while cursor < count:
                    _deadline(deadline)
                    chunk = min(
                        1024, count - cursor, remaining["entries"], remaining["bytes"] // stride
                    )
                    if not chunk:
                        raise ElfError("ELF symbol scan limit reached.")
                    data = reader.read(table["offset"] + cursor * stride, chunk * stride)
                    remaining["entries"] -= chunk
                    remaining["bytes"] -= len(data)
                    for index, symbol in enumerate(layout.iter_unpack(data), cursor):
                        if wide:
                            name_index, info, other, shndx, address, size = symbol
                        else:
                            name_index, address, size, info, other, shndx = symbol
                        kind = KINDS.get(info & 15)
                        if not kind or not name_index:
                            continue
                        name = _string(names, name_index)
                        if not name:
                            continue
                        raw_name = {}
                        if "\ufffd" in name:
                            end = names.index(b"\0", name_index)
                            original = names[name_index:end]
                            if original != name.encode("utf-8"):
                                raw_name["name_bytes_hex"] = original.hex()
                        section = None
                        if shndx in (0xFFF1, 0xFFF2):
                            section = "ABS" if shndx == 0xFFF1 else "COMMON"
                        elif 0 < shndx <= len(sections):
                            section = sections[shndx - 1]["name"]
                        elif shndx:
                            raise ElfError("ELF symbol has an unsupported section index.")
                        binding = info >> 4
                        visibility = other & 3
                        exported = bool(
                            table_id == SHT_DYNSYM
                            and shndx
                            and binding in (1, 2, 10)
                            and visibility in (0, 3)
                        )
                        yield {
                            "name": name,
                            **raw_name,
                            "kind": kind,
                            "table": table["name"] or fallback,
                            "table_type": fallback,
                            "table_index": table_number,
                            "entry_index": index,
                            "binding": BINDINGS.get(binding, str(binding)),
                            "visibility": VISIBILITIES[visibility],
                            "defined": bool(shndx),
                            "section_index": shndx,
                            "section": section,
                            "value": address,
                            "size": size,
                            "exported": exported,
                            "jni_export": exported
                            and kind in ("function", "indirect_function")
                            and (
                                name.startswith("Java_") or name in ("JNI_OnLoad", "JNI_OnUnload")
                            ),
                        }
                    cursor += chunk


def _article(row, anchor):
    kind = row["kind"] if row["defined"] else f"imported {row['kind']}"
    jni = " · JNI export" if row["jni_export"] else ""
    raw = escape(row["name"])
    label = f"<b><code>{raw}</code></b>"
    if "demangled_name" in row:
        label = (
            f'<b><code>{escape(row["demangled_name"])}</code></b><small><code>{raw}</code></small>'
        )
    return (
        f'<article id="{anchor}">{label}<small>{kind} · '
        f"{escape(row['table'])} · {row['binding']} · {row['visibility']}{jni}</small>"
        f"<p>{escape(row['section'] or '')} · value <code>{row['value']:#x}</code>"
        f" · {row['size']:,} bytes</p></article>"
    )


def _availability(detail):
    if not detail["section_table_present"]:
        return "no_section_table"
    if detail["symbols"]["has_full_table"]:
        return "static_symbol_table_present"
    if detail["symbols"]["dynamic_count"] is not None:
        return "dynamic_only_no_static_table"
    return "no_symbol_tables"


def _library_article(rec, targets):
    title = f"{rec['split'] or 'base'} / {rec['member']}"
    pages = " ".join(f'<a href="{page}">{i}</a>' for i, page in enumerate(rec["pages"], 1))
    dependencies = []
    for name in rec["needed"][:16]:
        matches = targets.get((rec["abi"], name), [])
        label = escape(name)
        if len(matches) == 1:
            label = f'<a href="#lib-{matches[0]}">{label}</a>'
        elif matches:
            links = " ".join(f'<a href="#lib-{i}">{i}</a>' for i in matches[:4])
            label += f" ({len(matches)} packaged candidates: {links})"
        dependencies.append(label)
    if len(rec["needed"]) > 16:
        dependencies.append(f"{len(rec['needed']) - 16} more in the library index")
    jni = " ".join(f'<a href="{row["path"]}">{escape(row["name"])}</a>' for row in rec["jni_links"])
    download = (
        f'<a download href="{quote(rec["path"], safe="/")}">Library file</a>'
        if "path" in rec
        else ""
    )
    return (
        f'<article id="lib-{rec["index"]}"><h2>{escape(title)}</h2><small>{rec["status"]} · '
        f"{escape(rec['availability'].replace('_', ' '))} · {rec['symbols']:,} symbol records · "
        f"{rec['jni_exports']:,} JNI exports</small><p>SONAME {escape(rec['soname'] or '—')}"
        f"</p><p>Dependencies {', '.join(dependencies) or '—'}</p><p>{jni}</p>"
        f"<p>{escape(' '.join(rec['diagnostics']))}</p>{download} {pages}</article>"
    )


def write_symbols(root: Path, extraction: dict, deadline: float, *, profile: str = "large") -> dict:
    """Export section-backed ELF symbols and PT_DYNAMIC dependencies without executing code."""
    factor = view_factor(profile)
    remaining = {"entries": MAX_TABLE_ENTRIES * factor, "bytes": MAX_READ_BYTES * factor}
    output_left = MAX_SYMBOL_OUTPUT * factor
    library_left = MAX_LIBRARY_OUTPUT * factor
    summary = {
        "libraries": 0,
        "indexed_libraries": 0,
        "partial_libraries": 0,
        "omitted_libraries": 0,
        "symbols": 0,
        "jni_exports": 0,
        "demangled_symbols": 0,
        "dependencies": 0,
        "symbol_index": "symbols.ndjson",
        "library_index": "native-libraries.ndjson",
        "browser": "symbols.html",
    }
    targets = defaultdict(list)
    search = SearchIndex(profile=profile)
    with (
        (root / "symbols.ndjson").open("xb") as symbol_output,
        (root / "native-libraries.ndjson").open("xb") as library_output,
    ):
        for item in extraction["files"]:
            match = NATIVE_MEMBER.fullmatch(item["member"])
            if not match:
                continue
            _deadline(deadline)
            summary["libraries"] += 1
            index = summary["libraries"]
            if index > MAX_LIBRARIES * factor or library_left <= 0:
                summary["omitted_libraries"] += 1
                continue
            origin = {"split": item["split"], "member": item["member"], "abi": match[1]}
            title = f"{item['split'] or 'base'} / {item['member']}"
            rec = {
                **origin,
                "sha256": item["sha256"],
                "index": index,
                "jni_links": [],
                "status": "complete",
                "availability": "unknown",
                "symbols": 0,
                "jni_exports": 0,
                "demangled_symbols": 0,
                "build_id": None,
                "build_id_status": "unreadable",
                "build_id_sources": [],
                "needed": [],
                "soname": None,
                "diagnostics": [],
                "pages": [],
            }
            articles = []

            def page_name(number):
                return f"symbols-{index:04d}-{number:04d}.html"

            def flush(has_next=False):
                if articles:
                    number = len(rec["pages"]) + 1
                    filename = page_name(number)
                    nav = f'<nav><a href="symbols.html#lib-{index}">Native library</a>'
                    if number > 1:
                        nav += f'<a href="{page_name(number - 1)}">Previous page</a>'
                    if has_next:
                        nav += f'<a href="{page_name(number + 1)}">Next page</a>'
                    (root / filename).write_text(
                        _page(title, nav + f"</nav><h1>{escape(title)}</h1>" + "".join(articles)),
                        encoding="utf-8",
                    )
                    rec["pages"].append(filename)
                    articles.clear()

            try:
                path = _relative(root, item["path"])
            except ValueError:
                path = None
                rec["diagnostics"].append("Extracted library path is unavailable.")
            if path is not None:
                try:
                    detail = _read_elf(path, match[1])
                    rec.update(
                        path=item["path"],
                        machine=detail["machine"],
                        build_id=detail["build_id"],
                        build_id_status=detail["build_id_status"],
                        build_id_sources=detail["build_id_sources"],
                        elf_class=detail["elf_class"],
                        endianness=detail["endianness"],
                        abi_matches=detail["abi_matches"],
                        availability=_availability(detail),
                        soname=detail["dynamic"]["soname"],
                        needed=detail["dynamic"]["needed"],
                        dynamic_present=detail["dynamic"]["present"],
                    )
                    if rec["abi_matches"] is False:
                        rec["diagnostics"].append("ELF architecture differs from the packaged ABI.")
                    if rec["availability"] == "no_section_table":
                        rec["diagnostics"].append("Section-backed symbol information unavailable.")
                    for symbol in _table_rows(path, detail, deadline, remaining, factor):
                        if readable := demangle_itanium(symbol["name"]):
                            symbol["demangled_name"] = readable
                        anchor = f"symbol-{symbol['table_index']}-{symbol['entry_index']}"
                        full_page = len(articles) == PAGE_ROWS
                        page_number = len(rec["pages"]) + (2 if full_page else 1)
                        page = page_name(page_number)
                        link = f"{page}#{anchor}"
                        data = _json_line({**origin, **symbol, "browser_path": link})
                        article = _article(symbol, anchor)
                        size = len(data) + len(article.encode())
                        if size > output_left:
                            raise ElfError("ELF symbol output byte limit reached.")
                        output_left -= size
                        symbol_output.write(data)
                        search.add(
                            readable or symbol["name"],
                            symbol["kind"],
                            f"{title} · {symbol['name']}" if readable else title,
                            (index, page_number, symbol["table_index"], symbol["entry_index"]),
                        )
                        if full_page:
                            flush(has_next=True)
                        if symbol["jni_export"] and len(rec["jni_links"]) < 16:
                            rec["jni_links"].append({"name": symbol["name"], "path": link})
                        articles.append(article)
                        rec["symbols"] += 1
                        rec["demangled_symbols"] += int("demangled_name" in symbol)
                        rec["jni_exports"] += int(symbol["jni_export"])
                except ElfError as error:
                    if rec["availability"] == "unknown":
                        identity = read_elf_identity(path)
                        for key in ("build_id", "build_id_status", "build_id_sources"):
                            rec[key] = identity[key]
                    rec["diagnostics"].append(str(error))
            flush()
            if rec["diagnostics"]:
                rec["status"] = "partial" if rec["availability"] != "unknown" else "failed"
                summary["partial_libraries"] += 1
            if rec["availability"] != "unknown":
                summary["indexed_libraries"] += 1
            summary["symbols"] += rec["symbols"]
            summary["demangled_symbols"] += rec["demangled_symbols"]
            summary["jni_exports"] += rec["jni_exports"]
            summary["dependencies"] += len(rec["needed"])
            metadata = _json_line(rec)
            library_output.write(metadata)
            library_left -= len(metadata)
            if rec["availability"] != "unknown":
                names = {item["member"].rsplit("/", 1)[-1], rec["soname"]}
                for name in names - {None}:
                    targets[(rec["abi"], name)].append(index)
    summary["status"] = "complete" if summary["libraries"] else "not_applicable"
    if summary["partial_libraries"] or summary["omitted_libraries"]:
        summary["status"] = "partial"
    title = "Native symbols and dependencies"
    body = (
        '<nav><a href="index.html">Project</a><a href="symbol-search.html">Search symbols</a><a href="symbols.ndjson" download>Symbol index</a>'
        '<a href="native-libraries.ndjson" download>Library index</a></nav>'
        f"<h1>{title}</h1><p>{summary['symbols']:,} named function and data records · "
        f"{summary['demangled_symbols']:,} decoded C++ names · {summary['jni_exports']:,} named JNI exports · {summary['libraries']:,} packaged libraries · "
        f"{summary['omitted_libraries']:,} libraries omitted by the limit.</p>"
        "<p>Each row identifies its source ELF table. A function can occur in both tables. "
        "Libraries with only dynamic symbols lack the static symbol table. JNI counts cover named "
        "exports, which exclude runtime registrations.</p>"
    )
    with (root / "native-libraries.ndjson").open(encoding="utf-8") as stream:
        overview = []
        for row in stream:
            _deadline(deadline)
            overview.append(_library_article(json.loads(row), targets))
    (root / "symbol-search.html").write_text(
        _page("Search native symbols", search.body(native=True), search=True), encoding="utf-8"
    )
    summary["search_indexed"] = len(search.records)
    summary["search_omitted"] = search.omitted
    (root / "symbols.html").write_text(_page(title, body + "".join(overview)), encoding="utf-8")
    return summary
