"""Join user-supplied R8/ProGuard evidence to indexed DEX definitions and local artifacts."""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from pathlib import Path
from urllib.parse import quote

from .mapping_native import load_mapping
from .portable_browser import _page, _relative
from .portable_limits import view_factor
from .project_decompile import _deadline, iter_project_items

DEFINITION_KINDS = {"class", "field", "method"}
PAGE_ROWS = 160
MAX_REPORT_BYTES = 256 * 1024**2


def _key(row: dict, identifier_field: str) -> tuple:
    return row["split"], row["member"], row[identifier_field]


def _article(row: dict) -> str:
    title = row.get("original_identifier", row["identifier"])
    detail = row.get("reason") or row["status"]
    origin = f"{row['split'] or 'base'} / {row['member']}"
    links = " · ".join(
        f'<a href="{quote(path, safe="/")}">{escape(label)}</a>'
        for label, path in row["artifacts"].items()
    )
    return (
        f"<article><b><code>{escape(title)}</code></b>"
        f"<p>DEX <code>{escape(row['identifier'])}</code></p>"
        f"<small>{escape(origin)} · {escape(row['kind'])} · {escape(detail)}</small>"
        f"<p>{links}</p></article>"
    )


def write_names(
    root: Path, inventory: Path, mapping_path: Path, deadline: float, *, profile: str = "standard"
) -> dict:
    """Compare names in a supplied map with definitions in this specific release."""
    output_budget = MAX_REPORT_BYTES * view_factor(profile)
    mapping = load_mapping(mapping_path, deadline=deadline)
    counts = Counter()
    kinds = {kind: Counter() for kind in sorted(DEFINITION_KINDS)}
    pages = []
    page = []
    used = omitted = identical = 0

    def flush():
        if not page:
            return
        name = f"names-{len(pages) + 1:04d}.html"
        body = '<nav><a href="names.html">Name mapping</a></nav><h1>Mapping results</h1>'
        (root / name).write_text(
            _page("Mapping results", body + "".join(article for _, article in page)),
            encoding="utf-8",
        )
        pages.append((name, page[0][0], page[-1][0]))
        page.clear()

    # These indexes are emitted in DEX definition order. Read them as ordered subsequences
    # so a large input doesn't require a second in-memory symbol table to build links.
    with (
        (root / "classes.ndjson").open(encoding="utf-8") as classes,
        (root / "sources/index.ndjson").open(encoding="utf-8") as sources,
        (root / "names.ndjson").open("xb") as output,
    ):
        class_rows = map(json.loads, classes)
        source_rows = map(json.loads, sources)
        next_class = next(class_rows, None)
        next_source = next(source_rows, None)
        class_path = None
        class_key = None
        for row in iter_project_items(inventory):
            _deadline(deadline)
            kind = row["kind"]
            if kind not in DEFINITION_KINDS:
                continue
            identifier = row["identifier"]
            key = _key(row, "identifier")
            match = mapping.lookup(kind, identifier)
            status = match["status"]
            counts[status] += 1
            kinds[kind][status] += 1
            if status == "mapped" and identifier == match["original_identifier"]:
                identical += 1

            if kind == "class":
                class_key = key
                class_path = None
                if next_class is not None and _key(next_class, "descriptor") == key:
                    class_path = next_class["path"]
                    next_class = next(class_rows, None)
            links = {}
            owner = identifier.partition("->")[0]
            if (row["split"], row["member"], owner) == class_key and class_path:
                links["Class listing"] = class_path
            if kind == "method":
                if row.get("path"):
                    links["Method IR"] = f"{inventory.relative_to(root).as_posix()}/{row['path']}"
                if next_source is not None and _key(next_source, "identifier") == key:
                    for format_key in ("pseudocode", "ssa", "java", "kotlin"):
                        if format_key in next_source:
                            links[format_key] = next_source[format_key]
                    next_source = next(source_rows, None)
            if omitted:
                # Keep counting lookup outcomes after the prefix is exhausted.
                omitted += 1
                continue
            record = {
                **match,
                "kind": kind,
                "split": row["split"],
                "member": row["member"],
                "artifacts": links,
            }
            encoded = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
            article = "" if status == "unmapped" else _article(record)
            size = len(encoded) + len(article.encode("utf-8"))
            if used + size > output_budget:
                omitted += 1
                continue
            used += size
            output.write(encoded)
            if article:
                for path in links.values():
                    _relative(root, path)
                page.append((record.get("original_identifier", identifier), article))
                if len(page) >= PAGE_ROWS:
                    flush()

        if next_class is not None or next_source is not None:
            raise ValueError("Generated source indexes disagree with the DEX definition order.")
    flush()
    total = sum(counts.values())
    summary = {
        "provenance": mapping.metadata,
        "indexed_definitions": total,
        "status_counts": dict(counts),
        "kind_status_counts": {k: dict(v) for k, v in kinds.items()},
        "unchanged_mapped_identifiers": identical,
        "output_budget_bytes": output_budget,
        "written_output_rows": total - omitted,
        "omitted_output_rows": omitted,
    }
    distribution = " · ".join(f"{status} {count:,}" for status, count in sorted(counts.items()))
    body = (
        '<nav><a href="index.html">Project</a><a href="search.html">Search names</a></nav>'
        "<h1>Name mapping</h1><p>Names attributed by the supplied ProGuard or R8 map. "
        "Confirm the map belongs to this build. Matching descriptors alone cannot verify that association.</p>"
        f"<p>Mapping SHA-256 <code>{escape(mapping.metadata['sha256'])}</code></p>"
        f"<p>{total:,} indexed DEX definitions · {escape(distribution)}</p>"
        f"<p>{identical:,} mapped identifiers already have their original spelling. "
        f"{omitted:,} rows omitted by the report size limit.</p>"
        '<p><a href="names.ndjson" download>Download definition matches (NDJSON)</a></p>'
        "<ul>"
    )
    links = [
        f'<li><a href="{name}">Page {i} · {escape(first[:120])} … {escape(last[:120])}</a></li>'
        for i, (name, first, last) in enumerate(pages, 1)
    ]
    (root / "names.html").write_text(
        _page("Name mapping", body + "".join(links) + "</ul>"), encoding="utf-8"
    )
    return summary
