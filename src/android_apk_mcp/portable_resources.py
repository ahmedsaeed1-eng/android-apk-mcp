"""Render the compiled resource definitions and their configuration-specific values."""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .project_decompile import _deadline, iter_project_items

FILE_TYPES = {
    "anim",
    "animator",
    "color",
    "drawable",
    "font",
    "interpolator",
    "layout",
    "menu",
    "mipmap",
    "navigation",
    "raw",
    "transition",
    "xml",
}
PAGE_SIZE = 150
PREVIEW_CHARS = 512


def write_resources(root: Path, inventory: Path, extraction: dict, deadline: float) -> dict:
    files = {(item["split"], item["member"]): item["path"] for item in extraction["files"]}
    counts = Counter()
    pages = []
    entries = []
    tables = incomplete_tables = linked = 0
    directory = root / "resource-values"
    directory.mkdir()

    def flush() -> None:
        if entries:
            name = f"variants-{len(pages) + 1:04d}.html"
            first, last = (escape(entries[i][0]) for i in (0, -1))
            pages.append(f'<li><a href="resource-values/{name}">{first} … {last}</a></li>')
            body = '<nav><a href="../resources.html">Resource values</a></nav>'
            body += "<h1>Compiled resource variants</h1>" + "".join(html for _, html in entries)
            (directory / name).write_text(_page("Resource variants", body), encoding="utf-8")
            entries.clear()

    with (root / "resource-values.ndjson").open("x", encoding="utf-8") as stream:
        for row in iter_project_items(inventory):
            _deadline(deadline)
            if row["kind"] != "resource" or row["member"] != "resources.arsc":
                continue
            tables += 1
            incomplete_tables += row["status"] != "decoded"
            if not row.get("metadata_path"):
                continue
            with _relative(inventory, row["metadata_path"]).open(encoding="utf-8") as table:
                resources = json.load(table)["resources"]
            for record in resources:
                _deadline(deadline)
                label = record["qualified_name"]
                variant = record["configuration_details"]
                value = record["value"]
                counts[value["status"]] += 1
                text = value.get("text", value.get("reason", value["status"]))
                origin = row["split"] or "base"
                qualifiers = ", ".join(f"{k}={v}" for k, v in sorted(variant.items()))
                result = {"split": row["split"], **record}
                resource_type = label.partition(":")[2].partition("/")[0]
                raw = files.get((row["split"], text)) if resource_type in FILE_TYPES else None
                link = ""
                if raw and value["kind"] == "string":
                    linked += 1
                    result["packaged_file"] = raw
                    link = f' · <a href="../{quote(raw, safe="/")}" download>Packaged file</a>'
                stream.write(json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n")
                preview = text[:PREVIEW_CHARS] + ("…" if len(text) > PREVIEW_CHARS else "")
                config = qualifiers or record["configuration"]
                entries.append(
                    (
                        label,
                        f"<article><b>{escape(label)}</b><small>{escape(origin)} · "
                        f"{escape(record['resource_id'])} · {escape(config)}</small>"
                        f"<p><code>{escape(preview)}</code>{link}</p>"
                        f"<small>{escape(value['kind'])} · {escape(value['status'])}</small></article>",
                    )
                )
                if len(entries) == PAGE_SIZE:
                    flush()
    flush()
    body = (
        '<nav><a href="index.html">Project</a></nav><h1>Android resource values</h1>'
        f"<p>{sum(counts.values()):,} indexed variants from {tables:,} compiled tables. "
        f"{linked:,} values link to a file in their declaring split.</p>"
        f"<p>{incomplete_tables:,} tables had partial or unavailable inventory.</p>"
        '<p><a href="resource-values.ndjson" download>Download all indexed variants</a></p>'
        f"<ul>{''.join(pages)}</ul>"
    )
    (root / "resources.html").write_text(_page("Android resource values", body), encoding="utf-8")
    return {
        "tables": tables,
        "incomplete_tables": incomplete_tables,
        "value_status_counts": dict(counts),
        "linked_files": linked,
    }
