"""Index declared targets of standard invoke instructions recovered by the DEX reader."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .project_decompile import MAX_IR_INSTRUCTIONS, _deadline, iter_project_items

# A call-site record repeats its method and target descriptors. Long descriptors
# must not multiply the IR budget into an unbounded cross-reference index.
MAX_CALL_BYTES = 32 * 1024**2
PAGE_SITES = 200


def _render_pages(root: Path, rows: list[dict], deadline: float) -> list[str]:
    rows.sort(
        key=lambda r: (
            r["declared_target"] is None,
            r["declared_target"] or "",
            r["caller"],
            r["split"] or "",
            r["member"],
            r["offset"],
        )
    )
    links = []
    for first in range(0, len(rows), PAGE_SITES):
        _deadline(deadline)
        page = rows[first : first + PAGE_SITES]
        filename = f"calls-{len(links) + 1:04d}.html"
        ranges = [
            escape((row["declared_target"] or "Unresolved")[:120]) for row in (page[0], page[-1])
        ]
        links.append(f'<li><a href="{filename}">{ranges[0]} — {ranges[1]}</a></li>')
        body = ['<nav><a href="calls.html">Call-site index</a></nav><h1>Declared calls</h1>']
        previous = ""
        for row in page:
            title = row["declared_target"] or "Unresolved"
            if title != previous:
                body.append(f"<h2><code>{escape(title)}</code></h2>")
                previous = title
            origin = escape(f"{row['split'] or 'base'} / {row['member']}")
            caller = escape(row["caller"])
            url = quote(row["ir_file"], safe="/")
            reason = f" · {escape(row['reason'])}" if row["reason"] else ""
            body.append(
                f'<article><a href="{url}"><code>{caller}</code></a><small>{origin}'
                f" · offset 0x{row['offset']:x} · method@{row['method_index']}{reason}</small></article>"
            )
        (root / filename).write_text(_page("Declared calls", "".join(body)), encoding="utf-8")
    return links


def write_calls(root: Path, inventory: Path, deadline: float) -> dict:
    """Write references in code-unit offsets; unresolved calls retain their DEX table index."""
    _deadline(deadline)
    retained = []
    sites = resolved = written_bytes = 0
    with (root / "calls.ndjson").open("xb") as stream:
        for row in iter_project_items(inventory):
            _deadline(deadline)
            if row["kind"] != "method" or not row.get("path"):
                continue
            ir_file = _relative(inventory, row["path"])
            with ir_file.open(encoding="utf-8") as source:
                method = json.load(source)
            for block in method["ir"]["blocks"]:
                for instruction in block["instructions"]:
                    ref = instruction.get("method_reference")
                    if ref is None:
                        continue
                    sites += 1
                    target = ref.get("declared_target")
                    resolved += target is not None
                    site = {
                        "split": row["split"],
                        "member": row["member"],
                        "caller": row["identifier"],
                        "ir_file": ir_file.relative_to(root).as_posix(),
                        "offset": instruction["offset"],
                        "method_index": ref["index"],
                        "declared_target": target,
                        "reason": ref.get("reason"),
                    }
                    encoded = (
                        json.dumps(site, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"
                    )
                    if (
                        len(retained) >= MAX_IR_INSTRUCTIONS
                        or written_bytes + len(encoded) > MAX_CALL_BYTES
                    ):
                        continue
                    stream.write(encoded)
                    written_bytes += len(encoded)
                    retained.append(site)
    links = _render_pages(root, retained, deadline)
    omitted = sites - len(retained)
    info = (
        '<nav><a href="index.html">Project</a></nav><h1>DEX call sites</h1>'
        f"<p>{sites} standard invoke sites observed in recovered method bodies. "
        f"{resolved} declared targets resolved. {len(retained)} indexed; {omitted} omitted by output limits.</p>"
        "<p>Offsets count 16-bit DEX code units from the start of the caller. "
        "Targets are static method-table references. Runtime dispatch, reflection, "
        "custom invokes and polymorphic invokes are outside this view.</p>"
        '<p><a href="calls.ndjson" download>Download call sites (NDJSON)</a></p>'
    )
    (root / "calls.html").write_text(
        _page("DEX call sites", info + "<ol>" + "".join(links) + "</ol>"), encoding="utf-8"
    )
    return {
        "call_sites": sites,
        "resolved_sites": resolved,
        "indexed_sites": len(retained),
        "omitted_sites": omitted,
    }
