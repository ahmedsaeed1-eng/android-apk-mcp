"""Index declared targets of standard invoke instructions recovered by the DEX reader."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
from contextlib import closing
from html import escape
from itertools import islice
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .portable_limits import view_factor
from .project_decompile import _deadline, iter_project_items, project_limits

# A call-site record repeats its method and target descriptors. Long descriptors
# must not multiply the IR budget into an unbounded cross-reference index.
MAX_CALL_BYTES = 32 * 1024**2
PAGE_SITES = 200


def _render_pages(root: Path, database: sqlite3.Connection, deadline: float) -> list[str]:
    # Let SQLite spill the sort to disk. Only one HTML page is materialized in Python.
    rows = database.execute(
        """SELECT * FROM sites
           ORDER BY declared_target IS NULL, declared_target, caller,
                    coalesce(split, ''), member, offset, rowid"""
    )
    links = []
    while page := list(islice(rows, PAGE_SITES)):
        _deadline(deadline)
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


def write_calls(root: Path, inventory: Path, deadline: float, *, profile: str = "standard") -> dict:
    """Write references in code-unit offsets; unresolved calls retain their DEX table index."""
    _deadline(deadline)
    scale = view_factor(profile)
    count_limit = project_limits(profile).ir_instructions
    byte_limit = MAX_CALL_BYTES * scale
    sites = resolved = retained = written_bytes = 0
    with (
        tempfile.TemporaryDirectory(prefix=".calls-", dir=root) as scratch,
        closing(sqlite3.connect(Path(scratch) / "sites.sqlite")) as database,
        (root / "calls.ndjson").open("xb") as stream,
    ):
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA temp_store=FILE")
        database.execute(
            """CREATE TABLE sites
            (split TEXT, member TEXT, caller TEXT, ir_file TEXT, offset INTEGER,
             method_index INTEGER, declared_target TEXT, reason TEXT)"""
        )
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
                    if retained >= count_limit or written_bytes >= byte_limit:
                        continue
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
                    if written_bytes + len(encoded) > byte_limit:
                        continue
                    stream.write(encoded)
                    written_bytes += len(encoded)
                    retained += 1
                    database.execute(
                        """INSERT INTO sites VALUES
                        (:split, :member, :caller, :ir_file, :offset, :method_index,
                         :declared_target, :reason)""",
                        site,
                    )
        database.set_progress_handler(lambda: int(time.monotonic() >= deadline), 16_384)
        try:
            links = _render_pages(root, database, deadline)
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode == sqlite3.SQLITE_INTERRUPT:
                _deadline(deadline)
            raise
    omitted = sites - retained
    info = (
        '<nav><a href="index.html">Project</a></nav><h1>DEX call sites</h1>'
        f"<p>{sites} standard invoke sites observed in recovered method bodies. "
        f"{resolved} declared targets resolved. {retained} indexed; {omitted} omitted by output limits.</p>"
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
        "indexed_sites": retained,
        "omitted_sites": omitted,
    }
