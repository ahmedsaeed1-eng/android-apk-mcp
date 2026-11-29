"""Connect manifest components to offline listings of declared DEX classes."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from html import escape
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .project_decompile import _deadline

MAX_COMPONENTS = 8192
MAX_NAME_CHARS = 4096
MAX_CANDIDATES = 8
MAX_REPORT_BYTES = 8 * 1024**2
PAGE_SIZE = 100


def _render(row: dict) -> str:
    origin = escape(row["split"] or "base")
    kind = "Launcher · " if row["launcher"] else ""
    body = [
        f'<article><h3><code>{escape(row["name"])}</code></h3>'
        f'<p>{kind}{escape(row["kind"])} · {origin}</p>'
    ]
    if row["kind"] == "activity-alias" and row["class_name"]:
        body.append(f'<p>Target activity: <code>{escape(row["class_name"])}</code></p>')
    if row["status"] == "no_target":
        body.append("<p>The manifest did not supply a literal target class.</p>")
    elif row["status"] == "unlisted":
        body.append("<p>No matching listing in this export.</p>")
    elif row["status"] == "ambiguous":
        body.append(f'<p>{row["match_count"]} matching listings. Compare the split and DEX.</p>')
    for item in row["listings"]:
        label = escape(f"{item['split'] or 'base'} / {item['member']}")
        note = " · listing truncated" if item["truncated"] else ""
        body.append(f'<p><a href="{quote(item["path"], safe="/")}">{label}</a>{note}</p>')
    if row["match_count"] > len(row["listings"]):
        body.append(
            f'<small>{row["match_count"] - len(row["listings"])} additional matches.</small>'
        )
    return "".join(body) + "</article>"


def write_entrypoints(root: Path, release: dict, deadline: float) -> dict:
    """Publish component declarations and bounded, split-aware matches to actual listing files."""
    _deadline(deadline)
    rows = []
    total = 0
    for split, part in sorted(release["parts"].items()):
        for item in part["manifest"].get("components", ()):
            _deadline(deadline)
            total += 1
            target = (
                item.get("target_activity") if item["type"] == "activity-alias" else item["name"]
            )
            if len(rows) >= MAX_COMPONENTS or any(
                len(value or "") > MAX_NAME_CHARS for value in (item["name"], target, split)
            ):
                continue
            descriptor = None
            if target and not target.startswith(("@", "?")):
                descriptor = f"L{target.replace('.', '/')};"
            rows.append(
                {
                    "split": split or None,
                    "kind": item["type"],
                    "name": item["name"],
                    "launcher": bool(item.get("launcher")),
                    "class_name": target,
                    "descriptor": descriptor,
                }
            )

    wanted = {row["descriptor"] for row in rows if row["descriptor"]}
    candidates = defaultdict(list)
    matches = Counter()
    if wanted:
        with (root / "classes.ndjson").open(encoding="utf-8") as source:
            for line in source:
                _deadline(deadline)
                entry = json.loads(line)
                descriptor = entry["descriptor"]
                if descriptor not in wanted:
                    continue
                matches[descriptor] += 1
                if len(candidates[descriptor]) >= MAX_CANDIDATES:
                    continue
                path = _relative(root, entry["path"])
                candidates[descriptor].append(
                    {
                        "split": entry["split"],
                        "member": entry["member"],
                        "path": path.relative_to(root).as_posix(),
                        "truncated": entry["truncated"],
                    }
                )

    rows.sort(key=lambda row: (not row["launcher"], row["split"] or "", row["kind"], row["name"]))
    counts = Counter()
    pages = []
    page = []
    size = 0
    recorded = 0
    with (root / "entrypoints.ndjson").open("xb") as manifest:
        for row in rows:
            _deadline(deadline)
            descriptor = row["descriptor"]
            count = matches[descriptor]
            status = "unlisted" if descriptor else "no_target"
            if count:
                status = "listed" if count == 1 else "ambiguous"
            items = sorted(
                candidates[descriptor], key=lambda c: (c["split"] != row["split"], c["member"])
            )
            row.update(status=status, match_count=count, listings=items)
            encoded = (json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
            html = _render(row)
            cost = len(encoded) + len(html.encode())
            if cost > MAX_REPORT_BYTES - size:
                continue
            size += cost
            manifest.write(encoded)
            counts[status] += 1
            recorded += 1
            page.append(html)
            if len(page) == PAGE_SIZE:
                pages.append(page)
                page = []
    if page:
        pages.append(page)

    summary = {
        "declared": total,
        "indexed": recorded,
        "omitted": total - recorded,
        "status_counts": dict(counts),
    }
    nav = '<nav><a href="index.html">Project</a><a href="entrypoints.ndjson" download>NDJSON</a></nav>'
    header = (
        f"{nav}<h1>Manifest components</h1><p>{recorded} of {total} declarations indexed. "
        "Matches identify classes with the declared name in the supplied APKs.</p>"
    )
    if len(pages) <= 1:
        home = header + ("".join(pages[0]) if pages else "")
    else:
        links = []
        for number, body in enumerate(pages, 1):
            _deadline(deadline)
            file = f"entrypoints-{number:04d}.html"
            links.append(f'<li><a href="{file}">Page {number}</a></li>')
            back = '<nav><a href="entrypoints.html">Manifest components</a></nav>'
            (root / file).write_text(_page("Manifest components", back + "".join(body)), "utf-8")
        home = header + "<ul>" + "".join(links) + "</ul>"
    (root / "entrypoints.html").write_text(_page("Manifest components", home), "utf-8")
    return summary
