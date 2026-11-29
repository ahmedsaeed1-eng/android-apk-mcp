"""Generate a movable, script-free browser for a freshly decoded portable project."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from urllib.parse import quote

from .project_decompile import _deadline, iter_project_items

PAGE_ROWS = 160
PAGE_CHARS = 384 * 1024
PREVIEW_BYTES = 8192
PREVIEW_BUDGET = 8 * 1024**2

_STYLE = """
:root{color-scheme:light dark;--bg:#f6f7f3;--fg:#1a2828;--muted:#475b59;--line:#c7d4cc;
--link:#005e58;--soft:#e9efea;font:16px/1.55 system-ui,sans-serif}
@media(prefers-color-scheme:dark){:root{--bg:#172122;--fg:#e8f0ed;--muted:#acc1bc;
--line:#3e534e;--link:#80dec8;--soft:#21332f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg)}
main{max-width:78rem;margin:auto;padding:2rem clamp(1rem,4vw,3.5rem) 4rem}
a{color:var(--link);text-underline-offset:.2em}a:focus-visible,summary:focus-visible{
outline:3px solid var(--link);outline-offset:3px}h1{line-height:1.15;margin:.7rem 0;
font-size:clamp(1.7rem,4vw,3rem);overflow-wrap:anywhere}h2{margin-top:2rem}
nav,.meta,small{color:var(--muted)}nav{margin:.6rem 0 1.25rem}nav a{margin-right:1rem}
article{padding:.8rem 0;border-top:1px solid var(--line);overflow-wrap:anywhere}
article p,article small{display:block;margin:.2rem 0}code,pre{
font: .9rem/1.55 ui-monospace,monospace}pre{background:var(--soft);padding:1rem;
white-space:pre-wrap;overflow-wrap:anywhere;tab-size:4}summary{cursor:pointer;color:var(--link)}
li{margin:.35rem 0;overflow-wrap:anywhere}section{scroll-margin-top:1rem}
"""
_SECTIONS = ("Files", "DEX definitions", "Manifest declarations", "Resource definitions")


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; '
        'style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head><body>"
        f"<main>{body}</main></body></html>"
    )


def _relative(root: Path, value: str) -> Path:
    parts = value.split("/")
    if (
        not value
        or any(part in {"", ".", ".."} for part in parts)
        or any(char in value for char in ("\\", ":", "\0"))
    ):
        raise ValueError("Invalid project browser artifact path.")
    result = root.joinpath(*parts)
    if result.resolve() != result or not result.is_file():
        raise ValueError("Missing or linked project browser artifact.")
    return result


def _link(root: Path, path: Path, label: str, *, download: bool = False) -> str:
    url = quote(path.relative_to(root).as_posix(), safe="/")
    attr = " download" if download else ""
    return f'<a href="../{url}"{attr}>{escape(label)}</a>'


def _ir_view(path: Path) -> str:
    with path.open(encoding="utf-8") as stream:
        method = json.load(stream)
    ir = method["ir"]
    lines = []
    for block in ir["blocks"]:
        lines.append(block["label"])
        for op in block["instructions"]:
            lines.append(f"  {op['offset']:04x}  {op['text']}")
        if block.get("successors"):
            lines.append("  → " + ", ".join(block["successors"]))
    notes = " ".join(ir.get("limitations", ()))
    return (
        f"<details><summary>Register instructions · {escape(ir['status'])}</summary>"
        f"<pre>{escape(chr(10).join(lines))}</pre><p>{escape(notes)}</p></details>"
    )


class _Section:
    def __init__(self, root: Path, number: int, label: str):
        self.root = root
        self.number = number
        self.label = label
        self.pages = []
        self.rows = []
        self.characters = 0
        self.count = 0

    def add(self, name: str, html: str) -> None:
        if self.rows and (len(self.rows) >= PAGE_ROWS or self.characters + len(html) > PAGE_CHARS):
            self.flush(has_next=True)
        self.rows.append((name, html))
        self.characters += len(html)
        self.count += 1

    def flush(self, *, has_next: bool = False) -> None:
        if not self.rows:
            return
        number = len(self.pages) + 1
        filename = f"section-{self.number}-{number}.html"
        title = f"{self.label} · {number}"
        return_link = f'<a href="../index.html#group-{self.number}">Project index</a>'
        links = [return_link]
        if number > 1:
            links.append(f'<a href="section-{self.number}-{number - 1}.html">Previous</a>')
        if has_next:
            links.append(f'<a href="section-{self.number}-{number + 1}.html">Next</a>')
        body = f"<nav>{' '.join(links)}</nav><h1>{escape(title)}</h1>" + "".join(
            row for _, row in self.rows
        )
        (self.root / filename).write_text(_page(title, body), encoding="utf-8")
        self.pages.append((filename, self.rows[0][0], self.rows[-1][0]))
        self.rows.clear()
        self.characters = 0


def write_browser(
    root: Path, package: str, extraction: dict, inventory: Path, deadline: float
) -> None:
    """Write entirely local links and escaped views into a fresh staged export."""
    root = root.resolve()
    inventory = inventory.resolve()
    if inventory.parent != root:
        raise ValueError("The decoded inventory must be inside the portable project.")
    pages = root / "browser"
    pages.mkdir()
    sections = [_Section(pages, i, label) for i, label in enumerate(_SECTIONS)]
    with (inventory / "coverage.json").open(encoding="utf-8") as stream:
        coverage = json.load(stream)
    originals = {(r["split"], r["member"]): r for r in extraction["files"]}
    preview_left = PREVIEW_BUDGET
    for row in iter_project_items(inventory):
        _deadline(deadline)
        kind = row["kind"]
        if kind in {"class", "method", "field"}:
            section = sections[1]
        elif kind in {"permission", "component"}:
            section = sections[2]
        elif kind == "resource_entry":
            section = sections[3]
        else:
            section = sections[0]

        member = row["member"]
        name = row.get("identifier") or member
        split = row["split"] or "base"
        origin = split if name == member else f"{split} / {member}"
        state = row.get("ir_status") or row["status"]
        detail = row.get("reason")
        detail = f" · {escape(detail)}" if detail else ""
        content = (
            f"<article><b><code>{escape(name)}</code></b>"
            f"<small>{escape(origin)} · {escape(kind)} · {escape(state)}{detail}</small>"
        )
        if section is sections[0]:
            original = originals.pop((row["split"], member))
            raw = _relative(root, original["path"])
            content += (
                f'<p>{_link(root, raw, "Download original", download=True)} · '
                f'{original["bytes"]:,} bytes</p>'
            )
        if row.get("path"):
            decoded = _relative(inventory, row["path"])
            content += _link(root, decoded, "Decoded artifact", download=True)
            if kind == "method":
                content += _ir_view(decoded)
            elif kind in {"manifest", "resource"} and decoded.suffix == ".xml" and preview_left > 0:
                with decoded.open("rb") as stream:
                    preview = stream.read(min(PREVIEW_BYTES, preview_left))
                preview_left -= len(preview)
                cut = " · excerpt" if decoded.stat().st_size > len(preview) else ""
                content += (
                    f"<details><summary>Decoded XML{cut}</summary>"
                    f'<pre>{escape(preview.decode("utf-8", errors="replace"))}</pre></details>'
                )
        if row.get("metadata_path"):
            content += " · " + _link(
                root, _relative(inventory, row["metadata_path"]), "Metadata", download=True
            )
        section.add(name, content + "</article>")

    if originals:
        raise ValueError("The portable inventory does not account for all copied files.")
    title = f"{package} · APK project"
    body = [
        f"<h1>{escape(package)}</h1>",
        f"<p>{sections[0].count:,} original files · {sections[1].count:,} DEX definitions</p>",
        f'<nav><a href="{quote(inventory.name)}/coverage.json">Recovery coverage</a>'
        f'<a href="{quote(inventory.name)}/index.json">Decoded index</a></nav>',
    ]
    if (root / "calls.html").is_file():
        body.append('<p><a href="calls.html">Browse DEX call sites</a></p>')
    if (root / "members.json").is_file():
        body.append('<p><a href="members.json">Original file paths and SHA-256 hashes</a></p>')
    methods = coverage.get("method_status_counts", {})
    if methods:
        text = " · ".join(
            f"{escape(status)}: {count:,}" for status, count in sorted(methods.items())
        )
        body.append(f'<p class="meta">Indexed methods · {text}</p>')
    for section in sections:
        _deadline(deadline)
        section.flush()
        if not section.pages:
            continue
        body.append(f'<section id="group-{section.number}"><h2>{section.label}</h2><ul>')
        for page_no, (filename, first, last) in enumerate(section.pages, start=1):
            label = first if first == last else f"{first} … {last}"
            body.append(f'<li><a href="browser/{filename}">{page_no}. {escape(label)}</a></li>')
        body.append("</ul></section>")
    (root / "index.html").write_text(_page(title, "".join(body)), encoding="utf-8")
