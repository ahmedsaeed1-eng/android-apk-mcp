"""Generate a movable, offline browser for a freshly decoded portable project."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
from html import escape
from pathlib import Path
from urllib.parse import quote

from .portable_search import SEARCH_SCRIPT, SearchIndex
from .project_decompile import _deadline, _linked, iter_project_items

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
.filters{display:flex;align-items:end;gap:1rem;flex-wrap:wrap}.filters label{display:grid;gap:.35rem}
input,select{font:inherit;color:var(--fg);background:var(--soft);border:1px solid var(--line);
padding:.45rem .65rem;border-radius:.35rem}input{max-width:100%;width:25rem}
article:target{background:var(--soft);border-left:3px solid var(--link);padding-left:.8rem}
li{margin:.35rem 0;overflow-wrap:anywhere}section{scroll-margin-top:1rem}
"""
_SECTIONS = ("Files", "DEX definitions", "Manifest declarations", "Resource definitions")


def _page(title: str, body: str, *, search: bool = False) -> str:
    policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    script = ""
    if search:
        digest = base64.b64encode(hashlib.sha256(SEARCH_SCRIPT.encode()).digest()).decode("ascii")
        policy += f"; script-src 'sha256-{digest}'"
        script = f"<script>{SEARCH_SCRIPT}</script>"
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{escape(policy)}">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head><body>"
        f"<main>{body}</main>{script}</body></html>"
    )


def _relative(root: Path, value: str) -> Path:
    parts = value.split("/")
    if (
        not value
        or any(part in {"", ".", ".."} for part in parts)
        or any(char in value for char in ("\\", ":", "\0"))
    ):
        raise ValueError("Invalid project browser artifact path.")
    # System temporary directories can themselves live under aliases such as /var.
    # Check the project boundary and each artifact component without following links.
    result = root
    try:
        metadata = result.lstat()
        if _linked(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("Missing or linked project browser artifact.")
        for part in parts:
            result = result / part
            metadata = result.lstat()
            if _linked(metadata):
                raise ValueError("Missing or linked project browser artifact.")
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("Missing or linked project browser artifact.")
    except OSError as exc:
        raise ValueError("Missing or linked project browser artifact.") from exc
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
        if "exception_handler_offset" in block:
            lines.append(f"  protected by handler @{block['exception_handler_offset']:x}")
        for op in block["instructions"]:
            lines.append(f"  {op['offset']:04x}  {op['text']}")
        if block.get("successors"):
            lines.append("  → " + ", ".join(block["successors"]))
    regions = ir.get("exception_regions", ())
    exception_status = ir.get("exception_table_status")
    if regions or exception_status in {"invalid", "limited", "unverified"}:
        lines.append(f"Exception table · {exception_status or 'unknown'}")
        for region in regions:
            lines.append(
                f"  try [{region['start']:04x}, {region['end']:04x}) "
                f"→ handler @{region['handler_offset']:x}"
            )
        for handler in ir.get("exception_handlers", ()):
            lines.append(f"  handler @{handler['offset']:x}")
            for catch in handler["catches"]:
                lines.append(f"    catch {catch['type'] or 'all'} → {catch['target']:04x}")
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

    def add(self, name: str, html: str) -> tuple[int, int, int]:
        if self.rows and (len(self.rows) >= PAGE_ROWS or self.characters + len(html) > PAGE_CHARS):
            self.flush(has_next=True)
        self.count += 1
        article = f'<article id="row-{self.count}">{html}</article>'
        self.rows.append((name, article))
        self.characters += len(article)
        return self.number, len(self.pages) + 1, self.count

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


def _named_items(root: Path, inventory: Path):
    names = root / "names.ndjson"
    items = iter_project_items(inventory)
    if not names.exists():
        yield from ((row, None) for row in items)
        return
    # names.ndjson is a prefix of DEX definitions in the same order as the index.
    with _relative(root, "names.ndjson").open(encoding="utf-8") as stream:
        matches = map(json.loads, stream)
        current = next(matches, None)
        for row in items:
            match = None
            if current is not None and row["kind"] in {"class", "field", "method"}:
                if any(
                    row[key] != current[key] for key in ("split", "member", "kind", "identifier")
                ):
                    raise ValueError("Name mapping index differs from the DEX project inventory.")
                match, current = current, next(matches, None)
            yield row, match
        if current is not None:
            raise ValueError("Name mapping index has extra DEX definitions.")


def _code_coverage(summary: dict) -> str:
    smali = summary["smali"]
    known_classes = sum(dex.get("declared_classes", 0) for dex in smali["smali_dex"])
    sources = summary["sources"]
    indexed = sources["methods_indexed"]
    ir = sources["saved_ir_status_counts"]
    definitions = summary["dex_definitions"]
    unknown = definitions["inputs_with_unknown_totals"].get("methods", 0)
    scope = (
        f"methods indexed {indexed:,} · DEX inputs with unknown method totals {unknown:,}"
        if unknown
        else f"methods indexed {indexed:,} / {definitions['known_totals'].get('methods', 0):,} declared"
    )
    packaged = summary["source_evidence"]["text_files_by_language"]
    rows = [
        f"<li><b>Smali</b> · classes emitted {smali['smali_generated_classes']:,} / "
        f"{known_classes:,} declared in readable DEX inputs · "
        f"skipped {smali['smali_skipped_classes']:,} · unexamined {smali['smali_unexamined_classes']:,} · "
        f"unread DEX inputs {smali['smali_unread_dex']:,} · "
        f"emitted with partial debug metadata {smali['smali_partial_debug_classes']:,}</li>",
        f"<li><b>Register IR</b> · method bodies saved {sum(ir.values()):,} "
        f"(complete {ir.get('complete', 0):,}, partial {ir.get('partial', 0):,}) · {scope}</li>",
        f"<li><b>Standalone method reconstructions</b> · methods written as Java {sources['java_methods']:,} "
        f"· as Kotlin {sources['kotlin_methods']:,}</li>",
    ]
    if "java" in summary:
        java = summary["java"]
        rows.append(
            f"<li><b>JADX class-oriented Java</b> · source files {java['source_files']:,} · "
            f"fallback files {java['fallback_source_files']:,} · "
            f"DEX processing status <code>{escape(java['status'])}</code></li>"
        )
    rows.append(
        f"<li><b>Source text packaged in the APKs</b> · Java files {packaged.get('Java', 0):,} · "
        f"Kotlin files {packaged.get('Kotlin', 0):,}</li>"
    )
    return "<section><h2>Code recovery</h2><ul>" + "".join(rows) + "</ul></section>"


def write_browser(
    root: Path,
    package: str,
    extraction: dict,
    inventory: Path,
    deadline: float,
    *,
    profile: str = "standard",
    summary: dict | None = None,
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
    search = SearchIndex(profile=profile)
    preview_left = PREVIEW_BUDGET
    for row, match in _named_items(root, inventory):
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
            f"<b><code>{escape(name)}</code></b>"
            f"<small>{escape(origin)} · {escape(kind)} · {escape(state)}{detail}</small>"
        )
        search_name = name
        if match and match["status"] == "mapped":
            original_name = match["original_identifier"]
            content += f"<p>Supplied map: <code>{escape(original_name)}</code></p>"
            artifacts = [
                _link(root, _relative(root, path), label)
                for label, path in match["artifacts"].items()
                if label != "Method IR"
            ]
            if artifacts:
                content += "<p>" + " · ".join(artifacts) + "</p>"
            if original_name != name:
                search_name = f"{original_name} · {name}"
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
        location = section.add(name, content)
        search.add(search_name, kind, origin, location)

    if originals:
        raise ValueError("The portable inventory does not account for all copied files.")
    (root / "search.html").write_text(
        _page("Search project", search.body(), search=True), encoding="utf-8"
    )
    title = f"{package} · APK project"
    body = [
        f"<h1>{escape(package)}</h1>",
        f"<p>{sections[0].count:,} original files · {sections[1].count:,} DEX definitions</p>",
        '<nav><a href="search.html">Search project</a>'
        f'<a href="{quote(inventory.name)}/coverage.json">Static inventory coverage</a>'
        f'<a href="{quote(inventory.name)}/index.json">Decoded index</a></nav>',
    ]
    if summary is not None:
        body.append(_code_coverage(summary))
    for filename, label in (
        ("audit.html", "Review manifest security settings"),
        ("names.html", "Browse supplied name mapping"),
        ("debug-names.html", "Browse DEX debug names"),
        ("packaged-sources.html", "Browse packaged source files"),
        ("symbols.html", "Browse native symbols"),
        ("sources.html", "Browse reconstructed methods"),
        ("java.html", "Browse class-oriented Java from JADX"),
        ("smali.html", "Browse Smali listings"),
        ("classes.html", "Browse DEX class listings"),
        ("calls.html", "Browse DEX call sites"),
        ("entrypoints.html", "Browse Android entry points"),
        ("resources.html", "Browse Android resource values"),
        ("flutter.html", "Browse Flutter assets and runtime files"),
        ("project.json", "Project report"),
        ("members.json", "Original file paths and SHA-256 hashes"),
    ):
        if (root / filename).is_file():
            body.append(f'<p><a href="{filename}">{label}</a></p>')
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
