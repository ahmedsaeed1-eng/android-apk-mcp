"""Include JADX's per-DEX class reconstructions in an independently movable export."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from html import escape
from pathlib import Path
from urllib.parse import quote

from .dex_analysis import MAX_DEX_FILES, analyze_dex
from .engine_setup import prepare_for_analysis
from .portable_browser import _page, _relative
from .release_analysis import DEX

PAGE_ROWS = 100
PAGE_CHARS = 256 * 1024
SOURCE_CHUNK = 64 * 1024


def _source_pages(root: Path, directory: Path, origin: str, label: str) -> str:
    # analyze_dex collected this manifest from the validated output tree.
    index = json.loads((directory / "output-index.json").read_text("utf-8"))
    pages = []
    rows = []
    names = []
    chars = 0
    back = os.path.relpath(root / "java.html", directory).replace(os.sep, "/")

    def flush(*, more: bool):
        number = len(pages) + 1
        page = directory / f"files-{number}.html"
        nav = f'<a href="{back}">Java by DEX</a>'
        if number > 1:
            nav += f'<a href="files-{number - 1}.html">Previous page</a>'
        if more:
            nav += f'<a href="files-{number + 1}.html">Next page</a>'
        body = f'<nav>{nav}</nav><h1>{label}</h1><p>{escape(origin)}</p>{"".join(rows)}'
        page.write_text(_page(label, body), "utf-8")
        title = names[0] if names[0] == names[-1] else f"{names[0]} … {names[-1]}"
        pages.append(
            f'<li><a href="{page.relative_to(root).as_posix()}">{number}. {escape(title)}</a></li>'
        )
        rows.clear()
        names.clear()

    for entry in index["files"]:
        name = entry["path"]
        if not name.endswith(".java"):
            continue
        path = _relative(directory, name)
        filename = name.removeprefix("sources/")
        raw = f'<a href="./{quote(name, safe="/")}" download>Save source file</a>'
        with path.open(encoding="utf-8", errors="replace") as source:
            part = 0
            while True:
                chunk = source.read(SOURCE_CHUNK)
                if part and not chunk:
                    break
                if rows and (len(rows) >= PAGE_ROWS or chars + len(chunk) > PAGE_CHARS):
                    flush(more=True)
                    chars = 0
                part += 1
                suffix = f" · part {part}" if part > 1 else ""
                rows.append(
                    f"<article><details><summary>{escape(filename)}{suffix}</summary>"
                    f"{raw}<pre>{escape(chunk, quote=False)}</pre></details></article>"
                )
                names.append(filename)
                chars += len(chunk)
                if len(chunk) < SOURCE_CHUNK:
                    break
    if rows:
        flush(more=False)
    return f"<ul>{''.join(pages)}</ul>"


def _render_java(root: Path, summary: dict) -> None:
    sections = []
    for number, item in enumerate(summary["inputs"], 1):
        origin = f"{item['split'] or 'base'} / {item['member']}"
        body = [f"<article><h2>{escape(origin)}</h2>"]
        group = root / "java" / f"dex-{number:03d}"
        for key, label, directory in (
            (None, "Java reconstruction", group),
            ("fallback", "Low-level fallback", group / "fallback"),
        ):
            mode = item if key is None else item.get(key)
            if mode is None:
                continue
            outcome = escape(mode.get("issue") or mode["status"])
            body.append(f"<h3>{label}</h3><p>{mode.get('source_files', 0):,} files · {outcome}</p>")
            if mode.get("source_files"):
                body.append(_source_pages(root, directory, origin, label))
            log = directory / "jadx.log"
            if log.is_file():
                body.append(f'<a href="{log.relative_to(root).as_posix()}">Engine log</a>')
        sections.append("".join(body) + "</article>")
    problem = (
        summary.get("setup", {}).get("reason") or summary.get("reason") or summary.get("issue")
    )
    message = f"<p>{escape(problem)}</p>" if problem else ""
    if summary.get("inputs_over_limit"):
        message += (
            f'<p>{summary["inputs_over_limit"]:,} additional DEX inputs exceeded the engine '
            '<a href="java/skipped-inputs.ndjson" download>input limit (list)</a>.</p>'
        )
    body = (
        '<nav><a href="index.html">Project</a></nav><h1>Reconstructed Java</h1>'
        f'<p>JADX · {escape(summary["status"])} · {summary["inputs_total"]:,} DEX inputs · '
        f'{summary["source_files"]:,} Java files · {summary["fallback_source_files"]:,} '
        "low-level fallback files.</p><p>JADX can combine nested classes in one Java file. "
        "File counts measure output volume. Decompiled methods can contain errors.</p>"
        f'{message}{"".join(sections)}'
    )
    (root / "java.html").write_text(_page("Reconstructed Java", body), "utf-8")


def write_java(root: Path, extraction: dict) -> dict:
    entries = [entry for entry in extraction["files"] if DEX.fullmatch(entry["member"])]
    selected = entries[:MAX_DEX_FILES]
    output = root / "java"
    output.mkdir()
    setup = {}
    if selected:
        setup = prepare_for_analysis(dex=True, flutter=False, smali=False).get("jadx", {})
    with tempfile.TemporaryDirectory(prefix=".dex-inputs-", dir=output) as aliases:
        paths = []
        for number, entry in enumerate(selected, 1):
            path = _relative(root, entry["path"])
            if path.suffix != ".dex":
                # Long APK names can have mapped .bin filenames in the verified raw tree.
                alias = Path(aliases) / f"part-{number}.dex"
                try:
                    os.link(path, alias)
                except OSError:
                    shutil.copyfile(path, alias)
                path = alias
            paths.append(path)
        summary = analyze_dex(paths, output)
    summary["directory"] = "java"
    if setup:
        summary["setup"] = setup
    for result, entry in zip(summary["inputs"], selected, strict=True):
        result.update(split=entry["split"], member=entry["member"], raw_path=entry["path"])
    if len(entries) > len(selected):
        summary.update(
            inputs_total=len(entries),
            inputs_over_limit=len(entries) - len(selected),
            skipped_index="java/skipped-inputs.ndjson",
        )
        if summary["status"] == "complete":
            summary["status"] = "partial"
        with (root / summary["skipped_index"]).open("x", encoding="utf-8") as skipped:
            for entry in entries[len(selected) :]:
                row = {
                    "split": entry["split"],
                    "member": entry["member"],
                    "raw_path": entry["path"],
                    "issue": "input_count_budget_exceeded",
                }
                skipped.write(json.dumps(row, separators=(",", ":")) + "\n")
    _render_java(root, summary)
    return summary
