"""Index source-text candidates present verbatim in the verified APK members."""

from __future__ import annotations

import codecs
import json
import re
from collections import Counter
from html import escape
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from .portable_browser import _page, _relative
from .project_decompile import _deadline

LANGUAGES = {
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".dart": "Dart",
    ".h": "C/C++",
    ".hpp": "C++",
    ".java": "Java",
    ".js": "JavaScript",
    ".jsx": "JavaScript JSX",
    ".kt": "Kotlin",
    ".kts": "Kotlin script",
    ".mjs": "JavaScript module",
    ".rs": "Rust",
    ".smali": "Smali",
    ".ts": "TypeScript",
    ".tsx": "TypeScript JSX",
}
PAGE_ROWS = 100
PREVIEW_CHARS = 2048
TOTAL_PREVIEW_CHARS = 2 * 1024**2
CHUNK_BYTES = 64 * 1024
NON_TEXT = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")


def _read_text(path: Path, limit: int, deadline: float) -> tuple[str | None, str, bool]:
    """Classify the whole input using a strict decoder, retaining just a preview."""
    with path.open("rb") as stream:
        prefix = stream.read(4)
        if prefix.startswith((codecs.BOM_UTF32_BE, codecs.BOM_UTF32_LE)):
            encoding = "utf-32"
        elif prefix.startswith((codecs.BOM_UTF16_BE, codecs.BOM_UTF16_LE)):
            encoding = "utf-16"
        elif prefix.startswith(codecs.BOM_UTF8):
            encoding = "utf-8-sig"
        else:
            encoding = "utf-8"

        stream.seek(0)
        decoder = codecs.getincrementaldecoder(encoding)()
        preview = []
        count = 0
        while True:
            _deadline(deadline)
            block = stream.read(CHUNK_BYTES)
            try:
                text = decoder.decode(block, final=not block)
            except UnicodeDecodeError:
                return None, "", False
            if NON_TEXT.search(text):
                return None, "", False
            if count < limit:
                preview.append(text[: limit - count])
            count += len(text)
            if not block:
                return encoding, "".join(preview), count > limit


def write_source_evidence(root: Path, extraction: dict, deadline: float) -> dict:
    counts = {"candidates": 0, "text_files": 0, "unrecognized_files": 0, "text_bytes": 0}
    languages = Counter()
    budget = TOTAL_PREVIEW_CHARS
    pages = []
    current = []

    def flush():
        number = len(pages) + 1
        filename = f"packaged-sources-{number:04d}.html"
        body = '<nav><a href="packaged-sources.html">Packaged source files</a></nav>'
        body += f"<h1>Packaged source files · page {number}</h1>" + "".join(
            entry for _, entry in current
        )
        (root / filename).write_text(_page("Packaged source files", body), encoding="utf-8")
        label = f"{current[0][0][:100]} … {current[-1][0][:100]}"
        pages.append(f'<li><a href="{filename}">{escape(label)}</a></li>')
        current.clear()

    with (root / "packaged-sources.ndjson").open("x", encoding="utf-8") as records:
        for file in extraction["files"]:
            _deadline(deadline)
            member = file["member"]
            language = LANGUAGES.get(PurePosixPath(member).suffix.lower())
            if language is None:
                continue
            path = _relative(root, file["path"])
            encoding, preview, truncated = _read_text(path, min(PREVIEW_CHARS, budget), deadline)
            budget -= len(preview)
            status = "packaged_text" if encoding else "unrecognized_text_encoding_or_binary"
            counts["candidates"] += 1
            if encoding:
                languages[language] += 1
                counts["text_files"] += 1
                counts["text_bytes"] += file["bytes"]
            else:
                counts["unrecognized_files"] += 1
            record = {
                "split": file["split"],
                "member": member,
                "path": file["path"],
                "bytes": file["bytes"],
                "sha256": file["sha256"],
                "language_by_extension": language,
                "status": status,
                "encoding": encoding,
            }
            records.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
            link = quote(file["path"], safe="/")
            details = (
                f"<p>{escape(file['split'] or 'base')} · {language} · "
                f"{file['bytes']:,} bytes · {encoding or 'Unrecognized text encoding or binary'}</p>"
                f'<p><a download href="{link}">Download original bytes</a> · '
                f"<code>SHA-256 {file['sha256']}</code></p>"
            )
            if preview:
                label = "Text preview (excerpt)" if truncated else "Text preview"
                details += (
                    f"<details><summary>{label}</summary><pre>{escape(preview)}</pre></details>"
                )
            current.append((member, f"<article><h2>{escape(member)}</h2>{details}</article>"))
            if len(current) >= PAGE_ROWS:
                flush()
    if current:
        flush()
    body = (
        '<nav><a href="index.html">Project</a></nav><h1>Packaged source files</h1>'
        f"<p>{counts['text_files']:,} text files among {counts['candidates']:,} members with "
        "recognized source filename extensions.</p>"
        "<p>Each download contains the original uncompressed member bytes. The extension "
        "suggests a language. Generated code, bundled dependencies and examples may also appear "
        "here. The archive alone does not establish which files were used to build a class.</p>"
        '<p><a href="packaged-sources.ndjson" download>Download evidence index (NDJSON)</a></p>'
        f"<ul>{''.join(pages)}</ul>"
    )
    (root / "packaged-sources.html").write_text(_page("Packaged source files", body), "utf-8")
    return {**counts, "text_files_by_language": dict(sorted(languages.items()))}
