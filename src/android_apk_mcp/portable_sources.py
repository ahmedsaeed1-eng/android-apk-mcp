"""Publish readable control flow, SSA data and eligible typed methods."""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from pathlib import Path

from .dex_ssa import analyze_ssa
from .dex_structure import integer_body, render_integer_java, structure_method
from .kotlin_source import render_integer_kotlin
from .portable_browser import _page, _relative
from .portable_limits import view_factor
from .primitive_source import primitive_sources
from .project_decompile import _deadline, iter_project_items

MAX_SOURCE_BYTES = 64 * 1024**2
MAX_METHOD_BYTES = 2 * 1024**2
PAGE_SIZE = 100


def write_sources(
    root: Path, inventory: Path, deadline: float, *, profile: str = "standard"
) -> dict:
    scale = view_factor(profile)
    total_limit = MAX_SOURCE_BYTES * scale
    method_limit = MAX_METHOD_BYTES * scale
    counts = Counter(
        dict.fromkeys(
            (
                "methods_indexed",
                "methods_without_ir",
                "methods_written",
                "structured_methods",
                "listing_methods",
                "ssa_complete",
                "ssa_partial",
                "phi_nodes",
                "typed_values",
                "diamonds",
                "single_arm_conditionals",
                "loops",
                "java_methods",
                "kotlin_methods",
                "omitted_by_limit",
            ),
            0,
        )
    )
    output = root / "sources"
    output.mkdir()
    ir_statuses = Counter()
    current = []
    page_links = []
    used = 0

    def flush():
        if not current:
            return
        number = len(page_links) + 1
        path = f"methods-{number:04d}.html"
        title = f"Method reconstruction · page {number}"
        (output / path).write_text(
            _page(
                title,
                '<nav><a href="../sources.html">Method index</a></nav>'
                f"<h1>{title}</h1>" + "".join(entry for _, entry in current),
            ),
            encoding="utf-8",
        )
        label = f"{current[0][0][:120]} … {current[-1][0][:120]}"
        page_links.append(f'<li><a href="sources/{path}">{escape(label)}</a></li>')
        current.clear()

    with (
        (output / "index.ndjson").open("x", encoding="utf-8") as index,
        (output / "omissions.ndjson").open("x", encoding="utf-8") as omissions,
    ):
        for row in iter_project_items(inventory):
            _deadline(deadline)
            if row["kind"] != "method":
                continue
            counts["methods_indexed"] += 1
            origin = {key: row[key] for key in ("identifier", "split", "member")}
            if not row.get("path"):
                counts["methods_without_ir"] += 1
                omissions.write(
                    json.dumps(
                        {**origin, "reason": row.get("reason") or row.get("status", "missing_ir")}
                    )
                    + "\n"
                )
                continue
            ir_statuses[row["ir_status"]] += 1
            if used >= total_limit:
                counts["omitted_by_limit"] += 1
                omissions.write(json.dumps({**origin, "reason": "source_byte_budget"}) + "\n")
                continue
            ir_path = _relative(inventory, row["path"])
            with ir_path.open(encoding="utf-8") as stream:
                method = json.load(stream)
            ir = method["ir"]
            structured = structure_method(ir)
            ssa = analyze_ssa(ir, deadline=deadline, profile=profile)
            number = counts["methods_indexed"]
            owner = f"Recovered{number:05d}"
            prefix = f"group-{number // PAGE_SIZE:04d}"
            record = {
                "identifier": row["identifier"],
                "member": row["member"],
                "split": row["split"],
                "control_flow": structured["status"],
                "ssa_status": ssa["status"],
                "ir": ir_path.relative_to(root).as_posix(),
                "phi_nodes": len(ssa["phis"]),
                "diamonds": structured["diamonds"],
                "loops": structured["loops"],
                "single_arm_conditionals": structured.get("single_arm", 0),
            }
            form = (
                "Structured normal control flow"
                if structured["status"] == "structured"
                else "Register listing"
            )
            reason = structured.get("reason")
            intro = [
                f"Method  {row['identifier']}",
                f"Input   {row['split'] or 'base'} / {row['member']}",
                f"Form    {form}",
                *(["Reason  " + reason] if reason else []),
                "",
            ]
            files = {
                "pseudocode": (f"{owner}.txt", "\n".join([*intro, *structured["lines"], ""])),
                "ssa": (
                    f"{owner}.ssa.json",
                    json.dumps(ssa, ensure_ascii=True, separators=(",", ":")),
                ),
            }
            body = integer_body(method)
            sources = (
                (render_integer_java(body, owner), render_integer_kotlin(body, owner))
                if body is not None
                else primitive_sources(method, structured, ssa, owner, profile=profile)
            )
            record["typed_source_status"] = (
                "emitted" if sources is not None else "outside_supported_subset_or_limits"
            )
            if sources is not None:
                files["java"] = (f"{owner}.java", sources[0])
                files["kotlin"] = (f"{owner}.kt", sources[1])
            size = sum(len(content.encode("utf-8")) for _, content in files.values())
            if size > method_limit or used + size > total_limit:
                reason = "method_byte_limit" if size > method_limit else "source_byte_budget"
                omissions.write(json.dumps({**origin, "reason": reason}) + "\n")
                counts["omitted_by_limit"] += 1
                continue
            links = []
            (output / prefix).mkdir(exist_ok=True)
            for kind, (name, content) in files.items():
                path = f"{prefix}/{name}"
                (output / path).write_text(content, encoding="utf-8", newline="\n")
                record[kind] = f"sources/{path}"
                links.append(
                    f'<a href="{path}">{kind.upper() if kind == "ssa" else kind.title()}</a>'
                )
            index.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
            used += size
            counts["methods_written"] += 1
            counts[
                "structured_methods" if structured["status"] == "structured" else "listing_methods"
            ] += 1
            counts["ssa_complete" if ssa["status"] == "complete" else "ssa_partial"] += 1
            counts["phi_nodes"] += len(ssa["phis"])
            counts["typed_values"] += sum(
                d["type"] not in {"unknown", "high-word"} for d in ssa["definitions"]
            )
            counts["diamonds"] += structured["diamonds"]
            counts["loops"] += structured["loops"]
            counts["single_arm_conditionals"] += structured.get("single_arm", 0)
            if sources is not None:
                counts["java_methods"] += 1
                counts["kotlin_methods"] += 1
            current.append(
                (
                    row["identifier"],
                    f"<article><code>{escape(row['identifier'])}</code>"
                    f"<small>{escape(row['split'] or 'base')} / {escape(row['member'])} · {form} · SSA {escape(ssa['status'])}</small>"
                    f"<p>{' · '.join(links)}</p></article>",
                )
            )
            if len(current) == PAGE_SIZE:
                flush()
    flush()
    title = "Method reconstruction"
    intro = (
        f'<nav><a href="index.html">Project</a></nav><h1>{title}</h1>'
        f"<p>{counts['structured_methods']} structured methods · {counts['listing_methods']} register listings · "
        f"{counts['java_methods']} standalone Java and Kotlin method pairs</p>"
        "<p>Pseudocode retains DEX registers and declared references. Known control-flow shapes are "
        "reconstructed only when every block is accounted for. Standalone typed methods cover a "
        "restricted receiver-independent primitive subset and use the generated entry point invoke.</p>"
        f"<p>{counts['methods_without_ir']} indexed methods without recovered bodies · "
        f"{counts['omitted_by_limit']} methods omitted by the source output budget.</p>"
        '<p><a href="sources/index.ndjson" download>Method artifacts (NDJSON)</a> · <a href="sources/omissions.ndjson" download>Unavailable methods and reasons (NDJSON)</a></p>'
    )
    (root / "sources.html").write_text(
        _page(title, intro + "<ol>" + "".join(page_links) + "</ol>"), encoding="utf-8"
    )
    return {**counts, "saved_ir_status_counts": dict(sorted(ir_statuses.items()))}
