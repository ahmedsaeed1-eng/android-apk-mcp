from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from pathlib import Path

from . import __version__
from .apk_library import ApkLibrary
from .portable_audit import write_audit
from .portable_browser import write_browser
from .portable_calls import write_calls
from .portable_classes import write_classes
from .portable_debug_names import write_debug_names
from .portable_entrypoints import write_entrypoints
from .portable_extract import extract_members
from .portable_flutter import write_flutter
from .portable_java import write_java
from .portable_names import write_names
from .portable_resources import write_resources
from .portable_smali import write_smali
from .portable_source_evidence import write_source_evidence
from .portable_sources import write_sources
from .portable_symbols import write_symbols
from .project_decompile import _deadline, _linked, build_inventory, project_limits
from .resource_analysis import _publish_directory


def export_project(
    library: ApkLibrary,
    release_id: str,
    *,
    out: Path | None = None,
    profile: str = "large",
    mapping_path: Path | None = None,
    include_java: bool = False,
) -> dict:
    """Publish a fresh, independently movable snapshot with optional JADX reconstruction."""
    limits = project_limits(profile)
    if mapping_path is not None and not mapping_path.is_file():
        raise ValueError("The selected R8/ProGuard mapping file does not exist.")
    release = library._load(release_id)
    if release["id"] != release_id:
        raise ValueError("Release ID does not match its archive record.")
    parent = (out if out is not None else library.root / "portable-projects").absolute()
    if parent != parent.resolve() or any(
        os.path.lexists(path) and _linked(path.lstat()) for path in (parent, *parent.parents)
    ):
        raise ValueError("Choose a local output directory without links.")
    parent.mkdir(parents=True, exist_ok=True)
    target = parent / f"{release_id[:12]}-{uuid.uuid4().hex[:12]}"
    deadline = time.monotonic() + limits.seconds
    with tempfile.TemporaryDirectory(prefix=".unpack-", dir=parent) as temporary:
        root = Path(temporary) / "project"
        root.mkdir()
        extraction = extract_members(library, release, root, deadline)
        inventory = root / "decoded"
        inventory.mkdir()
        coverage = build_inventory(
            library, release, inventory, deadline, include_values=True, profile=profile
        )
        with (root / "members.json").open("x", encoding="utf-8") as stream:
            json.dump(
                {
                    "schema": "android-apk-mcp/portable-1",
                    "release_id": release_id,
                    "package": release["package"],
                    "parts": [
                        {"split": name or None, "sha256": part["sha256"]}
                        for name, part in sorted(release["parts"].items())
                    ],
                    **extraction,
                },
                stream,
                ensure_ascii=True,
                separators=(",", ":"),
            )
        calls = write_calls(root, inventory, deadline, profile=profile)
        views = {
            "smali": write_smali(root, extraction, deadline, profile=profile),
            "sources": write_sources(root, inventory, deadline, profile=profile),
            "classes": write_classes(root, inventory, deadline, profile=profile),
            "components": write_entrypoints(root, release, deadline),
            "source_evidence": write_source_evidence(root, extraction, deadline),
            "debug_names": write_debug_names(root, extraction, deadline, profile=profile),
            "symbols": write_symbols(root, extraction, deadline, profile=profile),
            "audit": write_audit(root, extraction, deadline, profile=profile),
            "resources": write_resources(root, inventory, extraction, deadline),
            "flutter": write_flutter(root, extraction, deadline),
        }
        if mapping_path is not None:
            views["names"] = write_names(root, inventory, mapping_path, deadline, profile=profile)
        if include_java:
            _deadline(deadline)
            # JADX has its own process and output budgets. Keep time for the built-in browser.
            started = time.monotonic()
            views["java"] = write_java(root, extraction)
            deadline += time.monotonic() - started
        summary = {
            "tool_version": __version__,
            "profile": profile,
            "release_id": release_id,
            "package": release["package"],
            "member_count": extraction["member_count"],
            "extracted_bytes": extraction["bytes"],
            **calls,
            **views,
            "method_status_counts": coverage["method_status_counts"],
            "dex_definitions": coverage["dex_definitions"],
            "coverage": "decoded/coverage.json",
        }
        (root / "project.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        write_browser(
            root,
            release["package"],
            extraction,
            inventory,
            deadline,
            profile=profile,
            summary=summary,
        )
        _deadline(deadline)
        _publish_directory(root, target)
    return {**summary, "directory": str(target), "entrypoint": str(target / "index.html")}
