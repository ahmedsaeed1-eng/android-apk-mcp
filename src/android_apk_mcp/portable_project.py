from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from pathlib import Path

from .apk_library import ApkLibrary
from .portable_browser import write_browser
from .portable_calls import write_calls
from .portable_classes import write_classes
from .portable_entrypoints import write_entrypoints
from .portable_extract import extract_members
from .portable_flutter import write_flutter
from .portable_resources import write_resources
from .portable_smali import write_smali
from .portable_sources import write_sources
from .project_decompile import TIME_LIMIT, _deadline, _linked, build_inventory
from .resource_analysis import _publish_directory


def export_project(library: ApkLibrary, release_id: str, *, out: Path | None = None) -> dict:
    """Publish a fresh, independently movable snapshot using only the built-in readers."""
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
    deadline = time.monotonic() + TIME_LIMIT
    with tempfile.TemporaryDirectory(prefix=".unpack-", dir=parent) as temporary:
        root = Path(temporary) / "project"
        root.mkdir()
        extraction = extract_members(library, release, root, deadline)
        inventory = root / "decoded"
        inventory.mkdir()
        coverage = build_inventory(library, release, inventory, deadline, include_values=True)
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
        calls = write_calls(root, inventory, deadline)
        views = {
            "smali": write_smali(root, extraction, deadline),
            "sources": write_sources(root, inventory, deadline),
            "classes": write_classes(root, inventory, deadline),
            "components": write_entrypoints(root, release, deadline),
            "resources": write_resources(root, inventory, extraction, deadline),
            "flutter": write_flutter(root, extraction, deadline),
        }
        summary = {
            "release_id": release_id,
            "package": release["package"],
            "member_count": extraction["member_count"],
            "extracted_bytes": extraction["bytes"],
            **calls,
            **views,
            "method_status_counts": coverage["method_status_counts"],
            "coverage": "decoded/coverage.json",
        }
        (root / "project.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        write_browser(root, release["package"], extraction, inventory, deadline)
        _deadline(deadline)
        _publish_directory(root, target)
    return {**summary, "directory": str(target), "entrypoint": str(target / "index.html")}
