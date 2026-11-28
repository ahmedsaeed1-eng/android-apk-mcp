"""Decode Android resource tables and XML from local, verified APK parts."""

from __future__ import annotations

import json
import lzma
import shutil
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .android_manifest import MAX_MANIFEST_BYTES, inspect_manifest
from .apk_library import BUFFER, _check_zip_directory
from .dex_analysis import _engine_paths, _engine_version, _inspect_output, _run_jadx

MAX_PART_BYTES = 128 * 1024**2
MAX_INPUT_BYTES = 384 * 1024**2
MAX_INPUT_FILES = 24_000
MAX_OUTPUT_BYTES = 256 * 1024**2
MAX_OUTPUT_FILES = 28_000
PART_TIMEOUT_SECONDS = 60
TOTAL_TIMEOUT_SECONDS = 240


def _stage_resources(source: Path, staged: Path, byte_limit: int) -> tuple[int, int, bool]:
    _check_zip_directory(source)
    with ZipFile(source) as archive:
        members = [
            item
            for item in archive.infolist()
            if not item.is_dir()
            and (
                item.filename in {"AndroidManifest.xml", "resources.arsc"}
                or item.filename.startswith("res/")
            )
        ]
        names = {item.filename for item in members}
        size = sum(item.file_size for item in members)
        if len(members) > MAX_INPUT_FILES or size > byte_limit:
            raise ValueError("resource_input_budget_exceeded")
        if "AndroidManifest.xml" not in names:
            raise ValueError("missing_android_manifest")
        if len(members) != len(names):
            raise ValueError("duplicate_resource_member")
        with ZipFile(staged, "x") as subset:
            for item in members:
                name = item.filename
                if (
                    "\\" in name
                    or ":" in name
                    or any(ord(char) < 32 or ord(char) == 127 for char in name)
                    or any(part in {"", ".", ".."} for part in name.split("/"))
                ):
                    raise ValueError("invalid_resource_member")
                with archive.open(item) as reader, subset.open(name, "w") as writer:
                    shutil.copyfileobj(reader, writer, BUFFER)
    return len(members), size, "resources.arsc" in names


def _decode_part(
    source: Path,
    split: str | None,
    target: Path,
    work: Path,
    java: Path,
    jar: Path,
    deadline: float,
    byte_limit: int,
    file_limit: int,
) -> tuple[dict, int, int]:
    target.mkdir()
    exit_code, issue = _run_jadx(
        java,
        jar,
        source,
        target,
        work,
        deadline - time.monotonic(),
        byte_limit,
        file_limit - 1,
        resource_only=True,
    )
    files, size = _inspect_output(target, byte_limit, file_limit - 1, make_index=True)
    manifest = False
    if any(item["path"] == "resources/AndroidManifest.xml" and item["bytes"] for item in files):
        with (target / "resources" / "AndroidManifest.xml").open("rb") as stream:
            payload = stream.read(MAX_MANIFEST_BYTES + 1)
        try:
            manifest = inspect_manifest(payload)["format"] == "xml"
        except ValueError:
            pass
    resources = [item for item in files if item["path"].startswith("resources/res/")]
    resource_table = any(
        item["path"] == "resources/res/values/public.xml" and item["bytes"] for item in resources
    )
    index = target / "output-index.json"
    with index.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({"split": split, "files": files}, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    size += index.stat().st_size
    if size > byte_limit:
        raise ValueError("resource_output_budget_exceeded")
    if not issue and exit_code != 0:
        issue = "resource_decoder_errors"
    if not issue and not manifest:
        issue = "no_decoded_manifest"
    coverage = {
        "exit_code": exit_code,
        "manifest_decoded": manifest,
        "resource_table_decoded": resource_table,
        "resource_output_files": len(resources),
        "resource_xml_files": sum(item["path"].endswith(".xml") for item in resources),
    }
    if issue:
        coverage["issue"] = issue
    return coverage, size, len(files) + 1


def analyze_resources(apks: list[tuple[str, Path]], output_dir: Path) -> dict:
    """Decode one resource-bearing APK at a time, retaining independent split results."""
    parts: list[dict] = []
    report = {"engine": "jadx", "status": "not_applicable", "parts": parts}
    if not apks:
        return report
    output = output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    used_input = used_bytes = used_files = 0
    with tempfile.TemporaryDirectory(dir=output, prefix=".resources-") as scratch:
        work = Path(scratch).resolve()
        try:
            java, jar = _engine_paths()
            report["version"] = _engine_version(java, jar, work)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            report["status"] = "unavailable"
            parts.extend(
                {
                    "split": split or None,
                    "status": "skipped",
                    "issue": "jadx_unavailable",
                    "artifacts": [],
                }
                for split, _ in apks
            )
            return report

        for ordinal, (split, source) in enumerate(apks, start=1):
            part = {"split": split or None, "status": "failed", "artifacts": []}
            parts.append(part)
            input_budget = min(MAX_PART_BYTES, MAX_INPUT_BYTES - used_input)
            byte_budget = MAX_OUTPUT_BYTES - used_bytes
            file_budget = MAX_OUTPUT_FILES - used_files
            cutoff = min(deadline, time.monotonic() + PART_TIMEOUT_SECONDS)
            if min(input_budget, byte_budget, file_budget - 1, cutoff - time.monotonic()) <= 0:
                part.update(status="skipped", issue="aggregate_resource_budget_exceeded")
                continue
            try:
                with tempfile.TemporaryDirectory(dir=work, prefix="part-") as directory:
                    folder = Path(directory)
                    staged = folder / "resource.apk"
                    count, input_size, has_table = _stage_resources(source, staged, input_budget)
                    used_input += input_size
                    part.update(
                        resource_inputs=count,
                        resource_input_bytes=input_size,
                        resource_table_present=has_table,
                    )
                    if time.monotonic() >= cutoff:
                        part.update(status="skipped", issue="resource_staging_time_budget_exceeded")
                        continue
                    decoded = folder / "decoded"
                    coverage, size, files = _decode_part(
                        staged,
                        split or None,
                        decoded,
                        work,
                        java,
                        jar,
                        cutoff,
                        byte_budget,
                        file_budget,
                    )
                    if has_table and not coverage["resource_table_decoded"]:
                        coverage.setdefault("issue", "no_decoded_resource_table")
                    if count > 1 + has_table and not coverage["resource_output_files"]:
                        coverage.setdefault("issue", "no_resource_files")
                    part.update(coverage)
                    useful = part["manifest_decoded"] or part["resource_output_files"] > 0
                    label = f"part-{ordinal:03d}"
                    decoded.rename(output / label)
                    used_bytes += size
                    used_files += files
                    part["artifacts"] = [f"{label}/output-index.json", f"{label}/jadx.log"]
                    if useful:
                        part["artifacts"].append(f"{label}/resources")
                        part["status"] = "partial" if part.get("issue") else "complete"
            except (
                ValueError,
                BadZipFile,
                zlib.error,
                lzma.LZMAError,
                EOFError,
                NotImplementedError,
                RuntimeError,
            ) as error:
                part["issue"] = (
                    str(error) if isinstance(error, ValueError) else "damaged_resource_archive"
                )
            except OSError:
                part["issue"] = "resource_decoder_io_error"

    statuses = {part["status"] for part in parts}
    if statuses == {"complete"}:
        report["status"] = "complete"
    elif statuses & {"complete", "partial"}:
        report["status"] = "partial"
    else:
        report["status"] = "failed"
    return report
