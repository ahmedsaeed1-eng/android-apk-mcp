"""Decode Android resource tables and XML from local, verified APK parts."""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import shutil
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .android_manifest import MAX_MANIFEST_BYTES, decode_resource_xml, inspect_manifest
from .apk_library import BUFFER, _check_zip_directory
from .dex_analysis import _engine_paths, _engine_version, _inspect_output, _run_jadx

MAX_PART_BYTES = 128 * 1024**2
MAX_INPUT_BYTES = 384 * 1024**2
MAX_INPUT_FILES = 24_000
MAX_OUTPUT_BYTES = 256 * 1024**2
MAX_OUTPUT_FILES = 28_000
PART_TIMEOUT_SECONDS = 60
TOTAL_TIMEOUT_SECONDS = 240


def _stage_resources(
    source: Path, staged: Path, byte_limit: int
) -> tuple[int, int, bool, dict[str, tuple[int, str]]]:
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
        resources = {}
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
                    digest = hashlib.sha256()
                    while block := reader.read(BUFFER):
                        writer.write(block)
                        digest.update(block)
                if name.startswith("res/"):
                    resources[name] = (item.file_size, digest.hexdigest())
    return len(members), size, "resources.arsc" in names, resources


def _resource_file_coverage(
    target: Path, source_files: dict[str, tuple[int, str]], output_files: list[dict]
) -> tuple[dict, list[dict]]:
    assets = {name: data for name, data in source_files.items() if not name.endswith(".xml")}
    sizes = {size for size, _ in assets.values()}
    candidates: dict[tuple[int, str], list[str]] = {}
    output_names = {row["path"] for row in output_files if row["bytes"]}
    original_xml_paths = {f"resources/{name}" for name in source_files if name.endswith(".xml")}
    # Generated values XML from the table does not account for packaged XML.
    xml_output_candidates = {
        name
        for name in output_names
        if name.endswith(".xml")
        and (
            name in original_xml_paths
            or not name.startswith(("resources/res/values/", "resources/res/values-"))
        )
    }
    for item in output_files:
        name = item["path"]
        if item["bytes"] in sizes and not name.endswith(".xml"):
            with (target / name).open("rb") as stream:
                identity = item["bytes"], hashlib.file_digest(stream, "sha256").hexdigest()
            candidates.setdefault(identity, []).append(name)

    matches = []
    for name, (size, digest) in sorted(source_files.items()):
        direct = f"resources/{name}"
        output = None
        if name.endswith(".xml"):
            status = "same_path" if direct in output_names else "xml_mapping_unverified"
            output = direct if status == "same_path" else None
        else:
            seen = candidates.get((size, digest), [])
            output = direct if direct in seen else next(iter(seen), None)
            status = "byte_identical" if output is not None else "binary_missing_or_changed"
        matches.append(
            {"member": name, "bytes": size, "sha256": digest, "status": status, "output": output}
        )
    return {
        "xml_sources": len(source_files) - len(assets),
        "xml_same_path": sum(row["status"] == "same_path" for row in matches),
        "xml_output_candidates": len(xml_output_candidates),
        "binary_sources": len(assets),
        "binary_verified": sum(row["status"] == "byte_identical" for row in matches),
    }, matches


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
    source_files: dict[str, tuple[int, str]],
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
    file_coverage, source_index = _resource_file_coverage(target, source_files, resources)
    index = target / "output-index.json"
    with index.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(
            {"split": split, "files": files, "source_resources": source_index},
            stream,
            ensure_ascii=False,
            indent=2,
        )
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
        "resource_file_coverage": file_coverage,
    }
    if issue:
        coverage["issue"] = issue
    return coverage, size, len(files) + 1


def _fallback_xml(
    source: Path,
    target: Path,
    deadline: float,
    byte_limit: int,
    file_limit: int,
) -> tuple[dict, int, int]:
    """Decode original XML paths locally and retain a bounded compiled resource archive."""
    result = {
        "engine": "builtin_android_xml",
        "xml_sources": 0,
        "xml_decoded": 0,
        "unresolved_values": 0,
        "manifest_decoded": False,
        "artifacts": [],
    }
    if byte_limit <= 0 or file_limit <= 1 or time.monotonic() >= deadline:
        return result, 0, 0
    entries = []
    used_bytes = 0
    used_files = 0
    target.mkdir()
    with ZipFile(source) as archive:
        inputs = [
            item
            for item in archive.infolist()
            if item.filename == "AndroidManifest.xml"
            or (item.filename.startswith("res/") and item.filename.endswith(".xml"))
        ]
        result["xml_sources"] = len(inputs)
        for index, item in enumerate(inputs, start=1):
            if time.monotonic() >= deadline or used_files >= file_limit - 1:
                break
            entry = {"member": item.filename, "status": "unreadable"}
            entries.append(entry)
            if item.file_size > MAX_MANIFEST_BYTES:
                entry["status"] = "size_limit"
                continue
            try:
                with archive.open(item) as stream:
                    decoded, unresolved = decode_resource_xml(stream.read(MAX_MANIFEST_BYTES + 1))
                if item.filename == "AndroidManifest.xml":
                    inspect_manifest(decoded)
            except ValueError:
                continue
            if used_bytes + len(decoded) > byte_limit:
                entry["status"] = "size_limit"
                continue
            filename = f"xml-{index:05d}.xml"
            (target / filename).write_bytes(decoded)
            entry.update(status="decoded", output=filename, unresolved_values=unresolved)
            result["xml_decoded"] += 1
            result["unresolved_values"] += unresolved
            result["manifest_decoded"] |= item.filename == "AndroidManifest.xml"
            used_bytes += len(decoded)
            used_files += 1
    evidence = json.dumps({"xml": entries}, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    if used_bytes + len(evidence) > byte_limit:
        return (
            {
                **result,
                "xml_decoded": 0,
                "manifest_decoded": False,
                "issue": "resource_output_budget_exceeded",
            },
            0,
            0,
        )
    (target / "output-index.json").write_bytes(evidence)
    used_bytes += len(evidence)
    used_files += 1
    artifacts = ["output-index.json"]
    compiled = source.stat().st_size
    if (
        used_files < file_limit
        and used_bytes + compiled <= byte_limit
        and time.monotonic() < deadline
    ):
        shutil.copyfile(source, target / "compiled-resources.zip")
        used_bytes += compiled
        used_files += 1
        artifacts.append("compiled-resources.zip")
    result["artifacts"] = artifacts
    return result, used_bytes, used_files


def _publish_directory(source: Path, target: Path) -> None:
    for attempt in range(5):
        try:
            source.rename(target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 4:
                raise
            time.sleep(0.02)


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
        engine_available = False
        java = jar = None
        try:
            java, jar = _engine_paths()
            report["version"] = _engine_version(java, jar, work)
            engine_available = True
        except (OSError, ValueError, subprocess.TimeoutExpired):
            report["fallback_engine"] = "builtin_android_xml"

        for ordinal, (split, source) in enumerate(apks, start=1):
            part = {"split": split or None, "status": "failed", "artifacts": []}
            parts.append(part)
            if not engine_available and not source.is_file():
                part.update(status="skipped", issue="jadx_unavailable")
                continue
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
                    count, input_size, has_table, source_files = _stage_resources(
                        source, staged, input_budget
                    )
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
                    if engine_available:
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
                            source_files,
                        )
                    else:
                        decoded.mkdir()
                        file_coverage, _ = _resource_file_coverage(decoded, source_files, [])
                        coverage = {
                            "issue": "jadx_unavailable",
                            "manifest_decoded": False,
                            "resource_table_decoded": False,
                            "resource_output_files": 0,
                            "resource_xml_files": 0,
                            "resource_file_coverage": file_coverage,
                        }
                        size = files = 0
                    if has_table and not coverage["resource_table_decoded"]:
                        coverage.setdefault("issue", "no_decoded_resource_table")
                    if source_files and not coverage["resource_output_files"]:
                        coverage.setdefault("issue", "no_resource_files")
                    resource_file_coverage = coverage["resource_file_coverage"]
                    if (
                        resource_file_coverage["binary_verified"]
                        < resource_file_coverage["binary_sources"]
                    ):
                        coverage.setdefault("issue", "binary_resources_missing_or_changed")
                    if (
                        resource_file_coverage["xml_output_candidates"]
                        < resource_file_coverage["xml_sources"]
                    ):
                        coverage.setdefault("issue", "resource_xml_outputs_missing")
                    part.update(coverage)
                    useful = part["manifest_decoded"] or part["resource_output_files"] > 0
                    label = f"part-{ordinal:03d}"
                    if engine_available:
                        part["artifacts"] = [f"{label}/output-index.json", f"{label}/jadx.log"]
                    if useful:
                        part["artifacts"].append(f"{label}/resources")
                    if part.get("issue"):
                        fallback = folder / "fallback"
                        try:
                            recovery, extra_bytes, extra_files = _fallback_xml(
                                staged, fallback, deadline, byte_budget - size, file_budget - files
                            )
                            if recovery["artifacts"]:
                                _publish_directory(fallback, decoded / "fallback")
                        except OSError:
                            recovery = {
                                "engine": "builtin_android_xml",
                                "artifacts": [],
                                "issue": "fallback_io_error",
                            }
                        part["fallback"] = recovery
                        if recovery["artifacts"]:
                            recovery["artifacts"] = [
                                f"{label}/fallback/{name}" for name in recovery["artifacts"]
                            ]
                            part["artifacts"].append(f"{label}/fallback")
                            size += extra_bytes
                            files += extra_files
                            useful |= recovery["xml_decoded"] > 0
                    _publish_directory(decoded, output / label)
                    used_bytes += size
                    used_files += files
                    if useful:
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
    elif not engine_available:
        report["status"] = "unavailable"
    else:
        report["status"] = "failed"
    return report
