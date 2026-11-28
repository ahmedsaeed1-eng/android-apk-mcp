from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import BinaryIO

from ._paths import checkout_root

JADX_RELEASE = "https://github.com/skylot/jadx/releases"
MAX_DEX_FILES = 96
MAX_OUTPUT_BYTES = 768 * 1024 * 1024
MAX_OUTPUT_FILES = 120_000
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_INDEX_PATH_BYTES = 12 * 1024 * 1024
TOTAL_TIMEOUT_SECONDS = 600
DEX_TIMEOUT_SECONDS = 240
FALLBACK_TIMEOUT_SECONDS = 90
VERSION_TIMEOUT_SECONDS = 15
MAX_CLASS_NAME_SAMPLE = 256
MAX_DESCRIPTOR_BYTES = 512


def _engine_paths() -> tuple[Path, Path]:
    configured = os.environ.get("MCP_JADX_JAR")
    root = checkout_root()
    jar = Path(configured).expanduser() if configured else None
    if jar is None and root is not None:
        jar = root / ".tools" / "jadx" / "jadx.jar"
    if jar is None or not jar.is_absolute() or jar.suffix.lower() != ".jar" or not jar.is_file():
        raise ValueError(
            "Set MCP_JADX_JAR to an absolute JADX fat JAR or install .tools/jadx/jadx.jar."
        )
    executable = os.environ.get("MCP_JAVA_EXECUTABLE") or shutil.which("java")
    if not executable:
        raise ValueError("Install Java 11 or newer and put java on PATH.")
    java = Path(executable).expanduser()
    expected = "java.exe" if os.name == "nt" else "java"
    if not java.is_absolute() or java.name.lower() != expected or not java.is_file():
        raise ValueError(f"Set MCP_JAVA_EXECUTABLE to an absolute path to {expected}.")
    return java.resolve(), jar.resolve()


def _engine_environment(work: Path) -> dict[str, str]:
    blocked = {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"}
    env = {
        name: value
        for name, value in os.environ.items()
        if name.upper() not in blocked and not name.upper().startswith("JADX_")
    }
    for key, name in {
        "JADX_CONFIG_DIR": "config",
        "JADX_CACHE_DIR": "cache",
        "JADX_TMP_DIR": "tmp",
    }.items():
        folder = work / name
        folder.mkdir(exist_ok=True)
        env[key] = str(folder)
    return env


def _java_command(java: Path, jar: Path, work: Path) -> list[str]:
    return [
        str(java),
        "-Xms32m",
        "-Xmx1536m",
        "-Dfile.encoding=UTF-8",
        "-Duser.language=en",
        "-Duser.country=US",
        f"-Djava.io.tmpdir={work / 'tmp'}",
        "-cp",
        str(jar),
        "jadx.cli.JadxCLI",
    ]


def _engine_version(java: Path, jar: Path, work: Path) -> str:
    env = _engine_environment(work)
    result = subprocess.run(
        [*_java_command(java, jar, work), "--version"],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=VERSION_TIMEOUT_SECONDS,
        check=False,
    )
    version = result.stdout.decode("utf-8", errors="replace").strip()
    if (
        result.returncode != 0
        or re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.-]{1,48})?", version) is None
    ):
        raise ValueError(
            "JADX did not return a supported version. Check the CLI JAR and Java installation."
        )
    return version


def dex_engine_status() -> dict:
    """Check the local JADX setup without processing any APK or DEX."""
    try:
        java, jar = _engine_paths()
        with tempfile.TemporaryDirectory(prefix="mcp-jadx-") as folder:
            version = _engine_version(java, jar, Path(folder))
    except (OSError, subprocess.TimeoutExpired):
        return {
            "engine": "jadx",
            "status": "unavailable",
            "reason": "Could not start the local JADX CLI.",
        }
    except ValueError as exc:
        return {"engine": "jadx", "status": "unavailable", "reason": str(exc)}
    return {"engine": "jadx", "status": "available", "version": version}


def _class_name_summary(stream: BinaryIO, header: bytes, order: str) -> dict:
    summary = {"classes_sampled": 0, "short_class_names": 0}
    file_size, header_size = struct.unpack_from(order + "2I", header, 32)
    strings, string_offset, types, type_offset = struct.unpack_from(order + "4I", header, 56)
    classes, class_offset, data_size, data_offset = struct.unpack_from(order + "4I", header, 96)
    tables = ((strings, string_offset, 4), (types, type_offset, 4), (classes, class_offset, 32))
    if (
        header_size != len(header)
        or file_size > stream.seek(0, os.SEEK_END)
        or not header_size <= data_offset < data_offset + data_size <= file_size
        or any(
            not count
            or offset % 4
            or not header_size <= offset < offset + count * width <= file_size
            for count, offset, width in tables
        )
    ):
        return summary

    word = struct.Struct(order + "I")
    seen_types = set()
    samples = min(classes, MAX_CLASS_NAME_SAMPLE)
    for item in range(samples):
        # Spread the sample across the class table instead of taking only its first package.
        stream.seek(class_offset + 32 * (item * classes // samples))
        type_index = word.unpack(stream.read(word.size))[0]
        if type_index >= types or type_index in seen_types:
            continue
        seen_types.add(type_index)
        stream.seek(type_offset + word.size * type_index)
        string_index = word.unpack(stream.read(word.size))[0]
        if string_index >= strings:
            continue
        stream.seek(string_offset + word.size * string_index)
        descriptor_offset = word.unpack(stream.read(word.size))[0]
        if not data_offset <= descriptor_offset < data_offset + data_size:
            continue
        stream.seek(descriptor_offset)
        data = stream.read(
            min(MAX_DESCRIPTOR_BYTES + 6, data_offset + data_size - descriptor_offset)
        )
        # Skip the ULEB128 string length before the NUL-terminated modified UTF-8 bytes.
        prefix = next((index + 1 for index, byte in enumerate(data[:5]) if byte < 128), None)
        if prefix is None:
            continue
        descriptor, terminator, _ = data[prefix:].partition(b"\x00")
        if not terminator or not descriptor.startswith(b"L") or not descriptor.endswith(b";"):
            continue
        name = descriptor[1:-1].rsplit(b"/", 1)[-1]
        if not name:
            continue
        summary["classes_sampled"] += 1
        if name != b"R" and re.fullmatch(rb"[A-Za-z]{1,2}", name):
            summary["short_class_names"] += 1
    if (
        summary["classes_sampled"] >= 20
        and summary["short_class_names"] * 10 >= summary["classes_sampled"] * 7
    ):
        summary["evidence_hint"] = "likely_short_names"
    return summary


def _dex_header(source: Path) -> dict:
    with source.open("rb") as stream:
        header = stream.read(112)
        if len(header) != 112 or re.fullmatch(rb"dex\n[0-9]{3}\x00", header[:8]) is None:
            raise ValueError("Expected a standard Android DEX header.")
        version = header[4:7].decode("ascii")
        endian = header[40:44]
        if endian not in (b"\x78\x56\x34\x12", b"\x12\x34\x56\x78"):
            raise ValueError("DEX endianness marker is invalid.")
        # Version 041 can contain multiple logical files. Its first header alone
        # does not describe all classes in the physical input.
        if version >= "041":
            return {"dex_version": version, "declared_classes": None}
        order = "<" if endian[0] == 0x78 else ">"
        classes = struct.unpack_from(order + "I", header, 96)[0]
        try:
            summary = _class_name_summary(stream, header, order)
        except struct.error:
            summary = {"classes_sampled": 0, "short_class_names": 0}
        return {"dex_version": version, "declared_classes": classes, "class_name_summary": summary}


def _inspect_output(
    directory: Path,
    byte_budget: int,
    file_budget: int,
    *,
    make_index: bool,
) -> tuple[list[dict], int]:
    """Collect local output metadata with path and resource limits."""
    files = []
    size = 0
    count = 0
    path_bytes = 0
    for path in directory.rglob("*"):
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ValueError("unexpected_output_link")
        if path.is_dir():
            continue
        if not path.is_file() or not path.resolve().is_relative_to(directory):
            raise ValueError("unexpected_output_path")
        length = path.stat().st_size
        size += length
        count += 1
        if count > file_budget or size > byte_budget:
            raise ValueError("output_budget_exceeded")
        if make_index:
            relative = path.relative_to(directory).as_posix()
            path_bytes += len(relative.encode("utf-8"))
            if path_bytes > MAX_INDEX_PATH_BYTES:
                raise ValueError("index_budget_exceeded")
            files.append({"path": relative, "bytes": length})
    return sorted(files, key=lambda item: item["path"]), size


def _run_jadx(
    java: Path,
    jar: Path,
    source: Path,
    target: Path,
    work: Path,
    timeout: float,
    byte_budget: int,
    file_budget: int,
    *,
    fallback: bool = False,
    resource_only: bool = False,
) -> tuple[int | None, str | None]:
    env = _engine_environment(work)
    command = [
        *_java_command(java, jar, work),
        "--no-src" if resource_only else "--no-res",
        "--threads-count",
        "2",
        "--log-level",
        "warn",
        "--output-dir",
        str(target),
    ]
    if fallback:
        command.extend(("--decompilation-mode", "fallback"))
    command.append(str(source))
    log = target / "jadx.log"
    with log.open("wb") as logging:
        process = subprocess.Popen(
            command,
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=logging,
            stderr=subprocess.STDOUT,
        )
        started = time.monotonic()
        issue = None
        try:
            while process.poll() is None:
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    issue = "time_budget_exceeded"
                    break
                if log.stat().st_size > MAX_LOG_BYTES:
                    issue = "log_budget_exceeded"
                    break
                try:
                    process.wait(timeout=min(1.0, remaining))
                except subprocess.TimeoutExpired:
                    try:
                        _inspect_output(target, byte_budget, file_budget, make_index=False)
                    except ValueError as exc:
                        issue = str(exc)
                        break
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
    if log.stat().st_size > MAX_LOG_BYTES:
        with log.open("r+b") as logging:
            logging.truncate(MAX_LOG_BYTES)
        issue = issue or "log_budget_exceeded"
    return process.returncode, issue


def _collect_output(
    target: Path,
    output: Path,
    input_name: str,
    byte_budget: int,
    file_budget: int,
    *,
    fallback: bool,
) -> tuple[list[str], int, int, int]:
    # Reserve an entry for the index itself.
    files, size = _inspect_output(target, byte_budget, file_budget - 1, make_index=True)
    index_file = target / "output-index.json"
    with index_file.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(
            {"input": input_name, "mode": "low_level" if fallback else "java", "files": files},
            stream,
            ensure_ascii=False,
            indent=2,
        )
        stream.write("\n")
    size += index_file.stat().st_size
    if size > byte_budget:
        raise ValueError("aggregate_budget_exceeded")
    count = sum(item["path"].endswith(".java") for item in files)
    artifacts = [
        index_file.relative_to(output).as_posix(),
        (target / "jadx.log").relative_to(output).as_posix(),
    ]
    if count:
        artifacts.append((target / "sources").relative_to(output).as_posix())
    return artifacts, count, size, len(files) + 1


def _recover_low_level(
    java: Path,
    jar: Path,
    source: Path,
    target: Path,
    work: Path,
    output: Path,
    input_name: str,
    timeout: float,
    byte_budget: int,
    file_budget: int,
) -> tuple[dict, int, int]:
    result = {"status": "skipped", "source_files": 0, "artifacts": []}
    if timeout <= 0 or byte_budget <= 0 or file_budget <= 1:
        result["issue"] = "aggregate_budget_exceeded"
        return result, 0, 0
    target.mkdir()
    try:
        exit_code, issue = _run_jadx(
            java,
            jar,
            source,
            target,
            work,
            timeout,
            byte_budget,
            file_budget - 1,
            fallback=True,
        )
        artifacts, count, used_bytes, used_files = _collect_output(
            target,
            output,
            input_name,
            byte_budget,
            file_budget,
            fallback=True,
        )
    except (OSError, ValueError) as exc:
        result.update(
            status="failed",
            issue=str(exc) if isinstance(exc, ValueError) else "engine_execution_error",
        )
        shutil.rmtree(target)
        return result, 0, 0
    if not issue and exit_code != 0:
        issue = "decompiler_errors"
    if not issue and not count:
        issue = "no_low_level_output"
    status = ("partial" if count else "failed") if issue else "complete"
    result.update(status=status, exit_code=exit_code, source_files=count, artifacts=artifacts)
    if issue:
        result["issue"] = issue
    return result, used_bytes, used_files


def analyze_dex(dex_files: list[Path], output_dir: Path) -> dict:
    """Decompile staged Android DEX using offline JADX and return output metadata."""
    summary = {
        "engine": "jadx",
        "status": "not_applicable",
        "inputs": [],
        "inputs_total": len(dex_files),
        "source_files": 0,
        "fallback_source_files": 0,
        "artifacts": [],
    }
    if not dex_files:
        return summary
    if len(dex_files) > MAX_DEX_FILES:
        summary.update(
            status="failed",
            issue="input_count_budget_exceeded",
            inputs=[{"input": path.name, "status": "skipped"} for path in dex_files],
        )
        return summary

    output = output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=".jadx-", dir=output) as folder:
        work = Path(folder)
        try:
            java, jar = _engine_paths()
            summary["version"] = _engine_version(java, jar, work)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            reason = (
                str(exc) if isinstance(exc, ValueError) else "Could not start the local JADX CLI."
            )
            summary.update(
                status="unavailable",
                reason=reason,
                inputs=[{"input": path.name, "status": "skipped"} for path in dex_files],
            )
            return summary

        total_bytes = 0
        total_files = 0
        for index, staged in enumerate(dex_files, 1):
            result = {"input": staged.name, "status": "failed", "source_files": 0, "artifacts": []}
            summary["inputs"].append(result)
            deadline = min(started + TOTAL_TIMEOUT_SECONDS, time.monotonic() + DEX_TIMEOUT_SECONDS)
            remaining = deadline - time.monotonic()
            byte_budget = MAX_OUTPUT_BYTES - total_bytes
            file_budget = MAX_OUTPUT_FILES - total_files
            if remaining <= 0 or byte_budget <= 0 or file_budget <= 1:
                result.update(status="skipped", issue="aggregate_budget_exceeded")
                continue
            try:
                if staged.is_symlink() or staged.suffix.lower() != ".dex" or not staged.is_file():
                    raise ValueError("Expected a staged local .dex file.")
                source = staged.resolve(strict=True)
                result.update(_dex_header(source), bytes=source.stat().st_size)
            except (ValueError, OSError):
                result["issue"] = "invalid_dex_input"
                continue

            target = output / f"dex-{index:03d}"
            target.mkdir()
            try:
                exit_code, issue = _run_jadx(
                    java,
                    jar,
                    source,
                    target,
                    work,
                    remaining,
                    byte_budget,
                    file_budget - 1,
                )
                artifacts, count, used_bytes, used_files = _collect_output(
                    target,
                    output,
                    staged.name,
                    byte_budget,
                    file_budget,
                    fallback=False,
                )
            except (OSError, ValueError) as exc:
                issue = str(exc) if isinstance(exc, ValueError) else "engine_execution_error"
                result["issue"] = issue
                shutil.rmtree(target)
                continue

            total_bytes += used_bytes
            total_files += used_files
            if not issue and exit_code != 0:
                issue = "decompiler_errors"
            if not issue and not count and result["declared_classes"] != 0:
                issue = "no_java_output"
            result.update(
                status=("partial" if count else "failed") if issue else "complete",
                exit_code=exit_code,
                source_files=count,
                artifacts=artifacts,
            )
            if issue:
                result["issue"] = issue
            if issue == "decompiler_errors":
                recovered, extra_bytes, extra_files = _recover_low_level(
                    java,
                    jar,
                    source,
                    target / "fallback",
                    work,
                    output,
                    staged.name,
                    min(deadline - time.monotonic(), FALLBACK_TIMEOUT_SECONDS),
                    MAX_OUTPUT_BYTES - total_bytes,
                    MAX_OUTPUT_FILES - total_files,
                )
                result["fallback"] = recovered
                total_bytes += extra_bytes
                total_files += extra_files
                summary["fallback_source_files"] += recovered["source_files"]
                artifacts.extend(recovered["artifacts"])
                if recovered["source_files"]:
                    result["status"] = "partial"
            summary["source_files"] += count
            summary["artifacts"].extend(artifacts)

    states = {item["status"] for item in summary["inputs"]}
    summary["status"] = (
        "complete"
        if states == {"complete"}
        else (
            "partial"
            if "complete" in states or summary["source_files"] or summary["fallback_source_files"]
            else "failed"
        )
    )
    return summary
