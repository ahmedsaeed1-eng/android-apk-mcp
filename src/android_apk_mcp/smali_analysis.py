"""Disassemble selected local APK parts with a verified, optional Apktool JAR."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from .dex_analysis import _inspect_output

APKTOOL_VERSION = "3.0.3"
APKTOOL_SHA256 = "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423"
APKTOOL_BYTES = 15_478_013
APKTOOL_RELEASE = "https://github.com/iBotPeaches/Apktool/releases/tag/v3.0.3"
MAX_PARTS = 96
MAX_APK_BYTES = 512 * 1024**2
MAX_DEX_FILES = 96
MAX_DEX_BYTES = 256 * 1024**2
MAX_OUTPUT_BYTES = 512 * 1024**2
MAX_OUTPUT_FILES = 100_000
MAX_LOG_BYTES = 4 * 1024**2
TOTAL_TIMEOUT_SECONDS = 300
PART_TIMEOUT_SECONDS = 120
VERSION_TIMEOUT_SECONDS = 15
CHUNK = 1024**2
ROOT_DEX = re.compile(r"classes(?:[0-9]+)?\.dex")
SMALI_FOLDER = re.compile(r"smali(?:_classes[0-9]+)?")


def _engine() -> tuple[Path, Path]:
    configured = os.environ.get("MCP_APKTOOL_JAR")
    jar = Path(configured).expanduser() if configured else None
    if jar is None or not jar.is_absolute() or jar.suffix.lower() != ".jar" or not jar.is_file():
        raise ValueError(
            f"Set MCP_APKTOOL_JAR to the absolute path of official Apktool {APKTOOL_VERSION}."
        )
    if jar.stat().st_size != APKTOOL_BYTES:
        raise ValueError("Apktool JAR size does not match the verified release.")
    with jar.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != APKTOOL_SHA256:
            raise ValueError("Apktool JAR checksum does not match the verified release.")
    executable = os.environ.get("MCP_JAVA_EXECUTABLE") or shutil.which("java")
    if not executable:
        raise ValueError("Install Java 8 or later and put java on PATH.")
    java = Path(executable).expanduser()
    expected = "java.exe" if os.name == "nt" else "java"
    if not java.is_absolute() or java.name.lower() != expected or not java.is_file():
        raise ValueError(f"Set MCP_JAVA_EXECUTABLE to an absolute path to {expected}.")
    return java.resolve(), jar.resolve()


def _invocation(java: Path, jar: Path, work: Path) -> tuple[list[str], dict[str, str]]:
    blocked = {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"}
    env = {key: value for key, value in os.environ.items() if key.upper() not in blocked}
    scratch = work / "tmp"
    scratch.mkdir(exist_ok=True)
    return [
        str(java),
        "-Xms16m",
        "-Xmx1024m",
        "-Dfile.encoding=UTF-8",
        f"-Djava.io.tmpdir={scratch}",
        f"-Duser.home={work}",
        "-jar",
        str(jar),
    ], env


def _probe(java: Path, jar: Path, work: Path) -> None:
    command, env = _invocation(java, jar, work)
    result = subprocess.run(
        [*command, "--version"],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=VERSION_TIMEOUT_SECONDS,
        check=False,
    )
    if result.returncode or result.stdout.strip() != APKTOOL_VERSION.encode("ascii"):
        raise ValueError("Apktool version check failed. Verify the configured Java installation.")


def smali_engine_status() -> dict:
    """Check the locally configured Apktool without processing an APK."""
    try:
        java, jar = _engine()
        with tempfile.TemporaryDirectory(prefix="mcp-apktool-") as folder:
            _probe(java, jar, Path(folder))
    except ValueError as error:
        return {"engine": "apktool", "status": "unavailable", "reason": str(error)}
    except (OSError, subprocess.TimeoutExpired):
        return {"engine": "apktool", "status": "unavailable", "reason": "Could not start Apktool."}
    return {"engine": "apktool", "status": "available", "version": APKTOOL_VERSION}


def _stage_dex(source: Path, destination: Path, deadline: float) -> list[str]:
    if source.is_symlink() or not source.is_file() or source.suffix.lower() != ".apk":
        raise ValueError("Expected a staged regular APK file.")
    if source.stat().st_size > MAX_APK_BYTES:
        raise ValueError("APK exceeds the Smali input size limit.")
    with ZipFile(source) as archive:
        entries = [entry for entry in archive.infolist() if ROOT_DEX.fullmatch(entry.filename)]
        names = [entry.filename for entry in entries]
        if len(set(names)) != len(names):
            raise ValueError("APK repeats a root DEX filename.")
        if (
            len(entries) > MAX_DEX_FILES
            or sum(entry.file_size for entry in entries) > MAX_DEX_BYTES
        ):
            raise ValueError("APK exceeds the Smali DEX input limit.")
        if not entries:
            return []
        # Keep the exact DEX bytes. Apktool needs no application, resource or
        # signing metadata for this disassembly, so its input ZIP contains only DEX.
        with ZipFile(destination, "x", compression=ZIP_STORED) as staged:
            for entry in entries:
                if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
                    raise ValueError("Unsupported APK DEX compression method.")
                with archive.open(entry) as reader, staged.open(entry.filename, "w") as writer:
                    size = 0
                    while block := reader.read(CHUNK):
                        if time.monotonic() >= deadline:
                            raise ValueError("Smali input staging time limit reached.")
                        size += len(block)
                        if size > entry.file_size:
                            raise ValueError("Staged DEX length does not match the APK.")
                        writer.write(block)
                    if size != entry.file_size:
                        raise ValueError("Staged DEX length does not match the APK.")
    return names


def _decode(
    java: Path,
    jar: Path,
    staged: Path,
    work: Path,
    deadline: float,
    bytes_left: int,
    files_left: int,
) -> tuple[Path, int]:
    work.mkdir()
    output = work / "decoded"
    command, env = _invocation(java, jar, work)
    log = work / "apktool.log"
    with (
        log.open("wb") as stream,
        subprocess.Popen(
            [
                *command,
                "d",
                "--no-res",
                "--no-assets",
                "--jobs",
                "2",
                "--frame-path",
                str(work / "framework"),
                "--output",
                str(output),
                str(staged),
            ],
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=subprocess.STDOUT,
        ) as process,
    ):
        try:
            while process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("smali_time_limit")
                try:
                    process.wait(timeout=min(1.0, remaining))
                except subprocess.TimeoutExpired:
                    if log.stat().st_size > MAX_LOG_BYTES:
                        raise ValueError("smali_log_limit") from None
                    _inspect_output(work, bytes_left, files_left, make_index=False)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
    if log.stat().st_size > MAX_LOG_BYTES:
        raise ValueError("smali_log_limit")
    _inspect_output(work, bytes_left, files_left, make_index=False)
    return output, process.returncode


def _publish(
    decoded: Path, temporary: Path, target: Path, bytes_left: int, files_left: int
) -> tuple[int, int]:
    files, _ = _inspect_output(decoded, bytes_left, files_left, make_index=True)
    selected = []
    size = 0
    for item in files:
        relative = Path(item["path"])
        if (
            len(relative.parts) >= 2
            and SMALI_FOLDER.fullmatch(relative.parts[0])
            and relative.suffix == ".smali"
        ):
            selected.append(relative)
            size += item["bytes"]
    if not selected:
        return 0, 0
    ready = temporary / "publish"
    ready.mkdir()
    for relative in selected:
        destination = ready / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        (decoded / relative).rename(destination)
    if target.exists() or target.is_symlink():
        raise ValueError("Smali output location already exists.")
    ready.rename(target)
    return len(selected), size


def analyze_smali(apks: list[tuple[str, Path]], output_dir: Path) -> dict:
    """Disassemble root DEX from manually selected local base and split APKs."""
    parts = [
        {"split": split or None, "status": "skipped", "dex_files": [], "smali_files": 0}
        for split, _path in apks
    ]
    report = {
        "engine": "apktool",
        "status": "not_applicable",
        "parts": parts,
        "smali_files": 0,
        "artifacts": [],
    }
    if not apks:
        return report
    if len(apks) > MAX_PARTS:
        return {**report, "status": "failed", "reason": "smali_input_count_limit"}

    output = output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    with tempfile.TemporaryDirectory(prefix=".apktool-", dir=output) as folder:
        root = Path(folder)
        try:
            java, jar = _engine()
            _probe(java, jar, root)
        except ValueError as error:
            return {**report, "status": "unavailable", "reason": str(error)}
        except (OSError, subprocess.TimeoutExpired):
            return {**report, "status": "unavailable", "reason": "Could not start Apktool."}
        report["version"] = APKTOOL_VERSION

        used_bytes = 0
        for index, ((_split, source), part) in enumerate(zip(apks, parts, strict=True), 1):
            bytes_left = MAX_OUTPUT_BYTES - used_bytes
            files_left = MAX_OUTPUT_FILES - report["smali_files"]
            part_deadline = min(deadline, time.monotonic() + PART_TIMEOUT_SECONDS)
            if time.monotonic() >= part_deadline or bytes_left <= 0 or files_left <= 0:
                part["diagnostic"] = "smali_analysis_budget_exceeded"
                continue
            try:
                with tempfile.TemporaryDirectory(prefix="part-", dir=root) as staging:
                    temporary = Path(staging)
                    staged = temporary / "input.apk"
                    names = _stage_dex(source, staged, part_deadline)
                    part["dex_files"] = names
                    if not names:
                        part["status"] = "not_applicable"
                        continue
                    decoded, exit_code = _decode(
                        java, jar, staged, temporary / "work", part_deadline, bytes_left, files_left
                    )
                    label = f"part-{index:03d}"
                    count, size = _publish(
                        decoded, temporary, output / label, bytes_left, files_left
                    )
            except ValueError as error:
                part.update(status="failed", diagnostic=str(error))
                continue
            except (BadZipFile, RuntimeError, OSError):
                part.update(status="failed", diagnostic="smali_input_or_output_unavailable")
                continue
            if not count:
                part.update(status="failed", diagnostic="no_smali_output", exit_code=exit_code)
                continue
            part.update(
                status="partial" if exit_code else "complete",
                artifact=label,
                smali_files=count,
                exit_code=exit_code,
            )
            if exit_code:
                part["diagnostic"] = "apktool_decode_failed"
            used_bytes += size
            report["smali_files"] += count
            report["artifacts"].append(label)

    states = {part["status"] for part in parts}
    if states == {"not_applicable"}:
        report["status"] = "not_applicable"
    elif states <= {"complete", "not_applicable"}:
        report["status"] = "complete"
    else:
        report["status"] = "partial" if report["smali_files"] else "failed"
    return report
