"""Read Android Flutter AOT code with the locally installed Jadart engine."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from ._paths import checkout_root, engine_root
from .managed_jadart import find_jadart

MAX_LIBRARY_BYTES = 256 * 1024**2
MAX_OUTPUT_BYTES = 256 * 1024**2
MAX_ENGINE_JSON_BYTES = 16 * 1024**2
MAX_OUTPUT_FILES = 20_000
MAX_VARIANTS = 12
TOTAL_TIMEOUT_SECONDS = 300
STRUCTURE_RECOVERY_SECONDS = 15
OPERATIONS = {
    "arm64-v8a": ("elf_arm64", "pseudo_dart", 3),
    "armeabi-v7a": ("elf_arm", "control_flow", 2),
    "x86_64": ("elf_x86_64", "class_structure", 0),
}
MACHINES = {(2, 183): "elf_arm64", (1, 40): "elf_arm", (2, 62): "elf_x86_64", (1, 3): "elf_x86"}
LIBRARY_PATH = re.compile(r"lib/([A-Za-z0-9_-]+)/lib(app|flutter)\.so")
VERIFICATION_LABEL = re.compile(r"[A-Za-z0-9_.: -]{1,100}")


class AnalysisError(ValueError):
    """The analyzer rejected an input or crossed a resource limit."""


def _engine_command() -> tuple[str, ...]:
    configured = os.environ.get("MCP_JADART_EXE")
    if configured:
        path = Path(configured)
        if (
            not path.is_absolute()
            or not path.is_file()
            or (os.name == "nt" and path.suffix.lower() != ".exe")
        ):
            raise AnalysisError(
                "MCP_JADART_EXE must be an absolute path to the local Jadart executable."
            )
        return (str(path.resolve()),)

    managed = find_jadart(engine_root())
    if managed:
        interpreter = managed.with_name("python.exe" if os.name == "nt" else "python")
        return (str(interpreter), "-I", "-m", "jadart")

    try:
        importlib.metadata.version("Jadart")
    except importlib.metadata.PackageNotFoundError:
        root = checkout_root()
        if root is not None:
            relative = Path("Scripts/python.exe") if os.name == "nt" else Path("bin/python")
            for venv in (root / ".venv", root / ".tools" / "jadart" / ".venv"):
                interpreter = venv / relative
                package = interpreter.with_name("jadart.exe" if os.name == "nt" else "jadart")
                if interpreter.is_file() and package.is_file():
                    return (str(interpreter), "-I", "-m", "jadart")
        raise AnalysisError(
            "Jadart is unavailable. Check MCP_JADART_EXE or run setup-engines."
        ) from None
    return (sys.executable, "-I", "-m", "jadart")


def _tree_usage(directory: Path) -> tuple[int, int]:
    size = count = 0
    for current, folders, files in os.walk(directory, followlinks=False):
        existing = Path(current)
        for name in folders + files:
            entry = existing / name
            if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                raise AnalysisError("Analyzer output contains a redirected path.")
        for name in files:
            size += (existing / name).stat().st_size
            count += 1
            if size > MAX_OUTPUT_BYTES or count > MAX_OUTPUT_FILES:
                raise AnalysisError("Analyzer output exceeds the local size or file-count limit.")
    return size, count


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    if os.name == "nt":
        # A Windows venv launcher can start a separate Python interpreter.
        # Stop the analyzer's process tree before removing its temporary files.
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        with suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                [
                    str(system_root / "System32" / "taskkill.exe"),
                    "/T",
                    "/F",
                    "/PID",
                    str(process.pid),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
    else:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    if process.poll() is None:
        process.kill()
    process.wait()


def _invoke(
    engine: tuple[str, ...],
    args: list[str],
    cwd: Path,
    deadline: float,
    output: Path | None = None,
) -> tuple[int, bytes]:
    if time.monotonic() >= deadline:
        raise AnalysisError("Dart analysis time limit reached.")
    env = dict(os.environ)
    for variable in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
        env.pop(variable, None)
    env["PYTHONUTF8"] = "1"
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    with tempfile.TemporaryFile(dir=cwd) as response:
        try:
            process = subprocess.Popen(
                [*engine, *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=response,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                start_new_session=(os.name != "nt"),
            )
        except OSError as error:
            raise AnalysisError("Could not start the configured Jadart executable.") from error
        try:
            while process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AnalysisError("Dart analysis time limit reached.")
                try:
                    process.wait(min(1, remaining))
                except subprocess.TimeoutExpired:
                    if output is not None:
                        _tree_usage(output)
                    if os.fstat(response.fileno()).st_size > MAX_ENGINE_JSON_BYTES:
                        raise AnalysisError("Analyzer response exceeds the local size limit.")
        finally:
            if process.poll() is None:
                _stop(process)
        if os.fstat(response.fileno()).st_size > MAX_ENGINE_JSON_BYTES:
            raise AnalysisError("Analyzer response exceeds the local size limit.")
        response.seek(0)
        return process.returncode, response.read(MAX_ENGINE_JSON_BYTES)


def _probe_engine(root: Path) -> tuple[tuple[str, ...], str]:
    engine = _engine_command()
    code, output = _invoke(engine, ["--version"], root, time.monotonic() + 10)
    version = re.search(rb"(?i)\bjadart\s+v?(\d+\.\d+(?:\.\d+)?)", output)
    if code or version is None:
        raise AnalysisError("The configured Dart analyzer did not identify itself as Jadart.")
    return engine, version.group(1).decode("ascii")


def dart_engine_status() -> dict:
    try:
        with tempfile.TemporaryDirectory(prefix="mcp-dart-") as temp:
            _, version = _probe_engine(Path(temp))
        return {"engine": "Jadart", "available": True, "version": version}
    except (OSError, AnalysisError) as error:
        return {"engine": "Jadart", "available": False, "detail": str(error)}


def _json_call(
    engine: tuple[str, ...],
    command: str,
    binary: Path,
    cwd: Path,
    deadline: float,
    *args: str,
    output: Path | None = None,
) -> tuple[int, dict]:
    status, raw = _invoke(
        engine,
        [command, "-j", str(binary), *args],
        cwd,
        deadline,
        output=output,
    )
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError) as error:
        raise AnalysisError(
            f"Jadart returned no valid JSON for {command} (exit {status})."
        ) from error
    if not isinstance(result, dict):
        raise AnalysisError(f"Jadart returned an unexpected response for {command}.")
    return status, result


def _elf_machine(path: Path) -> str | None:
    with path.open("rb") as stream:
        header = stream.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF" or header[5:7] != b"\x01\x01":
        return None
    return MACHINES.get((header[4], struct.unpack_from("<H", header, 18)[0]), "elf_other")


def _write_json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=True, indent=2)
        stream.write("\n")


def _text_field(value: object) -> str | None:
    return value if isinstance(value, str) and VERIFICATION_LABEL.fullmatch(value) else None


def _export_structure(
    engine: tuple[str, ...],
    binary: Path,
    output: Path,
    cwd: Path,
    deadline: float,
) -> dict:
    code, structure = _json_call(engine, "classes", binary, cwd, deadline)
    classes = structure.get("classes")
    if code or structure.get("ok") is not True or not isinstance(classes, list):
        return {"status": "failed", "diagnostic": "class_structure_export_failed"}
    _write_json(output / "classes.json", structure)
    return {
        "status": "partial",
        "structure_classes": len(classes),
        "diagnostic": "architecture_structure_only",
        "artifacts": ["classes.json"],
    }


def _export_sources(
    engine: tuple[str, ...],
    binary: Path,
    output: Path,
    cwd: Path,
    deadline: float,
    tier: int,
) -> dict:
    output.mkdir()
    code, exported = _json_call(
        engine,
        "export",
        binary,
        cwd,
        deadline,
        "-q",
        "-t",
        str(tier),
        "-o",
        str(output),
        output=output,
    )
    if code or exported.get("ok") is not True:
        return {
            "status": "failed",
            "diagnostic": _text_field(exported.get("type")) or "export_failed",
        }
    _tree_usage(output)
    # Leave raw literal and object pools inside the temporary engine workspace.
    sources = output / "sources"
    source_files = sum(1 for path in sources.rglob("*.dart") if path.is_file())
    if not source_files:
        return {"status": "failed", "diagnostic": "no_source_files"}
    artifacts = ["sources"]
    if (output / "summary.txt").is_file():
        artifacts.append("summary.txt")
    return {
        "status": "complete" if tier == 3 else "partial",
        "diagnostic": None if tier == 3 else "architecture_control_flow_only",
        "source_files": source_files,
        "artifacts": artifacts,
        "methods_listed": exported.get("methods", 0) if type(exported.get("methods")) is int else 0,
        "libraries_listed": (
            exported.get("libraries", 0) if type(exported.get("libraries")) is int else 0
        ),
    }


def _variant(
    engine: tuple[str, ...],
    binary: Path,
    output: Path,
    cwd: Path,
    deadline: float,
    tier: int,
) -> dict:
    code, info = _json_call(engine, "info", binary, cwd, deadline)
    if code or info.get("ok") is not True:
        kind = _text_field(info.get("type"))
        state = (
            "unsupported"
            if kind in {"UnknownEpoch", "UnsupportedArch", "UnsupportedTarget"}
            else "failed"
        )
        return {"status": state, "diagnostic": kind or "snapshot_info_failed"}
    snapshots = info.get("snapshots")
    snapshot = snapshots.get("isolate") if isinstance(snapshots, dict) else None
    if not isinstance(snapshot, dict):
        return {"status": "failed", "diagnostic": "missing_isolate_snapshot"}
    result = {
        "dart_version": _text_field(snapshot.get("dart")),
        "snapshot_epoch": _text_field(snapshot.get("epoch")),
        "snapshot_kind": _text_field(snapshot.get("kind")),
        "compressed_pointers": snapshot.get("compressed_pointers") is True,
    }

    code, verify = _json_call(engine, "verify", binary, cwd, deadline)
    failed = verify.get("failed")
    failed_labels = [_text_field(item) for item in failed[:40]] if isinstance(failed, list) else []
    result["verification"] = {
        "passed": verify.get("passed") if type(verify.get("passed")) is int else 0,
        "failed": list(filter(None, failed_labels)),
        "accepted": code == 0 and verify.get("ok") is True,
    }
    if not result["verification"]["accepted"]:
        return {**result, "status": "failed", "diagnostic": "snapshot_verification_failed"}

    output.mkdir()
    if tier == 0:
        return {**result, **_export_structure(engine, binary, output, cwd, deadline)}

    # Keep time for a cheaper structure export, and isolate partial source output
    # so a failed export cannot be included alongside the recovered artifact.
    reserve = min(STRUCTURE_RECOVERY_SECONDS, max(0, deadline - time.monotonic()) / 4)
    source_output = output.with_name(f"{output.name}-src")
    try:
        exported = _export_sources(engine, binary, source_output, cwd, deadline - reserve, tier)
    except AnalysisError as error:
        exported = {"status": "failed", "diagnostic": str(error)}
    except OSError:
        exported = {"status": "failed", "diagnostic": "source_output_unavailable"}
    if exported["status"] != "failed":
        for name in exported["artifacts"]:
            (source_output / name).rename(output / name)
        return {**result, **exported}

    with suppress(OSError, AnalysisError):
        recovered = _export_structure(engine, binary, output, cwd, deadline)
        if recovered.get("structure_classes", 0):
            return {
                **result,
                **recovered,
                "format": "class_structure",
                "diagnostic": exported["diagnostic"],
            }
    return {**result, **exported}


def analyze_dart(libraries: list[tuple[str, str, Path]], output_dir: Path) -> dict:
    """Analyze selected native members from a verified release, grouped by Android ABI."""
    apps: list[tuple[str, str, str, Path]] = []
    flutter: dict[str, list[dict]] = {}
    for scope, member, local_path in libraries:
        match = LIBRARY_PATH.fullmatch(member)
        if match is None:
            continue
        abi, name = match.groups()
        path = Path(local_path).resolve()
        if name == "app":
            apps.append((abi, scope, member, path))
        else:
            part = {"split": scope or None, "member": member}
            try:
                part.update(bytes=path.stat().st_size, elf_machine=_elf_machine(path))
            except OSError:
                part["diagnostic"] = "engine_library_unavailable"
            flutter.setdefault(abi, []).append(part)
    variants: list[dict] = []
    report = {
        "engine": "Jadart",
        "variants": variants,
        "input_variants": len(apps),
        "flutter_engine_abis": sorted(flutter),
        "limitations": [
            "AOT output is approximate. Inlining, stripping and obfuscation limit source recovery.",
            "Verification checks snapshot format and invariants, not semantic equivalence.",
            "libflutter.so is inventoried by ABI; Dart application code is recovered from libapp.so.",
        ],
    }
    if not apps:
        if flutter:
            return {
                **report,
                "status": "partial",
                "diagnostic": "flutter_engine_present_without_libapp",
            }
        return {**report, "status": "not_applicable"}

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    with tempfile.TemporaryDirectory(prefix="dart-stage-", dir=output_dir) as work:
        temporary = Path(work)
        try:
            engine, version = _probe_engine(temporary)
        except (OSError, AnalysisError) as error:
            return {
                **report,
                "status": "tool_unavailable",
                "diagnostic": str(error),
                "pending_app_abis": sorted({entry[0] for entry in apps}),
            }
        report["engine_version"] = version

        # A split and the base may contain byte-identical libraries; retain both
        # origins while running the engine only once per ABI and digest.
        discoveries: dict[tuple[str, str], dict] = {}
        rank = {abi: priority for priority, abi in enumerate(OPERATIONS)}
        apps.sort(key=lambda item: (rank.get(item[0], len(rank)), item[1], item[2]))
        published_bytes = published_files = 0
        skipped = 0
        for index, (abi, scope, member, binary) in enumerate(apps, start=1):
            evidence = {"split": scope or None, "member": member}
            group = {
                "abi": abi,
                "origins": [evidence],
                "flutter_engine_parts": flutter.get(abi, []),
            }
            operation = OPERATIONS.get(abi)
            if operation is None:
                variants.append(
                    {**group, "status": "unsupported", "diagnostic": "unsupported_android_abi"}
                )
                continue
            machine, analysis_format, tier = operation
            group["format"] = analysis_format
            try:
                if time.monotonic() >= deadline:
                    raise AnalysisError("Dart analysis time limit reached.")
                size = binary.stat().st_size
                if size > MAX_LIBRARY_BYTES:
                    raise AnalysisError("libapp.so exceeds the per-variant size limit.")
                if _elf_machine(binary) != machine:
                    raise AnalysisError(
                        "libapp.so ELF architecture does not match its Android ABI."
                    )
                with binary.open("rb") as stream:
                    sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
                group.update(bytes=size, sha256=sha256)
                previous = discoveries.get((abi, sha256))
                if previous is not None:
                    previous["origins"].append(evidence)
                    continue
                if len(discoveries) >= MAX_VARIANTS:
                    skipped += 1
                    continue
                discoveries[(abi, sha256)] = group
                label = f"variant-{index:02d}"
                stage = temporary / label
                analyzed = _variant(engine, binary, stage, temporary, deadline, tier)
                artifacts = analyzed.get("artifacts", [])
                if artifacts:
                    ready = temporary / f"publish-{index:02d}"
                    ready.mkdir()
                    for filename in artifacts:
                        (stage / filename).rename(ready / filename)
                    size, count = _tree_usage(ready)
                    if (
                        published_bytes + size > MAX_OUTPUT_BYTES
                        or published_files + count > MAX_OUTPUT_FILES
                    ):
                        raise AnalysisError(
                            "Combined Dart artifacts exceed the local output limit."
                        )
                    result_dir = output_dir / label
                    if result_dir.exists():
                        raise AnalysisError(
                            "Dart analysis destination already contains this variant."
                        )
                    ready.rename(result_dir)
                    published_bytes += size
                    published_files += count
                    analyzed["artifacts"] = [f"{label}/{name}" for name in artifacts]
                group.update(analyzed)
            except (OSError, AnalysisError) as error:
                group.update(status="failed", diagnostic=str(error))
            variants.append(group)

    states = {item["status"] for item in variants}
    if states == {"complete"} and not skipped:
        result_status = "complete"
    elif states & {"complete", "partial"}:
        result_status = "partial"
    elif states == {"unsupported"}:
        result_status = "unsupported"
    else:
        result_status = "failed"
    return {**report, "status": result_status, "skipped_variants": skipped}
