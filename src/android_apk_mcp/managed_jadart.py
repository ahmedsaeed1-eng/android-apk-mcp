"""Install the pinned Jadart and its ARM64 disassembler in a private, permanent venv."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .managed_jars import _download

REVISION = "ad51958555a3aea1c65315eaa883f30effccc40a"
SOURCE_SHA256 = "e1beb193251fbc75b36293ee10743b95bde6bce9e6c3e5d8f2bca30454822a3d"
SOURCE = f"https://codeload.github.com/IR0NBYTE/Jadart/zip/{REVISION}"
PIP_WHEEL = "pip-25.3-py3-none-any.whl"
PIP_WHEEL_URL = (
    "https://files.pythonhosted.org/packages/44/3c/"
    f"d717024885424591d5376220b5e836c2d5293ce2011523c9de23ff7bf068/{PIP_WHEEL}"
)
PIP_WHEEL_BYTES = 1_778_622
PIP_WHEEL_SHA256 = "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd"
MANIFEST = "installed.json"
SELECTOR = "active"
INSTANCE = re.compile(r"env-([0-9a-f]{12})-[a-z0-9_]{8}")
CAPSTONE_CHECK = (
    "import capstone; "
    "engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM); "
    "assert next(engine.disasm(bytes.fromhex('c0035fd6'), 0)).mnemonic == 'ret'"
)


def _executables(instance: Path, *, windows: bool) -> tuple[Path, Path]:
    if windows:
        return instance / "Scripts/python.exe", instance / "Scripts/jadart.exe"
    return instance / "bin/python", instance / "bin/jadart"


def _selected(home: Path) -> tuple[Path, dict] | None:
    try:
        name = (home / SELECTOR).read_text(encoding="ascii").strip()
        if not (match := INSTANCE.fullmatch(name)):
            return None
        instance = home / name
        metadata = json.loads((instance / MANIFEST).read_text(encoding="ascii"))
        if not isinstance(metadata, dict):
            return None
        revision = metadata.get("revision")
        digest = metadata.get("source_sha256")
        if (
            not isinstance(revision, str)
            or not isinstance(digest, str)
            or not re.fullmatch("[0-9a-f]{40}", revision)
            or not re.fullmatch("[0-9a-f]{64}", digest)
            or revision[:12] != match.group(1)
        ):
            return None
        python, executable = _executables(instance, windows=os.name == "nt")
        if all(p.is_file() and os.access(p, os.X_OK) for p in (python, executable)):
            return executable, metadata
    except (OSError, UnicodeError, ValueError):
        pass
    return None


def find_jadart(root: Path) -> Path | None:
    """Return the last successfully activated launcher, including a prior verified revision."""
    selected = _selected(Path(root).resolve() / "jadart")
    return selected[0] if selected else None


def _run(command, *, timeout):
    # A caller's pip target/prefix/configuration must never redirect this private install.
    environment = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("PIP_") and k.upper() not in {"PYTHONHOME", "PYTHONPATH"}
    }
    environment.update(PIP_CONFIG_FILE=os.devnull)
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=environment,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not run Jadart setup step: {exc}") from exc
    output = result.stdout.decode("utf-8", "replace")
    if result.returncode:
        raise RuntimeError(
            f"Jadart setup failed (exit {result.returncode}): {output[-1800:].strip()}"
        )
    return output


def _private_pip(instance: Path, python: Path) -> list[str]:
    local = [str(python), "-I", "-m", "pip"]
    venv = [sys.executable, "-I", "-m", "venv"]
    try:
        _run([*venv, str(instance)], timeout=180)
        return local
    except RuntimeError:
        # Some distributions ship venv without its ensurepip module.
        _run([*venv, "--without-pip", str(instance)], timeout=180)

    external = [sys.executable, "-I", "-m", "pip", "--python", str(python)]
    try:
        _run([*external, "--version"], timeout=30)
    except RuntimeError:
        # The host can itself be pip-free. Bootstrap only the verified local wheel
        # into the private interpreter. The wheel is removed after installation.
        with tempfile.TemporaryDirectory(dir=instance) as temp:
            wheel = Path(temp) / PIP_WHEEL
            _download(PIP_WHEEL_URL, wheel, PIP_WHEEL_BYTES, PIP_WHEEL_SHA256)
            bootstrap = (
                "import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
                "runpy.run_module('pip', run_name='__main__', alter_sys=True)"
            )
            _run(
                [
                    str(python),
                    "-I",
                    "-c",
                    bootstrap,
                    str(wheel),
                    "install",
                    "--no-index",
                    "--disable-pip-version-check",
                    "--no-deps",
                    "--no-user",
                    "--ignore-installed",
                    str(wheel),
                ],
                timeout=120,
            )
        return local
    return external


def _install(instance: Path) -> Path:
    python, exe = _executables(instance, windows=os.name == "nt")
    pip = _private_pip(instance, python)
    # pip verifies the hash fragment before unpacking the ZIP and reads this revision's
    # framework/pyproject.toml. No checkout, global Python installation, or Git is needed.
    requirement = f"Jadart[disasm] @ {SOURCE}#sha256={SOURCE_SHA256}&subdirectory=framework"
    _run(
        [
            *pip,
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--no-user",
            "--retries",
            "2",
            "--timeout",
            "45",
            requirement,
        ],
        timeout=480,
    )
    _smoke(python, exe)
    return exe


def _smoke(python: Path, exe: Path) -> None:
    _run([str(python), "-I", "-c", CAPSTONE_CHECK], timeout=30)
    version = _run([str(exe), "--version"], timeout=30)
    if not re.search(r"(?im)^jadart v?\d+\.\d+(?:\.\d+)?\b", version):
        raise RuntimeError("The private Jadart launcher did not report its version.")


def ensure_jadart(root: Path) -> Path:
    """Activate a tested venv atomically, without moving its absolute-path launchers."""
    home = Path(root).resolve() / "jadart"
    home.mkdir(parents=True, exist_ok=True)
    metadata = {"revision": REVISION, "source_sha256": SOURCE_SHA256}
    current = _selected(home)
    if current and current[1] == metadata:
        try:
            _smoke(*_executables(current[0].parent.parent, windows=os.name == "nt"))
        except RuntimeError:
            pass  # Rebuild a damaged venv in a new location before switching launchers.
        else:
            return current[0]
    instance = Path(tempfile.mkdtemp(prefix=f"env-{REVISION[:12]}-", dir=home))
    try:
        exe = _install(instance)
        (instance / MANIFEST).write_text(json.dumps(metadata), encoding="ascii")
        # The pointer's temporary file is on the same filesystem as its destination.
        pointer = instance / "activate"
        pointer.write_text(instance.name + "\n", encoding="ascii")
        os.replace(pointer, home / SELECTOR)
    except BaseException:
        shutil.rmtree(instance, ignore_errors=True)
        raise
    return exe
