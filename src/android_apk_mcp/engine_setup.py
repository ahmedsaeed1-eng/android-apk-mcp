"""Install pinned local engines into the user's cache, separately from APK inputs."""

from __future__ import annotations

import errno
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from ._paths import engine_root
from .dart_analysis import dart_engine_status
from .dex_analysis import dex_engine_status
from .managed_jadart import ensure_jadart
from .managed_jars import ensure_apktool, ensure_jadx
from .managed_java import ensure_java
from .smali_analysis import smali_engine_status

COMPONENTS = ("jadx", "apktool", "jadart", "adb")
OVERRIDES = {"jadx": "MCP_JADX_JAR", "apktool": "MCP_APKTOOL_JAR", "jadart": "MCP_JADART_EXE"}


@contextmanager
def install_lock(root: Path, component: str) -> Iterator[None]:
    """Serialize writers across CLI and MCP processes. Process exit releases the lock."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / f".{component}.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt

            if not lock.seek(0, os.SEEK_END):
                lock.write(b"0")
                lock.flush()
            deadline = time.monotonic() + 600
            while True:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as error:
                    if error.errno not in (errno.EACCES, errno.EDEADLK, errno.EAGAIN):
                        raise
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Timed out waiting for another installer.") from error
                    time.sleep(0.25)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _status(name: str) -> dict:
    if name == "jadx":
        return dex_engine_status()
    if name == "apktool":
        return smali_engine_status()
    if name == "jadart":
        result = dart_engine_status()
        if result["available"]:
            return {"status": "available", "version": result["version"]}
        return {"status": "unavailable", "reason": result["detail"]}
    raise ValueError(f"Unknown analysis engine: {name}")


def _prepare(name: str, root: Path, source: Path | None, *, first_use: bool) -> dict:
    if name == "adb":
        from .managed_adb import ensure_adb

        with install_lock(root, "adb"):
            return {"status": "available", "executable": str(ensure_adb(root))}
    if name not in OVERRIDES:
        raise ValueError(f"Unknown analysis engine: {name}")

    if source and name == "jadx" and os.environ.get("MCP_JADX_JAR"):
        if source.resolve() != Path(os.environ["MCP_JADX_JAR"]).expanduser().resolve():
            raise ValueError("MCP_JADX_JAR and --jadx-jar select different files.")
    override = os.environ.get(OVERRIDES[name])
    if override:
        path = Path(override).expanduser()
        if not path.is_absolute() or not path.is_file():
            raise ValueError(f"{OVERRIDES[name]} must point to an existing absolute file.")
    if first_use or (override and not source):
        current = _status(name)
        if current["status"] == "available":
            return current
    if name in ("jadx", "apktool"):
        with install_lock(root, "java"):
            ensure_java(root)
    if not override or (name == "jadx" and source):
        with install_lock(root, name):
            if name == "jadx":
                ensure_jadx(root, source)
            elif name == "apktool":
                ensure_apktool(root)
            else:
                ensure_jadart(root)
    return _status(name)


def prepare_engines(
    names: tuple[str, ...], jadx_source: Path | None = None, *, first_use: bool = False
) -> dict:
    results = {}
    for name in names:
        try:
            results[name] = _prepare(name, engine_root(), jadx_source, first_use=first_use)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            results[name] = {"status": "unavailable", "reason": str(error)}
    return results


def prepare_for_analysis(*, dex: bool, flutter: bool, smali: bool) -> dict:
    if os.environ.get("ANDROID_APK_MCP_AUTO_SETUP", "1").lower() in {"0", "off", "false"}:
        return {}
    names = tuple(
        name for name, needed in (("jadx", dex), ("jadart", flutter), ("apktool", smali)) if needed
    )
    return prepare_engines(names, first_use=True)
