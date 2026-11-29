"""Locate an installed ADB or install the verified Google Platform Tools components it uses."""

from __future__ import annotations

import os
import platform
import shutil
import stat
import tempfile
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .managed_jars import _copy_checked, _download, _regular, _verify

VERSION = "37.0.3"
ORIGIN = "https://dl.google.com/android/repository"
# Archives match the SDK repository's published sizes and SHA-1 checksums.
# Pin SHA-256 for each archive and the installed files to verify offline reuse.
ARCHIVES = {
    "linux": (9_571_024, "214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1"),
    "darwin": (16_597_626, "df21339b9371fef9b19264404338dc686f59a88a1dce634b963da344909001d6"),
    "win": (8_188_601, "89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d"),
}
PROPERTIES = (38, "360a713f5700c3a1b2d5bbb8ed01c6d1ade768c3f7971df668b7234c057561a9")
FILES = {
    "linux": {
        "adb": (11_114_880, "7c8042370cb04ad0f6ead179174d8cc52f119ffbcafdefe6db9a4db49b731f95"),
        "lib64/libc++.so": (
            1_539_032,
            "102893393c9e81a3d6175fc72bfbd88d80d81527eebd3dc9787276b4943bb7cb",
        ),
        "NOTICE.txt": (
            1_155_906,
            "fc4dab4b68150b16d0ccc6864d965c282f88bec6689689d034dc18befbb99826",
        ),
        "source.properties": PROPERTIES,
    },
    "darwin": {
        "adb": (19_722_944, "a1c4253c2f7336dd3e600689aef1c451ca0c74a614ea8495a79058fcd7299de3"),
        "lib64/libc++.dylib": (
            2_680_192,
            "db91c2f9f5694721dfffa28bb1ab3366a3e3df4d453d17d5d8712bf1e80a5b93",
        ),
        "NOTICE.txt": (
            1_153_595,
            "4bb69d666c27e0d020613e9add9dbe3881aa826b6c4e3641821835616bf76ffb",
        ),
        "source.properties": PROPERTIES,
    },
    "win": {
        "adb.exe": (8_659_608, "bae5ce98846b19caa74a34900850caa8b21d01976932b2ad83baeb5de5651aee"),
        "AdbWinApi.dll": (
            108_184,
            "ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49",
        ),
        "AdbWinUsbApi.dll": (
            73_368,
            "ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f",
        ),
        "NOTICE.txt": (
            1_155_305,
            "50ba5419a9e1f9e1236dec2aabb18c0a179d225e29155567c9b0baf2fc94a302",
        ),
        "source.properties": PROPERTIES,
    },
}


def _host() -> str | None:
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Darwin" and machine in {"x86_64", "arm64", "aarch64"}:
        return "darwin"
    if system == "Windows" and machine in {"x86", "i386", "i686", "x86_64", "amd64", "arm64"}:
        return "win"
    if system == "Linux" and machine in {"amd64", "x86_64"} and platform.libc_ver()[0] == "glibc":
        return "linux"
    return None


def _checked_install(directory: Path, host: str) -> Path:
    # Also check lib64 itself before following it to the companion library.
    for folder in (directory, directory / "lib64") if host != "win" else (directory,):
        if not _regular(folder, directory=True):
            raise ValueError(f"Invalid managed ADB directory: {folder}")
    for relative, (size, digest) in FILES[host].items():
        _verify(directory / relative, size, digest)
    executable = directory / ("adb.exe" if host == "win" else "adb")
    if not os.access(executable, os.X_OK):
        raise ValueError(f"Managed ADB is not executable: {executable}")
    return executable


def find_adb(root: Path) -> Path | None:
    """Return an existing PATH, SDK, or verified managed ADB without downloading anything."""
    name = "adb.exe" if os.name == "nt" else "adb"
    if command := shutil.which(name):
        return Path(command).resolve()
    for variable in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if sdk := os.environ.get(variable):
            executable = Path(sdk).expanduser() / "platform-tools" / name
            if executable.is_absolute() and executable.is_file() and os.access(executable, os.X_OK):
                return executable.resolve()
    host = _host()
    if host is not None:
        directory = root / f"platform-tools-{VERSION}-{host}"
        if os.path.lexists(directory):
            if not _regular(root, directory=True):
                raise ValueError(f"Invalid managed tools root: {root}")
            return _checked_install(directory, host)
    return None


def ensure_adb(root: Path) -> Path:
    """Return an installed ADB; publish a new pinned installation as a single directory."""
    if executable := find_adb(root):
        return executable
    host = _host()
    if host is None:
        raise ValueError(
            "No Google ADB build for this host. Install ADB on PATH or set ANDROID_HOME."
        )
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not _regular(root, directory=True):
        raise ValueError(f"Invalid managed tools root: {root}")
    destination = root / f"platform-tools-{VERSION}-{host}"
    url = f"{ORIGIN}/platform-tools_r{VERSION}-{host}.zip"
    with tempfile.TemporaryDirectory(prefix=".adb-", dir=root) as temporary:
        stage = Path(temporary)
        archive = stage / "release.zip"
        _download(url, archive, *ARCHIVES[host])
        candidate = stage / "platform-tools"
        candidate.mkdir()
        try:
            with ZipFile(archive) as bundle:
                for relative, (size, digest) in FILES[host].items():
                    item = bundle.getinfo(f"platform-tools/{relative}")
                    mode = stat.S_IFMT(item.external_attr >> 16)
                    if mode not in (0, stat.S_IFREG) or item.file_size != size:
                        raise ValueError(f"Unexpected ADB distribution member: {relative}")
                    path = candidate / relative
                    path.parent.mkdir(exist_ok=True)
                    with bundle.open(item) as source:
                        _copy_checked(source, path, size, digest)
        except (BadZipFile, KeyError) as exc:
            raise ValueError("Invalid Google Platform Tools archive.") from exc
        executable = candidate / ("adb.exe" if host == "win" else "adb")
        executable.chmod(0o700)
        try:
            candidate.rename(destination)
        except OSError:
            if not destination.is_dir():
                raise
            return _checked_install(destination, host)
    return destination / executable.name
