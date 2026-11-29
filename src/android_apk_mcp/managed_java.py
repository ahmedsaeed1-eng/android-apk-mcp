"""Discover Java or explicitly install a verified, relocatable private Java runtime."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from zipfile import BadZipFile, ZipFile

VERSION = "21.0.13.1"
RUNTIME = Path("jdk4py", "java-runtime")
# The filename, byte count and SHA-256 correspond to PyPI's 21.0.13.1 release files.
WHEELS = {
    "macosx_11_0_arm64": (
        "7d/65/ca8f75c99de1ddf01b7821391dcc2b67b2275f867f7f1e37f67b7a38ed2b",
        29903392,
        "7df5a59ef40709acd6a380e8c7dc71b8cbfa86546ba9a98558736be5a45bff3e",
    ),
    "macosx_11_0_x86_64": (
        "e4/f2/86211abb8a532b75ad6a9d5990fa39b989ce612e47c1e400d7dfefb50ea9",
        31094390,
        "30773865a98fb13ebfd9fd578f3826db0f97dd53f4110b8319c1ab698b2f3b11",
    ),
    "manylinux_2_17_aarch64": (
        "67/0e/29544bd75288b827ebb7f39970754f3abfa1e8c3bdc2358059a2304b860b",
        33789272,
        "8b732a11659bacc97414a2f5f0d7b33cdf3feaa6f1e77346d419c9a68079bef2",
    ),
    "manylinux_2_17_x86_64": (
        "09/9c/705fba90518488a5a48ab7820bb9d5f8194657def8d4c92be25a9184ef5f",
        34383283,
        "0a33a1f5ebec0f92db30e5635c190ce25ab4dab94ac1cf97df24c08ce4158cbd",
    ),
    "win_amd64": (
        "1c/45/e82d71b89ee5a1df31e53a6a42c2cb832cb0e0333738acc98a3e93ebb093",
        30864793,
        "12c4f7b98ba96cf74df6a8e90740e27b4e5b83c0c58e20dd7d7bede10868994b",
    ),
}
JAVA_NAME = "java.exe" if os.name == "nt" else "java"
RECEIPT = "managed-runtime.json"


def managed_java_path(root: Path) -> Path:
    return root / "java" / RUNTIME / "bin" / JAVA_NAME


def probe_java(path: Path) -> int:
    """Return the major version reported by a working Java 11+ executable."""
    if not path.is_absolute() or path.name.lower() != JAVA_NAME or not path.is_file():
        raise ValueError(f"Expected an absolute path to a working {JAVA_NAME} executable.")
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"}
    }
    try:
        with tempfile.TemporaryFile() as output:
            status = subprocess.run(
                [str(path), "-version"],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                env=env,
                timeout=10,
                check=False,
            ).returncode
            output.seek(0)
            text = output.read(32768).decode("ascii", "replace")
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("Java did not complete its version check.") from error
    version = re.search(r'^(?:openjdk|java) version "([0-9]+)(?:[.+_-][^"]*)?"', text, re.MULTILINE)
    if status or not version or int(version[1]) < 11:
        raise ValueError("A working Java 11 or newer is required.")
    return int(version[1])


def _tag():
    system = platform.system()
    machine = platform.machine().lower()
    cpu = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    if struct.calcsize("P") == 8 and cpu in ("x86_64", "aarch64"):
        if system == "Linux":
            name, version = platform.libc_ver()
            if name == "glibc" and re.fullmatch(r"\d+\.\d+(?:\.\d+)*", version):
                if tuple(map(int, version.split(".")[:2])) >= (2, 17):
                    return "manylinux_2_17_" + cpu
        if system == "Darwin":
            version = platform.mac_ver()[0].split(".", 1)[0]
            if version.isdecimal() and int(version) >= 11:
                return "macosx_11_0_" + ("arm64" if cpu == "aarch64" else cpu)
        if system == "Windows" and cpu == "x86_64":
            return "win_amd64"
    raise ValueError(
        "No pinned Java runtime for this platform. Set MCP_JAVA_EXECUTABLE to Java 11+."
    )


def _hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _download(path, tag):
    prefix, length, expected = WHEELS[tag]
    filename = f"jdk4py-{VERSION}-py3-none-{tag}.whl"
    url = f"https://files.pythonhosted.org/packages/{prefix}/{filename}"
    digest = hashlib.sha256()
    count = 0
    with urllib.request.urlopen(url, timeout=45) as source, path.open("xb") as target:
        while chunk := source.read(1024 * 1024):
            count += len(chunk)
            if count > length:
                raise ValueError("Java wheel exceeds the pinned size.")
            target.write(chunk)
            digest.update(chunk)
    if count != length or digest.hexdigest() != expected:
        raise ValueError("Java wheel does not match its pinned size and SHA-256.")


def _unpack(wheel, target):
    """Install only runtime files and license text from the hash-verified wheel."""
    with ZipFile(wheel) as archive:
        total = 0
        for info in archive.infolist():
            head = info.filename
            if not head.startswith(
                ("jdk4py/java-runtime/", f"jdk4py-{VERSION}.dist-info/licenses/")
            ):
                continue
            parts = head.rstrip("/").split("/")
            if any(p in ("", ".", "..") or "\\" in p or ":" in p for p in parts):
                raise ValueError("Invalid path in Java wheel.")
            mode = info.external_attr >> 16
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("Unexpected special file in Java wheel.")
            if info.is_dir():
                continue
            total += info.file_size
            if total > 256 * 1024**2:
                raise ValueError("Java wheel exceeds its expanded size limit.")
            path = target.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, path.open("xb") as out:
                shutil.copyfileobj(source, out, 1024 * 1024)
            if os.name != "nt":
                path.chmod(0o700 if mode & 0o111 else 0o600)


def _receipt(tag, java):
    return {
        "distribution": "jdk4py",
        "version": VERSION,
        "platform": tag,
        "wheel_sha256": WHEELS[tag][2],
        "launcher_sha256": _hash(java),
        "executable": (RUNTIME / "bin" / JAVA_NAME).as_posix(),
    }


def _managed(root):
    folder = root / "java"
    if not folder.exists() and not folder.is_symlink():
        return None
    java = managed_java_path(root)
    record = folder / RECEIPT
    try:
        if java.resolve() != java or record.resolve() != record or record.stat().st_size > 4096:
            raise ValueError("Invalid private Java paths or receipt.")
        if json.loads(record.read_text(encoding="utf-8")) != _receipt(_tag(), java):
            raise ValueError("Private Java installation differs from its pinned receipt.")
        if probe_java(java) != 21:
            raise ValueError("Private Java must report version 21.")
    except (OSError, ValueError) as error:
        raise ValueError(f"Invalid private Java installation in {folder}: {error}") from error
    return java


def find_java(root: Path) -> Path | None:
    """Find a working Java without downloading files or changing the environment."""
    configured = os.environ.get("MCP_JAVA_EXECUTABLE")
    if configured is not None:
        path = Path(configured).expanduser()
        try:
            probe_java(path)
        except ValueError as error:
            raise ValueError(f"Invalid MCP_JAVA_EXECUTABLE: {error}") from error
        return path.resolve()
    system = shutil.which("java")
    if system:
        path = Path(system).absolute()
        try:
            probe_java(path)
        except ValueError:
            pass
        else:
            return path.resolve()
    return _managed(root.expanduser().resolve())


def ensure_java(root: Path) -> Path:
    """Install private Java only when an explicit setup operation needs it."""
    root = root.expanduser().resolve()
    existing = find_java(root)
    if existing:
        return existing
    tag = _tag()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=".java-stage-", dir=root) as stage:
        temporary = Path(stage)
        wheel = temporary / "runtime.whl"
        staged = temporary / "java"
        try:
            _download(wheel, tag)
            _unpack(wheel, staged)
            launcher = managed_java_path(temporary)
            if probe_java(launcher) != 21:
                raise ValueError("The newly installed Java runtime must report version 21.")
            (staged / RECEIPT).write_text(
                json.dumps(_receipt(tag, launcher), indent=2) + "\n", encoding="utf-8"
            )
            try:
                staged.rename(root / "java")
            except OSError:
                winner = _managed(root)
                if winner:
                    return winner
                raise
        except (OSError, BadZipFile) as error:
            raise ValueError(f"Private Java setup failed: {error}") from error
    return managed_java_path(root)
