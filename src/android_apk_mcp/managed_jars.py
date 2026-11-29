"""Install the two pinned upstream analysis JARs in a private tool directory."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import time
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import BadZipFile, ZipFile

JADX_VERSION = "1.5.6"
JADX_ARCHIVE_SHA256 = "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974"
JADX_JAR_SHA256 = "fe3e12c45acf75f92369685fd02d1d7a7323385dc725680a9b98a0dac0ea554b"
JADX_ARCHIVE_BYTES = 72_646_741
JADX_JAR_BYTES = 78_227_367
JADX_URL = (
    f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"
)
JADX_MEMBER = f"lib/jadx-{JADX_VERSION}-all.jar"
_CHUNK = 1024 * 1024


class _HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme.lower() != "https":
            raise ValueError("Engine download refused a redirect outside HTTPS.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _regular(path: Path, *, directory: bool = False) -> bool:
    info = path.lstat()
    return (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _verify(path: Path, size: int, digest: str) -> None:
    if not _regular(path) or path.stat().st_size != size:
        raise ValueError(f"{path} is not the expected pinned regular file (type or size differs).")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != digest:
        raise ValueError(f"SHA-256 checksum mismatch for {path}.")


def _copy_checked(source, destination: Path, size: int, digest: str) -> None:
    checksum = hashlib.sha256()
    count = 0
    deadline = time.monotonic() + 300
    with destination.open("xb") as target:
        while chunk := source.read(_CHUNK):
            if time.monotonic() > deadline:
                raise ValueError("Engine transfer exceeded five minutes.")
            count += len(chunk)
            if count > size:
                raise ValueError("Engine transfer exceeded the pinned release size.")
            checksum.update(chunk)
            target.write(chunk)
    if count != size or checksum.hexdigest() != digest:
        raise ValueError(f"Size or SHA-256 checksum mismatch for {destination.name}.")


def _download(url: str, destination: Path, size: int, digest: str) -> None:
    request = Request(url, headers={"User-Agent": "android-apk-mcp/setup"})
    opener = build_opener(_HTTPSRedirect())
    try:
        with opener.open(request, timeout=30) as response:
            _copy_checked(response, destination, size, digest)
    except (HTTPException, OSError) as exc:
        raise ValueError(f"Could not download the official engine release at {url}: {exc}") from exc


def _destination(root: Path, engine: str) -> Path:
    if not _regular(root, directory=True):
        raise ValueError("The managed tools root must be a regular directory.")
    folder = root / engine
    folder.mkdir(mode=0o700, exist_ok=True)
    if not _regular(folder, directory=True):
        raise ValueError(f"Managed engine directory cannot be a link: {folder}")
    return folder / f"{engine}.jar"


def _reuse(destination: Path, size: int, digest: str) -> bool:
    if not os.path.lexists(destination):
        return False
    _verify(destination, size, digest)
    return True


def _publish(candidate: Path, destination: Path, size: int, digest: str) -> None:
    # Both operations fail if a different process has already created the destination.
    try:
        if os.name == "nt":
            candidate.rename(destination)
        else:
            destination.hardlink_to(candidate)
    except FileExistsError:
        _verify(destination, size, digest)


def ensure_jadx(root: Path, source: Path | None = None) -> Path:
    """Return the verified JADX fat JAR, optionally importing a supplied official local copy."""
    destination = _destination(root, "jadx")
    if source is not None:
        _verify(source, JADX_JAR_BYTES, JADX_JAR_SHA256)
    if _reuse(destination, JADX_JAR_BYTES, JADX_JAR_SHA256):
        return destination
    with tempfile.TemporaryDirectory(prefix=".install-", dir=destination.parent) as folder:
        candidate = Path(folder) / "jadx.jar"
        if source is not None:
            with source.open("rb") as stream:
                _copy_checked(stream, candidate, JADX_JAR_BYTES, JADX_JAR_SHA256)
        else:
            archive = Path(folder) / "jadx.zip"
            _download(JADX_URL, archive, JADX_ARCHIVE_BYTES, JADX_ARCHIVE_SHA256)
            try:
                with ZipFile(archive) as distribution:
                    members = [
                        item for item in distribution.infolist() if item.filename == JADX_MEMBER
                    ]
                    if len(members) != 1 or members[0].file_size != JADX_JAR_BYTES:
                        raise ValueError(
                            "The official JADX distribution JAR is missing, duplicated or has the wrong size."
                        )
                    with distribution.open(members[0]) as stream:
                        _copy_checked(stream, candidate, JADX_JAR_BYTES, JADX_JAR_SHA256)
            except BadZipFile as exc:
                raise ValueError("Invalid JADX distribution ZIP.") from exc
        _publish(candidate, destination, JADX_JAR_BYTES, JADX_JAR_SHA256)
    return destination


def ensure_apktool(root: Path) -> Path:
    """Return the verified standalone Apktool JAR."""
    from .smali_analysis import APKTOOL_BYTES, APKTOOL_SHA256, APKTOOL_VERSION

    destination = _destination(root, "apktool")
    if _reuse(destination, APKTOOL_BYTES, APKTOOL_SHA256):
        return destination
    url = f"https://github.com/iBotPeaches/Apktool/releases/download/v{APKTOOL_VERSION}/apktool_{APKTOOL_VERSION}.jar"
    with tempfile.TemporaryDirectory(prefix=".install-", dir=destination.parent) as folder:
        candidate = Path(folder) / "apktool.jar"
        _download(url, candidate, APKTOOL_BYTES, APKTOOL_SHA256)
        _publish(candidate, destination, APKTOOL_BYTES, APKTOOL_SHA256)
    return destination
