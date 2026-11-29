"""Copy the verified, uncompressed files of an APK set into a portable workspace."""

from __future__ import annotations

import hashlib
import re
import shutil
import zlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile, ZipInfo

from .apk_library import BUFFER, MAX_RELEASE, MAX_RELEASE_ENTRIES, ApkLibrary
from .project_decompile import _archive, _deadline, _members, _sha256

# Relative paths remain legible on common Windows and Unix filesystems.
# A mapped filename never overlaps the direct tree: '~' is reserved here.
PORTABLE_COMPONENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.() -]{0,99}")
DOS_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.IGNORECASE)
MAX_TREE_PATH = 160


def _relative_name(name: str, number: int, used_paths: dict[str, str]) -> str:
    parts = name.split("/")
    if len(name) <= MAX_TREE_PATH and all(
        PORTABLE_COMPONENT.fullmatch(part)
        and not DOS_DEVICE.fullmatch(part.partition(".")[0].rstrip(" "))
        for part in parts
    ):
        # Reserve both directories and the final filename. Optimized resource
        # names such as res/2F.xml and res/2f.xml can coexist in one APK.
        prefixes = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
        if all(used_paths.get(prefix.lower(), prefix) == prefix for prefix in prefixes):
            for prefix in prefixes:
                used_paths[prefix.lower()] = prefix
            return name
    return f"~mapped/{number:06d}.bin"


def _copy_member(archive: ZipFile, member: ZipInfo, target: Path, deadline: float) -> str:
    if member.compress_type not in {ZIP_STORED, ZIP_DEFLATED} or member.flag_bits & 1:
        raise ValueError("unsupported ZIP encoding")
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    with archive.open(member) as source, target.open("xb") as dest:
        while chunk := source.read(BUFFER):
            _deadline(deadline)
            size += len(chunk)
            if size > member.file_size:
                raise ValueError("expanded data exceeds declared length")
            dest.write(chunk)
            digest.update(chunk)
    if size != member.file_size or target.stat().st_size != size:
        raise ValueError("size verification failed")
    with target.open("rb") as saved:
        if _sha256(saved, deadline, size) != digest.hexdigest():
            raise ValueError("SHA-256 readback verification failed")
    return digest.hexdigest()


def extract_members(library: ApkLibrary, release: dict, root: Path, deadline: float) -> dict:
    """Create raw/ in the caller's private staging directory, or remove it on failure."""
    raw = root / "raw"
    raw.mkdir()
    files = []
    total = 0
    try:
        for index, (split, part) in enumerate(sorted(release["parts"].items())):
            group = f"split-{index:03d}" if split else "base"
            used_paths: dict[str, str] = {}
            with _archive(library, part["sha256"], deadline) as archive:
                members = _members(archive, part["entries"], deadline)
                if len(files) + len(members) > MAX_RELEASE_ENTRIES:
                    raise ValueError("Portable project exceeds its extracted file count limit.")
                if total + sum(member.file_size for member in members) > MAX_RELEASE:
                    raise ValueError("Portable project exceeds its uncompressed size limit.")
                for number, member in enumerate(members, start=1):
                    _deadline(deadline)
                    name = _relative_name(member.filename, number, used_paths)
                    relative = Path("raw", group, name)
                    try:
                        digest = _copy_member(archive, member, root / relative, deadline)
                    except (
                        OSError,
                        BadZipFile,
                        ValueError,
                        EOFError,
                        RuntimeError,
                        zlib.error,
                    ) as e:
                        raise ValueError(
                            f"Could not export {split or 'base'}/{member.filename}: {e}"
                        ) from e
                    total += member.file_size
                    files.append(
                        {
                            "split": split or None,
                            "member": member.filename,
                            "path": relative.as_posix(),
                            "sha256": digest,
                            "bytes": member.file_size,
                        }
                    )
        return {"files": files, "member_count": len(files), "bytes": total}
    except BaseException:
        shutil.rmtree(raw)
        raise
