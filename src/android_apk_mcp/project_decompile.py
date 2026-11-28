from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
import unicodedata
import zlib
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from .android_manifest import MAX_MANIFEST_BYTES, decode_resource_xml, inspect_manifest
from .apk_library import BUFFER, MAX_APK, MAX_ENTRIES, RELEASE_ID, ApkLibrary, _check_zip_stream
from .dex_reader import MAX_DEX_BYTES
from .native_analysis import MAX_ARTIFACT_BYTES, ElfError, _read_elf
from .release_analysis import DEX, NATIVE

SCHEMA = "android-apk-mcp/project-1"
MAX_FILES = 8_192
MAX_BYTES = 384 * 1024**2
MAX_MEMBER_BYTES = 128 * 1024**2
MAX_INDEX_BYTES = 128 * 1024**2
MAX_DEX_ITEMS = 50_000
MAX_DEX_PARSE_BYTES = 256 * 1024**2
TIME_LIMIT = 300

LINK_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
INVALID_MEMBER = re.compile(r"[\\:\x00-\x1f\x7f]")


def _json(data) -> bytes:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def _deadline(at: float) -> None:
    if time.monotonic() >= at:
        raise ValueError("Project analysis exceeded its time limit. No result was published.")


def _linked(metadata: os.stat_result) -> bool:
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & LINK_FLAG
    )


def _sha256(stream, at: float, limit: int) -> str:
    digest = hashlib.sha256()
    count = 0
    while block := stream.read(BUFFER):
        _deadline(at)
        count += len(block)
        if count > limit:
            raise ValueError("File exceeds its project analysis size limit.")
        digest.update(block)
    return digest.hexdigest()


def _file_identity(metadata: os.stat_result) -> tuple:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


@contextmanager
def _archive(library: ApkLibrary, digest: str, at: float):
    path = library._object_path(digest)
    metadata = path.lstat()
    if _linked(metadata) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_APK:
        raise ValueError("Expected a bounded regular APK in the library.")
    try:
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_size != metadata.st_size
                or _file_identity(path.lstat()) != _file_identity(metadata)
            ):
                raise ValueError("Stored APK changed before analysis.")
            if _sha256(stream, at, MAX_APK) != digest:
                raise ValueError("Stored APK checksum does not match its release.")
            _check_zip_stream(stream)
            stream.seek(0)
            with ZipFile(stream) as archive:
                yield archive
            if _file_identity(os.fstat(stream.fileno())) != _file_identity(opened):
                raise ValueError("Stored APK changed during analysis.")
    except BadZipFile as error:
        raise ValueError("Unsupported or damaged APK archive.") from error


def _members(archive: ZipFile, expected: dict, at: float) -> list:
    entries = {}
    files = {}
    members = archive.infolist()
    if len(members) > MAX_ENTRIES:
        raise ValueError("APK exceeds the project member count limit.")
    for member in members:
        _deadline(at)
        directory = member.is_dir()
        name = member.orig_filename.removesuffix("/") if directory else member.orig_filename
        parts = name.split("/")
        mode = stat.S_IFMT(member.external_attr >> 16)
        if (
            member.filename != member.orig_filename
            or not 0 < len(name) <= 1_024
            or len(parts) > 32
            or INVALID_MEMBER.search(name)
            or any(part in {"", ".", ".."} or part.endswith((" ", ".")) for part in parts)
            or mode not in {0, stat.S_IFDIR if directory else stat.S_IFREG}
            or (directory and member.file_size)
        ):
            raise ValueError("APK contains an unsafe ZIP member.")
        key = unicodedata.normalize("NFC", name).casefold()
        if key in entries:
            raise ValueError("APK contains duplicate or colliding ZIP members.")
        entries[key] = directory
        if not directory:
            files[name] = member
    for key in entries:
        prefix = key
        while "/" in prefix:
            prefix = prefix.rsplit("/", 1)[0]
            if entries.get(prefix) is False:
                raise ValueError("APK ZIP member conflicts with an ancestor file.")
    if {name: [item.file_size, item.CRC] for name, item in files.items()} != expected:
        raise ValueError("APK members differ from the archived release inventory.")
    return [files[name] for name in sorted(files)]


class _Project:
    def __init__(self, root: Path, release_id: str, deadline: float):
        self.root = root
        self.deadline = deadline
        self.artifacts = {}
        self.index = (root / "index.json").open("xb")
        self.index.write(_json({"release_id": release_id, "schema": SCHEMA})[:-1] + b',"items":[')
        self.counts = Counter()
        self.statuses = Counter()
        self.artifact_bytes = 0
        self.indexed_dex = 0
        self.dex_bytes = 0
        self.manifests = []

    def row(self, row: dict) -> None:
        _deadline(self.deadline)
        key = [row["split"], row["member"], row["kind"], row.get("identifier")]
        match = row.get("path")
        encoded = _json(
            {
                "id": hashlib.sha256(_json(key)).hexdigest(),
                "path": match,
                "sha256": self.artifacts.get(match, {}).get("sha256"),
                **row,
            }
        )
        if self.index.tell() + len(encoded) + 4 > MAX_INDEX_BYTES:
            raise ValueError("Project index exceeds its size limit. No result was published.")
        if self.counts:
            self.index.write(b",\n")
        self.index.write(encoded)
        self.counts[row["kind"]] += 1
        self.statuses[row["status"]] += 1

    def reserve(self, path: str, size: int) -> Path | None:
        if len(self.artifacts) >= MAX_FILES or self.artifact_bytes + size > MAX_BYTES:
            return None
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def record(self, path: str, size: int, digest: str) -> None:
        self.artifacts[path] = {"bytes": size, "sha256": digest}
        self.artifact_bytes += size

    def save(self, path: str, payload: bytes) -> bool:
        target = self.reserve(path, len(payload))
        if target is None:
            return False
        with target.open("xb") as stream:
            stream.write(payload)
        self.record(path, len(payload), hashlib.sha256(payload).hexdigest())
        return True

    def copy(self, archive: ZipFile, member, path: str) -> tuple[Path | None, str | None]:
        target = self.reserve(path, member.file_size)
        if target is None:
            return None, None
        digest = hashlib.sha256()
        count = 0
        magic = b""
        try:
            with archive.open(member) as source, target.open("xb") as dest:
                while block := source.read(BUFFER):
                    _deadline(self.deadline)
                    count += len(block)
                    if count > member.file_size:
                        raise BadZipFile("Member exceeds its declared size.")
                    if not magic:
                        magic = block[:16]
                    dest.write(block)
                    digest.update(block)
                if count != member.file_size:
                    raise BadZipFile("Member length differs from its declared size.")
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        self.record(path, count, digest.hexdigest())
        return target, _file_type(magic)


def _file_type(magic: bytes) -> str:
    for signature, media in (
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF8", "image/gif"),
        (b"%PDF-", "application/pdf"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x7fELF", "application/x-elf"),
    ):
        if magic.startswith(signature):
            return media
    return "application/octet-stream"


def _kind(name: str) -> str:
    if name == "AndroidManifest.xml":
        return "manifest"
    if DEX.fullmatch(name):
        return "dex"
    if NATIVE.fullmatch(name):
        return "native"
    if name == "resources.arsc" or name.startswith("res/"):
        return "resource"
    if name.startswith("assets/"):
        return "asset"
    return "member"


def _read_member(archive: ZipFile, member, at: float) -> bytes:
    with archive.open(member) as stream:
        result = bytearray()
        while block := stream.read(BUFFER):
            _deadline(at)
            result.extend(block)
            if len(result) > member.file_size:
                raise BadZipFile("Member exceeds its declared size.")
        if len(result) != member.file_size:
            raise BadZipFile("Member length differs from its declared size.")
    return bytes(result)


def _xml(project: _Project, archive: ZipFile, member, row: dict, group: str, number: int) -> dict:
    if member.file_size > MAX_MANIFEST_BYTES:
        return {"status": "skipped_by_limit", "reason": "xml_size_limit"}
    payload = _read_member(archive, member, project.deadline)
    decoded, unresolved = decode_resource_xml(payload)
    if row["kind"] == "manifest":
        path = f"manifest/{group}/AndroidManifest.xml"
        declaration = inspect_manifest(payload)
    else:
        path = f"resources/{group}/{number:06d}.xml"
    if not project.save(path, decoded):
        return {"status": "skipped_by_limit", "reason": "artifact_budget"}
    if row["kind"] == "manifest":
        components = sorted(
            {(component["type"], component["name"]) for component in declaration["components"]}
        )
        permissions = declaration["permissions"]
        project.manifests.append(
            {
                "split": row["split"],
                "permissions": permissions,
                "components": [{"kind": kind, "name": name} for kind, name in components],
                "path": path,
            }
        )
        for permission in permissions:
            project.row(
                {
                    **row,
                    "kind": "permission",
                    "identifier": permission,
                    "engine": "builtin-android-xml",
                    "status": "declared",
                    "path": path,
                }
            )
        for kind, name in components:
            project.row(
                {
                    **row,
                    "kind": "component",
                    "identifier": f"{kind}:{name}",
                    "engine": "builtin-android-xml",
                    "status": "declared",
                    "path": path,
                }
            )
    return {
        "path": path,
        "engine": "builtin-android-xml",
        "status": "partial" if unresolved else "decoded",
        "unresolved_values": unresolved,
        "input_sha256": hashlib.sha256(payload).hexdigest(),
    }


def _dex(project: _Project, archive: ZipFile, member, row: dict) -> dict:
    from .dex_inventory import inventory_dex

    if (
        member.file_size > MAX_DEX_BYTES
        or project.dex_bytes + member.file_size > MAX_DEX_PARSE_BYTES
        or project.indexed_dex >= MAX_DEX_ITEMS
    ):
        return {"status": "skipped_by_limit", "reason": "dex_inventory_budget"}
    payload = _read_member(archive, member, project.deadline)
    project.dex_bytes += len(payload)
    digest = hashlib.sha256(payload).hexdigest()
    inventory = inventory_dex(payload, max_items=min(10_000, MAX_DEX_ITEMS - project.indexed_dex))
    for entry in inventory["items"]:
        project.row(
            {
                **row,
                **entry,
                "engine": "builtin-dex",
                "status": "inventory_only",
                "input_sha256": digest,
            }
        )
    project.indexed_dex += len(inventory["items"])
    return {
        "engine": "builtin-dex",
        "status": "inventory_only" if inventory["complete"] else "partial",
        "input_sha256": digest,
        **{key: value for key, value in inventory.items() if key.startswith("total_")},
        **({"reason": inventory["reason"]} if inventory.get("reason") else {}),
    }


def _materialize(project: _Project, archive: ZipFile, member, row: dict, group: str, number: int):
    kind, name = row["kind"], row["member"]
    if kind == "member":
        return {"status": "inventoried"}
    if member.compress_type not in {ZIP_STORED, ZIP_DEFLATED} or member.flag_bits & 1:
        return {"status": "failed", "reason": "unsupported_zip_encoding"}
    if kind == "manifest" or (kind == "resource" and name.endswith(".xml")):
        return _xml(project, archive, member, row, group, number)
    if kind == "dex":
        return _dex(project, archive, member, row)
    if member.file_size > MAX_MEMBER_BYTES:
        return {"status": "skipped_by_limit", "reason": "member_size_limit"}
    if kind == "native":
        abi = name.split("/")[1]
        safe_abi = abi if re.fullmatch(r"[a-z0-9_-]{1,32}", abi) else "other"
        path = f"native/{safe_abi}/{group}/{number:06d}.so"
    else:
        folder = "assets" if kind == "asset" else "resources"
        suffix = ".arsc" if name == "resources.arsc" else ".bin"
        path = f"{folder}/{group}/{number:06d}{suffix}"
    target, media = project.copy(archive, member, path)
    if target is None:
        return {"status": "skipped_by_limit", "reason": "artifact_budget"}
    result = {"status": "copied", "path": path, "media_type": media}
    if name == "resources.arsc":
        result.update(status="partial", reason="compiled_table_preserved")
    if kind == "native":
        result.update(status="partial", reason="native_library_preserved")
        try:
            metadata = _json(_read_elf(target, abi)) + b"\n"
        except ElfError:
            result.update(reason="unsupported_elf_metadata")
        else:
            metadata_path = path.removesuffix(".so") + ".json"
            if len(metadata) <= MAX_ARTIFACT_BYTES and project.save(metadata_path, metadata):
                result.update(
                    engine="builtin-elf", metadata_path=metadata_path, reason="elf_metadata_only"
                )
    return result


def _build(project: _Project, library: ApkLibrary, release: dict) -> dict:
    for part_index, (split, part) in enumerate(sorted(release["parts"].items())):
        group = f"split-{part_index:03d}" if split else "base"
        digest = part["sha256"]
        with _archive(library, digest, project.deadline) as archive:
            members = _members(archive, part["entries"], project.deadline)
            for number, member in enumerate(members, start=1):
                _deadline(project.deadline)
                row = {
                    "split": split or None,
                    "apk_sha256": digest,
                    "member": member.filename,
                    "input_bytes": member.file_size,
                    "kind": _kind(member.filename),
                    "engine": "zip",
                }
                try:
                    outcome = _materialize(project, archive, member, row, group, number)
                except (BadZipFile, EOFError, RuntimeError, zlib.error):
                    outcome = {"status": "failed", "reason": "unreadable_member"}
                except ValueError:
                    _deadline(project.deadline)
                    if row["kind"] not in {"manifest", "resource", "dex"}:
                        raise
                    outcome = {"status": "failed", "reason": "unsupported_or_invalid_format"}
                project.row({**row, **outcome})
    project.index.write(b"]}\n")
    if project.manifests:
        merged = {
            "scope": "declared_split_union",
            "permissions": sorted(
                {value for part in project.manifests for value in part["permissions"]}
            ),
            "splits": project.manifests,
        }
        project.save("manifest/merged.json", _json(merged) + b"\n")
    return {
        "schema": SCHEMA,
        "release_id": release["id"],
        "coverage_complete": False,
        "phase": "static_inventory",
        "item_counts": dict(project.counts),
        "status_counts": dict(project.statuses),
        "pending_stages": [
            "java",
            "smali",
            "dex_ir",
            "resource_table_decode",
            "frameworks",
            "signing",
            "cross_references",
        ],
    }


def _integrity(root: Path, release_id: str, project: _Project, coverage: dict) -> None:
    (root / "coverage.json").write_bytes(_json(coverage) + b"\n")
    for name in ("coverage.json", "index.json"):
        with (root / name).open("rb") as stream:
            digest = _sha256(stream, project.deadline, MAX_INDEX_BYTES)
        project.artifacts[name] = {"bytes": (root / name).stat().st_size, "sha256": digest}
    (root / "integrity.json").write_bytes(
        _json({"schema": SCHEMA, "release_id": release_id, "files": project.artifacts}) + b"\n"
    )


def _load_cache(root: Path, release_id: str, at: float) -> dict:
    def invalid() -> ValueError:
        return ValueError(
            "Existing project directory failed integrity checks. Choose another output."
        )

    manifest = root / "integrity.json"
    try:
        if _linked(root.lstat()) or not root.is_dir():
            raise invalid()
        metadata = manifest.lstat()
        if (
            _linked(metadata)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size > 4 * 1024**2
        ):
            raise invalid()
        document = json.loads(manifest.read_bytes())
        if document["schema"] != SCHEMA or document["release_id"] != release_id:
            raise invalid()
        expected = document["files"]
        if not isinstance(expected, dict) or not 2 <= len(expected) <= MAX_FILES + 2:
            raise invalid()
        seen = set()
        total = 0
        directories = 0
        pending = [root]
        while pending:
            directory = pending.pop()
            for path in directory.iterdir():
                _deadline(at)
                source = path.lstat()
                if _linked(source):
                    raise invalid()
                if stat.S_ISDIR(source.st_mode):
                    directories += 1
                    if directories > MAX_FILES * 3 + 10 or len(path.relative_to(root).parts) > 4:
                        raise invalid()
                    pending.append(path)
                    continue
                if not stat.S_ISREG(source.st_mode):
                    raise invalid()
                if path == manifest:
                    continue
                name = path.relative_to(root).as_posix()
                record = expected.get(name)
                total += source.st_size
                if (
                    not isinstance(record, dict)
                    or source.st_size != record["bytes"]
                    or total > MAX_BYTES + MAX_INDEX_BYTES + 64 * 1024
                ):
                    raise invalid()
                with path.open("rb") as stream:
                    if _sha256(stream, at, source.st_size) != record["sha256"]:
                        raise invalid()
                seen.add(name)
        if seen != set(expected) or not {"coverage.json", "index.json"} <= seen:
            raise invalid()
        coverage_path = root / "coverage.json"
        if coverage_path.stat().st_size > 64 * 1024:
            raise invalid()
        coverage = json.loads(coverage_path.read_bytes())
        if coverage["schema"] != SCHEMA or coverage["release_id"] != release_id:
            raise invalid()
        return coverage
    except (
        OSError,
        KeyError,
        TypeError,
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
    ) as exc:
        raise invalid() from exc


def decompile_release(library: ApkLibrary, release_id: str, *, out: Path | None = None) -> dict:
    """Build the bounded static project inventory for an archived APK release."""
    release = library._load(release_id)
    if not RELEASE_ID.fullmatch(release_id) or release["id"] != release_id:
        raise ValueError("Release ID does not match its archive record.")
    at = time.monotonic() + TIME_LIMIT
    output = (out if out is not None else library.root / "projects").absolute()
    if output != output.resolve() or any(
        os.path.lexists(parent) and _linked(parent.lstat()) for parent in (output, *output.parents)
    ):
        raise ValueError("Project output must be a local directory without links.")
    output.mkdir(parents=True, exist_ok=True)
    target = output / release_id
    if os.path.lexists(target):
        coverage = _load_cache(target, release_id, at)
        return {**coverage, "directory": str(target), "cache_hit": True}
    with tempfile.TemporaryDirectory(prefix=".work-", dir=output) as temporary:
        staged = Path(temporary) / "p"
        staged.mkdir()
        project = _Project(staged, release_id, at)
        with project.index:
            coverage = _build(project, library, release)
        _integrity(staged, release_id, project, coverage)
        _deadline(at)
        if not os.path.lexists(target):
            try:
                staged.rename(target)
            except OSError:
                if not os.path.lexists(target):
                    raise
            else:
                return {**coverage, "directory": str(target), "cache_hit": False}
        return {**_load_cache(target, release_id, at), "directory": str(target), "cache_hit": True}
