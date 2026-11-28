from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import struct
import tempfile
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO
from zipfile import BadZipFile, ZipFile

from .android_manifest import inspect_manifest

MAX_APK = 2 * 1024**3
MAX_RELEASE = 4 * 1024**3
MAX_SPLITS = 96
MAX_ENTRIES = 60_000
MAX_RELEASE_ENTRIES = 200_000
MAX_DIRECTORY = 16 * 1024**2
MAX_MANIFEST = 4 * 1024**2
BUFFER = 1024**2
RELEASE_ID = re.compile(r"[0-9a-f]{64}")


def _check_zip_directory(path: Path) -> None:
    with path.open("rb") as archive:
        _check_zip_stream(archive)


def _check_zip_stream(archive: BinaryIO) -> None:
    # Limit central-directory allocation before ZipFile reads it.
    eocd = struct.Struct("<4s4H2IH")
    archive_size = archive.seek(0, os.SEEK_END)
    archive.seek(max(0, archive_size - (65_535 + eocd.size + 20)))
    tail = archive.read()
    index = tail.rfind(b"PK\x05\x06")
    if index < 0 or index + eocd.size > len(tail):
        raise ValueError("APK ZIP directory is missing.")
    _, disk, central_disk, disk_count, count, size, start, comment = eocd.unpack_from(tail, index)
    end = archive_size - len(tail) + index
    if (
        index + eocd.size + comment != len(tail)
        or disk
        or central_disk
        or disk_count != count
        or count > MAX_ENTRIES
        or size > MAX_DIRECTORY
        or start + size != end
        or (index >= 20 and tail[index - 20 : index - 16] == b"PK\x06\x07")
    ):
        raise ValueError("APK central directory is too large or has an unsupported layout.")


def _inventory(path: Path) -> dict:
    try:
        _check_zip_directory(path)
        with ZipFile(path) as apk:
            members = apk.infolist()
            if len(members) > MAX_ENTRIES:
                raise ValueError("APK has too many entries.")
            entries = {}
            for member in members:
                if member.is_dir():
                    continue
                name = member.filename
                parts = PurePosixPath(name).parts
                if (
                    not parts
                    or len(name) > 1024
                    or parts[0] == "/"
                    or ".." in parts
                    or "\\" in name
                    or ":" in name
                    or any(ord(c) < 32 or ord(c) == 127 for c in name)
                    or name in entries
                ):
                    raise ValueError("APK contains an invalid or duplicate entry name.")
                entries[name] = [member.file_size, member.CRC]
            if "AndroidManifest.xml" not in entries:
                raise ValueError("AndroidManifest.xml is missing.")
            if entries["AndroidManifest.xml"][0] > MAX_MANIFEST:
                raise ValueError("AndroidManifest.xml exceeds 4 MiB.")
            with apk.open("AndroidManifest.xml") as manifest_file:
                manifest = inspect_manifest(manifest_file.read(MAX_MANIFEST + 1))
    except (BadZipFile, NotImplementedError, RuntimeError) as error:
        raise ValueError("Unsupported or damaged APK archive.") from error

    native = [name for name in entries if re.fullmatch(r"lib/[^/]+/[^/]+\.so", name)]
    frameworks = []
    if any(name.endswith("/libflutter.so") for name in native) or any(
        name.startswith("assets/flutter_assets/") for name in entries
    ):
        frameworks.append("Flutter")
    if (
        any(name.endswith("/libreactnative.so") for name in native)
        or "assets/index.android.bundle" in entries
    ):
        frameworks.append("React Native")
    if any(name.endswith("/libunity.so") for name in native):
        frameworks.append("Unity")
    return {
        "manifest": manifest,
        "entries": entries,
        "abis": sorted({name.split("/")[1] for name in native}),
        "framework_hints": frameworks,
        "dex_count": sum(bool(re.fullmatch(r"classes[0-9]*\.dex", name)) for name in entries),
    }


def _page(count: int, offset: int) -> tuple[int, int]:
    if not 1 <= count <= 500 or not 0 <= offset <= 10_000_000:
        raise ValueError("Use a limit of 1–500 and an offset of 0–10000000.")
    return count, offset


class ApkLibrary:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.inbox = self._directory("inbox")
        self.objects = self._directory("objects")
        self.exports = self._directory("exports")
        self.db = self.root / "library.sqlite3"
        if self.db.resolve().parent != self.root or self.db.is_symlink():
            raise ValueError("Library database must be a local file in the library.")
        with self.connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS releases (
                    id TEXT PRIMARY KEY, package TEXT NOT NULL,
                    created TEXT NOT NULL, summary TEXT NOT NULL, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS releases_package ON releases(package, created);
                CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY, release_id TEXT NOT NULL REFERENCES releases(id),
                    title TEXT NOT NULL, behavior TEXT NOT NULL, evidence TEXT NOT NULL
                );
            """
            )

    def _directory(self, name: str) -> Path:
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        if directory.resolve() != directory:
            raise ValueError(f"Library folder {name} must be local to the library.")
        return directory

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.db, timeout=15)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db
        finally:
            db.close()

    def inbox_path(self, filename: str) -> Path:
        if not filename or filename in {".", ".."} or re.search(r"[/\\:\x00-\x1f]", filename):
            raise ValueError("Use a file name from the inbox.")
        path = self.inbox / filename
        if path.resolve().parent != self.inbox or path.is_symlink():
            raise ValueError("File must be inside the inbox.")
        return path

    def list_inbox(self, limit: int = 50, offset: int = 0) -> dict:
        limit, offset = _page(limit, offset)
        names = sorted(
            item.name
            for item in self.inbox.iterdir()
            if item.suffix.lower() == ".apk"
            and item.is_file()
            and not item.is_symlink()
            and item.resolve().parent == self.inbox
        )
        return {"total": len(names), "files": names[offset : offset + limit]}

    def import_inbox(self, filenames: list[str]) -> dict:
        return self.import_release([self.inbox_path(name) for name in filenames])

    def import_release(self, paths: list[Path], *, expected_package: str | None = None) -> dict:
        if not 1 <= len(paths) <= MAX_SPLITS:
            raise ValueError(f"Provide 1–{MAX_SPLITS} APK files for a release.")
        total = 0
        entries = 0
        entry_name_bytes = 0
        splits = {}
        with tempfile.TemporaryDirectory(prefix="import-", dir=self.root) as directory:
            for index, source in enumerate(paths):
                if source.suffix.lower() != ".apk" or not source.is_file():
                    raise ValueError(f"Input {index + 1} must be an existing APK file.")
                snapshot = Path(directory) / f"{index}.apk"
                digest = hashlib.sha256()
                size = 0
                with source.open("rb") as reader, snapshot.open("wb") as output:
                    while chunk := reader.read(BUFFER):
                        size += len(chunk)
                        total += len(chunk)
                        if size > MAX_APK or total > MAX_RELEASE:
                            raise ValueError("APK exceeds 2 GiB or release exceeds 4 GiB.")
                        digest.update(chunk)
                        output.write(chunk)
                part = _inventory(snapshot)
                entries += len(part["entries"])
                entry_name_bytes += sum(len(name.encode("utf-8")) for name in part["entries"])
                if entries > MAX_RELEASE_ENTRIES or entry_name_bytes > 12 * 1024**2:
                    raise ValueError("Release file inventory is too large.")
                actual_split = part["manifest"]["split"]
                if actual_split is not None and not re.fullmatch(
                    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}", actual_split
                ):
                    raise ValueError("Invalid APK split name.")
                split = actual_split or ""
                if split in splits:
                    raise ValueError(
                        "Release must have one base APK and at most one APK per split."
                    )
                part.update(sha256=digest.hexdigest(), bytes=size)
                splits[split] = (snapshot, part)

            if "" not in splits:
                raise ValueError("Include the base APK with the split APKs.")
            base = splits[""][1]["manifest"]
            package = base["package"]
            if not package:
                raise ValueError("Base APK does not declare a package.")
            if expected_package is not None and package != expected_package:
                raise ValueError("The exported APK does not match the selected Android package.")
            if any(
                part["manifest"]["package"] != package
                or part["manifest"]["version_code"] != base["version_code"]
                for _, part in splits.values()
            ):
                raise ValueError("Base APK and splits must have the same package and version code.")
            parts = {key: splits[key][1] for key in sorted(splits)}
            identity = json.dumps([(key, part["sha256"]) for key, part in parts.items()])
            release_id = hashlib.sha256(identity.encode()).hexdigest()
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            payload = {"id": release_id, "created_at": stamp, "package": package, "parts": parts}
            summary = self._summary(payload)
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                previous = db.execute(
                    "SELECT summary FROM releases WHERE id=?", (release_id,)
                ).fetchone()
                for snapshot, part in splits.values():
                    target = self._object_path(part["sha256"])
                    if target.exists():
                        self._verify_object(target, part["sha256"])
                    else:
                        os.replace(snapshot, target)
                if previous:
                    return json.loads(previous[0])
                db.execute(
                    "INSERT INTO releases (id, package, created, summary, payload) VALUES (?, ?, ?, ?, ?)",
                    (
                        release_id,
                        package,
                        stamp,
                        json.dumps(summary, ensure_ascii=False),
                        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                    ),
                )
        return summary

    def _load(self, release_id: str) -> dict:
        if not RELEASE_ID.fullmatch(release_id):
            raise ValueError("Use the full release ID returned by list_releases.")
        with self.connection() as db:
            row = db.execute("SELECT payload FROM releases WHERE id=?", (release_id,)).fetchone()
        if row is None:
            raise ValueError("Release not found.")
        return json.loads(row[0])

    @staticmethod
    def _summary(payload: dict, detailed: bool = False) -> dict:
        parts = payload["parts"]
        base = parts[""]["manifest"]
        summary = {
            "id": payload["id"],
            "package": payload["package"],
            "created_at": payload["created_at"],
            "version_name": base["version_name"],
            "version_code": base["version_code"],
            "min_sdk": base["min_sdk"],
            "target_sdk": base["target_sdk"],
            "bytes": sum(part["bytes"] for part in parts.values()),
            "apk_count": len(parts),
            "framework_hints": sorted(
                {f for part in parts.values() for f in part["framework_hints"]}
            ),
            "abis": sorted({abi for part in parts.values() for abi in part["abis"]}),
        }
        if detailed:
            summary["apks"] = [
                {
                    "split": key or None,
                    "sha256": part["sha256"],
                    "bytes": part["bytes"],
                    "files": len(part["entries"]),
                    "dex_count": part["dex_count"],
                    "manifest_format": part["manifest"]["format"],
                }
                for key, part in parts.items()
            ]
            summary["permission_count"] = len(ApkLibrary._permissions(payload))
            summary["component_count"] = len(ApkLibrary._components(payload))
            launchers = sorted(
                {name for part in parts.values() for name in part["manifest"]["launchers"]}
            )
            summary["launcher_count"] = len(launchers)
            summary["launchers"] = launchers[:100]
        return summary

    def list_releases(self, package: str | None = None, limit: int = 20, offset: int = 0) -> dict:
        limit, offset = _page(limit, offset)
        where, args = (" WHERE package=?", (package,)) if package is not None else ("", ())
        with self.connection() as db:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM releases" + where, args).fetchone()[0]
            rows = db.execute(
                "SELECT summary FROM releases"
                + where
                + " ORDER BY created DESC, id LIMIT ? OFFSET ?",
                (*args, limit, offset),
            ).fetchall()
        return {"total": total, "releases": [json.loads(row[0]) for row in rows]}

    def inspect_release(self, release_id: str) -> dict:
        return self._summary(self._load(release_id), detailed=True)

    @staticmethod
    def _permissions(release: dict) -> set[str]:
        return {
            name for part in release["parts"].values() for name in part["manifest"]["permissions"]
        }

    @staticmethod
    def _components(release: dict) -> dict:
        return {
            (split, component["type"], component["name"]): component
            for split, part in release["parts"].items()
            for component in part["manifest"]["components"]
        }

    def list_manifest(
        self, release_id: str, section: str, limit: int = 50, offset: int = 0
    ) -> dict:
        limit, offset = _page(limit, offset)
        release = self._load(release_id)
        if section == "permissions":
            items = sorted(self._permissions(release))
        elif section == "components":
            items = [
                {"split": key[0] or None, **component}
                for key, component in sorted(self._components(release).items())
            ]
        else:
            raise ValueError("Section must be permissions or components.")
        return {"total": len(items), section: items[offset : offset + limit]}

    def list_files(
        self, release_id: str, split: str = "", prefix: str = "", limit: int = 50, offset: int = 0
    ) -> dict:
        limit, offset = _page(limit, offset)
        part = self._load(release_id)["parts"].get(split)
        if not part:
            raise ValueError("Unknown split. Use an empty split name for the base APK.")
        names = sorted(name for name in part["entries"] if name.startswith(prefix))
        return {
            "total": len(names),
            "split": split or None,
            "files": [
                {
                    "path": name,
                    "bytes": part["entries"][name][0],
                    "crc32": f"{part['entries'][name][1]:08x}",
                }
                for name in names[offset : offset + limit]
            ],
        }

    def compare(self, before_id: str, after_id: str, limit: int = 30) -> dict:
        limit, _ = _page(limit, 0)
        before, after = self._load(before_id), self._load(after_id)
        if before["package"] != after["package"]:
            raise ValueError("Compare releases belonging to the same Android package.")
        old_perms, new_perms = self._permissions(before), self._permissions(after)
        old_parts, new_parts = before["parts"], after["parts"]
        old_components, new_components = self._components(before), self._components(after)
        left, right = set(old_components), set(new_components)
        added, removed = [], []
        for key in sorted(right - left):
            added.append({"split": key[0] or None, **new_components[key]})
        for key in sorted(left - right):
            removed.append({"split": key[0] or None, **old_components[key]})
        changed = []
        for key in sorted(left & right):
            previous, current = old_components[key], new_components[key]
            # Earlier archives only contain fields captured by their parser version.
            if any(previous[field] != current[field] for field in previous.keys() & current.keys()):
                changed.append({"split": key[0] or None, "before": previous, "after": current})
        counts = Counter()
        files = []
        for split in sorted(old_parts.keys() | new_parts.keys()):
            old = old_parts.get(split, {}).get("entries", {})
            new = new_parts.get(split, {}).get("entries", {})
            for name in sorted(old.keys() | new.keys()):
                if old.get(name) == new.get(name):
                    continue
                status = "added" if name not in old else "removed" if name not in new else "changed"
                counts[status] += 1
                if len(files) < limit:
                    files.append({"split": split or None, "path": name, "status": status})
        return {
            "before": self._summary(before),
            "after": self._summary(after),
            "permissions_added": sorted(new_perms - old_perms)[:limit],
            "permissions_removed": sorted(old_perms - new_perms)[:limit],
            "permission_counts": {
                "added": len(new_perms - old_perms),
                "removed": len(old_perms - new_perms),
            },
            "components_added": added[:limit],
            "components_removed": removed[:limit],
            "components_changed": changed[:limit],
            "component_counts": {
                "added": len(added),
                "removed": len(removed),
                "changed": len(changed),
            },
            "splits_added": sorted(new_parts.keys() - old_parts.keys()),
            "splits_removed": sorted(old_parts.keys() - new_parts.keys()),
            "apks_changed": [
                key or None
                for key in sorted(old_parts.keys() & new_parts.keys())
                if old_parts[key]["sha256"] != new_parts[key]["sha256"]
            ],
            "file_counts": {key: counts[key] for key in ("added", "removed", "changed")},
            "sample_files": files,
            "comparison_basis": "APK SHA-256; member path, uncompressed size and ZIP CRC32",
        }

    def add_observation(self, release_id: str, title: str, behavior: str, evidence: str) -> dict:
        self._load(release_id)
        fields = (title.strip(), behavior.strip(), evidence.strip())
        if any(not field or len(field) > size for field, size in zip(fields, (120, 1600, 800))):
            raise ValueError(
                "Provide a title, behavior and evidence (up to 120, 1600 and 800 characters)."
            )
        with self.connection() as db:
            result = db.execute(
                "INSERT INTO observations (release_id, title, behavior, evidence) VALUES (?, ?, ?, ?)",
                (release_id, *fields),
            )
            return {"id": result.lastrowid, "release_id": release_id, "title": fields[0]}

    def implementation_brief(self, release_id: str, limit: int = 20, offset: int = 0) -> dict:
        limit, offset = _page(limit, offset)
        release = self.inspect_release(release_id)
        with self.connection() as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            rows = db.execute(
                "SELECT id, title, behavior, evidence FROM observations WHERE release_id=? ORDER BY id LIMIT ? OFFSET ?",
                (release_id, limit, offset),
            ).fetchall()
            total = db.execute(
                "SELECT COUNT(*) FROM observations WHERE release_id=?", (release_id,)
            ).fetchone()[0]
        return {
            "release": release,
            "observation_count": total,
            "recorded_behaviors": [dict(row) for row in rows],
            "implementation_guidance": (
                "Use observed inputs, outcomes and edge cases as acceptance criteria for your own implementation. "
                "Manifest entries describe declared components and permissions. "
                "Recorded behavior and evidence are supplied by the developer."
            ),
        }

    def _object_path(self, digest: str) -> Path:
        if not RELEASE_ID.fullmatch(digest):
            raise ValueError("Library contains an invalid APK digest.")
        path = self.objects / f"{digest}.apk"
        if path.resolve().parent != self.objects or path.is_symlink():
            raise ValueError("Library APK must be stored in the objects directory.")
        return path

    @staticmethod
    def _verify_object(path: Path, expected: str, output=None) -> None:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while block := source.read(BUFFER):
                digest.update(block)
                if output is not None:
                    output.write(block)
        if digest.hexdigest() != expected:
            raise ValueError(
                "Stored APK checksum does not match. Restore it from the original release."
            )

    def export_release(self, release_id: str) -> dict:
        release = self._load(release_id)
        with tempfile.TemporaryDirectory(prefix="export-", dir=self.exports) as directory:
            staged = Path(directory) / release_id
            staged.mkdir()
            files = []
            for number, (split, part) in enumerate(release["parts"].items()):
                name = f"split-{number:03}.apk" if split else "base.apk"
                with (staged / name).open("xb") as output:
                    self._verify_object(self._object_path(part["sha256"]), part["sha256"], output)
                files.append({"filename": name, "sha256": part["sha256"], "split": split or None})
            target = self.exports / release_id
            if target.resolve().parent != self.exports or target.is_symlink():
                raise ValueError("Export must stay inside the exports directory.")
            if not target.exists():
                try:
                    staged.rename(target)
                    return {"release_id": release_id, "directory": str(target), "files": files}
                except OSError:
                    if not target.exists():
                        raise
            if (
                target.resolve() != target
                or not target.is_dir()
                or {entry.name for entry in target.iterdir()}
                != {item["filename"] for item in files}
            ):
                raise ValueError("Export destination has unexpected files.")
            for item in files:
                previous = target / item["filename"]
                if previous.is_symlink() or previous.resolve().parent != target:
                    raise ValueError("Export contains a redirected APK file.")
                self._verify_object(previous, item["sha256"])
        return {"release_id": release_id, "directory": str(target), "files": files}
