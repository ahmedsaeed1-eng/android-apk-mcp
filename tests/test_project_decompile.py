import hashlib
import json
import stat
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.project_decompile import decompile_release


def write_apk(path: Path, members: list[tuple[str | ZipInfo, bytes]], *, split: str = "") -> Path:
    split_attribute = f' split="{split}"' if split else ""
    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="org.example.fixture" android:versionCode="7"{split_attribute}>'
        '<application android:label="Fixture"/></manifest>'
    )
    with ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        for name, contents in members:
            archive.writestr(name, contents)
    return path


class ProjectDecompileTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="apk-project-")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        self.library = ApkLibrary(self.root / "library")

    def add_release(self) -> str:
        base = write_apk(
            self.root / "base.apk",
            [
                ("assets/info.txt", b"base content"),
                (
                    "res/layout/fixture.xml",
                    b'<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"/>',
                ),
                ("other.bin", b"inventory metadata only"),
            ],
        )
        split = write_apk(
            self.root / "split.apk",
            [("assets/info.txt", b"split content")],
            split="feature.fixture",
        )
        return self.library.import_release([split, base])["id"]

    def test_archived_split_set_creates_deterministic_index_and_local_assets(self):
        release_id = self.add_release()
        first = decompile_release(self.library, release_id)
        output = Path(first["directory"])
        self.assertEqual(first["release_id"], release_id)
        self.assertEqual(output, self.library.root / "projects" / release_id)
        self.assertIs(first["cache_hit"], False)
        self.assertIsInstance(first["coverage_complete"], bool)

        index_contents = (output / "index.json").read_bytes()
        rows = json.loads(index_contents)["items"]
        for row in rows:
            self.assertTrue({"member", "kind", "split", "id", "status"} <= row.keys())
        entries = {(row["split"], row["member"]): row for row in rows}
        assets = [
            entries[key]
            for key in ((None, "assets/info.txt"), ("feature.fixture", "assets/info.txt"))
        ]
        self.assertNotEqual(assets[0]["id"], assets[1]["id"])
        self.assertNotEqual(assets[0]["path"], assets[1]["path"])
        for asset, contents in zip(assets, (b"base content", b"split content"), strict=True):
            self.assertEqual(asset["status"], "copied")
            path = Path(asset["path"])
            self.assertFalse(path.is_absolute())
            self.assertTrue((output / path).resolve().is_relative_to(output))
            self.assertEqual((output / path).read_bytes(), contents)
            self.assertEqual(asset["sha256"], hashlib.sha256(contents).hexdigest())
        self.assertIn(entries[(None, "res/layout/fixture.xml")]["status"], {"decoded", "partial"})
        self.assertEqual(entries[(None, "other.bin")]["status"], "inventoried")

        cached = decompile_release(self.library, release_id)
        self.assertIs(cached["cache_hit"], True)
        self.assertEqual(cached["directory"], first["directory"])
        self.assertEqual((output / "index.json").read_bytes(), index_contents)

        custom = self.root / "different-output"
        custom.mkdir()
        second = decompile_release(self.library, release_id, out=custom)
        self.assertIs(second["cache_hit"], False)
        self.assertEqual(Path(second["directory"]), custom / release_id)
        self.assertEqual((Path(second["directory"]) / "index.json").read_bytes(), index_contents)

    def test_cache_refuses_a_modified_asset_of_the_same_size(self):
        release_id = self.add_release()
        report = decompile_release(self.library, release_id)
        output = Path(report["directory"])
        rows = json.loads((output / "index.json").read_bytes())["items"]
        asset = next(row for row in rows if row["member"] == "assets/info.txt")
        path = output / asset["path"]
        modified = b"x" * path.stat().st_size
        path.write_bytes(modified)

        with self.assertRaises(ValueError):
            decompile_release(self.library, release_id)
        self.assertEqual(path.read_bytes(), modified)

    def test_limits_leave_explicit_rows_without_skipping_later_members(self):
        release = write_apk(
            self.root / "limited.apk",
            [("assets/large.bin", b"a" * 128), ("assets/small.bin", b"small")],
        )
        release_id = self.library.import_release([release])["id"]
        with patch("android_apk_mcp.project_decompile.MAX_MEMBER_BYTES", 64):
            report = decompile_release(self.library, release_id)
        index = json.loads((Path(report["directory"]) / "index.json").read_bytes())
        assets = {row["member"]: row for row in index["items"] if row["kind"] == "asset"}
        self.assertEqual(assets["assets/large.bin"]["status"], "skipped_by_limit")
        self.assertEqual(assets["assets/large.bin"]["reason"], "member_size_limit")
        self.assertIsNone(assets["assets/large.bin"]["path"])
        self.assertEqual(assets["assets/small.bin"]["status"], "copied")
        self.assertFalse(report["coverage_complete"])

    def test_modified_archived_apk_aborts_before_bundle_publication(self):
        release = write_apk(self.root / "verified.apk", [("assets/info.txt", b"sample")])
        release_id = self.library.import_release([release])["id"]
        source = release.read_bytes()
        digest = hashlib.sha256(source).hexdigest()
        archived = self.library.objects / f"{digest}.apk"
        archived.write_bytes(source.replace(b"sample", b"edited"))
        with self.assertRaisesRegex(ValueError, "checksum does not match"):
            decompile_release(self.library, release_id)
        self.assertFalse((self.library.root / "projects" / release_id).exists())

    def test_refuses_traversal_duplicate_alias_and_symlink_archive_members(self):
        symlink = ZipInfo("assets/link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = {
            "traversal": [("assets/../escaped.txt", b"traversal")],
            "duplicate": [("assets/fixture.txt", b"one"), ("assets/fixture.txt", b"two")],
            "noncanonical": [("assets//fixture.txt", b"alias")],
            "symlink": [(symlink, b"fixture.txt")],
        }
        for name, members in cases.items():
            with self.subTest(name=name), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                path = write_apk(self.root / f"{name}.apk", members)
                with self.assertRaises(ValueError):
                    release_id = self.library.import_release([path])["id"]
                    decompile_release(self.library, release_id)
        self.assertFalse((self.root / "escaped.txt").exists())
        self.assertEqual(list((self.library.root / "projects").glob("*/index.json")), [])
