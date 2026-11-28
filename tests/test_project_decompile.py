import hashlib
import json
import stat
import struct
import tempfile
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from test_arsc_reader import (
    PRIVATE_VALUE,
    configuration,
    resource_entry,
    resource_table,
    type_chunk,
)
from test_dex_inventory import DEMO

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
        self.assertEqual(output, self.library.root / "projects-v2" / release_id)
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

    def test_cache_rechecks_the_archived_apk(self):
        release = write_apk(self.root / "cached.apk", [("assets/info.txt", b"sample")])
        release_id = self.library.import_release([release])["id"]
        report = decompile_release(self.library, release_id)
        manifest = Path(report["directory"]) / "integrity.json"
        before = manifest.read_bytes()
        source = release.read_bytes()
        archived = self.library.objects / f"{hashlib.sha256(source).hexdigest()}.apk"
        archived.write_bytes(source.replace(b"sample", b"edited"))
        with self.assertRaisesRegex(ValueError, "checksum does not match"):
            decompile_release(self.library, release_id)
        self.assertEqual(manifest.read_bytes(), before)

    def test_project_publication_retries_a_transient_windows_sharing_error(self):
        release_id = self.add_release()
        target = self.library.root / "projects-v2" / release_id
        original_rename = Path.rename
        attempts = []

        def rename(source, destination):
            if destination == target:
                attempts.append(destination)
                if len(attempts) == 1:
                    raise PermissionError("File is temporarily locked.")
            return original_rename(source, destination)

        with (
            patch("android_apk_mcp.resource_analysis.os", SimpleNamespace(name="nt")),
            patch.object(Path, "rename", rename),
        ):
            report = decompile_release(self.library, release_id)
        self.assertEqual(len(attempts), 2)
        self.assertFalse(report["cache_hit"])
        self.assertTrue((target / "integrity.json").is_file())

    def test_schema_two_uses_a_separate_default_directory(self):
        release_id = self.add_release()
        old_root = self.library.root / "projects"
        old_project = old_root / release_id
        old_project.mkdir(parents=True)
        manifest = old_project / "integrity.json"
        old_data = json.dumps(
            {"schema": "android-apk-mcp/project-1", "release_id": release_id, "files": {}}
        ).encode()
        manifest.write_bytes(old_data)
        report = decompile_release(self.library, release_id)
        self.assertEqual(report["schema"], "android-apk-mcp/project-2")
        self.assertEqual(Path(report["directory"]), self.library.root / "projects-v2" / release_id)
        self.assertEqual(manifest.read_bytes(), old_data)
        with self.assertRaisesRegex(ValueError, "another schema"):
            decompile_release(self.library, release_id, out=old_root)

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

    @unittest.skipUnless(DEMO.is_file(), "Build the signed project APK fixture first.")
    def test_project_links_method_ir_and_resource_definitions_to_hashed_artifacts(self):
        with ZipFile(DEMO) as source:
            dex = source.read("classes.dex")
        arsc = resource_table(
            type_chunk(0, configuration(), struct.pack("<I", 0), resource_entry(0))
        )
        release = write_apk(
            self.root / "indexed.apk",
            [("classes.dex", dex), ("resources.arsc", arsc)],
        )
        release_id = self.library.import_release([release])["id"]
        report = decompile_release(self.library, release_id)
        directory = Path(report["directory"])
        rows = json.loads((directory / "index.json").read_bytes())["items"]
        method = next(
            row
            for row in rows
            if row.get("identifier")
            == "Lorg/mcp/demo/MainActivity;->onCreate(Landroid/os/Bundle;)V"
        )
        self.assertEqual(method["status"], "ir_only")
        body = (directory / method["path"]).read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), method["sha256"])
        self.assertTrue(any(block["successors"] for block in json.loads(body)["ir"]["blocks"]))
        self.assertEqual(report["dex_definitions"]["known_totals"]["methods"], 12)
        self.assertEqual(sum(report["method_status_counts"].values()), 12)

        (entry,) = [row for row in rows if row["kind"] == "resource_entry"]
        self.assertEqual(entry["qualified_name"], "org.example.resources:string/headline")
        table = (directory / entry["path"]).read_bytes()
        self.assertEqual(hashlib.sha256(table).hexdigest(), entry["sha256"])
        self.assertNotIn(PRIVATE_VALUE.encode(), table)
        self.assertEqual(report["resource_table_status_counts"], {"decoded": 1})

        with patch("android_apk_mcp.project_decompile.MAX_IR_METHODS", 1):
            limited = decompile_release(self.library, release_id, out=self.root / "limited")
        self.assertEqual(limited["method_status_counts"]["skipped_by_limit"], 11)
        self.assertFalse(limited["coverage_complete"])

    def test_modified_archived_apk_aborts_before_bundle_publication(self):
        release = write_apk(self.root / "verified.apk", [("assets/info.txt", b"sample")])
        release_id = self.library.import_release([release])["id"]
        source = release.read_bytes()
        digest = hashlib.sha256(source).hexdigest()
        archived = self.library.objects / f"{digest}.apk"
        archived.write_bytes(source.replace(b"sample", b"edited"))
        with self.assertRaisesRegex(ValueError, "checksum does not match"):
            decompile_release(self.library, release_id)
        self.assertFalse((self.library.root / "projects-v2" / release_id).exists())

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
        self.assertEqual(list((self.library.root / "projects-v2").glob("*/index.json")), [])
