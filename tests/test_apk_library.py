import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.apk_library import ApkLibrary


def write_fixture(path: Path, package="org.example.fixture", version=7, split=None, components=""):
    split_attribute = f' split="{split}"' if split else ""
    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="{package}" android:versionCode="{version}"{split_attribute}>'
        f'<application android:label="Library test fixture">{components}</application>'
        "</manifest>"
    )
    with ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", manifest)
        apk.writestr("assets/fixture.txt", "Original APK library test content")


class ApkLibraryTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="mcp-library-")
        self.addCleanup(workspace.cleanup)
        self.library = ApkLibrary(Path(workspace.name))

    def fixture(self, filename, **options):
        path = self.library.inbox / filename
        write_fixture(path, **options)
        return path

    def test_split_order_is_idempotent_and_export_keeps_each_original(self):
        base = self.fixture("original.apk")
        split = self.fixture("ar.apk", split="config.ar")
        release = self.library.import_inbox([split.name, base.name])
        repeat = self.library.import_inbox([base.name, split.name])
        self.assertEqual(release["id"], repeat["id"])
        self.assertEqual(self.library.list_releases()["total"], 1)
        self.assertEqual(release["apk_count"], 2)

        export = self.library.export_release(release["id"])
        sources = {None: base, "config.ar": split}
        self.assertEqual({item["split"] for item in export["files"]}, set(sources))
        for item in export["files"]:
            original = sources[item["split"]]
            path = Path(export["directory"]) / item["filename"]
            self.assertEqual(path.read_bytes(), original.read_bytes())
            digest = hashlib.sha256(original.read_bytes()).hexdigest()
            self.assertEqual(item["sha256"], digest)

    def test_missing_base_and_mixed_package_versions_leave_library_empty(self):
        base = self.fixture("base.apk")
        split = self.fixture("ar.apk", split="config.ar")
        foreign = self.fixture("foreign.apk", package="org.example.foreign", split="config.ar")
        newer = self.fixture("newer.apk", version=8, split="config.ar")
        for group in ([split.name], [base.name, foreign.name], [base.name, newer.name]):
            with self.subTest(group=group), self.assertRaises(ValueError):
                self.library.import_inbox(group)
            self.assertEqual(self.library.list_releases()["total"], 0)
            self.assertEqual(list(self.library.objects.iterdir()), [])

    def test_input_budget_prevents_publication(self):
        base = self.fixture("base.apk")
        with patch("android_apk_mcp.apk_library.MAX_APK", base.stat().st_size - 1):
            with self.assertRaisesRegex(ValueError, "APK exceeds"):
                self.library.import_inbox([base.name])
        self.assertEqual(self.library.list_releases()["total"], 0)
        self.assertEqual(list(self.library.objects.iterdir()), [])

    def test_reimport_restores_a_missing_apk_without_replacing_release_or_observations(self):
        base = self.fixture("base.apk")
        release = self.library.import_inbox([base.name])
        release_id = release["id"]
        self.library.add_observation(release_id, "Sample", "Shows a counter", "Fixture source")
        digest = hashlib.sha256(base.read_bytes()).hexdigest()
        (self.library.objects / f"{digest}.apk").unlink()

        with self.assertRaises(FileNotFoundError):
            self.library.export_release(release_id)
        self.assertEqual(list(self.library.exports.iterdir()), [])

        self.assertEqual(self.library.import_inbox([base.name]), release)
        self.assertEqual(self.library.list_releases()["total"], 1)
        self.assertEqual(self.library.implementation_brief(release_id)["observation_count"], 1)
        export = self.library.export_release(release_id)
        self.assertEqual((Path(export["directory"]) / "base.apk").read_bytes(), base.read_bytes())

    def test_component_comparison_tracks_changes_and_ignores_legacy_metadata_gaps(self):
        def import_version(version: int, permission: str, exported: str) -> str:
            component = (
                f'<receiver android:name=".Sample" android:permission="{permission}" '
                f'android:exported="{exported}"/>'
            )
            source = self.fixture(f"v{version}.apk", version=version, components=component)
            return self.library.import_release([source])["id"]

        legacy = import_version(1, "owner.FIRST", "false")
        current = import_version(2, "owner.FIRST", "false")
        permission_changed = import_version(3, "owner.SECOND", "false")
        exported_changed = import_version(4, "owner.SECOND", "true")
        payload = self.library._load(legacy)
        manifest = payload["parts"][""]["manifest"]
        manifest.pop("application")
        manifest["components"] = [
            {name: component[name] for name in ("type", "name", "exported", "launcher")}
            for component in manifest["components"]
        ]
        with self.library.connection() as connection:
            connection.execute(
                "UPDATE releases SET payload=? WHERE id=?", (json.dumps(payload), legacy)
            )

        self.assertEqual(self.library.compare(legacy, current)["components_changed"], [])
        (permission,) = self.library.compare(current, permission_changed)["components_changed"]
        self.assertEqual(permission["before"]["permission"], "owner.FIRST")
        self.assertEqual(permission["after"]["permission"], "owner.SECOND")
        (visibility,) = self.library.compare(legacy, exported_changed)["components_changed"]
        self.assertIs(visibility["before"]["exported"], False)
        self.assertIs(visibility["after"]["exported"], True)
