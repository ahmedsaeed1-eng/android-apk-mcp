import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp import adb_import, managed_adb


class ManagedAdbTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cache = self.root / "tools"
        self.env = self.enterContext(
            patch.dict(os.environ, {"ANDROID_HOME": "", "ANDROID_SDK_ROOT": ""})
        )
        self.enterContext(patch.object(managed_adb.shutil, "which", return_value=None))

    def fixture(self, host="linux"):
        self.enterContext(patch.object(managed_adb, "_host", return_value=host))
        files = {name: f"fixture {name}".encode() for name in managed_adb.FILES[host]}
        self.enterContext(
            patch.dict(
                managed_adb.FILES,
                {
                    host: {
                        name: (len(data), hashlib.sha256(data).hexdigest())
                        for name, data in files.items()
                    }
                },
            )
        )
        bundle = self.root / "fixture.zip"
        with ZipFile(bundle, "w") as archive:
            for name, data in files.items():
                archive.writestr(f"platform-tools/{name}", data)
            archive.writestr("../escaped", "ignored")
        download = self.enterContext(
            patch.object(
                managed_adb,
                "_download",
                side_effect=lambda url, dest, size, digest: shutil.copyfile(bundle, dest),
            )
        )
        return files, download

    def test_managed_download_hashes_all_companions_and_reuses_files_offline(self):
        files, download = self.fixture()
        path = managed_adb.ensure_adb(self.cache)
        installed = {
            file.relative_to(path.parent).as_posix()
            for file in path.parent.rglob("*")
            if file.is_file()
        }
        self.assertEqual(installed, set(files))
        self.assertEqual(managed_adb.find_adb(self.cache), path)
        self.assertEqual(managed_adb.ensure_adb(self.cache), path)
        download.assert_called_once()
        self.assertFalse((self.root / "escaped").exists())
        lib = path.parent / "lib64/libc++.so"
        lib.write_bytes(b"x" * lib.stat().st_size)
        with self.assertRaisesRegex(ValueError, "SHA-256 checksum mismatch"):
            managed_adb.find_adb(self.cache)

    def test_bad_archive_does_not_publish_partial_installation(self):
        _, download = self.fixture("win")
        download.side_effect = lambda url, dest, size, digest: dest.write_bytes(b"bad zip")
        with self.assertRaisesRegex(ValueError, "Invalid Google"):
            managed_adb.ensure_adb(self.cache)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_existing_configured_android_sdk_wins_without_install(self):
        name = "adb.exe" if os.name == "nt" else "adb"
        executable = self.root / "sdk" / "platform-tools" / name
        executable.parent.mkdir(parents=True)
        executable.write_bytes(b"existing SDK")
        executable.chmod(0o700)
        with patch.dict(os.environ, {"ANDROID_HOME": str(executable.parents[1])}):
            self.assertTrue(managed_adb.ensure_adb(self.cache).samefile(executable))
        self.assertFalse(self.cache.exists())

    def test_usb_automatic_install_opt_out(self):
        with (
            patch.dict(
                os.environ,
                {"ANDROID_APK_MCP_TOOLS": str(self.cache), "ANDROID_APK_MCP_AUTO_SETUP": "0"},
            ),
            patch.object(managed_adb, "ensure_adb") as install,
            self.assertRaisesRegex(adb_import.AdbError, "disabled"),
        ):
            adb_import.list_devices()
        install.assert_not_called()
