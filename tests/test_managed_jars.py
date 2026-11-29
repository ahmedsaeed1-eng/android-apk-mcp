import hashlib
import io
import os
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import URLError
from zipfile import ZipFile

from android_apk_mcp import managed_jars, smali_analysis


def digest(data):
    return hashlib.sha256(data).hexdigest()


def distribution(entries):
    with io.BytesIO() as buffer:
        with ZipFile(buffer, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)
        return buffer.getvalue()


class ManagedJarTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.jar = distribution([("META-INF/MANIFEST.MF", b"Main-Class: example.Test\n")])
        self.archive = distribution(
            [
                ("../../escape", b"wrong"),
                ("other/jadx-1.5.6-all.jar", b"decoy"),
                (managed_jars.JADX_MEMBER, self.jar),
            ]
        )
        self.opener = self.enterContext(patch.object(managed_jars, "build_opener"))
        self.fetch = self.opener.return_value.open
        self.enterContext(
            patch.multiple(
                managed_jars, JADX_JAR_BYTES=len(self.jar), JADX_JAR_SHA256=digest(self.jar)
            )
        )
        self.enterContext(
            patch.multiple(
                smali_analysis, APKTOOL_BYTES=len(self.jar), APKTOOL_SHA256=digest(self.jar)
            )
        )

    def download_jadx(self, payload):
        with patch.multiple(
            managed_jars, JADX_ARCHIVE_BYTES=len(payload), JADX_ARCHIVE_SHA256=digest(payload)
        ):
            self.fetch.return_value = io.BytesIO(payload)
            return managed_jars.ensure_jadx(self.root)

    def test_jadx_extracts_only_pinned_member_then_reuses_offline(self):
        path = self.download_jadx(self.archive)
        self.assertEqual(path, self.root / "jadx/jadx.jar")
        self.assertEqual(path.read_bytes(), self.jar)
        self.assertEqual(list(path.parent.iterdir()), [path])
        [request] = self.fetch.call_args.args
        self.assertEqual(request.full_url, managed_jars.JADX_URL)
        self.fetch.side_effect = AssertionError("Network unavailable")
        self.assertEqual(managed_jars.ensure_jadx(self.root), path)
        self.fetch.assert_called_once()

    def test_apktool_download_and_reuse(self):
        self.fetch.return_value = io.BytesIO(self.jar)
        path = managed_jars.ensure_apktool(self.root)
        self.assertEqual(path, self.root / "apktool/apktool.jar")
        self.assertEqual(path.read_bytes(), self.jar)
        self.assertTrue(self.fetch.call_args.args[0].full_url.endswith("/v3.0.3/apktool_3.0.3.jar"))
        self.assertEqual(managed_jars.ensure_apktool(self.root), path)
        self.fetch.assert_called_once()

    def test_import_local_jadx_and_refuse_different_local_jar(self):
        source = self.root / "provided.jar"
        source.write_bytes(self.jar)
        installed = managed_jars.ensure_jadx(self.root, source)
        self.assertEqual(installed.read_bytes(), self.jar)
        source.write_bytes(b"X" * len(self.jar))
        with self.assertRaisesRegex(ValueError, "checksum"):
            managed_jars.ensure_jadx(self.root, source)
        self.assertEqual(installed.read_bytes(), self.jar)
        self.fetch.assert_not_called()

    def test_refuses_invalid_existing_file_without_modification(self):
        path = self.root / "apktool/apktool.jar"
        path.parent.mkdir()
        path.write_bytes(b"another installation")
        with self.assertRaisesRegex(ValueError, "pinned"):
            managed_jars.ensure_apktool(self.root)
        self.assertEqual(path.read_bytes(), b"another installation")
        self.fetch.assert_not_called()

    def test_preserves_file_created_during_download(self):
        path = self.root / "apktool/apktool.jar"

        def response(*args, **kwargs):
            path.write_bytes(b"concurrent")
            return io.BytesIO(self.jar)

        self.fetch.side_effect = response
        with self.assertRaisesRegex(ValueError, "pinned"):
            managed_jars.ensure_apktool(self.root)
        self.assertEqual(path.read_bytes(), b"concurrent")
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_failed_network_and_corrupt_transfers_leave_no_installed_file(self):
        cases = [
            (URLError("offline"), "download"),
            (self.jar[:-1], "checksum"),
            (self.jar + b"x", "exceeded"),
            (b"X" * len(self.jar), "checksum"),
        ]
        for response, error in cases:
            with self.subTest(error=error):
                self.fetch.side_effect = response if isinstance(response, URLError) else None
                self.fetch.return_value = io.BytesIO(
                    response if isinstance(response, bytes) else b""
                )
                with self.assertRaisesRegex(ValueError, error):
                    managed_jars.ensure_apktool(self.root)
                self.assertEqual(list((self.root / "apktool").iterdir()), [])

    def test_rejects_bad_archive_or_jar_and_duplicate_members(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            duplicate = distribution([(managed_jars.JADX_MEMBER, self.jar)] * 2)
        for payload, message in [
            (b"not ZIP data", "Invalid JADX distribution"),
            (distribution([("different.jar", self.jar)]), "missing"),
            (duplicate, "duplicated"),
            (distribution([(managed_jars.JADX_MEMBER, b"X" * len(self.jar))]), "checksum"),
        ]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.download_jadx(payload)
        self.assertEqual(list((self.root / "jadx").iterdir()), [])

    def test_bad_archive_checksum_precedes_extraction(self):
        self.fetch.return_value = io.BytesIO(self.archive)
        with patch.multiple(
            managed_jars, JADX_ARCHIVE_BYTES=len(self.archive), JADX_ARCHIVE_SHA256="bad"
        ):
            with self.assertRaisesRegex(ValueError, "checksum"):
                managed_jars.ensure_jadx(self.root)
        self.assertEqual(list((self.root / "jadx").iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Creating a Windows link may require special permissions")
    def test_symlinks_are_not_used_for_destinations(self):
        folder = self.root / "other"
        folder.mkdir()
        (self.root / "jadx").symlink_to(folder, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "cannot be a link"):
            managed_jars.ensure_jadx(self.root)
        self.assertEqual(list(folder.iterdir()), [])
        path = self.root / "apktool/apktool.jar"
        path.parent.mkdir()
        path.symlink_to(folder / "missing")
        with self.assertRaisesRegex(ValueError, "pinned"):
            managed_jars.ensure_apktool(self.root)
        self.assertTrue(path.is_symlink())
        self.fetch.assert_not_called()

    def test_refuses_http_redirect(self):
        with self.assertRaisesRegex(ValueError, "outside HTTPS"):
            managed_jars._HTTPSRedirect().redirect_request(
                Mock(), Mock(), 302, "Found", {}, "http://example.test/file"
            )


if __name__ == "__main__":
    unittest.main()
