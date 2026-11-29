import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_extract import extract_members


class PortableExtractTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.library = ApkLibrary(self.root / "library")
        self.base = write_apk(
            self.root / "base.apk",
            [
                ("assets/first.txt", b"original"),
                ("nested/A/one.txt", b"upper"),
                ("nested/a/two.txt", b"lower"),
                ("assets/CON.txt", b"device name"),
                ("assets/RTL-مرحبا.txt", b"mapped name"),
                ("res/2F.png", b"upper resource"),
                ("res/2f.png", b"lower resource"),
                ("META-INF/CERT.RSA", b"signature data"),
                ("classes.dex", b"raw dex"),
                ("empty", b""),
            ],
        )
        self.feature = write_apk(
            self.root / "feature.apk", [("assets/first.txt", b"feature")], split="feature"
        )
        release_id = self.library.import_release([self.feature, self.base])["id"]
        self.release = self.library._load(release_id)
        self.out = self.root / "out"
        self.out.mkdir()

    def extract(self):
        return extract_members(self.library, self.release, self.out, time.monotonic() + 30)

    def test_complete_base_and_split_bytes_with_portable_names(self):
        result = self.extract()
        expected = {}
        for split, path in ((None, self.base), ("feature", self.feature)):
            with ZipFile(path) as apk:
                expected.update({(split, name): apk.read(name) for name in apk.namelist()})
        files = {(item["split"], item["member"]): item for item in result["files"]}
        self.assertEqual(set(files), set(expected))
        self.assertEqual(result["member_count"], len(expected))
        self.assertEqual(result["bytes"], sum(map(len, expected.values())))
        for key, data in expected.items():
            item = files[key]
            self.assertEqual((self.out / item["path"]).read_bytes(), data)
            self.assertEqual(item["bytes"], len(data))
            self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(files[None, "assets/first.txt"]["path"], "raw/base/assets/first.txt")
        self.assertEqual(
            files["feature", "assets/first.txt"]["path"], "raw/split-001/assets/first.txt"
        )
        self.assertEqual(files[None, "res/2F.png"]["path"], "raw/base/res/2F.png")
        for name in ("assets/CON.txt", "assets/RTL-مرحبا.txt", "nested/a/two.txt", "res/2f.png"):
            self.assertTrue(files[None, name]["path"].startswith("raw/base/~mapped/"))

    def test_failure_leaves_no_partial_raw_tree_or_overwritten_output(self):
        with patch("android_apk_mcp.portable_extract.MAX_RELEASE", 1):
            with self.assertRaisesRegex(ValueError, "uncompressed size"):
                self.extract()
        self.assertFalse((self.out / "raw").exists())
        with patch("android_apk_mcp.portable_extract._sha256", return_value="incorrect digest"):
            with self.assertRaisesRegex(ValueError, "SHA-256 readback"):
                self.extract()
        self.assertFalse((self.out / "raw").exists())
        self.extract()
        with self.assertRaises(FileExistsError):
            self.extract()
        self.assertEqual((self.out / "raw/base/classes.dex").read_bytes(), b"raw dex")
