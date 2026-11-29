import hashlib
import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.portable_flutter import PREFIX, write_flutter

DEMO = Path(__file__).resolve().parents[1] / "demo/flutter/out/flutter-arm64.apk"


def binary_manifest():
    # Android StandardMessageCodec: one asset, two variants with aligned float64 scale.
    data = bytearray()

    def string(value):
        encoded = value.encode()
        data.extend(bytes([7, len(encoded)]) + encoded)

    data.extend(b"\x0d\x01")
    string("icons/a.png")
    data.extend(b"\x0c\x02\x0d\x01")
    string("asset")
    string("icons/a.png")
    data.extend(b"\x0d\x02")
    string("asset")
    string("icons/2.0x/a.png")
    string("dpr")
    data.append(6)
    data.extend(bytes(-len(data) % 8))
    data.extend(struct.pack("<d", 2))
    return bytes(data)


class PortableFlutterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.files = []

    def add(self, asset, payload, split=None):
        path = f"raw/{split or 'base'}/{len(self.files)}.bin"
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        self.files.append(
            {
                "member": PREFIX + asset,
                "bytes": len(payload),
                "path": path,
                "split": split,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )

    def run_export(self):
        return write_flutter(self.root, {"files": self.files}, time.monotonic() + 30)

    def test_binary_variants_fonts_and_split_provenance(self):
        self.add("icons/a.png", b"base")
        self.add("icons/a.png", b"local", "feature")
        self.add("icons/2.0x/a.png", b"scaled", "feature")
        self.add("AssetManifest.bin", binary_manifest())
        self.add(
            "FontManifest.json",
            b'[{"family":"<X>","fonts":[{"asset":"icons/a.png","weight":400}]}]',
            "feature",
        )
        result = self.run_export()
        self.assertEqual(result["status"], "decoded")
        self.assertEqual(result["matched"], 3)
        report = json.loads((self.root / "flutter-assets.json").read_text(encoding="utf-8"))
        entries = report["entries"]
        self.assertIsNone(entries[0]["split"])
        self.assertEqual(entries[1]["dpr"], 2.0)
        self.assertEqual(entries[1]["split"], "feature")
        self.assertEqual(entries[2]["weight"], 400)
        self.assertEqual(entries[2]["split"], "feature")
        for row in entries:
            self.assertEqual(
                hashlib.sha256((self.root / row["path"]).read_bytes()).hexdigest(), row["sha256"]
            )
        html = (self.root / "flutter.html").read_text(encoding="utf-8")
        self.assertIn("&lt;X&gt;", html)
        self.assertNotIn("<X>", html)

    def test_ambiguous_missing_and_malformed_inputs(self):
        self.add("a.png", b"first", "featureA")
        self.add("a.png", b"second", "featureB")
        self.add("AssetManifest.json", b'{"a":["a.png","absent"]}')
        self.add("AssetManifest.bin", b"\x0d\xff\xff\xff\xff\xff")
        self.assertEqual(self.run_export()["status"], "partial")
        report = json.loads((self.root / "flutter-assets.json").read_text(encoding="utf-8"))
        self.assertEqual([row["status"] for row in report["entries"]], ["ambiguous", "missing"])
        self.assertEqual(report["manifests"][1]["status"], "partial")

    def test_size_limit_keeps_count_of_published_declarations(self):
        self.add("icons/a.png", b"available")
        self.add("AssetManifest.bin", binary_manifest())
        with patch("android_apk_mcp.portable_flutter.MAX_DECLARATION_BYTES", 1):
            result = self.run_export()
        self.assertEqual(
            (result["status"], result["matched"], result["declarations"]), ("partial", 0, 0)
        )
        report = json.loads((self.root / "flutter-assets.json").read_text(encoding="utf-8"))
        self.assertEqual(report["manifests"][0]["reason"], "declaration_size_limit")

    def test_non_flutter_has_no_view(self):
        self.assertEqual(self.run_export()["status"], "not_applicable")
        self.assertFalse((self.root / "flutter.html").exists())

    @unittest.skipUnless(DEMO.is_file(), "Build the Flutter fixture first")
    def test_real_release_font_is_linked_to_exact_packaged_file(self):
        with ZipFile(DEMO) as apk:
            for member in apk.namelist():
                if member.startswith(PREFIX) and not member.endswith("/"):
                    self.add(member[len(PREFIX) :], apk.read(member))
        result = self.run_export()
        self.assertEqual(result["status"], "decoded")
        document = json.loads((self.root / "flutter-assets.json").read_text(encoding="utf-8"))
        icons = next(row for row in document["entries"] if row["name"] == "MaterialIcons")
        self.assertEqual(icons["asset"], "fonts/MaterialIcons-Regular.otf")
        self.assertTrue((self.root / icons["path"]).is_file())
