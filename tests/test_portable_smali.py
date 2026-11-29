import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from test_dex_call_targets import invoking_fixture
from test_dex_exceptions import protected_method

from android_apk_mcp.dex_inventory import _classes, _definitions
from android_apk_mcp.dex_reader import _Dex
from android_apk_mcp.portable_smali import _method, write_smali

DEMO = Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk"


class PortableSmaliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.deadline = time.monotonic() + 20

    def export(self, data, profile="standard"):
        p = self.root / "classes.dex"
        p.write_bytes(data)
        files = [{"member": p.name, "path": p.name, "split": None, "bytes": len(data)}]
        return write_smali(self.root, {"files": files}, self.deadline, profile=profile)

    def test_emits_standalone_class_and_method_bodies(self):
        result = self.export(invoking_fixture())
        self.assertEqual(result["smali_generated_classes"], 1)
        listing = next((self.root / "smali").rglob("*.smali")).read_text(encoding="utf-8")
        for direct in (
            ".class public Ldemo/Fixture;",
            ".super Ljava/lang/Object;",
            ".method public static native alsoReferenceOnly()V",
            '.registers 1\n    const-string v0, "fixture string literal"',
            "invoke-static/range {}, Ldemo/Fixture;->alsoReferenceOnly()V",
            "return-void\n.end method",
        ):
            self.assertIn(direct, listing)
        row = json.loads((self.root / "smali.ndjson").read_text(encoding="utf-8"))
        self.assertEqual(row["decoded_methods"], 2)

    def test_truncated_annotation_directory_has_reason_and_no_smali_file(self):
        buf = bytearray(invoking_fixture())
        cls = struct.unpack_from("<I", buf, 100)[0]
        struct.pack_into("<I", buf, cls + 20, len(buf) - 4)
        report = self.export(bytes(buf))
        self.assertEqual(report["smali_skip_reasons"], {"DEX structure is outside the file.": 1})
        self.assertEqual(list(self.root.rglob("*.smali")), [])

    def test_output_limit_never_publishes_part_of_a_class(self):
        with patch("android_apk_mcp.portable_smali.MAX_CLASS_BYTES", 85):
            report = self.export(invoking_fixture())
        self.assertEqual(report["smali_skipped_classes"], 1)
        self.assertEqual(list(self.root.rglob("*.smali")), [])

    def test_large_profile_recovers_real_dex_method_above_standard_instruction_limit(self):
        data = invoking_fixture(leading_nops=5000)
        result = self.export(data, profile="large")
        self.assertEqual(result["smali_generated_classes"], 1)
        listing = next(self.root.rglob("*.smali")).read_text()
        self.assertEqual(listing.count("    nop\n"), 5000)
        self.assertIn("return-void\n.end method", listing)

    def test_large_profile_writes_class_above_standard_output_budget(self):
        with patch("android_apk_mcp.portable_smali.MAX_CLASS_BYTES", 85):
            result = self.export(invoking_fixture(), profile="large")
        self.assertEqual(result["smali_generated_classes"], 1)
        self.assertTrue(next(self.root.rglob("*.smali")).stat().st_size > 85)

    def test_class_limit_reports_unexamined_classes(self):
        with patch("android_apk_mcp.portable_smali.MAX_CLASSES", 0):
            report = self.export(invoking_fixture())
        self.assertEqual(report["smali_unexamined_classes"], 1)
        self.assertEqual(report["smali_unread_dex"], 0)
        self.assertEqual(report["smali_dex"][0]["declared_classes"], 1)

    def test_shared_catches_and_exclusive_end_at_code_end(self):
        dex = _Dex(invoking_fixture())
        dex.tables["fields"] = dex.table(80, 8)
        method = next(
            item
            for item in _definitions(dex, _classes(dex, self.deadline), self.deadline)
            if item.code_offset
        )
        body = protected_method([(0, 3, 1), (3, 8, 1)], bytes([1, 0x7F, 1, 7, 9]))
        # The test method's metainfo comes from the fixture. Substitute its instructions
        # and matching code_item length with this verified exception-bearing body.
        header = dex.unpack("4H2I", method.code_offset)
        real_unpack = dex.unpack

        def read(fmt, at):
            if fmt == "4H2I" and at == method.code_offset:
                return (*header[:3], 2, 0, 11)
            return real_unpack(fmt, at)

        with (
            patch.object(dex, "unpack", side_effect=read),
            patch("android_apk_mcp.portable_smali._code", return_value=body),
        ):
            text = "\n".join(_method(dex, method, "039", self.deadline))
        self.assertIn("    :pc_b\n    .catch", text)
        self.assertIn(".catch Ljava/lang/Object; {:pc_0 .. :pc_3} :pc_7", text)
        self.assertIn(".catchall {:pc_3 .. :pc_b} :pc_9", text)

    @unittest.skipUnless(DEMO.is_file(), "Build the signed Java demo first")
    def test_signed_java_demo_recovers_every_class_and_line_positions(self):
        with ZipFile(DEMO) as apk:
            report = self.export(apk.read("classes.dex"))
        self.assertEqual(report["smali_generated_classes"], 4)
        self.assertEqual(report["smali_skipped_classes"], 0)
        file = next(self.root.rglob("MainActivity~*.smali"))
        contents = file.read_text(encoding="utf-8")
        self.assertIn(".line ", contents)
        self.assertIn("->updateCount(Landroid/widget/TextView;)V", contents)
