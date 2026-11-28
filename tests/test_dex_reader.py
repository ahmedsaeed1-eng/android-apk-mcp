import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from android_apk_mcp.dex_reader import OPCODES, _branches, inspect_dex_code

DEMO = Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk"
MAIN = "Lorg/mcp/demo/MainActivity;"
ON_CREATE = "(Landroid/os/Bundle;)V"


class DexReaderTests(unittest.TestCase):
    def test_standard_opcodes_and_switch_offsets(self):
        self.assertEqual(len(OPCODES), 224)
        self.assertNotIn(0xE3, OPCODES)
        self.assertEqual(OPCODES[0x18], ("const-wide", 5))
        self.assertEqual(OPCODES[0xFA], ("invoke-polymorphic", 4))
        # An original minimal instruction sequence with a case key of -2 and
        # a case displacement relative to the switch instruction, not its payload.
        units = (0x002B, 4, 0, 0x000E, 0x0100, 1, 0xFFFE, 0xFFFF, 3, 0)
        record = {}
        _branches(record, units, 0, 0x2B, 1)
        self.assertEqual(record["payload_target"], 4)
        self.assertEqual(record["switch_cases"], [{"key": -2, "target": 3}])
        backward = {}
        _branches(backward, (0x0000, 0xFF28), 1, 0x28, 0)
        self.assertEqual(backward["target"], 0)

    def test_truncated_header_and_unsupported_container_are_reported(self):
        with TemporaryDirectory() as directory:
            dex = Path(directory) / "header.dex"
            dex.write_bytes(b"dex\n039\0")
            malformed = inspect_dex_code(dex)
            self.assertEqual(malformed["status"], "failed")
            self.assertEqual(malformed["methods"], [])
            dex.write_bytes(b"dex\n041\0")
            unsupported = inspect_dex_code(dex)
            self.assertEqual(unsupported["status"], "unsupported")
            self.assertEqual(unsupported["version"], "041")

    @unittest.skipUnless(DEMO.is_file(), "Build the signed project APK fixture first.")
    def test_real_owned_dex_exact_method_and_malformed_instruction_length(self):
        filters = dict(class_descriptor=MAIN, method_name="onCreate", method_descriptor=ON_CREATE)
        with TemporaryDirectory() as directory, ZipFile(DEMO) as apk:
            dex = Path(directory) / "classes.dex"
            content = bytearray(apk.read("classes.dex"))
            dex.write_bytes(content)
            result = inspect_dex_code(dex, **filters)
            self.assertEqual(result["status"], "complete", result)
            (method,) = result["methods"]
            self.assertEqual(method["class_descriptor"], MAIN)
            self.assertEqual(method["descriptor"], ON_CREATE)
            self.assertEqual(method["ins"], 2)
            self.assertGreaterEqual(method["registers"], method["ins"])
            self.assertEqual(method["instructions"][0]["mnemonic"], "invoke-super")
            offsets = {row["offset"] for row in method["instructions"]}
            self.assertTrue(any("target" in row for row in method["instructions"]))
            for row in method["instructions"]:
                if "target" in row:
                    self.assertIn(row["target"], offsets)
                if not row.get("payload"):
                    self.assertEqual(len(row["units"]), row["width"])

            missing = inspect_dex_code(dex, **{**filters, "method_descriptor": "()V"})
            self.assertEqual(missing["status"], "not_found")
            limited = inspect_dex_code(dex, instruction_limit=2, **filters)
            self.assertEqual(limited["status"], "partial")
            self.assertTrue(limited["truncated"])
            self.assertEqual(len(limited["methods"][0]["instructions"]), 2)

            struct.pack_into("<I", content, method["code_offset"] + 12, 1)
            dex.write_bytes(content)
            truncated = inspect_dex_code(dex, **filters)
            self.assertEqual(truncated["status"], "partial")
            self.assertIn("Truncated Dalvik instruction", truncated["methods"][0]["diagnostic"])
