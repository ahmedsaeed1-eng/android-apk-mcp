import json
import struct
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from test_dex_inventory import original_fixture

from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_inventory import inventory_dex
from android_apk_mcp.dex_reader import _Dex

DEMO = Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk"


def batch(data: bytes, methods: int = 100, instructions: int = 4096) -> list[dict]:
    return list(
        iter_dex_ir(
            data, max_methods=methods, max_instructions=instructions, deadline=time.monotonic() + 10
        )
    )


class DexBatchIrTests(unittest.TestCase):
    def test_bodyless_methods_are_not_reported_as_lifted(self):
        abstract = original_fixture()
        native = abstract[:-2] + b"\x02\0"  # Replace ACC_ABSTRACT with ACC_NATIVE.
        for source, expected in ((abstract, "abstract_method"), (native, "native_method")):
            with self.subTest(expected=expected):
                (row,) = batch(source, instructions=0)
                self.assertEqual(row["identifier"], "Ldemo/Fixture;->run()V")
                self.assertEqual((row["status"], row["reason"]), ("no_code", expected))
                self.assertEqual(row["instruction_count"], 0)
                self.assertIsNone(row["ir"])

    def test_malformed_or_unsupported_input_and_deadline_report_notices(self):
        (malformed,) = batch(original_fixture(truncate_members=True))
        self.assertIsNone(malformed["identifier"])
        self.assertEqual((malformed["status"], malformed["reason"]), ("failed", "malformed_dex"))
        (unsupported,) = batch(b"dex\n041\0")
        self.assertEqual(unsupported["status"], "unsupported")
        with patch("android_apk_mcp.dex_batch_ir._Dex") as reader:
            (expired,) = list(
                iter_dex_ir(original_fixture(), max_methods=1, max_instructions=1, deadline=0)
            )
        self.assertEqual(expired["reason"], "definition_scan_time_limit")
        reader.assert_not_called()

    @unittest.skipUnless(DEMO.is_file(), "Build the signed project APK fixture first.")
    def test_owned_demo_uses_inventory_identifiers_with_one_reader_and_caps(self):
        with ZipFile(DEMO) as apk:
            source = apk.read("classes.dex")
        expected = [
            item["identifier"]
            for item in inventory_dex(source, max_items=100)["items"]
            if item["kind"] == "method"
        ]
        with patch("android_apk_mcp.dex_batch_ir._Dex", wraps=_Dex) as parse:
            rows = batch(source)
        parse.assert_called_once()
        self.assertEqual([row["identifier"] for row in rows], expected)
        method = next(
            row
            for row in rows
            if row["identifier"] == "Lorg/mcp/demo/MainActivity;->onCreate(Landroid/os/Bundle;)V"
        )
        self.assertGreater(method["instruction_count"], 1)
        self.assertTrue(any(block["successors"] for block in method["ir"]["blocks"]))
        self.assertNotIn("Sample counter", json.dumps(rows))

        limited = batch(source, methods=3, instructions=1)
        self.assertEqual(len(limited), 4)
        self.assertEqual(sum(item["instruction_count"] for item in limited), 1)
        self.assertEqual(limited[-1]["reason"], "method_limit_reached")
        self.assertIn("skipped", {item["status"] for item in limited[1:3]})

        damaged = bytearray(source)
        struct.pack_into("<I", damaged, method["code_offset"] + 12, 0xFFFFFFFF)
        analyzed = batch(bytes(damaged))
        self.assertEqual([row["identifier"] for row in analyzed], expected)
        self.assertEqual(
            next(row["status"] for row in analyzed if row["identifier"] == method["identifier"]),
            "failed",
        )
        self.assertTrue(
            any(row["ir"] for row in analyzed if row["identifier"] != method["identifier"])
        )
