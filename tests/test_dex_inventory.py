import struct
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dex_inventory import inventory_dex

DEMO = Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk"


def original_fixture(*, truncate_members: bool = False) -> bytes:
    names = (
        b"Ldemo/Fixture;",
        b"I",
        b"V",
        b"value",
        b"referenceOnly",
        b"run",
        b"alsoReferenceOnly",
    )
    strings = 112
    types = strings + 4 * len(names)
    prototypes = types + 12
    fields = prototypes + 12
    methods = fields + 16
    classes = methods + 16
    data_offset = classes + 32
    content = bytearray(data_offset)
    content[:8] = b"dex\n039\0"
    struct.pack_into("<II", content, 36, 112, 0x12345678)
    for table, count, offset in (
        (56, len(names), strings),
        (64, 3, types),
        (72, 1, prototypes),
        (80, 2, fields),
        (88, 2, methods),
        (96, 1, classes),
    ):
        struct.pack_into("<II", content, table, count, offset)

    for index, name in enumerate(names):
        struct.pack_into("<I", content, strings + index * 4, len(content))
        content.extend(bytes([len(name)]) + name + b"\0")
    struct.pack_into("<III", content, types, 0, 1, 2)
    struct.pack_into("<III", content, prototypes, 2, 2, 0)
    struct.pack_into("<HHIHHI", content, fields, 0, 1, 3, 0, 1, 4)
    struct.pack_into("<HHIHHI", content, methods, 0, 0, 5, 0, 0, 6)
    struct.pack_into(
        "<8I", content, classes, 0, 0x401, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, len(content), 0
    )
    # One static field and one virtual method. The second field and method IDs
    # are references only. The abstract method has no code item.
    class_data = bytes([1, 0, 0, 1, 0, 1, 0, 0x81, 0x08, 0])
    content.extend(class_data[:-1] if truncate_members else class_data)
    struct.pack_into("<II", content, 104, len(content) - data_offset, data_offset)
    struct.pack_into("<I", content, 32, len(content))
    return bytes(content)


class DexInventoryTests(unittest.TestCase):
    def test_counts_definitions_instead_of_reference_ids(self):
        data = original_fixture()
        report = inventory_dex(data, max_items=10)
        self.assertEqual(
            report,
            {
                "items": [
                    {"kind": "class", "identifier": "Ldemo/Fixture;"},
                    {"kind": "field", "identifier": "Ldemo/Fixture;->value:I"},
                    {"kind": "method", "identifier": "Ldemo/Fixture;->run()V"},
                ],
                "total_classes": 1,
                "total_methods": 1,
                "total_fields": 1,
                "complete": True,
            },
        )
        limited = inventory_dex(data, max_items=2)
        self.assertEqual(limited["items"], report["items"][:2])
        self.assertEqual(limited["total_methods"], 1)
        self.assertEqual(limited["reason"], "item_limit_reached")
        self.assertFalse(limited["complete"])
        with patch("android_apk_mcp.dex_inventory._Dex.name") as read_name:
            totals_only = inventory_dex(data, max_items=0)
        read_name.assert_not_called()
        self.assertEqual(totals_only["items"], [])
        self.assertEqual(totals_only["total_fields"], 1)

    def test_partial_counts_and_structural_limits_are_explicit(self):
        malformed = inventory_dex(original_fixture(truncate_members=True), max_items=10)
        self.assertEqual(malformed["total_classes"], 1)
        self.assertIsNone(malformed["total_methods"])
        self.assertIsNone(malformed["total_fields"])
        self.assertFalse(malformed["complete"])
        self.assertEqual(malformed["reason"], "malformed_dex")
        self.assertEqual([item["kind"] for item in malformed["items"]], ["class", "field"])
        with patch("android_apk_mcp.dex_inventory.MAX_MEMBER_DEFINITIONS", 1):
            limited = inventory_dex(original_fixture(), max_items=10)
        self.assertEqual(limited["reason"], "definition_scan_limit_reached")
        self.assertEqual(limited["total_classes"], 1)
        unsupported = inventory_dex(b"dex\n041\0", max_items=10)
        self.assertEqual(unsupported["reason"], "unsupported_dex_version")

    @unittest.skipUnless(DEMO.is_file(), "Build the project demo fixture first.")
    def test_original_signed_apk_reports_main_activity_definition(self):
        with ZipFile(DEMO) as apk:
            report = inventory_dex(apk.read("classes.dex"), max_items=100)
        self.assertTrue(report["complete"], report)
        self.assertIn(
            {
                "kind": "method",
                "identifier": "Lorg/mcp/demo/MainActivity;->onCreate(Landroid/os/Bundle;)V",
            },
            report["items"],
        )
        for kind in ("class", "method", "field"):
            total_key = "total_classes" if kind == "class" else f"total_{kind}s"
            self.assertEqual(report[total_key], sum(row["kind"] == kind for row in report["items"]))
