import struct
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_arsc_reader import (
    FLUTTER_FIXTURE,
    PRIVATE_VALUE,
    chunk,
    configuration,
    pool,
    resource_table,
    type_chunk,
)

from android_apk_mcp.arsc_reader import inspect_arsc


def scalar(kind, raw, key=0, *, compact=False):
    if compact:
        return struct.pack("<HHI", key, (kind << 8) | 8, raw)
    return struct.pack("<HHIHBBI", 8, 0, key, 8, 0, kind, raw)


def value_of(kind, raw):
    table = resource_table(type_chunk(0, configuration(), struct.pack("<I", 0), scalar(kind, raw)))
    return inspect_arsc(table, include_values=True)["resources"][0]["value"]


class ArscValueTests(unittest.TestCase):
    def test_scalar_display_and_original_data_bits(self):
        for kind, raw, expected in (
            (0, 0, "@null"),
            (0, 1, "@empty"),
            (0x03, 0, PRIVATE_VALUE),
            (0x04, 0x3F400000, "0.75"),
            (0x05, ((-24 << 8) | 1) & 0xFFFFFFFF, "-24dp"),
            (0x05, (0x7FFFFF << 8) | 2, "8388607sp"),
            (0x06, (1 << 30) | 0x31, "50%p"),
            (0x07, 0x7F040000, "@0x7f040000"),
            (0x10, 0xFFFFFFFD, "-3"),
            (0x11, 0xABCDEF00, "0xabcdef00"),
            (0x12, 0xFFFFFFFF, "true"),
            (0x1C, 0x22445566, "#22445566"),
        ):
            with self.subTest(kind=kind, raw=raw):
                value = value_of(kind, raw)
                self.assertEqual(value["status"], "decoded")
                self.assertEqual((value["text"], value["raw"]), (expected, raw))

    def test_sparse_dense_variants_resolve_compact_strings_and_local_references(self):
        table = resource_table(
            type_chunk(
                0,
                configuration(),
                struct.pack("<II", 0, 16),
                scalar(1, 0x7F040001) + scalar(3, 0, key=1),
            ),
            type_chunk(
                1,
                configuration(b"ar"),
                struct.pack("<HH", 1, 0),
                scalar(3, 0, key=1, compact=True),
            ),
            type_chunk(
                2,
                configuration(b"en"),
                struct.pack("<HH", 0xFFFF, 0),
                scalar(0x11, 1, key=1, compact=True),
            ),
        )
        report = inspect_arsc(table, include_values=True)
        self.assertEqual(report["value_status_counts"], {"decoded": 4})
        ref = next(row for row in report["resources"] if row["value"]["kind"] == "reference")
        self.assertEqual(ref["value"]["target_name"], "org.example.resources:string/secondary")
        variants = {
            row["configuration_details"].get("language"): row["value"]["text"]
            for row in report["resources"]
            if row["resource_id"] == "0x7f040001"
        }
        self.assertEqual(variants, {None: PRIVATE_VALUE, "ar": PRIVATE_VALUE, "en": "0x1"})
        self.assertNotIn("target_name", value_of(7, 0x7F040000))

    def test_unsupported_or_invalid_values_keep_identity_and_valid_siblings(self):
        entries = (
            struct.pack("<HHIII", 16, 1, 0, 0, 0)
            + scalar(0x70, 1)
            + scalar(3, 4000)
            + scalar(0x10, 7)
        )
        table = resource_table(
            type_chunk(0, configuration(), struct.pack("<4I", 0, 16, 32, 48), entries)
        )
        report = inspect_arsc(table, include_values=True)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(
            report["value_status_counts"], {"unsupported": 1, "unresolved": 2, "decoded": 1}
        )
        self.assertEqual(
            [row["value"].get("reason") for row in report["resources"]],
            ["complex_entry", "unknown_data_type", "invalid_string_index", None],
        )

    def test_short_entry_cannot_borrow_its_value_from_the_following_entry(self):
        entries = struct.pack("<HHI", 8, 0, 0) + scalar(0x10, 19, key=1)
        data = resource_table(type_chunk(0, configuration(), struct.pack("<II", 0, 8), entries))
        report = inspect_arsc(data, include_values=True)
        self.assertEqual((report["status"], report["reason"]), ("partial", "truncated_entry_value"))
        self.assertEqual(report["value_status_counts"], {"decoded": 1})
        self.assertEqual(report["resources"][0]["value"]["text"], "19")

    def test_utf16_global_pool_and_budget_charged_for_repeated_values(self):
        table = resource_table(
            type_chunk(
                0,
                configuration(),
                struct.pack("<II", 0, 16),
                scalar(3, 0) + scalar(3, 0, key=1),
            ),
        )
        old_size = struct.unpack_from("<I", table, 16)[0]
        package = table[12 + old_size :]
        arabic = "مرحبا"
        table = chunk(2, struct.pack("<I", 1), package + pool([arabic], utf8=False))
        with patch("android_apk_mcp.arsc_reader.MAX_VALUE_TEXT_BYTES", len(arabic.encode())):
            report = inspect_arsc(table, include_values=True)
        self.assertEqual(report["resources"][0]["value"]["text"], arabic)
        self.assertEqual(report["value_status_counts"], {"decoded": 1, "skipped_by_limit": 1})

    @unittest.skipUnless(FLUTTER_FIXTURE.is_file(), "Build the owned Flutter demo APK")
    def test_compiled_flutter_launcher_image_variants_refer_to_real_packaged_files(self):
        with ZipFile(FLUTTER_FIXTURE) as apk:
            result = inspect_arsc(apk.read("resources.arsc"), include_values=True)
            icons = [
                row
                for row in result["resources"]
                if row["qualified_name"].endswith(":mipmap/ic_launcher")
            ]
            self.assertEqual(len(icons), 5)
            for row in icons:
                self.assertEqual(row["value"]["kind"], "string")
                self.assertIn(row["value"]["text"], apk.namelist())
