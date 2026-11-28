import json
import struct
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.arsc_reader import inspect_arsc

FLUTTER_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "demo/flutter/build/app/outputs/flutter-apk/app-release.apk"
)
PRIVATE_VALUE = "fixture-resource-value-excluded-from-inventory"


def padded(data):
    return data + b"\0" * ((-len(data)) % 4)


def chunk(kind, header, body):
    size = 8 + len(header)
    body = padded(body)
    return struct.pack("<HHI", kind, size, size + len(body)) + header + body


def pool(names, *, utf8):
    offsets = []
    values = bytearray()
    for name in names:
        offsets.append(len(values))
        if utf8:
            value = name.encode("utf-8")
            values.extend(bytes([len(name), len(value)]) + value + b"\0")
        else:
            value = name.encode("utf-16-le")
            values.extend(struct.pack("<H", len(value) // 2) + value + b"\0\0")
    indexes = struct.pack(f"<{len(offsets)}I", *offsets)
    header = struct.pack("<IIIII", len(names), 0, 0x100 if utf8 else 0, 28 + len(indexes), 0)
    return chunk(1, header, indexes + values)


def configuration(language=b"\0\0", region=b"\0\0", density=0, *, size=64):
    data = bytearray(size)
    struct.pack_into("<I", data, 0, size)
    data[8:12] = language + region
    struct.pack_into("<H", data, 14, density)
    return bytes(data)


def type_chunk(flags, config, slots, entries, *, entries_offset=None):
    pointer_table = padded(slots)
    start = 20 + len(config) + len(pointer_table)
    header = struct.pack(
        "<BB2xII",
        1,
        flags,
        len(slots) // (2 if flags == 2 else 4),
        start if entries_offset is None else entries_offset,
    )
    return chunk(0x0201, header + config, pointer_table + entries)


def resource_entry(key, value_index=0):
    return struct.pack("<HHIHBBI", 8, 0, key, 8, 0, 3, value_index)


def resource_table(*type_chunks):
    types = pool(["string"], utf8=False)
    keys = pool(["headline", "secondary"], utf8=True)
    spec = chunk(0x0202, struct.pack("<B3xI", 1, 5), b"\0" * 20)
    name = "org.example.resources".encode("utf-16-le").ljust(256, b"\0")
    package_header = struct.pack("<I", 0x7F) + name
    package_header += struct.pack("<IIIII", 288, 0, 288 + len(types), 0, 3)
    package = chunk(0x0200, package_header, types + keys + spec + b"".join(type_chunks))
    return chunk(0x0002, struct.pack("<I", 1), pool([PRIVATE_VALUE], utf8=True) + package)


class ArscReaderTests(unittest.TestCase):
    def test_dense_sparse_offset16_and_compact_definitions_with_no_value_output(self):
        default = type_chunk(
            0, configuration(), struct.pack("<II", 0, 0xFFFFFFFF), resource_entry(0)
        )
        localized = type_chunk(
            1,
            configuration(b"en", b"US"),
            struct.pack("<HHHH", 0, 0, 4, 4),
            resource_entry(0) + struct.pack("<HHI", 1, 0x0308, 0),
        )
        dense16 = type_chunk(
            2,
            configuration(density=320),
            struct.pack("<HHH", 4, 0xFFFF, 0),
            resource_entry(1) + resource_entry(0),
        )
        result = inspect_arsc(resource_table(default, localized, dense16))
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(
            result["counts"],
            {
                "declared_packages": 1,
                "packages": 1,
                "type_chunks": 3,
                "definitions": 5,
                "resource_ids": 3,
                "configurations": 3,
            },
        )
        ids = {row["identifier"] for row in result["resources"]}
        self.assertEqual(len(ids), 5)
        headline = [
            row
            for row in result["resources"]
            if row["qualified_name"] == "org.example.resources:string/headline"
        ]
        self.assertEqual({row["resource_id"] for row in headline}, {"0x7f040000"})
        self.assertCountEqual(
            [{}, {"language": "en", "region": "US"}, {"density": 320}],
            [row["configuration_details"] for row in headline],
        )
        alias = next(row for row in result["resources"] if row["resource_id"] == "0x7f040004")
        self.assertEqual(alias["qualified_name"], "org.example.resources:string/secondary")
        self.assertNotIn(PRIVATE_VALUE, json.dumps(result))

    def test_configuration_identity_is_stable_across_zero_extended_headers(self):
        options = (configuration(b"en", b"GB", size=28), configuration(b"en", b"GB", size=64))
        inventories = [
            inspect_arsc(
                resource_table(type_chunk(0, config, struct.pack("<I", 0), resource_entry(0)))
            )
            for config in options
        ]
        self.assertEqual(inventories[0]["resources"], inventories[1]["resources"])

    def test_partial_keeps_valid_sibling_definitions(self):
        good = type_chunk(0, configuration(), struct.pack("<I", 0), resource_entry(0))
        bad = type_chunk(
            0, configuration(b"ar"), struct.pack("<I", 0), resource_entry(0), entries_offset=0
        )
        result = inspect_arsc(resource_table(bad, good))
        self.assertEqual(
            (result["status"], result["reason"]), ("partial", "invalid_type_entry_bounds")
        )
        self.assertEqual(result["counts"]["definitions"], 1)

    def test_invalid_and_unsupported_tables_have_distinct_status(self):
        with self.subTest("bad table"):
            self.assertEqual(inspect_arsc(b"not a table")["status"], "failed")
        with self.subTest("unsupported encoding"):
            data = resource_table(type_chunk(4, configuration(), b"", b""))
            result = inspect_arsc(data)
            self.assertEqual(
                (result["status"], result["reason"]), ("partial", "unsupported_type_flags")
            )
            self.assertEqual(result["resources"], [])

    def test_limits_distinguish_skipping_from_partial_inventory(self):
        offsets = struct.pack("<II", 0, 16)
        table = resource_table(
            type_chunk(0, configuration(), offsets, resource_entry(0) + resource_entry(1))
        )
        with patch("android_apk_mcp.arsc_reader.MAX_ARSC_BYTES", 8):
            result = inspect_arsc(table)
        self.assertEqual(
            (result["status"], result["reason"]), ("skipped_by_limit", "table_byte_limit")
        )
        with patch("android_apk_mcp.arsc_reader.MAX_DEFINITIONS", 1):
            result = inspect_arsc(table)
        self.assertEqual((result["status"], result["reason"]), ("partial", "definition_limit"))
        self.assertEqual(result["counts"]["definitions"], 1)

    def test_owned_flutter_fixture_contains_density_and_night_variants(self):
        if not FLUTTER_FIXTURE.is_file():
            self.skipTest("Build the owned demo Flutter APK to run the compiled-table check")
        with ZipFile(FLUTTER_FIXTURE) as archive:
            result = inspect_arsc(archive.read("resources.arsc"))
        self.assertEqual(result["status"], "complete", result)
        icon_rows = [
            row
            for row in result["resources"]
            if row["qualified_name"] == "org.mcp.mcp_flutter_demo:mipmap/ic_launcher"
        ]
        self.assertEqual(
            {row["configuration_details"]["density"] for row in icon_rows},
            {160, 240, 320, 480, 640},
        )
        style_rows = [
            row
            for row in result["resources"]
            if row["qualified_name"] == "org.mcp.mcp_flutter_demo:style/LaunchTheme"
        ]
        self.assertTrue(any(row["configuration"] == "default" for row in style_rows))
        self.assertTrue(
            any(row["configuration_details"].get("night_mode") == "night" for row in style_rows)
        )
        self.assertGreater(result["counts"]["definitions"], result["counts"]["resource_ids"])
