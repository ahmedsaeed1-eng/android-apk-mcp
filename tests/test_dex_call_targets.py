import hashlib
import json
import struct
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from test_dex_inventory import DEMO

from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_reader import inspect_dex_code


def invoking_fixture(reference_index: int = 0, *, leading_nops: int = 0) -> bytes:
    """A standard DEX with a caller, a native callee, and an unrelated string literal."""
    names = [
        b"Ldemo/Fixture;",
        b"Ljava/lang/Object;",
        b"V",
        b"alsoReferenceOnly",
        b"fixture string literal",
        b"run",
    ]
    strings = 112
    types = strings + 4 * len(names)
    protos = types + 12
    methods = protos + 12
    classes = methods + 16
    data_offset = classes + 32
    data = bytearray(data_offset)
    data[:8] = b"dex\n039\0"
    struct.pack_into("<II", data, 36, 112, 0x12345678)
    sections = [
        (0x0001, 56, len(names), strings),
        (0x0002, 64, 3, types),
        (0x0003, 72, 1, protos),
        (0x0005, 88, 2, methods),
        (0x0006, 96, 1, classes),
    ]
    for _, header_offset, count, offset in sections:
        struct.pack_into("<II", data, header_offset, count, offset)
    for index, name in enumerate(names):
        struct.pack_into("<I", data, strings + 4 * index, len(data))
        data.extend(bytes([len(name)]) + name + b"\0")
    struct.pack_into("<III", data, types, 0, 1, 2)
    struct.pack_into("<III", data, protos, 2, 2, 0)
    struct.pack_into("<HHIHHI", data, methods, 0, 0, 3, 0, 0, 5)
    data.extend(bytes(-len(data) % 4))
    code = len(data)
    units = [0] * leading_nops + [0x1A, 4, 0x71, reference_index, 0, 0x77, reference_index, 0, 0x0E]
    data.extend(struct.pack("<4H2I", 1, 0, 0, 0, 0, len(units)))
    data.extend(struct.pack(f"<{len(units)}H", *units))
    class_data = len(data)
    # Encoded methods in index order: public static native, then public static with code.
    data.extend(bytes([0, 0, 2, 0, 0, 0x89, 0x02, 0, 1, 0x09, 0x80 | (code & 127), code >> 7]))
    struct.pack_into("<8I", data, classes, 0, 1, 1, 0, 0xFFFFFFFF, 0, class_data, 0)
    data.extend(bytes(-len(data) % 4))
    map_offset = len(data)
    entries = [
        (0, 1, 0),
        *((kind, count, start) for kind, _, count, start in sections),
        (0x2002, len(names), data_offset),
        (0x2001, 1, code),
        (0x2000, 1, class_data),
        (0x1000, 1, map_offset),
    ]
    data.extend(struct.pack("<I", len(entries)))
    for kind, count, offset in entries:
        data.extend(struct.pack("<HHII", kind, 0, count, offset))
    struct.pack_into("<I", data, 52, map_offset)
    struct.pack_into("<II", data, 104, len(data) - data_offset, data_offset)
    struct.pack_into("<I", data, 32, len(data))
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return bytes(data)


class DexCallTargetsTests(unittest.TestCase):
    def read_method(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "classes.dex"
            path.write_bytes(data)
            report = inspect_dex_code(path, method_name="run", method_descriptor="()V")
        return report["methods"][0]

    def test_declared_target_from_both_invoke_formats_reaches_project_ir(self):
        data = invoking_fixture()
        method = self.read_method(data)
        self.assertEqual(method["status"], "complete")
        expected = {"index": 0, "declared_target": "Ldemo/Fixture;->alsoReferenceOnly()V"}
        instructions = method["instructions"]
        self.assertEqual(
            [(r["offset"], r["method_reference"]) for r in instructions if "method_reference" in r],
            [(2, expected), (5, expected)],
        )
        methods = list(
            iter_dex_ir(data, max_methods=10, max_instructions=32, deadline=time.monotonic() + 30)
        )
        body = next(row for row in methods if row["identifier"] == "Ldemo/Fixture;->run()V")
        calls = body["ir"]["blocks"][0]["instructions"][1:3]
        for site in calls:
            self.assertEqual(site["method_reference"], expected)
            self.assertIn("method@0", site["text"])
            self.assertIn(expected["declared_target"], site["text"])
        self.assertNotIn("fixture string literal", json.dumps(methods))

    def test_invalid_reference_preserves_offset_index_and_following_instructions(self):
        method = self.read_method(invoking_fixture(reference_index=12))
        self.assertEqual(method["status"], "partial")
        self.assertEqual(
            method["instructions"][2]["method_reference"],
            {"index": 12, "reason": "invalid_method_reference"},
        )
        self.assertEqual(method["instructions"][-1]["mnemonic"], "return-void")

    def test_large_ir_expands_both_reference_limits_and_reports_exhaustion(self):
        data = invoking_fixture()
        count = len("Ldemo/Fixture;->alsoReferenceOnly()V")

        def references(profile):
            rows = iter_dex_ir(
                data,
                max_methods=10,
                max_instructions=32,
                deadline=time.monotonic() + 30,
                profile=profile,
            )
            run = next(row for row in rows if row["identifier"].endswith("->run()V"))
            return [
                i["method_reference"]
                for i in run["ir"]["blocks"][0]["instructions"]
                if "method_reference" in i
            ]

        with (
            patch("android_apk_mcp.dex_reader.MAX_CALL_TARGETS", 0),
            patch("android_apk_mcp.dex_reader.LARGE_CALL_TARGET_BYTES", count),
        ):
            self.assertTrue(
                all(row.get("reason") == "call_target_limit" for row in references("standard"))
            )
            first, second = references("large")
        self.assertIn("declared_target", first)
        self.assertEqual(second["reason"], "call_target_limit")

    def test_repeated_targets_obey_emitted_text_budget(self):
        target_length = len("Ldemo/Fixture;->alsoReferenceOnly()V")
        with patch("android_apk_mcp.dex_reader.MAX_CALL_TARGET_BYTES", target_length):
            method = self.read_method(invoking_fixture())
        first, second = method["instructions"][1:3]
        self.assertIn("declared_target", first["method_reference"])
        self.assertEqual(second["method_reference"], {"index": 0, "reason": "call_target_limit"})
        self.assertEqual(method["status"], "partial")

    @unittest.skipUnless(DEMO.is_file(), "Build the signed project APK fixture first.")
    def test_signed_demo_tracks_both_update_count_sites(self):
        with ZipFile(DEMO) as archive:
            data = archive.read("classes.dex")
        target = "Lorg/mcp/demo/MainActivity;->updateCount(Landroid/widget/TextView;)V"
        callers = []
        for method in iter_dex_ir(
            data, max_methods=200, max_instructions=4096, deadline=time.monotonic() + 30
        ):
            for block in (method.get("ir") or {}).get("blocks", ()):
                for row in block["instructions"]:
                    if row.get("method_reference", {}).get("declared_target") == target:
                        callers.append(method["identifier"])
        self.assertIn("Lorg/mcp/demo/MainActivity;->onCreate(Landroid/os/Bundle;)V", callers)
        self.assertTrue(any("lambda$onCreate" in identifier for identifier in callers))
        self.assertEqual(len(callers), 2)
