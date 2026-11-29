import hashlib
import json
import struct
import tempfile
import time
import unittest
import zlib
from pathlib import Path

from test_dex_call_targets import invoking_fixture

from android_apk_mcp.dex_inventory import _classes, _definitions
from android_apk_mcp.dex_reader import _Dex
from android_apk_mcp.portable_smali import _operands, write_smali


def position_fixture():
    """Add a shared-style PC-to-line table with one position per DEX code unit."""
    data = bytearray(invoking_fixture())
    dex = _Dex(data)
    dex.tables["fields"] = dex.table(80, 8)
    deadline = time.monotonic() + 10
    method = next(m for m in _definitions(dex, _classes(dex, deadline), deadline) if m.code_offset)
    (map_offset,) = dex.unpack("I", 52)
    (count,) = dex.unpack("I", map_offset)
    entries = [dex.unpack("HHII", map_offset + 4 + 12 * i) for i in range(count - 1)]
    del data[map_offset:]
    # Line 1 at pc 0, then increment both PC and line eleven times.
    data.extend(bytes([1, 0, 0x0E] + [0x1E] * 11 + [0]))
    data.extend(bytes(-len(data) % 4))
    new_map = len(data)
    entries.extend([(0x2003, 0, 1, map_offset), (0x1000, 0, 1, new_map)])
    data.extend(struct.pack("<I", len(entries)))
    for entry in entries:
        data.extend(struct.pack("<HHII", *entry))
    struct.pack_into("<I", data, method.code_offset + 8, map_offset)
    struct.pack_into("<I", data, 52, new_map)
    struct.pack_into("<I", data, 32, len(data))
    struct.pack_into("<I", data, 104, len(data) - dex.data_offset)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return data


class SharedPositionTests(unittest.TestCase):
    def test_non_boundary_positions_keep_exact_interior_coordinates_and_partial_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = position_fixture()
            (root / "classes.dex").write_bytes(data)
            entry = dict(member="classes.dex", path="classes.dex", bytes=len(data), split=None)
            report = write_smali(root, {"files": [entry]}, time.monotonic() + 10)
            self.assertEqual(report["smali_generated_classes"], 1)
            self.assertEqual(report["smali_partial_debug_classes"], 1)
            self.assertEqual(report["smali_classes_with_all_line_positions"], 0)
            self.assertEqual(report["smali_dex"][0]["partial_debug_classes"], 1)
            row = json.loads((root / "smali.ndjson").read_text())
            self.assertEqual(row["debug_positions"], "partial")
            self.assertEqual(row["partial_debug_methods"], 1)
            self.assertEqual(row["interior_line_positions"], 5)
            self.assertEqual(row["trailing_line_positions"], 2)
            listing = (root / row["path"]).read_text()
            directives = [
                line.strip() for line in listing.splitlines() if line.strip().startswith(".line ")
            ]
            self.assertEqual(directives, [".line 1", ".line 3", ".line 6", ".line 9", ".line 10"])
            self.assertIn("# DEX debug line 2 at code-unit offset 0x1", listing)
            self.assertIn("Original DEX debug_info_item at byte offset", listing)
            self.assertNotIn(":pc_", listing)
            self.assertIn("invoke-static/range {}, Ldemo/Fixture;->alsoReferenceOnly()V", listing)

    def test_encoded_16_and_32_bit_wide_operands_use_integer_literals(self):
        for op, words, value in [
            (0x16, [0xFFFF], "-1"),
            (0x17, [0xFFFF, 0x3FFF], "1073741823"),
            (0x18, [1, 2, 0, 0], "131073L"),
            (0x19, [2], "562949953421312L"),
        ]:
            with self.subTest(op=op):
                self.assertEqual(
                    _operands(None, {"opcode": op, "units": [op, *words]}, 2), "v0, " + value
                )
