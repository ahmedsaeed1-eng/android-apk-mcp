import struct
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from test_dex_call_targets import invoking_fixture

from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_ir import lift_method
from android_apk_mcp.dex_reader import _code, _Dex

FLUTTER = Path(__file__).resolve().parents[1] / "demo/flutter/out/flutter-arm64.apk"


def protected_method(regions, handlers, *, limit=32, padding=0):
    # A standard code_item using the types from a known DEX fixture. Two invokes,
    # one return and two separate catch entries (code-unit addresses 7 and 9).
    data = bytearray(invoking_fixture())
    offset = len(data)
    units = [0x71, 0, 0, 0x71, 0, 0, 0x0E, 0x0D, 0x0E, 0x0D, 0x0E]
    data.extend(struct.pack("<4H2I", 1, 0, 0, len(regions), 0, len(units)))
    data.extend(struct.pack("<11H", *units))
    data.extend(struct.pack("<H", padding))
    for region in regions:
        data.extend(struct.pack("<IHH", *region))
    data.extend(handlers)
    struct.pack_into("<I", data, 32, len(data))
    data_offset = struct.unpack_from("<I", data, 108)[0]
    struct.pack_into("<I", data, 104, len(data) - data_offset)
    return _code(_Dex(bytes(data)), offset, "039", limit, 32)


class DexExceptionTests(unittest.TestCase):
    def test_ordered_typed_and_catch_all_are_shared_by_adjacent_regions(self):
        method = protected_method([(0, 3, 1), (3, 3, 1)], bytes([1, 0x7F, 1, 7, 9]))
        self.assertEqual(method["status"], "complete")
        ir = lift_method(method)
        self.assertEqual(ir["status"], "complete")
        self.assertEqual(
            ir["exception_regions"],
            [
                {"start": 0, "end": 3, "handler_offset": 1},
                {"start": 3, "end": 6, "handler_offset": 1},
            ],
        )
        self.assertEqual(
            ir["exception_handlers"],
            [
                {
                    "offset": 1,
                    "catches": [
                        {"type": "Ljava/lang/Object;", "target": 7},
                        {"type": None, "target": 9},
                    ],
                }
            ],
        )
        blocks = {b["label"]: b for b in ir["blocks"]}
        self.assertEqual(set(blocks), {"L0000", "L0003", "L0006", "L0007", "L0009"})
        self.assertEqual(blocks["L0000"]["successors"], ["L0003"])
        self.assertEqual(blocks["L0003"]["successors"], ["L0006"])
        self.assertEqual(
            [name for name, block in blocks.items() if block.get("exception_handler_offset") == 1],
            ["L0000", "L0003"],
        )

    def test_pure_catch_all_and_positive_typed_count(self):
        method = protected_method([(0, 3, 1), (3, 3, 3)], bytes([2, 0, 7, 1, 1, 9]))
        self.assertEqual(method["status"], "complete")
        self.assertEqual(method["exception_handlers"][0]["catches"], [{"type": None, "target": 7}])
        self.assertEqual(
            method["exception_handlers"][1]["catches"],
            [{"type": "Ljava/lang/Object;", "target": 9}],
        )

    def test_invalid_or_incomplete_table_keeps_code_without_inventing_edges(self):
        for regions, handlers, padding in [
            ([(0, 3, 2)], bytes([1, 0, 7]), 0),  # offset points into a catch
            ([(0, 4, 1)], bytes([1, 0, 7]), 0),  # range ends inside an instruction
            ([(0, 3, 1)], bytes([1, 0, 1]), 0),  # handler begins inside an instruction
            ([(0, 6, 1), (3, 3, 1)], bytes([1, 0, 7]), 0),
            ([(0, 3, 1)], bytes([1, 1, 2, 7]), 0),  # primitive catch type
            ([(0, 3, 1)], bytes([1, 0x80]), 0),  # truncated SLEB
            ([(0, 3, 1)], bytes([1, 0, 7]), 1),
        ]:
            with self.subTest(regions=regions, handlers=handlers, padding=padding):
                method = protected_method(regions, handlers, padding=padding)
                self.assertEqual(method["exception_table_status"], "invalid")
                ir = lift_method(method)
                self.assertEqual(ir["status"], "partial")
                self.assertTrue(ir["blocks"])
                self.assertNotIn("exception_handlers", ir)
                self.assertFalse(any("exception_handler_offset" in b for b in ir["blocks"]))

    def test_budgets_do_not_publish_unverified_tables(self):
        args = ([(0, 3, 1)], bytes([1, 0, 7]))
        limited = protected_method(*args, limit=1)
        self.assertEqual(limited["exception_table_status"], "unverified")
        self.assertEqual(lift_method(limited)["status"], "partial")
        with patch("android_apk_mcp.dex_reader.MAX_EXCEPTION_RECORDS", 2):
            limited = protected_method(*args)
        self.assertEqual(limited["exception_table_status"], "limited")
        self.assertEqual(limited["diagnostic"], "exception_table_limit")
        self.assertNotIn("exception_regions", limited)

    @unittest.skipUnless(FLUTTER.is_file(), "Build the signed Flutter fixture")
    def test_flutter_android_runtime_recovers_real_handler_blocks(self):
        with ZipFile(FLUTTER) as apk:
            data = apk.read("classes.dex")
        rows = iter_dex_ir(
            data, max_methods=4096, max_instructions=80000, deadline=time.monotonic() + 30
        )
        for row in rows:
            ir = row.get("ir") or {}
            if ir.get("exception_table_status") == "complete":
                blocks = {b["label"] for b in ir["blocks"]}
                self.assertTrue(ir["exception_regions"])
                for handler in ir["exception_handlers"]:
                    for catch in handler["catches"]:
                        self.assertIn(f"L{catch['target']:04x}", blocks)
                break
        else:
            self.fail("Expected a verified try/catch method in the Flutter Android runtime")
