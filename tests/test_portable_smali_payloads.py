import struct
import unittest

from test_dex_call_targets import invoking_fixture

from android_apk_mcp.dex_inventory import _classes, _definitions
from android_apk_mcp.dex_reader import DexError, _Dex
from android_apk_mcp.portable_smali import _method


def render(units, *, limit=4096, registers=1):
    """Replace the fixture method's code area with one real code_item of the same capacity."""
    blob = bytearray(invoking_fixture(leading_nops=max(0, len(units) - 9)))
    dex = _Dex(blob)
    dex.tables["fields"] = dex.table(80, 8)
    deadline = float("inf")
    method = next(
        item for item in _definitions(dex, _classes(dex, deadline), deadline) if item.code_offset
    )
    struct.pack_into("<4H2I", blob, method.code_offset, registers, 0, 0, 0, 0, len(units))
    struct.pack_into(f"<{len(units)}H", blob, method.code_offset + 16, *units)
    return "\n".join(_method(dex, method, "039", deadline, limit))


class SmaliPayloadTests(unittest.TestCase):
    def test_packed_negative_keys_with_switch_after_the_payload(self):
        # goto 10, return @1, aligned payload @2, switch @10, return @13.
        body = render(
            [
                0x0A28,
                0x0E,
                0x100,
                2,
                0xFFFE,
                0xFFFF,
                0xFFF7,
                0xFFFF,
                3,
                0,
                0x2B,
                0xFFF8,
                0xFFFF,
                0x0E,
            ]
        )
        self.assertIn(":pc_1\n    return-void", body)
        self.assertIn(":pc_2\n    .packed-switch -0x2\n        :pc_1\n        :pc_d\n", body)
        self.assertIn(":pc_a\n    packed-switch v0, :pc_2", body)

    def test_sparse_signed_keys_and_multiple_cases_with_same_target(self):
        body = render([0x2C, 4, 0, 0x0E, 0x200, 2, 0, 0x8000, 0xFFFF, 0x7FFF, 3, 0, 3, 0])
        self.assertIn("-0x80000000 -> :pc_3\n        0x7fffffff -> :pc_3", body)
        self.assertEqual(body.count(":pc_3\n    return-void"), 1)

    def test_large_table_and_budget(self):
        cases = 300
        words = [0x2B, 4, 0, 0x0E, 0x100, cases, 0, 0] + [3, 0] * cases
        self.assertEqual(render(words).count("        :pc_3"), cases)
        with self.assertRaisesRegex(DexError, "switch_case_limit"):
            render(words, limit=200)

    def test_shared_array_and_raw_float_bits(self):
        body = render([0x26, 8, 0, 0x26, 5, 0, 0x0E, 0, 0x300, 4, 2, 0, 1, 0x7FC0, 0, 0x8000])
        self.assertEqual(body.count("fill-array-data v0, :pc_8"), 2)
        self.assertIn(".array-data 4\n        0x7fc00001\n        -0x80000000", body)

    def test_primitive_widths_and_odd_byte_alignment(self):
        for width, words, expected in [
            (1, [0x7F80, 0x00FF], "-0x80t\n        0x7ft\n        -0x1t"),
            (2, [0x8000], "-0x8000s"),
            (8, [0, 0, 0, 0x8000], "-0x8000000000000000L"),
        ]:
            with self.subTest(width=width):
                body = render([0x26, 4, 0, 0x0E, 0x300, width, 3 if width == 1 else 1, 0, *words])
                self.assertIn(expected, body)

    def test_unreferenced_array_remains_at_original_offset(self):
        body = render([0x0E, 0, 0x300, 1, 1, 0, 0x7F])
        self.assertIn("return-void\n    nop\n    .array-data 1\n        0x7ft", body)

    def test_empty_payloads_preserve_their_positions(self):
        for opcode, header, directive in [
            (0x2B, [0x100, 0, 0, 0], ".packed-switch 0x0"),
            (0x2C, [0x200, 0], ".sparse-switch"),
            (0x26, [0x300, 1, 0, 0], ".array-data 1"),
        ]:
            with self.subTest(opcode=opcode):
                self.assertIn(directive, render([opcode, 4, 0, 0x0E, *header]))

    def test_rejects_unrepresentable_and_malformed_payloads(self):
        cases = [
            ([0x2B, 8, 0, 0x2B, 5, 0, 0x0E, 0x0E, 0x100, 1, 0, 0, 3, 0], "shared_switch_payload"),
            ([0x2C, 4, 0, 0x0E, 0x200, 2, 7, 0, 7, 0, 3, 0, 3, 0], "invalid_switch_keys"),
            ([0x2B, 4, 0, 0x0E, 0x100, 2, 0xFFFF, 0x7FFF, 3, 0, 3, 0], "invalid_switch_keys"),
            ([0x0E, 0, 0x200, 0], "unreferenced_switch_payload"),
            ([0x2B, 4, 0, 0x0E, 0x100, 0, 1, 0], "noncanonical_empty_packed_switch"),
            ([0x26, 4, 0, 0x0E, 0x300, 1, 1, 0, 0x01FF], "nonzero_array_payload_padding"),
            ([0x126, 4, 0, 0x0E, 0x300, 1, 0, 0], "invalid_register"),
            ([0x2B, 4, 0, 0x0E, 0x100, 1, 0, 0, 1, 0], "invalid_instruction_target"),
        ]
        for words, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(DexError, error):
                render(words)
