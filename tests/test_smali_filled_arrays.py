import unittest
from unittest.mock import Mock

from android_apk_mcp.dex_reader import DexError
from android_apk_mcp.portable_smali import _operands


class FilledArrayTests(unittest.TestCase):
    def render(self, words, descriptor, registers=16):
        dex = Mock()
        dex.type_name.return_value = descriptor
        row = {"opcode": words[0] & 255, "units": words}
        result = _operands(dex, row, registers)
        dex.type_name.assert_called_once_with(words[1])
        return result

    def test_list_uses_c_through_g_in_order_and_preserves_duplicates(self):
        self.assertEqual(
            self.render([0x5924, 0x345, 0x7172], "[Ljava/lang/String;"),
            "{v2, v7, v1, v7, v9}, [Ljava/lang/String;",
        )
        self.assertEqual(self.render([0x0024, 5, 0], "[I", 0), "{}, [I")
        self.assertEqual(self.render([0x1124, 0, 0xF], "[[J"), "{v15}, [[J")

    def test_range_accepts_contiguous_registers_and_zero_arguments(self):
        self.assertEqual(self.render([0xFF25, 0x200, 0x1FE], "[[D", 0x2FD), "{v510 .. v764}, [[D")
        self.assertEqual(self.render([0x0025, 5, 0], "[I", 0), "{}, [I")

    def test_operand_counts_and_registers_are_validated(self):
        for words, registers, reason in (
            ([0x6024, 0, 0], 16, "invalid_array_count"),
            ([0x1024, 0, 3], 3, "invalid_register"),
            ([0x5324, 0, 0], 3, "invalid_register"),
            ([0x0225, 0, 2], 3, "invalid_register"),
            ([0x0225, 0, 0xFFFE], 0xFFFF, "invalid_register"),
        ):
            with self.subTest(words=words), self.assertRaisesRegex(DexError, reason):
                self.render(words, "[I", registers)

    def test_rejects_scalars_wide_elements_and_unsafe_descriptors(self):
        for descriptor in (
            "I",
            "Ljava/lang/Object;",
            "[D",
            "[J",
            "[V",
            "[I\n.method",
            "[" * 256 + "I",
        ):
            with self.subTest(descriptor=descriptor), self.assertRaises(DexError):
                self.render([0x1024, 0, 0], descriptor)
