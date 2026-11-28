import struct
import tempfile
import unittest
from pathlib import Path

from android_apk_mcp.native_code import inspect_native_code

WORDS = (
    0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
    0x910003FD,  # add x29, sp, #0
    0xB4000040,  # cbz x0, +8
    0x52800028,  # movz w8, #1
    0x94000002,  # bl +8
    0x390CA408,  # strb w8, [x0, #0x329]
    0xA8C17BFD,  # ldp x29, x30, [sp], #16
    0xD65F03C0,  # ret
)


def arm64_elf(words=WORDS, *, symbol=True, executable=True, machine=183) -> bytes:
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    text_offset, text_address = 128, 0x1080
    sym_offset, str_offset, names_offset, sections_offset = 192, 248, 264, 320
    names = b"\0.text\0.dynsym\0.dynstr\0.shstrtab\0"
    strings = b"\0sample\0"
    code = struct.pack("<" + "I" * len(words), *words)
    symtab = bytearray(24)
    if symbol:
        symtab.extend(struct.pack("<IBBHQQ", 1, 0x12, 0, 1, text_address, len(code)))
    header = struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, sections_offset, 0, 64, 56, 1, 64, 5, 4
    )
    mapped = text_offset + len(code)
    program = struct.pack(
        "<IIQQQQQQ", 1, 5 if executable else 4, 0, 0x1000, 0x1000, mapped, mapped, 4096
    )
    section = struct.Struct("<IIQQQQIIQQ")
    table = b"".join(
        (
            bytes(section.size),
            section.pack(1, 1, 6, text_address, text_offset, len(code), 0, 0, 4, 0),
            section.pack(7, 11, 0, 0, sym_offset, len(symtab), 3, 1, 8, 24),
            section.pack(15, 3, 0, 0, str_offset, len(strings), 0, 0, 1, 0),
            section.pack(23, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0),
        )
    )
    fixture = bytearray(sections_offset + len(table))
    fixture[: len(ident + header + program)] = ident + header + program
    fixture[text_offset : text_offset + len(code)] = code
    fixture[sym_offset : sym_offset + len(symtab)] = symtab
    fixture[str_offset : str_offset + len(strings)] = strings
    fixture[names_offset : names_offset + len(names)] = names
    fixture[sections_offset:] = table
    return bytes(fixture)


class NativeCodeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="native-code-fixture-")
        self.addCleanup(folder.cleanup)
        self.lib = Path(folder.name) / "libfixture.so"

    def test_reads_named_function_and_reports_actual_branch_targets(self):
        data = arm64_elf()
        self.lib.write_bytes(data)
        report = inspect_native_code(self.lib, symbol="sample")
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["selection"]["kind"], "symbol_function")
        self.assertEqual(report["selection"]["symbol"], "sample")
        self.assertEqual(report["coverage"], {"decoded": 8, "unknown": 0, "truncated": False})
        instructions = report["instructions"]
        self.assertEqual(
            [item["mnemonic"] for item in instructions],
            ["stp", "add", "cbz", "movz", "bl", "strb", "ldp", "ret"],
        )
        self.assertEqual(
            (instructions[2]["flow"], instructions[2]["target"]), ("conditional_jump", "0x1090")
        )
        self.assertEqual((instructions[4]["flow"], instructions[4]["target"]), ("call", "0x1098"))
        self.assertTrue(instructions[0]["operation"].startswith("sp = sp + (-16)"))
        self.assertEqual(instructions[-1]["flow"], "return")
        self.assertEqual(self.lib.read_bytes(), data)

    def test_stripped_inputs_and_unrecognized_words_have_accurate_coverage(self):
        self.lib.write_bytes(arm64_elf((0xFFFFFFFF, 0x17FFFFFF, *WORDS[2:]), symbol=False))
        report = inspect_native_code(self.lib, instruction_limit=2)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["selection"]["kind"], "executable_section_sample")
        self.assertIsNone(report["selection"]["symbol"])
        self.assertEqual(report["coverage"], {"decoded": 1, "unknown": 1, "truncated": True})
        self.assertEqual(report["instructions"][0]["mnemonic"], ".word")
        self.assertEqual(report["instructions"][1]["target"], "0x1080")
        missing = inspect_native_code(self.lib, symbol="sample")
        self.assertEqual(missing["diagnostic"], "function_symbol_not_found")
        self.assertNotIn("instructions", missing)

    def test_rejects_ranges_not_mapped_executable_and_unsupported_architecture(self):
        self.lib.write_bytes(arm64_elf(executable=False))
        unavailable = inspect_native_code(self.lib)
        self.assertEqual(
            (unavailable["status"], unavailable["diagnostic"]),
            ("unavailable", "no_executable_section_range"),
        )
        self.lib.write_bytes(arm64_elf(machine=62))
        unsupported = inspect_native_code(self.lib)
        self.assertEqual(unsupported["status"], "unsupported")
        with self.assertRaisesRegex(ValueError, "instruction limit"):
            inspect_native_code(self.lib, instruction_limit=0)
