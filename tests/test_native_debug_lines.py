import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from android_apk_mcp.elf_identity import read_elf_identity
from android_apk_mcp.native_debug_lines import MAX_FILES, symbolicate_debug_files

TOOLS = ("g++", "addr2line", "nm", "objcopy")
SOURCE = """namespace receipt {
__attribute__((noinline,visibility("default")))
int total(int price) {
    volatile int tax = price * 2;
    return tax + 3;
}
}
"""


def run(*cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.PIPE)


class _GnuDebugLocationCases:
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "private-build-tree" / "receipt.cpp"
        self.source.parent.mkdir()
        self.source.write_text(SOURCE)

    def compile(self, version):
        binary = self.root / f"libreceipt{version}.so"
        run(
            "g++",
            "-fPIC",
            "-shared",
            "-O0",
            f"-gdwarf-{version}",
            "-Wl,--build-id=sha1",
            str(self.source),
            "-o",
            str(binary),
        )
        ident = read_elf_identity(binary)
        self.assertEqual(ident["build_id_status"], "present")
        key = (ident["abi"], ident["build_id"])
        symbol = re.search(
            r"^([a-fA-F0-9]+) ([a-fA-F0-9]+) T _ZN7receipt5totalEi$",
            run("nm", "-D", "-S", str(binary)),
            re.M,
        )
        self.assertIsNotNone(symbol)
        pc, size = (int(word, 16) for word in symbol.groups())
        return binary, key, pc, size

    def test_gnu_addr2line_agrees_for_dwarf4_and_dwarf5_separate_debug_file(self):
        for version in (4, 5):
            with self.subTest(version=version):
                binary, key, first, size = self.compile(version)
                debug = binary.with_suffix(".debug")
                run("objcopy", "--only-keep-debug", str(binary), str(debug))
                pcs = list(range(first, first + size))
                independent = run(
                    "addr2line", "-e", str(binary), "-s", "-f", "-C", *map(hex, pcs)
                ).splitlines()
                result = symbolicate_debug_files([debug], {key: set(pcs) | {first + size}})
                self.assertEqual(result["files"][0]["status"], "matched")
                self.assertNotIn((*key, first + size), result["matches"])
                for i, pc in enumerate(pcs):
                    row = result["matches"][(*key, pc)]
                    self.assertEqual(row["function"], "total")
                    self.assertIn("receipt::total(int)", independent[i * 2])
                    self.assertEqual(f"{row['file']}:{row['line']}", independent[i * 2 + 1])
                    self.assertEqual(row["evidence"], "DWARF line table")
                self.assertNotIn("private-build-tree", repr(result))

    def test_mismatches_ambiguous_inputs_and_compressed_or_stripped_sections(self):
        binary, key, pc, _ = self.compile(5)
        for bad in [
            (key[0], "0" * 40),
            ("arm64-v8a" if key[0] != "arm64-v8a" else "x86_64", key[1]),
        ]:
            result = symbolicate_debug_files([binary], {bad: {pc}})
            self.assertFalse(result["matches"])
            self.assertEqual(result["files"][0]["status"], "no_matching_frame")
        copy = self.root / "same-id.so"
        shutil.copyfile(binary, copy)
        result = symbolicate_debug_files([copy, binary], {key: {pc}})
        self.assertFalse(result["matches"])
        self.assertEqual([f["status"] for f in result["files"]], ["ambiguous_debug_files"] * 2)
        for option, status in [
            ("--compress-debug-sections=zlib-gnu", "compressed_elf_sections"),
            ("--compress-debug-sections=zlib", "compressed_elf_sections"),
            ("--strip-debug", "no_dwarf_lines"),
        ]:
            run("objcopy", option, str(binary), str(copy))
            result = symbolicate_debug_files([copy], {key: {pc}})
            self.assertFalse(result["matches"])
            self.assertEqual(result["files"][0]["status"], status)
            self.assertNotIn(str(self.root), json.dumps(result["files"]))


if sys.platform.startswith("linux"):

    @unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), "GNU C++ and binutils required")
    class NativeDebugLocationTests(_GnuDebugLocationCases, unittest.TestCase):
        pass


class NativeDebugLimitTests(unittest.TestCase):
    def test_worker_reads_file_with_spaces_without_shell_quoting(self):
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "sample with spaces.so"
            candidate.write_bytes(b"not an ELF")
            result = symbolicate_debug_files([candidate], {("x86_64", "0" * 40): {5}})
            self.assertEqual(
                result["files"], [{"file": candidate.name, "status": "no_verified_build_id"}]
            )
            self.assertFalse(result["matches"])

    def test_file_limit_before_opening_paths(self):
        with self.assertRaisesRegex(ValueError, "limit"):
            symbolicate_debug_files([Path("absent")] * (MAX_FILES + 1), {})
