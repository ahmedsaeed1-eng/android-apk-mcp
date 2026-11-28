import json
import shutil
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from android_apk_mcp.native_analysis import analyze_native

FLUTTER_APK = Path(__file__).resolve().parents[1] / "demo/flutter/out/flutter-arm64.apk"


def sectionless_x86_elf() -> bytes:
    """Create a small ELF fixture with a file-backed Android dynamic table."""
    ident = b"\x7fELF\x01\x01\x01" + b"\0" * 9
    header = struct.pack("<HHIIIIIHHHHHH", 3, 3, 1, 0, 52, 0, 0, 52, 32, 3, 40, 0, 0)
    load_address = 0x1000
    names_offset, interpreter_offset, dynamic_offset = 160, 192, 224
    names = b"\0libc.so\0libtiny.so\0"
    interpreter = b"/system/bin/linker\0"
    dynamic = b"".join(
        struct.pack("<iI", tag, value)
        for tag, value in (
            (1, 1),
            (5, load_address + names_offset),
            (10, len(names)),
            (14, 9),
            (0, 0),
        )
    )
    file_size = dynamic_offset + len(dynamic)

    def program(kind, offset, size, flags, alignment):
        address = load_address + offset
        return struct.pack(
            "<IIIIIIII", kind, offset, address, address, size, size, flags, alignment
        )

    programs = b"".join(
        (
            program(1, 0, file_size, 5, 4096),
            program(2, dynamic_offset, len(dynamic), 4, 4),
            program(3, interpreter_offset, len(interpreter), 4, 1),
        )
    )
    fixture = bytearray(file_size)
    fixture[: len(ident + header + programs)] = ident + header + programs
    fixture[names_offset : names_offset + len(names)] = names
    fixture[interpreter_offset : interpreter_offset + len(interpreter)] = interpreter
    fixture[dynamic_offset:] = dynamic
    return bytes(fixture)


class NativeAnalysisTests(unittest.TestCase):
    def test_sectionless_elf_records_dynamic_metadata_and_prioritizes_valid_sibling(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            binary = root / "libtiny.so"
            binary.write_bytes(sectionless_x86_elf())
            malformed = root / "truncated.so"
            malformed.write_bytes(sectionless_x86_elf()[:60])
            output = root / "native"
            result = analyze_native(
                [
                    ("", "lib/x86/libtiny.so", binary),
                    ("config.x86", "lib/x86/truncated.so", malformed),
                    ("config.arm64", "lib/arm64-v8a/libtiny.so", binary),
                ],
                output,
            )

            self.assertEqual(result["status"], "partial", result)
            valid, incomplete, abi_mismatch = result["libraries"]
            self.assertEqual(valid["split"], None)
            self.assertEqual(valid["status"], "complete")
            self.assertEqual(incomplete["status"], "failed")
            self.assertNotIn("artifact", incomplete)
            self.assertEqual(abi_mismatch["status"], "partial")
            self.assertEqual(abi_mismatch["diagnostic"], "android_abi_mismatch")

            report = json.loads((output / valid["artifact"]).read_bytes())
        self.assertEqual(report["binary_type"], "ET_DYN")
        self.assertEqual(report["elf_class"], 32)
        self.assertEqual(report["machine"], "x86")
        self.assertTrue(report["abi_matches"])
        self.assertFalse(report["section_table_present"])
        self.assertEqual(report["sections"], [])
        self.assertEqual(report["interpreter"], "/system/bin/linker")
        self.assertEqual(report["load_segments"][0]["file_size"], len(sectionless_x86_elf()))
        self.assertEqual(
            report["dynamic"], {"present": True, "soname": "libtiny.so", "needed": ["libc.so"]}
        )

    @unittest.skipUnless(FLUTTER_APK.is_file(), "Build the signed Flutter fixture first")
    def test_real_flutter_android_libraries_have_native_metadata(self):
        with TemporaryDirectory() as work, ZipFile(FLUTTER_APK) as apk:
            root = Path(work)
            libraries = []
            for name in ("libapp.so", "libflutter.so"):
                member = f"lib/arm64-v8a/{name}"
                binary = root / name
                with apk.open(member) as source, binary.open("wb") as target:
                    shutil.copyfileobj(source, target)
                libraries.append(("", member, binary))
            output = root / "native"
            result = analyze_native(libraries, output)

            self.assertEqual(result["status"], "complete", result)
            app, engine = (
                json.loads((output / library["artifact"]).read_bytes())
                for library in result["libraries"]
            )
        self.assertEqual(app["machine"], "AArch64")
        self.assertEqual(app["binary_type"], "ET_DYN")
        self.assertIn(".text", {section["name"] for section in app["sections"]})
        self.assertGreater(app["symbols"]["exported_count"], 0)
        self.assertEqual(engine["dynamic"]["soname"], "libflutter.so")
        self.assertIn("libc.so", engine["dynamic"]["needed"])
