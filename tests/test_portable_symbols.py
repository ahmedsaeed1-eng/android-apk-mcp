import hashlib
import json
import shutil
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from test_native_analysis import FLUTTER_APK, sectionless_x86_elf

from android_apk_mcp.portable_symbols import write_symbols


def _item(root, name, data, abi="x86_64", split=None):
    path = root / (split or "base") / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "member": f"lib/{abi}/{name}",
        "split": split,
    }


def _rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


class PortableSymbolTests(unittest.TestCase):
    def test_no_sections_preserves_dependencies_and_bad_sibling(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            files = [
                _item(root, "libtiny.so", sectionless_x86_elf(), abi="x86", split="part"),
                _item(root, "libbad.so", b"\x7fELF"),
            ]
            files.append({**files[0], "member": "ignored.so"})
            report = write_symbols(root, {"files": files}, time.monotonic() + 20)
            valid, bad = _rows(root / "native-libraries.ndjson")
            self.assertEqual(report["status"], "partial")
            self.assertEqual((report["libraries"], report["indexed_libraries"]), (2, 1))
            self.assertEqual(valid["availability"], "no_section_table")
            self.assertEqual((valid["soname"], valid["needed"]), ("libtiny.so", ["libc.so"]))
            self.assertEqual(bad["status"], "failed")
            self.assertEqual(report["dependencies"], 1)
            self.assertIn("libc.so", (root / "symbols.html").read_text())
            self.assertEqual(_rows(root / "symbols.ndjson"), [])

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("cc") and shutil.which("strip"),
        "Linux ELF compiler and strip",
    )
    def test_compiled_shared_library_static_dynamic_and_stripped(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.c"
            source.write_text(
                "extern int puts(const char *);\n"
                "int Java_pkg_Thing_data;\n"
                "int data_counter;\n"
                "static int helper(void) { return data_counter; }\n"
                'int JNI_OnLoad(void) { puts("fixture"); return helper(); }\n'
                "int Java_pkg_Thing_total(void) { return helper(); }\n"
                "extern int Java_pkg_Thing_import(void);\n"
                "int call_import(void) { return Java_pkg_Thing_import(); }\n"
            )
            shared = root / "compiled.so"
            subprocess.run(
                [
                    "cc",
                    "-shared",
                    "-fPIC",
                    "-O0",
                    "-Wl,-soname,libsymbols.so",
                    "-o",
                    shared,
                    source,
                ],
                check=True,
                capture_output=True,
            )
            data = shared.read_bytes()
            if not data.startswith(b"\x7fELF"):
                self.skipTest("Compiler produces non-ELF libraries")
            # Use an unrecognised ABI label for this host-built ELF across test architectures.
            files = [_item(root, "sample.so", data, abi="host", split="feature")]
            subprocess.run(["strip", "--strip-all", shared], check=True, capture_output=True)
            files.append(_item(root, "sample.so", shared.read_bytes(), abi="host"))
            with patch("android_apk_mcp.portable_symbols.PAGE_ROWS", 2):
                report = write_symbols(root, {"files": files}, time.monotonic() + 20)
            self.assertEqual(report["status"], "complete", report)
            self.assertEqual(report["jni_exports"], 4)
            full, stripped = _rows(root / "native-libraries.ndjson")
            self.assertEqual(full["availability"], "static_symbol_table_present")
            self.assertEqual(stripped["availability"], "dynamic_only_no_static_table")
            self.assertTrue(
                all((root / page).is_file() for page in full["pages"] + stripped["pages"])
            )
            rows = _rows(root / "symbols.ndjson")
            self.assertEqual(report["symbols"], len(rows))
            for row in rows:
                page, _, anchor = row["browser_path"].partition("#")
                self.assertIn(f'id="{anchor}"', (root / page).read_text())
            self.assertIn(f'href="{full["pages"][1]}"', (root / full["pages"][0]).read_text())
            self.assertIn(f'href="{full["pages"][0]}"', (root / full["pages"][1]).read_text())
            for obj in full["jni_links"]:
                self.assertIn(obj["path"], (root / "symbols.html").read_text())
            self.assertEqual({r["abi"] for r in rows}, {"host"})
            self.assertEqual({r["member"] for r in rows}, {"lib/host/sample.so"})
            self.assertEqual(
                {r["name"] for r in rows if r["jni_export"]}, {"JNI_OnLoad", "Java_pkg_Thing_total"}
            )
            helpers = [r for r in rows if r["name"] == "helper"]
            self.assertEqual(len(helpers), 1)
            self.assertEqual(
                (helpers[0]["table_type"], helpers[0]["binding"], helpers[0]["split"]),
                (".symtab", "local", "feature"),
            )
            self.assertTrue(
                any(r["kind"] == "object" and r["name"] == "data_counter" for r in rows)
            )
            self.assertTrue(all(not r["jni_export"] for r in rows if not r["defined"]))
            for page in full["pages"]:
                self.assertIn(page, (root / "symbols.html").read_text())
            with TemporaryDirectory() as limited:
                dst = Path(limited)
                item = _item(dst, "sample.so", data, abi="host")
                with patch("android_apk_mcp.portable_symbols.MAX_TABLE_ENTRIES", 1):
                    result = write_symbols(
                        dst, {"files": [item]}, time.monotonic() + 20, profile="standard"
                    )
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["symbols"], 0)
                self.assertTrue(_rows(dst / "native-libraries.ndjson")[0]["diagnostics"])

    def test_dependency_links_match_the_packaged_abi_and_show_multiple_candidates(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            data = sectionless_x86_elf()
            files = [
                _item(root, "libclient.so", data, "x86"),
                _item(root, "libc.so", data, "x86", "feature1"),
                _item(root, "libc.so", data, "x86", "feature2"),
                _item(root, "libc.so", data, "x86_64", "other-abi"),
            ]
            write_symbols(root, {"files": files}, time.monotonic() + 20)
            html = (root / "symbols.html").read_text()
            first = html.partition('<article id="lib-1">')[2].partition("</article>")[0]
            self.assertIn("2 packaged candidates", first)
            self.assertIn('href="#lib-2"', first)
            self.assertIn('href="#lib-3"', first)
            self.assertNotIn('href="#lib-4"', first)

    def test_big_endian_elf32_without_section_names(self):
        strings = b"\0Java_demo_local<value>\0Java_demo_import\0"
        entries = b"".join(
            struct.pack(">IIIBBH", *sym)
            for sym in (
                (0, 0, 0, 0, 0, 0),
                (1, 0x1034, 8, 0x12, 3, 3),
                (strings.index(b"Java_demo_import"), 0, 0, 0x22, 0, 0),
            )
        )
        section_offset = 52 + len(strings) + len(entries)
        ident = b"\x7fELF\x01\x02\x01" + bytes(9)
        header = struct.pack(
            ">HHIIIIIHHHHHH", 3, 8, 1, 0, 0, section_offset, 0, 52, 32, 0, 40, 4, 0
        )
        sections = b"".join(
            struct.pack(">IIIIIIIIII", *section)
            for section in (
                (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                (0, 3, 0, 0, 52, len(strings), 0, 0, 1, 0),
                (0, 11, 0, 0, 52 + len(strings), len(entries), 1, 1, 1, 16),
                (0, 8, 0, 0x1034, 0, 8, 0, 0, 1, 0),
            )
        )
        data = ident + header + strings + entries + sections
        with TemporaryDirectory() as work:
            root = Path(work)
            item = _item(root, "sample.so", data, abi="fixture")
            result = write_symbols(root, {"files": [item]}, time.monotonic() + 20)
            self.assertEqual((result["symbols"], result["jni_exports"]), (2, 1))
            actual, imported = _rows(root / "symbols.ndjson")
            self.assertEqual(
                (actual["value"], actual["size"], actual["visibility"]), (0x1034, 8, "protected")
            )
            self.assertTrue(actual["exported"])
            self.assertFalse(imported["defined"])
            self.assertFalse(imported["jni_export"])
            library = _rows(root / "native-libraries.ndjson")[0]
            self.assertEqual((library["elf_class"], library["endianness"]), (32, "big"))
            self.assertIn("local&lt;value&gt;", (root / library["pages"][0]).read_text())

    @unittest.skipUnless(FLUTTER_APK.is_file(), "Build the signed Flutter fixture first")
    def test_real_flutter_android_arm64(self):
        with TemporaryDirectory() as work, ZipFile(FLUTTER_APK) as apk:
            root = Path(work)
            files = [
                _item(root, name, apk.read(f"lib/arm64-v8a/{name}"), abi="arm64-v8a", split="arm64")
                for name in ("libapp.so", "libflutter.so")
            ]
            report = write_symbols(root, {"files": files}, time.monotonic() + 30)
            self.assertEqual(report["status"], "complete", report)
            app, engine = _rows(root / "native-libraries.ndjson")
            self.assertEqual(engine["machine"], "AArch64")
            self.assertIn("libc.so", engine["needed"])
            rows = _rows(root / "symbols.ndjson")
            self.assertGreater(app["symbols"], 0)
            self.assertTrue(any(row["name"] == "JNI_OnLoad" and row["jni_export"] for row in rows))
            self.assertEqual(report["jni_exports"], sum(r["jni_export"] for r in rows))
