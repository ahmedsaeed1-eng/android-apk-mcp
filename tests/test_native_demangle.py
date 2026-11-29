import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_native_code import arm64_elf
from test_portable_search import SearchDocument
from test_portable_symbols import _item

from android_apk_mcp.native_demangle import demangle_itanium
from android_apk_mcp.portable_symbols import write_symbols


class NativeDemangleTests(unittest.TestCase):
    def test_names_from_android_arm64_cpp_fixture(self):
        expected = {
            "_ZN6mobile8renderer5ColorC1Ej": "mobile::renderer::Color::Color(unsigned int)",
            "_ZN6mobile8renderer5ColorD2Ev": "mobile::renderer::Color::~Color()",
            "_ZNK6mobile8renderer5Color5blendEjf": "mobile::renderer::Color::blend(unsigned int, float) const",
            "_ZN6mobile8renderer5ColorpLERKS1_": "mobile::renderer::Color::operator+=(mobile::renderer::Color const&)",
            "_ZNK6mobile8renderer5ColorixEi": "mobile::renderer::Color::operator[](int) const",
            "_ZNK6mobile8renderer5ColorcvbEv": "mobile::renderer::Color::operator bool() const",
            "_ZN6mobile8renderer5paintERKNS0_5ColorES3_PKc": "mobile::renderer::paint(mobile::renderer::Color const&, mobile::renderer::Color const&, char const*)",
            "_ZN6mobile8renderer3sumIiEET_S2_S2_": "int mobile::renderer::sum<int>(int, int)",
            "_ZN6mobile8renderer7featureILi7EEEiv": "int mobile::renderer::feature<7>()",
            "_ZNK6mobile8renderer3VecIiE6lengthERKi": "mobile::renderer::Vec<int>::length(int const&) const",
            "_Z3fooIRiEvOT_": "void foo<int&>(int&)",
            "_ZTVN3app4ViewE": "vtable for app::View",
        }
        for name, display in expected.items():
            with self.subTest(name=name):
                self.assertEqual(demangle_itanium(name), display)

    def test_unsupported_encodings_never_get_a_partial_name(self):
        for raw in (
            "JNI_OnLoad",
            "_Z",
            "_ZN3foo",
            "_Z8bad",
            "_Z1fS3_",
            "_Z1fT_",
            "_Z4foo<i",
            "_Z1fiv",
            "_Z1fv@VERSION",
            "_Z1f" + "P" * 300 + "i",
            "_Z" + "1x" * 1200,
            "_ZN3网格E",
            "_ZN2ab1fESZZZ_",
        ):
            with self.subTest(name=raw[:50]):
                self.assertIsNone(demangle_itanium(raw))

    def test_symbol_export_searches_both_spellings_and_keeps_unrecognized_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw, unsupported = "_Z1fPi", "_Z1f??"
            files = [
                _item(root, name, arm64_elf().replace(b"sample", value.encode()), "arm64-v8a")
                for name, value in (("libdemo.so", raw), ("libother.so", unsupported))
            ]
            with patch("android_apk_mcp.portable_symbols.PAGE_ROWS", 1):
                report = write_symbols(root, {"files": files}, time.monotonic() + 5)
            self.assertEqual(report["demangled_symbols"], 1)
            self.assertEqual((report["search_indexed"], report["search_omitted"]), (2, 0))
            first, second = map(json.loads, (root / "symbols.ndjson").read_text().splitlines())
            self.assertEqual((first["name"], first["demangled_name"]), (raw, "f(int*)"))
            self.assertEqual(second["name"], unsupported)
            self.assertNotIn("demangled_name", second)
            search = SearchDocument((root / "symbol-search.html").read_text())
            records = json.loads(search.data)
            for pos, row in enumerate((first, second)):
                display, kind, origin, library, page, table, symbol = records[pos]
                link = f"symbols-{library:04d}-{page:04d}.html#symbol-{table}-{symbol}"
                self.assertEqual(link, row["browser_path"])
                self.assertIn(row["name"], display + " " + origin)
                page_body = (root / link.split("#")[0]).read_text()
                self.assertIn(f'id="{link.split("#")[1]}"', page_body)
                self.assertIn(display, page_body)
            self.assertEqual(records[0][0], "f(int*)")
            self.assertIn("libdemo.so", records[0][2])
            self.assertEqual(
                json.loads((root / "native-libraries.ndjson").read_text().splitlines()[0])[
                    "build_id_status"
                ],
                "absent",
            )

    def test_malformed_utf8_symbol_preserves_exact_original_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = b"_Z1f\xffx"
            lib = _item(root, "libraw.so", arm64_elf().replace(b"sample", raw), "arm64-v8a")
            write_symbols(root, {"files": [lib]}, time.monotonic() + 5)
            record = json.loads((root / "symbols.ndjson").read_text())
            self.assertEqual(bytes.fromhex(record["name_bytes_hex"]), raw)
            self.assertNotIn("demangled_name", record)
