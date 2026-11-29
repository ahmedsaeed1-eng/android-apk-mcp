import base64
import struct
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.dex_reader import DexError, _Dex
from android_apk_mcp.portable_smali import write_smali
from android_apk_mcp.smali_metadata import ClassMetadata

# Smali 2.5.2 assembled this original 960-byte fixture containing Ldemo/A;.
# The assertions below describe its annotations, parameter names and static field.
FIXTURE = zlib.decompress(
    base64.b64decode(
        b"eJxNk7tvE0EQxmfu5QdxuDiRTSAgF+kdCRp0ReSQALaMoIhcUXD4DrBjn8G6BCNRhAJEQUtBQ0PBn4CEkEjh"
        b"LpGQKJDoKFAauigSASHCN7dr7JF+O7Ozj9vZ/S4IB9ml8xdpN+7sHXxaWH298uf5paNU7tXPB0Hz7X5lxyS6"
        b"T0SDxoU8aftuEBVJ5U+APcDgCGCILFZ+jlV+Ec1jJFZZcQXUwDq4BdpgAJ6Bl+ANeAfeg49gCHbBZ/AVfAP7"
        b"4Ac4AL/AMauzsT6DKecANnBACqRBBmTBlPZpQ80/mcy3knqkP6t9QXu21FqxY9gLJL8AF3CVuEbpehB2e+WK"
        b"R1kdRZE3yq55NKWiy62wE/zvVaMo7HuUU71rYXyvNx684ff9rkf5etvf8ssdP7pbvn67HTZjj7hBZqNSR1Or"
        b"ku33+/4jspu9zSgm+458geyWbE1WKw67ZG6EGI/8boiBLb+zGZL1sBVI2+tv0KjGpM6nnJKrMkwjtzBNbPw1"
        b"DxcP2fm9tLM8s718rjhzKnOG5+k0u2cdzhfnOK1uWa2fNZQvaD+v/Yr2a/q+xdYn4gDBTT1n9IZiHZ2r60Ss"
        b"+9vSNwrybMm7iX3QY9OUCDBDPLT5SZpGwuUJP9KvMaFhc0LH1oSWbRrr2aGxpo2S2kc0za7Ki57skopFG1ZJ"
        b"rZd7MV21/qrU7ao9pR5HzxdNmTpOatHxUCbqWDRH+lvyH/4DEgd5KQ=="
    )
)


class SmaliMetadataTests(unittest.TestCase):
    def export(self, data):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        path = root / "classes.dex"
        path.write_bytes(data)
        item = {"member": path.name, "path": path.name, "split": None, "bytes": len(data)}
        report = write_smali(root, {"files": [item]}, time.monotonic() + 20)
        return report, list(root.rglob("*.smali"))

    def test_all_annotation_targets_and_literals(self):
        report, paths = self.export(FIXTURE)
        self.assertEqual(report["smali_skip_reasons"], {})
        self.assertEqual(len(paths), 1)
        text = paths[0].read_text(encoding="utf-8")
        self.assertIn(".annotation system Ldemo/Ann;", text)
        self.assertIn('inner = .subannotation Ldemo/Inner;\n        key = "value"', text)
        self.assertIn(
            r"""array = {1t, -2s, '\u00f4', 500, -6L, 1.5f, -0.0, true, null, "item", Ljava/lang/Object;, .enum Ldemo/E;->VAL:Ldemo/E;, Ldemo/A;->field:I, Ldemo/A;->work(JI)V}""",
            text,
        )
        self.assertIn(
            ".field public static field:I = -123\n    .annotation build Ldemo/Field;", text
        )
        self.assertIn('.param p3, "count"\n        .annotation build Ldemo/Param;', text)
        self.assertIn('.param p1, "wide"', text)
        self.assertIn(
            ".method public abstract work(JI)V\n    .annotation runtime Ldemo/Method;\n    .end annotation\n    .param p3\n        .annotation runtime Ldemo/Param;",
            text,
        )

    def test_invalid_metadata_omits_whole_class_with_diagnostic(self):
        dex = _Dex(FIXTURE)
        class_at = dex.item("classes", 0)
        _, _, _, _, _, directory, _, static = dex.unpack("8I", class_at)
        class_set = dex.unpack("I", directory)[0]
        annotation = dex.unpack("I", class_set + 4)[0]
        cases = (
            (directory, struct.pack("<I", class_set + 1), "invalid_annotation_offset"),
            (static, b"\x02", "invalid_static_value_count"),
            (static + 1, b"\xe4", "invalid_encoded_value_width"),
            (static + 1, b"\x1e", "unsupported_static_field_initializer"),
            (annotation, b"\x04", "invalid_annotation_visibility"),
        )
        for at, replacement, reason in cases:
            with self.subTest(reason=reason):
                data = bytearray(FIXTURE)
                data[at : at + len(replacement)] = replacement
                report, paths = self.export(data)
                self.assertEqual(report["smali_skip_reasons"], {reason: 1})
                self.assertEqual(paths, [])

    def test_bounded_nested_metadata_and_text(self):
        for key, value, reason in (
            ("MAX_DEPTH", 1, "annotation_depth_limit"),
            ("MAX_NODES", 2, "annotation_item_limit"),
            ("MAX_TEXT", 8, "annotation_text_limit"),
        ):
            with self.subTest(key=key), patch("android_apk_mcp.smali_metadata." + key, value):
                report, paths = self.export(FIXTURE)
                self.assertEqual(report["smali_skip_reasons"], {reason: 1})
                self.assertEqual(paths, [])

    def test_float_bits_and_unknown_metadata_failures(self):
        def read_value(data):
            raw = bytearray(FIXTURE)
            at = len(raw)
            raw.extend(data)
            struct.pack_into("<I", raw, 32, len(raw))
            struct.pack_into("<I", raw, 104, len(raw) - struct.unpack_from("<I", raw, 108)[0])
            dex = _Dex(raw)
            state = ClassMetadata(dex, 0, 0, 0, 0, time.monotonic() + 20)
            return state._value(at, 0)[0]

        self.assertEqual(read_value(bytes.fromhex("30807f")), "Infinityf")
        self.assertEqual(read_value(bytes.fromhex("30c07f")), "NaNf")
        self.assertEqual(read_value(bytes.fromhex("1080")), "-0.0f")
        for data, reason in (
            ("700100c07f", "unsupported_nan_payload"),
            ("3e", "invalid_encoded_value_type"),
            ("16ff", "unsupported_encoded_method_handle"),
        ):
            with self.subTest(data=data), self.assertRaisesRegex(DexError, reason):
                read_value(bytes.fromhex(data))
