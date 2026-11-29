import base64
import tempfile
import time
import unittest
import zlib
from pathlib import Path

from android_apk_mcp.dex_reader import DexError, _Dex
from android_apk_mcp.portable_smali import write_smali

# Assembled with Smali 2.5.2. A const-string, annotation and static field share
# one 3,000-character prefix, NUL, U+FFFD, unpaired surrogates and a surrogate pair.
DEX = zlib.decompress(
    base64.b64decode(
        b"eNpLSa3gMjA2ZVhzdtcf0fKMTxfEW4OWb7tyePndhdNvTnt7hoePgaGAgYGhIsxEiAEKQngZGDgYIOIsQDwBiBmBeAGU"
        b"XgOlt0DpPUBsANRzhwGC7wPxWh4GhoNAfBWIXwDxTyD+D8RMQDlmqLmsUPsYoTQTkMXOAFHDBqVhciDwHwhUgPZ4gdwH"
        b"xIw+DAfEfUbBKBgFo2AUjIJRMApGwSgYBYMeHGh4v3/v2wUNum83NOq+XbDn7Z5eBiGfrMSyRP2cxLx0ff+krNTkEmsU"
        b"seCSosy8dGsGQZ/ixNyCnFR9n8yS1KLEnGJrBn6YUFBqcn5RijUDS1FqYgoDS0lqRQm4jyHOyMjMyC6O3J8AsbmB/QgZ"
        b"XgYUgKwG1FeRAooIAjFQXJKBc4sUP5o6EA3rLzEh9ZmYkfpNLEh9J1ak/hMbUh+KSQFiDqgPxaoANRfoNhYFhFuZBSDm"
        b"igDZbFBxUJ+IEco2AfkFygb1kxgEIGxQnw4AFrnSvg=="
    )
)


class SmaliStringLiteralTests(unittest.TestCase):
    def test_export_preserves_long_values_in_code_initializers_and_annotations(self):
        literal = '"' + "L" * 3000 + r'\u0000\ufffd\ud800-\udc01-\ud83c\udf0d"'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "classes.dex").write_bytes(DEX)
            entry = dict(split=None, member="classes.dex", path="classes.dex", bytes=len(DEX))
            result = write_smali(root, {"files": [entry]}, time.monotonic() + 10)
            self.assertEqual(result["smali_generated_classes"], 1, result)
            text = next(root.rglob("*.smali")).read_text(encoding="utf-8")
            for prefix in (
                "const-string v0, ",
                ".field public static final text:Ljava/lang/String; = ",
                "text = ",
            ):
                self.assertIn(prefix + literal, text)

    def test_literal_and_identifier_budgets_are_independent(self):
        dex = _Dex(DEX)
        self.assertTrue(dex.string_literal(1).endswith("\x00\ufffd\ud800-\udc01-\U0001f30d"))
        with self.assertRaisesRegex(DexError, "name limit"):
            dex.name(1)
        with self.assertRaisesRegex(DexError, "string budget"):
            dex.string_literal(1, max_bytes=2048)

    def test_rejects_four_byte_utf8_in_modified_utf8_literal(self):
        raw = bytearray(DEX)
        dex = _Dex(raw)
        offset = dex.unpack("I", dex.item("strings", 1))[0]
        _, data = dex.uleb(offset)
        raw[data : data + 4] = b"\xf0\x9f\x8c\x8d"
        with self.assertRaisesRegex(DexError, "Invalid modified UTF-8 DEX string literal"):
            dex.string_literal(1)
