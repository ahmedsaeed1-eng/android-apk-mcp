import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from android_apk_mcp.dex_structure import integer_body
from android_apk_mcp.kotlin_source import render_integer_kotlin


def static_integer_method(rows, signature="(II)I", registers=3, inputs=2):
    return {
        "identifier": "Lfixture/Arithmetic;->apply" + signature,
        "ins": inputs,
        "registers": registers,
        "access_flags": 0x9,
        "ir": {
            "status": "complete",
            "blocks": [
                {
                    "label": "L0000",
                    "successors": [],
                    "instructions": [
                        {
                            "kind": "lifted",
                            "opcode": opcode,
                            "text": text + "  [int]" if 0x90 <= opcode <= 0x9A else text,
                        }
                        for opcode, text in rows
                    ],
                }
            ],
        },
    }


def render(rows, name):
    body = integer_body(static_integer_method(rows))
    assert body is not None
    return render_integer_kotlin(body, name)


class KotlinSourceTests(unittest.TestCase):
    def test_reassigned_parameter_is_local_and_bit_operators_preserve_int_type(self):
        source = render(
            [
                (0x90, "v1 = v1 + v2"),
                (0x9A, "v0 = v1 >>> v2"),
                (0x97, "v0 = v0 ^ v1"),
                (0x0F, "return v0"),
            ],
            "Recovered",
        )
        self.assertIn("fun invoke(p0: Int, v2: Int): Int", source)
        self.assertIn("var v1: Int = p0", source)
        self.assertIn("var v0: Int = (v1).ushr(v2)", source)
        self.assertIn("v0 = (v0).xor(v1)", source)

    @unittest.skipUnless(shutil.which("kotlinc") and shutil.which("java"), "Kotlin/JVM toolchain")
    def test_kotlinc_and_jvm_execute_recovered_integer_behaviors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wrappers = {
                "Shift": [(0x9A, "v0 = v1 >>> v2")],
                "Addition": [(0x90, "v1 = v1 + v2"), (1, "v0 = v1")],
                "Divide": [(0x93, "v0 = v1 / v2")],
                "Remainder": [(0x94, "v0 = v1 % v2")],
                "Mask": [
                    (0x14, "v0 = -2147483648"),
                    (0x96, "v0 = v0 | v1"),
                    (0x95, "v0 = v0 & v2"),
                ],
            }
            for name, rows in wrappers.items():
                code = render([*rows, (0x0F, "return v0")], name)
                (root / f"{name}.kt").write_text(code, encoding="utf-8")
            (root / "Probe.kt").write_text(
                "fun main() {\n"
                "    check(Shift.invoke(-1, 33) == Int.MAX_VALUE)\n"
                "    check(Addition.invoke(Int.MAX_VALUE, 1) == Int.MIN_VALUE)\n"
                "    check(Divide.invoke(Int.MIN_VALUE, -1) == Int.MIN_VALUE)\n"
                "    check(runCatching { Divide.invoke(1, 0) }.exceptionOrNull() is ArithmeticException)\n"
                "    check(Remainder.invoke(-7, 3) == -1)\n"
                "    check(Mask.invoke(1, -1) == Int.MIN_VALUE + 1)\n"
                "}\n",
                encoding="utf-8",
            )
            jar = root / "probe.jar"
            compile_result = subprocess.run(
                [
                    shutil.which("kotlinc"),
                    *map(str, root.glob("*.kt")),
                    "-include-runtime",
                    "-d",
                    str(jar),
                ],
                capture_output=True,
                text=True,
                timeout=90,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            run = subprocess.run(
                ["java", "-jar", str(jar)], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(run.returncode, 0, run.stderr)
