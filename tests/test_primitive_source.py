import unittest

from android_apk_mcp.dex_ir import lift_method
from android_apk_mcp.dex_ssa import analyze_ssa
from android_apk_mcp.dex_structure import structure_method
from android_apk_mcp.primitive_source import primitive_sources


def branch_body():
    def op(offset, name, units, **extra):
        return dict(
            offset=offset,
            mnemonic=name,
            units=units,
            opcode=units[0] & 255,
            width=len(units),
            **extra,
        )

    instructions = [
        op(0, "if-lez", [0x013D, 4], target=4),
        op(2, "const/4", [0x1012]),
        op(3, "goto", [0x0228], target=5),
        op(4, "const/4", [0xF012]),
        op(5, "return", [0x000F]),
    ]
    return lift_method({"status": "complete", "instructions": instructions})


class PrimitiveSourceTests(unittest.TestCase):
    def test_structured_branch_has_both_values_and_definite_inputs(self):
        ir = branch_body()
        method = {
            "ir": ir,
            "identifier": "Ldemo/Test;->sign(I)I",
            "access_flags": 8,
            "ins": 1,
            "registers": 2,
        }
        flow, ssa = structure_method(ir), analyze_ssa(ir)
        sources = primitive_sources(method, flow, ssa, "Recovered")
        self.assertEqual(len(ssa["phis"]), 1)
        for text in sources:
            self.assertIn("if (v1 <= 0)", text)
            self.assertIn("} else {", text)
            self.assertLess(text.index("v0 = -1"), text.index("} else {"))
            self.assertGreater(text.index("v0 = 1"), text.index("} else {"))
            self.assertIn("return v0", text)
        self.assertIsNone(primitive_sources({**method, "access_flags": 0}, flow, ssa, "Recovered"))
        self.assertIsNone(
            primitive_sources({**method, "access_flags": 0x28}, flow, ssa, "Recovered")
        )
        self.assertIsNone(
            primitive_sources(
                {**method, "identifier": "Ldemo/Test;->sign(I)Z"}, flow, ssa, "Recovered"
            )
        )
