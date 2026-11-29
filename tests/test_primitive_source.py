import unittest

from android_apk_mcp.dex_ir import lift_method
from android_apk_mcp.dex_ssa import analyze_ssa
from android_apk_mcp.dex_structure import structure_method
from android_apk_mcp.primitive_source import primitive_sources


def branch_body(*, increments=0):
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
    if increments:
        prefix = [op(i * 2, "add-int/lit8", [0x01D8, 0x0101]) for i in range(increments)]
        for row in instructions:
            row["offset"] += 2 * increments
            if "target" in row:
                row["target"] += 2 * increments
        instructions = prefix + instructions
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

    def test_large_profile_emits_typed_control_flow_over_800_lines(self):
        ir = branch_body(increments=850)
        method = {
            "ir": ir,
            "identifier": "Ldemo/Test;->offsetSign(I)I",
            "access_flags": 8,
            "ins": 1,
            "registers": 2,
        }
        flow, ssa = structure_method(ir), analyze_ssa(ir)
        self.assertIsNone(primitive_sources(method, flow, ssa, "Recovered"))
        java, kotlin = primitive_sources(method, flow, ssa, "Recovered", profile="large")
        for text in (java, kotlin):
            self.assertEqual(text.count("v1 = v1 + 1"), 850)
            self.assertIn("return v0", text)
