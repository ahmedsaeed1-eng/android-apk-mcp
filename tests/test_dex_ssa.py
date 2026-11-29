import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_ir import lift_method
from android_apk_mcp.dex_ssa import analyze_ssa, register_effects


def ins(offset, words, mnemonic, target=None):
    return {
        "offset": offset,
        "width": len(words),
        "units": words,
        "opcode": words[0] & 255,
        "mnemonic": mnemonic,
        **({"target": target} if target is not None else {}),
    }


def ir_for(rows):
    return lift_method({"status": "complete", "registers": 5, "instructions": rows})


class DexSsaTests(unittest.TestCase):
    def test_diamond_phi_is_pruned_and_uses_merged_value(self):
        ir = ir_for(
            [
                ins(0, [0x0038, 5], "if-eqz", 5),
                ins(2, [0x1112], "const/4"),
                ins(3, [0x0000], "nop"),
                ins(4, [0x0228], "goto", 6),
                ins(5, [0x2112], "const/4"),
                ins(6, [0x1201], "move"),
                ins(7, [0x020F], "return"),
            ]
        )
        result = analyze_ssa(ir)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(
            result["phis"],
            [
                {
                    "id": "pL0006.v1",
                    "register": "v1",
                    "block": "L0006",
                    "inputs": {"L0002": "d2.v1", "L0005": "d5.v1"},
                    "type": "bits32",
                }
            ],
        )
        self.assertEqual(result["blocks"][-1]["instructions"][0]["uses"], ["pL0006.v1"])
        defs = {d["id"]: d["type"] for d in result["definitions"]}
        self.assertEqual(defs["in.v0"], "unknown")
        self.assertEqual(defs["d6.v2"], "bits32")

    def test_loop_header_phi_with_virtual_entry(self):
        ir = ir_for(
            [
                ins(0, [0x0090, 0x0100], "add-int"),  # v0 = v0 + v1
                ins(2, [0x0038, 0xFFFE], "if-eqz", 0),
                ins(4, [0x000F], "return"),
            ]
        )
        s = analyze_ssa(ir)
        self.assertEqual(len(s["phis"]), 1)  # unchanged input v1 never needs a phi
        self.assertEqual(s["phis"][0]["inputs"], {"entry": "in.v0", "L0000": "d0.v0"})
        self.assertEqual(s["blocks"][0]["instructions"][0]["uses"], ["pL0000.v0", "in.v1"])
        self.assertEqual(next(d["type"] for d in s["definitions"] if d["id"] == "d0.v0"), "int")

    def test_large_profile_recovers_a_method_above_4096_instructions(self):
        rows = [ins(i, [0], "nop") for i in range(4096)] + [ins(4096, [0x0E], "return-void")]
        ir = ir_for(rows)
        self.assertEqual(analyze_ssa(ir)["limitations"], ["ssa_register_or_instruction_limit"])
        result = analyze_ssa(ir, profile="large")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(len(result["blocks"][0]["instructions"]), len(rows))

    def test_register_words_and_uncertain_paths(self):
        wide = register_effects(ins(0, [0x00A3, 0x0301], "shl-long"))
        self.assertEqual(wide["reads"], [1, 2, 3])
        self.assertEqual(wide["writes"], [0, 1])
        ref = ir_for([ins(0, [0x001A, 0], "const-string"), ins(2, [0x0011], "return-object")])
        self.assertEqual(analyze_ssa(ref)["definitions"][0]["type"], "reference")
        ref["exception_table_status"] = "complete"
        self.assertIn("exceptional_paths_not_modeled", analyze_ssa(ref)["limitations"])
        self.assertEqual(analyze_ssa(ref, deadline=0)["limitations"], ["ssa_work_limit"])
        del ref["blocks"][0]["instructions"][0]["register_effects"]
        self.assertEqual(analyze_ssa(ref)["limitations"], ["unsupported_register_effects"])

    def test_unused_or_unchanged_join_values_do_not_create_phi_nodes(self):
        ir = ir_for(
            [
                ins(0, [0x1012], "const/4"),
                ins(1, [0x0138, 4], "if-eqz", 5),
                ins(3, [0x2112], "const/4"),
                ins(4, [0x0228], "goto", 6),
                ins(5, [0x3112], "const/4"),
                ins(6, [0x000F], "return"),
            ]
        )
        s = analyze_ssa(ir)
        self.assertEqual(s["phis"], [])
        self.assertEqual(s["blocks"][-1]["instructions"][0]["uses"], ["d0.v0"])
        with patch("android_apk_mcp.dex_ssa.MAX_WORK", 3):
            self.assertEqual(analyze_ssa(ir)["definitions"], [])

    @unittest.skipUnless(
        (Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk").is_file(),
        "Build signed Java demo",
    )
    def test_real_demo_uses_only_reaching_definition_ids(self):
        with ZipFile(Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk") as apk:
            rows = list(
                iter_dex_ir(
                    apk.read("classes.dex"),
                    max_methods=4096,
                    max_instructions=80000,
                    deadline=time.monotonic() + 30,
                )
            )
        for row in rows:
            if not row.get("ir"):
                continue
            with self.subTest(method=row["identifier"]):
                s = analyze_ssa(row["ir"])
                self.assertTrue(s["blocks"])
                defs = {d["id"] for d in s["definitions"]}
                self.assertTrue(
                    all(
                        v in defs
                        for b in s["blocks"]
                        for i in b["instructions"]
                        for v in i["uses"] + i["defines"]
                    )
                )
                self.assertTrue(all(v in defs for p in s["phis"] for v in p["inputs"].values()))
