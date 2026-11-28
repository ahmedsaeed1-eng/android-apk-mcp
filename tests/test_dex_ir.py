import unittest

from android_apk_mcp.dex_ir import lift_method


class DexIrTests(unittest.TestCase):
    def test_lifts_register_operations_and_preserves_control_flow(self):
        method = {
            "status": "complete",
            "instructions": [
                {
                    "offset": 0,
                    "opcode": 0x12,
                    "width": 1,
                    "units": [0xF012],
                    "mnemonic": "const/4",
                },
                {
                    "offset": 1,
                    "opcode": 0x3D,
                    "width": 2,
                    "units": [0x3D, 4],
                    "mnemonic": "if-lez",
                    "target": 5,
                },
                {
                    "offset": 3,
                    "opcode": 0xD8,
                    "width": 2,
                    "units": [0xD8, 0x0100],
                    "mnemonic": "add-int/lit8",
                },
                {
                    "offset": 5,
                    "opcode": 0x0F,
                    "width": 1,
                    "units": [0x0F],
                    "mnemonic": "return",
                },
            ],
        }
        decoded = lift_method(method)
        entry, branch, exit_block = decoded["blocks"]
        self.assertEqual(entry["successors"], ["L0005", "L0003"])
        self.assertEqual(entry["instructions"][0]["text"], "v0 = -1")
        self.assertEqual(branch["instructions"][0]["text"], "v0 = v0 + 1  [int]")
        self.assertEqual(branch["successors"], ["L0005"])
        self.assertEqual(exit_block["successors"], [])
        self.assertEqual(decoded["status"], "complete")

    def test_keeps_truncation_visible_when_no_instruction_fits(self):
        result = lift_method({"status": "partial", "instructions": []})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["blocks"], [])
