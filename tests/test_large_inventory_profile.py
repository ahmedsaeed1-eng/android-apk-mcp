import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_inventory import inventory_dex
from android_apk_mcp.project_decompile import build_inventory, iter_project_items, project_limits


class LargeInventoryProfileTests(unittest.TestCase):
    def test_large_file_mapping_expands_per_method_analysis_and_index_readback(self):
        dex = invoking_fixture(leading_nops=5_000)
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace)
            apk = write_apk(root / "base.apk", [("classes.dex", dex)])
            library = ApkLibrary(root / "library")
            release = library._load(library.import_release([apk])["id"])
            deadline = time.monotonic() + 60
            # Exercise the same spool/mmap path used for a DEX above 16 MiB.
            with patch("android_apk_mcp.project_decompile.DEX_IN_MEMORY_BYTES", 1):
                for profile, count, status in (
                    ("standard", 4_096, "partial"),
                    ("large", 5_004, "complete"),
                ):
                    with self.subTest(profile=profile):
                        output = root / profile
                        output.mkdir()
                        report = build_inventory(
                            library, release, output, deadline, profile=profile
                        )
                        self.assertEqual(report["analysis_profile"], profile)
                        limits = project_limits(profile)
                        self.assertEqual(
                            report["analysis_limits"]["ir_instructions"], limits.ir_instructions
                        )
                        self.assertEqual(
                            report["analysis_limits"]["dex"]["method_instructions"],
                            limits.dex.method_instructions,
                        )
                        self.assertEqual(report["ir_instruction_records"], count)
                        method = next(
                            row
                            for row in iter_project_items(output)
                            if row.get("identifier") == "Ldemo/Fixture;->run()V"
                        )
                        self.assertEqual(method["ir_status"], status)
                        body = json.loads((output / method["path"]).read_bytes())
                        emitted = sum(len(block["instructions"]) for block in body["ir"]["blocks"])
                        self.assertEqual(emitted, count)
            with patch("android_apk_mcp.project_decompile.MAX_INDEX_BYTES", 64):
                self.assertEqual(len(list(iter_project_items(root / "large"))), 5)
                with self.assertRaisesRegex(ValueError, "index exceeds"):
                    list(iter_project_items(root / "standard"))

    def test_large_profile_still_honors_caller_aggregate_instruction_budget(self):
        rows = list(
            iter_dex_ir(
                invoking_fixture(leading_nops=16),
                max_methods=4,
                max_instructions=8,
                profile="large",
                deadline=time.monotonic() + 30,
            )
        )
        run = next(row for row in rows if row["identifier"].endswith("->run()V"))
        self.assertEqual(run["instruction_count"], 8)
        self.assertEqual(run["reason"], "instruction_limit_reached")
        self.assertEqual(run["status"], "partial")
        with self.assertRaisesRegex(ValueError, "analysis profile"):
            project_limits("unbounded")

    def test_inventory_deadline_is_checked_even_in_large_profile(self):
        data = invoking_fixture()
        result = inventory_dex(data, profile="large", max_items=10, deadline=0)
        self.assertEqual(result["reason"], "definition_scan_time_limit")
        self.assertFalse(result["complete"])
        with self.assertRaisesRegex(ValueError, "finite monotonic"):
            inventory_dex(data, profile="large", max_items=10, deadline=float("nan"))
