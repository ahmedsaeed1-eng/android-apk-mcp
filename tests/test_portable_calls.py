import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.portable_calls import write_calls


class PortableCallsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.inventory = self.root / "decoded"
        self.inventory.mkdir()
        method = {
            "kind": "method",
            "path": "ir.json",
            "member": "classes2.dex",
            "split": "feature",
            "identifier": "Ldemo/A;->run()V",
        }
        (self.inventory / "index.json").write_text('{"items":[' + json.dumps(method) + "]}\n")
        ops = [
            {"offset": 1, "method_reference": {"index": 3, "declared_target": "Lx;->z()V"}},
            {"offset": 4, "method_reference": {"index": 8, "declared_target": "Lx;-><init>()V"}},
            {"offset": 7, "method_reference": {"index": 1, "reason": "invalid_method_reference"}},
            {"offset": 10, "text": "return"},
        ]
        (self.inventory / "ir.json").write_text(
            json.dumps({"ir": {"blocks": [{"instructions": ops}]}})
        )

    def test_offline_pages_sort_static_targets_and_record_unresolved_calls(self):
        with patch("android_apk_mcp.portable_calls.PAGE_SITES", 1):
            counts = write_calls(self.root, self.inventory, time.monotonic() + 20)
        self.assertEqual(
            counts, {"call_sites": 3, "resolved_sites": 2, "indexed_sites": 3, "omitted_sites": 0}
        )
        sites = [json.loads(line) for line in (self.root / "calls.ndjson").read_text().splitlines()]
        self.assertEqual(sites[1]["offset"], 4)
        self.assertEqual(sites[2]["reason"], "invalid_method_reference")
        self.assertEqual(sites[2]["split"], "feature")
        self.assertIn("Lx;-&gt;&lt;init&gt;()V", (self.root / "calls-0001.html").read_text())
        self.assertTrue((self.root / sites[1]["ir_file"]).is_file())
        self.assertIn("calls-0003.html", (self.root / "calls.html").read_text())

    def test_limit_keeps_coverage_counts_and_reports_omissions(self):
        with patch("android_apk_mcp.portable_calls.MAX_CALL_BYTES", 1):
            counts = write_calls(self.root, self.inventory, time.monotonic() + 20)
        self.assertEqual(counts["omitted_sites"], 3)
        self.assertEqual(counts["indexed_sites"], 0)
        self.assertEqual((self.root / "calls.ndjson").read_bytes(), b"")

    def test_large_profile_uses_full_ir_count_and_cleans_disk_index(self):
        with patch("android_apk_mcp.project_decompile.MAX_IR_INSTRUCTIONS", 1):
            standard = write_calls(self.root, self.inventory, time.monotonic() + 20)
            self.assertEqual(standard["omitted_sites"], 2)
            (self.root / "calls.ndjson").unlink()
            large = write_calls(self.root, self.inventory, time.monotonic() + 20, profile="large")
        self.assertEqual(large["indexed_sites"], 3)
        self.assertEqual(large["omitted_sites"], 0)
        self.assertEqual(list(self.root.glob(".calls-*")), [])
