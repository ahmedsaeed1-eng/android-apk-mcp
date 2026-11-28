import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dex_analysis import dex_engine_status
from android_apk_mcp.resource_analysis import analyze_resources

FIXTURE = Path(__file__).resolve().parents[1] / "demo" / "out" / "demo-v2.apk"


class ResourceAnalysisTests(unittest.TestCase):
    def test_missing_engine_accounts_for_every_apk(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.dict("os.environ", {"MCP_JADX_JAR": str(root / "missing.jar")}):
                result = analyze_resources(
                    [("", root / "base.apk"), ("extra", root / "extra.apk")], root / "results"
                )
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(
            [(part["split"], part["status"]) for part in result["parts"]],
            [(None, "skipped"), ("extra", "skipped")],
        )

    def test_large_resource_is_rejected_without_invoking_jadx(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "large.apk"
            with ZipFile(apk, "w") as fixture:
                fixture.writestr("AndroidManifest.xml", b"<manifest />")
                fixture.writestr("res/raw/large.bin", b"0123456789")
            with (
                patch(
                    "android_apk_mcp.resource_analysis._engine_paths",
                    return_value=(Path("java"), Path("jadx.jar")),
                ),
                patch("android_apk_mcp.resource_analysis._engine_version", return_value="1.5.6"),
                patch("android_apk_mcp.resource_analysis.MAX_PART_BYTES", 20),
                patch("android_apk_mcp.resource_analysis._run_jadx") as runner,
            ):
                result = analyze_resources([("", apk)], root / "results")
        runner.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["parts"][0]["issue"], "resource_input_budget_exceeded")

    def test_good_compiled_resources_survive_a_damaged_sibling_apk(self):
        if not FIXTURE.is_file():
            self.skipTest("Build the owned Java fixture with scripts/build-demo")
        if dex_engine_status()["status"] != "available":
            self.skipTest("Configure the pinned JADX engine")
        original_hash = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            invalid = root / "invalid.apk"
            invalid.write_bytes(b"Not an APK")
            output = root / "results"
            result = analyze_resources([("broken", invalid), ("", FIXTURE)], output)
            self.assertEqual(result["status"], "partial", result)
            broken, base = result["parts"]
            self.assertEqual((broken["split"], broken["status"]), ("broken", "failed"))
            self.assertEqual((base["split"], base["status"]), (None, "complete"))
            self.assertTrue(base["manifest_decoded"])
            self.assertTrue(base["resource_table_decoded"])
            artifacts = [output / name for name in base["artifacts"]]
            manifest = artifacts[2] / "AndroidManifest.xml"
            self.assertIn('package="org.mcp.demo"', manifest.read_text(encoding="utf-8"))
            inventory = json.loads(artifacts[0].read_text(encoding="utf-8"))
            paths = {entry["path"] for entry in inventory["files"]}
            self.assertIn("resources/res/values/public.xml", paths)
            self.assertFalse(any(name.endswith(".dex") or "META-INF/" in name for name in paths))
            self.assertEqual(list(output.glob(".resources-*")), [])
        self.assertEqual(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), original_hash)
