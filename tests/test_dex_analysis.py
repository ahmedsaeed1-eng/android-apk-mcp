import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dex_analysis import analyze_dex, dex_engine_status

PROJECT = Path(__file__).resolve().parent.parent


class DexAnalysisTests(unittest.TestCase):
    def test_unavailable_tool_accounts_for_each_input(self) -> None:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            staged = [root / "part-001-classes.dex", root / "part-002-classes.dex"]
            with patch.dict("os.environ", {"MCP_JADX_JAR": str(root / "missing.jar")}):
                result = analyze_dex(staged, root / "output")

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["artifacts"], [])
        self.assertEqual(
            result["inputs"],
            [{"input": file.name, "status": "skipped"} for file in staged],
        )

    def test_real_multifile_output_survives_a_malformed_sibling(self) -> None:
        fixture = PROJECT / "demo" / "out" / "demo-v2.apk"
        if not fixture.is_file():
            self.skipTest("Build the project demo APKs first.")
        if dex_engine_status()["status"] != "available":
            self.skipTest("Configure the local JADX engine first.")
        with TemporaryDirectory() as folder:
            root = Path(folder)
            valid = root / "part-001-classes.dex"
            malformed = root / "part-002-classes.dex"
            with ZipFile(fixture) as apk:
                valid.write_bytes(apk.read("classes.dex"))
            malformed.write_bytes(b"Not an Android DEX file.")
            output = root / "output"
            result = analyze_dex([valid, malformed], output)

            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["source_files"], 2)
            recovered, rejected = result["inputs"]
            self.assertEqual((recovered["input"], recovered["status"]), (valid.name, "complete"))
            self.assertEqual(
                (rejected["input"], rejected["issue"]), (malformed.name, "invalid_dex_input")
            )
            sources = output / "dex-001" / "sources" / "org" / "mcp" / "demo"
            self.assertTrue((sources / "MainActivity.java").is_file())
            self.assertTrue((sources / "AboutActivity.java").is_file())
            for artifact in result["artifacts"]:
                self.assertFalse(Path(artifact).is_absolute())
                self.assertTrue((output / artifact).resolve().is_relative_to(output.resolve()))
                self.assertTrue((output / artifact).exists())
