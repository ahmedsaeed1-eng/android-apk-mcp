import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.android_manifest import decode_resource_xml
from android_apk_mcp.dex_analysis import dex_engine_status
from android_apk_mcp.resource_analysis import analyze_resources

FIXTURE = Path(__file__).resolve().parents[1] / "demo" / "out" / "demo-v2.apk"


class ResourceAnalysisTests(unittest.TestCase):
    def test_fallback_retains_aapt2_binary_manifest_without_jadx(self):
        if not FIXTURE.is_file():
            self.skipTest("Build the owned Java fixture with scripts/build-demo")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "results"
            with patch.dict("os.environ", {"MCP_JADX_JAR": str(output / "missing.jar")}):
                result = analyze_resources([("", FIXTURE)], output)
            self.assertEqual(result["status"], "partial", result)
            part = result["parts"][0]
            self.assertEqual(part["issue"], "jadx_unavailable")
            self.assertFalse(part["resource_table_decoded"])
            fallback = part["fallback"]
            self.assertTrue(fallback["manifest_decoded"])
            self.assertEqual(fallback["xml_decoded"], 1)
            index = json.loads((output / fallback["artifacts"][0]).read_text(encoding="utf-8"))
            [manifest] = index["xml"]
            self.assertEqual(manifest["member"], "AndroidManifest.xml")
            restored = output / "part-001" / "fallback" / manifest["output"]
            self.assertIn('package="org.mcp.demo"', restored.read_text(encoding="utf-8"))
            with (
                ZipFile(output / fallback["artifacts"][1]) as resources,
                ZipFile(FIXTURE) as original,
            ):
                self.assertEqual(
                    resources.read("AndroidManifest.xml"), original.read("AndroidManifest.xml")
                )
                self.assertNotIn("classes.dex", resources.namelist())

    def test_source_evidence_checks_renamed_binaries_and_preserves_missing_ones(self):
        def decode(_java, _jar, _source, target, *_args, **_kwargs):
            resources = target / "resources"
            (resources / "res" / "drawable").mkdir(parents=True)
            (resources / "res" / "values").mkdir()
            (resources / "AndroidManifest.xml").write_bytes(manifest)
            (resources / "res" / "drawable" / "renamed.png").write_bytes(b"original first asset")
            (resources / "res" / "values" / "public.xml").write_bytes(b"<resources />")
            (target / "jadx.log").touch()
            return 0, None

        manifest = b'<manifest package="org.example.fixture"><application/></manifest>'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.apk"
            with ZipFile(source, "w") as archive:
                archive.writestr("AndroidManifest.xml", manifest)
                archive.writestr("res/source.png", b"original first asset")
                archive.writestr("res/other.png", b"original second asset")
                archive.writestr("res/layout/home.xml", b"<layout><label>Fixture</label></layout>")
            xml_only = root / "xml-only.apk"
            with ZipFile(xml_only, "w") as archive:
                archive.writestr("AndroidManifest.xml", manifest)
                archive.writestr("res/layout/home.xml", b"<layout><label>Fixture</label></layout>")
            with (
                patch(
                    "android_apk_mcp.resource_analysis._engine_paths",
                    return_value=(Path("java"), Path("jadx.jar")),
                ),
                patch("android_apk_mcp.resource_analysis._engine_version", return_value="1.5.6"),
                patch("android_apk_mcp.resource_analysis._run_jadx", side_effect=decode),
            ):
                result = analyze_resources(
                    [("config.test", source), ("config.xml", xml_only)], root / "results"
                )
            self.assertEqual(result["status"], "partial")
            part, layout = result["parts"]
            self.assertEqual(layout["issue"], "resource_xml_outputs_missing")
            self.assertEqual(part["issue"], "binary_resources_missing_or_changed")
            self.assertEqual(
                part["resource_file_coverage"],
                {
                    "xml_sources": 1,
                    "xml_same_path": 0,
                    "xml_output_candidates": 0,
                    "binary_sources": 2,
                    "binary_verified": 1,
                },
            )
            report = json.loads(
                (root / "results" / part["artifacts"][0]).read_text(encoding="utf-8")
            )
            evidence = {record["member"]: record for record in report["source_resources"]}
            self.assertEqual(
                evidence["res/source.png"]["output"], "resources/res/drawable/renamed.png"
            )
            self.assertEqual(evidence["res/other.png"]["status"], "binary_missing_or_changed")
            self.assertEqual(evidence["res/layout/home.xml"]["status"], "xml_mapping_unverified")
            fallback = part["fallback"]
            self.assertEqual(fallback["xml_decoded"], 2)
            with ZipFile(root / "results" / fallback["artifacts"][1]) as compiled:
                self.assertEqual(compiled.read("res/other.png"), b"original second asset")

    def test_plain_resource_xml_rejects_dtd_and_preserves_text(self):
        text, unresolved = decode_resource_xml(
            b"<layout><label>Fixture &amp; more</label></layout>"
        )
        self.assertIn(b"Fixture &amp; more", text)
        self.assertEqual(unresolved, 0)
        with self.assertRaisesRegex(ValueError, "DOCTYPE"):
            decode_resource_xml(b"<!DOCTYPE layout><layout/>")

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
