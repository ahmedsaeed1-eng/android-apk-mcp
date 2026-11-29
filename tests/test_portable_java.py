import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_project_decompile import write_apk

from android_apk_mcp.cli import run
from android_apk_mcp.dex_analysis import dex_engine_status


class PortableJavaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.library = self.root / "library"

    def cli(self, *args):
        output = io.StringIO()
        with redirect_stdout(output):
            run(["--library", str(self.library), *map(str, args)])
        return json.loads(output.getvalue())

    def test_default_is_offline_and_an_unavailable_engine_preserves_the_export(self):
        base = write_apk(self.root / "base.apk", [("classes.dex", invoking_fixture())])
        with patch("android_apk_mcp.portable_java.prepare_for_analysis") as prepare:
            builtin = self.cli("unpack", base)
            prepare.assert_not_called()
            self.assertNotIn("java", builtin)
        with patch.dict(
            os.environ,
            {"MCP_JADX_JAR": str(self.root / "missing.jar"), "ANDROID_APK_MCP_AUTO_SETUP": "1"},
        ):
            result = self.cli("decompile", builtin["release_id"], "--java")
        report = result["java"]
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["setup"]["status"], "unavailable")
        self.assertEqual(report["inputs"][0]["raw_path"], "raw/base/classes.dex")
        directory = Path(result["directory"])
        self.assertIn("MCP_JADX_JAR", (directory / "java.html").read_text("utf-8"))
        self.assertTrue((directory / "smali.html").is_file())

    def test_split_provenance_mapped_dex_and_partial_fallback_after_move(self):
        long_dex = "classes" + "1" * 110 + ".dex"
        base = write_apk(self.root / "base.apk", [("classes.dex", invoking_fixture())])
        feature = write_apk(self.root / "feature.apk", [(long_dex, invoking_fixture())], split="fr")
        java_text = 'class Rebuilt { String text = "</pre><script>example</script>"; }'

        def fake_jadx(java, jar, source, target, *args, fallback=False):
            self.assertEqual(source.suffix, ".dex")
            self.assertEqual(source.read_bytes(), invoking_fixture())
            folder = target / "sources"
            folder.mkdir()
            (folder / "A&B #1.java").write_text("register listing" if fallback else java_text)
            (target / "jadx.log").write_text("diagnostic")
            return (0 if fallback else 1), None

        with (
            patch("android_apk_mcp.portable_java.prepare_for_analysis", return_value={}),
            patch("android_apk_mcp.dex_analysis._engine_paths", return_value=(None, None)),
            patch("android_apk_mcp.dex_analysis._engine_version", return_value="1.5.6"),
            patch("android_apk_mcp.dex_analysis._run_jadx", side_effect=fake_jadx),
            patch("android_apk_mcp.portable_java.SOURCE_CHUNK", 40),
            patch("android_apk_mcp.portable_java.PAGE_CHARS", 40),
        ):
            result = self.cli("unpack", feature, base, "--java")
        project = Path(shutil.move(result["directory"], self.root / "moved"))
        shutil.rmtree(self.library)
        summary = json.loads((project / "project.json").read_text("utf-8"))["java"]
        self.assertEqual(summary["status"], "partial")
        self.assertEqual((summary["source_files"], summary["fallback_source_files"]), (2, 2))
        self.assertEqual(
            [(entry["split"], entry["member"]) for entry in summary["inputs"]],
            [(None, "classes.dex"), ("fr", long_dex)],
        )
        self.assertTrue(summary["inputs"][1]["raw_path"].endswith(".bin"))
        home = (project / "java.html").read_text("utf-8")
        self.assertIn('href="java/dex-002/fallback/files-1.html"', home)
        self.assertIn("decompiler_errors", home)
        dex = project / "java" / "dex-002"
        first = (dex / "files-1.html").read_text("utf-8")
        second = (dex / "files-2.html").read_text("utf-8")
        self.assertIn("A&amp;B #1.java", first)
        self.assertIn('href="./sources/A%26B%20%231.java"', first)
        self.assertIn('href="files-2.html"', first)
        self.assertIn('href="files-1.html"', second)
        self.assertIn("&lt;/pre&gt;", first)
        self.assertNotIn("<script>", first + second)
        self.assertEqual((dex / "sources" / "A&B #1.java").read_text(), java_text)

    def test_real_signed_demo_includes_class_methods_in_the_offline_browser(self):
        demo = Path(__file__).resolve().parents[1] / "demo" / "out" / "demo-v2.apk"
        if not demo.is_file() or dex_engine_status()["status"] != "available":
            self.skipTest("Build the signed Java demo and configure the local JADX engine.")
        result = self.cli("unpack", demo, "--java")
        self.assertEqual(result["java"]["source_files"], 2)
        project = Path(result["directory"])
        page = (project / "java" / "dex-001" / "files-1.html").read_text("utf-8")
        self.assertIn('href="java.html"', (project / "index.html").read_text("utf-8"))
        self.assertIn("class MainActivity", page)
        self.assertIn("updateCount(", page)
        self.assertIn("class AboutActivity", page)

    def test_engine_input_cap_keeps_the_available_java_and_indexes_omitted_dex(self):
        base = write_apk(
            self.root / "base.apk",
            [("classes.dex", invoking_fixture()), ("classes2.dex", invoking_fixture())],
        )
        with (
            patch("android_apk_mcp.portable_java.MAX_DEX_FILES", 1),
            patch("android_apk_mcp.portable_java.prepare_for_analysis", return_value={}),
            patch("android_apk_mcp.dex_analysis._engine_paths", return_value=(None, None)),
            patch("android_apk_mcp.dex_analysis._engine_version", return_value="1.5.6"),
            patch("android_apk_mcp.dex_analysis._run_jadx") as engine,
        ):

            def generate(java, jar, source, target, *args):
                (target / "sources").mkdir()
                (target / "sources" / "OK.java").write_text("class OK {}")
                return 0, None

            engine.side_effect = generate
            result = self.cli("unpack", base, "--java")
        report = result["java"]
        self.assertEqual((report["inputs_total"], report["inputs_over_limit"]), (2, 1))
        self.assertEqual((report["status"], report["source_files"]), ("partial", 1))
        skipped = Path(result["directory"], report["skipped_index"]).read_text("utf-8")
        self.assertEqual(json.loads(skipped)["member"], "classes2.dex")
