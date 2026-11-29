import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_dex_structure import integer_fixture
from test_project_decompile import write_apk

from android_apk_mcp import __version__
from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_project import export_project


class PortableProjectTests(unittest.TestCase):
    def test_export_distinguishes_partial_ir_method_sources_and_packaged_text(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            library = ApkLibrary(root / "library")
            apk = write_apk(
                root / "base.apk",
                [
                    ("classes.dex", integer_fixture()),
                    ("classes2.dex", invoking_fixture(leading_nops=5000)),
                    ("classes3.dex", b"unknown"),
                    ("assets/Example.java", b"class Example {}"),
                    ("assets/Other.java", b"class Other {}"),
                    ("assets/binary.kt", b"\x00data"),
                ],
            )
            release_id = library.import_release([apk])["id"]
            result = export_project(library, release_id, profile="standard")
            saved = json.loads((Path(result["directory"]) / "project.json").read_bytes())
            self.assertEqual(
                saved["sources"]["saved_ir_status_counts"], {"complete": 1, "partial": 1}
            )
            self.assertEqual(saved["source_evidence"]["text_files_by_language"], {"Java": 2})
            self.assertEqual(saved["dex_definitions"]["inputs_with_unknown_totals"]["methods"], 1)
            page = Path(result["entrypoint"]).read_text(encoding="utf-8")
            for output in (
                "method bodies saved 2 (complete 1, partial 1)",
                "methods indexed 4 · DEX inputs with unknown method totals 1",
                "unread DEX inputs 1",
                "methods written as Java 1 · as Kotlin 1",
                "Java files 2 · Kotlin files 0",
            ):
                self.assertIn(output, page)

    def test_cli_unpacks_every_input_and_exposes_recovered_calls_after_move(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            base = write_apk(
                root / "base.apk", [("classes.dex", invoking_fixture()), ("assets/data", b"base")]
            )
            feature = write_apk(root / "feature.apk", [("assets/data", b"feature")], split="fr")
            cli = [
                sys.executable,
                "-m",
                "android_apk_mcp.cli",
                "--library",
                str(root / "library"),
            ]
            command = [*cli, "unpack", str(feature), str(base), "--out", str(root / "exports")]
            result = json.loads(subprocess.check_output(command))
            self.assertEqual((result["member_count"], result["resolved_sites"]), (5, 2))
            self.assertEqual(result["profile"], "large")
            self.assertEqual(result["tool_version"], __version__)
            self.assertNotIn("names", result)
            mapping = root / "mapping.txt"
            mapping.write_text("org.original.Screen -> demo.Fixture:\n", encoding="utf-8")
            repeat = json.loads(
                subprocess.check_output(
                    [
                        *cli,
                        "decompile",
                        result["release_id"],
                        "--profile",
                        "standard",
                        "--mapping",
                        str(mapping),
                    ]
                )
            )
            self.assertEqual(repeat["profile"], "standard")
            self.assertEqual(repeat["names"]["status_counts"]["mapped"], 1)
            self.assertNotEqual(result["directory"], repeat["directory"])
            moved = Path(shutil.move(result["directory"], root / "copy"))
            shutil.rmtree(root / "library")
            base.unlink()
            feature.unlink()
            members = json.loads((moved / "members.json").read_text(encoding="utf-8"))
            data = {
                row["split"]: (moved / row["path"]).read_bytes()
                for row in members["files"]
                if row["member"] == "assets/data"
            }
            self.assertEqual(data, {None: b"base", "fr": b"feature"})
            for page in ("calls", "audit", "symbols", "debug-names", "packaged-sources"):
                with self.subTest(page=page):
                    self.assertTrue((moved / f"{page}.html").is_file())
                    self.assertIn(f'href="{page}.html"', (moved / "index.html").read_text("utf-8"))
            audit = json.loads((moved / "audit.sarif").read_text("utf-8"))
            self.assertEqual(audit["version"], "2.1.0")
            self.assertEqual(audit["runs"][0]["tool"]["driver"]["semanticVersion"], __version__)
            self.assertEqual(result["method_status_counts"], {"ir_only": 1, "no_body": 1})

    @unittest.skipUnless(
        (Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk").is_file(),
        "Build the signed Java demo with scripts/build-demo",
    )
    def test_demo_activity_and_button_both_call_update_count(self):
        demo = Path(__file__).resolve().parents[1] / "demo/out/demo-v2.apk"
        with tempfile.TemporaryDirectory() as work:
            library = ApkLibrary(Path(work) / "library")
            result = export_project(library, library.import_release([demo])["id"])
            with (Path(result["directory"]) / "calls.ndjson").open(encoding="utf-8") as stream:
                sites = [json.loads(line) for line in stream]
            target = "Lorg/mcp/demo/MainActivity;->updateCount(Landroid/widget/TextView;)V"
            callers = {row["caller"] for row in sites if row["declared_target"] == target}
            self.assertEqual(len(callers), 2)
            self.assertTrue(any("->onCreate(" in name for name in callers))

    def test_error_before_publication_preserves_previous_export(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            library = ApkLibrary(root / "library")
            release_id = library.import_release([write_apk(root / "base.apk", [])])["id"]
            out = root / "exports"
            existing = export_project(library, release_id, out=out)
            with patch("android_apk_mcp.portable_project.write_browser", side_effect=OSError):
                with self.assertRaises(OSError):
                    export_project(library, release_id, out=out)
            self.assertEqual(list(out.iterdir()), [Path(existing["directory"])])
            self.assertTrue(Path(existing["entrypoint"]).is_file())
