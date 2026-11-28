import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.smali_analysis import analyze_smali, smali_engine_status


class SmaliAnalysisTests(unittest.TestCase):
    def test_changed_jar_is_rejected_before_java_starts(self):
        with TemporaryDirectory() as work:
            jar = Path(work) / "apktool.jar"
            payload = b"not the official Apktool JAR"
            jar.write_bytes(payload)
            with (
                patch.dict("os.environ", {"MCP_APKTOOL_JAR": str(jar)}),
                patch("android_apk_mcp.smali_analysis.APKTOOL_BYTES", len(payload)),
                patch("android_apk_mcp.smali_analysis.subprocess.run") as launch,
            ):
                result = smali_engine_status()

        self.assertEqual(result["status"], "unavailable")
        self.assertIn("checksum", result["reason"])
        launch.assert_not_called()

    def test_stage_only_releases_smali_and_preserves_each_apk_result(self):
        def decode(_java, _jar, input_apk, work, _deadline, _bytes, _files):
            with ZipFile(input_apk) as staged:
                self.assertEqual(staged.namelist(), ["classes.dex", "classes2.dex"])
                self.assertEqual(staged.read("classes.dex"), b"first fixture DEX")
                self.assertEqual(staged.read("classes2.dex"), b"second fixture DEX")
            output = work / "decoded"
            sources = output / "smali" / "demo"
            sources.mkdir(parents=True)
            (sources / "Fixture.smali").write_text(
                ".class public Ldemo/Fixture;\n", encoding="utf-8"
            )
            (output / "smali_classes2").mkdir()
            (output / "smali_classes2" / "Second.smali").touch()
            (output / "apktool.yml").touch()
            (output / "ignored.smali").touch()
            return output, 0

        with TemporaryDirectory() as work:
            root = Path(work)
            base, resources, invalid = (
                root / name for name in ("base.apk", "resource.apk", "bad.apk")
            )
            with ZipFile(base, "w") as apk:
                apk.writestr("classes.dex", b"first fixture DEX")
                apk.writestr("classes2.dex", b"second fixture DEX")
                apk.writestr("classes/readme.dex", b"non-root fixture data")
                apk.writestr("AndroidManifest.xml", b"fixture metadata")
            with ZipFile(resources, "w") as apk:
                apk.writestr("assets/example.txt", b"fixture data")
            invalid.write_bytes(b"not a ZIP file")
            output = root / "smali"
            with (
                patch("android_apk_mcp.smali_analysis._engine", return_value=(None, None)),
                patch("android_apk_mcp.smali_analysis._probe"),
                patch("android_apk_mcp.smali_analysis._decode", side_effect=decode) as launch,
            ):
                result = analyze_smali(
                    [("", base), ("config.res", resources), ("invalid", invalid)], output
                )

            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["smali_files"], 2)
            self.assertEqual(result["artifacts"], ["part-001"])
            self.assertEqual(
                [(part["split"], part["status"]) for part in result["parts"]],
                [(None, "complete"), ("config.res", "not_applicable"), ("invalid", "failed")],
            )
            files = {
                path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()
            }
            self.assertEqual(
                files, {"part-001/smali/demo/Fixture.smali", "part-001/smali_classes2/Second.smali"}
            )
            launch.assert_called_once()
