import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dart_analysis import analyze_dart, dart_engine_status

ROOT = Path(__file__).resolve().parents[1]
FLUTTER_APK = ROOT / "demo" / "flutter" / "out" / "flutter-arm64.apk"


class DartAnalysisTests(unittest.TestCase):
    def test_missing_application_binary_is_explained_without_a_tool_call(self):
        with (
            tempfile.TemporaryDirectory() as work,
            patch("android_apk_mcp.dart_analysis._probe_engine") as probe,
        ):
            target = Path(work) / "dart"
            self.assertEqual(analyze_dart([], target)["status"], "not_applicable")
            result = analyze_dart(
                [("", "lib/arm64-v8a/libflutter.so", target / "flutter.so")], target
            )
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["diagnostic"], "flutter_engine_present_without_libapp")
            probe.assert_not_called()
            self.assertFalse(target.exists())

    def test_elf_architecture_must_match_android_abi(self):
        with (
            tempfile.TemporaryDirectory() as work,
            patch("android_apk_mcp.dart_analysis._probe_engine", return_value=(("test",), "1.2.0")),
            patch("android_apk_mcp.dart_analysis._variant") as run,
        ):
            root = Path(work)
            library = root / "libapp.so"
            header = bytearray(b"\x7fELF\x02\x01\x01" + b"\x00" * 13)
            struct.pack_into("<H", header, 18, 62)  # x86-64
            library.write_bytes(header)
            result = analyze_dart([("", "lib/arm64-v8a/libapp.so", library)], root / "analysis")
            self.assertEqual(result["status"], "failed")
            self.assertIn("architecture does not match", result["variants"][0]["diagnostic"])
            run.assert_not_called()

    @unittest.skipUnless(
        FLUTTER_APK.is_file(), "Build the signed Flutter fixture with scripts/build-flutter-demo"
    )
    def test_real_flutter_apk_produces_verified_pseudo_dart(self):
        engine = dart_engine_status()
        if not engine["available"]:
            self.skipTest("Jadart is not available")
        with (
            tempfile.TemporaryDirectory(prefix="mcp-flutter-test-") as work,
            ZipFile(FLUTTER_APK) as apk,
        ):
            root = Path(work)
            libraries = []
            for member, split in (
                ("lib/arm64-v8a/libapp.so", ""),
                ("lib/arm64-v8a/libflutter.so", "config.arm64_v8a"),
            ):
                target = root / Path(member).name
                with apk.open(member) as reader, target.open("wb") as writer:
                    shutil.copyfileobj(reader, writer)
                libraries.append((split, member, target))
            libraries.append(("duplicate", *libraries[0][1:]))
            destination = root / "analysis"
            result = analyze_dart(libraries, destination)
            self.assertEqual(result["status"], "complete", result)
            self.assertEqual(result["input_variants"], 2)
            self.assertEqual(len(result["variants"]), 1)
            variant = result["variants"][0]
            self.assertTrue(variant["verification"]["accepted"])
            self.assertFalse(variant["verification"]["failed"])
            self.assertEqual(variant["origins"][1]["split"], "duplicate")
            self.assertEqual(variant["flutter_engine_parts"][0]["elf_machine"], "elf_arm64")
            source = destination / variant["artifacts"][0] / "mcp_flutter_demo" / "main.dart"
            self.assertIn("allocationRemainder", source.read_text(encoding="utf-8"))
            self.assertFalse(list(destination.rglob("strings.txt")))
