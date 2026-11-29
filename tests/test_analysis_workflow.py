import asyncio
import hashlib
import json
import shutil
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import test_mcp_lifecycle as lifecycle
from test_apk_library import write_fixture

from android_apk_mcp.android_manifest import inspect_manifest
from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.release_analysis import ReleaseAnalysis, analysis_engines

FLUTTER = lifecycle.PROJECT / "demo" / "flutter" / "out" / "flutter-arm64.apk"


class AnalysisInputBudgetTests(unittest.TestCase):
    def test_native_limits_preserve_dex_from_other_splits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "base.apk"
            feature = root / "feature.apk"
            write_fixture(base)
            write_fixture(feature, split="feature")
            with ZipFile(base, "a") as apk:
                apk.writestr("lib/arm64-v8a/a.so", b"first native input")
                apk.writestr("lib/arm64-v8a/b.so", b"additional native input")
            with ZipFile(feature, "a") as apk:
                apk.writestr("classes.dex", b"independent DEX input")
            library = ApkLibrary(root / "library")
            archived = library.import_release([base, feature])
            staging = root / "staging"
            staging.mkdir()
            with patch("android_apk_mcp.release_analysis.MAX_ITEMS", 1):
                selected = ReleaseAnalysis(library)._selected_inputs(
                    library._load(archived["id"]), staging
                )
            self.assertEqual(selected.omitted_native, 1)
            self.assertEqual(selected.omitted_code, 0)
            self.assertEqual(len(selected.native_files), 1)
            self.assertEqual(len(selected.dex_files), 1)
            self.assertEqual(selected.code[0]["split"], "feature")

            original_open = ZipFile.open

            def open_with_corruption(archive, name, *args, **kwargs):
                if getattr(name, "filename", name) == "lib/arm64-v8a/a.so":
                    raise zlib.error("damaged member")
                return original_open(archive, name, *args, **kwargs)

            damaged_staging = root / "damaged-staging"
            damaged_staging.mkdir()
            with patch.object(ZipFile, "open", open_with_corruption):
                damaged = ReleaseAnalysis(library)._selected_inputs(
                    library._load(archived["id"]), damaged_staging
                )
            self.assertEqual(damaged.native[0]["status"], "unreadable")
            self.assertEqual(len(damaged.native_files), 1)
            self.assertEqual(len(damaged.dex_files), 1)


class AnalysisWorkflowTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(
        FLUTTER.is_file() and lifecycle.FIXTURES[0].is_file(),
        "Build the signed Flutter and Java fixtures with the scripts in scripts/",
    )
    async def test_mcp_runs_both_engines_and_persists_a_bound_local_report(self):
        engines = analysis_engines()
        if engines["dex"]["status"] != "available" or not engines["dart"]["available"]:
            # Skip before entering the MCP transport's task groups.
            self.skipTest("Set up both local analysis engines")
        # The Windows sandbox's redirected Temp path can make decompiler
        # package paths exceed the host's 260-character limit.
        scratch = lifecycle.PROJECT / ".tools"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="qa-", dir=scratch) as directory:
            root = Path(directory)
            inbox = root / "inbox"
            inbox.mkdir()
            shutil.copyfile(FLUTTER, inbox / FLUTTER.name)
            feature = inbox / "feature.apk"
            with ZipFile(FLUTTER) as base:
                manifest = inspect_manifest(base.read("AndroidManifest.xml"))
            write_fixture(
                feature,
                package=manifest["package"],
                version=manifest["version_code"],
                split="feature",
            )
            with ZipFile(lifecycle.FIXTURES[0]) as demo, ZipFile(feature, "a") as apk:
                apk.writestr("classes.dex", demo.read("classes.dex"))
            call = lifecycle.McpLifecycleTests.call
            async with lifecycle.connect(root) as session:
                engines = await call(self, session, "check_analysis_engines")
                self.assertEqual(engines["dex"]["status"], "available")
                self.assertTrue(engines["dart"]["available"])
                release = await call(
                    self, session, "import_release", filenames=[FLUTTER.name, feature.name]
                )
                native_input = "lib/arm64-v8a/libflutter.so"
                native_symbol = "InternalFlutterGpu_RenderPass_SetDepthWriteEnable"
                assembly = await call(
                    self,
                    session,
                    "decode_arm64_function",
                    release_id=release["id"],
                    member=native_input,
                    symbol=native_symbol,
                    instruction_limit=32,
                )
                self.assertEqual(assembly["engine"], "aarch64_reader")
                self.assertEqual(assembly["member"], native_input)
                self.assertEqual(assembly["selection"]["symbol"], native_symbol)
                self.assertGreater(assembly["coverage"]["decoded"], 0)
                self.assertEqual(
                    assembly["coverage"]["decoded"] + assembly["coverage"]["unknown"],
                    len(assembly["instructions"]),
                )
                self.assertLessEqual(len(assembly["instructions"]), 32)
                selected_dex = await call(
                    self,
                    session,
                    "decode_dex_method",
                    release_id=release["id"],
                    split="feature",
                    class_descriptor="Lorg/mcp/demo/MainActivity;",
                    method_name="onCreate",
                    method_descriptor="(Landroid/os/Bundle;)V",
                )
                self.assertEqual(selected_dex["split"], "feature")
                self.assertEqual(
                    selected_dex["apk_sha256"], hashlib.sha256(feature.read_bytes()).hexdigest()
                )
                self.assertGreater(selected_dex["methods"][0]["register_ir"]["lifted"], 0)
                job = await call(self, session, "start_analysis", release_id=release["id"])
                self.assertEqual(job["status"], "queued")
                report = await call(self, session, "get_analysis", analysis_id=job["id"])
                async with asyncio.timeout(360):
                    while report["status"] in {"running", "queued"}:
                        await asyncio.sleep(0.5)
                        report = await call(self, session, "get_analysis", analysis_id=job["id"])
                self.assertIn(report["status"], {"complete", "partial"}, report)
                self.assertEqual(report["release_id"], release["id"])
                self.assertEqual(report["stages"]["dart"]["status"], "complete")
                self.assertGreater(report["stages"]["dex"]["source_files"], 0)
                self.assertEqual(report["code_inputs"], {"staged": 4, "total": 4})
                self.assertEqual(report["native_inputs"], {"staged": 2, "total": 2})
                self.assertEqual(report["stages"]["native"]["status"], "complete")
                self.assertEqual(report["stages"]["resources"]["status"], "complete")
                variant = report["stages"]["dart"]["variants"][0]
                self.assertEqual(variant["abi"], "arm64-v8a")
                self.assertTrue(variant["verification"]["accepted"])
                job_path = Path(report["directory"])
                dex = report["stages"]["dex"]
                if dex["status"] == "partial":
                    self.assertGreater(dex["fallback_source_files"], 0)
                    self.assertTrue(
                        any(
                            (job_path / report["artifact_roots"]["dex"] / item).exists()
                            for item in dex["artifacts"]
                            if "/fallback/" in item
                        )
                    )
                evidence = json.loads((job_path / report["inventory"]).read_text(encoding="utf-8"))
                self.assertEqual(
                    evidence["apks"][0]["sha256"], hashlib.sha256(FLUTTER.read_bytes()).hexdigest()
                )
                self.assertEqual(
                    {entry["member"] for entry in evidence["code_inputs"]},
                    {"classes.dex", "lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libflutter.so"},
                )
                inputs = await call(self, session, "list_analysis_inputs", analysis_id=job["id"])
                dex_inputs = [item for item in inputs["inputs"] if item["kind"] == "dex"]
                self.assertEqual({item["split"] for item in dex_inputs}, {None, "feature"})
                self.assertEqual({item["member"] for item in dex_inputs}, {"classes.dex"})
                self.assertEqual(len({item["input_file"] for item in dex_inputs}), 2)
                self.assertEqual(len({item["apk_sha256"] for item in dex_inputs}), 2)
                self.assertTrue(all(item["artifact_count"] > 0 for item in dex_inputs))
                page = await call(
                    self, session, "list_analysis_inputs", analysis_id=job["id"], limit=2, offset=1
                )
                self.assertEqual(page["total"], inputs["total"])
                self.assertEqual(page["inputs"], inputs["inputs"][1:3])
                self.assertTrue(
                    any(
                        "allocationRemainder" in file.read_text(encoding="utf-8")
                        for file in (job_path / report["artifact_roots"]["dart"]).rglob("main.dart")
                    )
                )
            async with lifecycle.connect(root) as reopened:
                self.assertEqual(
                    await call(self, reopened, "get_analysis", analysis_id=job["id"]), report
                )
                listing = await call(self, reopened, "list_analyses")
                self.assertEqual(
                    [(entry["id"], entry["status"]) for entry in listing["analyses"]],
                    [(job["id"], report["status"])],
                )
