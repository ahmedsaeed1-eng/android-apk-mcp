import asyncio
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import test_mcp_lifecycle as lifecycle

FLUTTER = lifecycle.PROJECT / "demo" / "flutter" / "out" / "flutter-arm64.apk"


class AnalysisWorkflowTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(
        FLUTTER.is_file(), "Build the signed Flutter fixture with scripts/build-flutter-demo"
    )
    async def test_mcp_runs_both_engines_and_persists_a_bound_local_report(self):
        # The Windows sandbox's redirected Temp path can make decompiler
        # package paths exceed the host's 260-character limit.
        scratch = lifecycle.PROJECT / ".tools"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="qa-", dir=scratch) as directory:
            root = Path(directory)
            inbox = root / "inbox"
            inbox.mkdir()
            shutil.copyfile(FLUTTER, inbox / FLUTTER.name)
            call = lifecycle.McpLifecycleTests.call
            async with lifecycle.connect(root) as session:
                engines = await call(self, session, "check_analysis_engines")
                if engines["dex"]["status"] != "available" or not engines["dart"]["available"]:
                    self.skipTest("Set up both local analysis engines")
                release = await call(self, session, "import_release", filenames=[FLUTTER.name])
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
                self.assertEqual(report["code_inputs"], {"staged": 3, "total": 3})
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
