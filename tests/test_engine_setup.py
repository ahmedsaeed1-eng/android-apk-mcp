import os
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

from android_apk_mcp import engine_setup
from android_apk_mcp._paths import engine_root
from android_apk_mcp.cli import run

PREFIX = "android_apk_mcp.engine_setup."


class EngineSetupTests(unittest.TestCase):
    def test_partial_install_is_reported_and_later_engine_still_runs(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.dict(
                os.environ,
                {"ANDROID_APK_MCP_TOOLS": folder, "MCP_JADX_JAR": "", "MCP_APKTOOL_JAR": ""},
            ),
            patch(PREFIX + "ensure_java"),
            patch(PREFIX + "ensure_jadx", side_effect=OSError("download interrupted")),
            patch(PREFIX + "ensure_apktool") as apktool,
            patch(PREFIX + "_status", return_value={"status": "available"}),
        ):
            result = engine_setup.prepare_engines(("jadx", "apktool"))
        self.assertEqual(
            result["jadx"], {"status": "unavailable", "reason": "download interrupted"}
        )
        self.assertEqual(result["apktool"]["status"], "available")
        apktool.assert_called_once_with(Path(folder))

    def test_first_use_selects_only_relevant_inputs_and_can_be_disabled(self):
        with (
            patch(PREFIX + "prepare_engines", return_value={}) as setup,
            patch.dict(os.environ, {"ANDROID_APK_MCP_AUTO_SETUP": "1"}),
        ):
            engine_setup.prepare_for_analysis(dex=True, flutter=False, smali=True)
            setup.assert_called_once_with(("jadx", "apktool"), first_use=True)
            setup.reset_mock()
            with patch.dict(os.environ, {"ANDROID_APK_MCP_AUTO_SETUP": "0"}):
                engine_setup.prepare_for_analysis(dex=True, flutter=True, smali=True)
            setup.assert_not_called()

    def test_available_first_use_has_no_installer_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "cache"
            with (
                patch.dict(os.environ, {"ANDROID_APK_MCP_TOOLS": str(root)}),
                patch(PREFIX + "_status", return_value={"status": "available"}),
            ):
                self.assertEqual(
                    engine_setup.prepare_engines(("jadx",), first_use=True)["jadx"]["status"],
                    "available",
                )
            self.assertFalse(root.exists())

    def test_setup_cli_reports_failure_and_status_check_is_read_only(self):
        with (
            patch("sys.stdout", StringIO()),
            patch(
                PREFIX + "prepare_engines", return_value={"jadx": {"status": "unavailable"}}
            ) as setup,
        ):
            with self.assertRaises(SystemExit) as failure:
                run(["setup-engines", "--only", "jadx"])
            self.assertEqual(failure.exception.code, 1)
            setup.assert_called_once_with(("jadx",), None)
            setup.reset_mock()
            with patch("android_apk_mcp.cli.analysis_engines", return_value={}):
                run(["engines"])
            setup.assert_not_called()

    def test_cache_must_not_resolve_against_the_input_directory(self):
        with (
            patch.dict(os.environ, {"ANDROID_APK_MCP_TOOLS": "relative"}),
            self.assertRaisesRegex(ValueError, "absolute"),
        ):
            engine_root()

    def test_concurrent_setups_serialize_the_same_component(self):
        attempted = Event()
        acquired = Event()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def writer():
                attempted.set()
                with engine_setup.install_lock(root, "java"):
                    acquired.set()

            worker = Thread(target=writer)
            with engine_setup.install_lock(root, "java"):
                worker.start()
                self.assertTrue(attempted.wait(3))
                self.assertFalse(acquired.wait(0.1))
            worker.join(5)
            self.assertTrue(acquired.is_set())
