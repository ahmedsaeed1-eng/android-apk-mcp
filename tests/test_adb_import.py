import shlex
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from android_apk_mcp import adb_import

PACKAGE = "org.example.fixture"
SERIAL = "emulator-5554"
BASE = "/data/app/~~sample==/org.example.fixture-v1==/base.apk"
SPLIT = "/data/app/~~sample==/org.example.fixture-v1==/split_config.arm64_v8a.apk"
STAMP = "2026-11-28 09:00:00.123456789 +0000"


def metadata_line(path: str, size: int, *, inode: int = 42) -> str:
    return f"{path}|{size}|253|{inode}|81a4|{STAMP}|{STAMP}"


class AdbImportTests(unittest.TestCase):
    def setUp(self):
        self.files = {BASE: b"base apk", SPLIT: b"configuration split"}
        self.package_paths = [BASE, SPLIT]
        self.pulled = []
        self.pm_calls = 0
        self.stat_calls = 0
        self.metadata_before = {
            path: metadata_line(path, len(data)) for path, data in self.files.items()
        }
        self.metadata_after = self.metadata_before.copy()
        self.enterContext(patch.object(adb_import, "_find_adb", return_value="adb"))
        self.enterContext(patch.object(adb_import, "_run", side_effect=self.adb))

    def adb(self, executable, arguments, *, operation, timeout):
        self.assertEqual(executable, "adb")
        self.assertGreater(timeout, 0)
        if arguments == ["devices", "-l"]:
            return f"List of devices attached\n{SERIAL} device product:fixture\n"
        self.assertEqual(arguments[:2], ["-s", SERIAL])
        if arguments[2] == "pull":
            path, local = arguments[3:]
            self.pulled.append(Path(local))
            Path(local).write_bytes(self.files[path])
            return ""
        self.assertEqual(arguments[2], "shell")
        command = shlex.split(arguments[3])
        if command == ["pm", "path", PACKAGE]:
            self.pm_calls += 1
            # Android can change the order of its split list without changing installation.
            paths = self.package_paths if self.pm_calls == 1 else reversed(self.package_paths)
            return "".join(f"package:{path}\n" for path in paths)
        self.assertEqual(command[:4], ["stat", "-c", adb_import.APK_STAT_FORMAT, "--"])
        self.stat_calls += 1
        metadata = self.metadata_before if self.pm_calls == 1 else self.metadata_after
        return "\n".join(metadata[path] for path in command[4:])

    def test_exports_every_split_and_cleans_up_the_temporary_files(self):
        with adb_import.export_installed_apks(PACKAGE, SERIAL) as paths:
            self.assertEqual([path.read_bytes() for path in paths], list(self.files.values()))
            self.assertEqual(self.stat_calls, 2)
        self.assertEqual(len(self.pulled), 2)
        self.assertFalse(any(path.exists() for path in self.pulled))

    def test_batches_long_split_lists_without_dropping_files(self):
        # The threshold fits either path, but cannot fit both in one stat command.
        limit = max(len(shlex.quote(path)) + 1 for path in self.package_paths)
        with (
            patch.object(adb_import, "MAX_STAT_PATH_CHARS", limit),
            adb_import.export_installed_apks(PACKAGE, SERIAL) as paths,
        ):
            self.assertEqual([path.read_bytes() for path in paths], list(self.files.values()))
            self.assertEqual(self.stat_calls, 4)

    def test_rejects_a_same_path_replacement(self):
        self.metadata_after[SPLIT] = metadata_line(SPLIT, len(self.files[SPLIT]), inode=99)
        with (
            self.assertRaisesRegex(adb_import.AdbError, "app changed during export"),
            adb_import.export_installed_apks(PACKAGE, SERIAL),
        ):
            self.fail("An inconsistent installation was exported.")
        self.assertEqual(len(self.pulled), 2)
        self.assertFalse(any(path.exists() for path in self.pulled))

    def test_rejects_oversize_before_pulling_any_file(self):
        self.metadata_before[SPLIT] = metadata_line(SPLIT, adb_import.MAX_APK_BYTES + 1)
        with (
            self.assertRaisesRegex(adb_import.AdbError, "exceeds 2 GiB"),
            adb_import.export_installed_apks(PACKAGE, SERIAL),
        ):
            self.fail("An oversized installation was exported.")
        self.assertFalse(self.pulled)

    def test_rejects_a_truncated_nonempty_copy(self):
        self.files[SPLIT] = b"incomplete"
        with (
            self.assertRaisesRegex(adb_import.AdbError, "complete APK file"),
            adb_import.export_installed_apks(PACKAGE, SERIAL),
        ):
            self.fail("A truncated APK was exported.")
        self.assertEqual(self.stat_calls, 1)
        self.assertFalse(any(path.exists() for path in self.pulled))

    def test_rejects_missing_stat_support_without_disclosing_paths(self):
        self.metadata_before[SPLIT] = self.metadata_before[SPLIT].replace(STAMP, "?")
        with (
            self.assertRaisesRegex(adb_import.AdbError, "verifiable APK file metadata") as error,
            adb_import.export_installed_apks(PACKAGE, SERIAL),
        ):
            self.fail("An unverifiable installation was exported.")
        self.assertNotIn(SPLIT, str(error.exception))
        self.assertFalse(self.pulled)

    def test_final_package_check_obeys_the_total_deadline(self):
        timestamps = iter([0, 0, 0, 0, 0, 0, adb_import.MAX_EXPORT_SECONDS])
        clock = SimpleNamespace(monotonic=lambda: next(timestamps))
        with (
            patch.object(adb_import, "time", clock),
            self.assertRaisesRegex(adb_import.AdbError, "total time limit"),
            adb_import.export_installed_apks(PACKAGE, SERIAL),
        ):
            self.fail("An expired APK export succeeded.")
        self.assertEqual(len(self.pulled), 2)
        self.assertEqual(self.pm_calls, 1)
        self.assertFalse(any(path.exists() for path in self.pulled))


class AdbRunnerTests(unittest.TestCase):
    def test_adb_process_does_not_read_mcp_stdio(self):
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        with patch.object(adb_import.subprocess, "run", return_value=completed) as run:
            output = adb_import._run("adb", ["devices"], operation="listing devices", timeout=1)
        self.assertEqual(output, "ok")
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
