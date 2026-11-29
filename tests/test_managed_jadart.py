import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from android_apk_mcp import managed_jadart as managed


class ManagedJadartTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "tools with spaces"
        self.commands = []
        self.jadart_version = "jadart 1.2.0\n"
        self.invalid_pythons = set()
        self.no_ensurepip = False
        self.no_host_pip = False
        runner = patch.object(managed, "_run", side_effect=self.command)
        runner.start()
        self.addCleanup(runner.stop)

    def command(self, args, *, timeout):
        self.commands.append(args)
        if "venv" in args:
            if self.no_ensurepip and "--without-pip" not in args:
                raise RuntimeError("ensurepip is not available")
            instance = Path(args[-1])
            python, exe = managed._executables(instance, windows=os.name == "nt")
            python.parent.mkdir()
            for target in (python, exe):
                target.touch()
                target.chmod(0o700)
        if "--python" in args and self.no_host_pip:
            raise RuntimeError("No module named pip")
        if args[-1] == "--version":
            return self.jadart_version
        if managed.CAPSTONE_CHECK in args and args[0] in self.invalid_pythons:
            raise RuntimeError("Capstone no longer decodes ARM64")
        return ""

    def test_verified_archive_extra_private_pip_and_reuse(self):
        self.assertIsNone(managed.find_jadart(self.root))
        exe = managed.ensure_jadart(self.root)
        self.assertEqual(managed.find_jadart(self.root), exe)
        pip = next(cmd for cmd in self.commands if "pip" in cmd)
        self.assertEqual(Path(pip[0]).parent, exe.parent)
        self.assertIn("-I", pip)
        self.assertEqual(
            pip[-1],
            f"Jadart[disasm] @ {managed.SOURCE}#sha256={managed.SOURCE_SHA256}&subdirectory=framework",
        )
        self.assertTrue(any(managed.CAPSTONE_CHECK in cmd for cmd in self.commands))
        self.commands.clear()
        self.assertEqual(managed.ensure_jadart(self.root), exe)
        self.assertFalse(any("venv" in cmd or "pip" in cmd for cmd in self.commands))
        self.assertTrue(any(cmd == [str(exe), "--version"] for cmd in self.commands))

    def test_failed_upgrade_preserves_selected_environment_and_retries_cleanly(self):
        old = managed.ensure_jadart(self.root)
        with patch.object(managed, "REVISION", "a" * 40):
            self.jadart_version = "wrong binary"
            with self.assertRaisesRegex(RuntimeError, "did not report its version"):
                managed.ensure_jadart(self.root)
            self.assertEqual(managed.find_jadart(self.root), old)
            self.assertEqual(list((self.root / "jadart").glob("env-*")), [old.parent.parent])
            self.jadart_version = "jadart 1.2.1"
            new = managed.ensure_jadart(self.root)
            self.assertEqual(managed.find_jadart(self.root), new)
            self.assertNotEqual(old, new)
            self.assertTrue(old.is_file())

    def test_replaces_damaged_runtime_and_rejects_escaped_selector(self):
        old = managed.ensure_jadart(self.root)
        py, _ = managed._executables(old.parent.parent, windows=os.name == "nt")
        self.invalid_pythons.add(str(py))
        self.assertNotEqual(managed.ensure_jadart(self.root), old)
        (self.root / "jadart" / managed.SELECTOR).write_text("../unexpected", encoding="ascii")
        self.assertIsNone(managed.find_jadart(self.root))

    def test_missing_ensurepip_uses_host_pip_targeted_to_private_python(self):
        self.no_ensurepip = True
        with patch.object(managed, "_download") as download:
            exe = managed.ensure_jadart(self.root)
        download.assert_not_called()
        self.assertTrue(any("--without-pip" in cmd for cmd in self.commands))
        install = next(cmd for cmd in self.commands if "install" in cmd)
        self.assertEqual(install[0], managed.sys.executable)
        private, _ = managed._executables(exe.parent.parent, windows=os.name == "nt")
        self.assertEqual(install[install.index("--python") + 1], str(private))
        self.assertEqual(managed.find_jadart(self.root), exe)

    def test_no_host_pip_installs_verified_wheel_only_in_private_interpreter(self):
        self.no_ensurepip = self.no_host_pip = True
        with patch.object(managed, "_download") as download:
            exe = managed.ensure_jadart(self.root)
        url, destination, size, digest = download.call_args.args
        self.assertEqual(
            (url, size, digest),
            (managed.PIP_WHEEL_URL, managed.PIP_WHEEL_BYTES, managed.PIP_WHEEL_SHA256),
        )
        self.assertEqual(destination.name, managed.PIP_WHEEL)
        self.assertFalse(destination.parent.exists())
        private, _ = managed._executables(exe.parent.parent, windows=os.name == "nt")
        seed, install = [cmd for cmd in self.commands if "install" in cmd]
        self.assertEqual([cmd[0] for cmd in (seed, install)], [str(private), str(private)])
        self.assertIn("--no-index", seed)
        self.assertIn(str(destination), seed)
        self.assertEqual(managed.find_jadart(self.root), exe)

    def test_failed_pip_wheel_verification_never_executes_it(self):
        self.no_ensurepip = self.no_host_pip = True
        with patch.object(managed, "_download", side_effect=ValueError("SHA-256 mismatch")):
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                managed.ensure_jadart(self.root)
        self.assertFalse(any("install" in cmd for cmd in self.commands))
        self.assertFalse(list((self.root / "jadart").iterdir()))

    def test_windows_and_posix_console_paths(self):
        self.assertEqual(
            managed._executables(self.root, windows=True),
            (self.root / "Scripts/python.exe", self.root / "Scripts/jadart.exe"),
        )
        self.assertEqual(
            managed._executables(self.root, windows=False),
            (self.root / "bin/python", self.root / "bin/jadart"),
        )


class IsolatedPipEnvironmentTests(unittest.TestCase):
    def test_pip_target_and_pythonpath_cannot_redirect_private_setup(self):
        with patch.dict(os.environ, PIP_TARGET="/global", PYTHONPATH="/foreign"):
            with patch.object(
                managed.subprocess, "run", return_value=SimpleNamespace(stdout=b"ok", returncode=0)
            ) as run:
                self.assertEqual(managed._run(["python", "--version"], timeout=10), "ok")
        env = run.call_args.kwargs["env"]
        self.assertNotIn("PIP_TARGET", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertEqual(env["PIP_CONFIG_FILE"], os.devnull)
