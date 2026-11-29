import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from android_apk_mcp import managed_java as java


class ManagedJavaTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "private"
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def test_probe_checks_major_and_sanitizes_launcher_environment(self):
        launcher = self.base / java.JAVA_NAME
        launcher.touch()
        os.environ["JAVA_TOOL_OPTIONS"] = "unexpected"

        def result(version, status=0):
            def launch(argv, **kwargs):
                self.assertEqual(argv, [str(launcher), "-version"])
                self.assertNotIn("JAVA_TOOL_OPTIONS", kwargs["env"])
                kwargs["stdout"].write(version)
                return SimpleNamespace(returncode=status)

            return launch

        for version in (b'openjdk version "21.0.13" 2026\n', b'java version "11"\r\n'):
            with patch.object(java.subprocess, "run", side_effect=result(version)):
                self.assertGreaterEqual(java.probe_java(launcher), 11)
        for version, status in (
            (b'java version "1.8.0_444"', 0),
            (b'java version "21"', 1),
            (b"compiler 24", 0),
        ):
            with (
                patch.object(java.subprocess, "run", side_effect=result(version, status)),
                self.assertRaises(ValueError),
            ):
                java.probe_java(launcher)

    def test_explicit_override_rejects_errors_and_precedes_path(self):
        launcher = self.base / java.JAVA_NAME
        with patch.object(
            java.shutil, "which", side_effect=AssertionError("unexpected PATH probe")
        ):
            os.environ["MCP_JAVA_EXECUTABLE"] = "relative/java"
            with self.assertRaisesRegex(ValueError, "MCP_JAVA_EXECUTABLE"):
                java.ensure_java(self.root)
            os.environ["MCP_JAVA_EXECUTABLE"] = str(launcher)
            with patch.object(java, "probe_java", return_value=17):
                self.assertEqual(java.ensure_java(self.root), launcher)
        self.assertFalse(self.root.exists())

    def test_system_reuse_and_find_without_installing(self):
        system = self.base / java.JAVA_NAME
        with (
            patch.object(java.shutil, "which", return_value=str(system)),
            patch.object(java, "probe_java", return_value=17),
        ):
            self.assertEqual(java.ensure_java(self.root), system)
        with (
            patch.object(java.shutil, "which", return_value=str(system)),
            patch.object(java, "probe_java", side_effect=ValueError("old")),
        ):
            self.assertIsNone(java.find_java(self.root))
        self.assertFalse(self.root.exists())

    def test_private_install_moves_and_reuses_pinned_receipt(self):
        def put_wheel(path, _tag):
            with ZipFile(path, "w") as out:
                launcher = ZipInfo((java.RUNTIME / "bin" / java.JAVA_NAME).as_posix())
                launcher.external_attr = 0o100755 << 16
                out.writestr(launcher, b"fixture launcher")
                out.writestr(
                    f"jdk4py-{java.VERSION}.dist-info/licenses/LICENSE", b"fixture license"
                )
                out.writestr("jdk4py/__init__.py", b"unused")

        with (
            patch.object(java.shutil, "which", return_value=None),
            patch.object(java, "_tag", return_value="win_amd64"),
            patch.object(java, "probe_java", return_value=21),
            patch.object(java, "_download", side_effect=put_wheel) as download,
        ):
            self.assertEqual(java.ensure_java(self.root), java.managed_java_path(self.root))
            moved = self.base / "relocated"
            self.root.rename(moved)
            self.assertEqual(java.ensure_java(moved), java.managed_java_path(moved))
            receipt = json.loads((moved / "java" / java.RECEIPT).read_text())
            self.assertEqual(receipt["wheel_sha256"], java.WHEELS["win_amd64"][2])
            self.assertFalse((moved / "java/jdk4py/__init__.py").exists())
            java.managed_java_path(moved).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "differs"):
                java.ensure_java(moved)
            self.assertEqual(download.call_count, 1)

    def test_invalid_wheel_leaves_no_partial_install(self):
        def download(path, _):
            with ZipFile(path, "w") as archive:
                archive.writestr("jdk4py/java-runtime/../../escape", b"bad")

        with (
            patch.object(java.shutil, "which", return_value=None),
            patch.object(java, "_tag", return_value="win_amd64"),
            patch.object(java, "_download", side_effect=download),
            self.assertRaisesRegex(ValueError, "Invalid path"),
        ):
            java.ensure_java(self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_download_requires_exact_size_and_sha256(self):
        for payload in (b"longer", b"x", b"abd"):
            expected = hashlib.sha256(b"abc").hexdigest()
            with (
                self.subTest(payload=payload),
                patch.dict(java.WHEELS, {"fixture": ("00", 3, expected)}),
                patch.object(java.urllib.request, "urlopen", return_value=io.BytesIO(payload)),
                self.assertRaises(ValueError),
            ):
                java._download(self.base / payload.decode(), "fixture")

    def test_platforms_select_pinned_wheels_or_clear_error(self):
        for system, cpu, tag in (
            ("Linux", "x86_64", "manylinux_2_17_x86_64"),
            ("Linux", "arm64", "manylinux_2_17_aarch64"),
            ("Windows", "AMD64", "win_amd64"),
            ("Darwin", "arm64", "macosx_11_0_arm64"),
            ("Darwin", "x86_64", "macosx_11_0_x86_64"),
        ):
            with (
                self.subTest(system=system, cpu=cpu),
                patch.object(java.platform, "system", return_value=system),
                patch.object(java.platform, "machine", return_value=cpu),
                patch.object(java.platform, "libc_ver", return_value=("glibc", "2.17")),
                patch.object(java.platform, "mac_ver", return_value=("11.0", (), "")),
                patch.object(java.struct, "calcsize", return_value=8),
            ):
                self.assertEqual(java._tag(), tag)
                self.assertIn(tag, java.WHEELS)
        with (
            patch.object(java.platform, "system", return_value="Linux"),
            patch.object(java.platform, "libc_ver", return_value=("musl", "1.2")),
            self.assertRaisesRegex(ValueError, "MCP_JAVA_EXECUTABLE"),
        ):
            java._tag()
