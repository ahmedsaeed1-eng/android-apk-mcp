"""Read installation packages through an already authorized Android Debug Bridge."""

import os
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator


class AdbError(RuntimeError):
    """ADB could not complete a device or package operation."""


PACKAGE_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*")
DEVICE_SERIAL = re.compile(r"[A-Za-z0-9_:\[\].][A-Za-z0-9_:\[\].-]{0,254}")
PATH_SEGMENT = re.compile(r"[A-Za-z0-9_+.~=@-]+")
CODE_DIRECTORY = re.compile(
    r"/(?:data/app|mnt/expand/[^/]+/app|"
    r"(?:system(?:/(?:system_ext|product|vendor|odm))?|system_ext|product|vendor|odm|oem|"
    r"apex/[^/]+)/(?:app|priv-app|framework))/"
)
MAX_APKS = 96
MAX_APK_BYTES = 2 * 1024**3
MAX_RELEASE_BYTES = 4 * 1024**3
MAX_EXPORT_SECONDS = 600


def _find_adb() -> str:
    executable = shutil.which("adb.exe" if os.name == "nt" else "adb")
    if executable is None:
        raise AdbError("ADB wasn't found on PATH. Add Android SDK Platform Tools to PATH.")
    return str(Path(executable).resolve())


def _run(adb: str, arguments: list[str], *, operation: str, timeout: float) -> str:
    try:
        result = subprocess.run(
            [adb, *arguments],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AdbError(f"ADB timed out while {operation}.") from exc
    except OSError as exc:
        raise AdbError(f"ADB couldn't start while {operation}.") from exc

    if result.returncode:
        message = (result.stderr + "\n" + result.stdout).lower()
        if "unauthorized" in message:
            raise AdbError("Unlock the Android device and approve the USB debugging prompt.")
        if "offline" in message:
            raise AdbError("The Android device is offline. Reconnect it and try again.")
        if "permission denied" in message:
            raise AdbError(f"The Android device denied access while {operation}.")
        if "not found" in message and "device" in message:
            raise AdbError("The selected Android device disconnected.")
        if operation == "locating the installed package":
            raise AdbError("Android couldn't locate that installed package for its current user.")
        raise AdbError(f"ADB failed while {operation} (exit {result.returncode}).")
    return result.stdout


def _list_devices(adb: str) -> list[dict[str, str]]:
    output = _run(adb, ["devices", "-l"], operation="listing devices", timeout=12)
    lines = output.splitlines()
    try:
        header = lines.index("List of devices attached")
    except ValueError as exc:
        raise AdbError("ADB returned an unrecognized device list.") from exc

    devices = []
    for line in lines[header + 1 :]:
        fields = line.split()
        if len(fields) < 2:
            continue
        serial, state, *descriptors = fields
        if state == "no" and descriptors[:1] == ["permissions"]:
            state = "no permissions"
        device = {"serial": serial, "state": state}
        for descriptor in descriptors:
            key, sep, value = descriptor.partition(":")
            if sep and key in {"model", "product", "device", "transport_id"}:
                device[key] = value
        devices.append(device)
    return devices


def list_devices() -> list[dict[str, str]]:
    """List connected ADB transports with their authorization state."""
    return _list_devices(_find_adb())


def _select_serial(devices: list[dict[str, str]], serial: str | None) -> str:
    if serial is None:
        if not devices:
            raise AdbError("Connect an Android device with USB debugging enabled.")
        if len(devices) > 1:
            raise AdbError("Multiple Android devices are connected. Specify --serial.")
        selected = devices[0]
    else:
        selected = next((device for device in devices if device["serial"] == serial), None)
        if selected is None:
            raise AdbError("The requested Android device isn't connected.")

    state = selected["state"]
    if state == "unauthorized":
        raise AdbError("Unlock the Android device and approve the USB debugging prompt.")
    if state == "offline":
        raise AdbError("The Android device is offline. Reconnect it and try again.")
    if state != "device":
        raise AdbError("The selected device isn't available for Android package operations.")
    if not DEVICE_SERIAL.fullmatch(selected["serial"]):
        raise AdbError("ADB returned an invalid device serial.")
    return selected["serial"]


def _apk_paths(output: str) -> list[str]:
    paths = []
    for line in output.splitlines():
        if not line.strip():
            continue
        if not line.startswith("package:"):
            raise AdbError("Android returned an unrecognized package path.")
        path = line.removeprefix("package:")
        parts = path[1:].split("/")
        if (
            len(path) > 4096
            or not CODE_DIRECTORY.match(path)
            or not path.endswith(".apk")
            or any(part in {".", ".."} or not PATH_SEGMENT.fullmatch(part) for part in parts)
        ):
            raise AdbError(
                "Android returned a path outside the supported APK installation directories."
            )
        paths.append(path)

    if not paths:
        raise AdbError("That package isn't installed for the current Android user.")
    if len(paths) > MAX_APKS or len(set(paths)) != len(paths):
        raise AdbError("Android returned an invalid APK split list.")
    return paths


@contextmanager
def export_installed_apks(package: str, serial: str | None = None) -> Iterator[list[Path]]:
    """Yield temporary copies of a package's base and split APKs."""
    if len(package) > 255 or not PACKAGE_ID.fullmatch(package):
        raise AdbError("Enter a valid Android package ID, such as org.example.app.")
    if serial is not None and not DEVICE_SERIAL.fullmatch(serial):
        raise AdbError("Enter a valid ADB device serial.")

    adb = _find_adb()
    device = _select_serial(_list_devices(adb), serial)
    locator = ["-s", device, "shell", "pm", "path", package]
    operation = "locating the installed package"
    paths = _apk_paths(_run(adb, locator, operation=operation, timeout=25))

    with TemporaryDirectory(prefix="mcp-apks-") as temporary:
        exported = []
        total_bytes = 0
        deadline = time.monotonic() + MAX_EXPORT_SECONDS
        for index, remote in enumerate(paths):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AdbError("The Android APK export exceeded its total time limit.")
            local = Path(temporary) / f"part-{index:03d}.apk"
            _run(
                adb,
                ["-s", device, "pull", remote, str(local)],
                operation=f"copying APK {index + 1} of {len(paths)}",
                timeout=min(180, remaining),
            )
            size = local.stat().st_size if local.is_file() else 0
            if size == 0:
                raise AdbError("ADB didn't return a complete APK file.")
            total_bytes += size
            if size > MAX_APK_BYTES or total_bytes > MAX_RELEASE_BYTES:
                raise AdbError("Exported APK exceeds 2 GiB or the installation exceeds 4 GiB.")
            exported.append(local)

        current_paths = _apk_paths(_run(adb, locator, operation=operation, timeout=25))
        if set(current_paths) != set(paths):
            raise AdbError("The app changed during export. Retry after installation finishes.")
        yield exported
