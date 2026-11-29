"""Read installation packages through an already authorized Android Debug Bridge."""

import os
import re
import shlex
import stat
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass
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
MAX_STAT_PATH_CHARS = 3900  # Leave room for the shell header and command on legacy ADB.
APK_STAT_FORMAT = "%n|%s|%d|%i|%f|%y|%z"
APK_STAT_OPERATION = "reading APK file metadata"
APK_STAT_ERROR = (
    "Android didn't return verifiable APK file metadata. "
    "Wait for any update to finish and check that Android's stat command is available."
)
APK_CHANGED_ERROR = "The app changed during export. Retry after installation finishes."


@dataclass(frozen=True)
class _ApkMetadata:
    size: int
    device: str
    inode: str
    modified: str
    changed: str


def _find_adb() -> str:
    from ._paths import engine_root
    from .managed_adb import ensure_adb, find_adb

    try:
        root = engine_root()
        if executable := find_adb(root):
            return str(executable)
        if os.environ.get("ANDROID_APK_MCP_AUTO_SETUP", "1").lower() in {"0", "off", "false"}:
            raise AdbError(
                "ADB is missing and automatic setup is disabled. Install Android SDK Platform Tools."
            )
        from .engine_setup import install_lock

        with install_lock(root, "adb"):
            return str(ensure_adb(root))
    except (OSError, ValueError) as error:
        raise AdbError(f"Could not prepare ADB: {error}") from error


def _run(adb: str, arguments: list[str], *, operation: str, timeout: float) -> str:
    try:
        result = subprocess.run(
            [adb, *arguments],
            stdin=subprocess.DEVNULL,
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
        if operation == APK_STAT_OPERATION:
            raise AdbError(APK_STAT_ERROR)
        raise AdbError(f"ADB failed while {operation} (exit {result.returncode}).")
    return result.stdout


def _list_devices(adb: str, *, timeout: float = 12) -> list[dict[str, str]]:
    output = _run(adb, ["devices", "-l"], operation="listing devices", timeout=timeout)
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


def _time_left(deadline: float, step_limit: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AdbError("The Android APK export exceeded its total time limit.")
    return min(step_limit, remaining)


def _stat_batches(paths: list[str]) -> Iterator[list[str]]:
    batch: list[str] = []
    length = 0
    for path in paths:
        argument_length = len(shlex.quote(path)) + 1
        if batch and length + argument_length > MAX_STAT_PATH_CHARS:
            yield batch
            batch = []
            length = 0
        batch.append(path)
        length += argument_length
    if batch:
        yield batch


def _read_apk_metadata(
    adb: str, device: str, paths: list[str], deadline: float
) -> dict[str, _ApkMetadata]:
    metadata = {}
    for batch in _stat_batches(paths):
        command = shlex.join(["stat", "-c", APK_STAT_FORMAT, "--", *batch])
        output = _run(
            adb,
            ["-s", device, "shell", command],
            operation=APK_STAT_OPERATION,
            timeout=_time_left(deadline, 25),
        )
        outstanding = set(batch)
        for line in output.splitlines():
            fields = line.split("|")
            if len(fields) != 7:
                raise AdbError(APK_STAT_ERROR)
            path, size, volume, inode, mode, modified, changed = fields
            if (
                path not in outstanding
                or any(not re.fullmatch(r"[0-9]{1,20}", value) for value in (size, volume, inode))
                or not re.fullmatch(r"[0-9a-fA-F]{1,8}", mode)
                or any(not value or value == "?" for value in (modified, changed))
            ):
                raise AdbError(APK_STAT_ERROR)
            if int(size) == 0 or not stat.S_ISREG(int(mode, 16)):
                raise AdbError("Android returned an empty or non-regular APK file.")
            metadata[path] = _ApkMetadata(int(size), volume, inode, modified, changed)
            outstanding.remove(path)
        if outstanding:
            raise AdbError(APK_STAT_ERROR)
    return metadata


@contextmanager
def export_installed_apks(package: str, serial: str | None = None) -> Iterator[list[Path]]:
    """Yield temporary copies of a package's base and split APKs."""
    if len(package) > 255 or not PACKAGE_ID.fullmatch(package):
        raise AdbError("Enter a valid Android package ID, such as org.example.app.")
    if serial is not None and not DEVICE_SERIAL.fullmatch(serial):
        raise AdbError("Enter a valid ADB device serial.")

    deadline = time.monotonic() + MAX_EXPORT_SECONDS
    adb = _find_adb()
    device = _select_serial(_list_devices(adb, timeout=_time_left(deadline, 12)), serial)
    locator = ["-s", device, "shell", shlex.join(["pm", "path", package])]
    operation = "locating the installed package"
    paths = _apk_paths(_run(adb, locator, operation=operation, timeout=_time_left(deadline, 25)))
    metadata = _read_apk_metadata(adb, device, paths, deadline)
    sizes = [entry.size for entry in metadata.values()]
    if max(sizes) > MAX_APK_BYTES or sum(sizes) > MAX_RELEASE_BYTES:
        raise AdbError("An installed APK exceeds 2 GiB or the installation exceeds 4 GiB.")

    with TemporaryDirectory(prefix="mcp-apks-") as temporary:
        exported = []
        for index, remote in enumerate(paths):
            local = Path(temporary) / f"part-{index:03d}.apk"
            _run(
                adb,
                ["-s", device, "pull", remote, str(local)],
                operation=f"copying APK {index + 1} of {len(paths)}",
                timeout=_time_left(deadline, 180),
            )
            size = local.stat().st_size if local.is_file() else 0
            if size != metadata[remote].size:
                raise AdbError("ADB didn't return a complete APK file.")
            exported.append(local)

        current_paths = _apk_paths(
            _run(adb, locator, operation=operation, timeout=_time_left(deadline, 25))
        )
        if set(current_paths) != set(paths) or metadata != _read_apk_metadata(
            adb, device, current_paths, deadline
        ):
            raise AdbError(APK_CHANGED_ERROR)
        _time_left(deadline, 25)
        yield exported
