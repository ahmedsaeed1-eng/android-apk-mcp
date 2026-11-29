"""Measure recent frames reported by Android's per-package gfxinfo framestats."""

from __future__ import annotations

import codecs
import io
import os
import re
import stat
from pathlib import Path

from .adb_import import (
    DEVICE_SERIAL,
    PACKAGE_ID,
    AdbError,
    _find_adb,
    _list_devices,
    _run,
    _select_serial,
)

MAX_BYTES = 8 * 1024**2
MAX_LINES = 200_000
MAX_ROWS = 100_000
MAX_LINE_CHARS = 16_384
MAX_INT64 = 2**63 - 1
MARKER = "---PROFILEDATA---"
REQUIRED = {"Flags", "IntendedVsync", "FrameCompleted"}
INTEGER = re.compile(r"-?[0-9]{1,19}\Z")


def _integer(text: str) -> int | None:
    if not INTEGER.fullmatch(text):
        return None
    number = int(text)
    return number if -(2**63) <= number <= MAX_INT64 else None


def _timestamp(value: int | None) -> bool:
    return value is not None and 0 < value < MAX_INT64


def _columns(line: str) -> list[str]:
    cells = [cell.strip() for cell in line.split(",", 128)]
    if cells and cells[-1] == "":
        cells.pop()
    return cells


def _uptime_upper_bound_ns(output: str) -> int:
    # Linux prints truncated BOOTTIME in seconds. Add the uncertainty from its
    # last printed digit to get an inclusive upper bound in integer nanoseconds.
    fields = output.split() if len(output) <= 128 else []
    match = re.fullmatch(r"([0-9]{1,10})(?:\.([0-9]{1,9}))?", fields[0]) if fields else None
    if not match:
        raise AdbError(
            "Android returned an invalid device uptime; frame timestamps could not be verified."
        )
    fraction = match[2] or ""
    quantum = 10 ** (9 - len(fraction))
    bound = int(match[1]) * 10**9 + int(fraction or "0") * quantum + quantum - 1
    if bound > MAX_INT64:
        raise AdbError("Android returned an out-of-range device uptime.")
    return bound


def _summarize(text: str, uptime_bound_ns: int | None = None) -> dict:
    durations = []
    counts = {
        "profile_sections": 0,
        "unsupported_headers": 0,
        "unmatched_section_markers": 0,
        "rows_seen": 0,
        "flagged_rows": 0,
        "invalid_rows": 0,
        "unavailable_rows": 0,
        "unmatched_timestamp_rows": 0,
        "timestamps_after_uptime_rows": 0,
        "deadline_compared_frames": 0,
        "deadline_missed_frames": 0,
    }
    in_section = False
    header = None
    for line_number, original in enumerate(io.StringIO(text), 1):
        if line_number > MAX_LINES:
            raise ValueError("Android frame report exceeds its line limit.")
        line = original.strip()
        if line == MARKER:
            if in_section and header is None:
                counts["unsupported_headers"] += 1
            in_section = not in_section
            if in_section:
                counts["profile_sections"] += 1
            header = None
            continue
        if not in_section or not line:
            continue
        cells = _columns(line) if len(line) <= MAX_LINE_CHARS else []
        if header is None:
            if REQUIRED.issubset(cells) and len(set(cells)) == len(cells) and len(cells) <= 128:
                header = {name: index for index, name in enumerate(cells)}
            else:
                header = {}
                counts["unsupported_headers"] += 1
            continue
        counts["rows_seen"] += 1
        if counts["rows_seen"] > MAX_ROWS:
            raise ValueError("Android frame report exceeds its frame row limit.")
        if not header:
            counts["unavailable_rows"] += 1
            continue
        if len(cells) != len(header):
            counts["invalid_rows"] += 1
            continue
        flags = _integer(cells[header["Flags"]])
        if flags is None or flags < 0:
            counts["invalid_rows"] += 1
            continue
        if flags:
            counts["flagged_rows"] += 1
            continue
        start = _integer(cells[header["IntendedVsync"]])
        end = _integer(cells[header["FrameCompleted"]])
        if start is None or end is None:
            counts["invalid_rows"] += 1
            continue
        if not _timestamp(start) or not _timestamp(end):
            counts["unavailable_rows"] += 1
            continue
        # IntendedVsync and FrameCompleted describe events already observed. A
        # FrameDeadline is a target and may legitimately lie after the snapshot.
        if uptime_bound_ns is not None and max(start, end) > uptime_bound_ns:
            counts["timestamps_after_uptime_rows"] += 1
            continue
        if end < start:
            counts["unmatched_timestamp_rows"] += 1
            continue
        durations.append(end - start)
        if "FrameDeadline" in header:
            deadline = _integer(cells[header["FrameDeadline"]])
            if _timestamp(deadline) and deadline > start:
                counts["deadline_compared_frames"] += 1
                counts["deadline_missed_frames"] += end > deadline
    if in_section:
        counts["unmatched_section_markers"] += 1
        if header is None:
            counts["unsupported_headers"] += 1
    durations.sort()
    observed = len(durations)
    percentiles = {
        f"p{p}": durations[(p * observed + 99) // 100 - 1] if observed else None
        for p in (50, 90, 99)
    }
    return {
        "format": "android-gfxinfo-framestats",
        "status": "available" if observed else "unavailable",
        "clock_validation": "device_uptime" if uptime_bound_ns is not None else "unverified",
        "device_uptime_upper_bound_ns": uptime_bound_ns,
        "observed_frames": observed,
        "elapsed_ns": {
            "min": durations[0] if observed else None,
            **percentiles,
            "max": durations[-1] if observed else None,
        },
        **counts,
        "deadline_unavailable_frames": observed - counts["deadline_compared_frames"],
    }


def read_frame_timings(path: Path) -> dict:
    """Read a bounded saved gfxinfo report, including BOM-prefixed PowerShell output."""
    try:
        if not path.is_file():
            raise ValueError("Choose a regular local Android frame report.")
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("Choose a regular Android frame report up to 8 MiB.")
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Android frame report exceeds 8 MiB.")
        encoding = (
            "utf-16" if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
        )
        return _summarize(data.decode(encoding))
    except (OSError, UnicodeError) as exc:
        raise ValueError(
            "Could not read a local UTF-8 or BOM-prefixed UTF-16 Android frame report."
        ) from exc


def capture_frame_timings(package: str, serial: str | None = None) -> dict:
    """Read one package's recent Android UI frame records on an authorized device."""
    if not isinstance(package, str) or len(package) > 255 or not PACKAGE_ID.fullmatch(package):
        raise AdbError("Enter a valid Android package ID.")
    if serial is not None and (not isinstance(serial, str) or not DEVICE_SERIAL.fullmatch(serial)):
        raise AdbError("Enter a valid ADB device serial.")
    adb = _find_adb()
    device = _select_serial(_list_devices(adb), serial)
    # Cap stdout on the device, before _run buffers it. pipefail preserves dumpsys failures.
    command = (
        f"set -o pipefail; dumpsys gfxinfo {package} framestats 2>&1 | head -c {MAX_BYTES + 1}"
    )
    output = _run(
        adb, ["-s", device, "shell", command], operation="reading Android frame timings", timeout=30
    )
    if len(output.encode("utf-8")) > MAX_BYTES:
        raise AdbError("Android frame report exceeds 8 MiB.")
    # Capture on the same transport after gfxinfo so every recorded monotonic
    # event predates this boot-time sample, including on a device that suspended.
    uptime = _run(
        adb,
        ["-s", device, "shell", "cat", "/proc/uptime"],
        operation="reading Android device uptime",
        timeout=10,
    )
    return {"package": package, **_summarize(output, _uptime_upper_bound_ns(uptime))}
