"""Compare the public diagnostics commands with instrumented C++ and GNU binutils."""

import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from test_project_decompile import write_apk

_SOURCE = """\
#include <cstdint>

namespace studio {
__attribute__((noinline)) static void capture(std::uintptr_t* pc) {
    *pc = reinterpret_cast<std::uintptr_t>(__builtin_extract_return_addr(__builtin_return_address(0)));
}

__attribute__((noinline)) int add(int value, std::uintptr_t* pc) {
    capture(pc);
    return value + 7;
}

__attribute__((noinline)) int triple(int value, std::uintptr_t* pc) {
    capture(pc);
    return value * 3;
}
}
"""
_ABIS = {"x86_64": "x86_64", "aarch64": "arm64-v8a"}
_TOOLS = ("c++", "nm", "objcopy", "readelf", "addr2line")


def command(*args):
    result = subprocess.run(
        args, capture_output=True, text=True, timeout=45, env={**os.environ, "LC_ALL": "C"}
    )
    if result.returncode:
        raise AssertionError(f"{args[0]} exited with {result.returncode}: {result.stderr}")
    return result.stdout


def build_library(root):
    source = root / "owned.cpp"
    source.write_text(_SOURCE, encoding="utf-8")
    original = root / "original.so"
    shared = root / "libowned.so"
    companion = root / "symbols.debug"
    command(
        "c++",
        "-shared",
        "-fPIC",
        "-O0",
        "-g",
        "-gdwarf-4",
        "-fno-omit-frame-pointer",
        "-Wl,--build-id=sha1,-soname,libowned.so",
        source,
        "-o",
        original,
    )
    command("objcopy", "--only-keep-debug", original, companion)
    command("objcopy", "--strip-all", original, shared)
    return shared, companion


def capture(shared):
    """Record each native return PC and the wall time spent in two batches of real calls."""
    handle = ctypes.CDLL(str(shared))
    nm = command("nm", "-D", "-S", "--defined-only", shared)
    symbols = {}
    for line in nm.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3].startswith("_ZN6studio"):
            symbols[parts[3]] = int(parts[0], 16)
    observations = {}
    events = []
    durations = {}
    origin = time.perf_counter_ns()

    def now():
        return (time.perf_counter_ns() - origin) // 1000

    for name, symbol_address in symbols.items():
        func = getattr(handle, name)
        func.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_size_t)]
        func.restype = ctypes.c_int
        start_address = ctypes.cast(func, ctypes.c_void_p).value
        pc = ctypes.c_size_t()
        total = 0
        for _ in range(2):
            start = now()
            for value in range(64):
                result = func(value, ctypes.byref(pc))
            end = now()
            total += end - start
            events.append(
                {
                    "ph": "X",
                    "cat": "native",
                    "name": name,
                    "pid": os.getpid(),
                    "tid": threading.get_native_id(),
                    "ts": start,
                    "dur": end - start,
                }
            )
        durations[name] = total
        observations[name] = (pc.value - start_address + symbol_address, symbol_address, result)
    return observations, {"traceEvents": events}, durations


# These tests produce and execute native ELF code. Other hosts run the portable parser fixtures.
if sys.platform.startswith("linux") and platform.machine() in _ABIS:

    @unittest.skipUnless(all(shutil.which(tool) for tool in _TOOLS), "GNU ELF toolchain")
    class NativeDiagnosticsIntegrationTests(unittest.TestCase):
        def test_stripped_cpp_crash_and_recorded_performance_via_cli(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                shared, companion = build_library(root)
                abi = _ABIS[platform.machine()]
                build_id = re.search(r"Build ID: ([a-f0-9]+)", command("readelf", "-n", shared))[1]
                self.assertIn(build_id, command("readelf", "-n", companion))
                self.assertNotIn(".debug_line", command("readelf", "-SW", shared))
                self.assertIn(".debug_line", command("readelf", "-SW", companion))
                observations, trace, durations = capture(shared)
                self.assertEqual(len(observations), 2)
                self.assertEqual({row[2] for row in observations.values()}, {63 + 7, 63 * 3})
                member = f"lib/{abi}/{shared.name}"
                apk = write_apk(root / "base.apk", [(member, shared.read_bytes())])
                cli = [sys.executable, "-m", "android_apk_mcp.cli", "--library", root / "library"]
                release_id = json.loads(command(*cli, "import", apk))["id"]
                crash = root / "tombstone.txt"
                records = [f"ABI: '{abi}'", "backtrace:"]
                expected = {}
                for i, (name, (pc, symbol_address, _)) in enumerate(observations.items()):
                    function, location = command(
                        "addr2line", "-f", "-e", companion, hex(pc)
                    ).splitlines()
                    self.assertEqual(function, name)
                    filename, lineno = location.rsplit(":", 1)
                    self.assertGreater(int(lineno), 0)
                    self.assertGreater(pc, symbol_address)
                    expected[name] = (pc - symbol_address, Path(filename).name, int(lineno))
                    records.append(
                        f"    #{i:02d} pc {pc:016x}  /data/app/org.example/base.apk!{member} (BuildId: {build_id})"
                    )
                crash.write_text("\n".join(records) + "\n", encoding="utf-8")
                stripped = json.loads(command(*cli, "native-backtrace", release_id, crash))
                self.assertEqual(stripped["resolved_frames"], 2, stripped)
                self.assertFalse(any("source" in frame for frame in stripped["frames"]))
                report = json.loads(
                    command(*cli, "native-backtrace", release_id, crash, "--debug-file", companion)
                )
                self.assertEqual(report["resolved_frames"], 2, report)
                for frame in report["frames"]:
                    offset, file, line = expected[frame["symbol"]]
                    self.assertEqual((frame["member"], frame["symbol_offset"]), (member, offset))
                    self.assertEqual(frame["build_id"], build_id)
                    self.assertEqual(
                        (frame["source"]["file"], frame["source"]["line"]), (file, line)
                    )

                path = root / "native-trace.json"
                path.write_text(json.dumps(trace), encoding="utf-8")
                timing = json.loads(command(*cli, "performance-trace", path))
                self.assertEqual(timing["completed_spans"], 4)
                self.assertEqual({row["name"] for row in timing["hotspots"]}, set(durations))
                for row in timing["hotspots"]:
                    self.assertEqual(row["count"], 2)
                    self.assertGreater(row["inclusive_us"], 0)
                    self.assertEqual(
                        (row["inclusive_us"], row["exclusive_us"]), (durations[row["name"]],) * 2
                    )
