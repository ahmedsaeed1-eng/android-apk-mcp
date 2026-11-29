import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_native_code import arm64_elf

from android_apk_mcp import native_backtrace as backtrace

BUILD = "90123456789abcde"


def library_bytes(*, size=32, alias=None, machine=183):
    data = bytearray(arm64_elf(machine=machine))
    section = struct.Struct("<IIQQQQIIQQ")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shnum = struct.unpack_from("<H", data, 60)[0]
    at = shoff + shnum * section.size
    assert at == len(data)
    ident = bytes.fromhex(BUILD)
    note = struct.pack("<III", 4, len(ident), 3) + b"GNU\0" + ident
    data.extend(section.pack(0, 7, 0, 0, at + section.size, len(note), 0, 0, 4, 0))
    data.extend(note)
    struct.pack_into("<H", data, 60, shnum + 1)
    struct.pack_into("<Q", data, 192 + 24 + 16, size)
    if alias:
        names = b"\0sample\0" + alias.encode() + b"\0"
        strings_at = len(data)
        data.extend(names)
        symbols_at = len(data)
        data.extend(data[192 : 192 + 48])
        data.extend(struct.pack("<IBBHQQ", 8, 0x12, 0, 1, 0x1080, size))
        struct.pack_into("<QQ", data, shoff + 2 * section.size + 24, symbols_at, 72)
        struct.pack_into("<QQ", data, shoff + 3 * section.size + 24, strings_at, len(names))
    return data


class NativeBacktraceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "libowned.so"
        self.path.write_bytes(library_bytes())
        self.member = "lib/arm64-v8a/libowned.so"
        self.libs = [("", self.member, self.path)]

    def frame(self, pc="1084", path="/app/data/private/lib/arm64/libowned.so", build=BUILD):
        return f"#00 pc {pc} {path} (untrusted_thread_symbol+9)" + (
            f" (BuildId: {build})" if build else ""
        )

    def rows(self, text, libs=None):
        return backtrace.correlate_native_backtrace(text, self.libs if libs is None else libs)[
            "frames"
        ]

    def test_exact_relative_pc_build_id_provenance_and_privacy(self):
        text = "\n".join(
            (
                "untrusted package token private-123",
                "ABI: 'arm64'",
                self.frame(),
                self.frame("109f"),
                self.frame("10a0"),
            )
        )
        result = backtrace.correlate_native_backtrace(text, self.libs)
        self.assertEqual(result["resolved_frames"], 2)
        a, b, c = result["frames"]
        self.assertEqual(
            (a["library_match"], a["abi"], a["member"], a["symbol"], a["symbol_offset"]),
            ("exact", "arm64-v8a", self.member, "sample", 4),
        )
        self.assertEqual(b["symbol_offset"], 31)
        self.assertEqual(c["status"], "pc_outside_executable_segment")
        encoded = json.dumps(result)
        for private in ("private-123", "untrusted_thread", "/app/data", str(self.path.parent)):
            self.assertNotIn(private, encoded)

    def test_unmatched_and_invalid_build_ids_never_receive_symbol_names(self):
        text = "\n".join(
            [
                self.frame(build=None),
                self.frame(build="0011"),
                self.frame(build="wrong"),
                self.frame(build="abc"),
                self.frame() + " (BuildId: ff)",
            ]
        )
        rows = self.rows(text)
        self.assertEqual(
            [r["status"] for r in rows],
            [
                "missing_build_id",
                "build_id_mismatch",
                "invalid_build_id",
                "invalid_build_id",
                "invalid_build_id",
            ],
        )
        self.assertFalse(any("symbol" in r for r in rows))
        self.path.write_bytes(arm64_elf())
        self.assertEqual(self.rows(self.frame())[0]["status"], "library_build_id_absent")

    def test_duplicates_splits_apk_shorthand_and_header_abi_conflict(self):
        libs = self.libs + [("feature", self.member, self.path)]
        self.assertEqual(self.rows(self.frame(), libs)[0]["status"], "ambiguous_library")
        for path in (
            "/app/base.apk!lib/arm64-v8a/libowned.so",
            "/app/base.apk!libowned.so",
            "/app/base.apk!/libowned.so",
        ):
            f = self.rows("ABI: 'arm64'\n" + self.frame(path=path), libs)[0]
            self.assertEqual((f["status"], f["split"]), ("resolved", None))
        f = self.rows(self.frame(path="/app/split_feature.apk!/lib/arm64-v8a/libowned.so"), libs)[0]
        self.assertEqual(f["split"], "feature")
        self.assertEqual(self.rows("ABI: 'x86_64'\n" + self.frame())[0]["status"], "abi_conflict")
        self.path.write_bytes(library_bytes(machine=62))
        self.assertEqual(self.rows(self.frame())[0]["status"], "library_abi_mismatch")

    def test_aliases_zero_sizes_invalid_and_partial_scans(self):
        self.path.write_bytes(library_bytes(alias="another"))
        self.assertEqual(self.rows(self.frame())[0]["status"], "ambiguous_symbol")
        self.path.write_bytes(library_bytes(alias="sample"))
        self.assertEqual(self.rows(self.frame())[0]["status"], "resolved")
        self.path.write_bytes(library_bytes(size=0))
        self.assertEqual(self.rows(self.frame("1080"))[0]["status"], "zero_sized_symbol")
        self.assertEqual(self.rows(self.frame("1084"))[0]["status"], "no_symbol_at_pc")
        self.path.write_bytes(library_bytes(size=2048))
        self.assertEqual(self.rows(self.frame())[0]["status"], "unverified_symbol_range")
        self.path.write_bytes(library_bytes())
        libs = self.libs + [("feature", self.member, self.path.parent / "not-available")]
        self.assertEqual(
            self.rows(self.frame(), libs)[0]["status"], "unverified_library_candidates"
        )
        with patch.object(backtrace, "TIME_LIMIT", 0):
            self.assertEqual(self.rows(self.frame())[0]["status"], "analysis_limit")

    def test_separate_debug_file_receives_only_verified_executable_pcs(self):
        text = "\n".join((self.frame(), self.frame("10a0"), self.frame(build="deadbeef")))
        location = {"file": "trace.cpp", "line": 11}

        def lookup(files, requests):
            self.assertEqual(files, [self.path])
            self.assertEqual(requests, {("arm64-v8a", BUILD): {0x1084}})
            return {"files": [], "matches": {("arm64-v8a", BUILD, 0x1084): location}}

        with patch(
            "android_apk_mcp.native_debug_lines.symbolicate_debug_files", side_effect=lookup
        ):
            report = backtrace.correlate_native_backtrace(text, self.libs, debug_files=[self.path])
        self.assertEqual(report["source_frames"], 1)
        self.assertEqual(report["frames"][0]["source"], location)
        self.assertNotIn("source", report["frames"][1])
        self.assertNotIn("source", report["frames"][2])

    def test_parser_and_work_bounds(self):
        text = "\n".join(
            (self.frame(), self.frame(path="libnext.so"), self.frame(path="libomitted.so"))
        )
        with patch.object(backtrace, "MAX_FRAMES", 2):
            self.assertEqual(backtrace.referenced_libraries(text), {"libowned.so", "libnext.so"})
            result = backtrace.correlate_native_backtrace(text, [])
            self.assertEqual(result["parsed_frames"], 2)
            self.assertTrue(result["truncated"])
        with patch.object(backtrace, "MAX_LIBRARIES", 0):
            result = backtrace.correlate_native_backtrace(self.frame(), self.libs)
            self.assertEqual(result["status_counts"], {"library_limit": 1})
            self.assertTrue(result["truncated"])
