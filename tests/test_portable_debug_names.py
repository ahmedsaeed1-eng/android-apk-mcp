"""Exercise DEX metadata with a real file assembled by smali 2.5.2 (API 28)."""

import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.portable_debug_names import write_debug_names

# sample.Reader declares .source "Reader.kt". measure(JI)I has six registers,
# .param p1, "clock" and .param p3, "count". After const/4 v0, 1, it starts
# .local v0, "total":I, ends it after one nop, emits .source "Included.kt"
# after another nop, restarts v0, ends it after one more nop, then returns p3.
# Its static sibling noName(DI)V has four registers, .param p2, "count",
# .line 10 and return-void. The assembler is unnecessary to run the tests.
NAMES_DEX = base64.b64decode(
    b"""
ZGV4CjAzOQBOSHBXaUkb7KghZunJ9XCy+wJ8EKeGy+OYAgAAcAAAAHhWNBIAAAAAAAAAAPgBAAAPAAAAcAAAAAYA
AACsAAAAAgAAAMQAAAAAAAAAAAAAAAIAAADcAAAAAQAAAOwAAACMAQAADAEAAAwBAAAPAQAAEgEAABcBAAAkAQAA
JwEAADsBAABMAQAAVwEAAFoBAABfAQAAZgEAAG0BAAB2AQAAfgEAAAAAAAABAAAABAAAAAUAAAAGAAAACAAAAAIA
AAABAAAAiAEAAAkAAAAFAAAAkAEAAAQAAAAMAAAABAABAA0AAAAEAAAAAQAAAAMAAAAAAAAABwAAAAAAAADqAQAA
AAAAAAFEAAFJAANJSkkAC0luY2x1ZGVkLmt0AAFKABJMamF2YS9sYW5nL09iamVjdDsAD0xzYW1wbGUvUmVhZGVy
OwAJUmVhZGVyLmt0AAFWAANWREkABWNsb2NrAAVjb3VudAAHbWVhc3VyZQAGbm9OYW1lAAV0b3RhbAAAAAACAAAA
AgABAAIAAAAAAAEAAAAAAAoCAAwOAAACCwwBAQMADwIBAQUAAQEJBAYAAQEFAAAABAADAAAAAACcAQAAAQAAAA4A
AAAGAAQAAAAAAKIBAAAFAAAAEhAAAAAAAAAPBQAAAQEBCbwDAAHQAwAADQAAAAAAAAABAAAAAAAAAAEAAAAPAAAA
cAAAAAIAAAAGAAAArAAAAAMAAAACAAAAxAAAAAUAAAACAAAA3AAAAAYAAAABAAAA7AAAAAIgAAAPAAAADAEAAAEQ
AAACAAAAiAEAAAMQAAABAAAAmAEAAAMgAAACAAAAnAEAAAEgAAACAAAAvAEAAAAgAAABAAAA6gEAAAAQAAABAAAA
+AEAAA==
"""
)


class PortableDebugNameTests(unittest.TestCase):
    def report(self, data=NAMES_DEX):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "classes.dex").write_bytes(data)
        member = {
            "split": "feature",
            "member": "classes.dex",
            "path": "classes.dex",
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        summary = write_debug_names(
            root, {"files": [member]}, time.monotonic() + 5, profile="large"
        )
        rows = [json.loads(line) for line in (root / "debug-names.ndjson").read_text().splitlines()]
        return root, summary, rows

    def test_records_wide_parameters_receiver_offset_and_restarted_local(self):
        root, summary, rows = self.report()
        self.assertEqual(summary["methods_written"], 2)
        self.assertEqual(summary["named_parameters"], 3)
        self.assertEqual(summary["named_ranges"], 5)
        self.assertEqual(summary["invalid_methods"], 0)
        measure = next(row for row in rows if "->measure" in row["method"])
        self.assertEqual(measure["class_source_file"], "Reader.kt")
        self.assertEqual(measure["source_file_changes"], [{"at": 3, "file": "Included.kt"}])
        self.assertEqual(
            [(p["name"], p["type"], p["register"]) for p in measure["parameters"]],
            [("clock", "J", 3), ("count", "I", 5)],
        )
        self.assertEqual(
            [
                (s["register"], s["start"], s["end"])
                for s in measure["scopes"]
                if s["name"] == "total"
            ],
            [(0, 1, 2), (0, 3, 4)],
        )
        self.assertEqual(measure["split"], "feature")
        self.assertEqual(measure["dex_sha256"], hashlib.sha256(NAMES_DEX).hexdigest())
        static = next(row for row in rows if "->noName" in row["method"])
        self.assertEqual(
            [(p["name"], p["register"]) for p in static["parameters"]], [(None, 1), ("count", 3)]
        )
        page = (root / "debug-names.html").read_text(encoding="utf-8")
        self.assertIn('href="debug-names-0001.html"', page)
        detail = (root / "debug-names-0001.html").read_text(encoding="utf-8")
        self.assertIn("v3 · clock", detail)

    def test_shared_line_positions_can_extend_beyond_a_short_body(self):
        data = bytearray(NAMES_DEX)
        # Static noName has one instruction. A special opcode can encode a
        # later line position for another body reusing this debug stream.
        start = data.index(bytes.fromhex("0a 02 00 0c 0e 00"))
        data[start + 4] = 0x2D
        _, summary, rows = self.report(bytes(data))
        self.assertEqual(summary["invalid_methods"], 0)
        row = next(row for row in rows if "->noName" in row["method"])
        self.assertEqual(row["scopes"][0]["end"], 1)

    def test_bad_restart_and_output_budget_are_accounted(self):
        # Replace this file's DBG_START_LOCAL v0 with DBG_RESTART_LOCAL v0.
        data = bytearray(NAMES_DEX)
        start = data.index(bytes.fromhex("03 00 0f 02 01 01 05 00"))
        data[start] = 6
        _, summary, rows = self.report(bytes(data))
        self.assertEqual(summary["diagnostics"], {"restart_without_ended_local": 1})
        self.assertEqual(len(rows), 1)
        self.assertIn("->noName", rows[0]["method"])
        with patch("android_apk_mcp.portable_debug_names.OUTPUT_BYTES", 1):
            _, limited, rows = self.report()
        self.assertEqual(limited["omitted_methods"], 2)
        self.assertEqual(rows, [])
