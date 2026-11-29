"""Exercise local-variable and source-file directives through portable APK export."""

import base64
import hashlib
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from test_portable_debug_names import NAMES_DEX
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_project import export_project

# smali 2.5.2, API 28. Edges.run() contains all five local/source debug opcodes.
# The complete expected body below doubles as the source for the fixture.
EDGES_DEX = base64.b64decode(
    b"""
ZGV4CjAzOQASTYN5gAeZ9sO/b0XJStGdZb6sTGowULNIAgAAcAAAAHhWNBIAAAAAAAAAALQBAAAKAAAAcAAAAAUAAACYAA
AAAQAAAKwAAAAAAAAAAAAAAAEAAAC4AAAAAQAAAMAAAABoAQAA4AAAAOAAAADtAAAA8AAAAAQBAAAWAQAAPAEAAEwBAABP
AQAAVgEAAFsBAAABAAAAAgAAAAMAAAAFAAAABgAAAAYAAAAEAAAAAAAAAAMAAAAIAAAAAwAAAAEAAAABAAAAAAAAAP////
8AAAAAqgEAAAAAAAALR2VuIkZpbGUua3QAAUkAEkxqYXZhL2xhbmcvT2JqZWN0OwAQTGphdmEvdXRpbC9MaXN0OwAkTGph
dmEvdXRpbC9MaXN0PExqYXZhL2xhbmcvU3RyaW5nOz47AA5Mc2FtcGxlL0VkZ2VzOwABVgAFbmFtZWQAA3J1bgAGdmFsIn
VlAAAAAAAAEQAHCQEOBAAKAwUDAQABAwIAAAEBBQEFAAkABgABAQMBCAAIAQEFAAAAAAADAAAAAAAAAGgBAAADAAAAAAAA
AA4AAAABAAAJlAMAAAwAAAAAAAAAAQAAAAAAAAABAAAACgAAAHAAAAACAAAABQAAAJgAAAADAAAAAQAAAKwAAAAFAAAAAQ
AAALgAAAAGAAAAAQAAAMAAAAACIAAACgAAAOAAAAADEAAAAQAAAGQBAAADIAAAAQAAAGgBAAABIAAAAQAAAJQBAAAAIAAA
AQAAAKoBAAAAEAAAAQAAALQBAAA=
"""
)


def changed_fixture(original, replacements):
    data = bytearray(original)
    for old_hex, new_hex in replacements:
        old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
        assert len(old) == len(new) and data.count(old) == 1
        at = data.index(old)
        data[at : at + len(old)] = new
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return bytes(data)


class SmaliDebugLocalTests(unittest.TestCase):
    def export(self, *dex_files):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        library = ApkLibrary(root / "library")
        members = [
            ("classes.dex" if i == 1 else f"classes{i}.dex", data)
            for i, data in enumerate(dex_files, 1)
        ]
        apk = write_apk(root / "test.apk", members)
        result = export_project(library, library.import_release([apk])["id"])
        project = Path(result["directory"])
        rows = [
            json.loads(line) for line in (project / "smali.ndjson").read_text("utf-8").splitlines()
        ]
        return project, result["smali"], rows

    def test_complete_debug_programs_emit_both_classes_and_preserve_event_order(self):
        root, summary, rows = self.export(NAMES_DEX, EDGES_DEX)
        self.assertEqual(summary["smali_generated_classes"], 2)
        self.assertEqual(summary["smali_skipped_classes"], 0)
        self.assertEqual(summary["smali_partial_debug_classes"], 0)
        self.assertTrue(all(row["debug_metadata"] == "preserved" for row in rows))
        listings = {row["descriptor"]: (root / row["path"]).read_text("utf-8") for row in rows}
        reader = listings["Lsample/Reader;"]
        self.assertIn('.param p1, "clock"', reader)
        self.assertIn('.param p3, "count"', reader)
        self.assertIn('.source "Included.kt"\n    .restart local v0\n    nop', reader)
        edges = listings["Lsample/Edges;"].split(".registers 3\n", 1)[1].split(".end method", 1)[0]
        self.assertEqual(
            [line.strip() for line in edges.splitlines() if line.strip()],
            [
                ".prologue",
                r'.source "Gen\"File.kt"',
                ".line 17",
                r'.local v0, "val\"ue":Ljava/util/List;, "Ljava/util/List<Ljava/lang/String;>;"',
                ".local v1, null:I",
                ".local v2",
                "nop",
                ".end local v1",
                ".end local v0",
                ".source",
                ".restart local v0",
                "nop",
                '.local v1, "named":V',
                ".epilogue",
                "return-void",
                ".end local v0",
            ],
        )

    def test_shared_non_boundary_local_is_never_moved_onto_another_instruction(self):
        # Replace const/4 + nop by one const/16. The original start at PC 1
        # is now inside it. The last end is also moved past this body to PC 7.
        dex = changed_fixture(
            NAMES_DEX,
            [
                ("12 10 00 00 00 00 00 00 0f 05", "13 00 01 00 00 00 00 00 0f 05"),
                ("09 04 06 00 01 01 05 00 00", "09 04 06 00 01 04 05 00 00"),
            ],
        )
        root, summary, [row] = self.export(dex)
        self.assertEqual(summary["smali_generated_classes"], 1)
        self.assertEqual(summary["smali_partial_debug_classes"], 1)
        self.assertEqual(row["debug_positions"], "preserved")
        self.assertEqual(row["debug_metadata"], "partial")
        self.assertEqual(row["interior_debug_events"], 1)
        self.assertEqual(row["trailing_debug_events"], 1)
        self.assertEqual(row["dependent_debug_events"], 2)
        body = (root / row["path"]).read_text("utf-8")
        self.assertIn('# DEX debug local v0, "total":I at code-unit offset 0x1', body)
        self.assertIn("# DEX debug end local v0 at code-unit offset 0x7", body)
        self.assertIn("const/16 v0, 1", body)
        self.assertIn('.source "Included.kt"', body)
        directives = [line.strip() for line in body.splitlines() if line.strip().startswith(".")]
        self.assertFalse(any("local v0" in line for line in directives))

    def test_invalid_local_program_retains_the_class_and_records_partial_debug(self):
        # A restart at PC 1 on v0 before it has any previous local.
        dex = changed_fixture(NAMES_DEX, [("03 00 0f 02 01 01", "06 00 0f 02 01 01")])
        root, summary, [row] = self.export(dex)
        self.assertEqual(summary["smali_generated_classes"], 1)
        self.assertEqual(summary["smali_partial_debug_classes"], 1)
        self.assertEqual(row["debug_positions"], "partial")
        self.assertEqual(row["debug_stream_errors"], {"restart_without_ended_local": 1})
        body = (root / row["path"]).read_text("utf-8")
        self.assertIn(".method public measure(JI)I", body)
        self.assertIn('.param p1, "clock"', body)
        self.assertIn('.param p3, "count"', body)
        self.assertIn("const/4 v0, 1", body)
        self.assertIn(".line 10", body)
