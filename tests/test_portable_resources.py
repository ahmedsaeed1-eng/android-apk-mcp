import json
import struct
import tempfile
import unittest
from pathlib import Path

from test_arsc_reader import (
    PRIVATE_VALUE,
    configuration,
    resource_entry,
    resource_table,
    type_chunk,
)
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_project import export_project


class PortableResourcesTests(unittest.TestCase):
    def test_preserves_both_configurations_with_same_id_and_value(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            library = ApkLibrary(directory / "library")
            table = resource_table(
                *[
                    type_chunk(0, cfg, struct.pack("<I", 0), resource_entry(0))
                    for cfg in (configuration(), configuration(b"ar", b"IQ"))
                ]
            )
            apk = write_apk(directory / "app.apk", [("resources.arsc", table)])
            release = library.import_release([apk])
            project = export_project(library, release["id"])
            root = Path(project["directory"])
            self.assertEqual(project["resources"]["value_status_counts"], {"decoded": 2})
            variants = (root / "resource-values.ndjson").read_text(encoding="utf-8").splitlines()
            values = [json.loads(line) for line in variants]
            self.assertEqual({row["value"]["text"] for row in values}, {PRIVATE_VALUE})
            self.assertEqual({row["resource_id"] for row in values}, {"0x7f040000"})
            self.assertEqual(len({row["configuration"] for row in values}), 2)
            page = (root / "resource-values/variants-0001.html").read_text(encoding="utf-8")
            self.assertIn("language=ar", page)
            self.assertIn(PRIVATE_VALUE, page)

    def test_unreadable_table_reported_without_losing_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            library = ApkLibrary(directory / "library")
            apk = write_apk(directory / "app.apk", [("resources.arsc", b"unknown format")])
            report = export_project(library, library.import_release([apk])["id"])
            self.assertEqual(report["resources"]["incomplete_tables"], 1)
            self.assertEqual(report["resources"]["value_status_counts"], {})
            original = Path(report["directory"]) / "raw/base/resources.arsc"
            self.assertEqual(original.read_bytes(), b"unknown format")
