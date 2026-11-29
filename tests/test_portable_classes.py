import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_classes import write_classes
from android_apk_mcp.project_decompile import build_inventory


class PortableClassesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.inventory = self.root / "decoded"
        self.inventory.mkdir()
        self.deadline = time.monotonic() + 30

    def mappings(self):
        return [
            json.loads(line)
            for line in (self.root / "classes.ndjson").read_text(encoding="utf-8").splitlines()
        ]

    def test_package_listings_copy_bodies_and_keep_duplicate_classes_distinct(self):
        base = write_apk(self.root / "base.apk", [("classes.dex", invoking_fixture())])
        feature = write_apk(
            self.root / "feature.apk", [("classes2.dex", invoking_fixture())], split="feature"
        )
        store = ApkLibrary(self.root / "library")
        release = store._load(store.import_release([base, feature])["id"])
        build_inventory(store, release, self.inventory, self.deadline)
        report = write_classes(self.root, self.inventory, self.deadline)
        self.assertEqual(report["class_listings"], 2)
        self.assertEqual(report["truncated_class_listings"], 0)
        first, second = self.mappings()
        self.assertEqual(first["descriptor"], second["descriptor"])
        self.assertNotEqual(first["path"], second["path"])
        self.assertIn("classes/base/classes.dex/demo/Fixture", first["path"])
        for row in (first, second):
            contents = (self.root / row["path"]).read_text(encoding="utf-8")
            self.assertIn("class Ldemo/Fixture;", contents)
            self.assertIn("method Ldemo/Fixture;->run()V", contents)
            self.assertIn("0x9 public static", contents)
            self.assertIn("0002  invoke-static", contents)
            self.assertIn("Ldemo/Fixture;->alsoReferenceOnly()V", contents)
            self.assertIn("[no_body] native_method", contents)

    def test_unportable_identifiers_and_size_limit_have_stable_local_paths(self):
        origin = {"split": "../../device", "member": "classes.dex"}
        owner = "L../CON/<tag>;"
        rows = [
            {**origin, "kind": "class", "identifier": owner},
            {
                **origin,
                "kind": "field",
                "identifier": owner + "->foo:I",
            },
            {
                **origin,
                "kind": "method",
                "identifier": owner + "->" + "a" * 500 + "()V",
                "status": "skipped_by_limit",
                "reason": "project_ir_budget",
            },
        ]
        with patch("android_apk_mcp.portable_classes.iter_project_items", return_value=rows):
            with patch("android_apk_mcp.portable_classes.MAX_CLASS_BYTES", 256):
                counts = write_classes(self.root, self.inventory, self.deadline)
        self.assertEqual(counts["truncated_class_listings"], 1)
        row = self.mappings()[0]
        path = self.root / row["path"]
        self.assertTrue(path.resolve().is_relative_to(self.root / "classes"))
        self.assertLessEqual(path.stat().st_size, 256)
        text = path.read_text(encoding="utf-8")
        self.assertIn("field " + owner + "->foo:I", text)
        self.assertIn("truncated", text)
        index = (self.root / "classes-0001.html").read_text(encoding="utf-8")
        self.assertIn("&lt;tag&gt;", index)
        self.assertNotIn("<tag>", index)

    def test_class_count_omission_identifies_descriptor_and_origin(self):
        row = {
            "split": "feature",
            "member": "classes.dex",
            "kind": "class",
            "identifier": "Ldemo/Missing;",
        }
        with (
            patch("android_apk_mcp.portable_classes.iter_project_items", return_value=[row]),
            patch("android_apk_mcp.portable_classes.MAX_CLASS_FILES", 0),
        ):
            report = write_classes(self.root, self.inventory, self.deadline)
        self.assertEqual(report["omitted_class_listings"], 1)
        omission = json.loads((self.root / "classes-omissions.ndjson").read_text())
        self.assertEqual(
            omission,
            {
                "descriptor": "Ldemo/Missing;",
                "split": "feature",
                "member": "classes.dex",
                "reason": "class_count_limit",
            },
        )

    def test_individual_ir_fallback_exception_and_unavailable_body_remain_visible(self):
        origin = {"split": None, "member": "classes.dex"}
        owner = "Ltest/Main;"
        rows = [
            {**origin, "kind": "class", "identifier": owner},
            {**origin, "kind": "method", "identifier": owner + "->inspect()V", "path": "ir.json"},
            {
                **origin,
                "kind": "method",
                "identifier": owner + "->other()V",
                "status": "failed",
                "reason": "invalid_definition",
            },
        ]
        ir = {
            "status": "partial",
            "limitations": ["Unlifted instruction"],
            "exception_table_status": "complete",
            "exception_regions": [{"start": 1, "end": 4, "handler_offset": 1}],
            "exception_handlers": [{"offset": 1, "catches": [{"type": None, "target": 8}]}],
            "blocks": [
                {
                    "label": "L0001",
                    "instructions": [{"offset": 1, "kind": "bytecode", "text": "op 00ff"}],
                    "exception_handler_offset": 1,
                }
            ],
        }
        (self.inventory / "ir.json").write_text(json.dumps({"ir": ir}), encoding="utf-8")
        with patch("android_apk_mcp.portable_classes.iter_project_items", return_value=rows):
            write_classes(self.root, self.inventory, self.deadline)
        text = (self.root / self.mappings()[0]["path"]).read_text(encoding="utf-8")
        for fragment in (
            "[partial]",
            "try [0001, 0004)",
            "catch * -> 0008",
            "exception handler@1",
            "[bytecode] op 00ff",
            "[failed] invalid_definition",
        ):
            self.assertIn(fragment, text)
