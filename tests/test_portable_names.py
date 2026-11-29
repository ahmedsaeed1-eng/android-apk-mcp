import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_portable_search import SearchDocument
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_browser import write_browser
from android_apk_mcp.portable_classes import write_classes
from android_apk_mcp.portable_extract import extract_members
from android_apk_mcp.portable_names import write_names
from android_apk_mcp.portable_sources import write_sources
from android_apk_mcp.project_decompile import build_inventory


class PortableNamesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name).resolve()
        self.root = folder / "export"
        self.inventory = self.root / "decoded"
        self.inventory.mkdir(parents=True)
        self.deadline = time.monotonic() + 30
        self.mapping = folder / "private.map"
        self.mapping.write_text(
            "org.original.Screen -> demo.Fixture:\n"
            "    void display() -> run\n"
            "    void nativeFunction() -> alsoReferenceOnly\n",
            encoding="utf-8",
        )
        dex = invoking_fixture()
        base = write_apk(folder / "base.apk", [("classes.dex", dex)])
        split = write_apk(folder / "split.apk", [("classes.dex", dex)], split="feature")
        library = ApkLibrary(folder / "library")
        release = library._load(library.import_release([base, split])["id"])
        self.extraction = extract_members(library, release, self.root, self.deadline)
        build_inventory(library, release, self.inventory, self.deadline)
        write_sources(self.root, self.inventory, self.deadline)
        write_classes(self.root, self.inventory, self.deadline)

    def build(self):
        return write_names(self.root, self.inventory, self.mapping, self.deadline)

    def records(self):
        return [
            json.loads(line)
            for line in (self.root / "names.ndjson").read_text(encoding="utf-8").splitlines()
        ]

    def test_exact_identities_paths_search_and_user_supplied_provenance(self):
        report = self.build()
        self.assertEqual(report["indexed_definitions"], 6)
        self.assertEqual(report["status_counts"], {"mapped": 6})
        evidence = report["provenance"]
        self.assertEqual(evidence["build_association"], "user_supplied_unverified")
        self.assertEqual(evidence["sha256"], hashlib.sha256(self.mapping.read_bytes()).hexdigest())
        rows = [r for r in self.records() if r["identifier"].endswith("->run()V")]
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["split"] for r in rows}, {None, "feature"})
        self.assertEqual(
            {r["original_identifier"] for r in rows}, {"Lorg/original/Screen;->display()V"}
        )
        self.assertEqual(len({r["artifacts"]["pseudocode"] for r in rows}), 2)
        for r in rows:
            self.assertTrue(
                {"Class listing", "Method IR", "pseudocode", "ssa"} <= r["artifacts"].keys()
            )
            for path in r["artifacts"].values():
                self.assertTrue((self.root / path).is_file())
        optional_pages = ("audit.html", "debug-names.html", "symbols.html", "packaged-sources.html")
        for filename in optional_pages:
            (self.root / filename).touch()
        write_browser(self.root, "demo", self.extraction, self.inventory, self.deadline)
        homepage = (self.root / "index.html").read_text(encoding="utf-8")
        for filename in (*optional_pages, "names.html"):
            self.assertIn(f'href="{filename}"', homepage)
        records = json.loads(
            SearchDocument((self.root / "search.html").read_text(encoding="utf-8")).data
        )
        results = [r for r in records if "display()V" in r[0]]
        self.assertEqual(len(results), 2)
        for name, _, _, section, page, article in results:
            self.assertIn("->run()V", name)
            contents = (self.root / f"browser/section-{section}-{page}.html").read_text(
                encoding="utf-8"
            )
            self.assertIn(f'id="row-{article}"', contents)
            self.assertIn("Supplied map:", contents)
            self.assertIn("Class listing</a>", contents)
            self.assertIn("pseudocode</a>", contents)
        self.assertNotIn(str(self.mapping), json.dumps(report))

    def test_no_matching_names_claimed_and_omission_preserves_browsing(self):
        self.mapping.write_text("example.Unrelated -> a.b:\n", encoding="utf-8")
        with patch("android_apk_mcp.portable_names.MAX_REPORT_BYTES", 1):
            report = self.build()
        self.assertEqual(report["status_counts"], {"unmapped": 6})
        self.assertEqual(report["omitted_output_rows"], 6)
        self.assertEqual(self.records(), [])
        write_browser(self.root, "demo", self.extraction, self.inventory, self.deadline)
        self.assertNotIn("Unrelated", (self.root / "search.html").read_text(encoding="utf-8"))

    def test_large_profile_expands_the_names_output_budget(self):
        with patch("android_apk_mcp.portable_names.MAX_REPORT_BYTES", 256):
            report = write_names(
                self.root, self.inventory, self.mapping, self.deadline, profile="large"
            )
        self.assertEqual(report["output_budget_bytes"], 2048)
        self.assertGreater(report["written_output_rows"], 0)
        self.assertGreater(report["omitted_output_rows"], 0)
        self.assertEqual(report["written_output_rows"], len(self.records()))
        write_browser(self.root, "demo", self.extraction, self.inventory, self.deadline)
