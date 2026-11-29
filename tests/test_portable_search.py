import base64
import hashlib
import json
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.portable_browser import _ir_view, write_browser
from android_apk_mcp.portable_search import SearchIndex
from android_apk_mcp.project_decompile import _Project


class SearchDocument(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.ids = set()
        self.data = ""
        self.script = ""
        self.policy = ""
        self.capture = ""
        self.tags = []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append(tag)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if attrs.get("id") == "search-data":
            self.capture = "data"
        elif tag == "script":
            self.capture = "script"
        if attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]

    def handle_endtag(self, tag):
        if tag in {"template", "script"}:
            self.capture = ""

    def handle_data(self, data):
        if self.capture == "data":
            self.data += data
        elif self.capture == "script":
            self.script += data


class PortableSearchTests(unittest.TestCase):
    def test_index_identifies_each_article_after_pagination_and_name_escaping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            inventory = root / "decoded"
            inventory.mkdir()
            deadline = time.monotonic() + 10
            project = _Project(inventory, "1" * 64, deadline)
            labels = [
                ("method", "LCounter;->update()V"),
                ("field", "LCounter;->value:I"),
                ("class", "Lمرحبا;"),
                ("resource_entry", "demo:string/Hello&World"),
                ("component", "activity:Demo"),
            ]
            odd_name = "assets/</template><unexpected> & x"
            (root / "raw-file").write_bytes(b"x")
            with project.index:
                for kind, identifier in labels:
                    project.row(
                        {
                            "split": "feature",
                            "member": "classes.dex",
                            "kind": kind,
                            "identifier": identifier,
                            "status": "inventory_only",
                        }
                    )
                project.row(
                    {"split": None, "member": odd_name, "kind": "asset", "status": "inventoried"}
                )
                project.index.write(b"]}\n")
            (inventory / "coverage.json").write_text("{}", encoding="utf-8")
            files = [{"split": None, "member": odd_name, "path": "raw-file", "bytes": 1}]
            with patch("android_apk_mcp.portable_browser.PAGE_ROWS", 1):
                write_browser(root, "example", {"files": files}, inventory, deadline)
            doc = SearchDocument((root / "search.html").read_text(encoding="utf-8"))
            self.assertNotIn("unexpected", doc.tags)
            records = json.loads(doc.data)
            self.assertEqual([record[0] for record in records], [v for _, v in labels] + [odd_name])
            for name, kind, origin, section, page, article in records:
                target = root / "browser" / f"section-{section}-{page}.html"
                target_doc = SearchDocument(target.read_text(encoding="utf-8"))
                self.assertIn(f"row-{article}", target_doc.ids)
                self.assertNotIn("script-src", target_doc.policy)
            digest = base64.b64encode(hashlib.sha256(doc.script.encode()).digest()).decode("ascii")
            self.assertIn(f"script-src 'sha256-{digest}'", doc.policy)

    def test_byte_and_record_caps_report_exact_omissions(self):
        with (
            patch("android_apk_mcp.portable_search.MAX_SEARCH_BYTES", 80),
            patch("android_apk_mcp.portable_search.MAX_SEARCH_ROWS", 1),
        ):
            index = SearchIndex()
            index.add("x" * 100, "asset", "base", (0, 1, 1))
            index.add("ok", "asset", "base", (0, 1, 2))
            index.add("second", "asset", "base", (0, 1, 3))
        body = index.body()
        self.assertIn("2 items omitted", body)
        self.assertEqual(json.loads(SearchDocument(body).data), [["ok", "asset", "base", 0, 1, 2]])

    def test_exception_table_renders_order_and_half_open_ranges(self):
        ir = {
            "status": "complete",
            "blocks": [{"label": "L00", "instructions": [], "exception_handler_offset": 3}],
            "exception_table_status": "complete",
            "exception_regions": [{"start": 0, "end": 2, "handler_offset": 3}],
            "exception_handlers": [
                {
                    "offset": 3,
                    "catches": [{"type": "Ldemo/E;", "target": 5}, {"type": None, "target": 8}],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ir.json"
            path.write_text(json.dumps({"ir": ir}), encoding="utf-8")
            view = _ir_view(path)
        self.assertIn("try [0000, 0002)", view)
        self.assertLess(view.index("catch Ldemo/E;"), view.index("catch all"))

    def test_large_profile_search_scales_byte_and_row_budgets(self):
        with (
            patch("android_apk_mcp.portable_search.MAX_SEARCH_BYTES", 50),
            patch("android_apk_mcp.portable_search.MAX_SEARCH_ROWS", 1),
        ):
            index = SearchIndex(profile="large")
        for article in range(9):
            index.add("first" * 10 if article == 0 else "x", "class", "demo", (1, 1, article))
        self.assertEqual(index.omitted, 1)
        self.assertEqual(len(json.loads(SearchDocument(index.body()).data)), 8)
