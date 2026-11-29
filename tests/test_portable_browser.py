import hashlib
import json
import os
import shutil
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from android_apk_mcp.portable_browser import _relative, write_browser
from android_apk_mcp.project_decompile import SCHEMA, _integrity, _Project


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = []
        self.text = []
        self.tags = []
        self.hidden_text = False
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag in {"script", "style"}:
            self.hidden_text = True
        values = dict(attrs)
        if tag == "a" and "href" in values:
            self.links.append((values["href"], "download" in values))

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden_text = False

    def handle_data(self, data):
        if not self.hidden_text:
            self.text.append(data)


class PortableBrowserTests(unittest.TestCase):
    def test_root_parent_alias_is_allowed_and_links_in_the_project_are_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            outer = Path(work)
            project = outer / "project"
            project.mkdir()
            (project / "classes.dex").write_bytes(b"dex")
            alias = project / ".." / "project"
            self.assertEqual(_relative(alias, "classes.dex").read_bytes(), b"dex")
            if os.name != "nt":
                ancestor = outer / "alias"
                ancestor.symlink_to(outer, target_is_directory=True)
                self.assertEqual(
                    _relative(ancestor / "project", "classes.dex").read_bytes(), b"dex"
                )
                (project / "linked.dex").symlink_to(project / "classes.dex")
                (project / "linked-dir").symlink_to(project, target_is_directory=True)
                for value in ("linked.dex", "linked-dir/classes.dex"):
                    with self.subTest(value=value), self.assertRaisesRegex(ValueError, "linked"):
                        _relative(project, value)

    def test_originals_and_method_body_remain_reachable_after_moving_project(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            root = parent / "output"
            decoded = root / "decoded"
            decoded.mkdir(parents=True)
            at = time.monotonic() + 30
            release = "1" * 64
            project = _Project(decoded, release, at)
            asset = "assets/<injected-tag> & spaces.txt"
            method = "Ldemo/Counter;->updateCount()V"
            ir = {
                "identifier": method,
                "instruction_count": 1,
                "status": "partial",
                "reason": "partial_input",
                "ir": {
                    "status": "partial",
                    "lifted": 1,
                    "instructions": 1,
                    "limitations": ["The input method was only partially decoded."],
                    "blocks": [
                        {
                            "label": "L0000",
                            "instructions": [{"offset": 0, "kind": "lifted", "text": "v0 = -1"}],
                            "successors": [],
                        }
                    ],
                },
            }
            ir_path = "dex_ir/base/000002/00001.json"
            files = []
            common = {"split": None, "apk_sha256": release, "input_bytes": 1, "engine": "builtin"}
            with project.index:
                for member, relative, contents in (
                    (asset, "raw/base/asset & label.txt", b"asset"),
                    ("classes.dex", "raw/base/classes.dex", b"dex"),
                ):
                    raw = root / relative
                    raw.parent.mkdir(exist_ok=True, parents=True)
                    raw.write_bytes(contents)
                    files.append(
                        {
                            "member": member,
                            "split": None,
                            "path": relative,
                            "sha256": hashlib.sha256(contents).hexdigest(),
                            "bytes": len(contents),
                        }
                    )
                project.row({**common, "member": asset, "kind": "asset", "status": "inventoried"})
                project.save(ir_path, json.dumps(ir).encode())
                common["member"] = "classes.dex"
                project.row(
                    {
                        **common,
                        "kind": "class",
                        "identifier": "Ldemo/Counter;",
                        "status": "inventory_only",
                    }
                )
                project.row(
                    {
                        **common,
                        "kind": "method",
                        "identifier": method,
                        "path": ir_path,
                        "status": "ir_only",
                        "ir_status": "partial",
                    }
                )
                project.row({**common, "kind": "dex", "status": "inventory_only"})
                project.index.write(b"]}\n")
            _integrity(
                decoded,
                release,
                project,
                {
                    "schema": SCHEMA,
                    "release_id": release,
                    "coverage_complete": False,
                    "item_counts": dict(project.counts),
                    "method_status_counts": dict(project.method_statuses),
                },
            )
            extraction = {"files": files, "member_count": len(files), "bytes": 8}
            (root / "members.json").write_text(json.dumps(extraction), encoding="utf-8")
            write_browser(root, "org.example.fixture", extraction, decoded, at)

            moved = Path(shutil.move(root, parent / "relocated project"))
            pending = [moved / "index.html"]
            visited = set()
            downloads = set()
            visible_text = []
            while pending:
                page = pending.pop()
                if page in visited:
                    continue
                visited.add(page)
                parsed = Page(page)
                self.assertNotIn("injected-tag", parsed.tags)
                visible_text.extend(parsed.text)
                for href, download in parsed.links:
                    url = urlsplit(href)
                    self.assertFalse(url.scheme or url.netloc, href)
                    if not url.path:
                        continue
                    self.assertFalse(url.path.startswith("/"), href)
                    target = (page.parent / unquote(url.path)).resolve()
                    self.assertTrue(target.is_relative_to(moved), href)
                    self.assertTrue(target.exists(), href)
                    if download:
                        downloads.add(target)
                    elif target.suffix == ".html":
                        pending.append(target)
                    elif target.suffix == ".txt":
                        visible_text.append(target.read_text(encoding="utf-8"))
            text = " ".join(visible_text)
            self.assertIn("updateCount", text)
            self.assertIn("v0 = -1", text)
            self.assertIn("partial", text.lower())
            self.assertIn(asset, text)
            self.assertTrue({moved / item["path"] for item in files} <= downloads)

    def test_original_reference_must_stay_within_the_export(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            outside = parent / "outside.txt"
            outside.write_text("private", encoding="utf-8")
            root = parent / "bundle"
            decoded = root / "decoded"
            decoded.mkdir(parents=True)
            project = _Project(decoded, "1" * 64, time.monotonic() + 30)
            with project.index:
                project.row({"split": None, "member": "asset", "kind": "asset", "status": "copied"})
                project.index.write(b"]}\n")
            (decoded / "coverage.json").write_text("{}", encoding="utf-8")
            extraction = {
                "files": [{"split": None, "member": "asset", "path": "../outside.txt", "bytes": 7}]
            }
            with self.assertRaises(ValueError):
                write_browser(
                    root, "org.example.fixture", extraction, decoded, time.monotonic() + 30
                )
            self.assertFalse((root / "index.html").exists())
