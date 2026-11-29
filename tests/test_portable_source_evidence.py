import hashlib
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.portable_extract import extract_members
from android_apk_mcp.portable_source_evidence import write_source_evidence


class PackagedSourceTests(unittest.TestCase):
    def test_matches_original_bytes_and_split_even_after_relocation(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            name = "assets/sample/<أصل>.kt"
            base_content = '// <script>\r\nval title = "اختبار"\r\n'.encode("utf-8-sig")
            split_content = 'val title = "مرحبا"'.encode("utf-16")
            base = write_apk(
                work / "base.apk",
                [
                    (name, base_content),
                    ("assets/binary.java", b"class X {}\n" * 8 + b"\xff"),
                    ("assets/embedded.dex", b"class GuessFromString {}"),
                    ("assets/x.c", b"void f(void);\0"),
                ],
            )
            split = write_apk(work / "split.apk", [(name, split_content)], split="feature")
            library = ApkLibrary(work / "library")
            release = library._load(library.import_release([base, split])["id"])
            project = work / "original"
            project.mkdir()
            deadline = time.monotonic() + 30
            extraction = extract_members(library, release, project, deadline)
            with patch("android_apk_mcp.portable_source_evidence.PAGE_ROWS", 2):
                with patch("android_apk_mcp.portable_source_evidence.CHUNK_BYTES", 7):
                    result = write_source_evidence(project, extraction, deadline)
            self.assertEqual(result["candidates"], 4)
            self.assertEqual(result["text_files"], 2)
            self.assertEqual(result["text_bytes"], len(base_content) + len(split_content))
            copied = work / "copy"
            shutil.move(project, copied)
            rows = [
                json.loads(line)
                for line in (copied / "packaged-sources.ndjson").read_text().splitlines()
            ]
            for split, raw in [(None, base_content), ("feature", split_content)]:
                row = next(r for r in rows if r["member"] == name and r["split"] == split)
                self.assertEqual(row["status"], "packaged_text")
                self.assertEqual((copied / row["path"]).read_bytes(), raw)
                self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(sum(r["encoding"] is None for r in rows), 2)
            html = "".join(
                path.read_text(encoding="utf-8") for path in copied.glob("packaged-sources-*.html")
            )
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>", html)
            self.assertIn("&lt;أصل&gt;", html)
            self.assertEqual(len(list(copied.glob("packaged-sources-*.html"))), 2)

    def test_preview_limit_preserves_full_member_download_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            src = root / "raw/base/data.java"
            src.parent.mkdir(parents=True)
            data = b"// prefix\n// unique-tail"
            src.write_bytes(data)
            item = dict(
                split=None,
                member="data.java",
                path="raw/base/data.java",
                sha256=hashlib.sha256(data).hexdigest(),
                bytes=len(data),
            )
            with patch("android_apk_mcp.portable_source_evidence.TOTAL_PREVIEW_CHARS", 4):
                out = write_source_evidence(root, {"files": [item]}, time.monotonic() + 2)
            self.assertEqual(out["text_bytes"], len(data))
            page = (root / "packaged-sources-0001.html").read_text(encoding="utf-8")
            self.assertIn("(excerpt)", page)
            self.assertNotIn("unique-tail", page)
            self.assertIn('href="raw/base/data.java"', page)
            self.assertEqual(
                json.loads((root / "packaged-sources.ndjson").read_bytes())["sha256"],
                item["sha256"],
            )
