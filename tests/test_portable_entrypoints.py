import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.portable_entrypoints import write_entrypoints


class PortableEntrypointsTests(unittest.TestCase):
    def test_launcher_alias_resolves_target_and_keeps_duplicate_classes_disambiguated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            rows = []
            for split, path in [(None, "base.txt"), ("feature", "feature with spaces.txt")]:
                (root / path).write_text("class listing", encoding="utf-8")
                rows.append(
                    {
                        "split": split,
                        "member": "classes.dex",
                        "descriptor": "Lsample/Activity;",
                        "path": path,
                        "truncated": bool(split),
                    }
                )
            (root / "classes.ndjson").write_text(
                "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
            )
            components = [
                {"type": "activity", "name": "sample.Missing"},
                {
                    "type": "activity-alias",
                    "name": "sample.From<Icon>",
                    "target_activity": "sample.Activity",
                    "launcher": True,
                },
                {"type": "activity-alias", "name": "sample.Unresolved", "target_activity": None},
            ]
            release = {"parts": {"feature": {"manifest": {"components": components}}}}
            report = write_entrypoints(root, release, time.monotonic() + 10)
            self.assertEqual(
                report["status_counts"], {"ambiguous": 1, "unlisted": 1, "no_target": 1}
            )
            with (root / "entrypoints.ndjson").open(encoding="utf-8") as stream:
                first = json.loads(stream.readline())
            self.assertEqual(first["name"], "sample.From<Icon>")
            self.assertEqual(first["listings"][0]["split"], "feature")
            self.assertTrue(first["listings"][0]["truncated"])
            page = (root / "entrypoints.html").read_text(encoding="utf-8")
            self.assertIn("sample.From&lt;Icon&gt;", page)
            self.assertIn('href="feature%20with%20spaces.txt"', page)
            self.assertNotIn("sample.From<Icon>", page)

    def test_bounded_declarations_appear_with_exact_omission_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "classes.ndjson").touch()
            release = {
                "parts": {
                    "": {
                        "manifest": {
                            "components": [
                                {"type": "activity", "name": "sample.First"},
                                {"type": "activity", "name": "sample.Second"},
                            ]
                        }
                    }
                }
            }
            with patch("android_apk_mcp.portable_entrypoints.MAX_COMPONENTS", 1):
                result = write_entrypoints(root, release, time.monotonic() + 10)
            self.assertEqual(
                result,
                {"declared": 2, "indexed": 1, "omitted": 1, "status_counts": {"unlisted": 1}},
            )
