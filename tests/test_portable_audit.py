import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote
from zipfile import ZipFile

from android_apk_mcp.portable_audit import write_audit

FIXTURE = Path(__file__).resolve().parents[1] / "demo" / "out" / "demo-v2.apk"


def manifest(application, split=None, target=34):
    split_attr = f' split="{split}"' if split else ""
    return (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="org.example.audit"{split_attr}><uses-sdk android:targetSdkVersion="{target}"/>'
        f"{application}</manifest>"
    ).encode()


class PortableAuditTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.files = []

    def add_manifest(self, payload, split=None):
        path = self.root / "raw" / (split or "base") / "manifest #1.xml"
        path.parent.mkdir(parents=True)
        path.write_bytes(payload)
        self.files.append(
            {
                "path": path.relative_to(self.root).as_posix(),
                "member": "AndroidManifest.xml",
                "split": split,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )

    def audit(self, profile="large"):
        summary = write_audit(self.root, {"files": self.files}, float("inf"), profile=profile)
        sarif = json.loads((self.root / summary["sarif"]).read_bytes())
        self.assertEqual(sarif["version"], "2.1.0")
        [run] = sarif["runs"]
        self.assertEqual(run["properties"]["auditCoverage"], summary)
        for result in run["results"]:
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn("#", uri)
            payload = (self.root / unquote(uri)).read_bytes()
            self.assertEqual(
                hashlib.sha256(payload).hexdigest(), result["properties"]["manifestSha256"]
            )
        return summary, run, (self.root / summary["html"]).read_text(encoding="utf-8")

    def test_application_and_split_declarations_have_evidence_severity_and_remediation(self):
        self.add_manifest(
            manifest(
                '<application android:permission="org.example.PRIVATE" android:debuggable="true" '
                'android:allowBackup="false" android:usesCleartextTraffic="true" '
                'android:networkSecurityConfig="@xml/net"><activity android:name=".Internal" '
                'android:exported="true"/></application>'
            )
        )
        self.add_manifest(
            manifest(
                '<application><provider android:name=".Store" android:exported="true" '
                'android:permission="@null" android:readPermission="org.example.READ">'
                '<path-permission android:pathPrefix="/private" android:permission="org.example.PERM"/>'
                '</provider><service android:name=".Mixed&lt;&amp;" android:permission="@null" '
                'android:enabled="false" android:exported="true"/></application>',
                split="feature",
            ),
            "feature",
        )
        self.files.reverse()
        summary, run, html = self.audit()
        self.assertEqual((summary["parts_reviewed"], summary["components_reviewed"]), (2, 3))
        self.assertEqual(summary["levels"], {"warning": 1, "note": 4})
        rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
        self.assertTrue(all(r["help"]["text"] and r["helpUri"] for r in rules.values()))
        by_rule = {row["ruleId"]: row for row in run["results"]}
        self.assertEqual(by_rule["debugging_enabled"]["level"], "warning")
        self.assertEqual(by_rule["cleartext_policy_review"]["level"], "note")
        self.assertIn("takes precedence", by_rule["cleartext_policy_review"]["message"]["text"])
        self.assertNotIn("backup_enabled", by_rule)
        exposed = [
            row["properties"]["declaration"]
            for row in run["results"]
            if row["ruleId"] == "exported_component_review"
        ]
        self.assertEqual({row["split"] for row in exposed}, {"feature"})
        provider = next(row for row in exposed if row["component_type"] == "provider")
        self.assertEqual((provider["read_access"], provider["write_access"]), ("declared", "none"))
        self.assertEqual(provider["path_permission_count"], 1)
        self.assertIn("Mixed&lt;&amp;", html)
        self.assertNotIn("Mixed<&", html)
        self.assertIn("declared disabled", html)

    def test_no_findings_for_restricted_app_and_component(self):
        self.add_manifest(
            manifest(
                '<application android:allowBackup="false"><service '
                'android:name=".Private" android:exported="false"/></application>'
            )
        )
        summary, run, html = self.audit(profile="standard")
        self.assertEqual(summary["findings"], 0)
        self.assertEqual(run["results"], [])
        self.assertIn("0 of 0 findings", html)

    def test_legacy_defaults_and_current_unresolved_settings(self):
        self.add_manifest(
            manifest(
                '<application android:debuggable="@bool/maybe">'
                '<provider android:name=".OldProvider"/></application>',
                target=16,
            )
        )
        summary, run, _ = self.audit()
        self.assertEqual(summary["exported_components"], 1)
        by_rule = {row["ruleId"]: row for row in run["results"]}
        cleartext = by_rule["cleartext_policy_review"]
        self.assertEqual(
            cleartext["properties"]["declaration"]["evidence"]["source"], "platform_default"
        )
        self.assertEqual(cleartext["level"], "warning")
        self.assertIn("manifest_setting_unresolved", by_rule)
        self.assertEqual(by_rule["backup_enabled"]["level"], "note")

    def test_many_findings_are_paginated_and_all_address_the_right_file(self):
        components = "".join(
            f'<receiver android:name=".C{i}" android:exported="true"/>' for i in range(171)
        )
        self.add_manifest(
            manifest(f'<application android:allowBackup="false">{components}</application>')
        )
        summary, run, html = self.audit()
        self.assertEqual(
            (summary["findings"], summary["reported"], summary["omitted"]), (171, 171, 0)
        )
        self.assertEqual(len(run["results"]), 171)
        for page in ("audit-0001.html", "audit-0002.html"):
            self.assertIn(page, html)
            self.assertTrue((self.root / page).is_file())
        by_name = {
            r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for r in run["results"]
        }
        self.assertEqual(len(by_name), 171)

    def test_report_omissions_are_visible_in_both_formats(self):
        self.add_manifest(manifest('<application android:debuggable="true"/>'))
        with patch(
            "android_apk_mcp.portable_audit.project_limits",
            return_value=SimpleNamespace(index_bytes=1),
        ):
            summary, run, html = self.audit()
        self.assertEqual((summary["findings"], summary["reported"], summary["omitted"]), (2, 0, 2))
        self.assertEqual(run["results"], [])
        self.assertIn("2 findings omitted", html)

    def test_requires_correct_base_and_split_evidence(self):
        self.add_manifest(manifest("<application/>", split="wrong"), "feature")
        with self.assertRaisesRegex(ValueError, "requires a base"):
            write_audit(self.root, {"files": self.files}, float("inf"))
        self.add_manifest(manifest("<application/>"))
        with self.assertRaisesRegex(ValueError, "extraction split differ"):
            write_audit(self.root, {"files": self.files}, float("inf"))

    @unittest.skipUnless(FIXTURE.is_file(), "Build the owned Android demo APK")
    def test_reads_aapt2_compiled_manifest(self):
        with ZipFile(FIXTURE) as apk:
            payload = apk.read("AndroidManifest.xml")
        self.assertTrue(payload.startswith(b"\x03\x00"))
        self.add_manifest(payload)
        summary, run, _ = self.audit()
        self.assertGreater(summary["components_reviewed"], 0)
        self.assertTrue(run["results"])
