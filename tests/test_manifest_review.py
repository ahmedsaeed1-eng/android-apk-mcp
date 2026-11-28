import unittest

from android_apk_mcp.android_manifest import inspect_manifest
from android_apk_mcp.manifest_review import review_manifests


class ManifestReviewTests(unittest.TestCase):
    def test_reports_app_policy_and_component_exposure_by_split(self):
        base = inspect_manifest(
            b"""
            <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                      package="org.mcp.review">
              <uses-sdk android:targetSdkVersion="33" />
              <application android:permission="org.mcp.review.REQUIRED"
                           android:debuggable="true" android:allowBackup="false"
                           android:usesCleartextTraffic="true"
                           android:networkSecurityConfig="@xml/network_config">
                <activity android:name=".Main" android:exported="true" />
                <activity-alias android:name=".Open" android:exported="true"
                                android:targetActivity=".Main" />
                <service android:name=".External">
                  <intent-filter><action android:name="org.mcp.review.EXTERNAL" /></intent-filter>
                </service>
              </application>
            </manifest>
            """
        )
        split = inspect_manifest(
            b"""
            <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                      package="org.mcp.review" split="feature">
              <application>
                <provider android:name=".Library" android:exported="true"
                          android:permission="@null"
                          android:readPermission="org.mcp.review.READ" />
              </application>
            </manifest>
            """
        )
        output = review_manifests([base, split])
        self.assertEqual(output["components_reviewed"], 4)
        self.assertEqual(output["exported_components"], 3)
        self.assertEqual(
            output["application"]["allow_backup"], {"value": False, "source": "manifest"}
        )
        flagged = {row["component"]: row for row in output["findings"] if "component" in row}
        self.assertNotIn("org.mcp.review.Main", flagged)
        self.assertEqual(flagged["org.mcp.review.Open"]["permission_access"], "none")
        self.assertEqual(flagged["org.mcp.review.External"]["exported"]["value"], None)
        provider = flagged["org.mcp.review.Library"]
        self.assertEqual(
            (provider["split"], provider["read_access"], provider["write_access"]),
            ("feature", "declared", "none"),
        )
        page = review_manifests([base, split], limit=1, offset=2)
        self.assertEqual(page["total"], output["total"])
        self.assertEqual(page["findings"], output["findings"][2:3])
