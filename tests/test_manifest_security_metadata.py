import unittest

from android_apk_mcp.android_manifest import inspect_manifest


def parse_manifest(elements: str) -> dict:
    return inspect_manifest(
        (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'xmlns:custom="https://example.invalid/manifest" package="org.example.fixture">'
            f"{elements}</manifest>"
        ).encode("utf-8")
    )


class ManifestSecurityMetadataTests(unittest.TestCase):
    def test_application_attributes_distinguish_literal_reference_and_omission(self):
        report = parse_manifest(
            '<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/>'
            '<application android:debuggable="1" android:allowBackup="@bool/backup" '
            'android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network" '
            'android:permission="org.example.fixture.ACCESS" android:fullBackupContent="false" '
            'android:dataExtractionRules="@xml/backup" custom:enabled="false"/>'
        )
        application = report["application"]
        self.assertIs(application["debuggable"], True)
        self.assertIsNone(application["allow_backup"])
        self.assertIs(application["uses_cleartext_traffic"], False)
        self.assertEqual(application["network_security_config"], "@xml/network")
        self.assertEqual(application["permission"], "org.example.fixture.ACCESS")
        self.assertEqual(application["full_backup_content"], "false")
        self.assertEqual(application["data_extraction_rules"], "@xml/backup")
        self.assertIsNone(application["enabled"])
        self.assertNotIn("enabled", application["declared_attributes"])
        self.assertIn("allow_backup", application["declared_attributes"])
        self.assertEqual((report["min_sdk"], report["target_sdk"]), (23, 35))
        self.assertIsNone(parse_manifest("")["application"])
        self.assertEqual(parse_manifest("<application/>")["application"]["declared_attributes"], [])

    def test_component_security_metadata_preserves_export_and_launcher_contract(self):
        components = parse_manifest(
            "<application>"
            '<activity android:name=".Main" android:exported="true">'
            '<intent-filter><action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>'
            '<intent-filter><action android:name="org.example.fixture.OPEN"/></intent-filter>'
            "</activity>"
            '<activity-alias android:name="Alias" android:targetActivity=".Main" '
            'android:exported="@bool/alias_exported" android:permission="@string/alias_permission"/>'
            '<service android:name="Worker" android:enabled="0" android:permission="owner.PERMISSION">'
            '<intent-filter><action android:name="org.example.fixture.RUN"/></intent-filter>'
            "</service>"
            '<receiver android:name=".Receiver" android:exported="false"/>'
            '<provider android:name=".Notes" android:readPermission="owner.READ" '
            'android:writePermission="owner.WRITE" android:grantUriPermissions="true">'
            '<path-permission android:pathPrefix="/sample" android:readPermission="owner.PATH"/>'
            "</provider>"
            "</application>"
        )
        by_type = {component["type"]: component for component in components["components"]}
        self.assertEqual(components["launchers"], ["org.example.fixture.Main"])
        self.assertIs(by_type["activity"]["exported"], True)
        self.assertEqual(by_type["activity"]["intent_filter_count"], 2)
        alias = by_type["activity-alias"]
        self.assertEqual(alias["target_activity"], "org.example.fixture.Main")
        self.assertEqual(alias["permission"], "@string/alias_permission")
        self.assertIsNone(alias["exported"])
        self.assertIn("exported", alias["declared_attributes"])
        service = by_type["service"]
        self.assertIsNone(service["exported"])
        self.assertNotIn("exported", service["declared_attributes"])
        self.assertIs(service["enabled"], False)
        self.assertEqual(service["intent_filter_count"], 1)
        self.assertEqual(service["permission"], "owner.PERMISSION")
        self.assertIs(by_type["receiver"]["exported"], False)
        provider = by_type["provider"]
        self.assertEqual(provider["read_permission"], "owner.READ")
        self.assertEqual(provider["write_permission"], "owner.WRITE")
        self.assertIs(provider["grant_uri_permissions"], True)
        self.assertEqual(provider["path_permission_count"], 1)
