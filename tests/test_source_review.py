import json
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from android_apk_mcp import source_review


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write_source(self, name, text):
        source = self.root / name
        source.write_text(text, encoding="utf-8")
        return source

    def test_reports_coordinates_and_does_not_echo_candidate_values(self):
        source_lines = [
            '  const fixtureApiKey = "FixtureApi7yW4tRA";',
            r"""  const fixturePassword: string = "FixturePa\"ss68";""",
            """  headers = {"Authorization": "Bearer FixtureCapability76"}""",
            r"""  privateKey = "-----BEGIN PRIVATE KEY-----\nFixtureKeyBody";""",
        ]
        source = self.write_source("synthetic-source.ts", "\n".join(source_lines))

        result = source_review.scan_source(source)

        self.assertEqual(result["candidate_count"], 4)
        self.assertEqual(result["returned_count"], 4)
        expected = [
            ("credential_assignment", "api_key", "fixtureApiKey"),
            ("credential_assignment", "password", "fixturePassword"),
            ("credential_assignment", "bearer_token", "Authorization"),
            ("private_key_marker", "private_key", "-----BEGIN"),
        ]
        for line, (rule, kind, name) in enumerate(expected, start=1):
            self.assertEqual(
                result["findings"][line - 1],
                {
                    "rule": rule,
                    "type": kind,
                    "line": line,
                    "column": source_lines[line - 1].index(name) + 1,
                },
            )
        encoded = json.dumps(result)
        for private in (
            source.name,
            "fixtureApiKey",
            "FixtureApi7yW4tRA",
            "FixtureCapability76",
            "FixtureKeyBody",
        ):
            self.assertNotIn(private, encoded)
        self.assertEqual(source.read_text(encoding="utf-8"), "\n".join(source_lines))

    def test_skips_placeholders_and_unquoted_code_expressions(self):
        source = self.write_source(
            "source.py",
            'api_key = "YOUR_API_KEY"\n'
            'client_secret = "${BUILD_SECRET}"\n'
            'password = "change-me"\n'
            "access_token = config_token_value\n"
            'label = "FixtureUnrelatedValue85"\n',
        )
        self.assertEqual(
            source_review.scan_source(source),
            {"candidate_count": 0, "returned_count": 0, "findings": []},
        )

    def test_unquoted_literals_in_configuration(self):
        source = self.write_source(
            ".env.test",
            "\ufeffexport DATABASE_PASSWORD=4768 # placeholder ignored separately\n"
            "API_KEY=FixtureLiteral981=\n"
            "SECRET_KEY=replace_me\n",
        )
        result = source_review.scan_source(source)
        self.assertEqual(result["candidate_count"], 2)
        self.assertEqual(
            [(row["type"], row["line"], row["column"]) for row in result["findings"]],
            [("password", 1, 8), ("api_key", 2, 1)],
        )

    def test_reports_truncation_by_counts_without_returning_values(self):
        source = self.write_source("source.py", 'api_key = "FixtureLiteral981"\n' * 3)
        with patch.object(source_review, "MAX_FINDINGS", 2):
            result = source_review.scan_source(source)
        self.assertEqual(result["candidate_count"], 3)
        self.assertEqual(result["returned_count"], 2)
        self.assertEqual([row["line"] for row in result["findings"]], [1, 2])

    def test_rejects_binary_large_archive_and_remote_paths(self):
        binary = self.root / "binary.txt"
        binary.write_bytes(b"fixture\x00text")
        for path, expected in (
            (binary, "UTF-8 text"),
            (self.root, "regular local source"),
            (self.write_source("text-shaped.apk", "fixture"), "local UTF-8 source"),
            (PureWindowsPath(r"\\invalid.example.test\share\source.py"), "local UTF-8 source"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, expected):
                source_review.scan_source(path)
        with (
            patch.object(source_review, "MAX_SOURCE_BYTES", 4),
            self.assertRaisesRegex(ValueError, "review limit"),
        ):
            source_review.scan_source(self.write_source("long.txt", "fixture"))
