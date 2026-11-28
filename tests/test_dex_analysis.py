import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from android_apk_mcp.dex_analysis import _dex_header, analyze_dex, dex_engine_status

PROJECT = Path(__file__).resolve().parent.parent


def dex_name_tables(names: list[str]) -> bytes:
    count = len(names)
    string_offset = 112
    type_offset = string_offset + 4 * count
    class_offset = type_offset + 4 * count
    data_offset = class_offset + 32 * count
    header = bytearray(data_offset)
    header[:8] = b"dex\n039\x00"
    struct.pack_into("<II", header, 36, 112, 0x12345678)
    struct.pack_into("<4I", header, 56, count, string_offset, count, type_offset)
    strings = bytearray()
    for index, name in enumerate(names):
        descriptor = f"Lorg/example/fixture/{name};".encode("ascii")
        struct.pack_into("<I", header, string_offset + 4 * index, data_offset + len(strings))
        struct.pack_into("<I", header, type_offset + 4 * index, index)
        struct.pack_into("<I", header, class_offset + 32 * index, index)
        strings.extend(bytes([len(descriptor)]) + descriptor + b"\x00")
    struct.pack_into("<I", header, 32, data_offset + len(strings))
    struct.pack_into("<4I", header, 96, count, class_offset, len(strings), data_offset)
    return bytes(header + strings)


class DexAnalysisTests(unittest.TestCase):
    def test_class_name_summary_requires_meaningful_evidence(self) -> None:
        with TemporaryDirectory() as folder:
            source = Path(folder) / "original-fixture.dex"
            source.write_bytes(dex_name_tables(["a", "b", "R"]))
            self.assertEqual(
                _dex_header(source)["class_name_summary"],
                {"classes_sampled": 3, "short_class_names": 2},
            )
            names = [chr(97 + index) for index in range(20)] + ["R", "Feature", "MainActivity"]
            source.write_bytes(dex_name_tables(names))
            self.assertEqual(
                _dex_header(source)["class_name_summary"],
                {
                    "classes_sampled": 23,
                    "short_class_names": 20,
                    "evidence_hint": "likely_short_names",
                },
            )

    def test_class_name_summary_is_optional_for_unsupported_or_damaged_tables(self) -> None:
        with TemporaryDirectory() as folder:
            source = Path(folder) / "original-fixture.dex"
            content = bytearray(dex_name_tables(["a"]))
            struct.pack_into("<I", content, 60, len(content) + 4)
            source.write_bytes(content)
            self.assertEqual(
                _dex_header(source)["class_name_summary"],
                {"classes_sampled": 0, "short_class_names": 0},
            )
            content[4:7] = b"041"
            source.write_bytes(content)
            self.assertEqual(_dex_header(source), {"dex_version": "041", "declared_classes": None})

    def test_unavailable_tool_accounts_for_each_input(self) -> None:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            staged = [root / "part-001-classes.dex", root / "part-002-classes.dex"]
            with patch.dict("os.environ", {"MCP_JADX_JAR": str(root / "missing.jar")}):
                result = analyze_dex(staged, root / "output")

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["artifacts"], [])
        self.assertEqual(
            result["inputs"],
            [{"input": file.name, "status": "skipped"} for file in staged],
        )

    def test_real_multifile_output_survives_a_malformed_sibling(self) -> None:
        fixture = PROJECT / "demo" / "out" / "demo-v2.apk"
        if not fixture.is_file():
            self.skipTest("Build the project demo APKs first.")
        if dex_engine_status()["status"] != "available":
            self.skipTest("Configure the local JADX engine first.")
        with TemporaryDirectory() as folder:
            root = Path(folder)
            valid = root / "part-001-classes.dex"
            malformed = root / "part-002-classes.dex"
            with ZipFile(fixture) as apk:
                valid.write_bytes(apk.read("classes.dex"))
            malformed.write_bytes(b"Not an Android DEX file.")
            output = root / "output"
            result = analyze_dex([valid, malformed], output)

            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["source_files"], 2)
            recovered, rejected = result["inputs"]
            self.assertEqual((recovered["input"], recovered["status"]), (valid.name, "complete"))
            self.assertEqual(
                recovered["class_name_summary"],
                {"classes_sampled": recovered["declared_classes"], "short_class_names": 0},
            )
            self.assertEqual(
                (rejected["input"], rejected["issue"]), (malformed.name, "invalid_dex_input")
            )
            sources = output / "dex-001" / "sources" / "org" / "mcp" / "demo"
            self.assertTrue((sources / "MainActivity.java").is_file())
            self.assertTrue((sources / "AboutActivity.java").is_file())
            for artifact in result["artifacts"]:
                self.assertFalse(Path(artifact).is_absolute())
                self.assertTrue((output / artifact).resolve().is_relative_to(output.resolve()))
                self.assertTrue((output / artifact).exists())
