import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp import frame_timings as timings
from android_apk_mcp.adb_import import AdbError

OLD = "Flags,IntendedVsync,Vsync,FrameCompleted,"
NEW = "Flags,FrameCompleted,FrameDeadline,IntendedVsync,"
MARKER = "---PROFILEDATA---"


def section(header, *rows):
    return "\n".join([MARKER, header, *rows, MARKER])


class FrameTimingsTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frame-report.txt"

    def saved(self, text, encoding="utf-8"):
        self.path.write_bytes(text.encode(encoding))
        return timings.read_frame_timings(self.path)

    def test_combines_window_records_by_header_and_respects_individual_frame_deadlines(self):
        text = "\n".join(
            [
                "Window: PRIVATE TITLE",
                section(OLD, "0,100,101,105,", "1,100,101,9999,"),
                "Window: ANOTHER PRIVATE TITLE",
                section(NEW, "0,210,210,200,", "0,408,405,400,", "0,310,0,300,", "0,600,800,600,"),
            ]
        )
        result = self.saved(text, "utf-16")
        self.assertEqual(
            result["elapsed_ns"], {"min": 0, "p50": 8, "p90": 10, "p99": 10, "max": 10}
        )
        self.assertEqual(
            (result["observed_frames"], result["flagged_rows"], result["profile_sections"]),
            (5, 1, 2),
        )
        self.assertEqual(
            (
                result["deadline_compared_frames"],
                result["deadline_missed_frames"],
                result["deadline_unavailable_frames"],
            ),
            (3, 1, 2),
        )
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_nearest_rank_quantiles_match_order_statistics(self):
        rows = [f"0,1000,1000,{1000+i}," for i in range(1, 101)]
        self.assertEqual(
            self.saved(section(OLD, *reversed(rows)))["elapsed_ns"],
            {"min": 1, "p50": 50, "p90": 90, "p99": 99, "max": 100},
        )

    def test_unknown_header_and_malformed_and_sentinel_timestamps_are_distinguished(self):
        data = (
            section("Flags,OtherField", "0,100")
            + "\n"
            + section(
                OLD,
                "0,0,1,100,",
                "0,500,1,499,",
                "0,10,1,9223372036854775807,",
                "0,10,1,9223372036854775808,",
                "0,BAD,1,100,",
                "0,1,2,",
                "-1,1,2,3,",
                "5,1,2,3,",
            )
        )
        result = self.saved(data)
        self.assertEqual(result["rows_seen"], 9)
        self.assertEqual(result["unsupported_headers"], 1)
        self.assertEqual(result["unavailable_rows"], 3)
        self.assertEqual(result["unmatched_timestamp_rows"], 1)
        self.assertEqual(result["invalid_rows"], 4)
        self.assertEqual(result["flagged_rows"], 1)
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["elapsed_ns"]["p99"])

    def test_empty_and_unmatched_sections(self):
        self.assertEqual(self.saved("Unable to find package")["profile_sections"], 0)
        truncated = self.saved(MARKER + "\n" + OLD + "\n0,10,10,12,")
        self.assertEqual(truncated["unmatched_section_markers"], 1)
        self.assertEqual(truncated["observed_frames"], 1)
        self.assertEqual(self.saved(MARKER + "\n" + MARKER)["unsupported_headers"], 1)

    def test_live_authorization_selection_and_command_scope(self):
        with (
            patch.object(timings, "_find_adb", return_value="adb"),
            patch.object(
                timings,
                "_list_devices",
                return_value=[
                    {"serial": "one", "state": "device"},
                    {"serial": "two", "state": "unauthorized"},
                ],
            ),
            patch.object(timings, "_run", return_value=section(OLD, "0,1,1,2,")) as run,
        ):
            with self.assertRaisesRegex(AdbError, "Multiple"):
                timings.capture_frame_timings("com.example.app")
            with self.assertRaisesRegex(AdbError, "approve"):
                timings.capture_frame_timings("com.example.app", "two")
            run.assert_not_called()
            result = timings.capture_frame_timings("com.example.app", "one")
            arguments = run.call_args.args[1]
            self.assertEqual(arguments[:3], ["-s", "one", "shell"])
            self.assertIn("dumpsys gfxinfo com.example.app framestats", arguments[3])
            self.assertNotIn("reset", arguments[3])
            self.assertIn(f"head -c {timings.MAX_BYTES+1}", arguments[3])
            self.assertEqual(result["observed_frames"], 1)
            self.assertNotIn("one", json.dumps(result))

    def test_rejects_unsupported_arguments_before_adb_and_oversize_files(self):
        with patch.object(timings, "_find_adb") as finder:
            for package, serial in [
                ("pkg; echo", "one"),
                ("com.example", "two;bad"),
                ("--help", None),
            ]:
                with self.subTest(package=package, serial=serial), self.assertRaises(AdbError):
                    timings.capture_frame_timings(package, serial)
            finder.assert_not_called()
        with patch.object(timings, "MAX_BYTES", 8), self.assertRaisesRegex(ValueError, "8 MiB"):
            self.saved("123456789")
