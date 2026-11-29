import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp import performance_trace as traces


def event(phase, ts, name="task", tid=2, **extra):
    return dict(ph=phase, pid=1, tid=tid, cat="work", name=name, ts=ts, **extra)


class PerformanceTraceTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "trace.json"

    def report(self, data, limit=25):
        self.path.write_text(json.dumps(data), encoding="utf-8")
        return traces.summarize_performance_trace(self.path, limit)

    def test_unsorted_mixed_intervals_aggregate_per_thread_and_ignore_args(self):
        events = [
            event("E", 10),
            event("X", 2, "child", dur=2),
            event("B", 1, "parent"),
            event("X", 7, "child", dur=2),
            event("X", 2, "other thread", tid=3, dur=4),
            {"ph": "M", "args": {"name": "private metadata"}},
            event("X", 12, "child", dur=0, args={"secret": "private value"}),
        ]
        report = self.report(
            {"displayTimeUnit": "ns", "traceEvents": events, "more": "private metadata"}, limit=2
        )
        self.assertEqual(
            report["source_sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest()
        )
        self.assertEqual(report["completed_spans"], 5)
        self.assertEqual(report["total_events"], 7)
        self.assertEqual(report["unsupported_events"], 1)
        self.assertEqual(report["thread_count"], 2)
        self.assertEqual(report["omitted_groups"], 1)
        parent, child = report["hotspots"]
        self.assertEqual(
            (parent["name"], parent["inclusive_us"], parent["exclusive_us"]), ("parent", 9, 5)
        )
        self.assertEqual(
            (child["name"], child["count"], child["inclusive_us"], child["max_us"]),
            ("child", 3, 4, 2),
        )
        self.assertNotIn("private", json.dumps(report))

    def test_crossings_and_equal_intervals_omit_exclusive_only_on_affected_threads(self):
        for end in (4, 8):
            with self.subTest(end=end):
                # Either identical intervals or a partial crossing.
                group = [
                    event("X", 1, dur=3),
                    event("X", 1 if end == 4 else 3, "peer", dur=3 if end == 4 else 5),
                    event("X", 3, "independent", tid=4, dur=3),
                ]
                report = self.report(group)
                self.assertEqual(report["threads_with_ambiguous_overlaps"], 1)
                for row in report["hotspots"]:
                    self.assertEqual(row["exclusive_us"], 3 if row["tid"] == 4 else None)

    def test_missing_ends_malformed_begin_and_async_are_accounted(self):
        report = self.report(
            [
                event("B", 0),
                event("E", 1),
                event("B", 3),
                event("E", 4, tid=3),
                event("B", 0, tid=4),
                event("B", 1, None, tid=4),
                event("E", 2, tid=4),
                event("X", 2, "complete", tid=4, dur=1),
                event("X", 1, dur=-1),
                {"ph": "b"},
            ]
        )
        self.assertEqual(report["unclosed_begin_events"], 1)
        self.assertEqual(report["unmatched_end_events"], 1)
        self.assertEqual(report["invalid_events"], 2)
        self.assertEqual(report["discarded_pair_events"], 2)
        self.assertEqual(report["unsupported_events"], 1)
        self.assertEqual(report["completed_spans"], 2)
        self.assertTrue(all(row["exclusive_us"] is None for row in report["hotspots"]))

    def test_tiny_chunks_multibyte_fractional_timestamps_and_event_buffer_limit(self):
        self.path.write_bytes(
            (
                '\ufeff{"prefix":12345.67e-8,"traceEvents":[{"pid":1,"tid":2,"ph":"X",'
                '"ts":1000000000000000.123,"dur":0.005,"name":"性能"}]}'
            ).encode()
        )
        with patch.object(traces, "CHUNK", 1):
            report = traces.summarize_performance_trace(self.path)
        self.assertEqual(report["hotspots"][0]["inclusive_us"], 0.005)
        self.assertEqual(report["hotspots"][0]["name"], "性能")
        with (
            patch.object(traces, "MAX_VALUE_CHARS", 32),
            self.assertRaisesRegex(ValueError, "size limit|oversized"),
        ):
            traces.summarize_performance_trace(self.path)

    def test_rejects_invalid_structure_trailing_data_and_work_limits(self):
        for text in (
            "[{}",
            '{"traceEvents":[],"traceEvents":[]}',
            "[]false",
            '{"traceEvents":{}}',
            "[1,]",
            "{}",
            "[NaN]",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.path.write_text(text, encoding="utf-8")
                traces.summarize_performance_trace(self.path)
        with patch.object(traces, "MAX_EVENTS", 1), self.assertRaisesRegex(ValueError, "exceeds"):
            self.report([{}, {}])
        with self.assertRaisesRegex(ValueError, "result limit"):
            self.report([], 0)
        with (
            patch.object(traces, "MAX_SECONDS", 0),
            self.assertRaisesRegex(ValueError, "time limit"),
        ):
            self.report([])
