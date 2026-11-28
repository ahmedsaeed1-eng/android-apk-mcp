import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp import runtime_benchmark


class RuntimeBenchmarkTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.export = Path(directory) / "original-benchmarkData.json"

    def summarize(self, benchmarks):
        self.export.write_text(
            json.dumps(
                {
                    "context": {"payload": {"deviceId": "private-fixture-device"}},
                    "benchmarks": benchmarks,
                }
            ),
            encoding="utf-8",
        )
        return runtime_benchmark.summarize_benchmark(self.export)

    def test_mixed_export_preserves_official_stats_and_hides_context(self):
        report = self.summarize(
            [
                {
                    "name": "decodeFixture",
                    "className": "org.example.ReadBenchmark",
                    "metrics": {
                        "timeNs": {
                            "runs": [100, 20, 25, 5],
                            "minimum": 5,
                            "median": 22.5,
                            "maximum": 100,
                            "coefficientOfVariation": 0.8,
                        }
                    },
                },
                {
                    "name": "scrollOriginalList",
                    "sampledMetrics": {
                        "frameOverrunMs": {"runs": [[-8, 2, -4], [-3]], "P50": -3.5, "P90": 0.5}
                    },
                    "profilerOutputs": [{"filename": "private-fixture-trace.perfetto-trace"}],
                },
            ]
        )
        self.assertEqual(report["format"], "androidx-benchmark")
        self.assertEqual(report["benchmark_count"], 2)
        self.assertEqual(
            report["source_sha256"], hashlib.sha256(self.export.read_bytes()).hexdigest()
        )
        self.assertEqual(report["benchmarks"][0]["class_name"], "org.example.ReadBenchmark")
        micro = report["benchmarks"][0]["metrics"][0]
        self.assertEqual(
            [micro[name] for name in ("kind", "unit", "minimum", "median", "maximum")],
            ["single", "ns", 5, 22.5, 100],
        )
        self.assertEqual(micro["run_count"], 4)
        self.assertEqual(micro["sample_count"], 4)
        self.assertEqual(micro["statistics_source"], "runs")
        self.assertEqual(micro["reported_aggregates"]["coefficientOfVariation"], 0.8)
        macro = report["benchmarks"][1]["metrics"][0]
        self.assertEqual(
            [macro[name] for name in ("kind", "unit", "run_count", "sample_count")],
            ["sampled", "ms", 2, 4],
        )
        self.assertEqual([macro[name] for name in ("minimum", "median", "maximum")], [-8, -3.5, 2])
        self.assertEqual(macro["reported_aggregates"], {"P50": -3.5, "P90": 0.5})
        self.assertNotIn("private-fixture-", json.dumps(report))

    def test_aggregate_only_export_does_not_invent_samples_or_extrema(self):
        report = self.summarize(
            [
                {
                    "name": "openScreen",
                    "metrics": {
                        "timeToFullDisplayMs": {"minimum": 120, "median": 130, "maximum": 200}
                    },
                    "sampledMetrics": {"frameDurationCpuMs": {"P50": 4, "P95": 9}},
                },
            ]
        )
        startup, frames = report["benchmarks"][0]["metrics"]
        self.assertEqual(startup["statistics_source"], "reported")
        self.assertEqual(startup["median"], 130)
        self.assertIsNone(startup["run_count"])
        self.assertIsNone(startup["sample_count"])
        self.assertEqual(frames["median"], 4)
        self.assertIsNone(frames["minimum"])
        self.assertIsNone(frames["maximum"])

    def test_rejects_invalid_metrics_and_unsupported_documents(self):
        for benchmarks, expected in (
            ([], "1024 entries"),
            ([{"name": "test", "metrics": {"timeNs": {"runs": [True]}}}], "finite numeric"),
            ([{"name": "test", "sampledMetrics": {"timeNs": {"runs": [1]}}}], "sample arrays"),
            (
                [{"name": "test", "sampledMetrics": {"timeNs": {"P50": 5, "P90": 4}}}],
                "out-of-order",
            ),
            ([{"name": "test", "metrics": {"timeNs": {"runs": []}}}], "contain measurements"),
        ):
            with self.subTest(benchmarks=benchmarks), self.assertRaisesRegex(ValueError, expected):
                self.summarize(benchmarks)

    def test_rejects_duplicate_keys_nonfinite_and_oversized_input(self):
        for content in (b'{"benchmarks":[],"benchmarks":[]}', b'{"benchmarks":[NaN]}', b"\xff"):
            with self.subTest(content=content):
                self.export.write_bytes(content)
                with self.assertRaisesRegex(ValueError, "valid UTF-8 JSON"):
                    runtime_benchmark.summarize_benchmark(self.export)
        self.export.write_bytes(b" " * 65)
        with (
            patch.object(runtime_benchmark, "MAX_BENCHMARK_JSON_BYTES", 64),
            self.assertRaisesRegex(ValueError, "at most"),
        ):
            runtime_benchmark.summarize_benchmark(self.export)
