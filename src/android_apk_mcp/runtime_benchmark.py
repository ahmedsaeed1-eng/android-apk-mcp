"""Summarize user-supplied Jetpack Benchmark JSON exports."""

import hashlib
import json
import math
from pathlib import Path

MAX_BENCHMARK_JSON_BYTES = 8 * 1024 * 1024
MAX_BENCHMARKS = 1024
MAX_METRICS = 1024
_SINGLE_RANGE = ("minimum", "median", "maximum")
_SAMPLED_PERCENTILES = ("P50", "P90", "P95", "P99")
_UNIT_SUFFIXES = (
    ("Ns", "ns"),
    ("Us", "us"),
    ("Ms", "ms"),
    ("Bytes", "bytes"),
    ("Count", "count"),
    ("Uw", "uW"),
    ("Uws", "uW·s"),
)


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON fields.")
    return result


def _reject_constant(_constant: str) -> None:
    raise ValueError("Non-finite JSON constant.")


def _label(value: object, location: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
        or not value.isprintable()
    ):
        raise ValueError(f"{location} must have a printable name of up to 256 characters.")
    return value


def _measurement(value: object, location: str) -> float:
    if type(value) in (int, float):
        try:
            number = float(value)
            if math.isfinite(number):
                return number
        except OverflowError:
            pass
    raise ValueError(f"{location} must contain finite numeric measurements.")


def _reported_aggregates(metric: dict, sampled: bool, location: str) -> dict:
    fields = _SAMPLED_PERCENTILES if sampled else _SINGLE_RANGE
    reported = {key: _measurement(metric[key], location) for key in fields if key in metric}
    values = list(reported.values())
    if any(left > right for left, right in zip(values, values[1:])):
        raise ValueError(f"{location} contains out-of-order aggregate measurements.")
    if not sampled and "coefficientOfVariation" in metric:
        reported["coefficientOfVariation"] = _measurement(
            metric["coefficientOfVariation"], location
        )
    return reported


def _samples(runs: list, sampled: bool, location: str) -> list[float]:
    if not isinstance(runs, list):
        raise ValueError(f"{location}.runs must be an array.")
    groups = runs if sampled else [runs]
    samples = []
    for group in groups:
        if not isinstance(group, list):
            raise ValueError(f"{location}.runs must contain sample arrays.")
        samples.extend(_measurement(value, location) for value in group)
    samples.sort()
    return samples


def _summarize_metric(name: str, metric: dict, sampled: bool, location: str) -> dict:
    if not isinstance(metric, dict):
        raise ValueError(f"{location} must be an object.")
    reported = _reported_aggregates(metric, sampled, location)
    has_runs = "runs" in metric
    runs = metric.get("runs", [])
    samples = _samples(runs, sampled, location)

    if samples:
        middle = len(samples) // 2
        median = samples[middle]
        if len(samples) % 2 == 0:
            median = samples[middle - 1] / 2 + median / 2
        minimum, maximum = samples[0], samples[-1]
    elif sampled and "P50" in reported:
        minimum, median, maximum = None, reported["P50"], None
    elif not sampled and all(key in reported for key in _SINGLE_RANGE):
        minimum, median, maximum = (reported[key] for key in _SINGLE_RANGE)
    else:
        raise ValueError(f"{location} must contain measurements or a complete aggregate.")

    return {
        "name": name,
        "kind": "sampled" if sampled else "single",
        "unit": next((unit for suffix, unit in _UNIT_SUFFIXES if name.endswith(suffix)), None),
        "run_count": len(runs) if has_runs else None,
        "sample_count": len(samples) if has_runs else None,
        "minimum": minimum,
        "median": median,
        "maximum": maximum,
        "statistics_source": "runs" if samples else "reported",
        "reported_aggregates": reported,
    }


def summarize_benchmark(path: Path) -> dict:
    """Return measurements and source SHA-256 without copying device context or trace links."""
    try:
        if not path.is_file():
            raise ValueError("Choose a local AndroidX benchmark JSON file.")
        with path.open("rb") as stream:
            contents = stream.read(MAX_BENCHMARK_JSON_BYTES + 1)
    except OSError as exc:
        raise ValueError("The AndroidX benchmark JSON file could not be read.") from exc
    if len(contents) > MAX_BENCHMARK_JSON_BYTES:
        raise ValueError("AndroidX benchmark JSON must be at most 8 MiB.")
    try:
        data = json.loads(
            contents.decode("utf-8-sig"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError("The AndroidX benchmark export must contain valid UTF-8 JSON.") from exc

    benchmarks = data.get("benchmarks") if isinstance(data, dict) else None
    if not isinstance(benchmarks, list) or not benchmarks or len(benchmarks) > MAX_BENCHMARKS:
        raise ValueError("The AndroidX export must contain 1 to 1024 entries in benchmarks.")

    results = []
    metric_count = 0
    for index, benchmark in enumerate(benchmarks, start=1):
        location = f"Benchmark {index}"
        if not isinstance(benchmark, dict):
            raise ValueError(f"{location} must be an object.")
        name = _label(benchmark.get("name"), location)
        class_name = benchmark.get("className")
        if class_name is not None:
            class_name = _label(class_name, f"{location}.className")
        metrics = []
        for key, sampled in (("metrics", False), ("sampledMetrics", True)):
            values = benchmark.get(key, {})
            if not isinstance(values, dict):
                raise ValueError(f"{location}.{key} must be an object.")
            metric_count += len(values)
            if metric_count > MAX_METRICS:
                raise ValueError("The AndroidX benchmark export contains more than 1024 metrics.")
            for metric_index, (metric, evidence) in enumerate(values.items(), start=1):
                metric_location = f"{location}.{key} entry {metric_index}"
                metrics.append(
                    _summarize_metric(
                        _label(metric, metric_location), evidence, sampled, metric_location
                    )
                )
        results.append({"name": name, "class_name": class_name, "metrics": metrics})

    if not metric_count:
        raise ValueError("The AndroidX benchmark export contains no metrics.")
    return {
        "format": "androidx-benchmark",
        "source_sha256": hashlib.sha256(contents).hexdigest(),
        "benchmark_count": len(results),
        "benchmarks": results,
    }
