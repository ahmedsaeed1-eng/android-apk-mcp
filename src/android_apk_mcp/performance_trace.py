"""Summarize measured synchronous durations in local Chrome Trace Event JSON exports."""

from __future__ import annotations

import codecs
import hashlib
import heapq
import json
import os
import re
import stat
import time
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import NamedTuple

MAX_BYTES = 32 * 1024**2
MAX_VALUE_CHARS = 1024**2
MAX_EVENTS = 200_000
MAX_THREADS = 4096
MAX_SECONDS = 30
CHUNK = 64 * 1024
SPACE = re.compile(r"[ \t\r\n]*")
NUMBER_LIMIT = 2**53 - 1


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise ValueError("Performance trace analysis exceeded its time limit.")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate fields in trace JSON.")
    return result


def _constant(_value):
    raise ValueError("Non-finite constant in trace JSON.")


class _Reader:
    """Incrementally decode one event or envelope field. Discard each raw value after use."""

    def __init__(self, stream, deadline):
        self.stream = stream
        self.deadline = deadline
        self.bytes = 0
        self.digest = hashlib.sha256()
        self.utf8 = codecs.getincrementaldecoder("utf-8-sig")()
        self.decoder = json.JSONDecoder(
            object_pairs_hook=_unique, parse_constant=_constant, parse_float=Decimal
        )
        self.text = ""
        self.pos = 0
        self.eof = False

    def more(self):
        _check_time(self.deadline)
        block = self.stream.read(CHUNK)
        self.bytes += len(block)
        if self.bytes > MAX_BYTES:
            raise ValueError("Performance trace exceeds 32 MiB.")
        self.digest.update(block)
        self.eof = not block
        self.text = self.text[self.pos :] + self.utf8.decode(block, final=self.eof)
        self.pos = 0

    def peek(self):
        while True:
            self.pos = SPACE.match(self.text, self.pos).end()
            if self.pos < len(self.text):
                return self.text[self.pos]
            if self.eof:
                return ""
            self.more()

    def take(self, token):
        if self.peek() == token:
            self.pos += 1
            return True
        return False

    def expect(self, token):
        if not self.take(token):
            raise ValueError("Invalid trace JSON structure.")

    def value(self):
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.text, self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise ValueError("Invalid trace JSON value.") from None
            else:
                if end - self.pos > MAX_VALUE_CHARS:
                    raise ValueError("A trace JSON value exceeds its size limit.")
                # A number may straddle a chunk, including a decimal or exponent.
                numeric = type(value) in (int, Decimal)
                if (
                    self.eof
                    or not numeric
                    or (end < len(self.text) and self.text[end] not in ".eE0123456789")
                ):
                    self.pos = end
                    return value
            if len(self.text) - self.pos > MAX_VALUE_CHARS:
                raise ValueError("Invalid or oversized trace JSON value.")
            self.more()

    def array(self):
        self.expect("[")
        if self.take("]"):
            return
        while True:
            yield self.value()
            if self.take("]"):
                return
            self.expect(",")

    def events(self):
        if self.peek() == "[":
            yield from self.array()
        elif self.take("{"):
            found = False
            if not self.take("}"):
                while True:
                    key = self.value()
                    if not isinstance(key, str):
                        raise ValueError("Invalid trace JSON field.")
                    self.expect(":")
                    if key == "traceEvents":
                        if found:
                            raise ValueError("Duplicate traceEvents array.")
                        found = True
                        yield from self.array()
                    else:
                        self.value()
                    if self.take("}"):
                        break
                    self.expect(",")
            if not found:
                raise ValueError("Expected a traceEvents array.")
        else:
            raise ValueError("Expected Chrome Trace Event JSON with an array of events.")
        if self.peek():
            raise ValueError("Unexpected trailing data in trace JSON.")


class _Span(NamedTuple):
    start: int | Decimal
    end: int | Decimal
    name: str
    category: str


def _number(value):
    return type(value) in (int, Decimal) and -NUMBER_LIMIT <= value <= NUMBER_LIMIT


def _label(value):
    return isinstance(value, str) and len(value) <= 256 and (not value or value.isprintable())


def _spans(events, counts):
    stack = []
    spans = []
    broken = False
    for ts, phase, duration, name, category in sorted(events, key=lambda item: item[0]):
        if phase == "X":
            spans.append(_Span(ts, ts + duration, name, category))
        elif phase == "B":
            stack.append((ts, name, category))
        elif stack:
            start, name, category = stack.pop()
            spans.append(_Span(start, ts, name, category))
        else:
            counts["unmatched_end_events"] += 1
            broken = True
    counts["unclosed_begin_events"] += len(stack)
    return spans, broken or bool(stack)


def _exclusive(spans):
    # With laminar intervals a parent's direct children occupy disjoint time.
    # Crossings and equal nonempty intervals do not identify a unique hierarchy.
    own = [span.end - span.start for span in spans]
    stack = []
    for index, span in enumerate(spans):
        if not own[index]:
            continue
        while stack and spans[stack[-1]].end <= span.start:
            stack.pop()
        if stack:
            parent = spans[stack[-1]]
            if span.end > parent.end or (span.start == parent.start and span.end == parent.end):
                return None
            own[stack[-1]] -= own[index]
        stack.append(index)
    return own


def summarize_performance_trace(path: Path, limit: int = 25) -> dict:
    """Rank completed (pid, tid, category, name) groups by inclusive elapsed microseconds."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Use a performance trace result limit from 1 to 100.")
    deadline = time.monotonic() + MAX_SECONDS
    threads = defaultdict(list)
    unreliable = set()
    bad_pairs = set()
    counts = Counter(
        dict.fromkeys(
            (
                "total_events",
                "unsupported_events",
                "invalid_events",
                "discarded_pair_events",
                "unmatched_end_events",
                "unclosed_begin_events",
                "completed_spans",
                "threads_with_ambiguous_overlaps",
                "threads_without_exclusive_duration",
            ),
            0,
        )
    )
    try:
        if not path.is_file():
            raise ValueError("Choose a regular local Chrome Trace Event JSON file.")
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("Choose a regular performance trace JSON file up to 32 MiB.")
            reader = _Reader(stream, deadline)
            for event in reader.events():
                counts["total_events"] += 1
                if counts["total_events"] > MAX_EVENTS:
                    raise ValueError("Performance trace exceeds 200,000 events.")
                if counts["total_events"] % 512 == 0:
                    _check_time(deadline)
                if not isinstance(event, dict) or not isinstance(event.get("ph"), str):
                    counts["invalid_events"] += 1
                    continue
                phase = event["ph"]
                if phase not in ("X", "B", "E"):
                    counts["unsupported_events"] += 1
                    continue
                thread = (event.get("pid"), event.get("tid"))
                if any(type(i) is not int or abs(i) > NUMBER_LIMIT for i in thread):
                    counts["invalid_events"] += 1
                    continue
                records = threads[thread]
                if len(threads) > MAX_THREADS:
                    raise ValueError("Performance trace exceeds 4,096 duration-event threads.")
                ts, duration = event.get("ts"), event.get("dur")
                name, category = event.get("name"), event.get("cat", "")
                valid = _number(ts)
                if phase != "E":
                    valid = valid and _label(name) and bool(name) and _label(category)
                if phase == "X":
                    valid = valid and _number(duration) and duration >= 0
                if not valid:
                    counts["invalid_events"] += 1
                    unreliable.add(thread)
                    if phase in ("B", "E"):
                        # A missing begin/end can silently pair two unrelated events.
                        bad_pairs.add(thread)
                    continue
                records.append(
                    (
                        ts,
                        phase,
                        duration if phase == "X" else None,
                        name if phase != "E" else "",
                        category if phase != "E" else "",
                    )
                )
    except (OSError, UnicodeError, RecursionError, InvalidOperation) as exc:
        raise ValueError("Could not read valid local UTF-8 performance trace JSON.") from exc

    groups = []
    for (pid, tid), records in threads.items():
        _check_time(deadline)
        if (pid, tid) in bad_pairs:
            complete = [row for row in records if row[1] == "X"]
            counts["discarded_pair_events"] += len(records) - len(complete)
            records = complete
        spans, broken = _spans(records, counts)
        spans.sort(key=lambda s: (s.start, -s.end))
        own = _exclusive(spans)
        if own is None:
            counts["threads_with_ambiguous_overlaps"] += 1
        if broken or (pid, tid) in unreliable:
            own = None
        counts["threads_without_exclusive_duration"] += own is None
        counts["completed_spans"] += len(spans)
        summary = {}
        for i, span in enumerate(spans):
            duration = span.end - span.start
            key = (span.category, span.name)
            if key not in summary:
                summary[key] = dict(
                    pid=pid,
                    tid=tid,
                    category=span.category,
                    name=span.name,
                    count=0,
                    inclusive_us=0,
                    max_us=0,
                    exclusive_us=None if own is None else 0,
                )
            group = summary[key]
            group["count"] += 1
            group["inclusive_us"] += duration
            group["max_us"] = max(group["max_us"], duration)
            if own is not None:
                group["exclusive_us"] += own[i]
        groups.extend(summary.values())
    _check_time(deadline)
    hotspots = heapq.nsmallest(
        limit,
        groups,
        key=lambda g: (-g["inclusive_us"], g["pid"], g["tid"], g["category"], g["name"]),
    )
    for group in hotspots:
        for measure in ("inclusive_us", "exclusive_us", "max_us"):
            if isinstance(group[measure], Decimal):
                group[measure] = float(group[measure])
    return {
        "format": "chrome-trace-event-json",
        "duration_unit": "us",
        "duration_basis": "Elapsed timestamps of observed synchronous slices; nested inclusive times overlap.",
        "source_sha256": reader.digest.hexdigest(),
        **counts,
        "thread_count": len(threads),
        "group_count": len(groups),
        "omitted_groups": len(groups) - len(hotspots),
        "hotspots": hotspots,
    }
