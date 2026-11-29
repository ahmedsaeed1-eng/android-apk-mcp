"""Enumerate definitions from ordinary DEX files without reading method bodies."""

from __future__ import annotations

import math
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import NamedTuple

from .dex_reader import MAX_DEX_BYTES, MAX_INSTRUCTIONS, VERSIONS, DexError, _Dex

MAX_CLASSES = 65_536
MAX_MEMBER_DEFINITIONS = 262_144
MAX_OUTPUT_ITEMS = 10_000
MAX_OUTPUT_BYTES = 2 * 1024**2
SCAN_SECONDS = 3


@dataclass(frozen=True)
class DexScanLimits:
    dex_bytes: int
    output_items: int
    identifier_bytes: int
    scan_seconds: int
    method_instructions: int


def dex_scan_limits(profile: str) -> DexScanLimits:
    if profile == "standard":
        return DexScanLimits(
            dex_bytes=MAX_DEX_BYTES,
            output_items=MAX_OUTPUT_ITEMS,
            identifier_bytes=MAX_OUTPUT_BYTES,
            scan_seconds=SCAN_SECONDS,
            method_instructions=MAX_INSTRUCTIONS,
        )
    if profile == "large":
        return DexScanLimits(
            dex_bytes=512 * 1024**2,
            output_items=131_072,
            identifier_bytes=32 * 1024**2,
            scan_seconds=300,
            method_instructions=32_768,
        )
    raise ValueError("Choose the standard or large analysis profile.")


class _ScanLimit(DexError):
    """A definition scan reached its local time or work limit."""


class _Definition(NamedTuple):
    kind: str
    owner: int
    signature: int = 0
    name: int = 0
    access_flags: int = 0
    code_offset: int = 0


def _input_issue(data: bytes, *, max_bytes: int | None = None) -> str | None:
    if len(data) > (MAX_DEX_BYTES if max_bytes is None else max_bytes):
        return "dex_size_limit"
    if len(data) < 8 or data[:4] != b"dex\n" or data[7] != 0:
        return "malformed_dex"
    if data[4:7].decode("ascii", errors="replace") not in VERSIONS:
        return "unsupported_dex_version"
    if data[40:44] == b"\x12\x34\x56\x78":
        return "unsupported_dex_byte_order"
    return None


def _classes(dex: _Dex, deadline: float) -> list[tuple[int, int]]:
    _, count, _ = dex.tables["classes"]
    if count > MAX_CLASSES:
        raise _ScanLimit("definition_scan_limit_reached")
    rows = []
    types = set()
    for index in range(count):
        if index % 256 == 0 and time.monotonic() >= deadline:
            raise _ScanLimit("definition_scan_time_limit")
        offset = dex.item("classes", index)
        (type_index,) = dex.unpack("I", offset)
        dex.item("types", type_index)
        if type_index in types:
            raise DexError("DEX repeats a class definition.")
        types.add(type_index)
        (class_data_offset,) = dex.unpack("I", offset + 24)
        rows.append((type_index, class_data_offset))
    return rows


def _definitions(
    dex: _Dex, classes: list[tuple[int, int]], deadline: float
) -> Iterator[_Definition]:
    checked = 0
    for type_index, offset in classes:
        if time.monotonic() >= deadline:
            raise _ScanLimit("definition_scan_time_limit")
        yield _Definition("class", type_index)
        if not offset:
            continue
        counts = []
        for _ in range(4):
            count, offset = dex.uleb(offset)
            counts.append(count)
        if checked + sum(counts) > MAX_MEMBER_DEFINITIONS:
            raise _ScanLimit("definition_scan_limit_reached")
        for kind, amounts in (("field", counts[:2]), ("method", counts[2:])):
            table = "fields" if kind == "field" else "methods"
            if sum(amounts) > dex.tables[table][1]:
                raise DexError("DEX definition count exceeds its reference table.")
            seen = set()
            for count in amounts:
                member_index = 0
                for _ in range(count):
                    if checked % 256 == 0 and time.monotonic() >= deadline:
                        raise _ScanLimit("definition_scan_time_limit")
                    checked += 1
                    delta, offset = dex.uleb(offset)
                    flags, offset = dex.uleb(offset)
                    code_offset = 0
                    if kind == "method":
                        code_offset, offset = dex.uleb(offset)
                    member_index += delta
                    if member_index in seen:
                        raise DexError("DEX repeats a member definition.")
                    seen.add(member_index)
                    owner, signature, name = dex.unpack("HHI", dex.item(table, member_index))
                    if owner != type_index:
                        raise DexError("DEX member owner does not match the class definition.")
                    dex.item("types" if kind == "field" else "protos", signature)
                    dex.item("strings", name)
                    yield _Definition(kind, type_index, signature, name, flags, code_offset)


def _identifier(dex: _Dex, definition: _Definition, class_name: str | None) -> str:
    if definition.kind == "class":
        identifier = dex.type_name(definition.owner)
        if not identifier.startswith("L") or not identifier.endswith(";"):
            raise DexError("Invalid DEX class descriptor.")
    elif definition.kind == "field":
        identifier = (
            f"{class_name}->{dex.name(definition.name)}:{dex.type_name(definition.signature)}"
        )
    else:
        identifier = (
            f"{class_name}->{dex.name(definition.name)}{dex.descriptor(definition.signature)}"
        )
    if any(ord(char) < 32 for char in identifier):
        raise DexError("Invalid control character in a DEX identifier.")
    return identifier


def inventory_dex(
    data: bytes, *, max_items: int, profile: str = "standard", deadline: float | None = None
) -> dict:
    """Return bounded DEX class and member definitions plus verified structural counts."""
    if type(max_items) is not int or max_items < 0:
        raise ValueError("Use a nonnegative integer DEX inventory item limit.")
    if deadline is not None and (
        type(deadline) not in (int, float)
        or (type(deadline) is float and not math.isfinite(deadline))
    ):
        raise ValueError("Use a finite monotonic DEX deadline.")
    items = []
    report = {
        "items": items,
        "total_classes": None,
        "total_methods": None,
        "total_fields": None,
        "complete": False,
    }
    limits = dex_scan_limits(profile)
    if reason := _input_issue(data, max_bytes=limits.dex_bytes):
        return {**report, "reason": reason}

    local_deadline = time.monotonic() + limits.scan_seconds
    deadline = min(deadline, local_deadline) if deadline is not None else local_deadline
    field_count = method_count = output_bytes = 0
    limit = min(max_items, limits.output_items)
    output_limit = None
    invalid_identifier = False
    class_name = None
    try:
        dex = _Dex(data)
        dex.tables["fields"] = dex.table(80, 8)
        classes = _classes(dex, deadline)
        report["total_classes"] = len(classes)
        for definition in _definitions(dex, classes, deadline):
            kind = definition.kind
            method_count += kind == "method"
            field_count += kind == "field"
            if len(items) >= limit:
                output_limit = output_limit or "item_limit_reached"
            if output_limit:
                continue
            try:
                if kind == "class":
                    class_name = None
                if kind != "class" and class_name is None:
                    continue
                identifier = _identifier(dex, definition, class_name)
                if kind == "class":
                    class_name = identifier
            except DexError:
                invalid_identifier = True
                continue
            output_bytes += len(identifier.encode("utf-8"))
            if output_bytes > limits.identifier_bytes:
                output_limit = "identifier_output_limit_reached"
                continue
            items.append({"kind": kind, "identifier": identifier})
    except _ScanLimit as error:
        return {**report, "reason": str(error)}
    except DexError:
        return {**report, "reason": "malformed_dex"}
    report.update(total_methods=method_count, total_fields=field_count)
    reason = "invalid_definition_identifier" if invalid_identifier else output_limit
    if reason:
        return {**report, "reason": reason}
    return {**report, "complete": True}
