"""Lift selected ranges of DEX method definitions without re-reading each method's file."""

from __future__ import annotations

import math
import time
from collections.abc import Iterator

from .dex_inventory import (
    _classes,
    _definitions,
    _identifier,
    _input_issue,
    _ScanLimit,
    dex_scan_limits,
)
from .dex_ir import lift_method
from .dex_reader import MAX_REPORTED_SWITCH_CASES, DexError, _code, _Dex

ACC_NATIVE = 0x0100
ACC_ABSTRACT = 0x0400
CODE_FIELDS = ("registers", "ins", "outs", "tries_size", "instruction_units")


def _notice(status: str, reason: str) -> dict:
    return {
        "identifier": None,
        "status": status,
        "reason": reason,
        "instruction_count": 0,
        "ir": None,
    }


def iter_dex_ir(
    data: bytes,
    *,
    max_methods: int,
    max_instructions: int,
    deadline: float,
    profile: str = "standard",
) -> Iterator[dict]:
    """Yield bounded method IR in definition order, with an optional file-level notice.

    ``deadline`` uses ``time.monotonic()``. An ``identifier`` of ``None`` denotes a
    file-level notice. ``instruction_count`` includes consumed payload records.
    Literal string-pool values are never resolved for the IR.
    """
    if type(max_methods) is not int or max_methods < 0:
        raise ValueError("Use a nonnegative integer DEX method limit.")
    if type(max_instructions) is not int or max_instructions < 0:
        raise ValueError("Use a nonnegative integer DEX instruction limit.")
    if type(deadline) not in (float, int) or (
        type(deadline) is float and not math.isfinite(deadline)
    ):
        raise ValueError("Use a finite monotonic DEX deadline.")
    limits = dex_scan_limits(profile)
    current = time.monotonic()
    if current >= deadline:
        yield _notice("skipped", "definition_scan_time_limit")
        return
    deadline = min(deadline, current + limits.scan_seconds)
    if reason := _input_issue(data, max_bytes=limits.dex_bytes):
        status = "unsupported" if reason.startswith("unsupported_") else "failed"
        yield _notice(status, reason)
        return

    pending_switches = MAX_REPORTED_SWITCH_CASES
    method_limit = min(max_methods, limits.output_items)
    methods_seen = 0
    owner = None
    invalid_identifiers = False
    version = data[4:7].decode("ascii")
    try:
        dex = _Dex(data, large_references=profile == "large")
        dex.tables["fields"] = dex.table(80, 8)
        classes = _classes(dex, deadline)
        for definition in _definitions(dex, classes, deadline):
            if definition.kind == "class":
                owner = None
                try:
                    owner = _identifier(dex, definition, None)
                except DexError:
                    invalid_identifiers = True
                continue
            if definition.kind != "method":
                continue
            if methods_seen >= method_limit:
                yield _notice("partial", "method_limit_reached")
                return
            methods_seen += 1
            if owner is None:
                continue
            try:
                identifier = _identifier(dex, definition, owner)
            except DexError:
                invalid_identifiers = True
                continue
            row = {
                "identifier": identifier,
                "access_flags": definition.access_flags,
                "code_offset": definition.code_offset,
                "instruction_count": 0,
                "ir": None,
            }
            bodyless = definition.access_flags & (ACC_NATIVE | ACC_ABSTRACT)
            if bodyless and definition.code_offset:
                yield {**row, "status": "failed", "reason": "unexpected_code_for_bodyless_method"}
                continue
            if not definition.code_offset:
                kind = (
                    "native_method"
                    if bodyless & ACC_NATIVE
                    else "abstract_method" if bodyless else "no_code_item"
                )
                yield {**row, "status": "no_code", "reason": kind}
                continue
            if not max_instructions:
                yield {**row, "status": "skipped", "reason": "instruction_limit_reached"}
                continue
            if time.monotonic() >= deadline:
                yield _notice("partial", "definition_scan_time_limit")
                return
            try:
                decoded = _code(
                    dex,
                    definition.code_offset,
                    version,
                    min(max_instructions, limits.method_instructions),
                    pending_switches,
                )
            except DexError as error:
                yield {**row, "status": "failed", "reason": str(error)}
                continue
            instruction_count = len(decoded["instructions"])
            max_instructions -= instruction_count
            pending_switches -= sum(
                len(instruction.get("switch_cases", ())) for instruction in decoded["instructions"]
            )
            ir = lift_method(decoded)
            reason = decoded.get("diagnostic")
            if ir["status"] == "no_code":
                reason = reason or "empty_code_item"
            if ir["status"] == "partial":
                reason = reason or "register_ir_partial"
            yield {
                **row,
                **{field: decoded[field] for field in CODE_FIELDS if field in decoded},
                "status": ir["status"],
                "instruction_count": instruction_count,
                "ir": ir if ir["instructions"] else None,
                **({"reason": reason} if reason else {}),
            }
    except _ScanLimit as error:
        yield _notice("partial", str(error))
        return
    except DexError:
        yield _notice("partial" if methods_seen else "failed", "malformed_dex")
        return
    if invalid_identifiers:
        yield _notice("partial", "invalid_definition_identifier")
