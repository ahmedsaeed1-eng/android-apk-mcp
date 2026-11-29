"""Render aligned DEX switch and primitive array payloads without moving any code units."""

from __future__ import annotations

import struct

from .dex_reader import DexError, _signed
from .project_decompile import _deadline


def payload_labels(instructions: list[dict], labels: set[int]) -> dict[int, list[dict]]:
    """Index each switch table by its unique referring PC. Its target deltas use that PC."""
    switches = {}
    for row in instructions:
        if "payload_target" not in row:
            continue
        target = row["payload_target"]
        labels.add(target)
        if row["opcode"] == 0x26:
            continue
        if target in switches:
            # Smali assigns the offsets in each switch table to a single switch instruction.
            raise DexError("shared_switch_payload")
        cases = row["switch_cases"]
        if len(cases) != row["switch_case_count"]:
            raise DexError("incomplete_switch_cases")
        previous = None
        for case in cases:
            key = case["key"]
            if not -(1 << 31) <= key < 1 << 31 or (previous is not None and previous >= key):
                raise DexError("invalid_switch_keys")
            previous = key
            labels.add(case["target"])
        switches[target] = cases
    if any(
        row.get("payload") and row["units"][0] in {0x0100, 0x0200} and row["offset"] not in switches
        for row in instructions
    ):
        raise DexError("unreferenced_switch_payload")
    return switches


def payload_lines(dex, code_start, row, switches, registers, deadline):
    if "payload_target" in row:
        register = row["units"][0] >> 8
        if register >= registers:
            raise DexError("invalid_register")
        yield f"    {row['mnemonic']} v{register}, :pc_{row['payload_target']:x}"
        return
    units = row["units"]
    if units[0] in {0x0100, 0x0200}:
        cases = switches[row["offset"]]
        if units[0] == 0x0100:
            first = _signed(units[2] | (units[3] << 16), 32)
            if not cases and first != 0:
                # The assembler normalizes an empty packed table's first key to zero.
                raise DexError("noncanonical_empty_packed_switch")
            yield f"    .packed-switch {first:#x}"
            for case in cases:
                yield f"        :pc_{case['target']:x}"
            yield "    .end packed-switch"
        else:
            yield "    .sparse-switch"
            for case in cases:
                yield f"        {case['key']:#x} -> :pc_{case['target']:x}"
            yield "    .end sparse-switch"
        return

    width = units[1]
    count = units[2] | (units[3] << 16)
    start = code_start + 2 * (row["offset"] + 4)
    end = start + count * width
    if (count * width) % 2 and dex.data[end] != 0:
        raise DexError("nonzero_array_payload_padding")
    fmt, suffix = {1: ("<b", "t"), 2: ("<h", "s"), 4: ("<i", ""), 8: ("<q", "L")}[width]
    yield f"    .array-data {width}"
    for i in range(count):
        if i % 256 == 0:
            _deadline(deadline)
        (value,) = struct.unpack_from(fmt, dex.data, start + i * width)
        yield f"        {value:#x}{suffix}"
    yield "    .end array-data"
