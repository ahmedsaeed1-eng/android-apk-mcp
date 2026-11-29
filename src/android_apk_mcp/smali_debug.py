"""Render standard DEX debug events at the addresses Smali can express."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter

from .dex_reader import DexError
from .project_decompile import _deadline
from .smali_metadata import TYPE, _checked, _literal


def _optional(dex, offset, resolver):
    index, offset = dex.uleb(offset)
    return (resolver(index - 1) if index else None), offset


def _header(dex, offset, signature, static, code, string, spend):
    line, offset = dex.uleb(offset)
    n, offset = dex.uleb(offset)
    types = re.findall(TYPE, signature[1 : signature.index(")")])
    if n != len(types):
        raise DexError("debug_parameter_count")
    params = []
    active = set()
    base = code["registers"] - code["ins"]
    p = 0 if static else 1
    if p:
        active.add(base)
    for typ in types:
        name, offset = _optional(dex, offset, string)
        if name is not None:
            parameter = f"    .param p{p}, {_literal(name)}"
            spend(parameter)
            params.append(parameter)
        width = 2 if typ in {"J", "D"} else 1
        active.add(base + p)
        p += width
    if p != code["ins"]:
        raise DexError("invalid_debug_parameter_registers")
    return params, active, line, offset


def _start_local(dex, offset, reg, extended, string):
    name, offset = _optional(dex, offset, string)
    typ, offset = _optional(dex, offset, dex.type_name)
    generic, offset = _optional(dex, offset, string) if extended else (None, offset)
    directive = f".local v{reg}"
    if name is not None or typ is not None or generic is not None:
        # Smali uses the null token for absent names and V for absent types.
        local_name = "null" if name is None else _literal(name)
        local_type = "V" if typ is None else _checked(typ, TYPE)
        directive += f", {local_name}:{local_type}"
        if generic is not None:
            directive += ", " + _literal(generic)
    return directive, (2 if typ in {"J", "D"} else 1), offset


def _events(dex, offset, line, active, registers, deadline, event_limit, string):
    address = 0
    # DEX debug lifetimes are keyed by the declared starting register, including
    # for a wide value. Only an event on that register replaces its debug entry.
    ended = set()
    for step in range(event_limit):
        if step % 128 == 0:
            _deadline(deadline)
        dex.check_data(offset, 1)
        op = dex.data[offset]
        offset += 1
        reg = None
        if op == 0:
            return
        if op == 1:
            delta, offset = dex.uleb(offset)
            address += delta
            if address > 0xFFFFFFFF:
                raise DexError("debug_address_overflow")
            continue
        if op == 2:
            delta, offset = dex.sleb(offset)
            line += delta
            continue
        if op in {3, 4, 5, 6}:
            reg, offset = dex.uleb(offset)
            if reg >= registers:
                raise DexError("invalid_debug_register")
            if op in {3, 4}:
                directive, width, offset = _start_local(dex, offset, reg, op == 4, string)
                if reg + width > registers:
                    raise DexError("invalid_debug_register")
                active.add(reg)
            elif op == 5:
                if reg not in active:
                    raise DexError("end_of_inactive_local")
                active.remove(reg)
                ended.add(reg)
                directive = f".end local v{reg}"
            else:
                if reg in active or reg not in ended:
                    raise DexError("restart_without_ended_local")
                active.add(reg)
                directive = f".restart local v{reg}"
        elif op == 7:
            directive = ".prologue"
        elif op == 8:
            directive = ".epilogue"
        elif op == 9:
            filename, offset = _optional(dex, offset, string)
            directive = ".source" if filename is None else ".source " + _literal(filename)
        else:
            address += (op - 10) // 15
            if address > 0xFFFFFFFF:
                raise DexError("debug_address_overflow")
            line += -4 + (op - 10) % 15
            if not 0 <= line <= 0x7FFFFFFF:
                raise DexError("invalid_debug_position")
            directive = f".line {line}"
        yield address, directive, reg
    raise DexError("debug_event_limit")


def debug_directives(dex, offset, signature, static, code, deadline, event_limit, text_limit):
    """Return the verified debug prefix, fidelity counters and any stream diagnostic."""
    params = []
    positions = {}
    counts = Counter()
    if not offset:
        return params, positions, counts, None

    starts = [row["offset"] for row in code["instructions"]]
    units = code["instruction_units"]
    boundaries = set(starts) | {units}
    events = []
    unaligned_locals = set()
    error = None

    def string(index):
        return dex.string_literal(index, max_bytes=text_limit)

    def spend(text):
        nonlocal text_limit
        # The already escaped directives are ASCII and share the class output budget.
        text_limit -= len(text) + 1
        if text_limit < 0:
            raise DexError("debug_output_budget")

    try:
        params, active, line, offset = _header(dex, offset, signature, static, code, string, spend)
        for address, directive, reg in _events(
            dex, offset, line, active, code["registers"], deadline, event_limit, string
        ):
            if address > units and directive.startswith(".line "):
                # Optimizers can share a position table across bodies of different sizes.
                counts["trailing_line_positions"] += 1
                continue
            spend(directive)
            events.append((address, directive, reg))
            if reg is not None and address < units and address not in boundaries:
                unaligned_locals.add(reg)
    except DexError as exc:
        # Optional debug data is independent of executable instructions. Retain its
        # verified prefix unless the debug text itself would exhaust the class budget.
        error = str(exc)
        counts["incomplete_debug_streams"] = 1
        if error == "debug_output_budget":
            params.clear()
            events.clear()

    for address, directive, reg in events:
        if address in boundaries and reg not in unaligned_locals:
            positions.setdefault(address, []).append("    " + directive)
            continue
        if address > units:
            anchor = units
            counts["trailing_debug_events"] += 1
        elif address in boundaries:
            # Restart/end can refer to the wrong variable if another change on the
            # same register was unrepresentable. Keep that lifecycle at its exact PCs.
            anchor = address
            counts["dependent_debug_events"] += 1
        else:
            anchor = starts[bisect_right(starts, address) - 1]
            key = (
                "interior_line_positions"
                if directive.startswith(".line ")
                else "interior_debug_events"
            )
            counts[key] += 1
        comment = f"    # DEX debug {directive[1:]} at code-unit offset 0x{address:x}"
        positions.setdefault(anchor, []).append(comment)
    return params, positions, counts, error
