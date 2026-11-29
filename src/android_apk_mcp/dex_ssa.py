"""Bounded register SSA over the reachable normal-control-flow graph of a DEX method."""

from __future__ import annotations

import time
from collections import deque

from .portable_limits import view_factor

MAX_BLOCKS = 512
MAX_REGS = 1024
MAX_INSTRUCTIONS = 4096
MAX_WORK = 150_000
MAX_PHI_ARGS = 16_384


def register_effects(row: dict) -> dict | None:
    """Return physical Dalvik register words read and written by supported instruction formats."""
    op, units = row["opcode"], row["units"]
    v = units[0] >> 8
    a, b = v & 15, v >> 4
    reads, writes = [], []
    kind, copy = "unknown", None

    def words(reg: int, wide: bool) -> list[int]:
        return [reg, reg + 1] if wide else [reg]

    if op == 0x00 or op == 0x0E or 0x28 <= op <= 0x2A:
        pass
    elif 0x01 <= op <= 0x09:
        fmt = (op - 1) % 3
        if fmt == 0:
            dest, src = a, b
        elif fmt == 1:
            dest, src = v, units[1]
        else:
            dest, src = units[1:3]
        wide = 4 <= op <= 6
        reads, writes = words(src, wide), words(dest, wide)
        copy = src
        kind = "reference" if op >= 7 else "bits64" if wide else "unknown"
    elif 0x0A <= op <= 0x0D:
        writes = words(v, op == 0x0B)
        kind = "reference" if op in (0x0C, 0x0D) else "bits64" if op == 0x0B else "unknown"
    elif 0x0F <= op <= 0x11:
        reads = words(v, op == 0x10)
    elif 0x12 <= op <= 0x1C:
        wide = 0x16 <= op <= 0x19
        writes = words(a if op == 0x12 else v, wide)
        kind = "reference" if op >= 0x1A else "bits64" if wide else "bits32"
    elif op in (0x1D, 0x1E, 0x26, 0x27, 0x2B, 0x2C) or 0x38 <= op <= 0x3D:
        reads = [v]
    elif op == 0x1F:
        reads, writes, kind = [v], [v], "reference"
    elif op in (0x20, 0x21, 0x23):
        reads, writes = [b], [a]
        kind = {0x20: "boolean", 0x21: "int", 0x23: "reference"}[op]
    elif op in (0x22, 0xFE, 0xFF):
        writes, kind = [v], "reference"
    elif op in (0x24, 0xFA, 0xFC) or 0x6E <= op <= 0x72:
        if b > 5:
            return None
        reads = ([(units[2] >> (i * 4)) & 15 for i in range(4)] + [a])[:b]
    elif op in (0x25, 0xFB, 0xFD) or 0x74 <= op <= 0x78:
        if v > 64:  # Bound operand expansion in the serialized register IR.
            return None
        reads = list(range(units[2], units[2] + v))
    elif 0x2D <= op <= 0x31:
        wide = op >= 0x2F
        reads = words(units[1] & 255, wide) + words(units[1] >> 8, wide)
        writes, kind = [v], "int"
    elif 0x32 <= op <= 0x37:
        reads = [a, b]
    elif 0x44 <= op <= 0x6D:
        variant = (op - 0x44) % 7
        category = (op - 0x44) // 7
        kind = ("bits32", "bits64", "reference", "boolean", "byte", "char", "short")[variant]
        address = [units[1] & 255, units[1] >> 8] if category < 2 else [b] if category < 4 else []
        value = words(a if category in (2, 3) else v, variant == 1)
        reads, writes = (value + address, []) if category % 2 else (address, value)
    elif 0x7B <= op <= 0x8F:
        name = row["mnemonic"]
        if "-to-" in name:
            source, kind = name.split("-to-")
        else:
            source = kind = name.split("-")[1]
        reads, writes = words(b, source in ("long", "double")), words(a, kind in ("long", "double"))
    elif 0x90 <= op <= 0xE2:
        operation, typ = row["mnemonic"].split("-", 1)
        kind = typ.split("/")[0]
        wide = kind in ("long", "double")
        if op <= 0xAF:
            dest, left, right = v, units[1] & 255, units[1] >> 8
        elif op < 0xD0:
            dest, left, right = a, a, b
        else:
            dest, left, right = (a, b, None) if op < 0xD8 else (v, units[1] & 255, None)
        reads = words(left, wide)
        if right is not None:
            reads += words(right, wide and operation not in ("shl", "shr", "ushr"))
        writes = words(dest, wide)
    else:
        return None
    return {
        "reads": reads,
        "writes": writes,
        "type": kind,
        **({"copy_from": copy} if copy is not None else {}),
    }


def analyze_ssa(ir: dict, *, deadline: float | None = None, profile: str = "standard") -> dict:
    """Assign SSA values to register words, with pruned phi nodes and conservative types."""
    empty = {"status": "partial", "definitions": [], "phis": [], "blocks": []}
    work = 0
    scale = view_factor(profile)

    def spend(n: int = 1) -> None:
        nonlocal work
        work += n
        if work > MAX_WORK * scale or (deadline is not None and time.monotonic() >= deadline):
            raise ValueError("ssa_work_limit")

    try:
        return _construct(ir, spend, scale)
    except ValueError as error:
        return {**empty, "limitations": [str(error)]}


def _construct(ir: dict, spend, scale: int) -> dict:
    blocks = ir["blocks"]
    if not blocks or len(blocks) > MAX_BLOCKS * scale:
        raise ValueError("ssa_block_limit" if blocks else "no_decoded_body")
    entry = blocks[0]["label"]
    by_label = {b["label"]: b for b in blocks}
    reachable = set()
    pending = [entry]
    while pending:
        spend()
        label = pending.pop()
        if label not in reachable:
            reachable.add(label)
            pending.extend(by_label[label]["successors"])
    order = [b["label"] for b in blocks if b["label"] in reachable]
    pred = {b: [] for b in order}
    pred[entry].append("entry")
    last, live = {}, {}
    registers = set()
    ninsns = 0
    for b in order:
        for succ in by_label[b]["successors"]:
            pred[succ].append(b)
        defined, used = {}, set()
        for ins in by_label[b]["instructions"]:
            ninsns += 1
            eff = ins.get("register_effects")
            if eff is None:
                raise ValueError("unsupported_register_effects")
            spend(1 + len(eff["reads"]) + len(eff["writes"]))
            used.update(v for v in eff["reads"] if v not in defined)
            for v in eff["writes"]:
                defined[v] = f"d{ins['offset']}.v{v}"
        registers.update(defined)
        registers.update(used)
        last[b], live[b] = defined, used
    if len(registers) > MAX_REGS * scale or ninsns > MAX_INSTRUCTIONS * scale:
        raise ValueError("ssa_register_or_instruction_limit")

    # Propagate live-in words backwards. Only a register used across a join needs a phi.
    queue = deque(reversed(order))
    queued = set(order)
    while queue:
        b = queue.popleft()
        queued.discard(b)
        for previous in pred[b]:
            if previous == "entry":
                continue
            spend(1 + len(live[b]))
            more = live[b].difference(last[previous], live[previous])
            if more:
                live[previous].update(more)
                if previous not in queued:
                    queue.append(previous)
                    queued.add(previous)
    initial = {}
    phi_inputs = {}
    types = {}
    copies = {}
    definitions = {}
    virtual = "entry"

    def def_row(key, reg, kind, block, offset, typ):
        definitions[key] = dict(id=key, register=f"v{reg}", kind=kind, block=block, offset=offset)
        types[key] = typ

    def incoming(b, v):
        # Each chain ends at a reaching write, the synthetic entry, or a multi-predecessor join.
        chain = []
        while (b, v) not in initial:
            spend()
            chain.append((b, v))
            if len(pred[b]) > 1:
                value = f"p{b}.v{v}"
                break
            previous = pred[b][0]
            if previous == virtual:
                value = f"in.v{v}"
                if value not in definitions:
                    def_row(value, v, "input", None, None, "unknown")
                break
            if v in last[previous]:
                value = last[previous][v]
                break
            b = previous
        else:
            value = initial[b, v]
        for key in chain:
            initial[key] = value
        return value

    result = []
    arguments = 0
    for b in order:
        if len(pred[b]) > 1:
            for v in sorted(live[b]):
                key = incoming(b, v)
                arguments += len(pred[b])
                if arguments > MAX_PHI_ARGS * scale:
                    raise ValueError("ssa_phi_limit")
                def_row(key, v, "phi", b, None, None)
                operands = {}
                for previous in pred[b]:
                    if previous == virtual:
                        src = f"in.v{v}"
                        def_row(src, v, "input", None, None, "unknown")
                    else:
                        src = last[previous].get(v) or incoming(previous, v)
                    operands[previous] = src
                phi_inputs[key] = operands
        current = {}
        rows = []
        for ins in by_label[b]["instructions"]:
            eff = ins["register_effects"]
            uses = [current.get(v) or incoming(b, v) for v in eff["reads"]]
            ids = []
            for j, v in enumerate(eff["writes"]):
                key = f"d{ins['offset']}.v{v}"
                typ = "high-word" if j else eff["type"]
                if "copy_from" in eff and not j and typ != "reference":
                    copies[key] = uses[j]
                    typ = None
                def_row(key, v, "instruction", b, ins["offset"], typ)
                current[v] = key
                ids.append(key)
            rows.append({"offset": ins["offset"], "uses": uses, "defines": ids})
        result.append({"label": b, "instructions": rows})

    # Remove joins whose non-self inputs denote the very same value.
    alias = {}

    def canonical(value):
        path = []
        while value in alias:
            spend()
            path.append(value)
            value = alias[value]
        for item in path:
            alias[item] = value
        return value

    changed = True
    while changed:
        changed = False
        for key, operands in phi_inputs.items():
            if key in alias:
                continue
            spend(len(operands))
            distinct = {canonical(x) for x in operands.values()} - {key}
            if len(distinct) == 1:
                alias[key] = distinct.pop()
                changed = True
    for key in alias:
        del definitions[key]
        del types[key]
    for block in result:
        for ins in block["instructions"]:
            ins["uses"] = [canonical(x) for x in ins["uses"]]
    phis = [
        {
            "id": key,
            "block": definitions[key]["block"],
            "register": definitions[key]["register"],
            "inputs": {p: canonical(x) for p, x in operands.items()},
        }
        for key, operands in phi_inputs.items()
        if key not in alias
    ]
    sources = {k: [canonical(v)] for k, v in copies.items()}
    sources.update({p["id"]: list(p["inputs"].values()) for p in phis})
    dependents = {}
    for key, inputs in sources.items():
        for value in inputs:
            dependents.setdefault(value, []).append(key)
    queue = deque(sources)
    while queue:
        key = queue.popleft()
        spend(len(sources[key]))
        observed = {types[x] for x in sources[key]} - {None}
        inferred = next(iter(observed)) if len(observed) == 1 else "unknown" if observed else None
        if inferred != types[key]:
            types[key] = inferred
            queue.extend(dependents.get(key, ()))
    for key, definition in definitions.items():
        definition["type"] = types[key] or "unknown"
    for phi in phis:
        phi["type"] = types[phi["id"]] or "unknown"
    notes = []
    if ir.get("status") != "complete":
        notes.append("partial_input_ir")
    if ir.get("exception_table_status"):
        notes.append("exceptional_paths_not_modeled")
    if len(reachable) != len(blocks):
        notes.append("unreachable_normal_blocks_omitted")
    return {
        "status": "partial" if notes else "complete",
        "limitations": notes,
        "definitions": list(definitions.values()),
        "phis": phis,
        "blocks": result,
    }
