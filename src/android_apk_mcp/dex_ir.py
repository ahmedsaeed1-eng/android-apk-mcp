"""Lift decoded DEX instructions into register statements and basic blocks."""

from __future__ import annotations

from .dex_ssa import register_effects

COMPARISONS = ("==", "!=", "<", ">=", ">", "<=")
ARITHMETIC = {
    "add": "+",
    "sub": "-",
    "mul": "*",
    "div": "/",
    "rem": "%",
    "and": "&",
    "or": "|",
    "xor": "^",
    "shl": "<<",
    "shr": ">>",
    "ushr": ">>>",
    "rsub": "-",
}


def _signed(number: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (number ^ sign) - sign


def _literal(units: list[int]) -> int:
    return sum(unit << (16 * index) for index, unit in enumerate(units))


def _label(offset: int | None) -> str:
    return f"L{offset:04x}" if offset is not None else "<unknown>"


def _constant(opcode: int, units: list[int]) -> str:
    register = units[0] >> 8
    if opcode == 0x12:
        register &= 15
        value = _signed(units[0] >> 12, 4)
    elif opcode in {0x15, 0x19}:
        value = _signed(units[1], 16) << (16 if opcode == 0x15 else 48)
    else:
        value = _signed(_literal(units[1:]), 16 * (len(units) - 1))
    return f"v{register} = {value}"


def _arithmetic(opcode: int, mnemonic: str, units: list[int]) -> str | None:
    operation, _, kind = mnemonic.partition("-")
    symbol = ARITHMETIC.get(operation)
    if symbol is None:
        return None
    dest = units[0] >> 8
    if 0x90 <= opcode <= 0xAF:
        left, right = f"v{units[1] & 255}", f"v{units[1] >> 8}"
    elif 0xB0 <= opcode <= 0xCF:
        dest &= 15
        left, right = f"v{dest}", f"v{units[0] >> 12}"
    elif opcode < 0xD8:
        dest &= 15
        left, right = f"v{units[0] >> 12}", str(_signed(units[1], 16))
    else:
        left, right = f"v{units[1] & 255}", str(_signed(units[1] >> 8, 8))
    if operation == "rsub":
        left, right = right, left
    return f"v{dest} = {left} {symbol} {right}  [{kind.split('/', 1)[0]}]"


def _statement(row: dict) -> str | None:
    opcode = row["opcode"]
    units = row["units"]
    if not units:
        return None
    register = units[0] >> 8
    a, b = register & 15, register >> 4
    if opcode == 0 and units[0] == 0:
        return "nop"
    if 1 <= opcode <= 9:
        format_index = (opcode - 1) % 3
        if format_index == 0:
            return f"v{a} = v{b}"
        if format_index == 1:
            return f"v{register} = v{units[1]}"
        return f"v{units[1]} = v{units[2]}"
    if 0x0A <= opcode <= 0x0C:
        return f"v{register} = result"
    if opcode == 0x0D:
        return f"v{register} = exception"
    if opcode == 0x0E:
        return "return"
    if 0x0F <= opcode <= 0x11:
        return f"return v{register}"
    if 0x12 <= opcode <= 0x19:
        return _constant(opcode, units)
    if opcode in {0x1A, 0x1B, 0x1C}:
        value_type = "type" if opcode == 0x1C else "string"
        return f"v{register} = {value_type}@{_literal(units[1:])}"
    if opcode in {0x1D, 0x1E, 0x27}:
        return f"{row['mnemonic']} v{register}"
    if opcode == 0x1F:
        return f"v{register} = cast<type@{units[1]}>(v{register})"
    if opcode == 0x20:
        return f"v{a} = (v{b} instance-of type@{units[1]})"
    if opcode == 0x21:
        return f"v{a} = length(v{b})"
    if opcode == 0x22:
        return f"v{register} = new type@{units[1]}"
    if opcode == 0x23:
        return f"v{a} = new type@{units[1]}[v{b}]"
    if opcode in {0x28, 0x29, 0x2A}:
        return f"goto {_label(row.get('target'))}"
    if opcode in {0x2B, 0x2C} and "switch_cases" in row:
        cases = ", ".join(
            f"{case['key']}: {_label(case['target'])}" for case in row["switch_cases"]
        )
        return f"switch v{register} [{cases}]"
    if 0x2D <= opcode <= 0x31:
        return f"v{register} = {row['mnemonic']}(v{units[1] & 255}, v{units[1] >> 8})"
    if 0x32 <= opcode <= 0x3D:
        if opcode <= 0x37:
            left, right, comparison = f"v{a}", f"v{b}", COMPARISONS[opcode - 0x32]
        else:
            left, right, comparison = f"v{register}", "0", COMPARISONS[opcode - 0x38]
        return f"if {left} {comparison} {right} goto {_label(row.get('target'))}"
    if 0x44 <= opcode <= 0x51:
        item = f"v{units[1] & 255}[v{units[1] >> 8}]"
        return f"v{register} = {item}" if opcode <= 0x4A else f"{item} = v{register}"
    if 0x52 <= opcode <= 0x5F:
        field = f"v{b}.field@{units[1]}"
        return f"v{a} = {field}" if opcode <= 0x58 else f"{field} = v{a}"
    if 0x60 <= opcode <= 0x6D:
        field = f"static.field@{units[1]}"
        return f"v{register} = {field}" if opcode <= 0x66 else f"{field} = v{register}"
    if 0x6E <= opcode <= 0x72:
        packed = units[2]
        arguments = [(packed >> (i * 4)) & 15 for i in range(4)] + [a]
        values = ", ".join(f"v{value}" for value in arguments[:b])
        return f"{row['mnemonic']} method@{units[1]}({values})"
    if 0x74 <= opcode <= 0x78:
        start = units[2]
        values = f"v{start}..v{start + register - 1}" if register else ""
        return f"{row['mnemonic']} method@{units[1]}({values})"
    if 0x7B <= opcode <= 0x8F:
        op = row["mnemonic"]
        if op.startswith("neg-"):
            return f"v{a} = -v{b}"
        if op.startswith("not-"):
            return f"v{a} = ~v{b}"
        if "-to-" in op:
            return f"v{a} = cast<{op.split('-to-', 1)[1]}>(v{b})"
    if 0x90 <= opcode <= 0xE2:
        return _arithmetic(opcode, row["mnemonic"], units)
    return None


def _edges(row: dict, next_offset: int | None) -> tuple[list[int], bool]:
    opcode = row["opcode"]
    if opcode in {0x28, 0x29, 0x2A}:
        return [row["target"]] if "target" in row else [], True
    if 0x32 <= opcode <= 0x3D or opcode in {0x2B, 0x2C}:
        targets = [case["target"] for case in row.get("switch_cases", ())]
        targets.extend(target for target in (row.get("target"), next_offset) if target is not None)
        return list(dict.fromkeys(targets)), True
    if opcode in {0x0E, 0x0F, 0x10, 0x11, 0x27}:
        return [], True
    return [next_offset] if next_offset is not None else [], False


def lift_method(method: dict) -> dict:
    """Return a bounded, non-optimizing register representation of a decoded method."""
    rows = [
        row for row in method.get("instructions", ()) if row["units"] and not row.get("payload")
    ]
    if not rows:
        status = method.get("status")
        return {
            "status": status if status in {"no_code", "partial", "failed"} else "no_code",
            "blocks": [],
            "lifted": 0,
            "instructions": 0,
        }
    offsets = {row["offset"] for row in rows}
    leaders = {rows[0]["offset"]}
    regions = method.get("exception_regions", ())
    handlers = method.get("exception_handlers", ())
    for region in regions:
        leaders.update((region["start"], region["end"]))
    leaders.update(catch["target"] for handler in handlers for catch in handler["catches"])
    endpoints = {}
    for index, row in enumerate(rows):
        endpoint = row["offset"] + row["width"]
        next_offset = endpoint if endpoint in offsets else None
        edges, boundary = _edges(row, next_offset)
        endpoints[row["offset"]] = (edges, boundary)
        if boundary:
            leaders.update(target for target in edges if target in offsets)
            if index + 1 < len(rows):
                leaders.add(rows[index + 1]["offset"])
        if next_offset is None and index + 1 < len(rows):
            leaders.add(rows[index + 1]["offset"])

    blocks = []
    block = None
    lifted = 0
    last = None
    missing_targets = set()
    region_index = 0
    for row in rows:
        offset = row["offset"]
        if offset in leaders:
            if block is not None:
                block["successors"] = [
                    _label(target) for target in endpoints[last][0] if target in offsets
                ]
            block = {"label": _label(offset), "instructions": []}
            while region_index < len(regions) and regions[region_index]["end"] <= offset:
                region_index += 1
            if region_index < len(regions) and regions[region_index]["start"] <= offset:
                block["exception_handler_offset"] = regions[region_index]["handler_offset"]
            blocks.append(block)
        text = _statement(row)
        if text is not None:
            lifted += 1
        instruction = {"offset": offset, "kind": "lifted" if text is not None else "bytecode"}
        instruction["opcode"] = row["opcode"]
        effects = register_effects(row)
        if effects is not None and all(
            reg < method.get("registers", 65_536) for reg in (*effects["reads"], *effects["writes"])
        ):
            instruction["register_effects"] = effects
        instruction["text"] = text or f"{row['mnemonic']} " + " ".join(
            f"{value:04x}" for value in row["units"]
        )
        if reference := row.get("method_reference"):
            instruction["method_reference"] = reference
            if "declared_target" in reference:
                instruction["text"] += f"  [declared: {reference['declared_target']}]"
            else:
                instruction["text"] += f"  [{reference['reason']}]"
        block["instructions"].append(instruction)
        last = offset
        missing_targets.update(target for target in endpoints[offset][0] if target not in offsets)
    block["successors"] = [_label(target) for target in endpoints[last][0] if target in offsets]

    limitations = []
    if lifted < len(rows):
        limitations.append("Instruction forms outside the lifter remain as bytecode.")
    if method.get("tries_size") and method.get("exception_table_status") != "complete":
        limitations.append("Exception handling could not be fully verified for this method.")
    if missing_targets:
        limitations.append("Some branch targets are outside the decoded instruction range.")
    if any(row.get("switch_case_count", 0) > len(row.get("switch_cases", ())) for row in rows):
        limitations.append("The decoded switch cases were limited.")
    if method.get("status") != "complete":
        limitations.append("The input method was only partially decoded.")
    return {
        "status": "partial" if limitations else "complete",
        "instructions": len(rows),
        "lifted": lifted,
        "blocks": blocks,
        **{
            key: method[key]
            for key in ("exception_table_status", "exception_regions", "exception_handlers")
            if key in method
        },
        "unresolved_targets": sorted(missing_targets),
        "limitations": limitations,
    }
