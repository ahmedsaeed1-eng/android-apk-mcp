"""Conservative Java-like structuring of verified normal Dalvik control flow."""

from __future__ import annotations

import re

CONDITIONAL = re.compile(r"if (v\d+ (?:==|!=|<=|>=|<|>) (?:v\d+|0)) goto (L[0-9a-f]+)")
GOTO = re.compile(r"goto (L[0-9a-f]+)")
REGISTER = re.compile(r"v(0|[1-9][0-9]*)")
BINARY = re.compile(r"(v\d+) = (v\d+|-?\d+) (>>>|>>|<<|[+*/%&|^-]) (v\d+|-?\d+)  \[int\]")
ASSIGN = re.compile(r"(v\d+) = (v\d+|-?\d+)")
INT_OPCODES = {*range(0x90, 0x9B), *range(0xB0, 0xBB), *range(0xD0, 0xE3)}


def _without_transfer(block):
    ops = [i["text"] for i in block["instructions"]]
    if ops and (GOTO.fullmatch(ops[-1]) or CONDITIONAL.fullmatch(ops[-1])):
        ops.pop()
    return ops


def _lines(statements, indent=""):
    return [indent + statement + ";" for statement in statements]


def _terminal(block):
    text = block["instructions"][-1]["text"]
    return text == "return" or text.startswith(("return v", "throw v"))


def _fallback(ir, reason):
    lines = []
    for block in ir["blocks"]:
        lines.append(block["label"] + ":")
        for ins in block["instructions"]:
            lines.append(f"    {ins['offset']:04x}  {ins['text']}")
        if block["successors"]:
            lines.append("    successors: " + ", ".join(block["successors"]))
        if "exception_handler_offset" in block:
            lines.append(f"    exception handler at {block['exception_handler_offset']}")
    return {
        "status": "listing",
        "reason": reason,
        "lines": lines,
        "diamonds": 0,
        "single_arm": 0,
        "loops": 0,
    }


def structure_method(ir: dict) -> dict:
    """Consume only single-entry proven shapes; any other flow retains every original block."""
    blocks = ir["blocks"]
    if not blocks or ir["status"] != "complete":
        return _fallback(ir, "incomplete_ir")
    if ir.get("exception_regions") or ir.get("exception_table_status") not in {None, "complete"}:
        return _fallback(ir, "exception_control_flow")
    graph = {b["label"]: b for b in blocks}
    if len(graph) != len(blocks) or any(not b["instructions"] for b in blocks):
        return _fallback(ir, "invalid_blocks")
    predecessors = {label: set() for label in graph}
    for b in blocks:
        for successor in b["successors"]:
            if successor not in graph:
                return _fallback(ir, "unknown_successor")
            predecessors[successor].add(b["label"])
    current = blocks[0]["label"]
    seen = set()
    lines = []
    loops = diamonds = single_arm = 0
    while current is not None:
        if current in seen:
            return _fallback(ir, "unstructured_cycle")
        seen.add(current)
        block = graph[current]
        edges = block["successors"]
        last = block["instructions"][-1]["text"]
        branch = CONDITIONAL.fullmatch(last)
        if not branch:
            jump = GOTO.fullmatch(last)
            if last.startswith(("switch ", "if ", "goto ")) and not jump:
                return _fallback(ir, "unsupported_transfer")
            if len(edges) > 1 or (jump and edges != [jump[1]]):
                return _fallback(ir, "inconsistent_control_flow")
            if bool(edges) == _terminal(block):
                return _fallback(ir, "missing_or_invalid_terminator")
            lines.extend(_lines(_without_transfer(block)))
            current = edges[0] if edges else None
            continue
        condition, taken = branch.groups()
        if len(edges) != 2 or len(set(edges)) != 2 or taken not in edges:
            return _fallback(ir, "inconsistent_conditional")
        other = next(edge for edge in edges if edge != taken)
        # If one successor returns directly to the header, it is the single-entry
        # body. Retain header computations inside the while on every iteration.
        loop_arm = next(
            (
                arm
                for arm in edges
                if arm not in seen
                and graph[arm]["successors"] == [current]
                and predecessors[arm] == {current}
            ),
            None,
        )
        if loop_arm is not None:
            lines.append("while (true) {")
            lines.extend(_lines(_without_transfer(block), "    "))
            stop = condition if loop_arm == other else f"!({condition})"
            lines.append(f"    if ({stop}) break;")
            lines.extend(_lines(_without_transfer(graph[loop_arm]), "    "))
            lines.append("}")
            seen.add(loop_arm)
            loops += 1
            current = other if loop_arm == taken else taken
            continue
        # One successor may be the join itself. The other is a conditional
        # region only if there is no independent predecessor or transfer.
        middle = next(
            (
                arm
                for arm, join in ((taken, other), (other, taken))
                if arm not in seen
                and join not in seen
                and predecessors[arm] == {current}
                and graph[arm]["successors"] == [join]
            ),
            None,
        )
        if middle is not None:
            lines.extend(_lines(_without_transfer(block)))
            test = condition if middle == taken else f"!({condition})"
            lines.append(f"if ({test}) {{")
            lines.extend(_lines(_without_transfer(graph[middle]), "    "))
            lines.append("}")
            seen.add(middle)
            single_arm += 1
            current = other if middle == taken else taken
            continue
        # Both arms must be exclusive, single-entry, and reconverge at the same
        # join; two verified terminal arms are also a complete if/else.
        arms = [graph[taken], graph[other]]
        if any(a["label"] in seen or predecessors[a["label"]] != {current} for a in arms):
            return _fallback(ir, "nonexclusive_branch")
        first, second = (a["successors"] for a in arms)
        if first != second or len(first) > 1 or any(bool(first) == _terminal(a) for a in arms):
            return _fallback(ir, "nonconvergent_branch")
        lines.extend(_lines(_without_transfer(block)))
        lines.append(f"if ({condition}) {{")
        lines.extend(_lines(_without_transfer(arms[0]), "    "))
        lines.append("} else {")
        lines.extend(_lines(_without_transfer(arms[1]), "    "))
        lines.append("}")
        seen.update((taken, other))
        diamonds += 1
        current = first[0] if first else None
    if seen != set(graph):
        return _fallback(ir, "unreachable_or_unrepresented_blocks")
    return {
        "status": "structured",
        "lines": lines,
        "diamonds": diamonds,
        "single_arm": single_arm,
        "loops": loops,
    }


def integer_body(method: dict) -> dict | None:
    """Emit a standalone equivalent for a strict straight-line static int signature."""
    ir = method["ir"]
    # Native/synchronized methods require runtime behavior unavailable here.
    flags = method.get("access_flags", 0)
    signature = method["identifier"].partition(";->")[2]
    proto = re.fullmatch(r"[^<(]+\((I*)\)I", signature)
    if (
        not proto
        or not flags & 8
        or flags & (0x20 | 0x100 | 0x20000)
        or ir["status"] != "complete"
        or len(ir["blocks"]) != 1
        or ir.get("exception_regions")
        or ir.get("exception_table_status") not in {None, "complete"}
    ):
        return None
    block = ir["blocks"][0]
    if block["successors"]:
        return None
    incoming = method.get("ins")
    registers = method.get("registers")
    if (
        incoming != len(proto[1])
        or len(proto[1]) > 255
        or not isinstance(registers, int)
        or not incoming <= registers <= 256
    ):
        return None
    parameters = [f"v{i}" for i in range(registers - incoming, registers)]
    assigned = set(parameters)
    statements = []
    returned = False
    for row in block["instructions"]:
        code = row.get("opcode")
        text = row["text"]
        if returned or row["kind"] != "lifted":
            return None
        if code == 0 and text == "nop":
            continue
        if code == 0x0F and (ret := re.fullmatch(r"return (v\d+)", text)):
            if ret[1] not in assigned:
                return None
            statements.append({"kind": "return", "operand": ret[1]})
            returned = True
            continue
        if code in {1, 2, 3, 0x12, 0x13, 0x14, 0x15} and (move := ASSIGN.fullmatch(text)):
            dest, source = move.groups()
            operands = [source]
            operator = None
        elif code in INT_OPCODES and (op := BINARY.fullmatch(text)):
            dest, left, operator, right = op.groups()
            operands = [left, right]

        else:
            return None
        if int(dest[1:]) >= registers or any(
            REGISTER.fullmatch(item) and item not in assigned for item in operands
        ):
            return None
        statements.append(
            {
                "kind": "assign",
                "dest": dest,
                "declare": dest not in assigned,
                "operands": operands,
                "operator": operator,
            }
        )
        assigned.add(dest)
    if not returned:
        return None
    return {"parameters": parameters, "statements": statements}


def render_integer_java(body: dict, class_name: str) -> str:
    parameters = ", ".join("int " + p for p in body["parameters"])
    lines = [
        f"public final class {class_name} {{",
        f"    public static int invoke({parameters}) {{",
    ]
    for item in body["statements"]:
        if item["kind"] == "return":
            lines.append(f"        return {item['operand']};")
        else:
            decl = "int " if item["declare"] else ""
            operator = item["operator"]
            expression = (
                (" " + operator + " ").join(item["operands"]) if operator else item["operands"][0]
            )
            lines.append(f"        {decl}{item['dest']} = {expression};")
    return "\n".join([*lines, "    }", "}", ""])
