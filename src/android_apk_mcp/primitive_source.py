"""Translate fully represented, receiver-independent primitive method bodies into JVM source."""

from __future__ import annotations

import re

from .dex_structure import ASSIGN, BINARY, INT_OPCODES
from .kotlin_source import _expression
from .portable_limits import view_factor

_SIMPLE = {0, 1, 2, 3, 0x0E, 0x0F, *range(0x12, 0x16), *range(0x28, 0x2B), *range(0x32, 0x3E)}
_SIGNATURE = re.compile(r"[^<(]+\(([IZ]*)\)([IZV])")
_RETURN = re.compile(r"return (v\d+)")


def primitive_sources(
    method: dict, flow: dict, ssa: dict, owner: str, *, profile: str = "standard"
) -> tuple[str, str] | None:
    """Use the verified structured order and accept only operations with exact int semantics."""
    max_lines = min(3200, 800 * view_factor(profile))
    if (
        flow["status"] != "structured"
        or ssa["status"] != "complete"
        or len(flow["lines"]) > max_lines
    ):
        return None
    signature = method["identifier"].partition(";->")[2]
    match = _SIGNATURE.fullmatch(signature)
    flags = method["access_flags"]
    if not match or flags & (0x20 | 0x100 | 0x400 | 0x20000):
        return None
    parameters, result = match.groups()
    registers = method["registers"]
    instance = not flags & 8
    if len(parameters) + int(instance) != method["ins"] or not method["ins"] <= registers <= 256:
        return None
    args = {f"v{r}": t for r, t in enumerate(parameters, registers - len(parameters))}
    if any(d["kind"] == "input" and d["register"] not in args for d in ssa["definitions"]):
        return None

    if result == "Z" and "I" in parameters:
        return None
    used = set()
    for block in method["ir"]["blocks"]:
        for op in block["instructions"]:
            code = op["opcode"]
            if op["kind"] != "lifted" or code not in _SIMPLE | INT_OPCODES:
                return None
            if code in {0x0E, 0x0F} and (code == 0x0E) != (result == "V"):
                return None
            if result == "Z":
                if code in INT_OPCODES:
                    return None
                if 0x12 <= code <= 0x15 and op["text"].split(" = ")[-1] not in {"0", "1"}:
                    return None
            effects = op["register_effects"]
            used.update(effects["reads"])
            used.update(effects["writes"])
    if any(r < 0 or r >= registers for r in used):
        return None

    java_types = {"I": "int", "Z": "boolean", "V": "void"}
    kt_types = {"I": "Int", "Z": "Boolean", "V": "Unit"}
    java_args = ", ".join(f"{java_types[t]} p{r[1:]}" for r, t in args.items())
    kt_args = ", ".join(f"p{r[1:]}: {kt_types[t]}" for r, t in args.items())
    java = [
        f"public final class {owner} {{",
        f"    public static {java_types[result]} invoke({java_args}) {{",
    ]
    kotlin = [
        f"object {owner} {{",
        "    @JvmStatic",
        f"    fun invoke({kt_args}): {kt_types[result]} {{",
    ]
    for number in sorted(used):
        reg = f"v{number}"
        param = f"p{number}"
        jvalue = kvalue = param if reg in args else "0"
        if args.get(reg) == "Z":
            jvalue, kvalue = f"{param} ? 1 : 0", f"if ({param}) 1 else 0"
        java.append(f"        int {reg} = {jvalue};")
        kotlin.append(f"        var {reg}: Int = {kvalue}")

    for line in flow["lines"]:
        text = line.strip().removesuffix(";")
        indent = "        " + line[: len(line) - len(line.lstrip())]
        if binary := BINARY.fullmatch(text):
            dest, left, operator, right = binary.groups()
            jline = f"{dest} = {left} {operator} {right};"
            kexpr = _expression({"operands": [left, right], "operator": operator})
            kline = f"{dest} = {kexpr}"
        elif ASSIGN.fullmatch(text) or text == "return":
            jline, kline = text + ";", text
        elif ret := _RETURN.fullmatch(text):
            expression = ret[1] + (" != 0" if result == "Z" else "")
            jline, kline = "return " + expression + ";", "return " + expression
        elif text == "nop":
            continue
        elif text.startswith("if (") or text in {"while (true) {", "} else {", "}"}:
            jline, kline = line.strip(), text
        else:
            return None
        java.append(indent + jline)
        kotlin.append(indent + kline)
    return "\n".join([*java, "    }", "}", ""]), "\n".join([*kotlin, "    }", "}", ""])
