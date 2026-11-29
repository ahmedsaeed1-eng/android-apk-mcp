"""Render the shared, type-checked integer method body as a standalone Kotlin/JVM file."""

from __future__ import annotations

import re

_INT_METHODS = {"&": "and", "|": "or", "^": "xor", "<<": "shl", ">>": "shr", ">>>": "ushr"}


def _operand(token: str) -> str:
    if re.fullmatch(r"v[0-9]+", token):
        return token
    if re.fullmatch(r"-?(?:0|[1-9][0-9]{0,9})", token) and -(2**31) <= int(token) < 2**31:
        return token
    raise ValueError("Unsupported Kotlin integer operand.")


def _expression(statement: dict) -> str:
    operands = [_operand(token) for token in statement["operands"]]
    operator = statement["operator"]
    if len(operands) == 1:
        value = operands[0]
        if operator is None:
            return value
        if operator == "-":
            return f"-({value})"
        if operator == "~":
            return f"({value}).inv()"
    if len(operands) == 2:
        left, right = operands
        if operator in _INT_METHODS:
            return f"({left}).{_INT_METHODS[operator]}({right})"
        if operator in {"+", "-", "*", "/", "%"}:
            return f"{left} {operator} {right}"
    raise ValueError("Unsupported typed operation for Kotlin source.")


def render_integer_kotlin(body: dict, class_name: str) -> str:
    """Emit a generated wrapper for one admitted static (...Int) -> Int DEX method."""
    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", class_name):
        raise ValueError("Invalid generated Kotlin wrapper name.")
    parameters = body["parameters"]
    statements = body["statements"]
    assigned = {
        item["dest"] for item in statements if item["kind"] == "assign" and not item["declare"]
    }
    signature = []
    lines = []
    for number, register in enumerate(parameters):
        if not re.fullmatch(r"v[0-9]+", register):
            raise ValueError("Invalid Kotlin parameter register.")
        if register in assigned:
            signature.append(f"p{number}: Int")
            lines.append(f"        var {register}: Int = p{number}")
        else:
            signature.append(f"{register}: Int")
    for item in statements:
        if item["kind"] == "assign":
            dest = item["dest"]
            if not re.fullmatch(r"v[0-9]+", dest):
                raise ValueError("Invalid Kotlin destination register.")
            if item["declare"]:
                binding = "var" if dest in assigned else "val"
                lhs = f"{binding} {dest}: Int"
            else:
                lhs = dest
            lines.append(f"        {lhs} = {_expression(item)}")
        elif item["kind"] == "return":
            lines.append(f"        return {_operand(item['operand'])}")
        else:
            raise ValueError("Unsupported statement for Kotlin source.")
    return "\n".join(
        [
            "// Standalone Kotlin/JVM reconstruction of one DEX method.",
            f"object {class_name} {{",
            "    @JvmStatic",
            f"    fun invoke({', '.join(signature)}): Int {{",
            *lines,
            "    }",
            "}",
            "",
        ]
    )
