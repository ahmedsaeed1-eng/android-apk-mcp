"""Read selected AArch64 instructions from an Android ELF, without loading the library."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import NamedTuple

from .native_analysis import (
    MAX_STRING_TABLE,
    SHT_DYNSYM,
    SHT_STRTAB,
    SHT_SYMTAB,
    ElfError,
    ElfReader,
    _read_elf,
    _string,
)

MAX_INSTRUCTIONS = 4096
MAX_SYMBOL_SCAN = 128 * 1024
MAX_SYMBOL_NAME = 1024
SYMBOL = struct.Struct("<IBBHQQ")
WORD = struct.Struct("<I")
CONDITIONS = (
    "eq",
    "ne",
    "cs",
    "cc",
    "mi",
    "pl",
    "vs",
    "vc",
    "hi",
    "ls",
    "ge",
    "lt",
    "gt",
    "le",
    "al",
    "nv",
)
SHF_EXECINSTR = 4
PF_X = 1
STT_FUNC = 2
ADDRESS_MASK = (1 << 64) - 1


class Instruction(NamedTuple):
    mnemonic: str
    operands: str
    operation: str
    flow: str = "next"
    target: int | None = None


class CodeRange(NamedTuple):
    section: dict
    address: int
    size: int
    symbol: str | None = None


def _signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _reg(index: int, width: int, *, stack: bool = False) -> str:
    if index == 31:
        return ("sp" if width == 64 else "wsp") if stack else ("xzr" if width == 64 else "wzr")
    return f"{'x' if width == 64 else 'w'}{index}"


def _branch(word: int, pc: int) -> Instruction | None:
    if word & 0x7C000000 == 0x14000000:
        call = bool(word >> 31)
        target = (pc + 4 * _signed(word & 0x3FFFFFF, 26)) & ADDRESS_MASK
        flow = "call" if call else "jump"
        return Instruction("bl" if call else "b", hex(target), f"{flow} {target:#x}", flow, target)

    if word & 0xFF000010 == 0x54000000:
        condition = CONDITIONS[word & 15]
        target = (pc + 4 * _signed((word >> 5) & 0x7FFFF, 19)) & ADDRESS_MASK
        if condition == "nv":
            return None
        if condition == "al":
            return Instruction("b.al", hex(target), f"jump {target:#x}", "jump", target)
        return Instruction(
            f"b.{condition}",
            hex(target),
            f"if NZCV.{condition}: jump {target:#x}",
            "conditional_jump",
            target,
        )

    group = word & 0x7E000000
    if group in {0x34000000, 0x36000000}:
        nonzero = bool(word & (1 << 24))
        reg = _reg(word & 31, 64 if word >> 31 else 32)
        comparison = "!=" if nonzero else "=="
        if group == 0x34000000:
            target = (pc + 4 * _signed((word >> 5) & 0x7FFFF, 19)) & ADDRESS_MASK
            mnemonic = "cbnz" if nonzero else "cbz"
            operands = f"{reg}, {target:#x}"
            test = reg
        else:
            target = (pc + 4 * _signed((word >> 5) & 0x3FFF, 14)) & ADDRESS_MASK
            bit = ((word >> 26) & 32) | ((word >> 19) & 31)
            mnemonic = "tbnz" if nonzero else "tbz"
            operands = f"{reg}, #{bit}, {target:#x}"
            test = f"bit({reg}, {bit})"
        return Instruction(
            mnemonic,
            operands,
            f"if {test} {comparison} 0: jump {target:#x}",
            "conditional_jump",
            target,
        )

    forms = {
        0xD61F0000: ("br", "indirect_jump"),
        0xD63F0000: ("blr", "indirect_call"),
        0xD65F0000: ("ret", "return"),
    }
    form = forms.get(word & 0xFFFFFC1F)
    if form is not None:
        mnemonic, flow = form
        reg = _reg((word >> 5) & 31, 64)
        return Instruction(mnemonic, reg, f"{flow} {reg}", flow)
    return None


def _arithmetic(word: int, pc: int) -> Instruction | None:
    width = 64 if word >> 31 else 32
    destination = word & 31
    if word & 0x1F800000 == 0x11000000:
        subtract = bool(word & (1 << 30))
        flags = bool(word & (1 << 29))
        lhs = _reg((word >> 5) & 31, width, stack=True)
        rhs = ((word >> 10) & 0xFFF) << (12 if word & (1 << 22) else 0)
        rd = _reg(destination, width, stack=not flags)
        formula = f"{lhs} {'-' if subtract else '+'} {rhs:#x}"
        if flags and destination == 31:
            return Instruction(
                "cmp" if subtract else "cmn", f"{lhs}, #{rhs:#x}", f"NZCV <- {formula}"
            )
        mnemonic = ("sub" if subtract else "add") + ("s" if flags else "")
        effect = f"{rd} = {formula}" + ("; update NZCV" if flags else "")
        return Instruction(mnemonic, f"{rd}, {lhs}, #{rhs:#x}", effect)

    if word & 0x1F800000 == 0x12800000:
        opcode, shift = (word >> 29) & 3, 16 * ((word >> 21) & 3)
        if opcode == 1 or shift >= width:
            return None
        rd = _reg(destination, width)
        literal = (word >> 5) & 0xFFFF
        bits = literal << shift
        if opcode == 0:
            mnemonic, value = "movn", f"{(~bits) & ((1 << width) - 1):#x}"
        elif opcode == 2:
            mnemonic, value = "movz", f"{bits:#x}"
        else:
            mnemonic, value = "movk", f"replace_16_bits({rd}, {shift}, {literal:#x})"
        operands = f"{rd}, #{literal:#x}" + (f", lsl #{shift}" if shift else "")
        effect = f"{rd} = {value}" if destination != 31 else "discard result"
        return Instruction(mnemonic, operands, effect)

    if word & 0x1F000000 == 0x10000000:
        page = bool(word >> 31)
        imm = _signed((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21)
        value = (((pc & ~0xFFF) + (imm << 12)) if page else pc + imm) & ADDRESS_MASK
        rd = _reg(destination, 64)
        effect = f"{rd} = {value:#x}" if destination != 31 else "discard result"
        return Instruction("adrp" if page else "adr", f"{rd}, {value:#x}", effect)
    return None


def _memory_effect(load: bool, register: str, memory: str) -> str:
    if not load:
        return f"{memory} = {register}"
    if register in {"xzr", "wzr"}:
        return f"read {memory} and discard"
    return f"{register} = {memory}"


def _memory(word: int) -> Instruction | None:
    if word & 0x3F000000 == 0x39000000:
        size = 1 << (word >> 30)
        opcode = (word >> 22) & 3
        if opcode not in {0, 1}:
            return None
        load = opcode == 1
        reg = _reg(word & 31, 64 if size == 8 else 32)
        base = _reg((word >> 5) & 31, 64, stack=True)
        displacement = ((word >> 10) & 0xFFF) * size
        address = base if not displacement else f"{base} + {displacement:#x}"
        mnemonic = ("ldr" if load else "str") + ({1: "b", 2: "h"}.get(size, ""))
        memory = f"mem{8 * size}[{address}]"
        operation = _memory_effect(load, reg, memory)
        operands = f"{reg}, [{base}{f', #{displacement:#x}' if displacement else ''}]"
        return Instruction(mnemonic, operands, operation)

    if word & 0x3E000000 != 0x28000000:
        return None
    mode = (word >> 23) & 3
    opcode = word >> 30
    if not mode or opcode not in {0, 2}:
        return None
    size = 8 if opcode == 2 else 4
    rt, rt2, rn = word & 31, (word >> 10) & 31, (word >> 5) & 31
    load = bool(word & (1 << 22))
    if (mode != 2 and rn != 31 and rn in {rt, rt2}) or (load and rt == rt2):
        return None
    first, second = _reg(rt, 8 * size), _reg(rt2, 8 * size)
    base = _reg(rn, 64, stack=True)
    displacement = _signed((word >> 15) & 0x7F, 7) * size
    doc = f"{base}, #{displacement}"
    update = f"{base} = {base} + ({displacement})"
    address = f"{base} + ({displacement})" if mode == 2 and displacement else base
    memory = (f"mem{8 * size}[{address}]", f"mem{8 * size}[{address} + {size}]")
    transfers = [_memory_effect(load, r, m) for r, m in zip((first, second), memory, strict=True)]
    if mode == 3:
        transfers.insert(0, update)
    elif mode == 1:
        transfers.append(update)
    operand = f"[{base}], #{displacement}" if mode == 1 else f"[{doc}]" + ("!" if mode == 3 else "")
    return Instruction(
        "ldp" if load else "stp", f"{first}, {second}, {operand}", "; ".join(transfers)
    )


def _decode(word: int, pc: int) -> Instruction:
    result = _branch(word, pc) or _arithmetic(word, pc) or _memory(word)
    if result is not None:
        return result
    if word == 0xD503201F:
        return Instruction("nop", "", "no operation")
    return Instruction(".word", hex(word), "instruction not decoded by this reader", "unknown")


def _mapped_offset(detail: dict, selected: CodeRange) -> int | None:
    section = selected.section
    relative = selected.address - section["address"]
    if (
        not section["has_file_data"]
        or not section["flags"] & SHF_EXECINSTR
        or selected.address % 4
        or selected.size < 4
        or selected.size % 4
        or not 0 <= relative <= section["size"] - selected.size
    ):
        return None
    offset = section["offset"] + relative
    for load in detail["load_segments"]:
        delta = selected.address - load["address"]
        if (
            load["flags"] & PF_X
            and 0 <= delta <= load["file_size"] - selected.size
            and load["offset"] + delta == offset
        ):
            return offset
    return None


def _function(reader: ElfReader, detail: dict, symbol: str | None) -> CodeRange | None:
    sections = detail["sections"]
    remaining = MAX_SYMBOL_SCAN
    tables = sorted(
        (item for item in sections if item["type_id"] in {SHT_SYMTAB, SHT_DYNSYM}),
        key=lambda item: item["type_id"] != SHT_SYMTAB,
    )
    for table in tables:
        link = table["link"]
        if (
            not 1 <= link <= len(sections)
            or table["entry_size"] != SYMBOL.size
            or table["size"] % SYMBOL.size
        ):
            continue
        strings = sections[link - 1]
        if strings["type_id"] != SHT_STRTAB or strings["size"] > MAX_STRING_TABLE:
            continue
        names = reader.read(strings["offset"], strings["size"])
        count = min(table["size"] // SYMBOL.size, remaining)
        remaining -= count
        data = reader.read(table["offset"], count * SYMBOL.size)
        for name, info, _visibility, index, address, size in SYMBOL.iter_unpack(data):
            if info & 15 != STT_FUNC or not 1 <= index <= len(sections):
                continue
            try:
                label = _string(names, name)
            except ElfError:
                continue
            if not 1 <= len(label) <= MAX_SYMBOL_NAME or (symbol is not None and label != symbol):
                continue
            selected = CodeRange(sections[index - 1], address, size, label)
            if _mapped_offset(detail, selected) is not None:
                return selected
        if not remaining:
            break
    return None


def inspect_native_code(
    path: Path, *, symbol: str | None = None, instruction_limit: int = 256
) -> dict:
    """Read one AArch64 function, or an explicitly labeled executable-section sample."""
    if type(instruction_limit) is not int or not 1 <= instruction_limit <= MAX_INSTRUCTIONS:
        raise ValueError(f"Use an instruction limit from 1 to {MAX_INSTRUCTIONS}.")
    if symbol is not None and not 1 <= len(symbol) <= MAX_SYMBOL_NAME:
        raise ValueError("Use a nonempty ELF function symbol of up to 1024 characters.")
    report = {"engine": "aarch64_reader", "status": "unsupported"}
    detail = _read_elf(path, None)
    if (detail["elf_class"], detail["machine_id"], detail["endianness"]) != (64, 183, "little"):
        return {**report, "diagnostic": "requires_little_endian_aarch64_elf"}
    if detail["binary_type"] not in {"ET_DYN", "ET_EXEC"}:
        return {**report, "diagnostic": "requires_a_linked_elf"}

    with path.open("rb") as stream:
        reader = ElfReader(stream)
        selected = _function(reader, detail, symbol)
        if selected is None and symbol is not None:
            return {**report, "status": "unavailable", "diagnostic": "function_symbol_not_found"}
        if selected is None:
            sections = sorted(detail["sections"], key=lambda section: section["name"] != ".text")
            for section in sections:
                candidate = CodeRange(section, section["address"], section["size"] & ~3)
                if _mapped_offset(detail, candidate) is not None:
                    selected = candidate
                    break
        if selected is None:
            return {**report, "status": "unavailable", "diagnostic": "no_executable_section_range"}
        offset = _mapped_offset(detail, selected)
        assert offset is not None  # Selection always checks the mapping.
        code = reader.read(offset, min(selected.size, instruction_limit * WORD.size))

    instructions = []
    for index, (word,) in enumerate(WORD.iter_unpack(code)):
        address = selected.address + WORD.size * index
        instruction = _decode(word, address)
        item = {"address": hex(address), "word": f"0x{word:08x}", **instruction._asdict()}
        if instruction.target is not None:
            item["target"] = hex(instruction.target)
        instructions.append(item)
    decoded = sum(item["flow"] != "unknown" for item in instructions)
    return {
        **report,
        "status": (
            "partial"
            if decoded < len(instructions) or selected.symbol is None or len(code) < selected.size
            else "complete"
        ),
        "selection": {
            "kind": (
                "symbol_function" if selected.symbol is not None else "executable_section_sample"
            ),
            "symbol": selected.symbol,
            "section": selected.section["name"],
            "address": hex(selected.address),
            "range_bytes": selected.size,
            "read_bytes": len(code),
        },
        "coverage": {
            "decoded": decoded,
            "unknown": len(instructions) - decoded,
            "truncated": len(code) < selected.size,
        },
        "instructions": instructions,
        "scope": "Local ARM64 instruction and register-effect reading for one selected range. The output uses virtual ELF addresses and leaves unsupported instructions explicit.",
    }
