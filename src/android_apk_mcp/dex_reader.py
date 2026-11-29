"""Read standard DEX method definitions and Dalvik instructions without an external engine."""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from pathlib import Path

# AOSP Dalvik bytecode and instruction formats. Widths are in 16-bit code units.
# https://source.android.com/docs/core/runtime/dalvik-bytecode
# https://source.android.com/docs/core/runtime/instruction-formats
_OPCODE_GROUPS = (
    (0x00, 1, "nop move"),
    (0x02, 2, "move/from16"),
    (0x03, 3, "move/16"),
    (0x04, 1, "move-wide"),
    (0x05, 2, "move-wide/from16"),
    (0x06, 3, "move-wide/16"),
    (0x07, 1, "move-object"),
    (0x08, 2, "move-object/from16"),
    (0x09, 3, "move-object/16"),
    (
        0x0A,
        1,
        "move-result move-result-wide move-result-object move-exception "
        "return-void return return-wide return-object const/4",
    ),
    (0x13, 2, "const/16"),
    (0x14, 3, "const"),
    (0x15, 2, "const/high16 const-wide/16"),
    (0x17, 3, "const-wide/32"),
    (0x18, 5, "const-wide"),
    (0x19, 2, "const-wide/high16 const-string"),
    (0x1B, 3, "const-string/jumbo"),
    (0x1C, 2, "const-class"),
    (0x1D, 1, "monitor-enter monitor-exit"),
    (0x1F, 2, "check-cast instance-of"),
    (0x21, 1, "array-length"),
    (0x22, 2, "new-instance new-array"),
    (0x24, 3, "filled-new-array filled-new-array/range fill-array-data"),
    (0x27, 1, "throw goto"),
    (0x29, 2, "goto/16"),
    (0x2A, 3, "goto/32 packed-switch sparse-switch"),
    (
        0x2D,
        2,
        "cmpl-float cmpg-float cmpl-double cmpg-double cmp-long if-eq if-ne if-lt "
        "if-ge if-gt if-le if-eqz if-nez if-ltz if-gez if-gtz if-lez",
    ),
    (
        0x44,
        2,
        "aget aget-wide aget-object aget-boolean aget-byte aget-char aget-short "
        "aput aput-wide aput-object aput-boolean aput-byte aput-char aput-short "
        "iget iget-wide iget-object iget-boolean iget-byte iget-char iget-short "
        "iput iput-wide iput-object iput-boolean iput-byte iput-char iput-short "
        "sget sget-wide sget-object sget-boolean sget-byte sget-char sget-short "
        "sput sput-wide sput-object sput-boolean sput-byte sput-char sput-short",
    ),
    (0x6E, 3, "invoke-virtual invoke-super invoke-direct invoke-static invoke-interface"),
    (
        0x74,
        3,
        "invoke-virtual/range invoke-super/range invoke-direct/range "
        "invoke-static/range invoke-interface/range",
    ),
    (
        0x7B,
        1,
        "neg-int not-int neg-long not-long neg-float neg-double "
        "int-to-long int-to-float int-to-double long-to-int long-to-float long-to-double "
        "float-to-int float-to-long float-to-double double-to-int double-to-long double-to-float "
        "int-to-byte int-to-char int-to-short",
    ),
    (
        0x90,
        2,
        "add-int sub-int mul-int div-int rem-int and-int or-int xor-int shl-int shr-int ushr-int "
        "add-long sub-long mul-long div-long rem-long and-long or-long xor-long shl-long shr-long ushr-long "
        "add-float sub-float mul-float div-float rem-float add-double sub-double mul-double div-double rem-double",
    ),
    (
        0xD0,
        2,
        "add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 "
        "xor-int/lit16 add-int/lit8 rsub-int/lit8 mul-int/lit8 div-int/lit8 rem-int/lit8 and-int/lit8 "
        "or-int/lit8 xor-int/lit8 shl-int/lit8 shr-int/lit8 ushr-int/lit8",
    ),
    (0xFA, 4, "invoke-polymorphic invoke-polymorphic/range"),
    (0xFC, 3, "invoke-custom invoke-custom/range"),
    (0xFE, 2, "const-method-handle const-method-type"),
)
OPCODES = {
    start + index: (name, width)
    for start, width, names in _OPCODE_GROUPS
    for index, name in enumerate(names.split())
}
OPCODES.update({code + 0x20: (f"{OPCODES[code][0]}/2addr", 1) for code in range(0x90, 0xB0)})
PAYLOADS = {
    0x0100: "packed-switch-payload",
    0x0200: "sparse-switch-payload",
    0x0300: "fill-array-data-payload",
}
VERSIONS = {"035", "037", "038", "039", "040"}
MAX_DEX_BYTES = 128 * 1024**2
MAX_TABLE_ITEMS = 1_000_000
MAX_NAME_BYTES = 2048
MAX_LITERAL_BYTES = 2 * 1024**2
_FOUR_BYTE_UTF8 = re.compile(rb"[\xf0-\xff]")
MAX_PARAMETERS = 255
MAX_DESCRIPTOR_BYTES = 4096
MAX_METHODS = 200
MAX_INSTRUCTIONS = 4096
MAX_METHOD_UNITS = 256 * 1024
MAX_SWITCH_CASES = 128
MAX_REPORTED_SWITCH_CASES = 1024
# Count try ranges, handler lists and catch clauses across each reader instance.
MAX_EXCEPTION_RECORDS = 8192
MAX_EXCEPTION_TYPE_BYTES = 1024**2
MAX_CALL_TARGETS = 4096
MAX_CALL_TARGET_BYTES = 2 * 1024**2
LARGE_CALL_TARGETS = 65_536  # Standard invoke instructions carry a 16-bit method index.
LARGE_CALL_TARGET_BYTES = 64 * 1024**2


class DexError(ValueError):
    """A requested DEX structure is out of bounds or malformed."""


class _Dex:
    def __init__(self, data: bytes, *, large_references: bool = False):
        self.data = data
        self.exception_records_left = MAX_EXCEPTION_RECORDS
        self.exception_type_bytes_left = MAX_EXCEPTION_TYPE_BYTES
        self.call_targets: dict[int, tuple[dict, int]] = {}
        self.max_call_targets = LARGE_CALL_TARGETS if large_references else MAX_CALL_TARGETS
        self.call_target_bytes_left = (
            LARGE_CALL_TARGET_BYTES if large_references else MAX_CALL_TARGET_BYTES
        )
        size, header, endian = self.unpack("III", 32)
        if size != len(data) or header != 112 or endian != 0x12345678:
            raise DexError("Invalid standard DEX header size, file size or byte order.")
        self.data_size, self.data_offset = self.unpack("II", 104)
        if self.data_size:
            self.check(self.data_offset, self.data_size)
        self.tables = {
            key: self.table(offset, width)
            for key, offset, width in (
                ("strings", 56, 4),
                ("types", 64, 4),
                ("protos", 72, 12),
                ("methods", 88, 8),
                ("classes", 96, 32),
            )
        }

    def check(self, offset: int, size: int) -> None:
        if not 0 <= offset <= len(self.data) or not 0 <= size <= len(self.data) - offset:
            raise DexError("DEX structure is outside the file.")

    def check_data(self, offset: int, size: int) -> None:
        self.check(offset, size)
        if offset < self.data_offset or offset + size > self.data_offset + self.data_size:
            raise DexError("DEX structure is outside the data section.")

    def unpack(self, layout: str, offset: int) -> tuple[int, ...]:
        layout = "<" + layout
        self.check(offset, struct.calcsize(layout))
        return struct.unpack_from(layout, self.data, offset)

    def table(self, header_offset: int, width: int) -> tuple[int, int, int]:
        count, offset = self.unpack("II", header_offset)
        if count > MAX_TABLE_ITEMS or (count and (offset < 112 or offset % 4)):
            raise DexError("DEX table count or offset is outside the supported range.")
        self.check(offset, count * width)
        return offset, count, width

    def item(self, table: str, index: int) -> int:
        offset, count, width = self.tables[table]
        if not 0 <= index < count:
            raise DexError(f"DEX {table} index is outside the table.")
        return offset + index * width

    def uleb(self, offset: int) -> tuple[int, int]:
        value = 0
        for shift in range(0, 35, 7):
            self.check_data(offset, 1)
            byte = self.data[offset]
            offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                if value > 0xFFFFFFFF:
                    break
                return value, offset
        raise DexError("Invalid DEX ULEB128 value.")

    def sleb(self, offset: int) -> tuple[int, int]:
        value = 0
        for shift in range(0, 35, 7):
            self.check_data(offset, 1)
            byte = self.data[offset]
            offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                if byte & 64:
                    value -= 1 << (shift + 7)
                if -(1 << 31) <= value < (1 << 31):
                    return value, offset
                break
        raise DexError("Invalid DEX SLEB128 value.")

    def name(self, index: int) -> str:
        return self._string(index, MAX_NAME_BYTES, identifier=True)

    def string_literal(self, index: int, max_bytes: int = MAX_LITERAL_BYTES) -> str:
        """Read a DEX string value, preserving all UTF-16 code units for Smali."""
        return self._string(index, max_bytes, identifier=False)

    def _string(self, index: int, max_bytes: int, *, identifier: bool) -> str:
        (offset,) = self.unpack("I", self.item("strings", index))
        units, offset = self.uleb(offset)
        boundary = min(offset + max_bytes + 1, self.data_offset + self.data_size)
        end = self.data.find(b"\0", offset, boundary)
        if end < 0:
            if identifier:
                raise DexError("DEX identifier is not terminated within the name limit.")
            raise DexError("DEX string literal is not terminated within the string budget.")
        kind = "identifier" if identifier else "string literal"
        data = self.data[offset:end]
        # DEX encodes supplementary characters as a pair of three-byte surrogate units.
        if _FOUR_BYTE_UTF8.search(data):
            raise DexError(f"Invalid modified UTF-8 DEX {kind}.")
        try:
            text = data.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
            utf16 = text.encode("utf-16-le", "surrogatepass")
            if len(utf16) != units * 2:
                raise DexError(f"DEX {kind} length does not match its declaration.")
            return utf16.decode("utf-16-le", errors="replace" if identifier else "surrogatepass")
        except UnicodeError as error:
            raise DexError(f"Invalid modified UTF-8 DEX {kind}.") from error

    def type_name(self, index: int) -> str:
        (name_index,) = self.unpack("I", self.item("types", index))
        return self.name(name_index)

    def descriptor(self, index: int) -> str:
        _, return_index, offset = self.unpack("III", self.item("protos", index))
        parameters = []
        return_type = self.type_name(return_index)
        byte_count = 2 + len(return_type.encode("utf-8"))
        if offset:
            self.check_data(offset, 4)
            (count,) = self.unpack("I", offset)
            if count > MAX_PARAMETERS:
                raise DexError("DEX prototype exceeds the supported parameter count.")
            self.check_data(offset + 4, count * 2)
            for item in self.unpack(f"{count}H", offset + 4):
                parameter = self.type_name(item)
                byte_count += len(parameter.encode("utf-8"))
                if byte_count > MAX_DESCRIPTOR_BYTES:
                    raise DexError("DEX prototype exceeds the supported descriptor length.")
                parameters.append(parameter)
        return f"({''.join(parameters)}){return_type}"

    def method_reference(self, index: int) -> dict:
        """Resolve the declared method ID; dynamic dispatch can select another implementation."""
        if index not in self.call_targets:
            if len(self.call_targets) >= self.max_call_targets or not self.call_target_bytes_left:
                return {"index": index, "reason": "call_target_limit"}
            reference = {"index": index}
            byte_count = 0
            try:
                owner, proto, name = self.unpack("HHI", self.item("methods", index))
                class_name = self.type_name(owner)
                target = f"{class_name}->{self.name(name)}{self.descriptor(proto)}"
                if not class_name.startswith(("L", "[")) or any(ord(c) < 32 for c in target):
                    raise DexError("Invalid declared method reference.")
                byte_count = len(target.encode("utf-8"))
                if byte_count <= self.call_target_bytes_left:
                    reference["declared_target"] = target
                else:
                    reference["reason"] = "call_target_limit"
                    byte_count = 0
            except DexError:
                reference["reason"] = "invalid_method_reference"
            self.call_targets[index] = reference, byte_count
        reference, byte_count = self.call_targets[index]
        if byte_count > self.call_target_bytes_left:
            return {"index": index, "reason": "call_target_limit"}
        self.call_target_bytes_left -= byte_count
        return reference

    def definitions(
        self, class_filter: str | None, name_filter: str | None, descriptor_filter: str | None
    ) -> Iterator[dict]:
        _, classes, _ = self.tables["classes"]
        examined = 0
        for index in range(classes):
            class_index, _, _, _, _, _, offset, _ = self.unpack("8I", self.item("classes", index))
            if not offset:
                continue
            class_name = self.type_name(class_index)
            if class_filter is not None and class_name != class_filter:
                continue
            counts = []
            for _ in range(4):
                count, offset = self.uleb(offset)
                counts.append(count)
            static, instance, direct, virtual = counts
            examined += sum(counts)
            if examined > MAX_TABLE_ITEMS:
                raise DexError("DEX class-data item limit reached.")
            for _ in range(static + instance):
                _, offset = self.uleb(offset)
                _, offset = self.uleb(offset)
            for amount in (direct, virtual):
                method_id = 0
                for position in range(amount):
                    increment, offset = self.uleb(offset)
                    flags, offset = self.uleb(offset)
                    code_offset, offset = self.uleb(offset)
                    if position and not increment:
                        raise DexError("DEX class data repeats a method.")
                    method_id += increment
                    owner, proto, name_index = self.unpack("HHI", self.item("methods", method_id))
                    if owner != class_index:
                        raise DexError("DEX method owner does not match the class definition.")
                    name = self.name(name_index)
                    if name_filter is not None and name != name_filter:
                        continue
                    descriptor = self.descriptor(proto)
                    if descriptor_filter is not None and descriptor != descriptor_filter:
                        continue
                    yield dict(
                        index=method_id,
                        class_descriptor=class_name,
                        name=name,
                        descriptor=descriptor,
                        access_flags=flags,
                        code_offset=code_offset,
                    )


def _signed(number: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (number ^ sign) - sign


def _long(units: tuple[int, ...], offset: int) -> int:
    return units[offset] | (units[offset + 1] << 16)


def _payload(units: tuple[int, ...], offset: int) -> int:
    if offset % 2 or not 0 <= offset + 1 < len(units):
        raise DexError("Invalid or truncated Dalvik payload header.")
    kind, count = units[offset : offset + 2]
    if kind == 0x0100:
        width = 4 + count * 2
    elif kind == 0x0200:
        width = 2 + count * 4
    elif kind == 0x0300:
        if offset + 4 > len(units) or count not in (1, 2, 4, 8):
            raise DexError("Invalid Dalvik array payload layout.")
        width = 4 + (count * _long(units, offset + 2) + 1) // 2
    else:
        raise DexError("Unsupported Dalvik payload identifier.")
    if width > len(units) - offset:
        raise DexError("Truncated Dalvik payload.")
    return width


def _branches(
    record: dict,
    units: tuple[int, ...],
    offset: int,
    opcode: int,
    cases_left: int,
    switch_limit: int = MAX_SWITCH_CASES,
) -> None:
    if opcode == 0x28:
        record["target"] = offset + _signed(units[offset] >> 8, 8)
    elif opcode == 0x29 or 0x32 <= opcode <= 0x3D:
        record["target"] = offset + _signed(units[offset + 1], 16)
    elif opcode == 0x2A:
        record["target"] = offset + _signed(_long(units, offset + 1), 32)
    elif opcode in (0x26, 0x2B, 0x2C):
        target = offset + _signed(_long(units, offset + 1), 32)
        record["payload_target"] = target
        expected = {0x26: 0x0300, 0x2B: 0x0100, 0x2C: 0x0200}[opcode]
        if not 0 <= target < len(units) or units[target] != expected:
            raise DexError("Invalid Dalvik payload target.")
        _payload(units, target)
        if opcode != 0x26:
            count = units[target + 1]
            record["switch_case_count"] = count
            record["switch_cases"] = []
            for index in range(min(count, switch_limit, cases_left)):
                if opcode == 0x2B:
                    key = _signed(_long(units, target + 2), 32) + index
                    relative = _long(units, target + 4 + index * 2)
                else:
                    key = _signed(_long(units, target + 2 + index * 2), 32)
                    relative = _long(units, target + 2 + count * 2 + index * 2)
                destination = offset + _signed(relative, 32)
                if not 0 <= destination < len(units):
                    raise DexError("Dalvik switch target is outside this method.")
                record["switch_cases"].append({"key": key, "target": destination})
    if "target" in record and not 0 <= record["target"] < len(units):
        raise DexError("Dalvik branch target is outside this method.")


class _ExceptionLimit(DexError):
    pass


def _exception_table(
    dex: _Dex, start: int, count: int, size: int, instructions: set[int], payloads: set[int]
) -> dict:
    """Read one code_item's ordered try ranges and shared handler lists (DEX format)."""
    origin = start + count * 8
    dex.check_data(start, count * 8 + 1)
    handlers_count, pos = dex.uleb(origin)
    if count + handlers_count > dex.exception_records_left:
        raise _ExceptionLimit()
    dex.exception_records_left -= count + handlers_count
    handlers = []
    handler_offsets = set()
    for _ in range(handlers_count):
        relative = pos - origin
        signed_count, pos = dex.sleb(pos)
        clauses = abs(signed_count) + (signed_count <= 0)
        if clauses > dex.exception_records_left:
            raise _ExceptionLimit()
        dex.exception_records_left -= clauses
        catches = []
        for clause in range(clauses):
            descriptor = None
            if clause < abs(signed_count):
                type_index, pos = dex.uleb(pos)
                descriptor = dex.type_name(type_index)
                if not re.fullmatch(r"L[^;\x00-\x1f]+;", descriptor):
                    raise DexError("Invalid DEX catch type descriptor.")
                type_bytes = len(descriptor.encode("utf-8"))
                if type_bytes > dex.exception_type_bytes_left:
                    raise _ExceptionLimit()
                dex.exception_type_bytes_left -= type_bytes
            target, pos = dex.uleb(pos)
            if target not in instructions:
                raise DexError("Invalid DEX catch handler instruction address.")
            catches.append({"type": descriptor, "target": target})
        handlers.append({"offset": relative, "catches": catches})
        handler_offsets.add(relative)

    regions = []
    previous_end = 0
    for position in range(start, origin, 8):
        begin, length, handler = dex.unpack("IHH", position)
        end = begin + length
        if (
            begin < previous_end
            or not length
            or begin not in instructions
            or (end != size and end not in instructions and end not in payloads)
            or handler not in handler_offsets
        ):
            raise DexError("Invalid DEX protected range or handler offset.")
        regions.append({"start": begin, "end": end, "handler_offset": handler})
        previous_end = end
    return {
        "exception_table_status": "complete",
        "exception_regions": regions,
        "exception_handlers": handlers,
    }


def _code(
    dex: _Dex,
    offset: int,
    version: str,
    limit: int,
    cases_left: int,
    *,
    switch_limit: int = MAX_SWITCH_CASES,
) -> dict:
    if not offset:
        return {"status": "no_code", "instructions": []}
    if offset % 4:
        raise DexError("DEX code item is not aligned.")
    dex.check_data(offset, 16)
    registers, ins, outs, tries, _, size = dex.unpack("4H2I", offset)
    if registers < ins:
        raise DexError("DEX code item has fewer registers than incoming arguments.")
    dex.check_data(offset + 16, size * 2)
    instructions = []
    result = dict(
        registers=registers,
        ins=ins,
        outs=outs,
        tries_size=tries,
        instruction_units=size,
        instructions=instructions,
        status="complete",
    )
    if tries:
        result["exception_table_status"] = "unverified"
    if size > MAX_METHOD_UNITS:
        return {**result, "status": "partial", "diagnostic": "method_code_unit_limit"}
    units = dex.unpack(f"{size}H", offset + 16)
    position = 0
    while position < len(units):
        if len(instructions) >= limit:
            return {**result, "status": "partial", "diagnostic": "instruction_limit_reached"}
        word = units[position]
        opcode = word & 255
        try:
            if opcode == 0 and word:
                width = _payload(units, position)
                mnemonic = PAYLOADS[word]
                # Publish the payload header without materializing literal arrays.
                header_width = 2 if word == 0x0200 else 4
                raw = list(units[position : position + header_width])
            else:
                if (
                    opcode not in OPCODES
                    or (opcode >= 0xFA and version < "038")
                    or (opcode >= 0xFE and version < "039")
                ):
                    return {
                        **result,
                        "status": "partial",
                        "diagnostic": "unsupported_opcode",
                        "unsupported_opcode": opcode,
                        "unsupported_offset": position,
                    }
                mnemonic, width = OPCODES[opcode]
                if width > len(units) - position:
                    raise DexError("Truncated Dalvik instruction.")
                raw = list(units[position : position + width])
            record = dict(offset=position, opcode=opcode, mnemonic=mnemonic, width=width, units=raw)
            if opcode == 0 and word:
                record["payload"] = True
            else:
                _branches(record, units, position, opcode, cases_left, switch_limit)
                if 0x6E <= opcode <= 0x72 or 0x74 <= opcode <= 0x78:
                    reference = dex.method_reference(raw[1])
                    record["method_reference"] = reference
                    if "reason" in reference:
                        result.update(status="partial", diagnostic=reference["reason"])
                cases = len(record.get("switch_cases", []))
                cases_left -= cases
                if cases < record.get("switch_case_count", 0):
                    result.update(status="partial", diagnostic="switch_case_limit_reached")
            instructions.append(record)
            position += width
        except DexError as error:
            return {
                **result,
                "status": "partial",
                "diagnostic": str(error),
                "error_offset": position,
            }
    instruction_starts = {row["offset"] for row in instructions if not row.get("payload")}
    payload_starts = {row["offset"] for row in instructions if row.get("payload")}
    for row in instructions:
        targets = [case["target"] for case in row.get("switch_cases", [])]
        if "target" in row:
            targets.append(row["target"])
        if any(target not in instruction_starts for target in targets) or (
            "payload_target" in row and row["payload_target"] not in payload_starts
        ):
            return {
                **result,
                "status": "partial",
                "diagnostic": "invalid_instruction_target",
                "error_offset": row["offset"],
            }
    if tries:
        insn_end = offset + 16 + size * 2
        try_start = insn_end + (size % 2) * 2
        try:
            if size % 2 and dex.unpack("H", insn_end)[0] != 0:
                raise DexError("Invalid DEX try table alignment padding.")
            result.update(
                _exception_table(dex, try_start, tries, size, instruction_starts, payload_starts)
            )
        except _ExceptionLimit:
            result.update(
                status="partial",
                exception_table_status="limited",
                diagnostic="exception_table_limit",
            )
        except DexError as error:
            result.update(status="partial", exception_table_status="invalid", diagnostic=str(error))
    return result


def inspect_dex_code(
    path: Path,
    limit: int = 20,
    *,
    class_descriptor: str | None = None,
    method_name: str | None = None,
    method_descriptor: str | None = None,
    instruction_limit: int = MAX_INSTRUCTIONS,
) -> dict:
    """Inspect bounded method definitions and instructions in a selected local DEX."""
    if not 1 <= limit <= MAX_METHODS or not 1 <= instruction_limit <= MAX_INSTRUCTIONS:
        raise ValueError(
            f"Use a method limit from 1 to {MAX_METHODS} and an instruction limit from 1 to {MAX_INSTRUCTIONS}."
        )
    report = {"engine": "builtin-dex", "status": "complete", "methods": [], "truncated": False}
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_DEX_BYTES:
            raise DexError("Expected a staged regular DEX file within the reader size limit.")
        with path.open("rb") as stream:
            binary = stream.read(MAX_DEX_BYTES + 1)
        if len(binary) > MAX_DEX_BYTES:
            raise DexError("DEX file exceeds the reader size limit.")
        if re.fullmatch(rb"dex\n[0-9]{3}\x00", binary[:8]) is None:
            raise DexError("Expected a standard DEX magic value.")
        version = binary[4:7].decode("ascii")
        report["version"] = version
        if version not in VERSIONS:
            return {**report, "status": "unsupported", "diagnostic": "unsupported_dex_version"}
        if binary[40:44] == bytes.fromhex("12345678"):
            return {**report, "status": "unsupported", "diagnostic": "unsupported_dex_byte_order"}
        dex = _Dex(binary)
        remaining = instruction_limit
        cases_left = MAX_REPORTED_SWITCH_CASES
        for method in dex.definitions(class_descriptor, method_name, method_descriptor):
            if len(report["methods"]) >= limit:
                report["truncated"] = True
                break
            try:
                method.update(_code(dex, method["code_offset"], version, remaining, cases_left))
            except DexError as error:
                method.update(status="failed", diagnostic=str(error), instructions=[])
            remaining -= len(method["instructions"])
            cases_left -= sum(len(row.get("switch_cases", [])) for row in method["instructions"])
            report["methods"].append(method)
    except DexError as error:
        return {
            **report,
            "status": "partial" if report["methods"] else "failed",
            "diagnostic": str(error),
        }
    except OSError:
        return {**report, "status": "failed", "diagnostic": "dex_input_unavailable"}
    report["truncated"] |= any(
        method.get("diagnostic")
        in (
            "switch_case_limit_reached",
            "instruction_limit_reached",
            "method_code_unit_limit",
            "call_target_limit",
            "exception_table_limit",
        )
        for method in report["methods"]
    )
    if not report["methods"]:
        if any(item is not None for item in (class_descriptor, method_name, method_descriptor)):
            report["status"] = "not_found"
    elif report["truncated"] or any(
        method["status"] in ("partial", "failed") for method in report["methods"]
    ):
        report["status"] = "partial"
    return report
