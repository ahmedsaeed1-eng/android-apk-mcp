"""Inspect the ELF metadata of staged Android libraries without loading native code."""

from __future__ import annotations

import json
import re
import struct
import time
from collections.abc import Iterable
from pathlib import Path

from .elf_identity import (
    ABI_MACHINES,
    PT_LOAD,
    ElfError,
    ElfReader,
    Program,
    Section,
    read_build_id,
    read_elf_tables,
)

MACHINES = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
NATIVE_MEMBER = re.compile(r"lib/([^/]+)/[^/]+\.so")
MAX_LIBRARIES = 512
MAX_DYNAMIC_ENTRIES = 4096
MAX_STRING_TABLE = 4 * 1024**2
MAX_STRING = 4096
MAX_RECORDED_NAMES = 512 * 1024
MAX_SYMBOLS = 128 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024**2
MAX_TOTAL_BYTES = 32 * 1024**2
TOTAL_TIMEOUT_SECONDS = 60

PT_DYNAMIC, PT_INTERP = 2, 3
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME = 0, 1, 5, 10, 14
SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS, SHT_DYNSYM = 2, 3, 8, 11


def _string(data: bytes, offset: int) -> str:
    if not 0 <= offset < len(data):
        raise ElfError("ELF string offset is outside its table.")
    end = data.find(b"\0", offset, offset + MAX_STRING + 1)
    if end < 0:
        raise ElfError("ELF string is not terminated within the supported size.")
    return data[offset:end].decode("utf-8", errors="replace")


def _strings(data: bytes, offsets: Iterable[int]) -> list[str]:
    names = []
    total = 0
    for offset in offsets:
        name = _string(data, offset)
        total += len(name)
        if total > MAX_RECORDED_NAMES:
            raise ElfError("ELF name inventory exceeds the supported size.")
        names.append(name)
    return names


def _dynamic(reader: ElfReader, programs: list[Program], order: str, bits: int) -> dict:
    dynamic = next((entry for entry in programs if entry.type == PT_DYNAMIC), None)
    if dynamic is None:
        return {"present": False, "needed": [], "soname": None}

    layout = struct.Struct(order + ("qQ" if bits == 64 else "iI"))
    if dynamic.file_size % layout.size or dynamic.file_size // layout.size > MAX_DYNAMIC_ENTRIES:
        raise ElfError("ELF dynamic table exceeds the supported size or has an invalid layout.")
    raw = reader.read(dynamic.offset, dynamic.file_size)
    tags = {}
    needed = []
    for tag, value in layout.iter_unpack(raw):
        if tag == DT_NULL:
            break
        if tag == DT_NEEDED:
            needed.append(value)
        if tag in (DT_STRTAB, DT_STRSZ, DT_SONAME):
            tags[tag] = value
    else:
        raise ElfError("ELF dynamic table is missing its terminator.")

    soname = tags.get(DT_SONAME)
    if not needed and soname is None:
        return {"present": True, "needed": [], "soname": None}
    size, address = tags.get(DT_STRSZ, 0), tags.get(DT_STRTAB)
    if not 0 < size <= MAX_STRING_TABLE or address is None:
        raise ElfError("ELF dynamic string table is missing or exceeds the supported size.")
    for load in programs:
        start = address - load.address
        if load.type == PT_LOAD and 0 <= start <= load.file_size - size:
            strings = reader.read(load.offset + start, size)
            return {
                "present": True,
                "needed": _strings(strings, needed),
                "soname": _string(strings, soname) if soname is not None else None,
            }
    raise ElfError("ELF dynamic string table is not inside a file-backed load segment.")


def _sections(
    reader: ElfReader, sections: list[Section], names_index: int, order: str, bits: int
) -> tuple[list[dict], dict]:
    names = [None] * max(0, len(sections) - 1)
    if names_index:
        if not 0 < names_index < len(sections):
            raise ElfError("ELF section-name table index is invalid.")
        strings = sections[names_index]
        if strings.type != SHT_STRTAB or strings.size > MAX_STRING_TABLE:
            raise ElfError(
                "ELF section-name table exceeds the supported size or has an invalid type."
            )
        table = reader.read(strings.offset, strings.size)
        names = _strings(table, (section.name_offset for section in sections[1:]))

    records = []
    layout = struct.Struct(order + ("IBBHQQ" if bits == 64 else "IIIBBH"))
    symbols = {"has_full_table": False, "dynamic_count": None, "exported_count": None}
    for section, name in zip(sections[1:], names, strict=True):
        if section.type != SHT_NOBITS:
            reader.check_range(section.offset, section.size)
        records.append(
            {
                "name": name or None,
                "type_id": section.type,
                "offset": section.offset,
                "size": section.size,
                "address": section.address,
                "flags": section.flags,
                "link": section.link,
                "entry_size": section.entry_size,
                "has_file_data": section.type != SHT_NOBITS,
            }
        )
        if section.type == SHT_SYMTAB:
            symbols["has_full_table"] = True
        if section.type != SHT_DYNSYM:
            continue
        if section.entry_size != layout.size or section.size % layout.size:
            raise ElfError("ELF dynamic symbol table layout is invalid.")
        count = section.size // layout.size
        symbols["dynamic_count"] = (symbols["dynamic_count"] or 0) + count
        if symbols["dynamic_count"] > MAX_SYMBOLS:
            symbols["exported_count"] = None
            continue
        exports = 0
        for symbol in layout.iter_unpack(reader.read(section.offset, section.size)):
            info, visibility, definition = symbol[1:4] if bits == 64 else symbol[3:6]
            if definition and (info >> 4) in (1, 2, 10) and (visibility & 3) in (0, 3):
                exports += 1
        symbols["exported_count"] = (symbols["exported_count"] or 0) + exports
    return records, symbols


def _read_elf(path: Path, abi: str | None) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ElfError("Expected a staged regular library file.")
    with path.open("rb") as stream:
        reader = ElfReader(stream)
        tables = read_elf_tables(reader)
        bits, order, machine, kind, programs, sections, names_index = tables
        interp = next((entry for entry in programs if entry.type == PT_INTERP), None)
        interpreter = None
        if interp is not None:
            if not 0 < interp.file_size <= MAX_STRING:
                raise ElfError("ELF interpreter field exceeds the supported size.")
            interpreter = _string(reader.read(interp.offset, interp.file_size), 0)
        section_metadata, symbols = _sections(reader, sections, names_index, order, bits)
        expected = ABI_MACHINES.get(abi)
        return {
            "bytes": reader.size,
            **read_build_id(reader, tables),
            "abi": abi,
            "abi_matches": (expected == (bits, machine) and order == "<") if expected else None,
            "elf_class": bits,
            "endianness": "little" if order == "<" else "big",
            "machine": MACHINES.get(machine, f"EM_{machine}"),
            "machine_id": machine,
            "binary_type": ELF_TYPES.get(kind, f"ET_{kind}"),
            "interpreter": interpreter,
            "load_segments": [item._asdict() for item in programs if item.type == PT_LOAD],
            "section_table_present": bool(sections),
            "sections": section_metadata,
            "dynamic": _dynamic(reader, programs, order, bits),
            "symbols": symbols,
        }


def analyze_native(libraries: list[tuple[str, str, Path]], output_dir: Path) -> dict:
    """Inventory ELF headers and dynamic metadata from verified APK members."""
    results = []
    report = {"engine": "elf", "status": "not_applicable", "libraries": results}
    if not libraries:
        return report

    used_bytes = 0
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    output_dir.mkdir(parents=True, exist_ok=True)
    for index, (split, member, path) in enumerate(libraries, 1):
        result = {"split": split or None, "member": member, "status": "failed"}
        results.append(result)
        if index > MAX_LIBRARIES or used_bytes >= MAX_TOTAL_BYTES or time.monotonic() >= deadline:
            result.update(status="skipped", diagnostic="native_analysis_budget_exceeded")
            continue
        match = NATIVE_MEMBER.fullmatch(member)
        try:
            detail = _read_elf(path, match[1] if match else None)
            payload = (
                json.dumps({"split": result["split"], "member": member, **detail}, indent=2) + "\n"
            ).encode("utf-8")
            if len(payload) > min(MAX_ARTIFACT_BYTES, MAX_TOTAL_BYTES - used_bytes):
                result.update(status="skipped", diagnostic="native_output_budget_exceeded")
                continue
            filename = f"library-{index:03d}.json"
            with (output_dir / filename).open("xb") as target:
                target.write(payload)
            used_bytes += len(payload)
        except ElfError as error:
            result["diagnostic"] = str(error)
            continue
        except OSError:
            result["diagnostic"] = "native_input_or_output_unavailable"
            continue
        result.update(
            status="complete",
            abi=detail["abi"],
            build_id=detail["build_id"],
            build_id_status=detail["build_id_status"],
            elf_class=detail["elf_class"],
            machine=detail["machine"],
            artifact=filename,
        )
        if detail["abi_matches"] is False:
            result.update(status="partial", diagnostic="android_abi_mismatch")

    states = {entry["status"] for entry in results}
    report["status"] = (
        "complete"
        if states == {"complete"}
        else "partial" if states & {"partial", "complete"} else "failed"
    )
    return report
