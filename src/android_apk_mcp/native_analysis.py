"""Inspect the ELF metadata of staged Android libraries without loading native code."""

from __future__ import annotations

import json
import os
import re
import struct
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import BinaryIO, NamedTuple

MACHINES = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
ABI_MACHINES = {
    "armeabi": (32, 40),
    "armeabi-v7a": (32, 40),
    "arm64-v8a": (64, 183),
    "mips": (32, 8),
    "mips64": (64, 8),
    "x86": (32, 3),
    "x86_64": (64, 62),
    "riscv64": (64, 243),
}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
NATIVE_MEMBER = re.compile(r"lib/([^/]+)/[^/]+\.so")
MAX_LIBRARIES = 512
MAX_PROGRAMS = 1024
MAX_SECTIONS = 4096
MAX_DYNAMIC_ENTRIES = 4096
MAX_STRING_TABLE = 4 * 1024**2
MAX_STRING = 4096
MAX_RECORDED_NAMES = 512 * 1024
MAX_SYMBOLS = 128 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024**2
MAX_TOTAL_BYTES = 32 * 1024**2
TOTAL_TIMEOUT_SECONDS = 60

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME = 0, 1, 5, 10, 14
SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS, SHT_DYNSYM = 2, 3, 8, 11
EXTENDED_INDEX = 0xFFFF


class ElfError(ValueError):
    """An ELF structure is incomplete or exceeds a bounded read."""


class Program(NamedTuple):
    type: int
    flags: int
    offset: int
    address: int
    file_size: int
    memory_size: int
    alignment: int


class Section(NamedTuple):
    name_offset: int
    type: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int


class ElfReader:
    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.size = os.fstat(stream.fileno()).st_size

    def check_range(self, offset: int, size: int) -> None:
        if not 0 <= offset <= self.size or not 0 <= size <= self.size - offset:
            raise ElfError("ELF metadata points outside the file.")

    def read(self, offset: int, size: int) -> bytes:
        self.check_range(offset, size)
        self.stream.seek(offset)
        data = self.stream.read(size)
        if len(data) != size:
            raise ElfError("ELF file ended while reading metadata.")
        return data

    def entries(
        self, offset: int, count: int, stride: int, layout: struct.Struct, limit: int
    ) -> Iterator[tuple[int, ...]]:
        if not count:
            return
        if count > limit or stride < layout.size or not offset:
            raise ElfError("ELF table exceeds the supported entry count or has an invalid layout.")
        self.check_range(offset, count * stride)
        for index in range(count):
            yield layout.unpack(self.read(offset + index * stride, layout.size))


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
        ident = reader.read(0, 16)
        if (
            ident[:4] != b"\x7fELF"
            or ident[4] not in (1, 2)
            or ident[5] not in (1, 2)
            or ident[6] != 1
        ):
            raise ElfError("Expected a standard ELF identification header.")

        bits = 64 if ident[4] == 2 else 32
        order = "<" if ident[5] == 1 else ">"
        header = struct.Struct(order + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH"))
        (
            kind,
            machine,
            version,
            _entry,
            phoff,
            shoff,
            _flags,
            ehsize,
            phsize,
            phcount,
            shsize,
            shcount,
            names_index,
        ) = header.unpack(reader.read(16, header.size))
        if version != 1 or ehsize < 16 + header.size or ehsize > reader.size:
            raise ElfError("ELF file header size or version is invalid.")

        sh_layout = struct.Struct(order + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII"))
        if (not shcount and shoff) or names_index == EXTENDED_INDEX or phcount == EXTENDED_INDEX:
            first = Section(*next(reader.entries(shoff, 1, shsize, sh_layout, MAX_SECTIONS)))
            shcount = shcount or first.size
            names_index = first.link if names_index == EXTENDED_INDEX else names_index
            phcount = first.info if phcount == EXTENDED_INDEX else phcount
        sections = [
            Section(*entry)
            for entry in reader.entries(shoff, shcount, shsize, sh_layout, MAX_SECTIONS)
        ]

        ph_layout = struct.Struct(order + ("IIQQQQQQ" if bits == 64 else "IIIIIIII"))
        programs = []
        for entry in reader.entries(phoff, phcount, phsize, ph_layout, MAX_PROGRAMS):
            if bits == 64:
                tag, flags, offset, address, _physical, files, memory, alignment = entry
            else:
                tag, offset, address, _physical, files, memory, flags, alignment = entry
            if files:
                reader.check_range(offset, files)
            if tag == PT_LOAD and memory < files:
                raise ElfError("ELF load segment is smaller in memory than on disk.")
            programs.append(Program(tag, flags, offset, address, files, memory, alignment))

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
            "abi": abi,
            "abi_matches": (expected == (bits, machine) and order == "<") if expected else None,
            "elf_class": bits,
            "endianness": "little" if order == "<" else "big",
            "machine": MACHINES.get(machine, f"EM_{machine}"),
            "machine_id": machine,
            "binary_type": ELF_TYPES.get(kind, f"ET_{kind}"),
            "interpreter": interpreter,
            "load_segments": [item._asdict() for item in programs if item.type == PT_LOAD],
            "section_table_present": bool(shcount),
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
