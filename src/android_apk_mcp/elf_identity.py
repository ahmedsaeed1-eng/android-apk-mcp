"""Read ELF identity and GNU build IDs from file-backed segment and section notes."""

from __future__ import annotations

import os
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, NamedTuple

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
PT_LOAD = 1
PT_NOTE = 4
SHT_NOTE = 7
SHT_NOBITS = 8
EXTENDED_INDEX = 0xFFFF
MAX_PROGRAMS = 1024
MAX_SECTIONS = 4096
MAX_NOTE_RECORDS = 65_536
MAX_BUILD_ID_BYTES = 256


class ElfError(ValueError):
    """An ELF structure is incomplete or exceeds a bounded read."""


class UnsupportedElf(ElfError):
    """ELF encoding or inspection budget exceeds the supported range."""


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
        if count > limit:
            raise UnsupportedElf("ELF table exceeds the supported entry count.")
        if stride < layout.size or not offset:
            raise ElfError("ELF table has an invalid layout.")
        self.check_range(offset, count * stride)
        for index in range(count):
            yield layout.unpack(self.read(offset + index * stride, layout.size))


class ElfTables(NamedTuple):
    bits: int
    order: str
    machine: int
    kind: int
    programs: list[Program]
    sections: list[Section]
    names_index: int


def read_elf_tables(reader: ElfReader) -> ElfTables:
    ident = reader.read(0, 16)
    if ident[:4] != b"\x7fELF" or ident[4] not in (1, 2) or ident[5] not in (1, 2) or ident[6] != 1:
        raise UnsupportedElf("Expected a standard ELF identification header.")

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
        Section(*entry) for entry in reader.entries(shoff, shcount, shsize, sh_layout, MAX_SECTIONS)
    ]
    if (sections and sections[0].type != 0) or (names_index and names_index >= len(sections)):
        raise ElfError("Invalid ELF section zero or section-name index.")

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

    return ElfTables(bits, order, machine, kind, programs, sections, names_index)


def read_build_id(reader: ElfReader, tables: ElfTables) -> dict:
    """A single ID is usable only after every declared note container has been checked."""
    result = {"build_id": None, "build_id_status": "absent", "build_id_sources": []}
    ranges: dict[tuple[int, int, int], set[str]] = {}
    build_id = None
    conflicting = False
    sources: set[str] = set()
    header = struct.Struct(tables.order + "III")
    records = 0
    try:
        for program in tables.programs:
            if program.type == PT_NOTE:
                key = (program.offset, program.file_size, program.alignment)
                ranges.setdefault(key, set()).add("PT_NOTE")
        for section in tables.sections[1:]:
            if section.type != SHT_NOBITS:
                reader.check_range(section.offset, section.size)
            if section.type == SHT_NOTE:
                key = (section.offset, section.size, section.alignment)
                ranges.setdefault(key, set()).add("SHT_NOTE")

        for (base, size, alignment), origins in ranges.items():
            reader.check_range(base, size)
            if alignment & (alignment - 1):
                raise ElfError("Invalid ELF note alignment.")
            if alignment > 8:
                raise UnsupportedElf("Unsupported ELF note alignment.")
            alignment = max(4, alignment)
            cursor = 0
            while cursor < size:
                records += 1
                if records > MAX_NOTE_RECORDS:
                    raise UnsupportedElf("ELF note record limit reached.")
                if size - cursor < header.size:
                    raise ElfError("Truncated ELF note header.")
                namesz, descsz, kind = header.unpack(reader.read(base + cursor, header.size))
                name = cursor + header.size
                desc = (name + namesz + alignment - 1) & -alignment
                end = desc + descsz
                if end > size:
                    raise ElfError("ELF note extends beyond its declared container.")
                if namesz and reader.read(base + name + namesz - 1, 1) != b"\0":
                    raise ElfError("ELF note owner is missing its terminator.")
                if kind == 3 and namesz == 4 and reader.read(base + name, namesz) == b"GNU\0":
                    if not descsz:
                        raise ElfError("Empty GNU build ID.")
                    if descsz > MAX_BUILD_ID_BYTES:
                        raise UnsupportedElf("GNU build ID exceeds the supported length.")
                    candidate = reader.read(base + desc, descsz)
                    if build_id is None:
                        build_id = candidate
                    elif build_id != candidate:
                        conflicting = True
                    sources.update(origins)
                # The final descriptor may end the container without inter-record padding.
                cursor = end if end == size else (end + alignment - 1) & -alignment
                if cursor > size:
                    raise ElfError("Truncated ELF note padding.")
    except UnsupportedElf:
        return {**result, "build_id_status": "unsupported"}
    except ElfError:
        return {**result, "build_id_status": "malformed"}
    if conflicting:
        return {**result, "build_id_status": "conflicting", "build_id_sources": sorted(sources)}
    if build_id is not None:
        return {
            "build_id": build_id.hex(),
            "build_id_status": "present",
            "build_id_sources": sorted(sources),
        }
    return result


def read_elf_identity(path: Path) -> dict:
    """Read identity from a regular local ELF without loading code or scanning symbol tables."""
    result = {
        "build_id": None,
        "build_id_sources": [],
        "build_id_status": "unreadable",
        "machine": None,
        "elf_class": None,
        "byte_order": None,
        "abi": None,
        "abi_candidates": [],
    }
    try:
        if path.is_symlink() or not path.is_file():
            return result
        with path.open("rb") as stream:
            reader = ElfReader(stream)
            tables = read_elf_tables(reader)
            abis = [
                abi
                for abi, pair in ABI_MACHINES.items()
                if pair == (tables.bits, tables.machine) and tables.order == "<"
            ]
            result.update(
                machine=tables.machine,
                elf_class=tables.bits,
                byte_order="little" if tables.order == "<" else "big",
                abi=abis[0] if len(abis) == 1 else None,
                abi_candidates=abis,
            )
            result.update(read_build_id(reader, tables))
    except UnsupportedElf:
        result["build_id_status"] = "unsupported"
    except ElfError:
        result["build_id_status"] = "malformed"
    except OSError:
        result["build_id_status"] = "unreadable"
    return result
