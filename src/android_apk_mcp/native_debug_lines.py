"""Resolve packaged-library relative crash PCs against developer-supplied DWARF files."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from bisect import bisect_left
from pathlib import Path

MAX_FILES = 16
MAX_PCS = 512
MAX_ELF_BYTES = 256 * 1024**2
MAX_DEBUG_BYTES = 32 * 1024**2
MAX_PROGRAM_BYTES = 256 * 1024
MAX_ROWS = 500_000
MAX_DIES = 250_000
FILE_SECONDS = 10
TOTAL_SECONDS = 45


class _Unsupported(ValueError):
    pass


def _basename(value) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return None
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    return name if name not in {"", ".", ".."} and len(name) <= 255 and name.isprintable() else None


def _check_sections(elf, size):
    count = elf.num_sections()
    if not 0 < count <= 4096:
        raise _Unsupported("section_limit")
    # Inspect headers before pyelftools resolves names or requests section payloads.
    for i in range(count):
        header = elf._get_section_header(i)
        if header.sh_flags & 0x800:
            raise _Unsupported("compressed_elf_sections")
        if header.sh_type not in {"SHT_NOBITS", "SHT_NULL"} and (
            header.sh_offset > size or header.sh_size > size - header.sh_offset
        ):
            raise _Unsupported("invalid_section_bounds")
    names_index = elf.get_shstrndx()
    if elf._get_section_header(names_index).sh_size > 1024**2:
        raise _Unsupported("section_name_table_limit")
    amount = 0
    names = set()
    for i in range(count):
        section = elf.get_section(i)
        name = section.name
        if name.startswith(".zdebug_"):
            raise _Unsupported("compressed_elf_sections")
        if name.startswith((".debug_", ".gnu_debug")) or name == ".eh_frame":
            if name in names:
                raise _Unsupported("duplicate_debug_section")
            names.add(name)
            amount += section["sh_size"]
        if amount > MAX_DEBUG_BYTES:
            raise _Unsupported("debug_section_size_limit")
    if not {".debug_line", ".debug_info"}.issubset(names):
        raise _Unsupported("no_dwarf_lines")


def _function(die):
    for _ in range(4):
        attr = die.attributes.get("DW_AT_name")
        if attr:
            name = attr.value
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            if (
                isinstance(name, str)
                and 0 < len(name) <= 512
                and name.isprintable()
                and not any(c in name for c in "/\\")
            ):
                return name
            return None
        ref = next(
            (
                key
                for key in ("DW_AT_specification", "DW_AT_abstract_origin")
                if key in die.attributes
            ),
            None,
        )
        if not ref or die.attributes[ref].form not in {
            "DW_FORM_ref1",
            "DW_FORM_ref2",
            "DW_FORM_ref4",
            "DW_FORM_ref8",
            "DW_FORM_ref_udata",
            "DW_FORM_ref_addr",
        }:
            return None
        die = die.get_DIE_from_attribute(ref)
        if die is None:
            break
    return None


def _scan(elf, pcs):
    # ET_DYN/ET_EXEC line addresses have already been relocated by the native linker.
    # Ignore debuglink, supplementary DWARF, and externally split unit references.
    dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
    pcs = sorted(pcs)
    locations = {pc: set() for pc in pcs}
    functions = {pc: set() for pc in pcs}
    entries = dies = 0
    for number, cu in enumerate(dwarf.iter_CUs(), 1):
        if number > 4096 or cu.size > 8 * 1024**2:
            raise _Unsupported("compile_unit_limit")
        program = dwarf.line_program_for_CU(cu)
        if program is None:
            continue
        length = program.program_end_offset - program.program_start_offset
        if not 0 <= length <= MAX_PROGRAM_BYTES:
            raise _Unsupported("line_program_size_limit")
        previous = None
        hits = set()
        line_entries = program.get_entries()
        entries += len(line_entries)
        if entries > MAX_ROWS:
            raise _Unsupported("line_row_limit")
        for entry in line_entries:
            row = entry.state
            if row is None:
                continue
            if previous and row.address < previous.address:
                raise _Unsupported("invalid_line_sequence")
            if previous and previous.line and previous.line > 0:
                left = bisect_left(pcs, previous.address)
                right = bisect_left(pcs, row.address)
                if right > left:
                    index = previous.file - int(program["version"] < 5)
                    files = program["file_entry"]
                    if 0 <= index < len(files) and (name := _basename(files[index].name)):
                        for pc in pcs[left:right]:
                            # Two distinct rows suffice to mark this PC ambiguous.
                            if len(locations[pc]) < 2:
                                locations[pc].add((name, previous.line, previous.column or None))
                            hits.add(pc)
            previous = None if row.end_sequence else row
        # A subprogram's contiguous low_pc/high_pc range is direct function evidence.
        # A discontiguous or inlined range can still yield a file and line.
        if hits:
            ordered = sorted(hits)
            for die in cu.iter_DIEs():
                dies += 1
                if dies > MAX_DIES:
                    raise _Unsupported("debug_entry_limit")
                if die.tag != "DW_TAG_subprogram":
                    continue
                low = die.attributes.get("DW_AT_low_pc")
                high = die.attributes.get("DW_AT_high_pc")
                if not low or not high:
                    continue
                if high.form in {
                    "DW_FORM_addr",
                    "DW_FORM_addrx",
                    "DW_FORM_addrx1",
                    "DW_FORM_addrx2",
                    "DW_FORM_addrx3",
                    "DW_FORM_addrx4",
                }:
                    end = high.value
                elif high.form in {
                    "DW_FORM_data1",
                    "DW_FORM_data2",
                    "DW_FORM_data4",
                    "DW_FORM_data8",
                    "DW_FORM_udata",
                    "DW_FORM_sdata",
                }:
                    end = low.value + high.value
                else:
                    continue
                subset = ordered[bisect_left(ordered, low.value) : bisect_left(ordered, end)]
                if subset and (name := _function(die)):
                    for pc in subset:
                        if len(functions[pc]) < 2:
                            functions[pc].add(name)
    matches = {}
    for pc in pcs:
        if len(locations[pc]) == 1:
            name, line, column = next(iter(locations[pc]))
            matches[pc] = {
                "file": name,
                "line": line,
                "column": column,
                "function": next(iter(functions[pc])) if len(functions[pc]) == 1 else None,
                "evidence": "DWARF line table",
            }
    return matches


def _file(path, requests):
    from elftools.elf.elffile import ELFFile

    from .elf_identity import read_elf_identity

    info = {"file": _basename(path.name)}
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_ELF_BYTES:
        raise _Unsupported("debug_file_size_or_type")
    identity = read_elf_identity(path)
    if identity.get("build_id_status") != "present":
        return {**info, "status": "no_verified_build_id"}, {}
    build = identity["build_id"]
    candidates = identity.get("abi_candidates") or [identity.get("abi")]
    keys = [(abi, bid) for abi, bid in requests if bid == build and abi in candidates]
    if len(keys) != 1:
        return {
            **info,
            "status": "ambiguous_abi" if keys else "no_matching_frame",
            "build_id": build,
        }, {}
    abi, _ = keys[0]
    info.update(abi=abi, build_id=build)
    try:
        with path.open("rb") as stream:
            observed = os.fstat(stream.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                observed.st_dev,
                observed.st_ino,
                observed.st_size,
                observed.st_mtime_ns,
            ):
                raise _Unsupported("debug_file_changed")
            elf = ELFFile(stream)
            if elf["e_type"] not in {"ET_DYN", "ET_EXEC"}:
                raise _Unsupported("unsupported_elf_type")
            _check_sections(elf, before.st_size)
            matches = _scan(elf, requests[keys[0]])
            if os.fstat(stream.fileno()).st_mtime_ns != before.st_mtime_ns:
                raise _Unsupported("debug_file_changed")
    except _Unsupported as exc:
        return {**info, "status": str(exc)}, {}
    except Exception:
        # Preserve the verified identity for duplicate detection. Do not expose
        # producer-controlled paths or strings from a malformed DWARF section.
        return {**info, "status": "invalid_or_unsupported_debug_file"}, {}
    return {
        **info,
        "status": "matched" if matches else "no_matching_line",
        "requested_pcs": len(requests[keys[0]]),
        "matched_pcs": len(matches),
    }, matches


def _worker():
    # pyelftools can materialize entire decoded line programs. Keep the decoder
    # in its own timed process, and constrain its address space on Linux.
    if sys.platform.startswith("linux"):
        import resource

        limit = 512 * 1024**2
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    path, requests = json.load(sys.stdin)
    path = Path(path)
    try:
        info, matches = _file(path, {(abi, bid): pcs for abi, bid, pcs in requests})
    except _Unsupported as exc:
        info, matches = {"file": _basename(path.name), "status": str(exc)}, {}
    except Exception:
        # Parser errors can contain producer file paths and input strings.
        info, matches = {
            "file": _basename(path.name),
            "status": "invalid_or_unsupported_debug_file",
        }, {}
    print(json.dumps([info, matches], ensure_ascii=True))


def symbolicate_debug_files(files, requests):
    """Return exact build/ABI keyed locations and privacy-preserving file diagnostics."""
    if len(files) > MAX_FILES or sum(map(len, requests.values())) > MAX_PCS:
        raise ValueError("Native debug lookup exceeds the file or frame limit.")
    result = {"matches": {}, "files": []}
    if not files:
        return result
    # Use this trusted package location for source checkouts and installed wheels.
    code = (
        "import sys; sys.path.insert(0,sys.argv[1]); "
        "from android_apk_mcp.native_debug_lines import _worker; _worker()"
    )
    command = [sys.executable, "-I", "-c", code, str(Path(__file__).resolve().parents[1])]
    deadline = time.monotonic() + TOTAL_SECONDS
    request = [[abi, bid, sorted(pcs)] for (abi, bid), pcs in requests.items()]
    groups = {}
    for path in dict.fromkeys(Path(p).absolute() for p in files):
        info = {"file": _basename(path.name)}
        matches = {}
        try:
            available = deadline - time.monotonic()
            if available <= 0:
                raise subprocess.TimeoutExpired(command, TOTAL_SECONDS)
            completed = subprocess.run(
                command,
                input=json.dumps([str(path), request]),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=min(FILE_SECONDS, available),
                check=True,
            )
            info, matches = json.loads(completed.stdout)
        except subprocess.TimeoutExpired:
            info["status"] = "debug_time_limit"
        except (OSError, subprocess.CalledProcessError, ValueError):
            info["status"] = "debug_reader_unavailable"
        result["files"].append(info)
        if info.get("abi") and info.get("build_id"):
            groups.setdefault((info["abi"], info["build_id"]), []).append((info, matches))
    for (abi, bid), items in groups.items():
        if len(items) != 1:
            for info, _ in items:
                info["status"] = "ambiguous_debug_files"
                info["matched_pcs"] = 0
            continue
        _, matches = items[0]
        for pc, source in matches.items():
            result["matches"][(abi, bid, int(pc))] = source
    return result
