"""Attribute Android tombstone relative program counters to exact archived ELF builds."""

from __future__ import annotations

import re
import time
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path

from .elf_identity import read_elf_identity
from .native_analysis import ABI_MACHINES, NATIVE_MEMBER, ElfError, _read_elf
from .native_demangle import demangle_itanium
from .portable_symbols import _table_rows

MAX_TEXT = 512 * 1024
MAX_FRAMES = 256
MAX_LINES = 8192
MAX_LINE = 4096
MAX_LIBRARIES = 512
MAX_FILE = 512 * 1024**2
TIME_LIMIT = 12
BASENAME = re.compile(r"[A-Za-z0-9_$+.\-]{1,160}\.so")
FRAME = re.compile(r"(?:^\s*|:\s+)#(\d{1,4})\s+pc\s+(?:0x)?([0-9a-fA-F]{1,16})\s+(\S+)(.*)$")
HEADER = re.compile(r"""(?:^\s*|:\s+)ABI:\s*['"]([a-zA-Z0-9_\-]+)['"]\s*$""")
BUILD = re.compile(r"\(Build\s*Id:\s*([0-9a-fA-F]{2,512})\)", re.I)
ABI_ALIAS = {
    "arm64": "arm64-v8a",
    "aarch64": "arm64-v8a",
    "arm": "arm",
    "arm32": "arm",
    "i686": "x86",
    "amd64": "x86_64",
}


def _abi(value):
    return ABI_ALIAS.get(value, value)


def _compatible(a, b):
    return (
        not a
        or not b
        or a == b
        or ("arm" in (a, b) and {a, b} <= {"arm", "armeabi", "armeabi-v7a"})
    )


def _parse(text):
    if not isinstance(text, str):
        raise ValueError("Provide a textual Android native backtrace.")
    truncated = len(text) > MAX_TEXT
    snippet = text[:MAX_TEXT]
    if truncated:
        snippet = snippet.rpartition("\n")[0]
    frames = []
    header_abi = None
    for index, line in enumerate(snippet.splitlines()):
        if index >= MAX_LINES:
            truncated = True
            break
        if len(line) > MAX_LINE:
            truncated = True
            continue
        if line.lstrip().startswith("*** *** ***"):
            header_abi = None
        header = HEADER.search(line)
        if header:
            header_abi = _abi(header[1].lower())
            continue
        match = FRAME.search(line)
        if not match:
            continue
        number, pc, path, rest = match.groups()
        path_parts = path.split("/")
        name = path.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
        if not BASENAME.fullmatch(name):
            continue
        if len(frames) >= MAX_FRAMES:
            truncated = True
            break
        abi = None
        split = None
        status = None
        if "!" in path:
            archive, _, member = path.partition("!")
            member = member.removeprefix("/")
            member_match = NATIVE_MEMBER.fullmatch(member)
            if not archive.endswith(".apk") or not (member_match or BASENAME.fullmatch(member)):
                status = "unsupported_library_path"
            else:
                if member_match:
                    abi = member_match[1]
                    if abi not in ABI_MACHINES:
                        status = "unsupported_library_path"
                file = archive.rsplit("/", 1)[-1]
                if file == "base.apk":
                    split = ""
                elif file.startswith("split_"):
                    split = file[6:-4]
        elif len(path_parts) >= 3 and path_parts[-3] == "lib":
            abi = _abi(path_parts[-2])
        if abi and header_abi and not _compatible(abi, header_abi):
            status = "abi_conflict"
        abi = abi or header_abi
        if abi and abi not in ABI_MACHINES and abi != "arm":
            status = "unsupported_abi"
        ids = [value.lower() for value in BUILD.findall(rest)]
        markers = len(re.findall(r"\bBuild\s*Id\s*:", rest, re.I))
        if not ids and not markers:
            status = status or "missing_build_id"
        elif markers != 1 or len(ids) != 1 or len(ids[0]) % 2:
            status = status or "invalid_build_id"
        frame = {
            "frame": int(number),
            "pc": hex(int(pc, 16)),
            "library": name,
            "abi": abi if abi == "arm" or abi in ABI_MACHINES else None,
            "build_id": ids[0] if len(ids) == 1 and len(ids[0]) % 2 == 0 else None,
            "status": status or "pending",
        }
        frames.append((frame, split))
    return frames, truncated


def referenced_libraries(text: str) -> set[str]:
    """Return the library basenames occurring in the bounded set of recognized frames."""
    return {frame["library"] for frame, _ in _parse(text)[0]}


def _identified_library(frame, split, candidates, identities, deadline):
    scoped = [
        c
        for c in candidates
        if (split is None or split == c[0]) and _compatible(frame["abi"], c[2])
    ]
    if not scoped:
        return None, "no_packaged_library"
    matches = []
    unknown = missing = mismatch = bad_abi = False
    for entry in scoped:
        if time.monotonic() >= deadline:
            return None, "analysis_limit"
        _, _, abi, path = entry
        if path not in identities:
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
                    identities[path] = {}
                else:
                    identities[path] = read_elf_identity(path)
            except (OSError, ValueError):
                identities[path] = {}
        ident = identities[path]
        state = ident.get("build_id_status")
        if state == "absent":
            missing = True
        elif state != "present":
            unknown = True
        elif ident["build_id"] != frame["build_id"]:
            mismatch = True
        elif (
            abi not in ABI_MACHINES
            or ABI_MACHINES[abi] != (ident["elf_class"], ident["machine"])
            or ident["byte_order"] != "little"
        ):
            bad_abi = True
        else:
            matches.append(entry)
    if len(matches) > 1:
        return None, "ambiguous_library"
    if unknown:
        return None, "unverified_library_candidates"
    if matches:
        return matches[0], None
    if bad_abi:
        return None, "library_abi_mismatch"
    if mismatch:
        return None, "build_id_mismatch"
    return None, "library_build_id_absent" if missing else "no_packaged_library"


def _ranges(path, abi, pcs, deadline, remaining):
    detail = _read_elf(path, abi)
    if detail["binary_type"] not in ("ET_EXEC", "ET_DYN") or detail["abi_matches"] is not True:
        return {p: {"status": "unsupported_elf"} for p in pcs}
    loads = [load for load in detail["load_segments"] if load["flags"] & 1]
    executable = sorted(
        p for p in pcs if any(0 <= p - load["address"] < load["file_size"] for load in loads)
    )
    out = {p: {"status": "pc_outside_executable_segment"} for p in pcs}
    if not executable:
        return out
    sections = detail["sections"]
    matches = defaultdict(set)
    zero = defaultdict(set)
    uncertain = set()
    for sym in _table_rows(path, detail, deadline, remaining, 1):
        if sym["kind"] not in {"function", "indirect_function"} or not sym["defined"]:
            continue
        section_id = sym["section_index"]
        if not 1 <= section_id <= len(sections):
            continue
        section = sections[section_id - 1]
        if not section["flags"] & 4 or not section["has_file_data"]:
            continue
        start = sym["value"] & ~1 if detail["machine_id"] == 40 else sym["value"]
        size = sym["size"]
        if size:
            subset = executable[
                bisect_left(executable, start) : bisect_left(executable, start + size)
            ]
        else:
            subset = (start,) if start in pcs else ()
        if not subset:
            continue
        offset = start - section["address"]
        if not 0 <= offset <= section["size"] - max(size, 1) or not any(
            0 <= start - load["address"] <= load["file_size"] - max(size, 1)
            and load["offset"] + start - load["address"] == section["offset"] + offset
            for load in loads
        ):
            uncertain.update(subset)
            continue
        name = sym["name"]
        if len(name) > 512 or not name.isprintable() or "\ufffd" in name:
            uncertain.update(subset)
            continue
        for pc in subset:
            if size and len(matches[pc]) < 2:
                matches[pc].add((name, start, size))
            elif not size and len(zero[pc]) < 2:
                zero[pc].add(name)
    for pc in executable:
        options = matches[pc]
        if pc in uncertain:
            out[pc] = {"status": "unverified_symbol_range"}
        elif len(options) == 1 and zero[pc] <= {next(iter(options))[0]}:
            name, start, size = next(iter(options))
            out[pc] = {
                "status": "resolved",
                "symbol": name,
                "symbol_start": hex(start),
                "symbol_size": size,
                "symbol_offset": pc - start,
            }
            if name.startswith("_Z") and (display := demangle_itanium(name)):
                out[pc]["demangled"] = display
        elif options or len(zero[pc]) > 1:
            out[pc] = {"status": "ambiguous_symbol"}
        elif zero[pc]:
            out[pc] = {"status": "zero_sized_symbol"}
        elif (
            not detail["section_table_present"]
            or not detail["symbols"]["has_full_table"]
            and detail["symbols"]["dynamic_count"] is None
        ):
            out[pc] = {"status": "no_symbol_tables"}
        else:
            out[pc] = {"status": "no_symbol_at_pc"}
    return out


def correlate_native_backtrace(
    text: str, libraries: list[tuple[str, str, Path]], *, debug_files: list[Path] | None = None
) -> dict:
    """Match standard tombstone relative PCs by verified GNU build ID, ABI and symbol extent."""
    parsed, truncated = _parse(text)
    frames = [frame for frame, _ in parsed]
    groups = defaultdict(list)
    candidates = defaultdict(list)
    identities = {}
    deadline = time.monotonic() + TIME_LIMIT
    exhausted = len(libraries) > MAX_LIBRARIES
    if not exhausted:
        wanted = {f["library"] for f in frames}
        seen = set()
        for split, member, path in libraries:
            match = NATIVE_MEMBER.fullmatch(member)
            if not match or member.rsplit("/", 1)[-1] not in wanted:
                continue
            entry = split or "", member, match[1], Path(path)
            if entry not in seen:
                candidates[member.rsplit("/", 1)[-1]].append(entry)
                seen.add(entry)
    for frame, split in parsed:
        if frame["status"] != "pending":
            continue
        if exhausted:
            frame["status"] = "library_limit"
            continue
        entry, status = _identified_library(
            frame, split, candidates[frame["library"]], identities, deadline
        )
        if status:
            frame["status"] = status
            continue
        owner, member, abi, path = entry
        if not re.fullmatch(r"[A-Za-z0-9_.-]{0,128}", owner):
            frame["status"] = "unsupported_split_name"
            continue
        frame.update(library_match="exact", split=owner or None, member=member, abi=abi)
        groups[entry].append(frame)
    remaining = {"entries": 256_000, "bytes": 64 * 1024**2}
    for (_, _, abi, path), group in groups.items():
        pcs = {int(row["pc"], 16) for row in group}
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError
            results = _ranges(path, abi, pcs, deadline, remaining)
        except (ElfError, OSError, ValueError):
            status = (
                "analysis_limit"
                if time.monotonic() >= deadline or min(remaining.values()) <= 0
                else "incomplete_elf_symbols"
            )
            results = {p: {"status": status} for p in pcs}
        for frame in group:
            frame.update(results[int(frame["pc"], 16)])
    report = {
        "frames": frames,
        "parsed_frames": len(frames),
        "source_frames": 0,
        "debug_files": [],
        "resolved_frames": sum(f["status"] == "resolved" for f in frames),
        "status_counts": dict(Counter(f["status"] for f in frames)),
        "truncated": truncated or exhausted,
    }
    if debug_files:
        from .native_debug_lines import symbolicate_debug_files

        # Only PCs already placed in an executable, file-backed segment can acquire a line.
        eligible = [
            f
            for f in frames
            if f.get("library_match") == "exact"
            and f["status"]
            in {
                "resolved",
                "zero_sized_symbol",
                "ambiguous_symbol",
                "no_symbol_at_pc",
                "no_symbol_tables",
            }
        ]
        requests = defaultdict(set)
        for f in eligible:
            requests[f["abi"], f["build_id"]].add(int(f["pc"], 16))
        debug = symbolicate_debug_files(debug_files, dict(requests))
        for f in eligible:
            line = debug["matches"].get((f["abi"], f["build_id"], int(f["pc"], 16)))
            if line:
                f["source"] = line
        report["debug_files"] = debug["files"]
        report["source_frames"] = sum("source" in f for f in frames)
    return report
