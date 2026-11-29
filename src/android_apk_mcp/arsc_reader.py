"""Inventory compiled resource definitions using AOSP's androidfw table format."""

from __future__ import annotations

import hashlib
import re
import struct
from collections import Counter
from dataclasses import dataclass

from .android_manifest import MAX_POOL_STRINGS, STRING_POOL, _chunk, _StringPool

MAX_ARSC_BYTES = 64 * 1024 * 1024
MAX_CHUNKS = 40_000
MAX_PACKAGES = 256
MAX_OFFSET_SLOTS = 500_000
MAX_DEFINITIONS = 50_000
MAX_CONFIG_SIZE = 256
MAX_VALUE_STRING_BYTES = 16 * 1024
MAX_VALUE_TEXT_BYTES = 2 * 1024 * 1024

# See AOSP ResourceTypes.h and LoadedArsc.cpp for the serialized formats.
TABLE, PACKAGE, TYPE, TYPE_SPEC = 0x0002, 0x0200, 0x0201, 0x0202
FLAG_SPARSE, FLAG_OFFSET16 = 0x01, 0x02
FLAG_COMPLEX, FLAG_COMPACT = 0x01, 0x08
PACKAGE_METADATA = {0x0203, 0x0204, 0x0205, 0x0206}
SYMBOL = re.compile(r"[\w.$-]{1,256}")


@dataclass(frozen=True)
class _Chunk:
    kind: int
    start: int
    header_size: int
    end: int

    @property
    def payload(self) -> int:
        return self.start + self.header_size


class _ReadIssue(Exception):
    def __init__(self, reason: str, *, status: str = "failed"):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _symbol(text: str | None) -> str:
    if text is None or SYMBOL.fullmatch(text) is None:
        raise _ReadIssue("invalid_resource_symbol")
    return text


def _read_symbol(pool: _StringPool, index: int) -> str:
    try:
        return _symbol(pool.read(index))
    except ValueError as exc:
        raise _ReadIssue("invalid_resource_symbol_reference") from exc


def _language_or_region(bits: bytes, base: int) -> str:
    if len(bits) != 2 or bits[0] == 0:
        return ""
    first, second = bits
    if first & 0x80:
        codes = (second & 0x1F, ((first & 0x03) << 3) | (second >> 5), (first & 0x7C) >> 2)
        return "".join(chr(base + code) for code in codes)
    return bits.decode("ascii", errors="replace")


def _configuration(config: bytes) -> tuple[str, dict]:
    # Exclude the size field and trailing zero padding, so an older and a newer
    # struct encode the same default/zero-extended configuration identically.
    significant = config[4:].rstrip(b"\0")
    if not significant:
        return "default", {}
    identity = "sha256:" + hashlib.sha256(significant).hexdigest()
    details: dict[str, int | str] = {}
    language = _language_or_region(config[8:10], ord("a"))
    region = _language_or_region(config[10:12], ord("0"))
    if re.fullmatch(r"[a-z]{2,3}", language):
        details["language"] = language
    if re.fullmatch(r"(?:[A-Z]{2}|[0-9]{3})", region):
        details["region"] = region
    for key, offset in (
        ("mcc", 4),
        ("mnc", 6),
        ("density", 14),
        ("screen_width_px", 20),
        ("screen_height_px", 22),
        ("sdk", 24),
        ("smallest_width_dp", 30),
        ("screen_width_dp", 32),
        ("screen_height_dp", 34),
    ):
        if len(config) >= offset + 2:
            value = struct.unpack_from("<H", config, offset)[0]
            if value:
                details[key] = value
    if len(config) >= 16 and config[12] in {1, 2, 3}:
        details["orientation"] = {1: "portrait", 2: "landscape", 3: "square"}[config[12]]
    if len(config) >= 32:
        direction = config[28] & 0xC0
        night = config[29] & 0x30
        if direction in {0x40, 0x80}:
            details["layout_direction"] = "ltr" if direction == 0x40 else "rtl"
        if night in {0x10, 0x20}:
            details["night_mode"] = "night" if night == 0x20 else "notnight"
    return identity, details


_VALUE_KINDS = {
    0x00: "null",
    0x01: "reference",
    0x02: "attribute",
    0x03: "string",
    0x04: "float",
    0x05: "dimension",
    0x06: "fraction",
    0x07: "dynamic_reference",
    0x08: "dynamic_attribute",
    0x10: "integer",
    0x11: "hex_integer",
    0x12: "boolean",
    0x1C: "color_argb8",
    0x1D: "color_rgb8",
    0x1E: "color_argb4",
    0x1F: "color_rgb4",
}


class _Values:
    """The global pool and output budget are independent of package symbol pools."""

    def __init__(self):
        self.pool: _StringPool | None = None
        self.style_count = 0
        self.pool_issue = "missing_value_string_pool"
        self.text_budget = MAX_VALUE_TEXT_BYTES

    def _string(self, index: int) -> dict:
        pool = self.pool
        if pool is None:
            return {"status": "unresolved", "reason": self.pool_issue}
        if index >= pool.count:
            return {"status": "unresolved", "reason": "invalid_string_index"}
        offset = struct.unpack_from("<I", pool.data, pool.offsets + index * 4)[0]
        start = pool.start + offset
        width = 1 if pool.utf8 else 2
        try:
            utf16_units, start = pool._length(start, width)
            count = utf16_units
            if pool.utf8:
                count, start = pool._length(start, width)
            size = count * width
            if size > MAX_VALUE_STRING_BYTES or (size and not self.text_budget):
                return {"status": "skipped_by_limit", "reason": "string_output_limit"}
            end = start + size
            if end + width > pool.end or pool.data[end : end + width] != bytes(width):
                # Very long UTF-8 pool strings can have a wrapped 15-bit length.
                # They exceed our per-string bound even when the encoded count is small.
                return {"status": "unresolved", "reason": "invalid_or_oversized_string"}
            text = pool.data[start:end].decode("utf-8" if pool.utf8 else "utf-16-le")
            if pool.utf8 and len(text.encode("utf-16-le")) != utf16_units * 2:
                return {"status": "unresolved", "reason": "invalid_string_length"}
        except ValueError:
            return {"status": "unresolved", "reason": "invalid_string_encoding"}
        text_bytes = len(text.encode("utf-8"))
        if text_bytes > self.text_budget:
            return {"status": "skipped_by_limit", "reason": "string_output_limit"}
        self.text_budget -= text_bytes
        if index < self.style_count:
            style = struct.unpack_from("<I", pool.data, pool.offsets + (pool.count + index) * 4)[0]
            if style != 0xFFFFFFFF:
                return {"status": "partial", "text": text, "reason": "style_spans_not_decoded"}
        return {"status": "decoded", "text": text}

    def decode(self, data_type: int, raw: int) -> dict:
        kind = _VALUE_KINDS.get(data_type, "unknown")
        value = {"kind": kind, "data_type": data_type, "raw": raw, "status": "decoded"}
        if data_type == 0:
            if raw not in {0, 1}:
                return {**value, "status": "unresolved", "reason": "unknown_null_encoding"}
            value["text"] = "@empty" if raw else "@null"
        elif data_type in {1, 2, 7, 8}:
            reference = f"0x{raw:08x}"
            value["reference_id"] = reference
            value["text"] = ("@" if data_type in {1, 7} else "?") + reference
        elif data_type == 3:
            value.update(self._string(raw))
        elif data_type == 4:
            value["text"] = str(struct.unpack("<f", struct.pack("<I", raw))[0])
        elif data_type in {5, 6}:
            units = ("px", "dp", "sp", "pt", "in", "mm") if data_type == 5 else ("%", "%p")
            unit = raw & 0xF
            if unit >= len(units):
                return {**value, "status": "unresolved", "reason": "invalid_complex_unit"}
            mantissa = (raw if raw < 0x80000000 else raw - 2**32) >> 8
            shift = (0, 7, 15, 23)[(raw >> 4) & 3]
            number = mantissa / (1 << shift) * (100 if data_type == 6 else 1)
            decimal = str(int(number)) if number.is_integer() else str(number)
            value["text"] = decimal + units[unit]
        elif data_type == 0x10:
            value["text"] = str(raw if raw < 0x80000000 else raw - 2**32)
        elif data_type == 0x11:
            value["text"] = f"0x{raw:x}"
        elif data_type == 0x12:
            value["text"] = "true" if raw != 0 else "false"
        elif 0x1C <= data_type <= 0x1F:
            # aapt stores expanded ARGB channels for all four source spellings.
            value["text"] = f"#{raw:08x}"
        else:
            value.update(status="unresolved", reason="unknown_data_type")
        return value


class _ResourceTable:
    def __init__(self, data: bytes, include_values: bool):
        self.data = data
        self.values = _Values() if include_values else None
        self.declared_packages: int | None = None
        self.packages = 0
        self.type_chunks = 0
        self.scanned_chunks = 0
        self.scanned_slots = 0
        self.resources: dict[str, dict] = {}
        self.issues: dict[str, str] = {}

    def _read_chunk(self, start: int, end: int) -> _Chunk:
        self.scanned_chunks += 1
        if self.scanned_chunks > MAX_CHUNKS:
            raise _ReadIssue("chunk_limit", status="skipped_by_limit")
        try:
            kind, header_size, chunk_end = _chunk(self.data, start, end)
        except ValueError as exc:
            raise _ReadIssue("invalid_chunk_bounds") from exc
        if (header_size | (chunk_end - start)) & 3:
            raise _ReadIssue("unaligned_chunk")
        return _Chunk(kind, start, header_size, chunk_end)

    def _chunks(self, start: int, end: int):
        while start < end:
            chunk = self._read_chunk(start, end)
            yield chunk
            start = chunk.end

    def _remember_issue(self, issue: _ReadIssue) -> None:
        self.issues.setdefault(issue.reason, issue.status)

    def _local_issue(self, issue: _ReadIssue) -> None:
        if issue.status == "skipped_by_limit":
            raise issue
        self._remember_issue(issue)

    def _read_pool(self, chunk: _Chunk | None) -> _StringPool:
        if chunk is None or chunk.kind != STRING_POOL or chunk.header_size < 28:
            raise _ReadIssue("invalid_metadata_string_pool")
        count, styles = struct.unpack_from("<II", self.data, chunk.start + 8)
        if count > MAX_POOL_STRINGS or styles > MAX_POOL_STRINGS:
            raise _ReadIssue("metadata_string_pool_limit", status="skipped_by_limit")
        try:
            return _StringPool(self.data, chunk.start, chunk.header_size, chunk.end)
        except ValueError as exc:
            raise _ReadIssue("invalid_metadata_string_pool") from exc

    def _type_spec(self, chunk: _Chunk, type_offset: int) -> tuple[int, int]:
        if chunk.header_size < 16:
            raise _ReadIssue("invalid_type_spec_header")
        type_id, count = struct.unpack_from("<B3xI", self.data, chunk.start + 8)
        if not type_id or type_id + type_offset > 255 or count > 0xFFFF:
            raise _ReadIssue("invalid_type_spec_identity")
        if chunk.payload + count * 4 > chunk.end:
            raise _ReadIssue("truncated_type_spec_flags")
        return type_id, count

    def _offsets(self, chunk: _Chunk, count: int, spec_count: int, flags: int):
        if flags == FLAG_SPARSE:
            previous = -1
            for slot in range(count):
                index, offset = struct.unpack_from("<HH", self.data, chunk.payload + slot * 4)
                if index <= previous or index >= spec_count:
                    raise _ReadIssue("invalid_sparse_entry_index")
                previous = index
                yield index, offset * 4
        elif flags == FLAG_OFFSET16:
            for index in range(count):
                offset = struct.unpack_from("<H", self.data, chunk.payload + index * 2)[0]
                if offset != 0xFFFF:
                    yield index, offset * 4
        else:
            for index in range(count):
                offset = struct.unpack_from("<I", self.data, chunk.payload + index * 4)[0]
                if offset != 0xFFFFFFFF:
                    yield index, offset

    def _entry_key(self, offset: int, end: int) -> int:
        if offset % 4 or offset + 8 > end:
            raise _ReadIssue("invalid_entry_offset")
        size, flags, key = struct.unpack_from("<HHI", self.data, offset)
        if flags & FLAG_COMPACT:
            if flags & FLAG_COMPLEX:
                raise _ReadIssue("invalid_compact_entry")
            # A compact entry stores the key index where a full entry has size.
            return size
        if size < 8 or offset + size > end:
            raise _ReadIssue("invalid_entry_size")
        if flags & FLAG_COMPLEX:
            if size < 16:
                raise _ReadIssue("invalid_complex_entry")
            count = struct.unpack_from("<I", self.data, offset + 12)[0]
            if offset + size + count * 12 > end:
                raise _ReadIssue("truncated_complex_entry")
        else:
            if offset + size + 8 > end:
                raise _ReadIssue("truncated_entry_value")
            value_size = struct.unpack_from("<H", self.data, offset + size)[0]
            if value_size < 8 or offset + size + value_size > end:
                raise _ReadIssue("invalid_entry_value_size")
        return key

    def _record(
        self,
        package: str,
        package_id: int,
        type_id: int,
        type_name: str,
        index: int,
        key: str,
        configuration: str,
        details: dict,
    ) -> dict:
        resource_id = f"0x{(package_id << 24) | (type_id << 16) | index:08x}"
        identifier = f"{package}:{resource_id}:{configuration}"
        if identifier in self.resources:
            raise _ReadIssue("duplicate_resource_definition")
        if len(self.resources) >= MAX_DEFINITIONS:
            raise _ReadIssue("definition_limit", status="skipped_by_limit")
        self.resources[identifier] = {
            "identifier": identifier,
            "resource_id": resource_id,
            "qualified_name": f"{package}:{type_name}/{key}",
            "configuration": configuration,
            "configuration_details": details,
        }

        return self.resources[identifier]

    def _read_value(self, offset: int) -> dict:
        # _entry_key already validated the full entry and the trailing Res_value.
        size, flags, inline = struct.unpack_from("<HHI", self.data, offset)
        if flags & FLAG_COMPLEX:
            return {"kind": "bag", "status": "unsupported", "reason": "complex_entry"}
        if flags & FLAG_COMPACT:
            return self.values.decode(flags >> 8, inline)
        reserved, data_type, raw = struct.unpack_from("<BBI", self.data, offset + size + 2)
        if reserved:
            return {"kind": "unknown", "status": "unresolved", "reason": "invalid_reserved_byte"}
        return self.values.decode(data_type, raw)

    def _read_type(
        self,
        chunk: _Chunk,
        package: tuple[str, int, int],
        specs: dict[int, int],
        types: _StringPool,
        keys: _StringPool,
    ) -> None:
        if chunk.header_size < 24:
            raise _ReadIssue("invalid_type_header")
        type_id, flags, count, entries_offset, config_size = struct.unpack_from(
            "<BB2xIII", self.data, chunk.start + 8
        )
        name, package_id, type_offset = package
        if flags not in {0, FLAG_SPARSE, FLAG_OFFSET16}:
            raise _ReadIssue("unsupported_type_flags", status="partial")
        if not type_id or type_id + type_offset > 255 or type_id not in specs:
            raise _ReadIssue("missing_or_invalid_type_spec")
        spec_count = specs[type_id]
        if count > spec_count:
            raise _ReadIssue("type_entry_count_exceeds_spec")
        if config_size < 4 or config_size % 4 or config_size > chunk.header_size - 20:
            raise _ReadIssue("invalid_configuration_bounds")
        if config_size > MAX_CONFIG_SIZE:
            raise _ReadIssue("unsupported_configuration_size", status="partial")
        width = 2 if flags == FLAG_OFFSET16 else 4
        entries = chunk.start + entries_offset
        if entries_offset % 4 or chunk.payload + count * width > entries or entries > chunk.end:
            raise _ReadIssue("invalid_type_entry_bounds")
        if self.scanned_slots + count > MAX_OFFSET_SLOTS:
            raise _ReadIssue("offset_slot_limit", status="skipped_by_limit")
        self.scanned_slots += count
        type_name = _read_symbol(types, type_id - 1)
        config_start = chunk.start + 20
        configuration, details = _configuration(
            self.data[config_start : config_start + config_size]
        )
        self.type_chunks += 1
        offsets = self._offsets(chunk, count, spec_count, flags)
        entry_ends = {}
        if self.values is not None:
            # Offsets may be shared or be out of physical order. A scalar must
            # fit before the next distinct entry, even if the chunk has more data.
            slots = []
            try:
                slots.extend(offsets)
            except _ReadIssue as issue:
                self._local_issue(issue)
            ordered = sorted(
                {offset for _, offset in slots if offset % 4 == 0 and entries + offset < chunk.end}
            )
            entry_ends = dict(zip(ordered, [entries + off for off in ordered[1:]] + [chunk.end]))
            offsets = slots
        for index, offset in offsets:
            try:
                key_index = self._entry_key(entries + offset, entry_ends.get(offset, chunk.end))
                key = _read_symbol(keys, key_index)
                row = self._record(
                    name,
                    package_id,
                    type_id + type_offset,
                    type_name,
                    index,
                    key,
                    configuration,
                    details,
                )
                if self.values is not None:
                    row["value"] = self._read_value(entries + offset)
            except _ReadIssue as issue:
                self._local_issue(issue)

    def _read_package(self, chunk: _Chunk) -> None:
        if chunk.header_size < 284:
            raise _ReadIssue("invalid_package_header")
        start = chunk.start
        package_id = struct.unpack_from("<I", self.data, start + 8)[0]
        try:
            name = _symbol(
                self.data[start + 12 : start + 268].decode("utf-16-le").split("\0", 1)[0]
            )
        except UnicodeError as exc:
            raise _ReadIssue("invalid_package_name_encoding") from exc
        type_offset = (
            struct.unpack_from("<I", self.data, start + 284)[0] if chunk.header_size >= 288 else 0
        )
        if package_id > 255 or type_offset > 255:
            raise _ReadIssue("invalid_package_identity")
        type_pool_offset, key_pool_offset = struct.unpack_from("<I4xI", self.data, start + 268)
        children = list(self._chunks(chunk.payload, chunk.end))
        if not any(child.kind in {TYPE, TYPE_SPEC} for child in children):
            self.packages += 1
            if any(child.kind not in PACKAGE_METADATA | {STRING_POOL} for child in children):
                raise _ReadIssue("unsupported_package_chunk", status="partial")
            return
        if not type_pool_offset or not key_pool_offset:
            raise _ReadIssue("inherited_package_symbol_pool", status="partial")
        by_start = {child.start: child for child in children}
        types = self._read_pool(by_start.get(start + type_pool_offset))
        keys = self._read_pool(by_start.get(start + key_pool_offset))
        self.packages += 1
        specs = {}
        for child in children:
            try:
                if child.kind == TYPE_SPEC:
                    type_id, count = self._type_spec(child, type_offset)
                    if type_id in specs:
                        raise _ReadIssue("duplicate_type_spec")
                    specs[type_id] = count
                elif child.kind == TYPE:
                    self._read_type(child, (name, package_id, type_offset), specs, types, keys)
                elif child.kind not in PACKAGE_METADATA | {STRING_POOL}:
                    raise _ReadIssue("unsupported_package_chunk", status="partial")
            except _ReadIssue as issue:
                self._local_issue(issue)

    def read(self) -> dict:
        try:
            if len(self.data) > MAX_ARSC_BYTES:
                raise _ReadIssue("table_byte_limit", status="skipped_by_limit")
            table = self._read_chunk(0, len(self.data))
            if table.kind != TABLE or table.end != len(self.data) or table.header_size < 12:
                raise _ReadIssue("invalid_resource_table_header")
            self.declared_packages = struct.unpack_from("<I", self.data, 8)[0]
            if self.declared_packages > MAX_PACKAGES:
                raise _ReadIssue("package_limit", status="skipped_by_limit")
            found_packages = 0
            chunks = self._chunks(table.payload, table.end)
            if self.values is not None:
                # Locate the global value pool independently of the package order.
                chunks = list(chunks)
                pools = [chunk for chunk in chunks if chunk.kind == STRING_POOL]
                if len(pools) == 1:
                    try:
                        self.values.pool = self._read_pool(pools[0])
                        self.values.style_count = struct.unpack_from(
                            "<I", self.data, pools[0].start + 12
                        )[0]
                    except _ReadIssue as issue:
                        self.values.pool_issue = issue.reason
                elif len(pools) > 1:
                    self.values.pool_issue = "ambiguous_value_string_pool"
            for chunk in chunks:
                if chunk.kind == PACKAGE:
                    found_packages += 1
                    if found_packages > MAX_PACKAGES:
                        raise _ReadIssue("package_limit", status="skipped_by_limit")
                    try:
                        self._read_package(chunk)
                    except _ReadIssue as issue:
                        self._local_issue(issue)
                elif chunk.kind != STRING_POOL:
                    self._remember_issue(_ReadIssue("unsupported_table_chunk", status="partial"))
            if found_packages != self.declared_packages:
                raise _ReadIssue("package_count_mismatch")
        except _ReadIssue as issue:
            self._remember_issue(issue)
        return self._result()

    def _result(self) -> dict:
        resources = sorted(self.resources.values(), key=lambda row: row["identifier"])
        status = "complete"
        if self.issues:
            statuses = set(self.issues.values())
            if resources or "partial" in statuses:
                status = "partial"
            elif "failed" in statuses:
                status = "failed"
            else:
                status = "skipped_by_limit"
        result = {
            "status": status,
            "reason": next(iter(self.issues), None),
            "issues": list(self.issues),
            "resources": resources,
            "counts": {
                "declared_packages": self.declared_packages,
                "packages": self.packages,
                "type_chunks": self.type_chunks,
                "definitions": len(resources),
                "resource_ids": len(
                    {
                        (row["qualified_name"].partition(":")[0], row["resource_id"])
                        for row in resources
                    }
                ),
                "configurations": len({row["configuration"] for row in resources}),
            },
        }
        if self.values is not None:
            # A local reference names an ID, independently of which configuration
            # Android might later select. Dynamic IDs need runtime package mappings.
            names_by_id: dict[str, set[str]] = {}
            for row in resources:
                names_by_id.setdefault(row["resource_id"], set()).add(row["qualified_name"])
            for row in resources:
                value = row["value"]
                if value["kind"] in {"reference", "attribute"}:
                    names = names_by_id.get(value["reference_id"])
                    if names and len(names) == 1:
                        value["target_name"] = next(iter(names))
            result["value_status_counts"] = dict(
                Counter(row["value"]["status"] for row in resources)
            )
        return result


def inspect_arsc(data: bytes, *, include_values: bool = False) -> dict:
    """Read concrete typed definitions from a bounded resources.arsc payload.

    IDs describe the compiled table's package/type/entry namespace. Qualifier
    labels cover common fields, while configuration identity includes every
    serialized configuration byte apart from size and trailing zero padding.
    A partial result contains only the definitions read successfully.
    """
    return _ResourceTable(data, include_values).read()
