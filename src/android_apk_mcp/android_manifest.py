"""Read declared Android manifest metadata from text XML or Android binary XML."""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_XML_NODES = 20_000
MAX_XML_DEPTH = 64
MAX_ATTRIBUTES = 256
MAX_POOL_STRINGS = 65_536
MAX_POOL_CACHE_BYTES = MAX_MANIFEST_BYTES * 2

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TYPES = {"activity", "activity-alias", "service", "receiver", "provider"}
PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
LAUNCHER_CATEGORIES = {
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
}
APPLICATION_BOOLEAN_FIELDS = {
    "debuggable": "debuggable",
    "allow_backup": "allowBackup",
    "uses_cleartext_traffic": "usesCleartextTraffic",
    "enabled": "enabled",
}
APPLICATION_TEXT_FIELDS = {
    "network_security_config": "networkSecurityConfig",
    "permission": "permission",
    "full_backup_content": "fullBackupContent",
    "data_extraction_rules": "dataExtractionRules",
}
COMPONENT_BOOLEAN_FIELDS = {"exported": "exported", "enabled": "enabled"}
COMPONENT_TEXT_FIELDS = {"permission": "permission"}
PROVIDER_TEXT_FIELDS = {
    **COMPONENT_TEXT_FIELDS,
    "read_permission": "readPermission",
    "write_permission": "writePermission",
}
PROVIDER_BOOLEAN_FIELDS = {
    **COMPONENT_BOOLEAN_FIELDS,
    "grant_uri_permissions": "grantUriPermissions",
}
ALIAS_TEXT_FIELDS = {**COMPONENT_TEXT_FIELDS, "target_activity": "targetActivity"}

# The chunk and value layouts follow AOSP androidfw's ResourceTypes.h.
# https://android.googlesource.com/platform/frameworks/base/+/master/libs/androidfw/include/androidfw/ResourceTypes.h
STRING_POOL = 0x0001
BINARY_XML = 0x0003
START_ELEMENT = 0x0102
END_ELEMENT = 0x0103
CDATA = 0x0104
NO_STRING = 0xFFFFFFFF


def _expanded(namespace: str | None, local: str) -> str:
    return f"{{{namespace}}}{local}" if namespace else local


def _android(attrs: dict[str, str | None], name: str) -> str | None:
    return attrs.get(_expanded(ANDROID_NS, name))


def _text(value: str | None) -> str | None:
    if value is None or len(value) > 1024 or not value.strip():
        return None
    if any(ord(character) < 32 for character in value):
        return None
    return value


def _uint32(value: str | None) -> int | None:
    if value is None or len(value) > 16:
        return None
    try:
        parsed = int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return None
    return parsed if 0 <= parsed <= 0xFFFFFFFF else None


def _sdk(value: str | None) -> int | str | None:
    value = _text(value)
    parsed = _uint32(value)
    return value if parsed is None else parsed


def _declared_boolean(value: str | None) -> bool | None:
    if value in {"true", "1"}:
        return True
    if value in {"false", "0"}:
        return False
    return None


def _security_metadata(
    attrs: dict[str, str | None], boolean_fields: dict[str, str], text_fields: dict[str, str]
) -> dict:
    return {
        **{name: _declared_boolean(_android(attrs, xml)) for name, xml in boolean_fields.items()},
        **{name: _text(_android(attrs, xml)) for name, xml in text_fields.items()},
        "declared_attributes": sorted(
            name
            for name, xml in (boolean_fields | text_fields).items()
            if _expanded(ANDROID_NS, xml) in attrs
        ),
    }


def _qualified_class_name(name: str, package: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


class _Collector:
    def __init__(self, form: str):
        self.summary = {
            "format": form,
            "package": None,
            "split": None,
            "version_name": None,
            "version_code": None,
            "min_sdk": None,
            "target_sdk": None,
            "application": None,
            "permissions": [],
            "components": [],
            "launchers": [],
        }
        self.path: list[str] = []
        self.component: dict | None = None
        self.filter_actions: set[str] = set()
        self.filter_categories: set[str] = set()
        self.nodes = 0

    def start(self, name: str, attrs: dict[str, str | None]) -> None:
        self.nodes += 1
        depth = len(self.path)
        if self.nodes > MAX_XML_NODES or depth >= MAX_XML_DEPTH or len(attrs) > MAX_ATTRIBUTES:
            raise ValueError("Android manifest exceeds the XML structure limits")

        if depth == 0:
            self._manifest(name, attrs)
        elif depth == 1 and name == "uses-sdk":
            self.summary["min_sdk"] = _sdk(_android(attrs, "minSdkVersion"))
            self.summary["target_sdk"] = _sdk(_android(attrs, "targetSdkVersion"))
        elif depth == 1 and name in PERMISSION_TAGS:
            permission = _text(_android(attrs, "name"))
            if permission:
                self.summary["permissions"].append(permission)
        elif depth == 1 and name == "application" and self.summary["application"] is None:
            self.summary["application"] = _security_metadata(
                attrs, APPLICATION_BOOLEAN_FIELDS, APPLICATION_TEXT_FIELDS
            )
        elif self.path == ["manifest", "application"] and name in COMPONENT_TYPES:
            self._component(name, attrs)
        elif depth == 3 and self.component is not None:
            if name == "intent-filter":
                self.component["intent_filter_count"] += 1
                self.filter_actions.clear()
                self.filter_categories.clear()
            elif name == "path-permission" and self.component["type"] == "provider":
                self.component["path_permission_count"] += 1
        elif depth == 4 and self.component is not None and self.path[-1] == "intent-filter":
            intent_name = _text(_android(attrs, "name"))
            if intent_name and name == "action":
                self.filter_actions.add(intent_name)
            if intent_name and name == "category":
                self.filter_categories.add(intent_name)

        self.path.append(name)

    def _manifest(self, name: str, attrs: dict[str, str | None]) -> None:
        if name != "manifest" or self.summary["package"] is not None:
            raise ValueError("Expected one Android manifest root element")
        package = _text(attrs.get("package"))
        if package is None:
            raise ValueError("Android manifest has no package identifier")
        self.summary["package"] = package
        self.summary["split"] = _text(attrs.get("split"))
        self.summary["version_name"] = _text(_android(attrs, "versionName"))
        version = _uint32(_android(attrs, "versionCode"))
        major_version = _uint32(_android(attrs, "versionCodeMajor"))
        if version is not None:
            self.summary["version_code"] = ((major_version or 0) << 32) | version

    def _component(self, kind: str, attrs: dict[str, str | None]) -> None:
        name = _text(_android(attrs, "name"))
        if name is None:
            return
        package = self.summary["package"]
        boolean_fields = COMPONENT_BOOLEAN_FIELDS
        text_fields = COMPONENT_TEXT_FIELDS
        if kind == "provider":
            boolean_fields = PROVIDER_BOOLEAN_FIELDS
            text_fields = PROVIDER_TEXT_FIELDS
        elif kind == "activity-alias":
            text_fields = ALIAS_TEXT_FIELDS
        self.component = {
            "type": kind,
            "name": _qualified_class_name(name, package),
            **_security_metadata(attrs, boolean_fields, text_fields),
            "intent_filter_count": 0,
            "launcher": False,
        }
        if kind == "provider":
            self.component["path_permission_count"] = 0
        elif kind == "activity-alias":
            target = self.component["target_activity"]
            if target is not None and not target.startswith(("@", "?")):
                self.component["target_activity"] = _qualified_class_name(target, package)
        self.summary["components"].append(self.component)

    def end(self, name: str) -> None:
        if not self.path or self.path[-1] != name:
            raise ValueError("Android manifest contains mismatched element boundaries")
        depth = len(self.path) - 1
        if depth == 3 and name == "intent-filter" and self.component is not None:
            if (
                self.component["type"] in {"activity", "activity-alias"}
                and "android.intent.action.MAIN" in self.filter_actions
                and self.filter_categories.intersection(LAUNCHER_CATEGORIES)
            ):
                self.component["launcher"] = True
            self.filter_actions.clear()
            self.filter_categories.clear()
        if depth == 2:
            self.component = None
        self.path.pop()

    def doctype(self, name: str, public_id: str | None, system_id: str | None) -> None:
        raise ValueError("Android manifest XML must not contain a DOCTYPE declaration")

    def close(self) -> dict:
        if self.path or self.summary["package"] is None:
            raise ValueError("Android manifest document is incomplete")
        self.summary["permissions"] = sorted(set(self.summary["permissions"]))
        self.summary["components"].sort(key=lambda item: (item["type"], item["name"]))
        self.summary["launchers"] = sorted(
            {item["name"] for item in self.summary["components"] if item["launcher"]}
        )
        return self.summary


def _chunk(data: bytes, offset: int, limit: int) -> tuple[int, int, int]:
    if offset + 8 > limit:
        raise ValueError("Truncated Android binary XML chunk header")
    kind, header_size, size = struct.unpack_from("<HHI", data, offset)
    if header_size < 8 or size < header_size or size > limit - offset:
        raise ValueError("Invalid Android binary XML chunk bounds")
    return kind, header_size, offset + size


class _StringPool:
    def __init__(self, data: bytes, offset: int, header_size: int, end: int):
        if header_size < 28:
            raise ValueError("Truncated Android binary XML string pool")
        count, styles, flags, first, style_start = struct.unpack_from("<IIIII", data, offset + 8)
        if count > MAX_POOL_STRINGS or styles > MAX_POOL_STRINGS:
            raise ValueError("Android binary XML string pool exceeds the entry limit")
        offsets = offset + header_size
        start = offset + first
        string_end = offset + style_start if style_start else end
        if offsets + (count + styles) * 4 > start or not start <= string_end <= end:
            raise ValueError("Invalid Android binary XML string pool bounds")

        self.data = data
        self.offsets = offsets
        self.start = start
        self.end = string_end
        self.count = count
        self.utf8 = bool(flags & 0x100)
        self.cache: dict[int, str] = {}
        self.decoded_bytes = 0

    def read(self, index: int) -> str | None:
        if index == NO_STRING:
            return None
        if index >= self.count:
            raise ValueError("Invalid Android binary XML string reference")
        offset = struct.unpack_from("<I", self.data, self.offsets + index * 4)[0]
        position = self.start + offset
        if position >= self.end:
            raise ValueError("Invalid Android binary XML string offset")
        if position in self.cache:
            return self.cache[position]

        if self.utf8:
            _, start = self._length(position, 1)
            count, start = self._length(start, 1)
            end = start + count
            # Android can truncate a long UTF-8 byte length to 15 encoded bits.
            if end >= self.end or self.data[end] != 0:
                end = self.data.find(b"\0", end, self.end)
                if end < 0 or (end - start) & 0x7FFF != count:
                    raise ValueError("Unterminated Android binary XML string")
            encoding = "utf-8"
        else:
            count, start = self._length(position, 2)
            end = start + count * 2
            if end + 2 > self.end or self.data[end : end + 2] != b"\0\0":
                raise ValueError("Unterminated Android binary XML string")
            encoding = "utf-16-le"

        self.decoded_bytes += end - start
        if self.decoded_bytes > MAX_POOL_CACHE_BYTES:
            raise ValueError("Android binary XML strings exceed the decode budget")
        try:
            value = self.data[start:end].decode(encoding)
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid Android binary XML string encoding") from exc
        self.cache[position] = value
        return value

    def _length(self, position: int, width: int) -> tuple[int, int]:
        if position + width > self.end:
            raise ValueError("Truncated Android binary XML string length")
        value = int.from_bytes(self.data[position : position + width], "little")
        position += width
        high_bit = 1 << (width * 8 - 1)
        if value & high_bit:
            if position + width > self.end:
                raise ValueError("Truncated Android binary XML string length")
            extra = int.from_bytes(self.data[position : position + width], "little")
            value = ((value & (high_bit - 1)) << (width * 8)) | extra
            position += width
        return value, position


def _binary_name(data: bytes, position: int, strings: _StringPool) -> str:
    ns_index, name_index = struct.unpack_from("<II", data, position)
    namespace = strings.read(ns_index)
    name = strings.read(name_index)
    if not name or len(name) > 1024 or (namespace and len(namespace) > 1024):
        raise ValueError("Invalid Android binary XML element or attribute name")
    return _expanded(namespace, name)


def _binary_attributes(
    data: bytes, position: int, end: int, strings: _StringPool, *, preserve_types: bool = False
) -> dict[str, str | None]:
    start, width, count = struct.unpack_from("<HHH", data, position + 8)
    if start < 20 or width < 20 or count > MAX_ATTRIBUTES or position + start + width * count > end:
        raise ValueError("Invalid Android binary XML attribute bounds")
    attrs = {}
    for offset in range(position + start, position + start + width * count, width):
        name = _binary_name(data, offset, strings)
        if name in attrs:
            raise ValueError("Duplicate Android binary XML attribute")
        raw, value_size, reserved, kind, value = struct.unpack_from("<IHBBI", data, offset + 8)
        if value_size != 8 or reserved != 0:
            raise ValueError("Invalid Android binary XML typed attribute")
        if raw != NO_STRING:
            attrs[name] = strings.read(raw)
        elif kind == 0x03:
            attrs[name] = strings.read(value)
        elif preserve_types and kind == 0x10:
            attrs[name] = str(value - 2**32 if value >= 2**31 else value)
        elif preserve_types and kind == 0x11:
            attrs[name] = f"0x{value:08x}"
        elif kind in {0x10, 0x11}:
            attrs[name] = str(value)
        elif kind == 0x12:
            attrs[name] = "true" if value else "false"
        elif kind in {0x01, 0x07}:
            attrs[name] = f"@0x{value:08x}"
        elif kind in {0x02, 0x08}:
            attrs[name] = f"?0x{value:08x}"
        elif preserve_types:
            attrs[name] = f"@raw(0x{kind:02x},0x{value:08x})"
        else:
            attrs[name] = None
    return attrs


def _read_binary_xml(
    data: bytes, collector: _Collector | _ResourceXmlCollector, *, preserve_types: bool = False
) -> None:
    kind, offset, limit = _chunk(data, 0, len(data))
    if kind != BINARY_XML or limit != len(data):
        raise ValueError("Invalid Android binary XML file bounds")
    strings = None
    chunks = 0
    while offset < limit:
        chunks += 1
        if chunks > MAX_XML_NODES * 3:
            raise ValueError("Android binary XML exceeds the chunk limit")
        kind, header_size, end = _chunk(data, offset, limit)
        if kind == STRING_POOL:
            if strings is not None:
                raise ValueError("Duplicate Android binary XML string pool")
            strings = _StringPool(data, offset, header_size, end)
        elif kind in {START_ELEMENT, END_ELEMENT}:
            if strings is None:
                raise ValueError("Android binary XML element has no string pool")
            extension = offset + header_size
            extension_size = 20 if kind == START_ELEMENT else 8
            if header_size < 16 or extension + extension_size > end:
                raise ValueError("Truncated Android binary XML element")
            name = _binary_name(data, extension, strings)
            if kind == START_ELEMENT:
                collector.start(
                    name,
                    _binary_attributes(
                        data, extension, end, strings, preserve_types=preserve_types
                    ),
                )
            else:
                collector.end(name)
        elif kind == CDATA and isinstance(collector, _ResourceXmlCollector):
            extension = offset + header_size
            if strings is None or header_size < 16 or extension + 12 > end:
                raise ValueError("Truncated Android binary XML text")
            collector.data(strings.read(struct.unpack_from("<I", data, extension)[0]) or "")
        offset = end


def _inspect_binary_xml(data: bytes) -> dict:
    collector = _Collector("axml")
    _read_binary_xml(data, collector)
    return collector.close()


class _ResourceXmlCollector:
    def __init__(self):
        self.tree = ET.TreeBuilder()
        self.path: list[str] = []
        self.nodes = 0
        self.estimated_bytes = 0
        self.unresolved = 0

    def _consume(self, characters: int) -> None:
        # UTF-8 and escaped XML characters can consume more than one byte.
        self.estimated_bytes += characters * 6
        if self.estimated_bytes > MAX_MANIFEST_BYTES:
            raise ValueError("Decoded resource XML exceeds the size limit")

    def start(self, name: str, attrs: dict[str, str | None]) -> None:
        if (
            len(self.path) >= MAX_XML_DEPTH
            or self.nodes >= MAX_XML_NODES
            or len(attrs) > MAX_ATTRIBUTES
            or (self.nodes and not self.path)
        ):
            raise ValueError("Resource XML exceeds its structure limits")
        self._consume(
            2 * len(name) + 5 + sum(len(key) + len(value or "") + 4 for key, value in attrs.items())
        )
        self.unresolved += sum(
            value is None or value.startswith(("@0x", "?0x", "@raw(")) for value in attrs.values()
        )
        self.tree.start(
            name,
            {key: value if value is not None else "@raw(null)" for key, value in attrs.items()},
        )
        self.nodes += 1
        self.path.append(name)

    def end(self, name: str) -> None:
        if not self.path or self.path.pop() != name:
            raise ValueError("Unbalanced resource XML elements")
        self.tree.end(name)

    def data(self, text: str) -> None:
        if self.path:
            self._consume(len(text))
            self.tree.data(text)
        elif text.strip():
            raise ValueError("Resource XML contains text outside its root")

    def doctype(self, name: str, public_id: str | None, system_id: str | None) -> None:
        raise ValueError("Resource XML must not contain a DOCTYPE declaration")

    def close(self) -> tuple[bytes, int]:
        if self.path or not self.nodes:
            raise ValueError("Resource XML document is incomplete")
        result = ET.tostring(self.tree.close(), encoding="utf-8", xml_declaration=True)
        if len(result) > MAX_MANIFEST_BYTES:
            raise ValueError("Decoded resource XML exceeds the size limit")
        # Verify generated names and namespace syntax as well as document structure.
        ET.fromstring(result)
        return result, self.unresolved


def decode_resource_xml(payload: bytes) -> tuple[bytes, int]:
    """Render bounded XML with explicit unresolved resource references and typed words."""
    if not payload or len(payload) > MAX_MANIFEST_BYTES:
        raise ValueError("Resource XML must have between 1 byte and 4 MiB")
    collector = _ResourceXmlCollector()
    try:
        if payload.startswith(b"\x03\x00"):
            _read_binary_xml(payload, collector, preserve_types=True)
            return collector.close()
        parser = ET.XMLParser(target=collector)
        parser.feed(payload)
        return parser.close()
    except (ET.ParseError, LookupError) as exc:
        raise ValueError("Input is not a readable Android XML resource") from exc


def inspect_manifest(payload: bytes) -> dict:
    """Return package, release, SDK and component declarations for one manifest.

    Boolean values record explicit literals. The declared_attributes lists
    distinguish omitted values from declarations whose literals are unresolved.
    The function does not infer Android runtime defaults.
    Malformed or unsupported documents raise ValueError.
    """
    if not payload or len(payload) > MAX_MANIFEST_BYTES:
        raise ValueError("Android manifest must have between 1 byte and 4 MiB")
    if payload.startswith(b"\x03\x00"):
        return _inspect_binary_xml(payload)
    try:
        parser = ET.XMLParser(target=_Collector("xml"))
        parser.feed(payload)
        return parser.close()
    except (ET.ParseError, LookupError) as exc:
        raise ValueError("Input is not a readable Android XML manifest") from exc
