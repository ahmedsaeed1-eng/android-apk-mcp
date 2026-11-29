"""Read bounded DEX annotations and encoded static initial values for the Smali writer."""

from __future__ import annotations

import json
import math
import re
import struct

from .dex_reader import DexError
from .project_decompile import _deadline

NAME = r"[A-Za-z_$][A-Za-z0-9_$-]*"
OBJECT = rf"L(?:{NAME}/)*{NAME};"
TYPE = rf"\[{{0,255}}(?:[ZBSCIJFD]|{OBJECT})"


def _checked(value, pattern):
    if not re.fullmatch(pattern, value, re.ASCII):
        raise DexError("unsupported_identifier")
    return value


def _literal(value):
    if "\ufffd" in value:
        raise DexError("ambiguous_string_decoding")
    return json.dumps(value, ensure_ascii=True)


def _ref(dex, table, index):
    owner, signature, name = dex.unpack("HHI", dex.item(table, index))
    owner = dex.type_name(owner)
    # Array types may own a method reference, for example Object[].clone().
    owner = _checked(owner, TYPE if table == "methods" and owner.startswith("[") else OBJECT)
    if table == "fields":
        return (
            f"{owner}->{_checked(dex.name(name), NAME)}:{_checked(dex.type_name(signature), TYPE)}"
        )
    name = _checked(dex.name(name), NAME + "|<init>|<clinit>")
    sig = _checked(dex.descriptor(signature), rf"\((?:{TYPE})*\)(?:V|{TYPE})")
    return f"{owner}->{name}{sig}"


MAX_NODES = 64_000
MAX_TEXT = 4 * 1024**2
MAX_DEPTH = 20
WIDTHS = {0: 1, 2: 2, 3: 2, 4: 4, 6: 8, 16: 4, 17: 8, **dict.fromkeys(range(21, 28), 4)}
PRIMITIVES = {"B": 0, "S": 2, "C": 3, "I": 4, "J": 6, "F": 16, "D": 17, "Z": 31}
VISIBILITY = ("build", "runtime", "system")


def _floating(bits, width):
    packed = bits.to_bytes(width, "little")
    number = struct.unpack("<f" if width == 4 else "<d", packed)[0]
    suffix = "f" if width == 4 else ""
    if math.isnan(number):
        if bits != (0x7FC00000 if width == 4 else 0x7FF8000000000000):
            raise DexError("unsupported_nan_payload")
        return "NaN" + suffix
    if math.isinf(number):
        return ("-" if number < 0 else "") + "Infinity" + suffix
    return repr(number) + suffix


class ClassMetadata:
    """Resolve only entries belonging to the current class, in declared member order."""

    def __init__(self, dex, owner, directory, values, data_offset, deadline):
        self.dex = dex
        self.deadline = deadline
        self.nodes = MAX_NODES
        self.text = MAX_TEXT
        self.class_offset = 0
        self.fields = {}
        self.methods = {}
        self.parameters = {}
        self.values = []
        self.value_index = 0
        if directory:
            self._aligned(directory, 16)
            self.class_offset, nf, nm, np = dex.unpack("4I", directory)
            self._spend(nf + nm + np)
            pos = directory + 16
            dex.check_data(pos, 8 * (nf + nm + np))
            for count, table, mapping in (
                (nf, "fields", self.fields),
                (nm, "methods", self.methods),
                (np, "methods", self.parameters),
            ):
                last = -1
                for _ in range(count):
                    idx, offset = dex.unpack("II", pos)
                    pos += 8
                    mapped_owner, sig, name = dex.unpack("HHI", dex.item(table, idx))
                    if idx <= last or mapped_owner != owner or not offset or (sig, name) in mapping:
                        raise DexError("invalid_annotation_directory_member")
                    last = idx
                    mapping[sig, name] = offset
        if values:
            count, pos = dex.uleb(values)
            static_fields = dex.uleb(data_offset)[0] if data_offset else 0
            if count > static_fields or count > self.nodes:
                raise DexError("invalid_static_value_count")
            for _ in range(count):
                value, pos, kind = self._value(pos, 0)
                self.values.append((kind, value))

    def _spend(self, count=1):
        self.nodes -= count
        if self.nodes < 0:
            raise DexError("annotation_item_limit")
        _deadline(self.deadline)

    def _text(self, value):
        self.text -= len(value.encode())
        if self.text < 0:
            raise DexError("annotation_text_limit")
        return value

    def _aligned(self, offset, size):
        if not offset or offset % 4:
            raise DexError("invalid_annotation_offset")
        self.dex.check_data(offset, size)

    def _value(self, pos, depth):
        self._spend()
        if depth > MAX_DEPTH:
            raise DexError("annotation_depth_limit")
        dex = self.dex
        dex.check_data(pos, 1)
        header = dex.data[pos]
        kind, arg = header & 31, header >> 5
        pos += 1
        if kind in WIDTHS:
            width = WIDTHS[kind]
            size = arg + 1
            if size > width:
                raise DexError("invalid_encoded_value_width")
            dex.check_data(pos, size)
            num = int.from_bytes(dex.data[pos : pos + size], "little", signed=kind in (0, 2, 4, 6))
            pos += size
            if kind in (0, 2, 4, 6):
                value = str(num) + {0: "t", 2: "s", 4: "", 6: "L"}[kind]
            elif kind == 3:
                value = f"'\\u{num:04x}'"
            elif kind in (16, 17):
                value = _floating(num << (8 * (width - size)), width)
            elif kind == 21:
                value = _checked(dex.descriptor(num), rf"\((?:{TYPE})*\)(?:V|{TYPE})")
            elif kind == 22:
                raise DexError("unsupported_encoded_method_handle")
            elif kind == 23:
                value = _literal(dex.name(num))
            elif kind == 24:
                value = _checked(dex.type_name(num), rf"(?:V|{TYPE})")
            elif kind in (25, 27):
                value = (".enum " if kind == 27 else "") + _ref(dex, "fields", num)
            else:
                value = _ref(dex, "methods", num)
            return self._text(value), pos, kind
        if kind == 31 and arg <= 1:
            return ("true" if arg else "false"), pos, kind
        if arg or kind not in (28, 29, 30):
            raise DexError("invalid_encoded_value_type")
        if kind == 30:
            return "null", pos, kind
        if kind == 29:
            _, text, pos = self._annotation(pos, depth, ".subannotation ", ".end subannotation")
            return text, pos, kind
        count, pos = dex.uleb(pos)
        if count > self.nodes:
            raise DexError("annotation_item_limit")
        values = []
        for _ in range(count):
            value, pos, _ = self._value(pos, depth + 1)
            values.append(value)
        return "{" + ", ".join(values) + "}", pos, kind

    def _annotation(self, pos, depth, start, end):
        dex = self.dex
        annotation_type, pos = dex.uleb(pos)
        descriptor = self._text(_checked(dex.type_name(annotation_type), OBJECT))
        count, pos = dex.uleb(pos)
        if count > self.nodes:
            raise DexError("annotation_item_limit")
        lines = [start + descriptor]
        last = -1
        for _ in range(count):
            name, pos = dex.uleb(pos)
            if name <= last:
                raise DexError("unordered_annotation_elements")
            last = name
            key = self._text(_checked(dex.name(name), NAME))
            value, pos, _ = self._value(pos, depth + 1)
            first, *rest = value.split("\n")
            lines.append(f"    {key} = {first}")
            lines.extend("    " + line for line in rest)
        lines.append(end)
        return annotation_type, "\n".join(lines), pos

    def annotations(self, offset, indent=""):
        if not offset:
            return
        self._aligned(offset, 4)
        (count,) = self.dex.unpack("I", offset)
        self._spend(count)
        self.dex.check_data(offset + 4, 4 * count)
        last = -1
        for i in range(count):
            (pos,) = self.dex.unpack("I", offset + 4 + 4 * i)
            self.dex.check_data(pos, 1)
            vis = self.dex.data[pos]
            if vis >= len(VISIBILITY):
                raise DexError("invalid_annotation_visibility")
            annotation_type, text, _ = self._annotation(
                pos + 1, 0, ".annotation " + VISIBILITY[vis] + " ", ".end annotation"
            )
            if annotation_type <= last:
                raise DexError("unordered_annotation_set")
            last = annotation_type
            for line in text.split("\n"):
                yield indent + line

    def field_suffix(self, item, typ):
        if self.value_index >= len(self.values):
            return ""
        kind, value = self.values[self.value_index]
        self.value_index += 1
        valid = (
            PRIMITIVES.get(typ) == kind
            or (kind == 30 and typ.startswith(("L", "[")))
            or (kind == 23 and typ == "Ljava/lang/String;")
            or (kind == 24 and typ == "Ljava/lang/Class;")
        )
        if not valid or not item.access_flags & 8:
            raise DexError("unsupported_static_field_initializer")
        return " = " + value

    def parameter_lines(self, offset, debug_params, signature, static):
        if not offset:
            yield from debug_params
            return
        self._aligned(offset, 4)
        (count,) = self.dex.unpack("I", offset)
        types = re.findall(TYPE, signature[1 : signature.index(")")])
        if count != len(types):
            raise DexError("invalid_parameter_annotation_count")
        self._spend(count)
        self.dex.check_data(offset + 4, count * 4)
        names = {line.partition(",")[0]: line for line in debug_params}
        register = 0 if static else 1
        for i, typ in enumerate(types):
            (entry,) = self.dex.unpack("I", offset + 4 + 4 * i)
            head = f"    .param p{register}"
            annotations = list(self.annotations(entry, "        "))
            if annotations:
                yield names.get(head, head)
                yield from annotations
                yield "    .end param"
            elif head in names:
                yield names[head]
            register += 2 if typ in ("J", "D") else 1

    def finished(self):
        if self.fields or self.methods or self.parameters or self.value_index != len(self.values):
            raise DexError("unmatched_class_metadata")
