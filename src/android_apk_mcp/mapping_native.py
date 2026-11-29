"""Match ProGuard/R8 name records to exact residual DEX definition descriptors."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 64 * 1024**2
MAX_LINE = 32 * 1024
MAX_CLASSES = 100_000
MAX_MEMBERS = 400_000
MAX_EXPANDED = 96 * 1024**2
MAX_SIGNATURE = 8192

ATOM = r"[^\s.\[\]():;/<>#,\\\x00-\x1f\x7f]+"
QUALIFIED = re.compile(rf"{ATOM}(?:\.{ATOM})*\Z")
CLASS = re.compile(r"(\S+)\s+->\s+(\S+):\Z")
METHOD = re.compile(r"(?:(\d+):(\d+):)?([^\s]+)\s+([^\s(]+)\(([^()]*)\)(?::\d+(?::\d+)?)?\Z")
PRIMITIVES = {
    "void": "V",
    "boolean": "Z",
    "byte": "B",
    "char": "C",
    "short": "S",
    "int": "I",
    "long": "J",
    "float": "F",
    "double": "D",
}
TYPE = r"\[{0,255}(?:[ZBCSIJFD]|L[^.;\s\[\]():]+;)"
RESIDUAL_METHOD = re.compile(rf"\((?:{TYPE})*\)(?:V|{TYPE})\Z")
RESIDUAL_FIELD = re.compile(TYPE + r"\Z")
SUPPORTED_VERSIONS = {"0", "1.0", "2.0", "2.1", "2.2"}


def _lines(data, deadline):
    stream = io.BytesIO(data)
    number = 0
    while raw := stream.readline(MAX_LINE + 1):
        number += 1
        if len(raw) > MAX_LINE:
            raise ValueError(f"Mapping line {number} exceeds the line size limit.")
        if deadline is not None and number % 128 == 1 and time.monotonic() >= deadline:
            raise ValueError("Mapping read exceeded the project deadline.")
        try:
            text = raw.decode("utf-8-sig" if number == 1 else "utf-8").strip()
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid UTF-8 on mapping line {number}.") from exc
        if text:
            yield number, text


def _obj(name):
    if not QUALIFIED.fullmatch(name):
        raise ValueError("invalid class name")
    return "L" + name.replace(".", "/") + ";"


def _pair(typ, classes, allow_void=False):
    base = typ.rstrip("[]")
    suffix = typ[len(base) :]
    n = len(suffix) // 2
    if n > 255 or suffix != "[]" * n or (base == "void" and (n or not allow_void)):
        raise ValueError("invalid type")
    original = PRIMITIVES[base] if base in PRIMITIVES else _obj(base)
    obfuscated = classes.get(original, original)
    return "[" * n + original, "[" * n + obfuscated if obfuscated is not None else None


@dataclass
class _Member:
    kind: str
    owner: str
    name: str
    original: str
    inferred: str | None
    residual: str | None = None
    status: str = "mapped"


def _read_member(left, name, owner, renamed, classes):
    if "(" in left:
        m = METHOD.fullmatch(left)
        if not m:
            raise ValueError("invalid method declaration")
        lo, hi, typ, path, params = m.groups()
        if lo and (len(lo) > 10 or len(hi) > 10 or int(lo) > int(hi)):
            raise ValueError("invalid line range")
        args = params.split(",") if params.strip() else []
        if len(args) > 255:
            raise ValueError("parameter count limit")
        pairs = [_pair(arg.strip(), classes) for arg in args]
        ret, obf_ret = _pair(typ, classes, True)
        original_sig = "(" + "".join(v for v, _ in pairs) + ")" + ret
        inferred = None
        if obf_ret is not None and all(o is not None for _, o in pairs):
            if sum(len(o) for _, o in pairs) + len(obf_ret) + 2 > MAX_SIGNATURE:
                raise ValueError("expanded method descriptor limit")
            inferred = "(" + "".join(o for _, o in pairs) + ")" + obf_ret
        group = (renamed, name, lo, hi) if lo else None
        kind = "method"
    else:
        fields = left.split()
        if len(fields) != 2:
            raise ValueError("invalid field declaration")
        typ, path = fields
        original_sig, inferred = _pair(typ, classes)
        group, kind = None, "field"
    qualifier, _, simple = path.rpartition(".")
    for token in (simple, name):
        if not re.fullmatch(ATOM, token) and not (
            kind == "method" and token in {"<init>", "<clinit>"}
        ):
            raise ValueError("invalid member name")
    owner = _obj(qualifier) if qualifier else owner
    sep = ":" if kind == "field" else ""
    original = owner + "->" + simple + sep + original_sig
    if len(original) > MAX_SIGNATURE or (inferred and len(inferred) > MAX_SIGNATURE):
        raise ValueError("member descriptor limit")
    return _Member(kind, renamed, name, original, inferred), group


def _annotation(text):
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        # Historical examples and some mapping tools use single-quoted metadata.
        value = ast.literal_eval(text)
    if not isinstance(value, dict) or not isinstance(value.get("id"), str):
        raise ValueError("invalid mapping metadata")
    return value


class NameMapping:
    def __init__(self):
        self.metadata = {}
        self._index = {}
        self._blocked = {}
        self._owner_status = {}

    def lookup(self, kind, identifier):
        result = {"identifier": identifier}
        if kind not in {"class", "method", "field"}:
            return {**result, "status": "unsupported"}
        owner, sep, tail = identifier.partition("->")
        if owner in self._owner_status:
            return {**result, "status": self._owner_status[owner]}
        if sep:
            name = tail.partition("(" if kind == "method" else ":")[0]
            blocked = self._blocked.get((kind, owner, name))
            if blocked:
                return {**result, "status": blocked}
        status, original = self._index.get((kind, identifier), ("unmapped", None))
        if status == "mapped":
            result["original_identifier"] = original
        return {**result, "status": status}

    def _add(self, kind, identifier, original, status):
        key = (kind, identifier)
        old = self._index.get(key)
        if old and old[1] != original:
            status = "ambiguous"
        elif old and old[0] != "mapped":
            status = old[0]
        self._index[key] = status, original


def load_mapping(path: Path, *, deadline: float | None = None) -> NameMapping:
    """Load one user-selected build mapping. No APK/build identity match is implied."""
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise ValueError("Mapping must be a bounded regular file.")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as source:
        opened = os.fstat(source.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("Mapping file changed before opening.")
        data = source.read(MAX_BYTES + 1)
    if len(data) != info.st_size or len(data) > MAX_BYTES:
        raise ValueError("Mapping file size changed or exceeded its limit.")

    out = NameMapping()
    classes = {}
    count = 0
    for number, text in _lines(data, deadline):
        if text.startswith("#") or not text.endswith(":"):
            continue
        header = CLASS.fullmatch(text)
        if not header:
            raise ValueError(f"Invalid class mapping on line {number}.")
        left, right = map(_obj, header.groups())
        count += 1
        if count > MAX_CLASSES:
            raise ValueError("Mapping class limit exceeded.")
        if left in classes and classes[left] != right:
            classes[left] = None
        else:
            classes[left] = right
        out._add("class", right, left, "mapped")
        if out._index["class", right][0] == "ambiguous":
            out._owner_status[right] = "ambiguous"
    if not count:
        raise ValueError("No class mappings found.")

    members = {}
    owner = renamed = member = previous_group = None
    versions = []
    map_id = None
    expanded = 0
    for number, text in _lines(data, deadline):
        try:
            if text.startswith("#"):
                comment = text[1:].strip()
                if comment.startswith("pg_map_id:"):
                    map_id = comment.partition(":")[2].strip()[:128]
                if not comment.startswith("{"):
                    continue
                meta = _annotation(comment)
                ident = meta["id"]
                if ident == "com.android.tools.r8.mapping":
                    version = meta.get("version")
                    if version not in SUPPORTED_VERSIONS:
                        raise ValueError("unsupported mapping version")
                    if version not in versions:
                        versions.append(version)
                    continue
                if ident == "sourceFile":
                    continue
                if member is None and renamed is None:
                    raise ValueError("unsupported global metadata")
                if ident == "com.android.tools.r8.residualsignature" and member is not None:
                    sig = meta.get("signature")
                    pattern = RESIDUAL_METHOD if member.kind == "method" else RESIDUAL_FIELD
                    if (
                        not isinstance(sig, str)
                        or len(sig) > MAX_SIGNATURE
                        or not pattern.fullmatch(sig)
                        or member.residual not in {None, sig}
                    ):
                        member.status = "unsupported"
                    else:
                        member.residual = sig
                    continue
                status = (
                    "synthesized"
                    if ident in {"com.android.tools.r8.synthesized", "com.android.tools.r8.outline"}
                    else "unsupported"
                )
                if member:
                    member.status = status
                elif renamed not in out._owner_status:
                    out._owner_status[renamed] = status
                continue
            if header := CLASS.fullmatch(text):
                owner, renamed = map(_obj, header.groups())
                member = previous_group = None
                continue
            if owner is None or " -> " not in text:
                raise ValueError("expected class or member mapping")
            left, name = text.rsplit(" -> ", 1)
            item, group = _read_member(left, name, owner, renamed, classes)
            if group and group == previous_group and item.original != member.original:
                # Inline stacks share an output position and residual name. Without a PC
                # there is no unique source frame to attach to this DEX definition.
                out._blocked[item.kind, renamed, name] = "ambiguous"
            previous_group = group
            key = item.kind, renamed, name, item.original
            if key not in members:
                members[key] = item
                expanded += len(item.original) + len(item.inferred or "") + len(renamed) + len(name)
                if len(members) > MAX_MEMBERS or expanded > MAX_EXPANDED:
                    raise ValueError("mapping member budget exceeded")
            member = members[key]
        except (ValueError, TypeError, SyntaxError, RecursionError) as exc:
            raise ValueError(f"Invalid or unsupported mapping at line {number}: {exc}") from exc

    for i, item in enumerate(members.values()):
        if deadline is not None and i % 128 == 0 and time.monotonic() >= deadline:
            raise ValueError("Mapping indexing exceeded the project deadline.")
        sig = item.residual or item.inferred
        if sig is None or item.status == "unsupported":
            out._blocked.setdefault((item.kind, item.owner, item.name), "unsupported")
            continue
        sep = ":" if item.kind == "field" else ""
        out._add(item.kind, item.owner + "->" + item.name + sep + sig, item.original, item.status)
    out.metadata = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "mapping_version": versions[0] if len(versions) == 1 else None,
        "mapping_versions": versions,
        "map_id": map_id,
        "class_entries": count,
        "member_entries": len(members),
        "build_association": "user_supplied_unverified",
    }
    return out
