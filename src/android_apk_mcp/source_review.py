"""Report redacted credential candidates in one developer-supplied source file."""

import re
from heapq import merge
from pathlib import Path

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 100
_CONFIG_SUFFIXES = {".cfg", ".conf", ".ini", ".properties", ".toml", ".yaml", ".yml"}
_NON_SOURCE_SUFFIXES = {
    ".aab",
    ".apk",
    ".apks",
    ".class",
    ".dex",
    ".elf",
    ".jar",
    ".so",
    ".xapk",
    ".zip",
}
_LABEL = r"[A-Za-z_][A-Za-z0-9_-]{0,119}"
_QUOTED_ASSIGNMENT = re.compile(
    rf"(?<![\w$-])(?P<key_quote>['\"]?)(?P<label>{_LABEL})(?P=key_quote)"
    r"(?:[ \t]{0,16}:[ \t]{0,16}(?:str|string|String))?"
    r"[ \t]{0,16}(?:=(?!=)|:)[ \t]{0,16}"
    r"""(?:"(?P<double>(?:\\[^\r\n]|[^"\\\r\n]){4,256})"|"""
    r"""'(?P<single>(?:\\[^\r\n]|[^'\\\r\n]){4,256})')"""
)
_CONFIG_ASSIGNMENT = re.compile(
    rf"^[ \t]*(?:export[ \t]+)?(?P<label>{_LABEL})[ \t]*[=:][ \t]*"
    r"(?P<value>[A-Za-z0-9][A-Za-z0-9_./~+=%@!-]{3,255})[ \t]*(?:[#;].*)?$"
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
_TYPES = (
    ("private_key", ("privatekey",)),
    ("api_key", ("apikey", "accesskey")),
    ("token", ("token",)),
    ("secret", ("secret", "secretkey")),
    ("password", ("password", "passwd", "pwd")),
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:your(?:[ _-]|$)|replace(?:[ _-]|$)|insert(?:[ _-]|$)|"
    r"change[ _-]?me|(?:placeholder|redacted|example|sample|dummy)(?:[ _-]|$))"
)


def _candidate_type(label: str, value: str) -> str | None:
    normalized = label.lower().replace("-", "").replace("_", "")
    if normalized == "authorization":
        scheme, _, value = value.partition(" ")
        if scheme.lower() != "bearer":
            return None
        kind = "bearer_token"
    else:
        kind = next(
            (candidate for candidate, suffixes in _TYPES if normalized.endswith(suffixes)), None
        )
        if kind is None:
            return None
    value = value.strip()
    if (
        len(value) < (4 if kind == "password" else 8)
        or value.startswith(("$", "{{", "<", "%"))
        or _PLACEHOLDER.match(value)
        or _PRIVATE_KEY.search(value)
        or not any(char.isalnum() for char in value)
        or (kind != "password" and any(char.isspace() for char in value))
    ):
        return None
    return kind


def _source(path: Path) -> str:
    if path.drive.startswith("\\\\") or path.suffix.lower() in _NON_SOURCE_SUFFIXES:
        raise ValueError("Choose one local UTF-8 source or configuration file.")
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Choose one regular local source or configuration file.")
        with path.open("rb") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
    except OSError:
        raise ValueError("The local source file could not be read.") from None
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("The source file exceeds the 2 MiB review limit.")
    try:
        source = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("The source file must be UTF-8 text.") from None
    if re.search(r"[\x00-\x08\x0b\x0e-\x1f\x7f]", source):
        raise ValueError("The source file must be UTF-8 text.")
    return source


def scan_source(path: Path) -> dict:
    """Return candidate counts and 1-based positions without source text or matched values."""
    source = _source(path)
    config = (
        path.suffix.lower() in _CONFIG_SUFFIXES
        or path.name.lower() == ".env"
        or path.name.lower().startswith(".env.")
    )
    findings = []
    count = 0
    for line_number, line in enumerate(source.splitlines(), start=1):
        assignments = _QUOTED_ASSIGNMENT.finditer(line)
        config_assignments = _CONFIG_ASSIGNMENT.finditer(line) if config else ()
        markers = _PRIVATE_KEY.finditer(line)
        for match in merge(assignments, config_assignments, markers, key=lambda item: item.start()):
            if match.re is _PRIVATE_KEY:
                rule = "private_key_marker"
                kind = "private_key"
                column = match.start() + 1
            else:
                rule = "credential_assignment"
                label = match["label"]
                value = (
                    match["value"]
                    if match.re is _CONFIG_ASSIGNMENT
                    else (match["double"] or match["single"])
                )
                kind = _candidate_type(label, value)
                if kind is None:
                    continue
                column = match.start("label") + 1
            count += 1
            if len(findings) < MAX_FINDINGS:
                findings.append({"rule": rule, "type": kind, "line": line_number, "column": column})
    return {"candidate_count": count, "returned_count": len(findings), "findings": findings}
