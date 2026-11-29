"""Read Flutter asset and font declarations from verified portable APK files."""

from __future__ import annotations

import json
import math
import struct
from collections import defaultdict
from html import escape
from pathlib import Path
from urllib.parse import quote

from .portable_browser import _page, _relative
from .project_decompile import _deadline

PREFIX = "assets/flutter_assets/"
MANIFESTS = {"AssetManifest.bin", "AssetManifest.json", "FontManifest.json"}
MANIFEST_BYTES = 2 * 1024**2
TOTAL_MANIFEST_BYTES = 8 * 1024**2
MAX_DECLARATIONS = 20_000
MAX_DECLARATION_BYTES = 16 * 1024**2
MAX_CODEC_NODES = 100_000
MAX_LABEL_BYTES = 2048
HTML_ROWS = 250


class _ManifestCodec:
    """Read the StandardMessageCodec types used by Android AssetManifest.bin."""

    def __init__(self, data: bytes):
        self.data = data
        self.position = 0
        self.nodes = 0

    def take(self, size: int) -> bytes:
        end = self.position + size
        if end > len(self.data):
            raise ValueError("truncated_binary_manifest")
        result = self.data[self.position : end]
        self.position = end
        return result

    def size(self) -> int:
        value = self.take(1)[0]
        if value < 254:
            return value
        return int.from_bytes(self.take(2 if value == 254 else 4), "little")

    def value(self, depth: int = 0):
        self.nodes += 1
        if depth > 12 or self.nodes > MAX_CODEC_NODES:
            raise ValueError("binary_manifest_limit")
        tag = self.take(1)[0]
        if tag == 7:
            length = self.size()
            if length > MAX_LABEL_BYTES:
                raise ValueError("manifest_string_limit")
            return self.take(length).decode("utf-8")
        if tag == 6:
            self.take(-self.position % 8)
            return struct.unpack("<d", self.take(8))[0]
        if tag in (3, 4):
            return int.from_bytes(self.take(4 if tag == 3 else 8), "little", signed=True)
        if tag == 0:
            return None
        if tag not in (12, 13):
            raise ValueError("unsupported_binary_manifest_type")
        count = self.size()
        if count > MAX_CODEC_NODES - self.nodes:
            raise ValueError("binary_manifest_limit")
        if tag == 12:
            return [self.value(depth + 1) for _ in range(count)]
        mapping = {}
        for _ in range(count):
            key = self.value(depth + 1)
            if not isinstance(key, str) or key in mapping:
                raise ValueError("invalid_manifest_key")
            mapping[key] = self.value(depth + 1)
        return mapping


def _label(text) -> str:
    if not isinstance(text, str) or not 0 < len(text.encode("utf-8")) <= MAX_LABEL_BYTES:
        raise ValueError("invalid_manifest_string")
    return text


def _entries(kind: str, payload: bytes):
    if kind == "AssetManifest.bin":
        codec = _ManifestCodec(payload)
        manifest = codec.value()
        if codec.position != len(payload):
            raise ValueError("trailing_binary_manifest_data")
    else:
        manifest = json.loads(payload.decode("utf-8"))
    if kind == "FontManifest.json":
        if not isinstance(manifest, list):
            raise ValueError("invalid_font_manifest")
        for group in manifest:
            if not isinstance(group, dict) or not isinstance(group.get("fonts"), list):
                raise ValueError("invalid_font_family")
            family = _label(group.get("family"))
            for variant in group["fonts"]:
                if not isinstance(variant, dict):
                    raise ValueError("invalid_font_variant")
                attributes = {}
                if "weight" in variant:
                    weight = variant["weight"]
                    if type(weight) is not int or not 1 <= weight <= 1000:
                        raise ValueError("invalid_font_weight")
                    attributes["weight"] = weight
                if "style" in variant:
                    attributes["style"] = _label(variant["style"])
                yield "font", family, _label(variant.get("asset")), attributes
        return
    if not isinstance(manifest, dict):
        raise ValueError("invalid_asset_manifest")
    for key, variants in manifest.items():
        key = _label(key)
        if not isinstance(variants, list):
            raise ValueError("invalid_asset_variants")
        for variant in variants:
            if kind == "AssetManifest.json":
                yield "asset", key, _label(variant), {}
                continue
            if not isinstance(variant, dict):
                raise ValueError("invalid_asset_variant")
            ratio = variant.get("dpr")
            attributes = {}
            if ratio is not None:
                if type(ratio) not in (int, float) or not (0 < ratio < math.inf):
                    raise ValueError("invalid_asset_scale")
                attributes["dpr"] = ratio
            yield "asset", key, _label(variant.get("asset")), attributes


def write_flutter(root: Path, extraction: dict, deadline: float) -> dict:
    """Map declared assets to packaged files by exact path and split provenance."""
    locations = defaultdict(dict)
    manifests = []
    flutter = False
    for file in extraction["files"]:
        _deadline(deadline)
        member = file["member"]
        if member.startswith("lib/") and member.endswith("/libflutter.so"):
            flutter = True
        if member.startswith(PREFIX):
            flutter = True
            asset = member[len(PREFIX) :]
            locations[asset][file["split"]] = file
            if asset in MANIFESTS:
                manifests.append(file)
    summary = {
        "status": "not_applicable",
        "packaged_files": sum(map(len, locations.values())),
        "declarations": 0,
        "matched": 0,
    }
    if not flutter:
        return summary

    declarations = []
    reports = []
    consumed = 0
    declaration_bytes = 0
    complete = True
    for file in manifests:
        _deadline(deadline)
        kind = file["member"][len(PREFIX) :]
        split = file["split"]
        report = {"manifest": kind, "split": split, "path": file["path"], "status": "decoded"}
        reports.append(report)
        try:
            if file["bytes"] > min(MANIFEST_BYTES, TOTAL_MANIFEST_BYTES - consumed):
                raise ValueError("manifest_byte_limit")
            consumed += file["bytes"]
            local = _relative(root, file["path"])
            with local.open("rb") as source:
                payload = source.read(file["bytes"] + 1)
            if len(payload) != file["bytes"]:
                raise ValueError("manifest_size_changed")
            for typ, key, asset, attributes in _entries(kind, payload):
                _deadline(deadline)
                if len(declarations) >= MAX_DECLARATIONS:
                    raise ValueError("declaration_limit")
                found = locations.get(asset, {})
                match = found.get(split)
                if match is None and len(found) == 1:
                    match = next(iter(found.values()))
                state = "matched" if match else "ambiguous" if found else "missing"
                row = {
                    "kind": typ,
                    "name": key,
                    "asset": asset,
                    "manifest": kind,
                    "manifest_split": split,
                    "status": state,
                    **attributes,
                }
                if match:
                    row.update(path=match["path"], split=match["split"], sha256=match["sha256"])
                else:
                    complete = False
                encoded_size = len(json.dumps(row, ensure_ascii=True))
                if declaration_bytes + encoded_size > MAX_DECLARATION_BYTES:
                    raise ValueError("declaration_size_limit")
                declaration_bytes += encoded_size
                summary["matched"] += int(bool(match))
                declarations.append(row)
        except (ValueError, RecursionError) as error:
            _deadline(deadline)
            complete = False
            # Decoder/JSON errors may contain source text. Publish stable diagnostics.
            reason = str(error)
            report.update(
                status="partial",
                reason=(
                    reason
                    if reason.isascii() and reason.replace("_", "").isalpha()
                    else "invalid_manifest"
                ),
            )

    has_assets_manifest = any(r["manifest"].startswith("AssetManifest.") for r in reports)
    summary.update(
        status="decoded" if complete and has_assets_manifest else "partial",
        declarations=len(declarations),
    )
    document = {**summary, "manifests": reports, "entries": declarations}
    with (root / "flutter-assets.json").open("x", encoding="utf-8") as stream:
        json.dump(document, stream, ensure_ascii=True, separators=(",", ":"))
    body = [
        '<nav><a href="index.html">Project</a> <a href="flutter-assets.json">Flutter index (JSON)</a></nav>',
        "<h1>Flutter assets and fonts</h1>",
        f"<p>{summary['packaged_files']} packaged files · {summary['matched']} of "
        f"{len(declarations)} declarations matched. Manifest coverage: {summary['status']}.</p>",
    ]
    if not has_assets_manifest:
        body.append("<p>No supported asset manifest was found in the supplied APKs.</p>")
    for report in reports:
        body.append(
            f"<p>{escape(report['split'] or 'base')} / {escape(report['manifest'])} · "
            f"{escape(report.get('reason', report['status']))}</p>"
        )
    for entry in declarations[:HTML_ROWS]:
        _deadline(deadline)
        note = " · ".join(
            f"{key} {escape(str(entry[key]))}" for key in ("dpr", "weight", "style") if key in entry
        )
        origin = escape(entry["manifest_split"] or "base")
        asset = escape(entry["asset"])
        if "path" in entry:
            target = quote(entry["path"], safe="/")
            asset = f'<a download href="{target}">{asset}</a> ({escape(entry["split"] or "base")})'
        body.append(
            f"<article><strong>{escape(entry['name'])}</strong><small>{entry['kind']} · {origin}"
            f" · {entry['status']}</small><p>{asset} {note}</p></article>"
        )
    if len(declarations) > HTML_ROWS:
        body.append(
            f"<p>Showing {HTML_ROWS} declarations. Open the JSON index for all entries.</p>"
        )
    (root / "flutter.html").write_text(_page("Flutter assets", "".join(body)), encoding="utf-8")
    return summary
