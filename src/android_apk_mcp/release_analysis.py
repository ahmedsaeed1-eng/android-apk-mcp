from __future__ import annotations

import hashlib
import json
import logging
import lzma
import os
import re
import tempfile
import threading
import time
import uuid
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .adb_import import export_installed_apks
from .android_manifest import MAX_MANIFEST_BYTES, decode_resource_xml, inspect_manifest
from .apk_library import ApkLibrary
from .dart_analysis import analyze_dart, dart_engine_status
from .dex_analysis import analyze_dex, dex_engine_status
from .dex_ir import lift_method
from .dex_reader import MAX_DEX_BYTES, inspect_dex_code
from .engine_setup import prepare_for_analysis
from .manifest_review import review_manifests
from .native_analysis import analyze_native
from .native_code import inspect_native_code
from .resource_analysis import analyze_resources
from .smali_analysis import analyze_smali, smali_engine_status

LOG = logging.getLogger(__name__)
RUN_ID = re.compile(r"[0-9a-f]{32}")
DEX = re.compile(r"classes(?:[0-9]+)?\.dex")
DART = re.compile(r"lib/([A-Za-z0-9_-]+)/(libapp|libflutter)\.so")
NATIVE = re.compile(r"lib/[A-Za-z0-9_-]+/[^/]+\.so")
MAX_INPUT = 512 * 1024**2
MAX_STAGED = 2 * 1024**3
MAX_NATIVE_STAGED = 512 * 1024**2
MAX_ITEMS = 512
MAX_RESOURCE_APK = 512 * 1024**2
MAX_RESOURCE_APKS = 1024**3
CHUNK = 1024**2


@dataclass
class AnalysisInputs:
    code: list[dict] = field(default_factory=list)
    native: list[dict] = field(default_factory=list)
    resources: list[dict] = field(default_factory=list)
    dex_files: list[Path] = field(default_factory=list)
    dart_files: list[tuple[str, str, Path]] = field(default_factory=list)
    native_files: list[tuple[str, str, Path]] = field(default_factory=list)
    resource_apks: list[tuple[str, Path]] = field(default_factory=list)
    omitted_code: int = 0
    omitted_native: int = 0


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_json(path: Path, data: dict) -> None:
    staged = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, mode="w", encoding="utf-8", delete=False, suffix=".json.tmp"
        ) as file:
            staged = Path(file.name)
            json.dump(data, file, indent=2, ensure_ascii=False)
            file.write("\n")
        for attempt in range(5):
            try:
                os.replace(staged, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 4:
                    raise
                # A reader may have opened the old report without delete sharing.
                time.sleep(0.02)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def analysis_engines() -> dict:
    return {
        "dex": dex_engine_status(),
        "dart": dart_engine_status(),
        "smali": smali_engine_status(),
    }


class ReleaseAnalysis:
    def __init__(self, library: ApkLibrary):
        self.library = library
        self.root = library._directory("analyses")
        self._busy = threading.Lock()

    def _run_path(self, analysis_id: str) -> Path:
        if not RUN_ID.fullmatch(analysis_id):
            raise ValueError("Use the analysis ID returned when you started the job.")
        path = self.root / analysis_id
        if path.resolve() != path:
            raise ValueError("Invalid analysis directory.")
        return path

    def _new(self, source: dict) -> dict:
        analysis_id = uuid.uuid4().hex
        path = self._run_path(analysis_id)
        path.mkdir()
        state = {"id": analysis_id, "source": source, "status": "queued", "created_at": now()}
        write_json(path / "report.json", state)
        return state

    def get(self, analysis_id: str) -> dict:
        path = self._run_path(analysis_id) / "report.json"
        if not path.is_file() or path.resolve() != path:
            raise ValueError("Analysis not found.")
        return json.loads(path.read_text(encoding="utf-8"))

    def list(self, limit: int = 20, offset: int = 0) -> dict:
        if not 1 <= limit <= 100 or not 0 <= offset <= 100_000:
            raise ValueError("Use a limit of 1–100 and an offset of 0–100000.")
        paths = [
            path
            for path in self.root.iterdir()
            if RUN_ID.fullmatch(path.name)
            and path.is_dir()
            and path.resolve() == path
            and (path / "report.json").is_file()
        ]
        paths.sort(key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True)
        fields = ("id", "status", "step", "source", "release_id", "updated_at", "created_at")
        runs = []
        for path in paths[offset : offset + limit]:
            report = self.get(path.name)
            runs.append({field: report[field] for field in fields if field in report})
        return {"total": len(paths), "analyses": runs}

    def inputs(self, analysis_id: str, limit: int = 50, offset: int = 0) -> dict:
        if not 1 <= limit <= 100 or not 0 <= offset <= 100_000:
            raise ValueError("Use a limit of 1–100 and an offset of 0–100000.")
        report = self.get(analysis_id)
        result = {"status": report["status"], "total": 0, "inputs": []}
        if "inventory" not in report:
            return result
        path = self._run_path(analysis_id) / "artifacts" / "inventory.json"
        if path.resolve() != path:
            raise ValueError("Invalid analysis inventory path.")
        inventory = json.loads(path.read_text(encoding="utf-8"))
        if omitted := inventory.get("omitted_inputs"):
            result["omitted"] = omitted
        stages = report["stages"]
        dex_results = {row["input"]: row for row in stages["dex"].get("inputs", ())}
        dart_results = {
            (origin["split"], origin["member"]): row
            for row in stages["dart"].get("variants", ())
            for origin in row["origins"]
        }
        resource_results = {
            row["split"]: row for row in stages.get("resources", {}).get("parts", ())
        }
        native_results = {
            (row["split"], row["member"]): row
            for row in stages.get("native", {}).get("libraries", ())
        }
        all_inputs = [
            *(
                (("dex" if DEX.fullmatch(row["member"]) else "dart"), row)
                for row in inventory["code_inputs"]
            ),
            *(("native", row) for row in inventory.get("native_inputs", ())),
            *(("resources", row) for row in inventory.get("resource_inputs", ())),
        ]
        for kind, entry in all_inputs[offset : offset + limit]:
            outcome = None
            if entry["status"] == "staged":
                if kind == "dex":
                    outcome = dex_results.get(entry["input_file"])
                elif kind == "dart":
                    outcome = dart_results.get((entry["split"], entry["member"]))
                elif kind == "native":
                    outcome = native_results.get((entry["split"], entry["member"]))
                else:
                    outcome = resource_results.get(entry["split"])
            item = {**entry, "kind": kind}
            if outcome is not None:
                item["analysis_status"] = outcome["status"]
                item["artifact_count"] = len(outcome.get("artifacts", ())) + bool(
                    outcome.get("artifact")
                )
                diagnostic = outcome.get("issue") or outcome.get("diagnostic")
                if diagnostic:
                    item["diagnostic"] = diagnostic
                if kind == "dex" and "class_name_summary" in outcome:
                    item["class_name_summary"] = outcome["class_name_summary"]
            elif entry["status"] == "staged":
                item["analysis_status"] = (
                    "inventoried"
                    if kind == "dart" and entry["member"].endswith("/libflutter.so")
                    else "skipped"
                )
                if item["analysis_status"] == "skipped":
                    item["diagnostic"] = stages[kind].get("diagnostic", "no_per_input_result")
            result["inputs"].append(item)
        result["total"] = len(all_inputs)
        return result

    def review_manifest(self, release_id: str, limit: int = 50, offset: int = 0) -> dict:
        release = self.library._load(release_id)
        manifests = []
        for part in release["parts"].values():
            with self._verified_archive(part["sha256"]) as (apk, _):
                with apk.open("AndroidManifest.xml") as manifest:
                    data = manifest.read(MAX_MANIFEST_BYTES + 1)
                manifests.append(inspect_manifest(data))
        return {**review_manifests(manifests, limit, offset), "release_id": release_id}

    def _update(self, state: dict, **changes) -> None:
        state.update(changes, updated_at=now())
        write_json(self._run_path(state["id"]) / "report.json", state)

    @staticmethod
    def _stage_member(apk: ZipFile, member: str, local: Path, size_limit: int) -> int:
        try:
            entry = apk.getinfo(member)
            if entry.file_size > size_limit:
                raise ValueError("The selected member exceeds the reader size limit.")
            size = 0
            with apk.open(entry) as source, local.open("xb") as output:
                while block := source.read(CHUNK):
                    size += len(block)
                    if size > entry.file_size:
                        raise ValueError("The member size does not match its archive.")
                    output.write(block)
            if size != entry.file_size:
                raise ValueError("The member size does not match its archive.")
            return size
        except (
            BadZipFile,
            EOFError,
            KeyError,
            lzma.LZMAError,
            NotImplementedError,
            RuntimeError,
            zlib.error,
        ) as error:
            raise ValueError("The selected member could not be read.") from error

    def native_backtrace(self, release_id: str, tombstone: Path, debug_files: list[Path]) -> dict:
        from .native_backtrace import correlate_native_backtrace, referenced_libraries

        if not tombstone.is_file() or tombstone.is_symlink():
            raise ValueError("Choose a regular UTF-8 native backtrace file.")
        with tombstone.open("rb") as stream:
            raw = stream.read(4 * 1024**2 + 1)
        if len(raw) > 4 * 1024**2:
            raise ValueError("Native backtrace input exceeds 4 MiB.")
        text = raw.decode("utf-8-sig")
        names = referenced_libraries(text)
        release = self.library._load(release_id)
        used = 0
        libraries = []
        with tempfile.TemporaryDirectory(dir=self.root, prefix="native-trace-") as directory:
            for split, part in release["parts"].items():
                members = sorted(
                    member
                    for member in part["entries"]
                    if member.rsplit("/", 1)[-1] in names and NATIVE.fullmatch(member)
                )
                if not members:
                    continue
                if len(libraries) + len(members) > 128:
                    raise ValueError(
                        "More than 128 packaged native libraries match this backtrace."
                    )
                with self._verified_archive(part["sha256"]) as (apk, _):
                    for member in members:
                        path = Path(directory) / f"{len(libraries)}.so"
                        used += self._stage_member(
                            apk, member, path, min(MAX_INPUT, MAX_NATIVE_STAGED - used)
                        )
                        libraries.append((split, member, path))
            report = correlate_native_backtrace(text, libraries, debug_files=debug_files)
        return {
            **report,
            "release_id": release_id,
            "backtrace_sha256": hashlib.sha256(raw).hexdigest(),
        }

    @contextmanager
    def _archived_member(self, release_id: str, split: str | None, member: str, size_limit: int):
        release = self.library._load(release_id)
        part = release["parts"].get(split or "")
        if part is None or member not in part["entries"]:
            raise ValueError("The selected APK split does not contain that code member.")
        digest = part["sha256"]
        with tempfile.TemporaryDirectory(dir=self.root, prefix="decode-") as directory:
            local = Path(directory) / "input"
            with self._verified_archive(digest) as (apk, _):
                self._stage_member(apk, member, local, size_limit)
            yield local, {
                "release_id": release_id,
                "split": split or None,
                "member": member,
                "apk_sha256": digest,
            }

    def decode_dex(
        self,
        release_id: str,
        *,
        split: str | None = None,
        member: str = "classes.dex",
        class_descriptor: str | None = None,
        method_name: str | None = None,
        method_descriptor: str | None = None,
        limit: int = 5,
        instruction_limit: int = 128,
    ) -> dict:
        if not DEX.fullmatch(member):
            raise ValueError("Choose a root DEX member such as classes.dex or classes2.dex.")
        with self._archived_member(release_id, split, member, MAX_DEX_BYTES) as (path, source):
            report = inspect_dex_code(
                path,
                limit,
                class_descriptor=class_descriptor,
                method_name=method_name,
                method_descriptor=method_descriptor,
                instruction_limit=instruction_limit,
            )
        for method in report["methods"]:
            method["register_ir"] = lift_method(method)
        return {**source, **report}

    def decode_native(
        self,
        release_id: str,
        member: str,
        *,
        split: str | None = None,
        symbol: str | None = None,
        instruction_limit: int = 256,
    ) -> dict:
        if not NATIVE.fullmatch(member):
            raise ValueError("Choose a packaged native library such as lib/arm64-v8a/libapp.so.")
        with self._archived_member(release_id, split, member, MAX_INPUT) as (path, source):
            report = inspect_native_code(path, symbol=symbol, instruction_limit=instruction_limit)
        return {**source, **report}

    def decode_xml(self, release_id: str, member: str, *, split: str | None = None) -> dict:
        if member != "AndroidManifest.xml" and not (
            member.startswith("res/") and member.endswith(".xml")
        ):
            raise ValueError("Choose AndroidManifest.xml or an XML member under res/.")
        with self._archived_member(release_id, split, member, MAX_MANIFEST_BYTES) as (path, source):
            decoded, unresolved = decode_resource_xml(path.read_bytes())
        return {
            **source,
            "engine": "builtin-android-xml",
            "status": "partial" if unresolved else "complete",
            "unresolved_values": unresolved,
            "xml": decoded.decode("utf-8"),
        }

    def start(
        self,
        *,
        release_id: str | None = None,
        package: str | None = None,
        serial: str | None = None,
        include_smali: bool = False,
        background: bool = False,
    ) -> dict:
        if (release_id is None) == (package is None):
            raise ValueError("Select either an archived release or an Android package on a device.")
        if include_smali and release_id is None:
            raise ValueError("Import the APK set before requesting the optional Smali pass.")
        if release_id is not None:
            self.library.inspect_release(release_id)
        if not self._busy.acquire(blocking=False):
            raise ValueError(
                "An analysis is already running in this server. Check its report before starting another."
            )
        try:
            source = {"release_id": release_id} if release_id is not None else {"package": package}
            if include_smali:
                source["include_smali"] = True
            if serial is not None and package is not None:
                source["requested_serial"] = serial
            state = self._new(source)
            if background:
                # The worker keeps running when the client ends a tool call.
                # Closing the server waits for its bounded current operation.
                threading.Thread(
                    target=self._execute,
                    args=(state, release_id, package, serial),
                    name="apk-analysis",
                    daemon=False,
                ).start()
                return {"id": state["id"], "status": "queued"}
        except BaseException:
            self._busy.release()
            raise
        self._execute(state, release_id, package, serial)
        return state

    def _execute(
        self, state: dict, release_id: str | None, package: str | None, serial: str | None
    ) -> None:
        try:
            if package is not None:
                self._update(state, status="running", step="copying_device_apks")
                with export_installed_apks(package, serial) as paths:
                    release_id = self.library.import_release(paths, expected_package=package)["id"]
            self._update(
                state, status="running", step="verifying_archived_apks", release_id=release_id
            )
            self._analyze(state)
        except (ValueError, OSError, RuntimeError) as error:
            self._update(state, status="failed", error=str(error))
        except Exception:
            LOG.exception("Unexpected error in APK analysis %s", state["id"])
            self._update(
                state,
                status="failed",
                error="Unexpected analysis failure. See the server log for details.",
            )
        finally:
            self._busy.release()

    @contextmanager
    def _verified_archive(self, digest: str):
        with self.library._object_path(digest).open("rb") as raw:
            if hashlib.file_digest(raw, "sha256").hexdigest() != digest:
                raise ValueError("Archived APK SHA-256 does not match its release record.")
            raw.seek(0)
            try:
                archive = ZipFile(raw)
            except BadZipFile as error:
                raise ValueError("The archived APK is not a readable ZIP file.") from error
            with archive:
                yield archive, raw

    def _selected_inputs(self, release: dict, directory: Path) -> AnalysisInputs:
        result = AnalysisInputs()
        consumed = 0
        native_bytes = 0
        resource_bytes = 0
        member_count = 0
        for index, (split, part) in enumerate(release["parts"].items()):
            with self._verified_archive(part["sha256"]) as (apk, raw):
                if any(
                    name == "resources.arsc" or (name.startswith("res/") and name.endswith(".xml"))
                    for name in part["entries"]
                ):
                    size = os.fstat(raw.fileno()).st_size
                    resource = {"split": split or None, "apk_sha256": part["sha256"], "bytes": size}
                    if size > MAX_RESOURCE_APK or resource_bytes + size > MAX_RESOURCE_APKS:
                        result.resources.append({**resource, "status": "size_limit"})
                    else:
                        target = directory / f"{index:02d}-resources.apk"
                        raw.seek(0)
                        digest = hashlib.sha256()
                        remaining = size
                        with target.open("xb") as writer:
                            while remaining and (block := raw.read(min(CHUNK, remaining))):
                                writer.write(block)
                                digest.update(block)
                                remaining -= len(block)
                        if remaining or raw.read(1) or digest.hexdigest() != part["sha256"]:
                            raise ValueError(
                                "Archived APK changed while staging Android resources."
                            )
                        result.resource_apks.append((split, target))
                        result.resources.append(
                            {**resource, "input_file": target.name, "status": "staged"}
                        )
                        resource_bytes += size
                for member in sorted(part["entries"]):
                    is_dex = DEX.fullmatch(member) is not None
                    is_dart = DART.fullmatch(member) is not None
                    is_native = NATIVE.fullmatch(member) is not None
                    if not is_dex and not is_native:
                        continue
                    is_code = is_dex or is_dart
                    track_code = is_code and len(result.code) < MAX_ITEMS
                    track_native = is_native and len(result.native) < MAX_ITEMS
                    result.omitted_code += is_code and not track_code
                    result.omitted_native += is_native and not track_native
                    if not track_code and not track_native:
                        continue
                    info = apk.getinfo(member)
                    member_count += 1
                    entry = {
                        "split": split or None,
                        "member": member,
                        "apk_sha256": part["sha256"],
                        "bytes": info.file_size,
                    }
                    if track_code:
                        result.code.append(entry)
                    if track_native:
                        result.native.append(entry)
                    available = (
                        MAX_STAGED - consumed if track_code else MAX_NATIVE_STAGED - native_bytes
                    )
                    if info.file_size > min(MAX_INPUT, available):
                        entry["status"] = "size_limit"
                        continue
                    extension = ".dex" if is_dex else ".so"
                    name = f"{index:02d}-{member_count:03d}{extension}"
                    target = directory / name
                    digest = hashlib.sha256()
                    size = 0
                    try:
                        with apk.open(info) as reader, target.open("xb") as writer:
                            while block := reader.read(CHUNK):
                                size += len(block)
                                if size > info.file_size:
                                    raise ValueError("Member size does not match the archive.")
                                writer.write(block)
                                digest.update(block)
                        if size != info.file_size:
                            raise ValueError("Member size does not match the archive.")
                    except (
                        BadZipFile,
                        EOFError,
                        lzma.LZMAError,
                        NotImplementedError,
                        RuntimeError,
                        ValueError,
                        zlib.error,
                    ):
                        target.unlink(missing_ok=True)
                        entry["status"] = "unreadable"
                        continue
                    if track_code:
                        consumed += size
                    else:
                        native_bytes += size
                    entry.update(
                        status="staged",
                        input_file=name,
                        sha256=digest.hexdigest(),
                    )
                    if is_dex and track_code:
                        result.dex_files.append(target)
                    if is_dart and track_code:
                        result.dart_files.append((split, member, target))
                    if track_native:
                        result.native_files.append((split, member, target))
        return result

    @staticmethod
    def _smali(selected: AnalysisInputs, work: Path, output: Path) -> dict:
        parts: dict[str, list[dict]] = {}
        for item in selected.code:
            if item["status"] == "staged" and DEX.fullmatch(item["member"]):
                parts.setdefault(item["split"] or "", []).append(item)
        apks = []
        for index, (split, entries) in enumerate(parts.items()):
            path = work / f"smali-{index:02d}.apk"
            with ZipFile(path, "x") as apk:
                for entry in entries:
                    apk.write(work / entry["input_file"], entry["member"])
            apks.append((split, path))
        return analyze_smali(apks, output)

    def _analyze(self, state: dict) -> None:
        release = self.library._load(state["release_id"])
        summary = self.library._summary(release, detailed=True)
        run = self._run_path(state["id"])
        with tempfile.TemporaryDirectory(dir=self.root, prefix="work-") as temporary:
            work = Path(temporary)
            inputs = work / "inputs"
            inputs.mkdir()
            output = work / "artifacts"
            output.mkdir()
            selected = self._selected_inputs(release, inputs)
            write_json(
                output / "inventory.json",
                {
                    "release": summary,
                    "code_inputs": selected.code,
                    "native_inputs": selected.native,
                    "resource_inputs": selected.resources,
                    "omitted_inputs": {
                        name: count
                        for name, count in (
                            ("code", selected.omitted_code),
                            ("native", selected.omitted_native),
                        )
                        if count
                    },
                    "apks": [
                        {
                            "split": split or None,
                            "sha256": part["sha256"],
                            "manifest": part["manifest"],
                            "members": part["entries"],
                        }
                        for split, part in release["parts"].items()
                    ],
                },
            )
            self._update(state, step="preparing_engines")
            setup = prepare_for_analysis(
                dex=bool(selected.dex_files or selected.resource_apks),
                flutter=any(member.endswith("/libapp.so") for _, member, _ in selected.dart_files),
                smali=bool(selected.dex_files and state["source"].get("include_smali")),
            )
            self._update(state, step="decompiling_dex", package=summary["package"])
            dex = analyze_dex(selected.dex_files, output / "dex")
            self._update(state, step="decompiling_flutter_aot")
            dart = analyze_dart(selected.dart_files, output / "dart")
            if dart["status"] == "not_applicable" and "Flutter" in summary["framework_hints"]:
                dart = {
                    **dart,
                    "status": "unsupported",
                    "reason": "Flutter artifacts were detected but this release has no analyzable AOT library.",
                }
            self._update(state, step="decoding_android_resources")
            resources = analyze_resources(selected.resource_apks, output / "resources")
            self._update(state, step="inspecting_native_libraries")
            native = analyze_native(selected.native_files, output / "native")
            stages = {"dex": dex, "dart": dart, "resources": resources, "native": native}
            if state["source"].get("include_smali"):
                self._update(state, step="disassembling_smali")
                stages["smali"] = self._smali(selected, inputs, output / "smali")
            covered = sum(item["status"] == "staged" for item in selected.code)
            resource_coverage = sum(item["status"] == "staged" for item in selected.resources)
            native_coverage = sum(item["status"] == "staged" for item in selected.native)
            code_total = len(selected.code) + selected.omitted_code
            native_total = len(selected.native) + selected.omitted_native
            status = (
                "complete"
                if (
                    covered == code_total
                    and resource_coverage == len(selected.resources)
                    and native_coverage == native_total
                    and all(
                        stage["status"] in {"not_applicable", "complete"}
                        for stage in stages.values()
                    )
                )
                else "partial"
            )
            scope = (
                "Static analysis of Android package declarations, compiled resources, ZIP inventory, "
                "DEX, supported Flutter AOT, and native ELF structure. "
                "Decompiled code is a reconstruction. Runtime evidence comes from a separate benchmark."
            )
            smali_line = (
                f"- Apktool (Smali): {stages['smali']['status']}\n" if "smali" in stages else ""
            )
            (output / "summary.md").write_text(
                f"# Android analysis\n\n"
                f"Package: `{summary['package']}`\n\nRelease ID: `{release['id']}`\n\n"
                f"Status: **{status}**\n\n"
                f"- APK files: {summary['apk_count']}\n"
                f"- Manifest permissions: {summary['permission_count']}\n"
                f"- Manifest components: {summary['component_count']}\n"
                f"- Code inputs read: {covered} of {code_total}\n"
                f"- JADX (DEX): {dex['status']}\n"
                f"- Jadart (Flutter AOT): {dart['status']}\n"
                f"- Android resources: {resources['status']}\n"
                f"- Native libraries (ELF): {native['status']}\n"
                f"{smali_line}\n"
                f"{scope}\n\nSee `inventory.json` for input evidence and the parent `report.json` for details.\n",
                encoding="utf-8",
            )
            artifact_roots = {
                engine: f"artifacts/{engine}"
                for engine in stages
                if (output / engine).is_dir() and any((output / engine).iterdir())
            }
            output.rename(run / "artifacts")
        self._update(
            state,
            status=status,
            step="finished",
            finished_at=now(),
            release=summary,
            stages=stages,
            engine_setup=setup,
            code_inputs={"staged": covered, "total": code_total},
            resource_inputs={"staged": resource_coverage, "total": len(selected.resources)},
            native_inputs={"staged": native_coverage, "total": native_total},
            directory=str(run),
            inventory="artifacts/inventory.json",
            summary="artifacts/summary.md",
            artifact_roots=artifact_roots,
            scope=scope,
        )
