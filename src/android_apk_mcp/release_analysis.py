from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .adb_import import export_installed_apks
from .apk_library import ApkLibrary
from .dart_analysis import analyze_dart, dart_engine_status
from .dex_analysis import analyze_dex, dex_engine_status

LOG = logging.getLogger(__name__)
RUN_ID = re.compile(r"[0-9a-f]{32}")
DEX = re.compile(r"classes(?:[0-9]+)?\.dex")
DART = re.compile(r"lib/([A-Za-z0-9_-]+)/(libapp|libflutter)\.so")
MAX_INPUT = 512 * 1024**2
MAX_STAGED = 2 * 1024**3
MAX_ITEMS = 512
CHUNK = 1024**2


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
    return {"dex": dex_engine_status(), "dart": dart_engine_status()}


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

    def _update(self, state: dict, **changes) -> None:
        state.update(changes, updated_at=now())
        write_json(self._run_path(state["id"]) / "report.json", state)

    def start(
        self,
        *,
        release_id: str | None = None,
        package: str | None = None,
        serial: str | None = None,
        background: bool = False,
    ) -> dict:
        if (release_id is None) == (package is None):
            raise ValueError("Select either an archived release or an Android package on a device.")
        if release_id is not None:
            self.library.inspect_release(release_id)
        if not self._busy.acquire(blocking=False):
            raise ValueError(
                "An analysis is already running in this server. Check its report before starting another."
            )
        try:
            source = {"release_id": release_id} if release_id is not None else {"package": package}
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
            with ZipFile(raw) as apk:
                yield apk

    def _selected_inputs(
        self, release: dict, directory: Path
    ) -> tuple[list[dict], list[Path], list[tuple[str, str, Path]]]:
        report = []
        dex_files = []
        dart_files = []
        consumed = 0
        for index, (split, part) in enumerate(release["parts"].items()):
            with self._verified_archive(part["sha256"]) as apk:
                for member in sorted(part["entries"]):
                    is_dex = DEX.fullmatch(member) is not None
                    if not is_dex and not DART.fullmatch(member):
                        continue
                    info = apk.getinfo(member)
                    if len(report) >= MAX_ITEMS:
                        raise ValueError("Too many DEX or Flutter SDK entries in this release.")
                    entry = {
                        "split": split or None,
                        "member": member,
                        "apk_sha256": part["sha256"],
                        "bytes": info.file_size,
                    }
                    if info.file_size > MAX_INPUT or consumed + info.file_size > MAX_STAGED:
                        report.append({**entry, "status": "size_limit"})
                        continue
                    name = (
                        f"{index:02d}-{len(report):03d}.dex"
                        if is_dex
                        else f"{index:02d}-{len(report):03d}.so"
                    )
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
                    except (BadZipFile, NotImplementedError, RuntimeError, ValueError):
                        target.unlink(missing_ok=True)
                        report.append({**entry, "status": "unreadable"})
                        continue
                    consumed += size
                    report.append(
                        {
                            **entry,
                            "status": "staged",
                            "input_file": name,
                            "sha256": digest.hexdigest(),
                        }
                    )
                    if is_dex:
                        dex_files.append(target)
                    else:
                        dart_files.append((split, member, target))
        return report, dex_files, dart_files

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
            inventory, dex_files, dart_files = self._selected_inputs(release, inputs)
            write_json(
                output / "inventory.json",
                {
                    "release": summary,
                    "code_inputs": inventory,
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
            self._update(state, step="decompiling_dex", package=summary["package"])
            dex = analyze_dex(dex_files, output / "dex")
            self._update(state, step="decompiling_flutter_aot")
            dart = analyze_dart(dart_files, output / "dart")
            if dart["status"] == "not_applicable" and "Flutter" in summary["framework_hints"]:
                dart = {
                    **dart,
                    "status": "unsupported",
                    "reason": "Flutter artifacts were detected but this release has no analyzable AOT library.",
                }
            stages = {"dex": dex, "dart": dart}
            covered = sum(item["status"] == "staged" for item in inventory)
            status = (
                "complete"
                if (
                    covered == len(inventory)
                    and all(
                        stage["status"] in {"not_applicable", "complete"}
                        for stage in stages.values()
                    )
                )
                else "partial"
            )
            scope = (
                "Static analysis of Android package declarations, ZIP inventory, DEX and supported Flutter AOT. "
                "Other native code and runtime behavior are outside the analysis. Decompiled code is a reconstruction."
            )
            (output / "summary.md").write_text(
                f"# Android analysis\n\n"
                f"Package: `{summary['package']}`\n\nRelease ID: `{release['id']}`\n\n"
                f"Status: **{status}**\n\n"
                f"- APK files: {summary['apk_count']}\n"
                f"- Manifest permissions: {summary['permission_count']}\n"
                f"- Manifest components: {summary['component_count']}\n"
                f"- Code inputs read: {covered} of {len(inventory)}\n"
                f"- JADX (DEX): {dex['status']}\n"
                f"- Jadart (Flutter AOT): {dart['status']}\n\n"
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
            code_inputs={"staged": covered, "total": len(inventory)},
            directory=str(run),
            inventory="artifacts/inventory.json",
            summary="artifacts/summary.md",
            artifact_roots=artifact_roots,
            scope=scope,
        )
