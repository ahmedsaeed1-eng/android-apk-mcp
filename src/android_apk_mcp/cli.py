from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from . import __version__
from ._paths import checkout_root, user_data_root
from .adb_import import export_installed_apks, list_devices
from .apk_library import ApkLibrary
from .release_analysis import ReleaseAnalysis, analysis_engines
from .runtime_benchmark import summarize_benchmark
from .source_review import scan_source


def default_library() -> Path:
    configured = os.environ.get("ANDROID_APK_MCP_LIBRARY")
    if configured:
        return Path(configured).expanduser()

    source_root = checkout_root()
    if source_root is not None:
        return source_root / "data"

    return user_data_root()


def run(argv: list[str] | None = None) -> None:
    if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        prog="android-apk-mcp",
        description="Unpack Android apps into offline projects and inspect code, resources and splits",
        epilog="Use these tools with APKs you own or have permission to analyze.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--library",
        type=Path,
        default=default_library(),
        help="Library directory (also configurable with ANDROID_APK_MCP_LIBRARY)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="Run the MCP stdio server")
    commands.add_parser("devices", help="List Android devices reported by ADB")
    adb = commands.add_parser(
        "import-device", help="Archive an installed APK set using authorized ADB"
    )
    adb.add_argument("package")
    adb.add_argument("--serial")
    scan_device = commands.add_parser("analyze-device", help="Copy and analyze an installed app")
    scan_device.add_argument("package")
    scan_device.add_argument("--serial")
    scan_apks = commands.add_parser("analyze-apks", help="Archive and analyze local APK files")
    scan_apks.add_argument("apk", nargs="+", type=Path)
    scan_apks.add_argument("--smali", action="store_true", help="Also decode DEX to Smali")
    scan = commands.add_parser("analyze", help="Analyze an archived release")
    scan.add_argument("release_id")
    scan.add_argument("--smali", action="store_true", help="Also decode DEX to Smali")
    decompile = commands.add_parser(
        "decompile", help="Build a decoded release inventory or export a browsable portable project"
    )
    decompile.add_argument("release_id")
    decompile.add_argument(
        "--out", type=Path, help="Output directory (defaults to a directory in the library)"
    )
    decompile.add_argument(
        "--portable",
        action="store_true",
        help="Write an offline project with verified files and browsable DEX and resource views",
    )
    unpack = commands.add_parser(
        "unpack", help="Export APK files, DEX class listings and resources into an offline project"
    )
    unpack.add_argument("apk", nargs="+", type=Path, help="Base APK and optional installed splits")
    unpack.add_argument("--out", type=Path, help="Parent directory for the new project")
    for portable_command in (unpack, decompile):
        portable_command.add_argument(
            "--java",
            action="store_true",
            help="Include reconstructed Java files from JADX in the portable project",
        )
        portable_command.add_argument(
            "--profile",
            choices=("standard", "large"),
            help="Portable export limits (default: large). On decompile this enables portable mode.",
        )
        portable_command.add_argument(
            "--mapping",
            type=Path,
            metavar="FILE",
            help="Recover names using the R8/ProGuard mapping from this build (portable export).",
        )
    review = commands.add_parser("review-manifest", help="Review declared Android settings")
    review.add_argument("release_id")
    review.add_argument("--limit", type=int, default=50)
    review.add_argument("--offset", type=int, default=0)
    dex = commands.add_parser(
        "decode-dex", help="Decode a selected DEX method and inspect its control flow"
    )
    dex.add_argument("release_id")
    dex.add_argument("--split")
    dex.add_argument("--member", default="classes.dex")
    dex.add_argument("--class", dest="class_descriptor")
    dex.add_argument("--method", dest="method_name")
    dex.add_argument("--signature", dest="method_descriptor")
    dex.add_argument("--limit", type=int, default=5)
    dex.add_argument("--instructions", type=int, default=128)
    native = commands.add_parser(
        "decode-arm64", help="Decode ARM64 instructions from an ELF library"
    )
    native.add_argument("release_id")
    native.add_argument("member")
    native.add_argument("--split")
    native.add_argument("--symbol")
    native.add_argument("--instructions", type=int, default=256)
    xml = commands.add_parser("decode-xml", help="Decode a selected Android XML resource")
    xml.add_argument("release_id")
    xml.add_argument("member")
    xml.add_argument("--split")
    report = commands.add_parser("analysis-report", help="Read the latest state of an analysis")
    report.add_argument("analysis_id")
    inputs = commands.add_parser("analysis-inputs", help="List APK analysis inputs and outcomes")
    inputs.add_argument("analysis_id")
    inputs.add_argument("--limit", type=int, default=50)
    inputs.add_argument("--offset", type=int, default=0)
    benchmark = commands.add_parser("runtime-report", help="Summarize AndroidX Benchmark JSON")
    benchmark.add_argument("file", type=Path)
    source = commands.add_parser("review-source", help="Locate redacted credential candidates")
    source.add_argument("file", type=Path)
    reports = commands.add_parser("analyses", help="List analysis jobs")
    reports.add_argument("--limit", type=int, default=20)
    reports.add_argument("--offset", type=int, default=0)
    frames = commands.add_parser(
        "frame-timings",
        help="Measure recent Android UI frames on an authorized device or read a saved gfxinfo report",
    )
    frame_input = frames.add_mutually_exclusive_group(required=True)
    frame_input.add_argument("--package", help="Android package on the connected device")
    frame_input.add_argument("--file", type=Path, help="Saved gfxinfo framestats report")
    frames.add_argument("--serial", help="Select a connected Android device")
    trace = commands.add_parser(
        "performance-trace", help="Summarize locally recorded Chrome Trace Event timings"
    )
    trace.add_argument("file", type=Path)
    trace.add_argument("--limit", type=int, default=25)
    backtrace = commands.add_parser(
        "native-backtrace", help="Match an Android crash backtrace to an archived APK release"
    )
    backtrace.add_argument("release_id")
    backtrace.add_argument("file", type=Path)
    backtrace.add_argument(
        "--debug-file",
        action="append",
        type=Path,
        default=[],
        help="Matching unstripped ELF or separate debug ELF (repeatable)",
    )
    setup = commands.add_parser("setup-engines", help="Install and verify the analysis engines")
    setup.add_argument("--only", choices=("jadx", "jadart", "apktool", "adb"))
    setup.add_argument("--jadx-jar", type=Path, help="Use a local copy of the pinned JADX JAR")
    commands.add_parser("engines", help="Check availability of the local analysis engines")
    load = commands.add_parser("import", help="Archive one base APK and its optional splits")
    load.add_argument("apk", nargs="+", type=Path)
    listing = commands.add_parser("list", help="List releases")
    listing.add_argument("--package")
    listing.add_argument("--limit", type=int, default=20)
    listing.add_argument("--offset", type=int, default=0)
    for command in ("inspect", "export", "brief"):
        commands.add_parser(command).add_argument("release_id")
    diff = commands.add_parser("compare", help="Compare two releases")
    diff.add_argument("before_id")
    diff.add_argument("after_id")
    note = commands.add_parser("note", help="Record an observed behavior and the evidence for it")
    note.add_argument("release_id")
    note.add_argument("title")
    note.add_argument("behavior")
    note.add_argument("evidence")
    args = parser.parse_args(argv)
    args.library = args.library.expanduser()

    try:
        if args.command == "serve":
            from .mcp_server import create_server

            create_server(args.library).run(transport="stdio")
            return
        if args.command == "devices":
            result = list_devices()
        elif args.command == "setup-engines":
            from .engine_setup import COMPONENTS, prepare_engines

            if args.jadx_jar and args.only not in (None, "jadx"):
                parser.error("--jadx-jar requires JADX to be selected")
            result = prepare_engines((args.only,) if args.only else COMPONENTS, args.jadx_jar)
            if any(item["status"] != "available" for item in result.values()):
                print(json.dumps(result, indent=2, ensure_ascii=False))
                parser.exit(1)
        elif args.command == "engines":
            result = analysis_engines()
        elif args.command == "frame-timings":
            from .frame_timings import capture_frame_timings, read_frame_timings

            if args.file is not None:
                if args.serial is not None:
                    parser.error("--serial is only available with --package")
                result = read_frame_timings(args.file.expanduser())
            else:
                result = capture_frame_timings(args.package, args.serial)
        elif args.command == "performance-trace":
            from .performance_trace import summarize_performance_trace

            result = summarize_performance_trace(args.file.expanduser(), args.limit)
        elif args.command == "native-backtrace":
            result = ReleaseAnalysis(ApkLibrary(args.library)).native_backtrace(
                args.release_id,
                args.file.expanduser(),
                [path.expanduser() for path in args.debug_file],
            )
        elif args.command == "runtime-report":
            result = summarize_benchmark(args.file.expanduser())
        elif args.command == "review-source":
            result = scan_source(args.file.expanduser())
        else:
            store = ApkLibrary(args.library)
            if args.command == "unpack" or (
                args.command == "decompile"
                and (args.portable or args.profile or args.mapping or args.java)
            ):
                from .portable_project import export_project

                release_id = (
                    store.import_release(args.apk)["id"]
                    if args.command == "unpack"
                    else args.release_id
                )
                out = args.out.expanduser() if args.out is not None else None
                result = export_project(
                    store,
                    release_id,
                    out=out,
                    profile=args.profile or "large",
                    mapping_path=args.mapping.expanduser() if args.mapping else None,
                    include_java=args.java,
                )
            elif args.command == "decompile":
                from .project_decompile import decompile_release

                out = args.out.expanduser() if args.out is not None else None
                result = decompile_release(store, args.release_id, out=out)
            elif args.command in {
                "analyze",
                "analyze-device",
                "analyze-apks",
                "analysis-report",
                "analysis-inputs",
                "review-manifest",
                "decode-dex",
                "decode-arm64",
                "decode-xml",
                "analyses",
            }:
                analyses = ReleaseAnalysis(store)
                if args.command == "analyze-device":
                    result = analyses.start(package=args.package, serial=args.serial)
                elif args.command == "analyze-apks":
                    result = analyses.start(
                        release_id=store.import_release(args.apk)["id"], include_smali=args.smali
                    )
                elif args.command == "analyze":
                    result = analyses.start(release_id=args.release_id, include_smali=args.smali)
                elif args.command == "review-manifest":
                    result = analyses.review_manifest(args.release_id, args.limit, args.offset)
                elif args.command == "decode-dex":
                    result = analyses.decode_dex(
                        args.release_id,
                        split=args.split,
                        member=args.member,
                        class_descriptor=args.class_descriptor,
                        method_name=args.method_name,
                        method_descriptor=args.method_descriptor,
                        limit=args.limit,
                        instruction_limit=args.instructions,
                    )
                elif args.command == "decode-arm64":
                    result = analyses.decode_native(
                        args.release_id,
                        args.member,
                        split=args.split,
                        symbol=args.symbol,
                        instruction_limit=args.instructions,
                    )
                elif args.command == "decode-xml":
                    result = analyses.decode_xml(args.release_id, args.member, split=args.split)
                elif args.command == "analyses":
                    result = analyses.list(args.limit, args.offset)
                elif args.command == "analysis-inputs":
                    result = analyses.inputs(args.analysis_id, args.limit, args.offset)
                else:
                    result = analyses.get(args.analysis_id)
            elif args.command == "import-device":
                with export_installed_apks(args.package, args.serial) as paths:
                    result = store.import_release(paths, expected_package=args.package)
            elif args.command == "import":
                result = store.import_release(args.apk)
            elif args.command == "list":
                result = store.list_releases(args.package, args.limit, args.offset)
            elif args.command == "compare":
                result = store.compare(args.before_id, args.after_id)
            elif args.command == "note":
                result = store.add_observation(
                    args.release_id, args.title, args.behavior, args.evidence
                )
            elif args.command == "inspect":
                result = store.inspect_release(args.release_id)
            elif args.command == "export":
                result = store.export_release(args.release_id)
            else:
                result = store.implementation_brief(args.release_id)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if (
            args.command
            in {"analyze", "analyze-device", "analyze-apks", "decode-dex", "decode-arm64"}
            and result["status"] == "failed"
        ):
            parser.exit(1)
    except ModuleNotFoundError as error:
        if error.name == "mcp":
            parser.exit(1, "Install the MCP SDK through python -m pip install .\n")
        raise
    except (ValueError, OSError, sqlite3.Error, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


def serve() -> None:
    run([*sys.argv[1:], "serve"])


if __name__ == "__main__":
    run()
