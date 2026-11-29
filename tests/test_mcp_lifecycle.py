import asyncio
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from android_apk_mcp import __version__

PROJECT = Path(__file__).resolve().parents[1]
DEMO = PROJECT / "demo" / "out"
FIXTURES = (DEMO / "demo-v1.apk", DEMO / "demo-v2.apk")


@asynccontextmanager
async def connect(library: Path):
    engine_env = {
        key: os.environ[key]
        for key in (
            "MCP_JADX_JAR",
            "MCP_JAVA_EXECUTABLE",
            "MCP_JADART_EXE",
            "MCP_APKTOOL_JAR",
            "ANDROID_APK_MCP_TOOLS",
            "ANDROID_APK_MCP_AUTO_SETUP",
        )
        if key in os.environ
    }
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "android_apk_mcp.cli", "--library", str(library), "serve"],
        cwd=library,
        env={"PYTHONUTF8": "1", **engine_env},
    )
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr:
        async with stdio_client(server, errlog=stderr) as (read, write):
            async with ClientSession(
                read, write, read_timeout_seconds=timedelta(seconds=10)
            ) as session:
                handshake = await session.initialize()
                if handshake.serverInfo.version != __version__:
                    raise AssertionError(
                        f"MCP server advertised version {handshake.serverInfo.version}"
                    )
                yield session


class McpLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def call(self, session: ClientSession, name: str, **arguments):
        result = await session.call_tool(name, arguments)
        self.assertFalse(result.isError, f"{name}: {result.content}")
        self.assertIsInstance(result.structuredContent, dict, name)
        return result.structuredContent

    async def test_native_diagnostics_use_inbox_and_do_not_echo_trace_payloads(self):
        from test_apk_library import write_fixture

        with tempfile.TemporaryDirectory() as temporary:
            library = Path(temporary)
            inbox = library / "inbox"
            inbox.mkdir()
            write_fixture(inbox / "fixture.apk")
            (inbox / "crash.txt").write_text(
                "#00 pc 00001234 /data/app/private-id/lib/arm64/libscene.so (BuildId: aabbccdd)",
                encoding="utf-8",
            )
            (inbox / "trace.json").write_text(
                json.dumps(
                    {
                        "traceEvents": [
                            {
                                "ph": "X",
                                "name": "Layout",
                                "ts": 2,
                                "dur": 12,
                                "tid": 1,
                                "pid": 10,
                                "args": {"session": "private-id"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            async with connect(library) as session:
                release = await self.call(session, "import_release", filenames=["fixture.apk"])
                report = await self.call(
                    session,
                    "correlate_native_backtrace",
                    release_id=release["id"],
                    filename="crash.txt",
                )
                self.assertEqual(report["parsed_frames"], 1)
                self.assertEqual(report["resolved_frames"], 0)
                self.assertNotIn("private-id", json.dumps(report))
                trace = await self.call(
                    session, "summarize_performance_trace", filename="trace.json"
                )
                self.assertEqual(trace["hotspots"][0]["exclusive_us"], 12)
                self.assertNotIn("private-id", json.dumps(trace))
                for tool, args in (
                    (
                        "correlate_native_backtrace",
                        {
                            "release_id": release["id"],
                            "filename": "crash.txt",
                            "debug_filenames": ["../x"],
                        },
                    ),
                    ("summarize_performance_trace", {"filename": "../trace.json"}),
                ):
                    rejected = await session.call_tool(tool, args)
                    self.assertTrue(rejected.isError)

    async def test_portable_profile_and_mapping_via_stdio(self):
        from test_dex_call_targets import invoking_fixture
        from test_project_decompile import write_apk

        with tempfile.TemporaryDirectory() as temporary:
            library = Path(temporary)
            inbox = library / "inbox"
            inbox.mkdir()
            write_apk(inbox / "fixture.apk", [("classes.dex", invoking_fixture())])
            (inbox / "build.map").write_text("org.original.Screen -> demo.Fixture:\n", "utf-8")
            async with connect(library) as session:
                release = await self.call(session, "import_release", filenames=["fixture.apk"])
                args = {"release_id": release["id"], "profile": "standard"}
                result = await self.call(session, "decompile", **args, mapping_filename="build.map")
                self.assertEqual(result["profile"], "standard")
                self.assertEqual(result["names"]["status_counts"]["mapped"], 1)
                self.assertTrue(Path(result["entrypoint"]).is_file())
                rejected = await session.call_tool(
                    "decompile", {**args, "mapping_filename": "../outside.map"}
                )
                self.assertTrue(rejected.isError)

    @unittest.skipUnless(
        all(path.is_file() for path in FIXTURES),
        "Build the Java APK fixtures with scripts/build-demo",
    )
    async def test_archive_compare_document_and_export_real_android_releases(self):
        with tempfile.TemporaryDirectory(prefix="mcp-lifecycle-") as workspace:
            library = Path(workspace)
            inbox = library / "inbox"
            inbox.mkdir()
            for source in FIXTURES:
                shutil.copyfile(source, inbox / source.name)
            (inbox / "invalid.apk").write_bytes(b"Not a zip or APK")
            (inbox / "readme.txt").write_text("Fixture directory", encoding="utf-8")
            benchmark = {
                "benchmarks": [
                    {
                        "name": "openExample",
                        "metrics": {"timeToInitialDisplayMs": {"runs": [12, 8, 10]}},
                    }
                ]
            }
            (inbox / "benchmark.json").write_text(json.dumps(benchmark), encoding="utf-8")
            synthetic_value = "FixtureExampleValue76"
            (inbox / "example.py").write_text(f'api_key = "{synthetic_value}"\n', encoding="utf-8")

            async with asyncio.timeout(35):
                async with connect(library) as session:
                    tools = {tool.name for tool in (await session.list_tools()).tools}
                    self.assertTrue(
                        {
                            "list_inbox",
                            "import_release",
                            "list_releases",
                            "inspect_release",
                            "list_files",
                            "list_manifest",
                            "compare_releases",
                            "record_behavior",
                            "implementation_brief",
                            "export_release",
                            "decode_dex_method",
                            "decode_arm64_function",
                            "decode_android_xml",
                        }.issubset(tools)
                    )
                    self.assertEqual((await self.call(session, "list_releases"))["total"], 0)
                    measured = await self.call(
                        session, "summarize_android_benchmark", filename="benchmark.json"
                    )
                    self.assertEqual(measured["benchmarks"][0]["metrics"][0]["median"], 10)
                    source = await self.call(
                        session, "review_source_credentials", filename="example.py"
                    )
                    self.assertEqual(source["candidate_count"], 1)
                    self.assertNotIn(synthetic_value, json.dumps(source))
                    self.assertEqual(
                        await self.call(session, "list_inbox", limit=1, offset=1),
                        {
                            "total": 3,
                            "files": ["demo-v2.apk"],
                        },
                    )

                    invalid = await session.call_tool(
                        "import_release", {"filenames": ["invalid.apk"]}
                    )
                    self.assertTrue(invalid.isError)
                    self.assertEqual((await self.call(session, "list_releases"))["total"], 0)

                    before = await self.call(session, "import_release", filenames=["demo-v1.apk"])
                    after = await self.call(session, "import_release", filenames=["demo-v2.apk"])
                    self.assertEqual(before["package"], "org.mcp.demo")
                    self.assertEqual(after["package"], before["package"])
                    self.assertEqual((before["version_code"], after["version_code"]), (1, 2))
                    self.assertEqual(
                        (before["version_name"], after["version_name"]), ("1.0", "2.0")
                    )
                    self.assertNotEqual(after["id"], before["id"])
                    decoded = await self.call(
                        session,
                        "decode_dex_method",
                        release_id=after["id"],
                        class_descriptor="Lorg/mcp/demo/MainActivity;",
                        method_name="onCreate",
                        method_descriptor="(Landroid/os/Bundle;)V",
                    )
                    self.assertEqual(decoded["engine"], "builtin-dex")
                    self.assertEqual(decoded["member"], "classes.dex")
                    self.assertEqual(len(decoded["methods"]), 1)
                    ir = decoded["methods"][0]["register_ir"]
                    self.assertGreater(ir["lifted"], 20)
                    self.assertTrue(any(len(block["successors"]) == 2 for block in ir["blocks"]))
                    decoded_manifest = await self.call(
                        session,
                        "decode_android_xml",
                        release_id=after["id"],
                        member="AndroidManifest.xml",
                    )
                    self.assertEqual(decoded_manifest["engine"], "builtin-android-xml")
                    self.assertIn('package="org.mcp.demo"', decoded_manifest["xml"])
                    self.assertEqual(
                        (await self.call(session, "import_release", filenames=["demo-v2.apk"]))[
                            "id"
                        ],
                        after["id"],
                    )
                    listing = await self.call(
                        session, "list_releases", package="org.mcp.demo", limit=1
                    )
                    self.assertEqual(listing["total"], 2)
                    self.assertEqual(len(listing["releases"]), 1)

                    details = await self.call(session, "inspect_release", release_id=after["id"])
                    self.assertEqual((details["min_sdk"], details["target_sdk"]), (23, 35))
                    self.assertEqual(details["launchers"], ["org.mcp.demo.MainActivity"])
                    self.assertEqual(details["apks"][0]["dex_count"], 1)
                    self.assertEqual(details["component_count"], 2)
                    permissions = await self.call(
                        session, "list_manifest", release_id=after["id"], section="permissions"
                    )
                    self.assertEqual(
                        permissions, {"total": 1, "permissions": ["android.permission.VIBRATE"]}
                    )
                    files = await self.call(
                        session, "list_files", release_id=after["id"], prefix="classes"
                    )
                    self.assertEqual([entry["path"] for entry in files["files"]], ["classes.dex"])

                    changes = await self.call(
                        session, "compare_releases", before_id=before["id"], after_id=after["id"]
                    )
                    self.assertEqual(changes["permissions_added"], ["android.permission.VIBRATE"])
                    self.assertEqual(changes["permissions_removed"], [])
                    added = changes["components_added"]
                    self.assertEqual(
                        [component["name"] for component in added], ["org.mcp.demo.AboutActivity"]
                    )
                    self.assertIs(added[0]["exported"], False)
                    self.assertIn(
                        "classes.dex", {entry["path"] for entry in changes["sample_files"]}
                    )

                    note = {
                        "title": "Sample counter",
                        "behavior": "The count increases when “Add sample” is pressed.",
                        "evidence": "MainActivity.java in the original demo fixture.",
                    }
                    saved = await self.call(
                        session, "record_behavior", release_id=after["id"], **note
                    )
                    brief = await self.call(session, "implementation_brief", release_id=after["id"])
                    self.assertEqual(brief["recorded_behaviors"], [{"id": saved["id"], **note}])
                    old_brief = await self.call(
                        session, "implementation_brief", release_id=before["id"]
                    )
                    self.assertEqual(old_brief["observation_count"], 0)

                    export = await self.call(session, "export_release", release_id=after["id"])
                    expected = hashlib.sha256(FIXTURES[1].read_bytes()).hexdigest()
                    self.assertEqual(details["apks"][0]["sha256"], expected)
                    self.assertEqual(
                        export["files"],
                        [{"filename": "base.apk", "sha256": expected, "split": None}],
                    )
                    folder = Path(export["directory"])
                    self.assertEqual(folder, library.resolve() / "exports" / after["id"])
                    self.assertEqual(
                        hashlib.sha256((folder / "base.apk").read_bytes()).hexdigest(), expected
                    )

                async with connect(library) as reopened:
                    self.assertEqual((await self.call(reopened, "list_releases"))["total"], 2)
                    self.assertEqual(
                        await self.call(reopened, "implementation_brief", release_id=after["id"]),
                        brief,
                    )
                    self.assertEqual(
                        await self.call(reopened, "export_release", release_id=after["id"]), export
                    )
