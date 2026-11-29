import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from test_dex_call_targets import invoking_fixture
from test_project_decompile import write_apk

from android_apk_mcp.apk_library import ApkLibrary
from android_apk_mcp.dex_batch_ir import iter_dex_ir
from android_apk_mcp.dex_structure import integer_body, render_integer_java, structure_method
from android_apk_mcp.portable_sources import write_sources
from android_apk_mcp.project_decompile import build_inventory


def integer_fixture():
    # Reuse the checksummed fixture layout; sort and remap all descriptors, then
    # replace the nine code units with a constant, add-int/lit8 and return.
    data = bytearray(invoking_fixture())
    string_table = struct.unpack_from("<I", data, 60)[0]
    pointers = struct.unpack_from("<3I", data, string_table)
    data[pointers[2] + 1] = ord("I")
    struct.pack_into("<3I", data, string_table, pointers[2], pointers[0], pointers[1])
    types = struct.unpack_from("<I", data, 68)[0]
    # The DEX type_ids stay sorted by string index. Class and method owner
    # become type 1 and the superclass becomes type 2.
    protos = struct.unpack_from("<I", data, 76)[0]
    methods = struct.unpack_from("<I", data, 92)[0]
    classes = struct.unpack_from("<I", data, 100)[0]
    struct.pack_into("<3I", data, types, 0, 1, 2)
    struct.pack_into("<3I", data, protos, 0, 0, 0)
    struct.pack_into("<H", data, methods, 1)
    struct.pack_into("<H", data, methods + 8, 1)
    struct.pack_into("<I", data, classes, 1)
    struct.pack_into("<I", data, classes + 8, 2)
    map_start = struct.unpack_from("<I", data, 52)[0]
    sections = struct.iter_unpack("<HHII", data[map_start + 4 :])
    code = next(off for kind, _, _, off in sections if kind == 0x2001)
    # int run() { int v0 = 2; v0 += 3; return v0; }
    # Use all nine original units; nops precede the arithmetic.
    units = [0] * 5 + [0x2012, 0xD8, 0x0300, 0x0F]
    struct.pack_into("<9H", data, code + 16, *units)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return bytes(data)


def block(label, text, *edges):
    return {
        "label": label,
        "instructions": [{"offset": i, "text": s} for i, s in enumerate(text)],
        "successors": list(edges),
    }


class DexStructureTests(unittest.TestCase):
    def test_diamond_and_loop_keep_branch_polarity(self):
        head = block("L0000", ["if v0 < v1 goto L0004"], "L0004", "L0002")
        flow = {
            "status": "complete",
            "blocks": [
                head,
                block("L0002", ["v2 = 3", "goto L0006"], "L0006"),
                block("L0004", ["v2 = 7"], "L0006"),
                block("L0006", ["return v2"]),
            ],
        }
        body = structure_method(flow)
        self.assertEqual(body["diamonds"], 1)
        self.assertEqual(
            body["lines"],
            ["if (v0 < v1) {", "    v2 = 7;", "} else {", "    v2 = 3;", "}", "return v2;"],
        )
        flow["blocks"] = [
            head,
            block("L0002", ["v0 = 2", "goto L0000"], "L0000"),
            block("L0004", ["return v0"]),
        ]
        loop = structure_method(flow)
        self.assertEqual(loop["loops"], 1)
        self.assertIn("    if (v0 < v1) break;", loop["lines"])

    def test_single_arm_branch_emits_only_the_conditionally_executed_statements(self):
        ir = {
            "status": "complete",
            "blocks": [
                block("L0000", ["if v0 == 0 goto L0006"], "L0006", "L0002"),
                block("L0002", ["v1 = 8"], "L0006"),
                block("L0006", ["return v1"]),
            ],
        }
        shape = structure_method(ir)
        self.assertEqual(shape["single_arm"], 1)
        self.assertEqual(shape["lines"], ["if (!(v0 == 0)) {", "    v1 = 8;", "}", "return v1;"])

    def test_incomplete_and_disconnected_graphs_keep_labels(self):
        flow = {
            "status": "complete",
            "blocks": [block("L0000", ["return"]), block("L0001", ["return"])],
        }
        self.assertEqual(structure_method(flow)["reason"], "unreachable_or_unrepresented_blocks")
        flow["exception_regions"] = [{"start": 0, "end": 1}]
        self.assertEqual(structure_method(flow)["reason"], "exception_control_flow")

    def test_export_uses_same_verified_dex_and_retains_ssa_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            lib = ApkLibrary(root / "library")
            release = lib._load(
                lib.import_release(
                    [write_apk(root / "base.apk", [("classes.dex", integer_fixture())])]
                )["id"]
            )
            out = root / "out"
            decoded = out / "decoded"
            decoded.mkdir(parents=True)
            deadline = time.monotonic() + 30
            build_inventory(lib, release, decoded, deadline)
            summary = write_sources(out, decoded, deadline)
            self.assertEqual(
                (summary["java_methods"], summary["kotlin_methods"], summary["ssa_complete"]),
                (1, 1, 1),
            )
            record = json.loads((out / "sources/index.ndjson").read_text())
            self.assertTrue(record["identifier"].endswith(";->run()I"))
            for kind in ("java", "kotlin", "pseudocode", "ssa"):
                self.assertTrue((out / record[kind]).is_file())
            ssa = json.loads((out / record["ssa"]).read_text())
            self.assertTrue(any(d["type"] == "int" for d in ssa["definitions"]))

    def test_source_limits_and_native_methods_record_individual_omissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            lib = ApkLibrary(root / "library")
            release = lib._load(
                lib.import_release(
                    [write_apk(root / "base.apk", [("classes.dex", integer_fixture())])]
                )["id"]
            )
            deadline = time.monotonic() + 30
            for profile in ("standard", "large"):
                with self.subTest(profile=profile):
                    out = root / profile
                    decoded = out / "decoded"
                    decoded.mkdir(parents=True)
                    build_inventory(lib, release, decoded, deadline, profile=profile)
                    with patch("android_apk_mcp.portable_sources.MAX_METHOD_BYTES", 512):
                        report = write_sources(out, decoded, deadline, profile=profile)
                    missing = [
                        json.loads(line)
                        for line in (out / "sources/omissions.ndjson").read_text().splitlines()
                    ]
                    reasons = {row["reason"] for row in missing}
                    self.assertTrue(all(row["member"] == "classes.dex" for row in missing))
                    self.assertIn("native_method", reasons)
                    self.assertEqual("method_byte_limit" in reasons, profile == "standard")
                    self.assertEqual(report["java_methods"], int(profile == "large"))
                    self.assertEqual(report["saved_ir_status_counts"], {"complete": 1})

    def test_generated_integer_method_compiles_and_executes(self):
        methods = iter_dex_ir(
            integer_fixture(), max_methods=4, max_instructions=50, deadline=time.monotonic() + 10
        )
        method = next(m for m in methods if m.get("ir"))
        body = integer_body(method)
        self.assertIsNotNone(body)
        source = render_integer_java(body, "Recovered")
        self.assertIsNone(integer_body({**method, "access_flags": 0}))
        self.assertIsNone(integer_body({**method, "identifier": "Ldemo/Fixture;->run()F"}))
        java = shutil.which("java")
        if not java:
            self.skipTest("Install OpenJDK to verify generated Java")
        javac = shutil.which("javac")
        if javac:
            compile_cmd = [javac]
        elif "jdk.compiler@" in subprocess.check_output([java, "--list-modules"], text=True):
            compile_cmd = [java, "--module", "jdk.compiler/com.sun.tools.javac.Main"]
        else:
            self.skipTest("Install the OpenJDK compiler to verify generated Java")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Recovered.java").write_text(source)
            (root / "Check.java").write_text(
                "class Check { public static void main(String[] a) { System.out.print(Recovered.invoke()); } }"
            )
            subprocess.run(
                [*compile_cmd, "Recovered.java", "Check.java"],
                cwd=root,
                check=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(
                subprocess.check_output([java, "-cp", ".", "Check"], cwd=root, timeout=20), b"5"
            )
