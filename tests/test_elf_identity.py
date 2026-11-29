import json
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from android_apk_mcp.elf_identity import read_elf_identity
from android_apk_mcp.native_analysis import analyze_native


def note(desc, *, order="<", alignment=4, name=b"GNU\0", kind=3):
    head = struct.pack(order + "III", len(name), len(desc), kind) + name
    value = head + bytes(-len(head) % alignment) + desc
    return value + bytes(-len(value) % alignment)


def note_elf(
    *, bits=64, order="<", program=None, section=None, alignment=4, same=False, extended=False
):
    wide = bits == 64
    ident = b"\x7fELF" + bytes((2 if wide else 1, 1 if order == "<" else 2, 1)) + bytes(9)
    head = struct.Struct(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
    ph = struct.Struct(order + ("IIQQQQQQ" if wide else "IIIIIIII"))
    sh = struct.Struct(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"))
    ehsize = head.size + len(ident)
    phcount, shcount = int(program is not None), 2 if section is not None else 0
    start = ehsize + phcount * ph.size + shcount * sh.size
    payload = bytearray()
    # Keep full records aligned even when their table sizes differ.
    payload.extend(bytes(-start % 8))
    poff = start + len(payload)
    if program is not None:
        payload.extend(program)
    payload.extend(bytes(-(start + len(payload)) % 8))
    soff = poff if same else start + len(payload)
    if section is not None and not same:
        payload.extend(section)
    table = bytearray(
        ident
        + head.pack(
            3,
            183 if wide else 40,
            1,
            0,
            ehsize if phcount else 0,
            ehsize + phcount * ph.size if shcount else 0,
            0,
            ehsize,
            ph.size,
            65535 if extended else phcount,
            sh.size,
            0 if extended else shcount,
            65535 if extended else 0,
        )
    )
    if program is not None:
        if wide:
            table.extend(ph.pack(4, 4, poff, 0, 0, len(program), len(program), alignment))
        else:
            table.extend(ph.pack(4, poff, 0, 0, len(program), len(program), 4, alignment))
    if section is not None:
        table.extend(
            sh.pack(0, 0, 0, 0, 0, shcount if extended else 0, 0, phcount if extended else 0, 0, 0)
        )
        table.extend(sh.pack(0, 7, 0, 0, soff, len(section), 0, 0, alignment, 0))
    return table + payload


class ElfIdentityTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "library.so"

    def identify(self, **options):
        self.path.write_bytes(note_elf(**options))
        return read_elf_identity(self.path)

    def test_both_byte_orders_classes_and_independent_sources(self):
        build_id = bytes.fromhex("c0ffee0144")
        for bits in (32, 64):
            for order in ("<", ">"):
                for table, label in (("section", "SHT_NOTE"), ("program", "PT_NOTE")):
                    with self.subTest(bits=bits, order=order, table=table):
                        identity = self.identify(
                            bits=bits, order=order, **{table: note(build_id, order=order)}
                        )
                        self.assertEqual(identity["build_id"], build_id.hex())
                        self.assertEqual(identity["build_id_status"], "present")
                        self.assertEqual(identity["build_id_sources"], [label])
                        self.assertEqual(identity["elf_class"], bits)
                        self.assertEqual(
                            identity["byte_order"], "little" if order == "<" else "big"
                        )
                        self.assertEqual(identity["machine"], 40 if bits == 32 else 183)
                        if order == ">":
                            self.assertEqual(identity["abi_candidates"], [])
                        elif bits == 32:
                            self.assertEqual(identity["abi_candidates"], ["armeabi", "armeabi-v7a"])
                            self.assertIsNone(identity["abi"])
                        else:
                            self.assertEqual(identity["abi"], "arm64-v8a")

    def test_alignment_and_no_false_note_type_or_vendor_matches(self):
        lead = note(b"abcde", alignment=8, name=b"other\0", kind=3)
        wrong_type = note(b"irrelevant", alignment=8, kind=5)
        self.assertEqual(
            self.identify(program=lead + wrong_type, alignment=8)["build_id_status"], "absent"
        )
        actual = note(b"actual", alignment=8)
        self.assertEqual(
            self.identify(program=lead + wrong_type + actual, alignment=8)["build_id"],
            b"actual".hex(),
        )
        self.assertEqual(
            self.identify(section=actual[:-2], alignment=8)["build_id"], b"actual".hex()
        )

    def test_pt_and_sh_duplicates_and_conflicting_notes(self):
        value = note(b"first")
        for same in (False, True):
            with self.subTest(same=same):
                info = self.identify(program=value, section=value, same=same, extended=True)
                self.assertEqual(info["build_id"], b"first".hex())
                self.assertEqual(info["build_id_sources"], ["PT_NOTE", "SHT_NOTE"])
        for other in (
            {"program": value, "section": note(b"second")},
            {"program": value + note(b"second")},
        ):
            info = self.identify(**other)
            self.assertEqual(info["build_id_status"], "conflicting")
            self.assertIsNone(info["build_id"])

    def test_no_partial_id_from_malformed_or_unsupported_notes(self):
        good = note(b"good")
        for section in (
            b"short",
            note(b""),
            struct.pack("<III", 4, 2**31, 3) + b"GNU\0",
            note(b"id", name=b"GNU!"),
            note(b"12345")[:-1],
        ):
            info = self.identify(program=good, section=section)
            self.assertEqual(info["build_id_status"], "malformed")
            self.assertIsNone(info["build_id"])
        with patch("android_apk_mcp.elf_identity.MAX_NOTE_RECORDS", 1):
            info = self.identify(section=good + good)
            self.assertEqual(info["build_id_status"], "unsupported")
            self.assertIsNone(info["build_id"])
        for options, status in (
            ({"section": good, "alignment": 3}, "malformed"),
            ({"section": good, "alignment": 32}, "unsupported"),
            ({"section": note(bytes(257))}, "unsupported"),
        ):
            self.assertEqual(self.identify(**options)["build_id_status"], status)

    def test_declared_extents_checked_before_access_and_absent_inputs(self):
        self.assertEqual(read_elf_identity(self.path)["build_id_status"], "unreadable")
        self.assertEqual(self.identify()["build_id_status"], "absent")
        for file_offset, width in ((32, 8), (64 + 8, 8)):
            blob = note_elf(program=note(b"real"))
            blob[file_offset : file_offset + width] = b"\xff" * width
            self.path.write_bytes(blob)
            info = read_elf_identity(self.path)
            self.assertEqual(info["build_id_status"], "malformed")
            self.assertIsNone(info["build_id"])
        self.path.write_bytes(b"not an ELF".ljust(16, b"\0"))
        self.assertEqual(read_elf_identity(self.path)["build_id_status"], "unsupported")

    def test_native_analysis_preserves_identity_in_both_report_layers(self):
        self.identify(program=note(b"id"))
        out = self.path.parent / "reports"
        result = analyze_native([("", "lib/arm64-v8a/library.so", self.path)], out)
        row = result["libraries"][0]
        detail = json.loads((out / row["artifact"]).read_bytes())
        self.assertEqual(row["build_id"], detail["build_id"])
        self.assertEqual(detail["build_id"], b"id".hex())
        self.assertEqual(detail["build_id_sources"], ["PT_NOTE"])
