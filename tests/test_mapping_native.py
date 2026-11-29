import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from android_apk_mcp.mapping_native import load_mapping


class NameMappingTests(unittest.TestCase):
    def parse(self, text, **options):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        path = Path(work.name) / "mapping.txt"
        path.write_bytes(text.encode("utf-8"))
        return load_mapping(path, **options)

    def test_exact_overloads_forward_declared_types_arrays_fields_and_constructor(self):
        text = """# pg_map_id: 2048abcd
# {"id":"com.android.tools.r8.mapping","version":"2.2"}
demo.Screen -> a.a:
    10:20:void <init>(demo.Model[]):5:9 -> <init>
    1:1:demo.Model[] render(int, demo.Model[][]):23 -> b
    2:2:demo.Model[] render(java.lang.String):27:29 -> b
    demo.Model model -> b
demo.Model -> b:
"""
        mapping = self.parse(text)
        examples = [
            ("class", "La/a;", "Ldemo/Screen;"),
            ("field", "La/a;->b:Lb;", "Ldemo/Screen;->model:Ldemo/Model;"),
            (
                "method",
                "La/a;->b(I[[Lb;)[Lb;",
                "Ldemo/Screen;->render(I[[Ldemo/Model;)[Ldemo/Model;",
            ),
            (
                "method",
                "La/a;->b(Ljava/lang/String;)[Lb;",
                "Ldemo/Screen;->render(Ljava/lang/String;)[Ldemo/Model;",
            ),
            ("method", "La/a;-><init>([Lb;)V", "Ldemo/Screen;-><init>([Ldemo/Model;)V"),
        ]
        for kind, residual, original in examples:
            with self.subTest(residual=residual):
                self.assertEqual(
                    mapping.lookup(kind, residual),
                    {"identifier": residual, "original_identifier": original, "status": "mapped"},
                )
        self.assertEqual(mapping.lookup("method", "La/a;->b()J")["status"], "unmapped")
        self.assertEqual(mapping.metadata["sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(mapping.metadata["map_id"], "2048abcd")
        self.assertEqual(mapping.metadata["mapping_version"], "2.2")
        self.assertEqual(mapping.metadata["build_association"], "user_supplied_unverified")

    def test_residual_signature_used_across_all_ranges(self):
        result = self.parse(
            """demo.Original -> a:
    1:1:long get(int):42 -> x
    # {"id":"com.android.tools.r8.residualsignature","signature":"(J)I"}
    9:12:long get(int):81:84 -> x
    int foo -> x
    # {"id":"com.android.tools.r8.residualsignature","signature":"B"}
"""
        )
        self.assertEqual(
            result.lookup("method", "La;->x(J)I")["original_identifier"],
            "Ldemo/Original;->get(I)J",
        )
        self.assertEqual(result.lookup("method", "La;->x(I)J")["status"], "unmapped")
        self.assertEqual(
            result.lookup("field", "La;->x:B")["original_identifier"], "Ldemo/Original;->foo:I"
        )
        self.assertEqual(result.lookup("field", "La;->x:I")["status"], "unmapped")

    def test_inline_groups_merged_owners_conflicting_claims_and_synthetics_never_guess(self):
        result = self.parse(
            """demo.Widget -> a:
    1:2:void inner.Tools.render():4 -> m
    1:2:int outer():77 -> m
    int duplicate -> f
    int other -> f
    void callback() -> c
    # {'id':'com.android.tools.r8.synthesized'}
    int property -> r
    # {"id":"future.metadata"}
demo.Synthetic -> s:
    # {'id':'com.android.tools.r8.synthesized'}
    int part -> p
demo.First -> z:
demo.Second -> z:
"""
        )
        for kind, identifier, status in [
            ("method", "La;->m()V", "ambiguous"),
            ("method", "La;->m()I", "ambiguous"),
            ("field", "La;->f:I", "ambiguous"),
            ("method", "La;->c()V", "synthesized"),
            ("field", "La;->r:I", "unsupported"),
            ("class", "Ls;", "synthesized"),
            ("field", "Ls;->p:I", "synthesized"),
            ("class", "Lz;", "ambiguous"),
        ]:
            with self.subTest(identifier=identifier):
                self.assertEqual(
                    result.lookup(kind, identifier), {"identifier": identifier, "status": status}
                )

    def test_complete_parse_required_and_budgets_fail_cleanly(self):
        for text in (
            "# just a comment",
            'demo.Main -> a:\n # {"id":"com.android.tools.r8.mapping","version":"99.0"}',
            "demo.Main -> a:\n bad field mapping",
            "demo.Main -> a:\n void broken[]() -> <wrong>",
            "demo.Main -> a:\n int[][[ stuff -> x",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.parse(text)
        with patch("android_apk_mcp.mapping_native.MAX_LINE", 8):
            with self.assertRaisesRegex(ValueError, "line size limit"):
                self.parse("demo.Main -> a:")
        with self.assertRaisesRegex(ValueError, "deadline"):
            self.parse("demo.Main -> a:", deadline=0)
