import unittest
from unittest.mock import Mock

from android_apk_mcp.dex_reader import DexError
from android_apk_mcp.smali_metadata import _ref


class SmaliReferenceOwnerTests(unittest.TestCase):
    def reference(self, table, owner):
        dex = Mock()
        dex.unpack.return_value = (0, 1, 2)
        dex.type_name.side_effect = {0: owner, 1: "I"}.__getitem__
        dex.name.return_value = "clone" if table == "methods" else "count"
        dex.descriptor.return_value = "()Ljava/lang/Object;"
        return _ref(dex, table, 0)

    def test_preserves_the_exact_array_owner_of_clone(self):
        for owner in ("[Ljava/lang/Object;", "[Lio/flutter/view/f;", "[[I"):
            with self.subTest(owner=owner):
                self.assertEqual(
                    self.reference("methods", owner), f"{owner}->clone()Ljava/lang/Object;"
                )

    def test_owner_grammar_remains_specific_to_the_reference_table(self):
        self.assertEqual(self.reference("fields", "Ldemo/Item;"), "Ldemo/Item;->count:I")
        for table, owner in (
            ("fields", "[Ljava/lang/Object;"),
            ("fields", "I"),
            ("methods", "I"),
            ("methods", "[V"),
            ("methods", "[Ldemo/Item"),
            ("methods", "[I\n.end method"),
            ("methods", "[" * 256 + "I"),
        ):
            with self.subTest(table=table, owner=owner), self.assertRaises(DexError):
                self.reference(table, owner)
