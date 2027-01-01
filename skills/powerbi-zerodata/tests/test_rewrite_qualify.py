"""Offline regression checks for DAX qualification and candidate validation.

Run: python3 tests/test_rewrite_qualify.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, mirror, rewrite, tmdl  # noqa: E402
from pbz.common import PbzError  # noqa: E402


class QualifyUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # T47-14: _qualify is read-only, so load the shared model once per class.
        cls.model = tmdl.load_model("", texts={
            "tables/Sales.tmdl": (
                "table Sales\n\n"
                "\tmeasure M = SUM([Amount])\n\n"
                "\tmeasure Margin = SUM([Amount]) * 2\n\n"
                "\tcolumn Amount\n\t\tdataType: double\n\n"
                "\tcolumn K\n\t\tdataType: int64\n"
            ),
            "tables/Other.tmdl": (
                "table Other\n\n"
                "\tcolumn Amount\n\t\tdataType: double\n\n"
                "\tcolumn Margin\n\t\tdataType: double\n\n"
                "\tcolumn K\n\t\tdataType: int64\n"
            ),
            "tables/BobsSales.tmdl": (
                "table 'Bob''s Sales'\n\n"
                "\tmeasure 'Bob Margin' = SUM([Amount])\n\n"
                "\tcolumn Amount\n\t\tdataType: double\n"
            ),
        })
        actual = cls.model.measure("Bob Margin").table
        if actual != "Bob's Sales":
            raise AssertionError(f"Expected Bob's Sales, got {actual!r}")
        cls.measure_m = cls.model.measure("M")

    def q(self, expr):
        return rewrite._qualify(expr, self.measure_m, self.model)

    def test_bare_home_column_gains_qualifier(self):
        self.assertEqual(self.q("SUM([Amount])"), "SUM(Sales[Amount])")

    def test_already_qualified_home_unchanged(self):
        self.assertEqual(self.q("SUM(Sales[Amount])"), "SUM(Sales[Amount])")

    def test_already_qualified_other_unchanged(self):
        self.assertEqual(self.q("SUM(Other[Amount])"), "SUM(Other[Amount])")

    def test_quoted_qualified_with_trivia_unchanged(self):
        self.assertEqual(self.q("SUM('Sales' [Amount])"), "SUM('Sales' [Amount])")

    def test_qualify_is_idempotent(self):
        self.assertEqual(self.q(self.q("SUM([Amount])")), self.q("SUM([Amount])"))
        self.assertEqual(self.q(self.q("SUM(Sales[Amount])")), "SUM(Sales[Amount])")

    def test_uncertain_binding_unchanged(self):
        self.assertEqual(self.q("SUM(Missing[Amount])"), "SUM(Missing[Amount])")

    def test_constructed_table_row_contexts_unchanged(self):
        for expr in (
            'SUMX(ADDCOLUMNS(VALUES(Sales[K]), "X", 1), [Amount])',
            'VAR t = SELECTCOLUMNS(Other, "Amount", Other[K]) RETURN SUMX(t, [Amount])',
            'SUMX(ADDCOLUMNS(VALUES(Other[K]), "Amount", 1), [Amount])',
        ):
            with self.subTest(expr=expr):
                self.assertEqual(self.q(expr), expr)

    def test_qualified_measure_reference_is_stripped(self):
        self.assertEqual(self.q("'Sales'[Margin]"), "[Margin]")

    def test_unquoted_measure_qualifier_is_stripped(self):
        self.assertEqual(self.q("SUMX(Other, Sales[Margin])"), "SUMX(Other, [Margin])")

    def test_unquoted_measure_qualifier_matches_referenced_measure_home(self):
        model = tmdl.load_model("", texts={
            "tables/Sales.tmdl": "table Sales\n\n\tmeasure M = 1\n\n\tmeasure Margin = 2\n",
            "tables/Other.tmdl": "table Other\n\n\tmeasure OtherMargin = 3\n",
        })
        for expr, expected in (
            ("Sales[Margin]", "[Margin]"),
            ("Other[Margin]", "Other[Margin]"),
            ("Other[OtherMargin]", "[OtherMargin]"),
            ("SALES[Margin]", "[Margin]"),
            ("Missing[Margin]", "Missing[Margin]"),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(rewrite._qualify(expr, model.measure("M"), model), expected)

    def test_strip_decodes_escaped_apostrophes(self):
        self.assertEqual(self.q("'Bob''s Sales'[Bob Margin]"), "[Bob Margin]")

    def test_strip_preserves_intervening_comment(self):
        self.assertEqual(self.q("'Sales' /* why */ [Margin]"), " /* why */ [Margin]")

    def test_constructed_name_without_call_still_qualifies(self):
        self.assertEqual(self.q("SUM([Amount]) + ADDCOLUMNS"), "SUM(Sales[Amount]) + ADDCOLUMNS")


class QualifyRunValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mirror_helpers import ParityTemplate
        ParityTemplate.set_up_class(cls)

    @classmethod
    def tearDownClass(cls):
        from mirror_helpers import ParityTemplate
        ParityTemplate.verify()

    def setUp(self):
        from mirror_helpers import ParityTemplate
        self.ws, self.project, self.tmp = ParityTemplate.instantiate(
            self, prefix="pbzqualify-")
        self.root = self.ws.root

    def _model(self):
        return tmdl.load_model(os.path.join(self.project.mirror_model, "definition"))

    def _tree_bytes(self, root):
        found = {}
        for dirpath, dirnames, names in os.walk(root):
            dirnames.sort()
            for name in sorted(names):
                path = os.path.join(dirpath, name)
                with open(path, "rb") as handle:
                    found[os.path.relpath(path, root)] = handle.read()
        return found

    def _insert_measure(self, name, expression, tag):
        path = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        block = f"\tmeasure '{name}' = {expression}\n\t\tlineageTag: {tag}\n\n"
        marker = "\tpartition Sales = m\n"
        self.assertIn(marker, text)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text.replace(marker, block + marker, 1))

    def _closed_desktop(self):
        return patch("pbz.desktop.require_port", side_effect=PbzError("ENGINE_UNAVAILABLE", "closed"))

    def test_failed_candidate_validation_leaves_bytes_untouched(self):
        self._insert_measure("Qual Target", "SUM([Amount])", "10000000-0000-0000-0000-0000000001a1")
        before = self._tree_bytes(self.ws.mirror)
        calls = []

        def fail_candidate(*args):
            calls.append(args)
            return {"status": "FAIL", "errors": 1}

        with self._closed_desktop(), patch.object(
            rewrite, "compile_candidate", side_effect=fail_candidate
        ):
            with self.assertRaises(PbzError) as caught:
                rewrite.run(self.ws, self.project, "qualify", "[Qual Target]")
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:2], (self.ws, self.project))
            self.assertEqual(calls[0][2].name, "Qual Target")
            self.assertEqual(calls[0][3], "SUM(Sales[Amount])")
        self.assertEqual(self._tree_bytes(self.ws.mirror), before)

    def _recording_candidate(self, status, calls):
        def candidate(*args):
            calls.append(args)
            return {"status": status}

        return candidate

    def _assert_candidate_invoked_once(self, calls):
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], (self.ws, self.project))
        self.assertEqual(calls[0][2].name, "Qual Target")
        self.assertEqual(calls[0][3], "SUM(Sales[Amount])")

    def test_passing_candidate_invoked_and_done_compile_disclosed(self):
        # Candidate invocation plus post-write compile disclosure: a PASS
        # candidate is compiled exactly once before the write, and a DONE
        # post-write compile note is reported with its counts.
        self._insert_measure("Qual Target", "SUM([Amount])", "10000000-0000-0000-0000-0000000001a3")
        calls, note_calls = [], []
        counts = {"PASS": 2, "ERROR": 1}

        def done_note(*args):
            note_calls.append(args)
            return {"status": "DONE", "counts": counts}

        with self._closed_desktop(), patch.object(
            rewrite, "compile_candidate",
            side_effect=self._recording_candidate("PASS", calls)
        ), patch.object(rewrite, "compile_note", side_effect=done_note, create=True):
            out = rewrite.run(self.ws, self.project, "qualify", "[Qual Target]")
        self._assert_candidate_invoked_once(calls)
        self.assertEqual(len(note_calls), 1)
        self.assertEqual(note_calls[0][:2], (self.ws, self.project))
        self.assertEqual(out["result"], "CHANGED")
        self.assertEqual(out["compile"], "DONE")
        self.assertEqual(out["compile_counts"], counts)
        self.assertEqual(self._model().measure("Qual Target").expression.strip(), "SUM(Sales[Amount])")

    def test_not_run_candidate_invoked_and_not_compiled_disclosed(self):
        # Candidate invocation plus post-write compile disclosure: a NOT_RUN
        # candidate verdict is still obtained exactly once, the write proceeds,
        # and unavailable compilation is disclosed as NOT_COMPILED.
        self._insert_measure("Qual Target", "SUM([Amount])", "10000000-0000-0000-0000-0000000001a2")
        calls = []
        with self._closed_desktop(), patch.object(
            rewrite, "compile_candidate",
            side_effect=self._recording_candidate("NOT_RUN", calls)
        ):
            out = rewrite.run(self.ws, self.project, "qualify", "[Qual Target]")
        self._assert_candidate_invoked_once(calls)
        self.assertEqual(out["result"], "CHANGED")
        self.assertEqual(out["compile"], "NOT_COMPILED")
        self.assertNotIn("compile_counts", out)
        self.assertEqual(self._model().measure("Qual Target").expression.strip(), "SUM(Sales[Amount])")


class CompileCandidatePatchProbeTests(unittest.TestCase):
    """T47-3 probe: compile_candidate patches must not use create=True."""

    def test_compile_candidate_patches_do_not_create(self):
        import ast

        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        calls = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr == "object"):
                continue
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) \
                    and node.args[1].value == "compile_candidate":
                calls.append(node)
        self.assertEqual(len(calls), 3, "expected three compile_candidate patches")
        for call in calls:
            keywords = {kw.arg: kw.value for kw in call.keywords}
            self.assertNotIn("create", keywords,
                             "compile_candidate patch uses create=True")
        self.assertTrue(hasattr(rewrite, "compile_candidate"))


class QualifyPrivateRootProbeTests(unittest.TestCase):
    # T47-1 checks the private root binding and fixture cleanup.
    def test_private_root_and_cleanup(self):
        sentinel = os.path.abspath("pbz-t47-1-sentinel")
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": sentinel}):
            case = QualifyRunValidationTests()
            template_dir = None
            try:
                QualifyRunValidationTests.setUpClass()
                from mirror_helpers import ParityTemplate
                template_dir = ParityTemplate._tmp.name
                try:
                    case.setUp()
                    with self.subTest(clause="private root during setup"):
                        self.assertEqual(os.environ["PBZ_PRIVATE_ROOT"], case.ws.private)
                finally:
                    case.doCleanups()
                with self.subTest(clause="restore sentinel"):
                    self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), sentinel)
                with self.subTest(clause="remove temporary directory"):
                    self.assertFalse(os.path.exists(case.tmp.name))
            finally:
                try:
                    QualifyRunValidationTests.tearDownClass()
                finally:
                    QualifyRunValidationTests.doClassCleanups()
            with self.subTest(clause="remove template directory"):
                self.assertFalse(os.path.exists(template_dir))



class QualifyFixtureProbeTests(unittest.TestCase):
    """T47-14 probe: unit model loaded once; run fixture built once, copied per test."""

    def test_unit_model_loaded_once_for_class(self):
        import io
        original = tmdl.load_model
        calls = {"n": 0}

        def counting(*args, **kw):
            calls["n"] += 1
            return original(*args, **kw)

        suite = unittest.TestLoader().loadTestsFromTestCase(QualifyUnitTests)
        with patch.object(tmdl, "load_model", counting):
            result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertTrue(result.wasSuccessful())
        # One setUpClass load plus one explicit in-test load that also
        # existed at base (13 setUp loads plus that explicit load).
        self.assertEqual(calls["n"], 2, "QualifyUnitTests load_model calls")
        self.assertEqual(QualifyUnitTests.model.measure("M").expression.strip(),
                         "SUM([Amount])", "shared model mutated by unit tests")

    def test_run_fixture_built_once_copied_per_test(self):
        from mirror_helpers import ParityTemplate
        ParityTemplate.reset()
        counts = {"build": 0, "pull": 0}
        orig_build, orig_pull = test_parity.build, mirror.pull

        def build(*args, **kw):
            counts["build"] += 1
            return orig_build(*args, **kw)

        def pull(*args, **kw):
            counts["pull"] += 1
            return orig_pull(*args, **kw)

        try:
            with patch.object(test_parity, "build", build), \
                    patch.object(mirror, "pull", pull):
                QualifyRunValidationTests.setUpClass()
                try:
                    for _ in range(3):
                        case = QualifyRunValidationTests()
                        try:
                            case.setUp()
                        finally:
                            case.doCleanups()
                finally:
                    try:
                        QualifyRunValidationTests.tearDownClass()
                    finally:
                        QualifyRunValidationTests.doClassCleanups()
        finally:
            ParityTemplate.reset()
        self.assertEqual(counts, {"build": 1, "pull": 1})

    def test_template_reset_verifies_before_deletion(self):
        from mirror_helpers import ParityTemplate
        ParityTemplate.reset()
        template = ParityTemplate.ensure()
        marker = os.path.join(template, "mutation-marker.txt")
        with open(marker, "w", encoding="utf-8") as handle:
            handle.write("mutated")
        with self.assertRaises(AssertionError):
            ParityTemplate.reset()
        self.assertFalse(os.path.exists(template),
                         "reset must delete the template even when verification fails")



if __name__ == "__main__":
    unittest.main()
