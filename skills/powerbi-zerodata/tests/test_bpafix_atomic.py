"""bpa --fix plans, then one commit. Dry-run uses that plan. Run: python tests/test_bpafix_atomic.py
"""
from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import pbz.fix as fix_mod  # noqa: E402
import test_parity  # noqa: E402
from pbz import common, fix, mirror  # noqa: E402


ROLLBACK_REGISTRY = []


class _WriteFault:
    """Stands in for common.write_text and forwards *args/**kwargs to the real one.

    Fails once at call `at`; with persistent=True every later call fails too.
    Records every attempted path.
    """

    def __init__(self, *, at, persistent=False, record=None):
        self.real = common.write_text
        self.at, self.persistent, self.record = at, persistent, record
        self.paths, self.done, self.failed = [], [], []

    def __call__(self, *args, **kwargs):
        path = args[0] if args else kwargs["path"]
        self.paths.append(path)
        n = len(self.paths)
        if (n == self.at and not self.failed) or (self.persistent and self.failed):
            self.failed.append(path)
            if self.record:
                operation, prestate = self.record
                ROLLBACK_REGISTRY.append((operation, n, prestate, "persistent" if self.persistent else "fail-once"))
            raise OSError("disk")
        result = self.real(*args, **kwargs)
        self.done.append(path)
        return result


def file_map(root):
    out = {}
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


class BpaFixAtomicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        template_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(template_dir.cleanup)
        cls._template = template_dir.name
        root = os.path.join(cls._template, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(cls._template, "private")
        os.makedirs(ws.private)
        project = ws.project()
        mirror.pull(ws, project)
        # Sales[Amount] is the only visible summed column. A second table makes the commit two writes.
        customer = os.path.join(project.mirror_model, "definition", "tables", "Customer.tmdl")
        with open(customer, encoding="utf-8") as f:
            text = f.read()
        old = "\t\tisHidden\n\t\tlineageTag: 20000000-0000-0000-0000-000000000005\n\t\tsummarizeBy: none"
        if old not in text:
            raise AssertionError(f"{old!r} not found in {text!r}")
        with open(customer, "w", encoding="utf-8", newline="") as f:
            f.write(text.replace(old, "\t\tlineageTag: 20000000-0000-0000-0000-000000000005\n\t\tsummarizeBy: sum", 1))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        fixture = os.path.join(self.tmp.name, "fixture")
        shutil.copytree(self._template, fixture)
        self.ws = common.Workspace(os.path.join(fixture, "ws"))
        self.ws.private = os.path.join(fixture, "private")
        self.project = self.ws.project()
        self.rule = "NUMERIC_COLUMN_SUMMARIZE_BY"

    def _assert_fired(self, fault):
        """The fault fired at write `fault.at` on a planned table file, earlier writes completed first."""
        at = fault.at
        self.assertTrue(fault.failed, "the injected write fault never fired")
        if not fault.persistent:
            self.assertEqual(len(fault.failed), 1, fault.paths)
        self.assertGreaterEqual(len(fault.paths), at)
        self.assertEqual(fault.failed[0], fault.paths[at - 1], fault.paths)
        self.assertEqual(fault.done[:at - 1], fault.paths[:at - 1], "an earlier write did not complete")
        self.assertIn(fault.failed[0], self._planned())

    def test_dry_run_leaves_everything_unchanged(self):
        before = file_map(self.project.mirror_model)
        with patch("pbz.fix.commit_bytes") as commit:
            dry = fix.run(self.ws, self.project, [self.rule], dry_run=True)
        commit.assert_not_called()
        self.assertEqual(dry["result"], "DRY_RUN")
        self.assertEqual(set(dry["files"]),
                         {os.path.relpath(path, self.ws.mirror).replace("\\", "/")
                          for path in self._planned()})
        self.assertEqual(file_map(self.project.mirror_model), before)

    def _second_write_failure(self, persistent):
        before = file_map(self.project.mirror_model)
        fault = _WriteFault(at=2, persistent=persistent, record=("fix", "two-editable-tables"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(common.PbzError) as caught:
                fix.run(self.ws, self.project, [self.rule])
        self.assertEqual(caught.exception.code, "FAILED")
        self._assert_fired(fault)
        self.assertNotEqual(fault.paths[0], fault.paths[1], "both table files must be written")
        self.assertEqual(file_map(self.project.mirror_model), before)
        for dirpath, _dirs, names in os.walk(self.ws.root):
            for name in names:
                self.assertFalse(name.endswith(".pbz-tmp"))

    def test_second_write_failure_rolls_back(self):
        self._second_write_failure(persistent=False)

    def test_second_write_persistent_failure_rolls_back(self):
        self._second_write_failure(persistent=True)

    def test_fix_commit_matches_dry_run(self):
        from pbz import tmdl

        before = file_map(self.ws.mirror)
        dry = fix.run(self.ws, self.project, [self.rule], dry_run=True)
        self.assertEqual(dry["result"], "DRY_RUN")
        self.assertEqual(file_map(self.ws.mirror), before)
        with patch.object(fix, "commit_bytes", wraps=common.commit_bytes) as commit:
            result = fix.run(self.ws, self.project, [self.rule])
        commit.assert_called_once()
        self.assertEqual(result["result"], "FIXED")
        after = file_map(self.ws.mirror)
        changed = {rel for rel in before.keys() | after.keys() if before.get(rel) != after.get(rel)}
        expected = {os.path.relpath(path, self.ws.mirror).replace("\\", "/") for path in self._planned()}
        self.assertEqual(set(dry["files"]), expected)
        self.assertEqual(set(result["files"]), changed)
        self.assertEqual(changed, expected)
        model = tmdl.load_model(os.path.join(self.project.mirror_model, "definition"))
        for table, column in (("Sales", "Amount"), ("Customer", "SortOrder")):
            with self.subTest(table=table, column=column):
                self.assertEqual(model.table(table).columns[column].node.prop("summarizeBy"), "none")

    def test_fix_retries_after_rollback(self):
        plan = fix.run(self.ws, self.project, [self.rule], dry_run=True)
        self.assertEqual(plan["result"], "DRY_RUN")
        self._second_write_failure(persistent=False)
        self.assertEqual(fix.run(self.ws, self.project, [self.rule], dry_run=True), plan)
        result = fix.run(self.ws, self.project, [self.rule])
        self.assertEqual(result["result"], "FIXED")
        self.assertEqual(result["files"], plan["files"])
        self.assertEqual(fix.run(self.ws, self.project, [self.rule], dry_run=True)["files"], [])

    def test_unreadable_target_refuses_before_write(self):
        before = file_map(self.project.mirror_model)
        def wrapped(path):
            raise UnicodeError("secret-bytes")

        for dry_run in (True, False):
            with patch("pbz.fix.read_definition_text", wrapped), patch("pbz.fix.commit_bytes") as commit:
                with self.subTest(dry_run=dry_run):
                    with self.assertRaises(common.PbzError) as caught:
                        fix.run(self.ws, self.project, [self.rule], dry_run=dry_run)
                    self.assertEqual(caught.exception.code, "REFUSED")
                    self.assertNotIn("secret-bytes", str(caught.exception))
                    self.assertNotIn("secret-bytes", caught.exception.detail)
                    self.assertEqual(file_map(self.project.mirror_model), before)
            # The witness invokes this method directly and needs the spy assertion to raise.
            commit.assert_not_called()

    def test_first_write_rolls_back(self):
        before = file_map(self.project.mirror_model)
        # Every write fails, starting with the first.
        fault = _WriteFault(at=1, persistent=True, record=("fix", "two-editable-tables"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(common.PbzError) as caught:
                fix.run(self.ws, self.project, [self.rule])
        self.assertEqual(caught.exception.code, "FAILED")
        self._assert_fired(fault)
        self.assertEqual(file_map(self.project.mirror_model), before)

    def _planned(self):
        tables = os.path.join(self.project.mirror_model, "definition", "tables")
        return {os.path.join(tables, name + ".tmdl") for name in ("Customer", "Sales")}

    def test_edit_before_reread_refuses_whole_fix(self):
        real = fix.read_definition_text
        seen = []
        after = {}

        def edit_then_read(path):
            if not seen:
                seen.append(path)
                with open(path, "ab") as handle:
                    handle.write(b"\n\tmeasure 'Edited Elsewhere' = 1\n")
                after.update(file_map(self.project.mirror_model))
            return real(path)

        with patch("pbz.fix.read_definition_text", edit_then_read):
            with self.assertRaises(common.PbzError) as caught:
                fix.run(self.ws, self.project, [self.rule])
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(len(seen), 1)
        self.assertIn(seen[0], self._planned())
        self.assertEqual(file_map(self.project.mirror_model), after)

    def test_external_edit_at_commit_refuses_whole_fix(self):
        original = file_map(self.project.mirror_model)
        for index in (0, -1):  # the first and the last planned file must both be bound
            with self.subTest(mutated=index):
                for rel, data in original.items():
                    with open(os.path.join(self.project.mirror_model, *rel.split("/")), "wb") as handle:
                        handle.write(data)
                before = dict(original)
                real = fix.commit_bytes
                planned = []

                def edit_then_commit(ops, *args, **kwargs):
                    planned.append({op[1] for op in ops})
                    with open(ops[index][1], "ab") as handle:
                        handle.write(b"// external save\n")
                    before.update(file_map(self.project.mirror_model))
                    return real(ops, *args, **kwargs)

                with patch("pbz.fix.commit_bytes", edit_then_commit):
                    with self.assertRaises(common.PbzError) as caught:
                        fix.run(self.ws, self.project, [self.rule])
                self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
                self.assertEqual(planned, [self._planned()])
                self.assertEqual(file_map(self.project.mirror_model), before)


    def test_dry_run_commit_is_detectable(self):
        real = fix.run

        def commits_during_dry_run(ws, project, rules, dry_run=False):
            out = real(ws, project, rules, dry_run=dry_run)
            if dry_run:
                planned = []
                for rel in out["files"]:
                    path = os.path.join(ws.mirror, *rel.split("/"))
                    with open(path, "rb") as f:
                        planned.append(("write_bytes", path, f.read()))
                fix_mod.commit_bytes(planned)
            return out

        case = BpaFixAtomicTests("test_dry_run_leaves_everything_unchanged")
        self.addCleanup(case.doCleanups)
        with patch("pbz.fix.run", commits_during_dry_run):
            case.setUp()
            try:
                with self.assertRaises(AssertionError):
                    case.test_dry_run_leaves_everything_unchanged()
            finally:
                case.tearDown()

    def test_refusal_detail_leak_is_detectable(self):
        def leaks_only_in_detail(ws, project, rules, dry_run=False):
            err = common.PbzError("REFUSED", "unreadable")
            err.detail = "secret-bytes"
            raise err

        case = BpaFixAtomicTests("test_unreadable_target_refuses_before_write")
        self.addCleanup(case.doCleanups)
        with patch("pbz.fix.run", leaks_only_in_detail):
            case.setUp()
            try:
                with self.assertRaises(AssertionError):
                    case.test_unreadable_target_refuses_before_write()
            finally:
                case.tearDown()

    def test_refusal_commit_is_detectable(self):
        def commits_before_refusal(ws, project, rules, dry_run=False):
            path = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
            with open(path, "rb") as f:
                current = f.read()
            fix_mod.commit_bytes([("write_bytes", path, current)])
            raise common.PbzError("REFUSED", "unreadable")

        case = BpaFixAtomicTests("test_unreadable_target_refuses_before_write")
        self.addCleanup(case.doCleanups)
        with patch("pbz.fix.run", commits_before_refusal):
            case.setUp()
            try:
                with self.assertRaises(AssertionError):
                    case.test_unreadable_target_refuses_before_write()
            finally:
                case.tearDown()


class ZRollbackCensus(unittest.TestCase):
    def test_rollback_census(self):
        ROLLBACK_REGISTRY.clear()
        suite = unittest.TestLoader().loadTestsFromTestCase(BpaFixAtomicTests)
        unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        required = {("fix", 1), ("fix", 2)}
        covered = {(operation, position) for operation, position, _, _ in ROLLBACK_REGISTRY}
        self.assertEqual(sorted(required - covered), [], "missing BPA fix rollback positions")


class T310T1810WitnessTests(unittest.TestCase):
    def test_atomic_tests_copy_a_class_template(self):
        import ast
        from pathlib import Path

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        atomic_tests = [node for node in tree.body
                        if isinstance(node, ast.ClassDef) and node.name == "BpaFixAtomicTests"]
        self.assertEqual(len(atomic_tests), 1)
        self.assertIn("setUpClass", {node.name for node in atomic_tests[0].body
                                   if isinstance(node, ast.FunctionDef)})
        self.assertTrue(any(
            isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] == "copytree"
            and any(ast.unparse(arg).split(".")[-1] == "_template" for arg in node.args)
            for node in ast.walk(atomic_tests[0])
        ), "Expected copytree to use _template")


if __name__ == "__main__":
    unittest.main()
