"""Optional writers: refresh policy and DAX format apply commit once.

Run: python tests/test_writers_atomic.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, daxfmt, refreshpolicy  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _second_write_fault():
    """common.write_text that fails from the second call on, recording what each call did."""
    real = common.write_text
    calls = {"n": 0, "attempted": [], "completed": [], "failed": []}

    def boom(path, text, bom=b"", *, root=None, **_kw):
        calls["n"] += 1
        calls["attempted"].append(path)
        if calls["n"] >= 2:
            calls["failed"].append(path)
            raise OSError("disk")
        result = real(path, text, bom, root=root)
        calls["completed"].append(path)
        return result

    return boom, calls


class WritersAtomicTests(unittest.TestCase):
    def _assert_fired_after_first(self, calls):
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual(calls["completed"], calls["attempted"][:1], "the first write did not complete first")

    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"),
               "model Model\n\tculture: en-US\n\nref table Sales\nref table Other\n")
        _write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1400\n")
        for name in ("Sales", "Other"):
            _write(os.path.join(mdef, "tables", f"{name}.tmdl"),
                   f"table {name}\n\tmeasure Keep = 1+2\n"
                   f"\tpartition {name} = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        return ws, project

    def test_format_apply_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        boom, calls = _second_write_fault()

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                daxfmt.run(ws, project, apply=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self._assert_fired_after_first(calls)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_format_apply_writes_both(self):
        # T17-3: exact formatted count, partition block preserved verbatim,
        # and the changed-file set is exactly the two table files.
        ws, project = self._project()
        before = _bytes(ws.mirror)
        out = daxfmt.run(ws, project, apply=True)
        self.assertEqual(out["formatted"], 2)
        for name in ("Sales", "Other"):
            text = Path(os.path.join(project.mirror_model, "definition", "tables", f"{name}.tmdl")).read_text(encoding="utf-8")
            self.assertEqual(text, f"table {name}\n\tmeasure Keep = 1 + 2\n"
                                   f"\tpartition {name} = m\n\t\tmode: import\n"
                                   "\t\tsource = let x = 1 in x\n")
        after = _bytes(ws.mirror)
        changed = {k.replace(os.sep, "/") for k in set(before) | set(after)
                   if before.get(k) != after.get(k)}
        self.assertEqual(changed, {"Mini.SemanticModel/definition/tables/Other.tmdl",
                                   "Mini.SemanticModel/definition/tables/Sales.tmdl"})

    def _refresh_project(self):
        ws, project = self._project()
        mdef = os.path.join(project.mirror_model, "definition")
        expr = os.path.join(mdef, "expressions.tmdl")
        _write(expr, "expression Kept = 1\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n"
               "\tcolumn When\n\t\tdataType: dateTime\n\t\tsourceColumn: When\n"
               "\tpartition Sales = m\n\t\tmode: import\n"
               "\t\tsource = let x = 1 in x\n")
        return ws, project, mdef, expr

    def test_refresh_policy_rolls_back_expressions(self):
        ws, project, mdef, expr = self._refresh_project()
        before = _bytes(ws.mirror)
        boom, calls = _second_write_fault()

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                refreshpolicy.set_policy(ws, project, "Sales", "When", 1, "year", 1, "month")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self._assert_fired_after_first(calls)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(Path(expr).read_text(encoding="utf-8"), "expression Kept = 1\n")
        self.assertNotIn("refreshPolicy", Path(os.path.join(mdef, "tables", "Sales.tmdl")).read_text(encoding="utf-8"))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_refresh_policy_writes_both(self):
        ws, project, mdef, expr = self._refresh_project()
        before = _bytes(ws.mirror)
        out = refreshpolicy.set_policy(ws, project, "Sales", "When", 1, "year", 1, "month")
        self.assertEqual(out["status"], "CONFIGURED_NOT_REFRESH_VERIFIED")
        self.assertEqual(out["parameters_created"], ["RangeStart", "RangeEnd"])
        self.assertEqual(out["filter_step"], "ADDED")
        self.assertEqual(out["store"], "1 year(s)")
        self.assertEqual(out["refresh"], "1 month(s)")
        sales = Path(os.path.join(mdef, "tables", "Sales.tmdl")).read_text(encoding="utf-8")
        self.assertIn("refreshPolicy", sales)
        self.assertIn("[When] >= RangeStart and [When] < RangeEnd", sales)
        expressions = Path(expr).read_text(encoding="utf-8")
        self.assertIn("expression Kept = 1", expressions)
        self.assertIn("expression RangeStart =", expressions)
        self.assertIn("expression RangeEnd =", expressions)
        after = _bytes(ws.mirror)
        changed = {os.path.basename(k) for k in set(before) | set(after)
                   if before.get(k) != after.get(k)}
        self.assertEqual(changed, {"Sales.tmdl", "expressions.tmdl"})
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])


if __name__ == "__main__":
    unittest.main()
