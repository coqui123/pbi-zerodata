"""Date-table scaffolds validate every relationship, then commit once.

Run: python tests/test_scaffold_atomic.py
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, scaffold  # noqa: E402
from pbz.common import PbzError  # noqa: E402

DATABASE = "database\n\tcompatibilityLevel: 1400\n"


def _table(name: str, columns: list[tuple[str, str]]) -> str:
    cols = "".join(
        f"\tcolumn {col}\n\t\tdataType: {dtype}\n\t\tsourceColumn: {col}\n" for col, dtype in columns)
    return f"table {name}\n{cols}\tpartition {name} = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n"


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


class ScaffoldAtomicTests(unittest.TestCase):
    def _project(self, *, model=True, tables=("Sales", "Orders")):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        refs = "".join(f"ref table {name}\n" for name in tables)
        if model:
            _write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\n" + refs)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        for name in tables:
            cols = [("When", "dateTime")]
            if name == "Sales":
                cols.append(("Ship", "dateTime"))
            _write(os.path.join(mdef, "tables", f"{name}.tmdl"), _table(name, cols))
        return ws, project

    def test_measure_table_model_write_failure_leaves_no_table_file(self):
        # PKG-T1-02 (A-scaffold-1): _write_table must commit the table file and the
        # model.tmdl reference as one edit. The fault seam is pbz.common.replace_bytes,
        # the funnel of both the per-file write_text loop (base) and commit_bytes (fixed):
        # the table-file write passes through, the model.tmdl write is attempted and fails.
        ws, project = self._project()
        before = _bytes(ws.mirror)
        seen = []
        real_replace = common.replace_bytes

        def flaky_replace(path, data, *, root=None):
            seen.append(os.path.basename(path))
            if os.path.basename(path) == "model.tmdl":
                raise OSError("injected model.tmdl write failure")
            return real_replace(path, data, root=root)

        with patch.object(common, "replace_bytes", side_effect=flaky_replace):
            # Base: the raw OSError propagates from the per-file write loop.
            # Fixed: commit_bytes restores its snapshot and wraps the write
            # failure as PbzError FAILED (chained from the OSError).
            with self.assertRaises((OSError, PbzError)) as caught:
                scaffold.measure_table(ws, project, "Ghost")
            if isinstance(caught.exception, PbzError):
                self.assertEqual(caught.exception.code, "FAILED")
        self.assertIn("Ghost.tmdl", seen, "the table-file write never happened")
        self.assertIn("model.tmdl", seen, "the model.tmdl write was never attempted")
        self.assertEqual(_bytes(ws.mirror), before,
                         "a failed model.tmdl write left the new table file (or other bytes) behind")

    def test_second_relate_invalid_writes_nothing(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        with patch("pbz.common.write_text", wraps=common.write_text) as wt, \
             patch("pbz.common.replace_bytes", wraps=common.replace_bytes) as rb:
            with self.assertRaises(PbzError) as caught:
                scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]", "'Missing'[When]"])
        self.assertIn(caught.exception.code, {"NOT_FOUND", "BAD_REQUEST"})
        self.assertEqual(wt.call_count, 0)
        self.assertEqual(rb.call_count, 0)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_duplicate_endpoint_refused(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]", "'Sales'[When]"])
        self.assertEqual(caught.exception.code, "DUPLICATE")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_second_active_path_refused(self):
        ws, project = self._project(tables=("Sales",))
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]", "'Sales'[Ship]"])
        self.assertEqual(caught.exception.code, "AMBIGUOUS_PATH")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_two_facts_one_relationships_file(self):
        # T17-3: exactly two relationships with the requested endpoint pairs
        # and distinct ids, plus the Calendar table and its model ref once.
        ws, project = self._project()
        out = scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]", "'Orders'[When]"])
        self.assertTrue(any(f.endswith("relationships.tmdl") for f in out["files"]))
        mdef = os.path.join(project.mirror_model, "definition")
        text = Path(os.path.join(mdef, "relationships.tmdl")).read_text(encoding="utf-8")
        blocks = re.findall(r"^relationship (\S+)\n\tfromColumn: (\S+)\n\ttoColumn: (\S+)$",
                            text, flags=re.MULTILINE)
        self.assertEqual(text.count("relationship "), 2)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(len({rel_id for rel_id, _from, _to in blocks}), 2)
        self.assertEqual({(frm, to) for _rel_id, frm, to in blocks},
                         {("Sales.When", "Calendar.Date"), ("Orders.When", "Calendar.Date")})
        self.assertEqual(out["relationships"],
                         ["Sales[When] -> Calendar[Date]", "Orders[When] -> Calendar[Date]"])
        calendar = Path(os.path.join(mdef, "tables", "Calendar.tmdl")).read_text(encoding="utf-8")
        self.assertEqual(calendar.count("table Calendar\n"), 1)
        self.assertIn("\tcolumn Date\n", calendar)
        model = Path(os.path.join(mdef, "model.tmdl")).read_text(encoding="utf-8")
        self.assertEqual(model.count("ref table Calendar\n"), 1)

    def test_missing_model_refused(self):
        ws, project = self._project(model=False)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            scaffold.date_table(ws, project, "Calendar", 2020, 2020)
        self.assertEqual(caught.exception.code, "NO_MIRROR")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_mid_write_rolls_back(self):
        ws, project = self._project(tables=("Sales",))
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}
        attempted, completed, failed = [], [], []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            attempted.append(path)
            if calls["n"] >= 2:
                failed.append(path)
                raise OSError("disk")
            result = real(path, text, bom, root=root)
            completed.append(path)
            return result

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]"])
        self.assertEqual(caught.exception.code, "FAILED")
        # The fault fired at the second write, after the first write completed.
        self.assertGreaterEqual(calls["n"], 2, attempted)
        self.assertTrue(failed, "the injected write fault never fired")
        self.assertEqual(failed[0], attempted[1])
        self.assertEqual(completed, attempted[:1])
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    # PKG-T4-01 GREEN T17-5
    def test_scaffold_replace_failure_rolls_back(self):
        ws, project = self._project(tables=("Sales",))
        before = _bytes(ws.mirror)
        calendar = Path(project.mirror_model, "definition", "tables", "Calendar.tmdl")
        real_replace = os.replace
        fired = []

        def fail_model(src, dst):
            if str(src).endswith(".pbz-tmp") and Path(dst).name == "model.tmdl" and not fired:
                self.assertIn("table Calendar", calendar.read_text(encoding="utf-8"))
                fired.append(dst)
                raise OSError("model replace")
            return real_replace(src, dst)

        with patch.object(os, "replace", fail_model):
            with self.assertRaises(PbzError) as caught:
                scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]"])
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(fired), 1)
        self.assertFalse(calendar.exists())
        self.assertEqual(_bytes(ws.mirror), before)

    def test_scaffold_late_failure_preserves_existing_relationships(self):
        ws, project = self._project()
        definition = Path(project.mirror_model, "definition")
        relationships = definition / "relationships.tmdl"
        _write(relationships, "relationship Sentinel\n\tfromColumn: Sales.Ship\n\ttoColumn: Orders.When\n")
        sentinel = relationships.read_bytes()
        before = _bytes(ws.mirror)
        real = common.write_text
        fired = []

        def fail_relationships(path, content, *args, **kwargs):
            if Path(path) == relationships:
                self.assertIn("relationship Sentinel", content)
                self.assertIn("fromColumn: Sales.When", content)
                self.assertIn("toColumn: Calendar.Date", content)
                self.assertIn("ref table Calendar", (definition / "model.tmdl").read_text(encoding="utf-8"))
                self.assertTrue((definition / "tables" / "Calendar.tmdl").is_file())
                fired.append(path)
                raise OSError("relationships write")
            return real(path, content, *args, **kwargs)

        with patch.object(common, "write_text", fail_relationships):
            with self.assertRaises(PbzError) as caught:
                scaffold.date_table(ws, project, "Calendar", 2020, 2020, ["'Sales'[When]"])
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(fired), 1)
        self.assertEqual(relationships.read_bytes(), sentinel)
        self.assertEqual(_bytes(ws.mirror), before)


if __name__ == "__main__":
    unittest.main()
