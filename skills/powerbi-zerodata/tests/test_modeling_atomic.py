"""Format expressions and function renames commit once, after validation.

Run: python tests/test_modeling_atomic.py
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
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz import common, modeling, rename  # noqa: E402
from pbz.common import PbzError  # noqa: E402
from test_revert_atomic import _audit_transaction_artifacts  # noqa: E402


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


class ModelingAtomicTests(unittest.TestCase):
    def test_blank_params_is_token_aware(self):
        body = ('rate + "rate" + [rate] + \'rate\'[Amt] + RATE '
                '/* rate */ // rate\n+ rate2 + x.rate')
        self.assertEqual(
            modeling._blank_params("(rate : numeric)", body),
            'BLANK() + "rate" + [rate] + \'rate\'[Amt] + BLANK() '
            '/* rate */ // rate\n+ rate2 + x.rate')
        self.assertEqual(modeling._blank_params("(a, b)", "a + b + [a]"),
                         "BLANK() + BLANK() + [a]")
        self.assertEqual(modeling._blank_params("()", '"x"'), '"x"')
        self.assertEqual(modeling._blank_params("(year)", "YEAR(d) + year + Year"),
                         "YEAR(d) + BLANK() + BLANK()")
        self.assertEqual(modeling._blank_params("(year)", "YEAR (d) + year"),
                         "YEAR (d) + BLANK()")
        self.assertEqual(modeling._blank_params("(year)", "YEAR /* note */ (d) + year"),
                         "YEAR /* note */ (d) + BLANK()")
        self.assertEqual(modeling._blank_params("(year)", "YEAR // note\n(d) + year"),
                         "YEAR // note\n(d) + BLANK()")
        self.assertEqual(modeling._blank_params("(year)", "YEAR -- note\n(d) + year"),
                         "YEAR -- note\n(d) + BLANK()")

    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        _write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1400\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure Keep = AddOne(1)\n\tmeasure Other = 1\n"
               "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        _write(os.path.join(mdef, "functions.tmdl"),
               "function AddOne = (x : int64) => x + 1\n\tlineageTag: t1\n")
        return ws, project, mdef

    def test_modeling_commit_boundary(self):
        cases = (
            (modeling.format_expression, ("[Keep]", '"0"'), ("[Keep]", "[Missing]"), {"upgrade": True}, "UNKNOWN_REF", 2),
            (modeling.function_add, ("AddTwo", "(x : int64)", "x + 2"),
             ("AddOne", "(x : int64)", "x + 2"), {"upgrade": True}, "NAME_TAKEN", 2),
            (modeling.function_rename, ("AddOne", "AddTwo"), ("AddOne", "Keep"), {}, "BAD_REQUEST", 2),
            (modeling.function_import, (), (), {}, "NAME_TAKEN", 1),
        )
        for operation, args, refused, kwargs, code, writes in cases:
            with self.subTest(operation=operation.__name__):
                ws, project, mdef = self._project()
                if operation is modeling.function_import:
                    _write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1702\n")
                    source = os.path.join(ws.root, "import.tmdl")
                    duplicate = os.path.join(ws.root, "duplicate.tmdl")
                    _write(source, "function AddTwo = (x : int64) => x + 2\n"
                                   "function AddThree = (x : int64) => x + 3\n")
                    _write(duplicate, "function AddOne = (x : int64) => x + 1\n")
                    args, refused = (source,), (duplicate,)
                before = _bytes(ws.mirror)
                with patch.object(modeling, "commit_bytes", wraps=modeling.commit_bytes) as commit:
                    with self.assertRaises(PbzError) as caught:
                        operation(ws, project, *refused, **kwargs)
                    self.assertEqual(caught.exception.code, code)
                    commit.assert_not_called()
                    self.assertEqual(_bytes(ws.mirror), before)
                    with patch.object(modeling, "_compile_functions", return_value="NOT_RUN"):
                        out = operation(ws, project, *args, **kwargs)
                    self.assertEqual(commit.call_count, 1)
                    self.assertEqual(len(commit.call_args.args[0]), writes)
                    if operation is modeling.function_import:
                        self.assertEqual(out["functions"], ["AddTwo", "AddThree"])
                        imported = Path(mdef, "functions.tmdl").read_text(encoding="utf-8")
                        self.assertIn("function AddTwo", imported)
                        self.assertIn("function AddThree", imported)

    def _recording_fault(self):
        real = common.write_text
        calls = {"attempted": [], "completed": [], "failed": []}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["attempted"].append(path)
            if len(calls["attempted"]) >= 2:
                calls["failed"].append(path)
                raise OSError("disk")
            result = real(path, text, bom, root=root)
            with open(path, "rb") as f:
                calls["completed"].append((path, f.read()))
            return result

        return boom, calls

    def _assert_causal(self, calls, before, mirror, eligible):
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual([path for path, _data in calls["completed"]],
                         calls["attempted"][:1],
                         "the first write did not complete first")
        completed_path, completed_bytes = calls["completed"][0]
        completed_rel = os.path.relpath(completed_path, mirror)
        self.assertIn(completed_rel, eligible,
                      "completed write is not an eligible final destination")
        self.assertNotEqual(completed_bytes, before.get(completed_rel),
                            "completed destination content did not change")

    def test_table_refs_preserve_line_endings(self):
        for ending in (b"\n", b"\r\n"):
            for old in ("Sales", "Old Table"):
                with self.subTest(ending=ending, old=old):
                    ws, project, mdef = self._project()
                    quoted = "'Old Table'" if " " in old else old
                    raw = ending.join([b"model Model", b"", ("ref table " + quoted).encode(), b""])
                    Path(mdef, "model.tmdl").write_bytes(raw)
                    Path(mdef, "tables", "Sales.tmdl").write_bytes(
                        ending.join([("table " + quoted).encode(), b"\tcolumn Amount", b"\t\tdataType: int64", ("\tmeasure Count = COUNTROWS(" + quoted + ")").encode(), b""]))
                    table_raw = Path(mdef, "tables", "Sales.tmdl").read_bytes()
                    rename.rename(ws, project, "table", old, "New Table")
                    target = "New Table.tmdl" if old == "Sales" else "Sales.tmdl"
                    self.assertEqual(Path(mdef, "tables", target).read_bytes(),
                                     table_raw.replace(quoted.encode(), b"'New Table'"))
                    self.assertEqual(Path(mdef, "model.tmdl").read_bytes(),
                                     raw.replace(quoted.encode(), b"'New Table'"))

    def test_case_only_table_rename(self):
        ws, project, mdef = self._column_project()
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, "table", "Sales", "SALES")
        self.assertEqual(caught.exception.code, "UNSUPPORTED")
        self.assertEqual(_bytes(ws.mirror), before)

    def _column_project(self):
        ws, project, mdef = self._project()
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n"
               "\tmeasure Keep = SUM(Sales[Amount])\n")
        _write(os.path.join(mdef, "tables", "Other.tmdl"),
               "table Other\n\tcolumn Amount\n\t\tdataType: int64\n"
               "\tmeasure Elsewhere = SUM(Other[Amount])\n"
               "\tcolumn Alternate\n\t\talternateOf\n\t\t\tbaseColumn: Sales.Amount\n")
        _write(os.path.join(mdef, "roles", "Reader.tmdl"),
               "role Reader\n\ttablePermission Sales\n\t\tcolumnPermission Amount\n\t\t\tmetadataPermission: none\n"
               "\ttablePermission Other\n\t\tcolumnPermission Amount\n\t\t\tmetadataPermission: read\n")
        return ws, project, mdef

    def test_column_role_base_and_scope(self):
        ws, project, mdef = self._column_project()
        role = Path(mdef, "roles", "Reader.tmdl")
        before = role.read_bytes()
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(role.read_bytes(), before.replace(b"columnPermission Amount", b"columnPermission Value", 1))
        other = Path(mdef, "tables", "Other.tmdl").read_text()
        self.assertIn("baseColumn: Sales.Value", other)
        self.assertIn("column Amount", other)
        self.assertIn("SUM(Other[Amount])", other)

    def test_missed_binding_refuses_without_writes(self):
        ws, project, _mdef = self._column_project()
        before = _bytes(ws.mirror)
        with patch("pbz.rename._binding_edits", return_value=[]):
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_case_only_column_rename(self):
        ws, project, mdef = self._column_project()
        rename.rename(ws, project, "column", "Amount", "AMOUNT", table="Sales")
        self.assertIn("SUM(Sales[AMOUNT])", Path(mdef, "tables", "Sales.tmdl").read_text())
        self.assertIn("SUM(Other[Amount])", Path(mdef, "tables", "Other.tmdl").read_text())

    def test_unknown_ref_with_upgrade_leaves_database(self):
        ws, project, mdef = self._project()
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            modeling.format_expression(ws, project, "[Keep]", "[Nope]", upgrade=True)
        self.assertEqual(caught.exception.code, "UNKNOWN_REF")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertIn("1400", Path(os.path.join(mdef, "database.tmdl")).read_text(encoding="utf-8"))

    def test_format_upgrade_mid_write_rolls_back(self):
        ws, project, _mdef = self._project()
        before = _bytes(ws.mirror)
        definition = os.path.join("Mini.SemanticModel", "definition")
        eligible = {os.path.join(definition, "database.tmdl"),
                    os.path.join(definition, "tables", "Sales.tmdl")}
        boom, calls = self._recording_fault()

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                modeling.format_expression(ws, project, "[Keep]", '"0"', upgrade=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self._assert_causal(calls, before, ws.mirror, eligible)
        self.assertEqual(_bytes(ws.mirror), before)
        _audit_transaction_artifacts(self, ws.mirror)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_format_files_include_database(self):
        ws, project, _mdef = self._project()
        before = _bytes(ws.mirror)
        out = modeling.format_expression(ws, project, "[Keep]", '"0"', upgrade=True)
        self.assertTrue(any(f.endswith("database.tmdl") for f in out["files"]))
        self.assertTrue(any(f.endswith("Sales.tmdl") for f in out["files"]))
        after = _bytes(ws.mirror)
        prefix = "T23-5 modeling postcondition: "
        self.assertEqual(set(after), set(before),
                         prefix + "file set changed beyond the two edited files")
        database = next(rel for rel in after if rel.replace("\\", "/").endswith("definition/database.tmdl"))
        sales = next(rel for rel in after if rel.replace("\\", "/").endswith("tables/Sales.tmdl"))
        self.assertEqual(before[database].count(b"compatibilityLevel:"), 1,
                         prefix + "fixture must declare exactly one level")
        self.assertEqual(
            before[database].count(b"\tcompatibilityLevel: 1400\n"), 1,
            prefix + "fixture level is not exactly 1400")
        expected_database = before[database].replace(
            b"compatibilityLevel: 1400", b"compatibilityLevel: 1601", 1)
        self.assertNotEqual(expected_database, before[database],
                            prefix + "database transformation is vacuous")
        self.assertEqual(after[database], expected_database,
                         prefix + "database.tmdl is not the exact "
                                  "1400 to 1601 transformation")
        self.assertEqual(before[sales].count(b"\tmeasure Keep = AddOne(1)\n"), 1,
                         prefix + "fixture Keep anchor is not unique")
        expected_sales = before[sales].replace(
            b"\tmeasure Keep = AddOne(1)\n",
            b'\tmeasure Keep = AddOne(1)\n\t\tformatStringDefinition = "0"\n', 1)
        self.assertNotEqual(expected_sales, before[sales],
                            prefix + "Sales transformation is vacuous")
        self.assertEqual(after[sales], expected_sales,
                         prefix + "Sales.tmdl is not the exact Keep-scoped "
                                  "formatStringDefinition transformation")
        for rel in before:
            if rel not in (database, sales):
                self.assertEqual(after[rel], before[rel],
                                 prefix + f"unrelated file changed: {rel}")

    def test_cross_file_rename_rolls_back(self):
        ws, project, mdef = self._project()
        before = _bytes(ws.mirror)
        definition = os.path.join("Mini.SemanticModel", "definition")
        eligible = {os.path.join(definition, "functions.tmdl"),
                    os.path.join(definition, "tables", "Sales.tmdl")}
        boom, calls = self._recording_fault()

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                modeling.function_rename(ws, project, "AddOne", "AddTwo")
        self.assertEqual(caught.exception.code, "FAILED")
        self._assert_causal(calls, before, ws.mirror, eligible)
        self.assertEqual(_bytes(ws.mirror), before)
        _audit_transaction_artifacts(self, ws.mirror)
        text = Path(os.path.join(mdef, "functions.tmdl")).read_text(encoding="utf-8")
        sales = Path(os.path.join(mdef, "tables", "Sales.tmdl")).read_text(encoding="utf-8")
        self.assertIn("AddOne", text)
        self.assertIn("AddOne", sales)
        self.assertNotIn("AddTwo", text + sales)



class FormatPostconditionWitnessTests(unittest.TestCase):
    """T23-5: false-success format must be rejected by physical postcondition."""

    def test_false_success_format_rejected(self):
        case = ModelingAtomicTests("setUp")
        calls = []
        seen = {}

        def false_success(ws, project, *args, **kwargs):
            calls.append((args, kwargs))
            mdef = os.path.join(project.mirror_model, "definition")
            seen["database"] = os.path.join(mdef, "database.tmdl")
            with open(seen["database"], "rb") as f:
                seen["before"] = f.read()
            rel = os.path.relpath(mdef, ws.mirror).replace("\\", "/")
            return {"verb": "format-expr", "measure": "Keep", "result": "SET",
                    "files": [rel + "/tables/Sales.tmdl", rel + "/database.tmdl"],
                    "next": "pbz diff, pbz push; check the format on fake data "
                            "with pbz synth (it can return any text)",
                    "note": "compatibility level raised from 1400 to 1601"}

        error = None
        try:
            with patch.object(modeling, "format_expression", false_success):
                try:
                    case.test_format_files_include_database()
                except AssertionError as exc:
                    error = exc
            self.assertEqual(len(calls), 1, "false-success stub was not invoked")
            with open(seen["database"], "rb") as f:
                self.assertEqual(f.read(), seen["before"],
                                 "stub unexpectedly wrote the database file")
            self.assertIsNotNone(error, "false-success format was accepted")
            self.assertIn("T23-5 modeling postcondition", str(error))
        finally:
            case.doCleanups()

    def test_wrong_measure_format_rejected(self):
        case = ModelingAtomicTests("setUp")
        calls = []

        def wrong_target(ws, project, *args, **kwargs):
            calls.append((args, kwargs))
            mdef = os.path.join(project.mirror_model, "definition")
            database = os.path.join(mdef, "database.tmdl")
            sales = os.path.join(mdef, "tables", "Sales.tmdl")
            with open(database, "rb") as f:
                data = f.read()
            assert data.count(b"compatibilityLevel: 1400") == 1
            with open(database, "wb") as f:
                f.write(data.replace(b"compatibilityLevel: 1400",
                                     b"compatibilityLevel: 1601"))
            with open(sales, "rb") as f:
                data = f.read()
            assert data.count(b"\tmeasure Other = 1\n") == 1
            mutated = data.replace(
                b"\tmeasure Other = 1\n",
                b'\tmeasure Other = 1\n\t\tformatStringDefinition = "0"\n')
            assert b'\tmeasure Other = 1\n\t\tformatStringDefinition = "0"' in mutated
            assert b'\tmeasure Keep = AddOne(1)\n\t\tformatStringDefinition' not in mutated
            with open(sales, "wb") as f:
                f.write(mutated)
            with open(database, "rb") as f:
                assert b"compatibilityLevel: 1601" in f.read()
            rel = os.path.relpath(mdef, ws.mirror).replace("\\", "/")
            return {"verb": "format-expr", "measure": "Keep", "result": "SET",
                    "files": [rel + "/tables/Sales.tmdl", rel + "/database.tmdl"],
                    "next": "pbz diff, pbz push; check the format on fake data "
                            "with pbz synth (it can return any text)",
                    "note": "compatibility level raised from 1400 to 1601"}

        error = None
        try:
            with patch.object(modeling, "format_expression", wrong_target):
                try:
                    case.test_format_files_include_database()
                except AssertionError as exc:
                    error = exc
            self.assertEqual(len(calls), 1, "wrong-target stub was not invoked")
            self.assertIsNotNone(error, "wrong-measure format was accepted")
            self.assertIn("T23-5 modeling postcondition", str(error))
            self.assertIn("Keep-scoped", str(error))
        finally:
            case.doCleanups()

    def test_wrong_compatibility_level_rejected(self):
        case = ModelingAtomicTests("setUp")
        calls = []

        def wrong_level(ws, project, *args, **kwargs):
            calls.append((args, kwargs))
            mdef = os.path.join(project.mirror_model, "definition")
            database = os.path.join(mdef, "database.tmdl")
            sales = os.path.join(mdef, "tables", "Sales.tmdl")
            with open(database, "rb") as f:
                data = f.read()
            assert data.count(b"compatibilityLevel: 1400") == 1
            with open(database, "wb") as f:
                f.write(data.replace(b"compatibilityLevel: 1400",
                                     b"compatibilityLevel: 16010"))
            with open(sales, "rb") as f:
                data = f.read()
            assert data.count(b"\tmeasure Keep = AddOne(1)\n") == 1
            with open(sales, "wb") as f:
                f.write(data.replace(
                    b"\tmeasure Keep = AddOne(1)\n",
                    b'\tmeasure Keep = AddOne(1)\n'
                    b'\t\tformatStringDefinition = "0"\n', 1))
            with open(database, "rb") as f:
                assert b"compatibilityLevel: 16010" in f.read()
            rel = os.path.relpath(mdef, ws.mirror).replace("\\", "/")
            return {"verb": "format-expr", "measure": "Keep", "result": "SET",
                    "files": [rel + "/tables/Sales.tmdl", rel + "/database.tmdl"],
                    "next": "pbz diff, pbz push; check the format on fake data "
                            "with pbz synth (it can return any text)",
                    "note": "compatibility level raised from 1400 to 1601"}

        error = None
        try:
            with patch.object(modeling, "format_expression", wrong_level):
                try:
                    case.test_format_files_include_database()
                except AssertionError as exc:
                    error = exc
            self.assertEqual(len(calls), 1, "wrong-level stub was not invoked")
            self.assertIsNotNone(error, "wrong compatibility level was accepted")
            self.assertIn("T23-5 modeling postcondition", str(error))
            self.assertIn("database", str(error))
        finally:
            case.doCleanups()


if __name__ == "__main__":
    unittest.main()
