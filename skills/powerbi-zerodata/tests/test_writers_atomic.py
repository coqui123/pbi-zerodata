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

    # PKG-T4-01 GREEN T17-5
    def _fail_second_replace(self, mirror, targets, replace):
        before = _bytes(mirror)
        published, failed = [], []

        def fault(src, dst):
            target = Path(dst)
            if str(src).endswith(".pbz-tmp") and target.name in targets and not failed:
                if published and target != published[0]:
                    first = published[0]
                    self.assertNotEqual(first.read_bytes(), before[os.path.relpath(first, mirror)])
                    failed.append(target)
                    raise OSError("replace")
                replace(src, dst)
                published.append(target)
                return
            return replace(src, dst)

        def check():
            self.assertEqual(len(failed), 1)
            self.assertEqual({path.name for path in published + failed}, targets)
            self.assertEqual(_bytes(mirror), before)

        return fault, check

    def test_format_apply_replace_failure_rolls_back(self):
        ws, project = self._project()
        fault, check = self._fail_second_replace(ws.mirror, {"Sales.tmdl", "Other.tmdl"}, os.replace)
        with patch.object(os, "replace", fault):
            with self.assertRaises(PbzError) as caught:
                daxfmt.run(ws, project, apply=True)
        self.assertEqual(caught.exception.code, "FAILED")
        check()

    def test_refresh_policy_replace_failure_rolls_back(self):
        ws, project, _, _ = self._refresh_project()
        fault, check = self._fail_second_replace(ws.mirror, {"Sales.tmdl", "expressions.tmdl"}, os.replace)
        with patch.object(os, "replace", fault):
            with self.assertRaises(PbzError) as caught:
                refreshpolicy.set_policy(ws, project, "Sales", "When", 1, "year", 1, "month")
        self.assertEqual(caught.exception.code, "FAILED")
        check()

    def test_refresh_policy_rollback_removes_new_expressions(self):
        ws, project, _, expr = self._refresh_project()
        expressions = Path(expr)
        expressions.unlink()
        before = _bytes(ws.mirror)
        real = common.write_text
        fired = []

        def fail_table(path, *args, **kwargs):
            if Path(path).name == "Sales.tmdl":
                data = expressions.read_text(encoding="utf-8")
                self.assertIn("expression RangeStart", data)
                self.assertIn("expression RangeEnd", data)
                fired.append(path)
                raise OSError("table write")
            return real(path, *args, **kwargs)

        with patch.object(common, "write_text", fail_table):
            with self.assertRaises(PbzError) as caught:
                refreshpolicy.set_policy(ws, project, "Sales", "When", 1, "year", 1, "month")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(fired), 1)
        self.assertFalse(expressions.exists())
        self.assertEqual(_bytes(ws.mirror), before)


PROPER_PARAMS = (
    'expression RangeStart = #datetime(2024, 1, 1, 0, 0, 0) '
    'meta [IsParameterQuery=true, Type="DateTime", IsParameterQueryRequired=true]\n\n'
    'expression RangeEnd = #datetime(2024, 2, 1, 0, 0, 0) '
    'meta [IsParameterQuery=true, Type="DateTime", IsParameterQueryRequired=true]\n'
)


class _RefreshPolicyFixture(unittest.TestCase):
    def _project(self, src, exprs=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ws = common.Workspace(tmp.name)
        _write(os.path.join(tmp.name, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = Path(project.mirror_model) / "definition"
        _write(mdef / "model.tmdl", "model Model\n\tculture: en-US\n\nref table Sales\n")
        _write(mdef / "database.tmdl", "database\n\tcompatibilityLevel: 1400\n")
        _write(mdef / "tables" / "Sales.tmdl",
               "table Sales\n"
               "\tcolumn When\n\t\tdataType: dateTime\n\t\tsourceColumn: When\n"
               "\tpartition Sales = m\n\t\tmode: import\n\t\tsource =\n"
               + "".join(f"\t\t\t\t{line}\n" for line in src.splitlines()))
        if exprs is not None:
            _write(mdef / "expressions.tmdl", exprs)
        return ws, project, mdef

    def _sales_text(self, mdef):
        return (mdef / "tables" / "Sales.tmdl").read_text(encoding="utf-8")

    def _set(self, ws, project, **kw):
        return refreshpolicy.set_policy(ws, project, "Sales", "When", 1, "year", 1, "month", **kw)


class RefreshPolicyExistingFilterTests(_RefreshPolicyFixture):
    _source = 'let\n    Source = #table({"When"}, {}),\n'
    _range_predicate = "[When] >= RangeStart and [When] < RangeEnd"

    def _filtered_project(self, predicate=_range_predicate, *, extra_step=None,
                          result="Filtered", exprs=None):
        src = self._source + f"    Filtered = Table.SelectRows(Source, each {predicate})"
        if extra_step is not None:
            src += f",\n    {extra_step}"
        return self._project(src + f"\nin\n    {result}\n", exprs)

    def _assert_predicate_adds_filter(self, predicate):
        ws, project, _ = self._filtered_project(predicate)
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")

    def _assert_existing(self, ws, project):
        result = self._set(ws, project)
        self.assertEqual(result["filter_step"], "EXISTING")
        self.assertEqual(result["parameters_created"], [])

    def test_names_present_without_filter_adds_filter(self):
        ws, project, mdef = self._project(
            self._source + "    Note = RangeStart,\n    Other = RangeEnd\nin\n    Source\n"
        )
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")
        self.assertIn(self._range_predicate, self._sales_text(mdef))

    def test_proper_existing_filter_is_existing(self):
        ws, project, mdef = self._filtered_project(exprs=PROPER_PARAMS)
        self._assert_existing(ws, project)
        self.assertEqual(self._sales_text(mdef).count("Table.SelectRows"), 2)

    def test_filter_on_other_column_adds_filter(self):
        self._assert_predicate_adds_filter("[Other] >= RangeStart and [Other] < RangeEnd")

    def test_trailing_and_predicate_adds_filter(self):
        self._assert_predicate_adds_filter("[When] >= RangeStart and [When] < RangeEnd and")

    def test_double_and_predicate_adds_filter(self):
        self._assert_predicate_adds_filter("[When] >= RangeStart and and [When] < RangeEnd")

    def test_incomplete_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            "[When] >= RangeStart and [When] < RangeEnd and [Flag] ="
        )

    def test_parenthesized_incomplete_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and ([Flag] =)")

    def test_empty_parenthesized_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and ()")

    def test_nested_parenthesized_incomplete_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and (([Flag] =))")

    def test_trailing_not_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and not")

    def test_trailing_is_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] is")

    def test_is_numeric_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] is 1")

    def test_as_numeric_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] as 1")

    def test_is_list_type_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] is {{number}}")

    def test_as_list_type_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] as {{number}}")

    def test_is_record_type_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] is [X = number]")

    def test_is_nullable_suffix_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and ([Flag] is number?)")

    def test_as_nullable_suffix_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and ([Flag] as number?)")

    def test_is_double_nullable_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and [Flag] is nullable nullable number"
        )

    def test_as_double_nullable_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and [Flag] as nullable nullable number"
        )

    def test_section_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and section")

    def test_shared_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and shared")

    def test_nullable_type_test_conjunct_existing(self):
        ws, project, _ = self._filtered_project(
            f"{self._range_predicate} and [Flag] is nullable number", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)

    def test_double_equals_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] = = true")

    def test_juxtaposed_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] true")

    def test_filter_not_on_result_path_adds_filter(self):
        ws, project, _ = self._filtered_project(result="Source")
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")

    def test_local_range_binding_refused(self):
        ws, project, _ = self._project(
            self._source
            + "    RangeStart = #datetime(2024,1,1,0,0,0),\n"
            "    RangeEnd = #datetime(2024,2,1,0,0,0)\nin\n    Source\n"
        )
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            self._set(ws, project)
        self.assertEqual(caught.exception.code, "UNSUPPORTED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_reversed_conjuncts_and_orientation_existing(self):
        ws, project, _ = self._filtered_project(
            "RangeEnd > [When] and RangeStart <= [When]", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)

    def test_incomplete_source_argument_adds_filter(self):
        ws, project, _ = self._project(
            self._source
            + f"    Filtered = Table.SelectRows(Source +, each {self._range_predicate})\n"
            "in\n    Filtered\n",
            PROPER_PARAMS,
        )
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")

    def test_shadowed_select_rows_refused(self):
        ws, project, _ = self._project(
            self._source
            + "    Table.SelectRows = (tbl, predicate) => tbl,\n"
            f"    Filtered = Table.SelectRows(Source, each {self._range_predicate})\n"
            "in\n    Filtered\n",
            PROPER_PARAMS,
        )
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            self._set(ws, project)
        self.assertEqual(caught.exception.code, "UNSUPPORTED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_shadowed_list_max_refused(self):
        ws, project, _ = self._project(
            self._source + "    List.Max = (values) => 0\nin\n    Source\n"
        )
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            self._set(ws, project, detect="When")
        self.assertEqual(caught.exception.code, "UNSUPPORTED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_disjunctive_predicate_adds_filter(self):
        self._assert_predicate_adds_filter("[When] >= RangeStart or [When] < RangeEnd")

    def test_or_bypass_adds_filter(self):
        self._assert_predicate_adds_filter(f"({self._range_predicate}) or [Override] = true")

    def test_negated_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(f"not ({self._range_predicate})")

    def test_recombined_result_adds_filter(self):
        ws, project, _ = self._filtered_project(
            extra_step="Combined = Table.Combine({Filtered, Source})", result="Combined"
        )
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")

    def test_alias_chain_existing(self):
        ws, project, _ = self._filtered_project(
            extra_step="Result = Filtered", result="Result", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)

    def test_extra_conjunct_existing(self):
        ws, project, _ = self._filtered_project(
            f"{self._range_predicate} and [Flag] = true", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)

    def test_bogus_hash_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and #bogus()")

    def test_missing_intrinsic_args_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and [Flag] = #date()")

    def test_excess_intrinsic_args_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and [Flag] = #date(2024, 1, 1, 1)"
        )

    def test_separated_hash_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and [Flag] = # date(2024, 1, 1)"
        )

    def test_intrinsic_hash_conjunct_existing(self):
        ws, project, _ = self._filtered_project(
            f"{self._range_predicate} and [Flag] = #date(2024, 1, 1)", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)

    def test_downstream_transform_adds_filter(self):
        ws, project, _ = self._filtered_project(
            extra_step='Picked = Table.SelectColumns(Filtered, {"When"})', result="Picked"
        )
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")

    def test_mixed_precedence_or_adds_filter(self):
        self._assert_predicate_adds_filter(
            "[When] >= RangeStart and [Flag] = true or [Override] = true and [When] < RangeEnd"
        )

    def test_trailing_or_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and [Active] = true or [Override] = true"
        )

    def test_conditional_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"if [Active] = true and {self._range_predicate} then true else false"
        )

    def test_fallback_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(f"try {self._range_predicate} otherwise true")

    def test_nested_each_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(f"each true and {self._range_predicate}")

    def test_error_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(f'error "x" and {self._range_predicate}')

    def test_parenthesized_disjunction_conjunct_existing(self):
        ws, project, _ = self._filtered_project(
            f"{self._range_predicate} and ([Flag] = true or [Override] = true)",
            exprs=PROPER_PARAMS,
        )
        self._assert_existing(ws, project)

    def test_null_coalescing_predicate_adds_filter(self):
        self._assert_predicate_adds_filter(f"true ?? [Flag] = true and {self._range_predicate}")

    def test_separated_coalesce_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(f"{self._range_predicate} and ([Flag] = true ? ? false)")

    def test_comment_separated_coalesce_conjunct_adds_filter(self):
        self._assert_predicate_adds_filter(
            f"{self._range_predicate} and ([Flag] = true ? /*c*/ ? false)"
        )

    def test_parenthesized_null_coalescing_conjunct_existing(self):
        ws, project, _ = self._filtered_project(
            f"([Flag] = true ?? false) and {self._range_predicate}", exprs=PROPER_PARAMS
        )
        self._assert_existing(ws, project)


class RefreshPolicyParameterTests(_RefreshPolicyFixture):
    _source = 'let\n    Source = #table({"When"}, {})\nin\n    Source\n'
    _metadata = '[IsParameterQuery=true, Type="DateTime", IsParameterQueryRequired=true]'

    @staticmethod
    def _param(name, value='#datetime(2024, 1, 1, 0, 0, 0)', meta=_metadata):
        suffix = f" meta {meta}" if meta is not None else ""
        return f"expression {name} = {value}{suffix}\n"

    def _refused(self, exprs):
        ws, project, _ = self._project(self._source, exprs)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            self._set(ws, project)
        self.assertEqual(caught.exception.code, "UNSUPPORTED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_text_range_start_refused(self):
        start = self._param("RangeStart", '"not a date"', meta=None)
        self._refused(start + self._param("RangeEnd"))

    def test_datetime_without_meta_refused(self):
        start = self._param("RangeStart", meta=None)
        self._refused(start + self._param("RangeEnd"))

    def test_wrong_type_refused(self):
        meta = self._metadata.replace('Type="DateTime"', 'Type="Date"')
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_not_required_refused(self):
        meta = self._metadata.replace("IsParameterQueryRequired=true", "IsParameterQueryRequired=false")
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_case_variant_refused(self):
        self._refused(self._param("rangestart") + self._param("RangeEnd"))

    def test_proper_parameters_reused(self):
        ws, project, _ = self._project(self._source, PROPER_PARAMS)
        result = self._set(ws, project)
        self.assertEqual(result["parameters_created"], [])
        self.assertEqual(result["filter_step"], "ADDED")

    def test_missing_parameter_created(self):
        ws, project, _ = self._project(self._source, self._param("RangeStart"))
        self.assertEqual(self._set(ws, project)["parameters_created"], ["RangeEnd"])

    def test_invalid_datetime_literal_refused(self):
        start = self._param("RangeStart", "#datetime(2024, 13, 1, 0, 0, 0)")
        self._refused(start + self._param("RangeEnd"))

    def test_nested_metadata_refused(self):
        start = self._param("RangeStart", "#datetime(2024,1,1,0,0,0)", meta=f"[Other={self._metadata}]")
        self._refused(start + self._param("RangeEnd"))

    def test_let_scoped_metadata_refused(self):
        meta = (
            '[Other = let x = 1, IsParameterQuery = true, Type = "DateTime", '
            'IsParameterQueryRequired = true, z = 1 in z]'
        )
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_trailing_operation_refused(self):
        start = self._param("RangeStart").removesuffix("\n") + " + #duration(1, 0, 0, 0)\n"
        self._refused(start + self._param("RangeEnd"))

    def test_not_parameter_query_refused(self):
        meta = self._metadata.replace("IsParameterQuery=true", "IsParameterQuery=false")
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_duplicate_meta_field_refused(self):
        meta = self._metadata.removesuffix("]") + ', Type="DateTime"]'
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_nested_duplicate_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=[X=1, X=2]]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_nested_quoted_duplicate_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ', Other=[X=1, #"X"=2]]'
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_incomplete_extra_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=1 +]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_parenthesized_incomplete_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=(1 +)]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_nested_parenthesized_incomplete_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=((1 +))]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_two_literal_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=1 2]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_bogus_hash_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=#bogus()]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_missing_intrinsic_args_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=#date()]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_excess_intrinsic_args_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=#date(2024, 1, 1, 1)]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_separated_hash_metadata_refused(self):
        meta = self._metadata.removesuffix("]") + ", Other=# date(2024, 1, 1)]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_deeply_nested_metadata_refused(self):
        nested = "(" * 2000 + "1" + ")" * 2000
        meta = self._metadata.removesuffix("]") + f", Other={nested}]"
        self._refused(self._param("RangeStart", meta=meta) + self._param("RangeEnd"))

    def test_intrinsic_hash_metadata_accepted(self):
        meta = self._metadata.removesuffix("]") + ", Other=#date(2024, 1, 1)]"
        exprs = self._param("RangeStart", meta=meta) + self._param("RangeEnd")
        ws, project, _ = self._project(self._source, exprs)
        self.assertEqual(self._set(ws, project)["parameters_created"], [])


class RefreshPolicyStepNameTests(_RefreshPolicyFixture):
    _source = 'let\n    Source = #table({"When"}, {})'

    def test_filter_name_collision_uses_suffix(self):
        ws, project, mdef = self._project(
            self._source
            + ',\n    #"pbz Incremental Filter" = Source\nin\n    #"pbz Incremental Filter"\n',
            PROPER_PARAMS,
        )
        self.assertEqual(self._set(ws, project)["filter_step"], "ADDED")
        sales = self._sales_text(mdef)
        self.assertIn('#"pbz Incremental Filter 2" = Table.SelectRows', sales)
        self.assertRegex(sales, r'(?m)^\s*in\n[ \t]+#"pbz Incremental Filter 2"$')
        self.assertGreaterEqual(sales.count('#"pbz Incremental Filter 2"'), 2)
        self.assertIn('#"pbz Incremental Filter" = Source', sales)
        self.assertEqual(sales.count('#"pbz Incremental Filter" = Table.SelectRows'), 0)

    def test_change_detection_name_collision_uses_suffix(self):
        ws, project, mdef = self._project(
            self._source + ',\n    #"pbz Change Detection" = Source\nin\n    Source\n',
            PROPER_PARAMS,
        )
        self._set(ws, project, detect="When")
        sales = self._sales_text(mdef)
        self.assertIn('#"pbz Change Detection 2" = List.Max', sales)
        polling = sales.split("pollingExpression =", 1)[1]
        self.assertRegex(polling, r'(?m)^\s*in\n[ \t]+#"pbz Change Detection 2"$')
        self.assertEqual(sales.count('#"pbz Change Detection" = List.Max'), 0)

    def test_filter_name_suffix_skips_taken(self):
        ws, project, mdef = self._project(
            self._source
            + ',\n    #"pbz Incremental Filter" = Source,\n'
            '    #"pbz Incremental Filter 2" = Source\nin\n    Source\n',
            PROPER_PARAMS,
        )
        self._set(ws, project)
        self.assertIn('#"pbz Incremental Filter 3" = Table.SelectRows', self._sales_text(mdef))

    def test_no_collision_names_unchanged(self):
        ws, project, mdef = self._project(self._source + "\nin\n    Source\n", PROPER_PARAMS)
        self._set(ws, project, detect="When")
        sales = self._sales_text(mdef)
        self.assertIn('#"pbz Incremental Filter" = Table.SelectRows', sales)
        self.assertIn('#"pbz Change Detection" = List.Max', sales)
        self.assertNotIn("pbz Incremental Filter 2", sales)

    def test_both_names_collide(self):
        ws, project, mdef = self._project(
            self._source
            + ',\n    #"pbz Incremental Filter" = Source,\n'
            '    #"pbz Change Detection" = Source\nin\n    Source\n',
            PROPER_PARAMS,
        )
        self._set(ws, project, detect="When")
        sales = self._sales_text(mdef)
        self.assertIn('#"pbz Incremental Filter 2" = Table.SelectRows', sales)
        self.assertIn('#"pbz Change Detection 2" = List.Max', sales)


if __name__ == "__main__":
    unittest.main()
