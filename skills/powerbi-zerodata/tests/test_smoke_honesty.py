"""Offline honesty checks for smoke coverage and multi-hit culture moves."""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from pbz import checks, common, governance, pbir, smoke, tmdl  # noqa: E402


def _parse(obj):
    return pbir.parse_json(json.dumps(obj))


def _column(table, name):
    return {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": name}}


def _agg(table, name, function):
    return {"Aggregation": {"Expression": {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": name}},
                            "Function": function}}


def build_smoke_fixture(testcase, *, page_meta=None, visual_text=None):
    """Synthetic Fix project with one page/visual; explicit metadata and raw visual."""
    tmp = tempfile.TemporaryDirectory()
    testcase.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    ws = common.Workspace(str(root))
    ws.private = str(root / "private")
    (root / "Fix.pbip").write_text("{}", encoding="utf-8")
    project = common.Project(ws, "Fix")
    page = Path(project.mirror_report) / "definition" / "pages" / "p1"
    (page / "visuals" / "v1").mkdir(parents=True)
    meta = {"name": "p1", "displayName": "Synthetic"} if page_meta is None else page_meta
    (page / "page.json").write_text(json.dumps(meta), encoding="utf-8")
    if visual_text is None:
        visual = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
            {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Total"}}}]}}}}}
        visual_text = json.dumps(visual)
    (page / "visuals" / "v1" / "visual.json").write_text(visual_text, encoding="utf-8")
    os.makedirs(os.path.join(project.mirror_model, "definition"), exist_ok=True)
    return ws, project


class SmokeHonestyTests(unittest.TestCase):
    def setUp(self):
        self.model = tmdl.Model()
        self.tm = type("TM", (), {"get": lambda self, _tok: None})()

    def test_unknown_aggregation_is_unsupported(self):
        visual = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
            {"field": _agg("Sales", "Amount", 99)}]}}}}}
        dax, note = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertIsNone(dax)
        self.assertEqual(note, "UNSUPPORTED")
        self.assertNotIn("COUNTA", dax or "")

    def test_empty_in_is_partial(self):
        visual = {"visual": {"visualType": "tableEx", "query": {"queryState": {"Values": {"projections": [
            {"field": _column("Sales", "Region")}]}}}},
            "filterConfig": {"filters": [{"filter": {"From": [{"Name": "s", "Entity": "Sales", "Type": 0}],
                "Where": [{"Condition": {"In": {
                    "Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "s"}}, "Property": "Region"}}],
                    "Values": []}}}]}}]}}
        dax, coverage = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertEqual(coverage, "PARTIAL")
        self.assertIsNotNone(dax)
        self.assertNotIn("TREATAS", dax)

    def test_datetime_time_is_preserved(self):
        visual = {"visual": {"visualType": "tableEx", "query": {"queryState": {"Values": {"projections": [
            {"field": _column("Sales", "When")}]}}}},
            "filterConfig": {"filters": [{"filter": {"From": [{"Name": "s", "Entity": "Sales", "Type": 0}],
                "Where": [{"Condition": {"Comparison": {
                    "ComparisonKind": 1,
                    "Left": {"Column": {"Expression": {"SourceRef": {"Source": "s"}}, "Property": "When"}},
                    "Right": {"Literal": {"Value": "datetime'2020-01-02T15:04:05'"}}}}}]}}]}}
        dax, coverage = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertEqual(coverage, "FULL")
        self.assertIn("DATE(2020, 1, 2) + TIME(15, 4, 5)", dax)
        self.assertNotIn("DATETIME(", dax)

    def test_protocol_error_on_malformed_engine_status(self):
        ws, project = build_smoke_fixture(self)
        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call", return_value={"ok": True, "visuals": [{"id": "p1/v1", "status": "SUCCESS"}]}):
            out = smoke.run(ws, project)
        row = out["visuals"][0]
        self.assertEqual(row["status"], "PROTOCOL_ERROR")
        self.assertEqual(row["coverage"], "FULL")
        self.assertEqual(out["summary"]["not_executed"].get("PROTOCOL_ERROR"), 1)
        self.assertEqual(out["summary"]["executed"], {})
        self.assertEqual(out["outcome"]["status"], "FAILED")
        self.assertNotIn("SUCCESS", json.dumps(out))

    def test_missing_engine_row_is_protocol_error(self):
        ws, project = build_smoke_fixture(self)
        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call", return_value={"ok": True, "visuals": []}):
            out = smoke.run(ws, project)
        self.assertEqual(out["visuals"][0]["status"], "PROTOCOL_ERROR")

    def test_list_status_is_protocol_error(self):
        ws, project = build_smoke_fixture(self)
        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call",
                   return_value={"ok": True, "visuals": [{"id": "p1/v1", "status": ["OK"]}]}):
            out = smoke.run(ws, project)
        self.assertEqual(out["visuals"][0]["status"], "PROTOCOL_ERROR")

    def test_top_level_failure_class_is_closed(self):
        ws, project = build_smoke_fixture(self)
        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call",
                   return_value={"ok": False, "class": "SECRET PAYLOAD"}):
            with self.assertRaises(common.PbzError) as caught:
                smoke.run(ws, project)
        self.assertEqual(caught.exception.code, "PROTOCOL_ERROR")
        self.assertNotIn("SECRET", caught.exception.detail)

    def test_duplicate_visual_id_is_protocol_error(self):
        ws, project = build_smoke_fixture(self)
        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call", return_value={"ok": True, "visuals": [
                 {"id": "p1/v1", "status": "OK"}, {"id": "p1/v1", "status": "EMPTY"}]}):
            out = smoke.run(ws, project)
        self.assertEqual(out["visuals"][0]["status"], "PROTOCOL_ERROR")

    def test_partial_ok_evidence_is_incomplete(self):
        from pbz import evidence
        out = {"verb": "smoke", "summary": {"executed": {"OK": 1}, "not_executed": {}},
               "visuals": [{"page": "A", "status": "OK", "coverage": "PARTIAL"}]}
        stage, summary = evidence.summarize("smoke", None, out)
        self.assertEqual(stage, "EXECUTED")
        self.assertEqual(summary["outcome"], "INCOMPLETE")
        self.assertTrue(summary["partial_filters"])


def _visual(filters=None):
    visual = {"visual": {"visualType": "tableEx", "query": {"queryState": {"Values": {"projections": [
        {"field": _column("Sales", "Region")}]}}}}}
    if filters is not None:
        visual["filterConfig"] = {"filters": filters}
    return visual


def _where(condition, source="s", entity="Sales"):
    return {"filter": {"From": [{"Name": source, "Entity": entity, "Type": 0}],
                       "Where": [{"Condition": condition}]}}


def _col(source, name):
    return {"Column": {"Expression": {"SourceRef": {"Source": source}}, "Property": name}}


class SmokeFidelityTests(unittest.TestCase):
    def setUp(self):
        self.model = tmdl.Model()
        self.tm = type("TM", (), {"get": lambda self, _tok: None})()

    def query(self, visual, page=None, report=None):
        return smoke.build_query(_parse(visual), _parse(page or {}), self.model, self.tm,
                                 _parse(report) if report is not None else None)

    def test_report_filter_is_applied(self):
        report = {"filterConfig": {"filters": [_where({"In": {
            "Expressions": [_col("s", "Region")],
            "Values": [[{"Literal": {"Value": "'East'"}}]]}})]}}
        dax, coverage = self.query(_visual(), report=report)
        self.assertEqual(coverage, "FULL")
        self.assertIn('TREATAS({"East"}, \'Sales\'[Region])', dax)

    def test_unsupported_report_filter_is_partial(self):
        report = {
            "filterConfig": {
                "filters": [
                    {"type": "TopN", "filter": {"Where": [{"Condition": {"In": {}}}]}},
                ],
            },
        }
        dax, coverage = self.query(_visual(), report=report)
        self.assertEqual(coverage, "PARTIAL")
        self.assertNotIn("TREATAS", dax)
        self.assertIn("SUMMARIZECOLUMNS", dax)

    def test_run_loads_report_json_filter(self):
        ws, project = build_smoke_fixture(self)
        report = {"filterConfig": {"filters": [_where({"In": {
            "Expressions": [_col("s", "Region")],
            "Values": [[{"Literal": {"Value": "'East'"}}]]}})]}}
        (Path(project.mirror_report) / "definition" / "report.json").write_text(json.dumps(report))
        seen = {}

        def fake(_verb, payload, timeout=1800):
            seen["dax"] = payload["visuals"][0]["dax"]
            return {"ok": True, "visuals": [{"id": "p1/v1", "status": "OK"}]}

        with patch("pbz.checks.spend", return_value=True), \
             patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call", side_effect=fake):
            out = smoke.run(ws, project)
        self.assertIn('TREATAS({"East"}, \'Sales\'[Region])', seen["dax"])
        self.assertEqual(out["visuals"][0]["status"], "OK")
        self.assertEqual(out["visuals"][0]["coverage"], "FULL")
        self.assertEqual(out["summary"]["executed"].get("OK"), 1)
        self.assertEqual(out["summary"]["not_executed"], {})

    def test_multicolumn_in_keeps_row_pairs(self):
        cond = {"In": {"Expressions": [_col("s", "Region"), _col("s", "Qty")], "Values": [
            [{"Literal": {"Value": "'A'"}}, {"Literal": {"Value": "1L"}}],
            [{"Literal": {"Value": "'B'"}}, {"Literal": {"Value": "2L"}}]]}}
        dax, coverage = self.query(_visual([_where(cond)]))
        self.assertEqual(coverage, "FULL")
        self.assertIn('TREATAS({("A", 1), ("B", 2)}, \'Sales\'[Region], \'Sales\'[Qty])', dax)
        self.assertEqual(dax.count("TREATAS"), 1)
        self.assertNotIn('TREATAS({"A", "B"}', dax)
        self.assertNotIn("TREATAS({1, 2}", dax)

    def test_broken_multicolumn_in_is_not_expanded(self):
        cond = {"In": {"Expressions": [_col("s", "Region"), _col("s", "Qty")], "Values": [
            [{"Literal": {"Value": "'A'"}}]]}}
        dax, coverage = self.query(_visual([_where(cond)]))
        self.assertEqual(coverage, "PARTIAL")
        self.assertNotIn("TREATAS", dax)

    def test_and_of_supported_conditions(self):
        cond = {"And": {
            "Left": {"Comparison": {"ComparisonKind": 1, "Left": _col("s", "Region"),
                                    "Right": {"Literal": {"Value": "'A'"}}}},
            "Right": {"In": {"Expressions": [_col("s", "Qty")],
                             "Values": [[{"Literal": {"Value": "2L"}}]]}}}}
        dax, coverage = self.query(_visual([_where(cond)]))
        self.assertEqual(coverage, "FULL")
        self.assertIn("KEEPFILTERS(FILTER(ALL('Sales'[Region]), 'Sales'[Region] > \"A\"))", dax)
        self.assertIn("TREATAS({2}, 'Sales'[Qty])", dax)

    def test_topn_measure_and_interaction_stay_partial(self):
        top = self.query(_visual([{"type": "TopN", "filter": {"From": [], "Where": [{"Condition": {"In": {"Table": {}}}}]}}]))
        self.assertEqual(top[1], "PARTIAL")
        self.assertNotIn("TREATAS", top[0])
        measure = {"Comparison": {"ComparisonKind": 2, "Left": {"Measure": {"Expression": {"SourceRef": {"Source": "s"}},
                                                                            "Property": "Total"}},
                                  "Right": {"Literal": {"Value": "10D"}}}}
        dax, coverage = self.query(_visual([_where(measure)]))
        self.assertEqual(coverage, "PARTIAL")
        self.assertNotIn("Total", dax)
        page = {"visualInteractions": [{"source": "a", "target": "b", "type": "DataFilter"}]}
        dax, coverage = self.query(_visual(), page=page)
        self.assertEqual(coverage, "PARTIAL")
        self.assertIn("SUMMARIZECOLUMNS", dax)

    def test_datetime_fraction_is_partial_but_keeps_the_clock(self):
        cond = {"Comparison": {"ComparisonKind": 1, "Left": _col("s", "When"),
                               "Right": {"Literal": {"Value": "datetime'2020-01-02T15:04:05.25'"}}}}
        dax, coverage = self.query(_visual([_where(cond)]))
        self.assertEqual(coverage, "PARTIAL")
        self.assertIn("DATE(2020, 1, 2) + TIME(15, 4, 5)", dax)
        self.assertNotIn("DATETIME(", dax)
        self.assertNotIn("0.25", dax)

    def test_datetime_offset_is_partial(self):
        cond = {"Comparison": {"ComparisonKind": 1, "Left": _col("s", "When"),
                               "Right": {"Literal": {"Value": "datetime'2020-01-02T15:04:05+05:00'"}}}}
        dax, coverage = self.query(_visual([_where(cond)]))
        self.assertEqual(coverage, "PARTIAL")
        self.assertIn("DATE(2020, 1, 2) + TIME(15, 4, 5)", dax)
        self.assertNotIn("+05", dax)

    def test_sibling_slicer_forces_partial(self):
        dax, coverage = smoke.build_query(
            _parse(_visual()), _parse({}), self.model, self.tm, page_has_slicers=True)
        self.assertEqual(coverage, "PARTIAL")
        self.assertIsNotNone(dax)


class EvidenceSmokeCountsTests(unittest.TestCase):
    """A-evidence-1: zero/negative smoke counts prove nothing and cancel nothing.

    Non-positive counts are dropped in both summary shapes (the legacy
    status->count map and the executed/not_executed buckets) before any
    aggregation. The not_executed flattening disposition is a separate
    follow-up; no case here pins that flattening as correct.
    """

    def _summary(self, summary):
        from pbz import evidence
        stage, out = evidence.summarize(
            "smoke", None, {"verb": "smoke", "summary": summary, "visuals": []})
        self.assertEqual(stage, "EXECUTED")
        return out

    def _both_shapes(self, counts):
        yield counts
        yield {"executed": counts, "not_executed": {}}

    def test_nonpositive_only_counts_are_incomplete_and_not_executed(self):
        for counts in ({"PASS": 0}, {"PASS": -1}):
            for summary in self._both_shapes(counts):
                with self.subTest(summary=summary):
                    out = self._summary(summary)
                    self.assertEqual(out["outcome"], "INCOMPLETE")
                    self.assertIs(out["executed"], False)
                    self.assertEqual(out["smoke"], {})

    def test_nonpositive_fail_does_not_override_a_positive_pass(self):
        for counts in ({"FAIL": 0, "PASS": 1}, {"FAIL": -1, "PASS": 1}):
            for summary in self._both_shapes(counts):
                with self.subTest(summary=summary):
                    out = self._summary(summary)
                    self.assertEqual(out["outcome"], "PASS")
                    self.assertIs(out["executed"], True)
                    self.assertEqual(out["smoke"], {"PASS": 1})

    def test_positive_plus_negative_same_status_preserves_the_positive(self):
        # The negative entry is dropped before aggregation, not summed
        # against the positive entry for the same status.
        out = self._summary({"executed": {"PASS": 2}, "not_executed": {"PASS": -1}})
        self.assertEqual(out["outcome"], "PASS")
        self.assertIs(out["executed"], True)
        self.assertEqual(out["smoke"], {"PASS": 2})
        out = self._summary({"executed": {"FAIL": 2}, "not_executed": {"FAIL": -1}})
        self.assertEqual(out["outcome"], "FAIL")
        self.assertIs(out["executed"], True)
        self.assertEqual(out["smoke"], {"FAIL": 2})

    def test_empty_and_positive_only_counts_are_unchanged(self):
        # Control: passes on the base by design.
        for summary in ({}, {"executed": {}, "not_executed": {}}):
            with self.subTest(summary=summary):
                out = self._summary(summary)
                self.assertEqual(out["outcome"], "INCOMPLETE")
                self.assertIs(out["executed"], False)
                self.assertEqual(out["smoke"], {})
        for counts, outcome in (({"PASS": 2}, "PASS"), ({"OK": 1}, "PASS"),
                                ({"PASS": 2, "FAIL": 1}, "FAIL")):
            for summary in self._both_shapes(counts):
                with self.subTest(summary=summary):
                    out = self._summary(summary)
                    self.assertEqual(out["outcome"], outcome)
                    self.assertIs(out["executed"], True)
                    self.assertEqual(out["smoke"], counts)


class CultureMoveTests(unittest.TestCase):
    def test_moves_every_measure_hit(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mdef = os.path.join(tmp.name, "pbz-workspace", "definition")
        os.makedirs(os.path.join(mdef, "cultures"))
        text = (
            "cultureInfo en-US\n\n"
            "\ttranslations\n\n"
            "\t\tmodel Model\n\n"
            "\t\t\ttable Src\n\n"
            "\t\t\t\tmeasure Amount\n"
            "\t\t\t\t\tcaption: One\n\n"
            "\t\t\t\tmeasure Amount\n"
            "\t\t\t\t\tcaption: Two\n\n"
            "\t\t\ttable Keep\n\n"
            "\t\t\t\tmeasure Other\n"
            "\t\t\t\t\tcaption: Stay\n"
        )
        path = os.path.join(mdef, "cultures", "en-US.tmdl")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        changed = governance.culture_edits_move(mdef, "Src", "Dst", "Amount")
        self.assertEqual(changed, ["cultures/en-US.tmdl"])
        doc = tmdl.parse("cultures/en-US.tmdl", common.read_text(path)[0])
        amounts = [n for n in doc.nodes if n.kind == "measure" and n.name == "Amount"]
        self.assertEqual(len(amounts), 2)
        self.assertTrue(all(n.parent is not None and n.parent.name == "Dst" for n in amounts))
        self.assertEqual(sorted(n.props.get("caption") for n in amounts), ["One", "Two"])
        other = next(n for n in doc.nodes if n.kind == "measure" and n.name == "Other")
        self.assertEqual(other.parent.name, "Keep")
        self.assertFalse(any(n.kind == "measure" and n.parent is not None and n.parent.name == "Src" for n in doc.nodes))


class ParseBeforeSpendTests(unittest.TestCase):
    def setUp(self):
        self.model = tmdl.Model()
        self.tm = type("TM", (), {"get": lambda self, _tok: None})()

    def test_malformed_filter_is_partial(self):
        visual = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
            {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}}]}}}},
            "filterConfig": {"filters": [{"type": "Advanced", "filter": {"Where": {}}}]}
        }
        _dax, coverage = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertEqual(coverage, "PARTIAL")

    def test_field_only_filter_stays_full(self):
        visual = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
            {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}}]}}}},
            "filterConfig": {"filters": [{"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                                "Property": "Amount"}}}]}
        }
        _dax, coverage = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertEqual(coverage, "FULL")

    def test_invalid_datetime_is_not_full(self):
        visual = {"visual": {"visualType": "tableEx", "query": {"queryState": {"Values": {"projections": [
            {"field": _column("Sales", "When")}]}}}},
            "filterConfig": {"filters": [{"filter": {"From": [{"Name": "s", "Entity": "Sales", "Type": 0}],
                "Where": [{"Condition": {"Comparison": {
                    "ComparisonKind": 1,
                    "Left": {"Column": {"Expression": {"SourceRef": {"Source": "s"}}, "Property": "When"}},
                    "Right": {"Literal": {"Value": "datetime'2020-02-31T15:04:05'"}}}}}]}}]}}
        _dax, coverage = smoke.build_query(_parse(visual), _parse({}), self.model, self.tm)
        self.assertNotEqual(coverage, "FULL")

    def test_broken_visual_refuses_before_spend(self):
        ws, project = build_smoke_fixture(self, visual_text="{")
        with patch("pbz.checks.spend", side_effect=AssertionError("spent")):
            with self.assertRaises(common.PbzError) as caught:
                smoke.run(ws, project)
        self.assertEqual(caught.exception.code, "INVALID")
        self.assertIn("visual.json", caught.exception.detail.replace("\\", "/"))

    def test_unknown_page_is_not_found_before_spend(self):
        ws, project = build_smoke_fixture(self, visual_text="{}")
        with patch("pbz.checks.spend", side_effect=AssertionError("spent")):
            with self.assertRaises(common.PbzError) as caught:
                smoke.run(ws, project, page="Nope")
        self.assertEqual(caught.exception.code, "NOT_FOUND")


def _card():
    return {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
        {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                               "Property": "Total"}}}]}}}}}


def _table(field):
    return {"visual": {"visualType": "tableEx", "query": {"queryState": {"Values": {
        "projections": [{"field": field}]}}}}}


class SmokeOutcomeDiagnosticsTests(unittest.TestCase):
    """PKG-N-12: EMPTY/UNSUPPORTED/BUDGET reasons and remaining budget."""

    def _workspace(self, pages):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        ws = common.Workspace(str(root))
        ws.private = str(root / "private")
        (root / "Fix.pbip").write_text("{}")
        project = common.Project(ws, "Fix")
        for pid, (pname, visuals) in pages.items():
            page = Path(project.mirror_report) / "definition" / "pages" / pid
            page.mkdir(parents=True)
            (page / "page.json").write_text(json.dumps({"name": pid, "displayName": pname}))
            for vid, visual in visuals.items():
                vdir = page / "visuals" / vid
                vdir.mkdir(parents=True)
                text = visual if isinstance(visual, str) else json.dumps(visual)
                (vdir / "visual.json").write_text(text)
        os.makedirs(os.path.join(project.mirror_model, "definition"), exist_ok=True)
        return ws, project

    def _run(self, ws, project, spend=True, engine=None, budget=None, page=None):
        budget = {"used_today": 1, "limit": 50, "remaining": 49} if budget is None else budget
        engine = engine or {"ok": True, "visuals": []}
        with patch("pbz.checks.spend", side_effect=spend if callable(spend) else None,
                   return_value=spend if not callable(spend) else None) as spend_mock, \
             patch("pbz.checks.budget_status", return_value=budget, create=True) as budget_mock, \
             patch("pbz.desktop.require_port", return_value=1) as port_mock, \
             patch("pbz.smoke.engine_call", return_value=engine) as engine_mock:
            out = smoke.run(ws, project, page=page)
        budget_mock.assert_called_once_with(ws, "smoke")
        return out, spend_mock, budget_mock, port_mock, engine_mock

    def _engine(self, *rows):
        return {"ok": True, "visuals": [{"id": f"p1/{vid}", "status": status, **extra}
                                        for vid, status, extra in rows]}

    _REASONS = {"UNSUPPORTED": {"opaque_visual", "unknown_aggregation", "no_projections",
                                 "unresolvable_bindings"},
                "BUDGET": {"budget_exhausted"}, "N/A": {"non_data_visual"},
                "EMPTY": {"no_rows_returned"}}

    def _assert_reason_contract(self, out):
        for row in out["visuals"]:
            if row["status"] in self._REASONS:
                self.assertIn(row.get("reason"), self._REASONS[row["status"]], row)
            else:
                self.assertNotIn("reason", row, row)
            self.assertNotIn("_pid", row)

    def test_opaque_visuals_report_reason(self):
        visuals = {"v1": {}, "v2": "[]", "v3": "42", "v4": '"x"', "v5": "null",
                   "v6": {"visual": []}}
        ws, project = self._workspace({"p1": ("Synthetic", visuals)})
        out, spend_mock, _b, port_mock, engine_mock = self._run(ws, project)
        self.assertEqual([r["visual"] for r in out["visuals"]], list(visuals))
        self.assertEqual([(r["status"], r["reason"], r["coverage"]) for r in out["visuals"]],
                         [("UNSUPPORTED", "opaque_visual", "NONE")] * len(visuals))
        self.assertEqual(out["summary"], {"executed": {}, "not_executed": {"UNSUPPORTED": len(visuals)}})
        self.assertEqual(out["outcome"], {"version": 1, "status": "BLOCKED",
                                          "code": "INCONCLUSIVE_EVIDENCE", "exit_code": 3})
        spend_mock.assert_not_called()
        port_mock.assert_not_called()
        engine_mock.assert_not_called()
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_unsupported_table_reasons_and_supported_control(self):
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": _table(_agg("Sales", "Amount", 99)),
            "v2": {"visual": {"visualType": "tableEx", "query": {"queryState": {}}}},
            "v3": _table({"Bogus": {}}),
            "v4": _table(_column("Sales", "Region")),
        })})
        out, _s, _b, _p, engine_mock = self._run(
            ws, project, engine=self._engine(("v4", "OK", {})))
        rows = {r["visual"]: r for r in out["visuals"]}
        self.assertEqual((rows["v1"]["status"], rows["v1"]["reason"], rows["v1"]["type"]),
                         ("UNSUPPORTED", "unknown_aggregation", "tableEx"))
        self.assertEqual((rows["v2"]["status"], rows["v2"]["reason"]),
                         ("UNSUPPORTED", "no_projections"))
        self.assertEqual((rows["v3"]["status"], rows["v3"]["reason"]),
                         ("UNSUPPORTED", "unresolvable_bindings"))
        self.assertEqual(rows["v4"]["status"], "OK")
        self.assertNotIn("reason", rows["v4"])
        items = engine_mock.call_args[0][1]["visuals"]
        self.assertEqual([i["id"] for i in items], ["p1/v4"])
        self.assertIn("SUMMARIZECOLUMNS", items[0]["dax"])
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_isolated_empty_is_blocked_not_pass(self):
        from pbz import evidence
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        out, _s, _b, _p, _e = self._run(ws, project, engine=self._engine(("v1", "EMPTY", {})))
        row = out["visuals"][0]
        self.assertEqual((row["status"], row["reason"], row["coverage"]),
                         ("EMPTY", "no_rows_returned", "FULL"))
        self.assertEqual(out["summary"], {"executed": {"EMPTY": 1}, "not_executed": {}})
        self.assertEqual(out["outcome"]["status"], "BLOCKED")
        self.assertEqual(out["outcome"]["code"], "INCONCLUSIVE_EVIDENCE")
        self.assertEqual(out["outcome"]["exit_code"], 3)
        stage, summary = evidence.summarize("smoke", None, out)
        self.assertEqual((stage, summary["outcome"], summary["executed"]),
                         ("EXECUTED", "INCOMPLETE", True))
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_ok_plus_empty_and_multiple_empty_are_blocked(self):
        for visuals, rows in (
                ({"v1": _card(), "v2": _card()}, (("v1", "OK", {}), ("v2", "EMPTY", {}))),
                ({"v1": _card(), "v2": _card()}, (("v1", "EMPTY", {}), ("v2", "EMPTY", {})))):
            with self.subTest(rows=rows):
                ws, project = self._workspace({"p1": ("Synthetic", visuals)})
                out, _s, _b, _p, _e = self._run(ws, project, engine=self._engine(*rows))
                self.assertEqual(out["outcome"]["status"], "BLOCKED")
                self.assertEqual(out["outcome"]["code"], "INCONCLUSIVE_EVIDENCE")
                self.assertEqual(out["summary"]["not_executed"], {})
                self.assertEqual(out["budget"],
                                 {"used_today": 1, "limit": 50, "remaining": 49})
                self._assert_reason_contract(out)

    def test_empty_with_invalid_class_is_protocol_error_without_reason(self):
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        out, _s, _b, _p, _e = self._run(
            ws, project, engine=self._engine(("v1", "EMPTY", {"class": "NOPE"})))
        self.assertEqual(out["visuals"][0]["status"], "PROTOCOL_ERROR")
        self.assertNotIn("reason", out["visuals"][0])
        self.assertEqual(out["outcome"]["status"], "FAILED")
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_budget_stop_reports_complete_rows(self):
        from pbz import evidence
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": _card(), "v2": _card(), "v3": _card(),
            "v4": {"visual": {"visualType": "textbox"}},
            "v5": {},
        })})
        spend = Mock(side_effect=[True, False])
        out, spend_mock, _b, _p, engine_mock = self._run(
            ws, project, spend=spend, engine=self._engine(("v1", "OK", {})),
            budget={"used_today": 50, "limit": 50, "remaining": 0})
        self.assertEqual(spend_mock.call_count, 2)
        self.assertEqual([i["id"] for i in engine_mock.call_args[0][1]["visuals"]], ["p1/v1"])
        self.assertEqual([(r["visual"], r["status"]) for r in out["visuals"]],
                         [("v1", "OK"), ("v2", "BUDGET"), ("v3", "BUDGET"),
                          ("v4", "N/A"), ("v5", "UNSUPPORTED")])
        rows = {r["visual"]: r for r in out["visuals"]}
        self.assertEqual(rows["v2"]["reason"], "budget_exhausted")
        self.assertEqual(rows["v3"]["reason"], "budget_exhausted")
        self.assertEqual(rows["v4"]["reason"], "non_data_visual")
        self.assertEqual(rows["v5"]["reason"], "opaque_visual")
        self.assertEqual(out["summary"]["not_executed"],
                         {"BUDGET": 2, "N/A": 1, "UNSUPPORTED": 1})
        self.assertEqual(out["status"], "BUDGET")
        self.assertEqual(out["outcome"], {"version": 1, "status": "BLOCKED",
                                          "code": "BUDGET", "exit_code": 3})
        self.assertEqual(out["budget"], {"used_today": 50, "limit": 50, "remaining": 0})
        self._assert_reason_contract(out)
        stage, summary = evidence.summarize("smoke", None, out)
        self.assertEqual((stage, summary), ("EXECUTED", {"outcome": "BLOCKED",
                                                         "status": "BUDGET", "executed": False}))

    def test_first_charge_refused_complete_payload(self):
        from pbz import evidence
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card(), "v2": _card()})})
        spend = Mock(return_value=False)
        out, spend_mock, _b, port_mock, engine_mock = self._run(
            ws, project, spend=spend, budget={"used_today": 50, "limit": 50, "remaining": 0})
        self.assertEqual(spend_mock.call_count, 1)
        port_mock.assert_not_called()
        engine_mock.assert_not_called()
        self.assertEqual([r["status"] for r in out["visuals"]], ["BUDGET", "BUDGET"])
        self.assertEqual(out["summary"], {"executed": {}, "not_executed": {"BUDGET": 2}})
        self.assertEqual(out["budget"], {"used_today": 50, "limit": 50, "remaining": 0})
        self._assert_reason_contract(out)
        self.assertEqual(out["outcome"]["code"], "BUDGET")
        stage, summary = evidence.summarize("smoke", None, out)
        self.assertEqual((stage, summary["outcome"], summary["executed"]),
                         ("EXECUTED", "BLOCKED", False))

    def test_multi_page_and_page_filter_budget_rows(self):
        pages = {"p1": ("One", {"v1": _card(), "v2": _card()}),
                 "p2": ("Two", {"v3": _card()})}
        ws, project = self._workspace(pages)
        spend = Mock(side_effect=[True, False])
        out, spend_mock, _b, _p, _e = self._run(
            ws, project, spend=spend, engine=self._engine(("v1", "OK", {})))
        self.assertEqual(spend_mock.call_count, 2)
        self.assertEqual([(r["page"], r["visual"], r["status"]) for r in out["visuals"]],
                         [("One", "v1", "OK"), ("One", "v2", "BUDGET"), ("Two", "v3", "BUDGET")])
        ws, project = self._workspace(pages)
        spend = Mock(return_value=True)
        out, spend_mock, _b, _p, engine_mock = self._run(
            ws, project, spend=spend, page="Two",
            engine={"ok": True, "visuals": [{"id": "p2/v3", "status": "OK"}]})
        self.assertEqual(spend_mock.call_count, 1)
        self.assertEqual([(r["page"], r["visual"]) for r in out["visuals"]], [("Two", "v3")])
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_all_non_executable_shows_budget_without_spending(self):
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": {"visual": {"visualType": "textbox"}}, "v2": {}})})
        out, spend_mock, _b, port_mock, engine_mock = self._run(ws, project)
        spend_mock.assert_not_called()
        port_mock.assert_not_called()
        engine_mock.assert_not_called()
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self.assertEqual([r["status"] for r in out["visuals"]], ["N/A", "UNSUPPORTED"])
        self.assertEqual(out["outcome"]["code"], "INCONCLUSIVE_EVIDENCE")
        self._assert_reason_contract(out)

    def test_zero_visual_page_shows_budget(self):
        ws, project = self._workspace({"p1": ("Synthetic", {})})
        out, spend_mock, _b, port_mock, engine_mock = self._run(ws, project)
        spend_mock.assert_not_called()
        port_mock.assert_not_called()
        engine_mock.assert_not_called()
        self.assertEqual(out["visuals"], [])
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self.assertEqual(out["outcome"]["status"], "SUCCEEDED")

    def test_snapshot_ordering_across_spend_loop(self):
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": _card(), "v2": _card(), "v3": _card()})})
        parent = Mock()
        parent.spend.side_effect = [True, True, False]
        parent.budget_status.return_value = {"used_today": 50, "limit": 50, "remaining": 0}
        parent.require_port.return_value = 1
        parent.engine_call.return_value = self._engine(("v1", "OK", {}), ("v2", "OK", {}))
        with patch("pbz.checks.spend", parent.spend),              patch("pbz.checks.budget_status", parent.budget_status, create=True),              patch("pbz.desktop.require_port", parent.require_port),              patch("pbz.smoke.engine_call", parent.engine_call):
            out = smoke.run(ws, project)
        order = [name for name, _args, _kwargs in parent.mock_calls]
        self.assertEqual(order, ["spend", "spend", "spend", "budget_status",
                                 "require_port", "engine_call"])
        self.assertEqual(out["budget"], {"used_today": 50, "limit": 50, "remaining": 0})
        self.assertEqual([r["status"] for r in out["visuals"]], ["OK", "OK", "BUDGET"])
        self._assert_reason_contract(out)

    def _seed_state(self, ws, counter):
        os.makedirs(ws.private, exist_ok=True)
        path = Path(ws.private) / "state.json"
        path.write_text(json.dumps({"day": dt.date.today().isoformat(), "smoke": counter}))
        return path

    def test_real_budget_integration_and_policy_limit(self):
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        state = self._seed_state(ws, 49)
        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.smoke.engine_call", return_value=self._engine(("v1", "OK", {}))):
            out = smoke.run(ws, project)
        self.assertEqual(out["budget"], {"used_today": 50, "limit": 50, "remaining": 0})
        self.assertEqual(json.loads(state.read_text())["smoke"], 50)
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 50, "limit": 50, "remaining": 0})
        self.assertEqual(json.loads(state.read_text())["smoke"], 50)
        pbz_dir = Path(ws.root) / ".pbz"
        pbz_dir.mkdir(exist_ok=True)
        (pbz_dir / "policy.json").write_text(json.dumps({"budgets": {"smoke_runs_per_day": 7}}))
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 50, "limit": 7, "remaining": 0})

    def test_budget_status_units(self):
        ws, _project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 0, "limit": 50, "remaining": 50})
        self.assertFalse((Path(ws.private) / "state.json").exists())
        os.makedirs(ws.private, exist_ok=True)
        stale = Path(ws.private) / "state.json"
        stale.write_text(json.dumps({"day": "2000-01-01", "smoke": 49}))
        before = stale.read_bytes()
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 0, "limit": 50, "remaining": 50})
        self.assertEqual(stale.read_bytes(), before)
        valid = self._seed_state(ws, 3)
        before = valid.read_bytes()
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 3, "limit": 50, "remaining": 47})
        self.assertEqual(valid.read_bytes(), before)
        state = self._seed_state(ws, 60)
        before = state.read_bytes()
        self.assertEqual(checks.budget_status(ws, "smoke"),
                         {"used_today": 60, "limit": 50, "remaining": 0})
        self.assertEqual(state.read_bytes(), before)
        state.write_text("{")
        with self.assertRaises(common.PbzError) as caught:
            checks.budget_status(ws, "smoke")
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_counter_validation_refuses_before_charge(self):
        for counter in (True, -1, 1.5, "49"):
            with self.subTest(counter=counter):
                ws, _project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
                state = self._seed_state(ws, counter)
                before = state.read_bytes()
                with self.assertRaises(common.PbzError) as caught:
                    checks.spend(ws, "smoke")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(state.read_bytes(), before)
                with self.assertRaises(common.PbzError) as caught:
                    checks.budget_status(ws, "smoke")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(state.read_bytes(), before)

    def test_malformed_state_refuses_run_without_spending(self):
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": {"visual": {"visualType": "textbox"}}})})
        self._seed_state(ws, True)
        with patch("pbz.desktop.require_port") as port_mock, \
             patch("pbz.smoke.engine_call") as engine_mock:
            with self.assertRaises(common.PbzError) as caught:
                smoke.run(ws, project)
        self.assertEqual(caught.exception.code, "REFUSED")
        port_mock.assert_not_called()
        engine_mock.assert_not_called()

    def test_snapshot_refusal_after_spend_propagates(self):
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        spend = Mock(return_value=True)
        with patch("pbz.checks.spend", spend), \
             patch("pbz.checks.budget_status", create=True,
                   side_effect=common.PbzError("REFUSED", "checks state is malformed")), \
             patch("pbz.desktop.require_port") as port_mock, \
             patch("pbz.smoke.engine_call") as engine_mock:
            with self.assertRaises(common.PbzError) as caught:
                smoke.run(ws, project)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(spend.call_count, 1)
        port_mock.assert_not_called()
        engine_mock.assert_not_called()

    def test_error_controls(self):
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card()})})
        out, _s, _b, _p, _e = self._run(
            ws, project, engine=self._engine(("v1", "ERROR", {"class": "SYNTAX"})))
        self.assertEqual((out["visuals"][0]["status"], out["visuals"][0]["class"]),
                         ("ERROR", "SYNTAX"))
        self.assertNotIn("reason", out["visuals"][0])
        self.assertEqual((out["outcome"]["status"], out["outcome"]["code"], out["outcome"]["exit_code"]),
                         ("FAILED", "ASSERTION_FAILED", 1))
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card(), "v2": _card()})})
        out, _s, _b, _p, _e = self._run(
            ws, project, engine=self._engine(("v1", "ERROR", {"class": "SYNTAX"}),
                                             ("v2", "EMPTY", {})))
        self.assertEqual(out["outcome"]["status"], "FAILED")
        self._assert_reason_contract(out)

    def test_fault_plus_budget_precedence(self):
        for fault in ("ERROR", "PROTOCOL_ERROR"):
            with self.subTest(fault=fault):
                ws, project = self._workspace({"p1": ("Synthetic", {"v1": _card(), "v2": _card()})})
                rows = (("v1", "ERROR", {"class": "SYNTAX"}),) if fault == "ERROR" else ()
                spend = Mock(side_effect=[True, False])
                out, _sm, _b, _p, _e = self._run(
                    ws, project, spend=spend, engine=self._engine(*rows),
                    budget={"used_today": 50, "limit": 50, "remaining": 0})
                self.assertEqual(out["visuals"][0]["status"], fault)
                self.assertEqual(out["visuals"][1]["status"], "BUDGET")
                self.assertEqual((out["outcome"]["status"], out["outcome"]["code"]),
                                 ("BLOCKED", "BUDGET"))
                self.assertEqual(out["budget"],
                                 {"used_today": 50, "limit": 50, "remaining": 0})
                self.assertEqual(out["outcome"]["exit_code"], 3)
                self._assert_reason_contract(out)

    def test_partial_ok_control_unchanged(self):
        visual = _visual([{"type": "TopN", "filter": {"From": [], "Where": [
            {"Condition": {"In": {"Table": {}}}}]}}])
        ws, project = self._workspace({"p1": ("Synthetic", {"v1": visual})})
        out, _s, _b, _p, engine_mock = self._run(ws, project, engine=self._engine(("v1", "OK", {})))
        self.assertEqual((out["visuals"][0]["status"], out["visuals"][0]["coverage"]),
                         ("OK", "PARTIAL"))
        self.assertEqual(out["outcome"]["code"], "INCONCLUSIVE_EVIDENCE")
        self.assertIn("SUMMARIZECOLUMNS", engine_mock.call_args[0][1]["visuals"][0]["dax"])
        self.assertEqual(out["budget"], {"used_today": 1, "limit": 50, "remaining": 49})
        self._assert_reason_contract(out)

    def test_evidence_additive_fields_and_privacy(self):
        from pbz import evidence
        base = {"verb": "smoke", "summary": {"executed": {"OK": 1, "EMPTY": 1},
                                             "not_executed": {"UNSUPPORTED": 1}},
                "visuals": [{"status": "OK", "coverage": "FULL"},
                            {"status": "EMPTY", "coverage": "FULL"},
                            {"status": "UNSUPPORTED", "coverage": "NONE"}]}
        enriched = json.loads(json.dumps(base))
        enriched["visuals"][1]["reason"] = "no_rows_returned"
        enriched["visuals"][2]["reason"] = "opaque_visual"
        enriched["budget"] = {"used_today": 2, "limit": 50, "remaining": 48}
        self.assertEqual(evidence.summarize("smoke", None, base),
                         evidence.summarize("smoke", None, enriched))
        sentinel = "SENTINEL-N12"
        ws, project = self._workspace({"p1": ("Synthetic", {
            "v1": _table(_agg("Sales", sentinel, 99))})})
        out, _s, _b, _p, _e = self._run(ws, project)
        diagnostics = json.dumps({"reason": out["visuals"][0]["reason"], "budget": out["budget"]})
        self.assertNotIn(sentinel, diagnostics)


class SmokePageReadTests(unittest.TestCase):
    def test_a_smoke_1_selected_page_reads_and_error_order(self):
        textbox = '{"visual":{"visualType":"textbox"}}'
        ws, project = build_smoke_fixture(self, visual_text=textbox)
        definition = Path(project.mirror_report) / "definition"
        (definition / "report.json").write_text("{}", encoding="utf-8")
        pages = definition / "pages"

        def visual(pid, vid, src):
            path = pages / pid / "visuals" / vid / "visual.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(src, encoding="utf-8")
            return path

        for pid in ("p1", "p2", "p3", "p4"):
            page = pages / pid / "page.json"
            page.parent.mkdir(exist_ok=True)
            page.write_text(json.dumps({"name": pid, "displayName": pid}), encoding="utf-8")
            for vid in ("v1", "v2", "v3", "vA", "vB"):
                visual(pid, vid, textbox)

        with patch.object(smoke, "_read_pbir", wraps=smoke._read_pbir) as read:
            baseline = smoke.run(ws, project, page="p1")
        self.assertEqual(baseline["summary"], {"executed": {}, "not_executed": {"N/A": 5}})
        self.assertEqual(baseline["visuals"], [
            {"page": "p1", "visual": vid, "type": "textbox", "status": "N/A",
             "coverage": "NONE", "reason": "non_data_visual"}
            for vid in ("v1", "v2", "v3", "vA", "vB")
        ])
        with self.subTest(metric="reads"):
            self.assertEqual(read.call_count, 10, "A-smoke-1 PBIR reads")
            expected_paths = ([definition / "report.json"] + list(pages.glob("*/page.json"))
                              + list((pages / "p1").glob("visuals/*/visual.json")))
            self.assertCountEqual([Path(call.args[0]) for call in read.call_args_list], expected_paths)
        bad_unselected = visual("p2", "v1", "{")
        with self.subTest(parity="unselected visual narrowing"):
            try:
                actual = smoke.run(ws, project, page="p1")
            except common.PbzError as exc:
                self.fail(f"A-smoke-1 selected run read an unselected invalid visual: {exc}")
            self.assertEqual(actual, baseline)
        bad_unselected.write_text(textbox, encoding="utf-8")

        bad_a = visual("p1", "vA", "{")
        bad_b = visual("p1", "vB", "{")
        list_names = smoke.list_names

        def ordered(path):
            if Path(path) == pages / "p1" / "visuals":
                return ["v1", "vB", "vA", "v2", "v3"]
            return list_names(path)

        for first_visual, expected in (
            (textbox, bad_b), ('{"visual":{"visualType":"slicer"}}', bad_a),
        ):
            with self.subTest(first_visual=first_visual):
                visual("p1", "v1", first_visual)
                with patch.object(smoke, "list_names", ordered):
                    with self.assertRaises(common.PbzError) as caught:
                        smoke.run(ws, project, page="p1")
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("INVALID", expected.relative_to(definition.parent.parent).as_posix()))


class SmokeFixtureBuilderProbeTests(unittest.TestCase):
    """T33-8 red probe: module-level builder, no cross-class borrowing."""

    def test_smoke_fixture_is_module_level(self):
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertFalse("SmokeHonestyTests._smoke" + "_fixture" in src, "cross-class borrowing")
        self.assertTrue("def build_smoke_fixture" in src, "module-level builder missing")


if __name__ == "__main__":
    unittest.main()
