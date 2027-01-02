"""Probe mirror allowlist regressions: python tests/test_checks.py."""
import ast
import datetime as dt
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from pbz import checks, engine, synthtest
from pbz.common import PbzError


class ProbeChecksTests(unittest.TestCase):
    def test_default_columns_use_exact_then_casefold_match(self):
        ws = SimpleNamespace(private="private")
        project = SimpleNamespace(mirror_model="mirror/Canary.SemanticModel")
        def table(name, *columns):
            return SimpleNamespace(name=name, columns={c: SimpleNamespace(name=c) for c in columns})

        model = SimpleNamespace(tables={
            "SalesArchive": table("SalesArchive", "Archived"),
            "Sales": table("Sales", "Amount", "Units", "Cost"),
            "SALES": table("SALES", "Other", "Channel"),
        })
        def call(verb, req, timeout):
            response = {"ok": True, "verb": "probe", "table": req["table"],
                        "extra_field": "synthetic sentinel",
                        "columns": [{"column": c, "type": "double", "has_blanks": True} for c in req["columns"]]}
            return engine._project(verb, response, req)
        with patch.object(checks.policy_mod, "load", return_value={"disclosure": "strict"}), \
                patch.object(checks, "spend", return_value=True), \
                patch.object(checks.desktop, "require_port", return_value=1234), \
                patch.object(checks.tmdl, "load_model", return_value=model), \
                patch.object(checks, "engine_call", side_effect=call) as called:
            for name, requested, resolved, columns in (
                ("sales", None, "Sales", ["Amount", "Units", "Cost"]),
                ("SALES", None, "SALES", ["Other", "Channel"]),
                ("Sales", ["Cost", "Amount"], "Sales", ["Cost", "Amount"]),
            ):
                with self.subTest(name=name, requested=requested):
                    out = checks.probe(ws, project, name, requested)
                    called.assert_called_with("probe", {
                        "private_dir": ws.private, "port": 1234, "table": resolved,
                        "disclosure": "strict", "columns": columns,
                    }, timeout=300)
                    self.assertEqual(out["columns"], [
                        {"column": c, "type": "double", "has_blanks": True} for c in columns])
                    self.assertNotIn("extra_field", out)

            before = called.call_count
            for name in ("Sale", "unknown"):
                with self.subTest(name=name):
                    with self.assertRaises(PbzError) as caught:
                        checks.probe(ws, project, name, None)
                    self.assertEqual(caught.exception.code, "NOT_FOUND")
            self.assertEqual(called.call_count, before)
            out = checks.probe(ws, project, "unknown", ["Explicit"])
            called.assert_called_with("probe", {
                "private_dir": ws.private, "port": 1234, "table": "unknown",
                "disclosure": "strict", "columns": ["Explicit"],
            }, timeout=300)
            self.assertEqual(out["table"], "unknown")
            self.assertEqual(out["columns"][0]["column"], "Explicit")

    def test_probe_propagates_engine_error(self):
        ws = SimpleNamespace(private="private")
        project = SimpleNamespace(mirror_model="mirror/Canary.SemanticModel")
        with patch.object(checks.policy_mod, "load", return_value={}), \
                patch.object(checks, "spend", return_value=True), \
                patch.object(checks.desktop, "require_port", return_value=1234), \
                patch.object(checks.tmdl, "load_model", return_value=SimpleNamespace(tables={})), \
                patch.object(checks, "engine_call", return_value={"ok": False, "class": "REFUSED"}):
            with self.assertRaises(PbzError) as caught:
                checks.probe(ws, project, "Sales", ["Amount"])
            self.assertEqual(caught.exception.code, "REFUSED")

    def test_probe_propagates_unavailable_desktop(self):
        project = SimpleNamespace(mirror_model="mirror/Canary.SemanticModel")
        model = SimpleNamespace(tables={
            "Sales": SimpleNamespace(name="Sales", columns={"Amount": SimpleNamespace(name="Amount")}),
        })
        unavailable = PbzError("ENGINE_UNAVAILABLE", "open the project in Desktop first")
        with patch.object(checks.policy_mod, "load", return_value={}), \
                patch.object(checks, "spend", return_value=True), \
                patch.object(checks.tmdl, "load_model", return_value=model), \
                patch.object(checks.desktop, "require_port", side_effect=unavailable), \
                patch.object(checks, "engine_call") as called:
            with self.assertRaises(PbzError) as caught:
                checks.probe(SimpleNamespace(private="private"), project, "Sales", ["Amount"])
            self.assertIs(caught.exception, unavailable)
            called.assert_not_called()


class AdapterVerdictTests(unittest.TestCase):
    def test_filter_independent_forwards_explicit_zero_tol(self):
        rewritten, err = checks._rewrite({
            "id": "fi", "kind": "filter_independent",
            "expr": "[Total Sales]", "column": "'Customer'[Segment]", "tol": 0,
        })
        self.assertIsNone(err)
        self.assertEqual(rewritten["kind"], "equal")
        self.assertEqual(rewritten["tol"], 0)
        self.assertIn("REMOVEFILTERS('Customer'[Segment])", rewritten["right"])

    def test_filter_independent_omitted_tol_stays_omitted(self):
        rewritten, err = checks._rewrite({
            "id": "fi", "kind": "filter_independent",
            "expr": "[Total Sales]", "column": "'Customer'[Segment]",
        })
        self.assertIsNone(err)
        self.assertNotIn("tol", rewritten)

    def test_refresh_keeps_unsupported(self):
        ws = SimpleNamespace(private="private")
        project = SimpleNamespace(name="Canary")
        with patch.object(checks.desktop, "require_port", return_value=1), \
                patch.object(checks, "engine_call", return_value={"ok": True, "status": "UNSUPPORTED"}):
            out = checks.refresh(ws, project, ["Sales"])
        self.assertEqual(out["status"], "UNSUPPORTED")
        self.assertEqual(out["verb"], "refresh")


class SpendValidationTests(unittest.TestCase):
    """A-checks-4: spend() charges only a non-negative integer; both zero branches keep their behavior."""

    BUDGET = 3

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = SimpleNamespace(private=os.path.join(self.tmp.name, "private"), root=self.tmp.name)
        self.state = os.path.join(self.ws.private, "state.json")
        p = patch.object(checks.policy_mod, "load", return_value={"budgets": {"probes_per_day": self.BUDGET}})
        p.start()
        self.addCleanup(p.stop)

    def _seed(self, probes: int) -> bytes:
        os.makedirs(self.ws.private, exist_ok=True)
        data = json.dumps({"day": dt.date.today().isoformat(), "checks": 0, "probes": probes,
                           "snapshot_queries": 0, "smoke": 0,
                           "ledger": {"constants": {}, "authored": []}}).encode("utf-8")
        with open(self.state, "wb") as handle:
            handle.write(data)
        return data

    def _bytes(self) -> bytes:
        with open(self.state, "rb") as handle:
            return handle.read()

    def _spend(self, n):
        real = checks._save_state
        saves = []

        def spy(ws, st):
            saves.append(dict(st))
            return real(ws, st)

        with patch.object(checks, "_save_state", side_effect=spy):
            result = checks.spend(self.ws, "probes", n)
        return result, saves

    def test_invalid_increments_are_refused_without_writing(self):
        for n in (-1, True, 1.5, "1"):
            before = self._seed(1)
            with patch.object(checks, "_save_state", wraps=checks._save_state) as saved:
                with self.assertRaises(PbzError) as caught:
                    checks.spend(self.ws, "probes", n)
            self.assertEqual(caught.exception.code, "BAD_REQUEST", repr(n))
            self.assertEqual(caught.exception.detail, "n must be a non-negative integer", repr(n))
            self.assertEqual(saved.call_count, 0, repr(n))
            self.assertEqual(self._bytes(), before, repr(n))

    def test_zero_within_budget_returns_true_and_saves(self):
        for probes in (2, self.BUDGET):
            self._seed(probes)
            result, saves = self._spend(0)
            self.assertIs(result, True)
            self.assertEqual(len(saves), 1)
            self.assertEqual(saves[0]["probes"], probes)
            self.assertEqual(json.loads(self._bytes())["probes"], probes)

    def test_zero_over_budget_returns_false_before_saving(self):
        before = self._seed(self.BUDGET + 2)
        result, saves = self._spend(0)
        self.assertIs(result, False)
        self.assertEqual(saves, [])
        self.assertEqual(self._bytes(), before)

    def test_positive_charges_at_and_above_the_limit(self):
        self._seed(self.BUDGET - 1)
        result, saves = self._spend(1)
        self.assertIs(result, True)
        self.assertEqual(len(saves), 1)
        self.assertEqual(json.loads(self._bytes())["probes"], self.BUDGET)
        for probes in (self.BUDGET, self.BUDGET + 2):
            before = self._seed(probes)
            result, saves = self._spend(1)
            self.assertIs(result, False)
            self.assertEqual(saves, [])
            self.assertEqual(self._bytes(), before)


class ExactInt64EqualTests(unittest.TestCase):
    def test_exact_int64_at_tol_zero(self):
        # Numbers exceeding 2^53 (9007199254740992) lose precision when cast to double
        a = 9007199254740993
        b = 9007199254740992
        self.assertFalse(synthtest._same(a, b, tol=0.0))
        self.assertTrue(synthtest._same(a, a, tol=0.0))

    def test_exact_int64_vs_float_at_tol_zero(self):
        # Int vs float at tol == 0
        self.assertTrue(synthtest._same(1, 1.0, tol=0.0))
        self.assertFalse(synthtest._same(1, 1.5, tol=0.0))
        self.assertFalse(synthtest._same(9007199254740993, 9007199254740992.0, tol=0.0))
        self.assertTrue(synthtest._same(9007199254740992, 9007199254740992.0, tol=0.0))

    def test_large_int_vs_float_no_overflow(self):
        # Extremely large ints beyond float range must not raise OverflowError
        self.assertFalse(synthtest._same(10**400, 1.0, tol=0.0))
        self.assertFalse(synthtest._same(1.0, 10**400, tol=0.0))

    def test_signed_zero_at_tol_zero(self):
        # +0.0 and -0.0 compare equal
        self.assertTrue(synthtest._same(0.0, -0.0, tol=0.0))
        self.assertTrue(synthtest._same(0, -0.0, tol=0.0))

    def test_nan_at_tol_zero(self):
        # NaN is never equal to NaN or any other value
        nan = float("nan")
        self.assertFalse(synthtest._same(nan, nan, tol=0.0))
        self.assertFalse(synthtest._same(nan, 0.0, tol=0.0))
        self.assertFalse(synthtest._same(0.0, nan, tol=0.0))

    def test_regression_tol_greater_than_zero_unchanged(self):
        # For tol > 0, relative tolerance comparison is preserved
        a = 9007199254740993
        b = 9007199254740992
        self.assertTrue(synthtest._same(a, b, tol=1e-9))
        self.assertTrue(synthtest._same(100.0, 100.01, tol=0.01))
        self.assertFalse(synthtest._same(100.0, 100.01, tol=0.00001))


class NoBlankKeysKeepfiltersTests(unittest.TestCase):
    def test_no_blank_keys_wraps_predicate_in_keepfilters(self):
        ws = SimpleNamespace(private="private", root="root")
        project = SimpleNamespace(name="Canary", mirror_model="mirror/Canary.SemanticModel")
        col = SimpleNamespace(name="Region", data_type="string", table="Sales")
        table = SimpleNamespace(name="Sales", column=lambda name: col if name == "Region" else None, partitions=[])
        model = SimpleNamespace(tables={"Sales": table}, column=lambda t, c: col if t == "Sales" and c == "Region" else None)
        calls = []
        def fake_query(ws, project, dax, max_rows):
            calls.append(dax)
            return {"columns": ["n", "o"], "rows": [[100, 0]], "truncated": False}
        with patch.object(synthtest.synth, "build_info",
                             return_value={"profile": "standard", "built": dt.datetime.now().isoformat()}), \
                patch.object(synthtest, "_stale", return_value=False), \
                patch.object(synthtest.synth, "synth_project", return_value=SimpleNamespace(model_dir="dummy")), \
                patch.object(synthtest.synth, "fake_dax_tokens", side_effect=lambda m, expr: expr), \
                patch.object(synthtest.tmdl, "load_model", return_value=model), \
                patch.object(synthtest, "QUERY", side_effect=fake_query):
            chk = {"id": "nbk", "kind": "no_blank_keys", "column": "'Sales'[Region]", "where": ["'Sales'[Amount] > 0"]}
            spec = {"checks": [chk]}
            res = synthtest.check(ws, project, spec)
            self.assertEqual(res["results"][0]["status"], "PASS")
            self.assertTrue(any("KEEPFILTERS('Sales'[Region] = \"\")" in c for c in calls), f"Calls did not wrap in KEEPFILTERS: {calls}")

    def test_no_blank_keys_counterexample_wraps_predicate_in_keepfilters(self):
        ws = SimpleNamespace(private="private", root="root")
        project = SimpleNamespace(name="Canary", mirror_model="mirror/Canary.SemanticModel")
        col = SimpleNamespace(name="Region", data_type="string", table="Sales")
        table = SimpleNamespace(name="Sales", column=lambda name: col if name == "Region" else None, partitions=[])
        model = SimpleNamespace(tables={"Sales": table}, column=lambda t, c: col if t == "Sales" and c == "Region" else None)
        calls = []
        def fake_query(ws, project, dax, max_rows):
            calls.append(dax)
            if "ROW(" in dax:
                return {"columns": ["n", "o"], "rows": [[100, 5]], "truncated": False}
            return {"columns": ["Region"], "rows": [[""]], "truncated": False}
        with patch.object(synthtest.synth, "build_info",
                             return_value={"profile": "standard", "built": dt.datetime.now().isoformat()}), \
                patch.object(synthtest, "_stale", return_value=False), \
                patch.object(synthtest.synth, "synth_project", return_value=SimpleNamespace(model_dir="dummy")), \
                patch.object(synthtest.synth, "fake_dax_tokens", side_effect=lambda m, expr: expr), \
                patch.object(synthtest.tmdl, "load_model", return_value=model), \
                patch.object(synthtest, "QUERY", side_effect=fake_query):
            chk = {"id": "nbk", "kind": "no_blank_keys", "column": "'Sales'[Region]", "where": ["'Sales'[Amount] > 0"]}
            spec = {"checks": [chk]}
            res = synthtest.check(ws, project, spec)
            self.assertEqual(res["results"][0]["status"], "FAIL")
            self.assertEqual(res["results"][0]["offenders"], 5)
            self.assertEqual(len(calls), 2)
            self.assertTrue(any("CALCULATETABLE('Sales', KEEPFILTERS('Sales'[Region] = \"\"))" in c for c in calls),
                            f"Counterexample call did not wrap in KEEPFILTERS: {calls}")


class _ChecksHarness:
    """Synthetic real/mirror models plus a seeded state file for run_checks.

    The engine, desktop port, policy, and DPAPI key are patched seams; the
    accounting under test (direct, reached, known, authored, ledger) is the
    production code. The fixture table has no partition, so no partition
    source literals enter model_literals.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.private)
        self.ws = SimpleNamespace(private=self.private, root=self.tmp.name)
        self.real_dir = os.path.join(self.tmp.name, "real")
        self.mirror_dir = os.path.join(self.tmp.name, "mirror")
        self.project = SimpleNamespace(name="Synth", model_dir=self.real_dir,
                                       mirror_model=self.mirror_dir)
        self._reset()

    @staticmethod
    def _write_model(base, known=None, helper=None):
        tables = os.path.join(base, "definition", "tables")
        os.makedirs(tables, exist_ok=True)
        with open(os.path.join(base, "definition", "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("model Model\n\tculture: en-US\n")
        measures = ["\tmeasure Total = SUM(Sales[Amount])\n",
                    f"\tmeasure Helper = {helper or '[Total]'}\n"]
        if known is not None:
            measures.append(f"\tmeasure Known = {known}\n")
        columns = "".join(
            f"\tcolumn {name}\n\t\tdataType: {dtype}\n\t\tsourceColumn: {name}\n"
            for name, dtype in (("Amount", "double"), ("Segment", "string"), ("Year", "int64")))
        with open(os.path.join(tables, "Sales.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table Sales\n" + "".join(measures) + columns)

    def _seed_state(self, authored=(), constants=None):
        data = {"day": dt.date.today().isoformat(), "checks": 0, "probes": 0,
                "snapshot_queries": 0, "smoke": 0, "per_target": {},
                "ledger": {"constants": constants or {}, "authored": list(authored)}}
        with open(os.path.join(self.private, "state.json"), "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    def _reset(self, budget=3, known=None, helper=None, authored=(), constants=None):
        self.budget = budget
        self.engine_calls = []
        self._write_model(self.real_dir, known=known)
        self._write_model(self.mirror_dir, helper=helper)
        self._seed_state(authored=authored, constants=constants)

    def _run(self, spec_checks):
        def engine(verb, req, timeout=None):
            self.engine_calls.append(req)
            return {"ok": True,
                    "checks": [{"id": c["id"], "status": "PASS"} for c in req["checks"]]}

        with patch.object(checks.policy_mod, "load",
                          return_value={"budgets": {"constants_per_target": self.budget}}), \
                patch.object(checks.desktop, "require_port", return_value=1), \
                patch.object(checks, "engine_call", side_effect=engine), \
                patch.object(checks.dpapi, "load_key", return_value=b"k" * 32):
            return checks.run_checks(self.ws, self.project, {"checks": spec_checks})

    @staticmethod
    def _additive(by, expr="[Total]"):
        return {"id": "a", "kind": "additive", "expr": expr, "by": by}

    @staticmethod
    def _nonblank(expr):
        return {"id": "a", "kind": "nonblank", "expr": expr}

    def _status(self, out):
        return out["results"][0]["status"]

    def _ledger(self):
        with open(os.path.join(self.private, "state.json"), encoding="utf-8") as handle:
            constants = json.load(handle)["ledger"]["constants"]
        return {th: [entry["h"] for entry in entries] for th, entries in constants.items()}

    def _ledger_hashes(self):
        return {h for hashes in self._ledger().values() for h in hashes}

    @staticmethod
    def _target(expr):
        return checks._h(checks._norm_expr(expr))


# A-checks-12: mirror validation and Desktop discovery precede charging.
class CheckPreflightTests(_ChecksHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.state = Path(self.private) / "state.json"
        self.spec = {"checks": [self._nonblank("[Total] + 98765")]}
        self.budgets = {}
        for name, seam in {
            "policy": patch.object(checks.policy_mod, "load", return_value={"budgets": self.budgets}),
            "port": patch.object(checks.desktop, "require_port", return_value=1234),
            "engine": patch.object(checks, "engine_call", return_value={
                "ok": True, "checks": [{"id": "a", "status": "PASS"}]}),
            "spend": patch.object(checks, "spend", wraps=checks.spend),
            "key": patch.object(checks.dpapi, "load_key", return_value=b"k" * 32),
        }.items():
            setattr(self, name, seam.start())
            self.addCleanup(seam.stop)

    def _check(self):
        return checks.run_checks(self.ws, self.project, self.spec)

    def _probe(self, table="Sales"):
        return checks.probe(self.ws, self.project, table, None)

    def _desktop_down(self, code="ENGINE_UNAVAILABLE"):
        self.port.side_effect = PbzError(code)

    def test_probe_desktop_failure_does_not_spend(self):
        self._desktop_down()
        before = self.state.read_bytes()
        with self.assertRaises(PbzError) as caught:
            self._probe()
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        with self.subTest("state"):
            self.assertEqual(self.state.read_bytes(), before)
        self.spend.assert_not_called()

    def test_probe_missing_mirror_table_does_not_spend(self):
        before = self.state.read_bytes()
        with self.assertRaises(PbzError) as caught:
            self._probe("Missing")
        self.assertEqual(caught.exception.code, "NOT_FOUND")
        with self.subTest("spend"):
            self.spend.assert_not_called()
        with self.subTest("state"):
            self.assertEqual(self.state.read_bytes(), before)
        self.port.assert_not_called()

    def test_probe_desktop_failure_precedes_exhausted_budget(self):
        self.budgets["probes_per_day"] = 0
        self._desktop_down()
        with self.assertRaises(PbzError) as caught:
            self._probe()
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.spend.assert_not_called()

    def test_probe_budget_response_preserves_shape(self):
        self.budgets["probes_per_day"] = 0
        before = self.state.read_bytes()
        self.assertEqual(self._probe(), {
            "verb": "probe", "status": "BUDGET",
            "note": "daily probe budget reached; the user can reset it",
        })
        self.engine.assert_not_called()
        self.assertEqual(self.state.read_bytes(), before)
        self.port.assert_called_once_with(self.project)

    def test_desktop_errors_leave_existing_state_byte_identical(self):
        for code in ("ENGINE_UNAVAILABLE", "ENGINE_MISMATCH"):
            with self.subTest(code=code):
                self._seed_state(authored=[self._target("42")])
                before = self.state.read_bytes()
                self._desktop_down(code)
                with self.assertRaises(PbzError) as caught:
                    self._check()
                self.assertEqual(caught.exception.code, code)
                self.engine.assert_not_called()
                self.assertEqual(self.state.read_bytes(), before)

    def test_desktop_failure_does_not_create_absent_state(self):
        self.state.unlink()
        self._desktop_down()
        with self.assertRaises(PbzError) as caught:
            self._check()
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertFalse(self.state.exists(), "Desktop preflight created state.json")

    def test_mixed_local_and_engine_batch_fails_before_charging(self):
        self.spec["checks"].insert(0, {"id": "local", "kind": "perf", "query": "EVALUATE {1}"})
        self._desktop_down()
        before = self.state.read_bytes()
        with patch.object(checks, "_perf_check", return_value={"id": "local", "status": "PASS"}):
            with self.assertRaises(PbzError) as caught:
                self._check()
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.engine.assert_not_called()
        self.assertEqual(self.state.read_bytes(), before)

    def test_local_only_batch_does_not_discover_desktop(self):
        self.spec = {"checks": [{"id": "local", "kind": "perf", "query": "EVALUATE {1}"}]}
        local = {"id": "local", "status": "PASS"}
        self._desktop_down()
        with patch.object(checks, "_perf_check", return_value=local):
            self.assertEqual(self._check()["results"], [local])
        self.port.assert_not_called()
        self.engine.assert_not_called()

    def test_potentially_bound_batch_with_local_outcome_still_discovers_desktop(self):
        # Unknown kinds fail spec validation. These valid kinds reach local
        # HUMAN_ONLY and unknown-token outcomes under the baseline ordering.
        self._desktop_down()
        for check in ({"id": "a", "kind": "rls", "expect": "EMPTY"},
                      self._nonblank('"«missing#1»"')):
            with self.subTest(kind=check["kind"]):
                self.spec = {"checks": [check]}
                with patch.object(checks, "_human_terminal", return_value=False):
                    with self.assertRaises(PbzError) as caught:
                        self._check()
                self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
                self.engine.assert_not_called()

    def test_desktop_failure_precedes_exhausted_check_budget(self):
        self.budgets["session_checks"] = 0
        self._desktop_down()
        with self.assertRaises(PbzError) as caught:
            self._check()
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.engine.assert_not_called()

    def test_success_charges_once_and_reuses_port(self):
        self.assertEqual(self._status(self._check()), "PASS")
        self.port.assert_called_once_with(self.project)
        self.engine.assert_called_once()
        verb, request = self.engine.call_args.args
        self.assertEqual(verb, "check")
        self.assertEqual(request["port"], 1234)
        state = json.loads(self.state.read_bytes())
        self.assertEqual(state["checks"], 1)
        self.assertEqual(state["per_target"], {self._target("[Total] + 98765"): 1})

    # T14-10: exhaustion controls.
    def test_one_check_budget_refuses_second_check_without_charging(self):
        self.budgets["session_checks"] = 1
        self.assertEqual(self._status(self._check()), "PASS")
        before = self.state.read_bytes()
        self.assertEqual(json.loads(before)["checks"], 1)
        self.assertEqual(self._status(self._check()), "BUDGET")
        self.engine.assert_called_once()
        self.assertEqual(self.engine.call_args.args[0], "check")
        self.assertEqual(self.state.read_bytes(), before)

    def test_zero_check_budget_refuses_first_check_without_charging(self):
        self.budgets["session_checks"] = 0
        self.assertEqual(self._status(self._check()), "BUDGET")
        self.engine.assert_not_called()
        state = json.loads(self.state.read_bytes())
        self.assertEqual(state["checks"], 0)
        self.assertEqual(state["per_target"], {})
        self.assertFalse(any(state["ledger"]["constants"].values()))

    def test_exhausted_check_budget_still_discovers_desktop(self):
        # A-checks-12 / T14-10: discovery runs even when no check can be sent.
        for limit in (0, 1):
            with self.subTest(session_checks=limit):
                self._seed_state()
                self.port.reset_mock()
                self.engine.reset_mock()
                self.budgets["session_checks"] = limit
                if limit:
                    self.assertEqual(self._status(self._check()), "PASS")
                self.assertEqual(self._status(self._check()), "BUDGET")
                self.assertEqual(self.engine.call_count, limit)
                self.assertEqual(self.port.call_count, limit + 1)


class LoadOnceTests(_ChecksHarness, unittest.TestCase):
    def test_run_checks_loads_pushed_definition_once(self):
        definition = os.path.join(self.real_dir, "definition")
        real_load = checks.tmdl.load_model
        pushed_loads = 0

        def load_model(path, *args, **kwargs):
            nonlocal pushed_loads
            if path == definition:
                pushed_loads += 1
            return real_load(path, *args, **kwargs)

        with patch.object(checks.tmdl, "load_model", load_model):
            out = self._run([self._additive(["[Total]"])])

        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(pushed_loads, 1)

    def test_model_literals_matches_with_supplied_model(self):
        self._reset(known='"known-lit"')
        loaded = checks.tmdl.load_model(os.path.join(self.real_dir, "definition"))
        literals = checks.model_literals(self.project, model=loaded)
        self.assertEqual(literals, checks.model_literals(self.project))
        self.assertIn("known-lit", literals)

    def test_model_literals_with_missing_definition(self):
        project = SimpleNamespace(model_dir=os.path.join(self.tmp.name, "missing"))
        self.assertEqual(checks.model_literals(project), set())
        with patch.object(checks.tmdl, "load_model", side_effect=AssertionError("unexpected model load")):
            self.assertEqual(checks.model_literals(project, model=checks.tmdl.Model()), set())


class ByAccountingTests(_ChecksHarness, unittest.TestCase):
    """A-checks-3: grouping (by) expressions are constant-accounted.

    Direct literals come from EXPR_FIELDS + where + by; reached literals
    come from EXPR_FIELDS + by. Target identity does not include by.
    """

    def test_by_direct_literals_charge_and_record(self):
        self._reset(budget=2)
        out = self._run([self._additive(['Sales[Segment] & "by-one"', "Sales[Amount] + 777001"])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger_hashes(), {checks._h("by-one"), checks._h("777001")})
        # The recorded by literals count against constants_per_target: a
        # third distinct by literal against the same target is refused.
        out = self._run([self._additive(['Sales[Segment] & "by-two"'])])
        self.assertEqual(self._status(out), "BUDGET")
        self.assertEqual(self._ledger_hashes(), {checks._h("by-one"), checks._h("777001")})

    def test_by_reached_literals_charge(self):
        # The literal lives only in the mirror Helper definition and in the
        # pre-existing authored ledger; it is reached through the by entry.
        self._reset(budget=1,
                    helper='IF(Sales[Segment] = "reached-by-guess", 1, 0)',
                    authored=[checks._h("reached-by-guess")])
        out = self._run([self._additive(["[Helper]"])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger_hashes(), {checks._h("reached-by-guess")})

    def test_by_distinct_repeat_threshold_and_rejection_atomicity(self):
        self._reset(budget=3)
        out = self._run([self._additive(['Sales[Segment] & "by-one"',
                                         'Sales[Segment] & "by-one"',
                                         'Sales[Segment] & "by-two"'])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger_hashes(), {checks._h("by-one"), checks._h("by-two")},
                         "a repeated by literal must be counted once")
        out = self._run([self._additive(['Sales[Segment] & "by-three"'])])
        self.assertEqual(self._status(out), "PASS")
        before = self._ledger()
        engine_before = len(self.engine_calls)
        out = self._run([self._additive(['Sales[Segment] & "by-four"',
                                         'Sales[Segment] & "by-five"'])])
        self.assertEqual(self._status(out), "BUDGET")
        self.assertEqual(self._ledger(), before,
                         "a BUDGET rejection must commit no new ledger entries")
        self.assertEqual(len(self.engine_calls), engine_before,
                         "a BUDGET rejection must not reach the engine")
        out = self._run([self._additive(['Sales[Segment] & "by-one"'])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger(), before,
                         "repeating a recorded by literal must dedup, not re-charge")

    def test_varying_by_does_not_reset_per_target_budget(self):
        self._reset(budget=2)
        out = self._run([self._additive(["Sales[Segment]", 'Sales[Segment] & "by-one"'])])
        self.assertEqual(self._status(out), "PASS")
        out = self._run([self._additive(["Sales[Year]", 'Sales[Segment] & "by-two"'])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual({th for th, hashes in self._ledger().items() if hashes},
                         {self._target("[Total]")},
                         "varying by must keep the same per-target ledger bucket")
        before = self._ledger()
        out = self._run([self._additive(["'Sales 2024'[Year]", 'Sales[Segment] & "by-three"'])])
        self.assertEqual(self._status(out), "BUDGET")
        self.assertEqual(self._ledger(), before)

    def test_legitimate_by_entries_charge_nothing(self):
        # Control: passes on the base by design. Bracketed and quoted names
        # with digits are not literals, and a reached literal that was never
        # authored charges nothing. A zero budget proves nothing was charged.
        self._reset(budget=0, helper='IF(Sales[Segment] = "reached-by-guess", 1, 0)')
        out = self._run([self._additive(["'Sales 2024'[Year]", "Sales[Segment]",
                                         "'Date'[Year]", "Sales[Year2024]", "[Helper]"])])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger_hashes(), set())
        self.assertEqual(len(self.engine_calls), 1)


class LiteralParityTests(_ChecksHarness, unittest.TestCase):
    """A-checks-11: one canonical extraction semantics on all four paths.

    Fullmatch token rule (a pure token is excluded; a string containing a
    token substring is charged whole), "" chargeable, numeric 0 and 1 free,
    0.0 and 00 charged by exact text, quoted "0" and "1" charged.
    """

    CASES = [
        ("pure token", '"«token#1»"', set()),
        ("embedded token", '"pre«token#1»post"', {"pre«token#1»post"}),
        ("empty string", '""', {""}),
        ("numeric zero", "0", set()),
        ("numeric one", "1", set()),
        ("numeric 0.0", "0.0", {"0.0"}),
        ("numeric 00", "00", {"00"}),
        ("quoted zero", '"0"', {"0"}),
        ("quoted one", '"1"', {"1"}),
    ]

    def test_constants_parity(self):
        for label, expr, expected in self.CASES:
            with self.subTest(case=label):
                self.assertEqual(checks._constants(expr), expected)

    def test_model_literals_parity(self):
        for label, expr, expected in self.CASES:
            with self.subTest(case=label):
                self._reset(known=expr)
                self.assertEqual(checks.model_literals(self.project), expected)

    def test_record_authored_parity(self):
        for label, expr, expected in self.CASES:
            with self.subTest(case=label):
                self._reset()
                text = f"table Sales\n\tmeasure M = {expr}\n"
                self.assertEqual(checks.record_authored(self.ws, {}, {"tables/Sales.tmdl": text}),
                                 len(expected))
                with open(os.path.join(self.private, "state.json"), encoding="utf-8") as handle:
                    authored = json.load(handle)["ledger"]["authored"]
                self.assertEqual(authored, sorted(checks._h(x) for x in expected))

    def test_reached_literals_parity(self):
        from pbz import deps, tmdl
        for label, expr, expected in self.CASES:
            with self.subTest(case=label):
                self._reset(helper=expr)
                model = tmdl.load_model(os.path.join(self.mirror_dir, "definition"))
                reached = checks._reached_literals(model, deps.Resolver(model), "[Helper]", "Sales")
                self.assertEqual(reached, expected)


class LiteralCompatibilityTests(_ChecksHarness, unittest.TestCase):
    """A-checks-11 compatibility with pre-existing ledger and model state."""

    def test_embedded_token_literal_newly_known_is_not_recharged(self):
        # The embedded-token string in the pushed model enters the known set
        # under fullmatch semantics, so submitting it charges nothing. The
        # detokenize seam is patched because token resolution is not the
        # accounting behavior under test.
        self._reset(budget=0, known='"pre«token#1»post"')
        with patch.object(checks.tokens, "detokenize_dax",
                          side_effect=lambda expr, tm: (expr, [])):
            out = self._run([self._nonblank('[Total] & "pre«token#1»post"')])
        self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger_hashes(), set())

    def test_empty_string_charges_once_and_dedups(self):
        # Direct "" and a reached "" (authored hash already in the ledger)
        # each charge once against their target and dedup on repeat.
        self._reset(budget=2, helper='""', authored=[checks._h("")])
        for _ in range(2):
            out = self._run([self._nonblank('[Total] & ""')])
            self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger()[self._target('[Total] & ""')], [checks._h("")])
        for _ in range(2):
            out = self._run([self._nonblank("[Helper]")])
            self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger()[self._target("[Helper]")], [checks._h("")])

    def test_type_blind_hash_collision_is_pinned(self):
        # Pin of current behavior, not an endorsement: the authored string
        # "5" and a reached numeric 5 hash identically, so the reached 5 is
        # charged as the authored literal. Passes on the base by design.
        self._reset(budget=1, helper="Sales[Amount] + 5")
        self.assertEqual(
            checks.record_authored(self.ws, {},
                                   {"tables/Sales.tmdl": 'table Sales\n\tmeasure M = "5"\n'}), 1)
        for _ in range(2):
            out = self._run([self._nonblank("[Helper]")])
            self.assertEqual(self._status(out), "PASS")
        self.assertEqual(self._ledger()[self._target("[Helper]")], [checks._h("5")])

    def test_zero_one_compatibility_contract(self):
        # Numeric 0/1 are free in extraction and no longer enter the known
        # set from the model, so a submitted quoted "0"/"1" is charged even
        # when the model holds the numeric value. A quoted model literal
        # exempts the quoted submission, a numeric submission is free
        # regardless, and a pre-existing ledger hash dedups the quoted
        # submission with no hash migration. A zero budget separates
        # charged (BUDGET) from exempt or free (PASS, nothing recorded).
        for value in (0, 1):
            quoted = f'[Total] & "{value}"'
            numeric = f"[Total] + {value}"
            with self.subTest(value=value, case="model numeric, submitted quoted"):
                self._reset(budget=0, known=str(value))
                out = self._run([self._nonblank(quoted)])
                self.assertEqual(self._status(out), "BUDGET")
                self.assertEqual(self._ledger_hashes(), set())
            with self.subTest(value=value, case="model quoted, submitted quoted"):
                self._reset(budget=0, known=f'"{value}"')
                out = self._run([self._nonblank(quoted)])
                self.assertEqual(self._status(out), "PASS")
                self.assertEqual(self._ledger_hashes(), set())
            with self.subTest(value=value, case="model quoted, submitted numeric"):
                self._reset(budget=0, known=f'"{value}"')
                out = self._run([self._nonblank(numeric)])
                self.assertEqual(self._status(out), "PASS")
                self.assertEqual(self._ledger_hashes(), set())
            with self.subTest(value=value, case="pre-existing hash dedups submitted quoted"):
                seed = {self._target(quoted): [{"h": checks._h(str(value)),
                                                 "day": dt.date.today().isoformat()}]}
                self._reset(budget=1, constants=seed)
                out = self._run([self._nonblank(quoted)])
                self.assertEqual(self._status(out), "PASS")
                self.assertEqual(self._ledger()[self._target(quoted)], [checks._h(str(value))])


class AuthoredRetentionTests(unittest.TestCase):
    """A-checks-9: the authored-literal ledger retains by recency under the 5000 cap."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = SimpleNamespace(private=os.path.join(self.tmp.name, "private"), root=self.tmp.name)
        self.state = os.path.join(self.ws.private, "state.json")

    def _seed(self, authored):
        os.makedirs(self.ws.private, exist_ok=True)
        data = {"day": dt.date.today().isoformat(), "checks": 0, "probes": 0,
                "snapshot_queries": 0, "smoke": 0,
                "ledger": {"constants": {}, "authored": list(authored)}}
        with open(self.state, "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    def _stored(self):
        with open(self.state, encoding="utf-8") as handle:
            return json.load(handle)["ledger"]["authored"]

    @staticmethod
    def _text(literals):
        return "".join(f'measure M{i} =\n\t\t"{lit}"\n' for i, lit in enumerate(literals))

    def _record(self, literals, before=None):
        return checks.record_authored(self.ws, before or {}, {"m.tmdl": self._text(literals)})

    def test_new_literal_survives_full_ledger(self):
        seed = ["z%015d" % i for i in range(5000)]
        self._seed(seed)
        self.assertEqual(self._record(["brand new"]), 1)
        stored = self._stored()
        self.assertEqual(len(stored), 5000)
        self.assertIn(checks._h("brand new"), stored)
        self.assertNotIn(seed[0], stored)

    def test_below_cap_controls(self):
        self._seed([])
        self.assertEqual(self._record(["only"]), 1)
        self.assertEqual(self._stored(), [checks._h("only")])
        text = self._text(["only"])
        self.assertEqual(checks.record_authored(self.ws, {"m.tmdl": text}, {"m.tmdl": text}), 0)
        self.assertEqual(self._stored(), [checks._h("only")])

    def test_seed_order_preserved(self):
        seed = ["c" * 16, "a" * 16, "b" * 16]
        self._seed(seed)
        self.assertEqual(self._record(["another"]), 1)
        self.assertEqual(self._stored(), seed + [checks._h("another")])

    def test_recency_refresh_rerecording(self):
        fillers = [checks._h(f"filler-{i}") for i in range(4999)]
        floor = min(min(fillers), checks._h("brand-new-M"))
        i = 0
        while checks._h(f"literal-L-{i}") >= floor:
            i += 1
        lit_l, lit_m = f"literal-L-{i}", "brand-new-M"
        seed = [checks._h(lit_l)] + fillers
        self._seed(seed)
        self.assertEqual(self._record([lit_l, lit_m]), 2)
        stored = self._stored()
        self.assertEqual(len(stored), 5000)
        self.assertIn(checks._h(lit_l), stored)
        self.assertIn(checks._h(lit_m), stored)
        self.assertEqual(stored[-2:], sorted([checks._h(lit_l), checks._h(lit_m)]))
        self.assertNotIn(fillers[0], stored)

    def test_oversized_batch_pin(self):
        literals = [f"bulk-{i}" for i in range(5001)]
        self._seed([])
        self.assertEqual(self._record(literals), 5001)
        batch = sorted(checks._h(lit) for lit in literals)
        self.assertEqual(self._stored(), batch[1:])

    def test_eviction_by_age_not_value(self):
        seed = ["f" * 16] + ["0%015d" % i for i in range(4999)]
        self._seed(seed)
        self.assertEqual(self._record(["fresh"]), 1)
        stored = self._stored()
        self.assertEqual(len(stored), 5000)
        self.assertNotIn("f" * 16, stored)
        self.assertEqual(stored[-1], checks._h("fresh"))


class MonolithSplitStructuralWitnessTests(unittest.TestCase):
    """PKG-T2-04 (c): converted suites expose independently named cases.

    Each spec is (minimum discovered cases, minimum distinct TestCase
    classes, required name-token groups). A group is satisfied by a
    distinct discovered method whose name contains any listed token, so
    one compound method cannot satisfy several groups. Green lanes may
    choose exact names provided they carry these tokens (for example
    test_crossjoin_ambiguous_projected_columns_refuse_rename,
    test_merge3_conflict, test_resolver_*, test_rename_then_move_*,
    test_audit_index_bucket_*, test_a11y_tab_order_*,
    test_images_n08_*, test_visuals_post_pull_package_code_detected).
    """

    CONVERTED = (
        "test_dax_binding_alignment",
        "test_selfcontained",
        "test_parity",
        "test_refactor",
        "test_audit",
        "test_a11y",
        "test_images",
        "test_visuals",
    )

    def _discovered(self, module_name):
        tests_dir = os.path.dirname(os.path.abspath(__file__))
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        module = importlib.import_module(module_name)
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        cases = []

        def walk(node):
            for child in node:
                if isinstance(child, unittest.TestSuite):
                    walk(child)
                else:
                    cases.append(child)

        walk(suite)
        methods = [case._testMethodName for case in cases]
        classes = {type(case).__name__ for case in cases}
        return module, methods, classes

    def _assert_split(self, module_name, minimum, minimum_classes, groups):
        _module, methods, classes = self._discovered(module_name)
        self.assertGreaterEqual(
            len(methods), minimum,
            f"{module_name}: expected at least {minimum} independently "
            f"discoverable cases, found {len(methods)}: {sorted(methods)}")
        self.assertGreaterEqual(
            len(classes), minimum_classes,
            f"{module_name}: expected at least {minimum_classes} distinct "
            f"TestCase classes, found {sorted(classes)}")

        # Assign a distinct method to every required token group.
        def assign(group_index, used):
            if group_index == len(groups):
                return True
            for method in methods:
                if method in used:
                    continue
                if any(token in method for token in groups[group_index]):
                    if assign(group_index + 1, used | {method}):
                        return True
            return False

        self.assertTrue(
            assign(0, set()),
            f"{module_name}: no distinct discovered methods cover the "
            f"required name-token groups {groups}; found {sorted(methods)}")
        return methods

    def test_t13_2_dax_binding_monolith_is_split(self):
        methods = self._assert_split(
            "test_dax_binding_alignment", 30, 2,
            (("crossjoin_ambiguous", "ambiguous_projected", "ambiguous_crossjoin"),
             ("shadowing", "nested_iterator"),
             ("opaque", "wrapper"),
             ("var_", "_var", "variable"),
             ("extension",),
             ("predicate",),
             ("whole_table", "all_operand", "values_operand"),
             ("collision", "competing")))
        self.assertNotIn(
            "test_crossjoin_ambiguous_and_nested_shadowing_controls", methods,
            "T13-2 monolithic method must be replaced by named split methods")
        split = [m for m in methods if "crossjoin" in m
                 and "proven_ownership" not in m]
        self.assertGreaterEqual(
            len(split), 8,
            f"T13-2: expected at least 8 split crossjoin cases, found {split}")

    def test_t30_7_selfcontained_is_split(self):
        self._assert_split(
            "test_selfcontained", 10, 1,
            (("merge3", "merge_"),
             ("clean_report", "clean_pbir", "pbir_clean"),
             ("combined", "multiple_defect", "all_defect"),
             ("page_order", "visual_name", "visual_position", "group_missing",
              "interaction", "bookmark", "duplicate_report", "page_json"),
             ("traversal", "outside_report", "has_package"),
             ("executable", "third_party", "binary", "binaries")))

    def test_t42_6_parity_is_split(self):
        self._assert_split(
            "test_parity", 10, 4,
            (("canary",),
             ("resolver", "refs_"),
             ("mlineage", "m_lineage"),
             ("usage", "unused", "lineage", "suggest"),
             ("lifecycle", "remove_push", "restore")))

    def test_t47_4_refactor_is_split(self):
        self._assert_split(
            "test_refactor", 6, 1,
            (("rename_table", "rename_"),
             ("rename_then_move", "move_measure", "move_chain"),
             ("invalid_move",),
             ("collision",),
             ("layout",),
             ("bpa_fix", "fix_")))

    def test_t50_5_audit_is_split(self):
        self._assert_split(
            "test_audit", 8, 1,
            (("iterator",),
             ("index_bucket", "index_"),
             ("memory",),
             ("baseline",),
             ("waiver", "gate"),
             ("static", "rule")))

    def test_t50_5_a11y_is_split(self):
        self._assert_split(
            "test_a11y", 8, 1,
            (("malformed", "synth"),
             ("alt_text",),
             ("font", "contrast"),
             ("tab_order",),
             ("phone", "mobile"),
             ("reading_order",),
             ("place_push", "end_to_end", "push_mobile", "push_")))

    def test_t51_6_images_is_split(self):
        self._assert_split(
            "test_images", 10, 1,
            (("embedded", "hidden"),
             ("file_check", "format", "payload"),
             ("add_list", "add_and_list", "registration"),
             ("canvas",),
             ("visual",),
             ("integrity",),
             ("push_install", "install"),
             ("remove",),
             ("n08",),
             ("witness", "probe", "t51_4")))

    def test_t51_6_visuals_is_split(self):
        self._assert_split(
            "test_visuals", 10, 1,
            (("registration_conflict", "conflict"),
             ("pbircheck", "roots"),
             ("catalog",),
             ("pbiviz", "import"),
             ("role", "orgstore", "unregistered"),
             ("commit", "protocol"),
             ("privacy", "package_code"),
             ("post_pull",),
             ("refusal_detail", "refusal")))

    def test_converted_suites_keep_unittest_script_entry(self):
        """Permanent entry-point assertion for all eight converted files."""
        tests_dir = os.path.dirname(os.path.abspath(__file__))
        for module_name in self.CONVERTED:
            with self.subTest(module=module_name):
                path = os.path.join(tests_dir, module_name + ".py")
                with open(path, encoding="utf-8") as handle:
                    tree = ast.parse(handle.read(), filename=path)
                guards = []
                for node in tree.body:
                    if not isinstance(node, ast.If):
                        continue
                    test = node.test
                    if not (isinstance(test, ast.Compare)
                            and len(test.ops) == 1
                            and isinstance(test.ops[0], ast.Eq)
                            and len(test.comparators) == 1):
                        continue
                    sides = (test.left, test.comparators[0])
                    is_main_guard = (
                        any(isinstance(s, ast.Name) and s.id == "__name__"
                            for s in sides)
                        and any(isinstance(s, ast.Constant)
                                and s.value == "__main__" for s in sides))
                    if is_main_guard:
                        guards.append(node)
                self.assertTrue(
                    guards,
                    f"{module_name}.py: missing if __name__ == '__main__' guard")
                invokes_main = any(
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "main"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "unittest"
                    for guard in guards for node in ast.walk(guard))
                self.assertTrue(
                    invokes_main,
                    f"{module_name}.py: __main__ guard must invoke unittest.main()")
                _module, methods, _classes = self._discovered(module_name)
                self.assertGreater(
                    len(methods), 0,
                    f"{module_name}: loader must discover at least one case")


if __name__ == "__main__":
    unittest.main()
