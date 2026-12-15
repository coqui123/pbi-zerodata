"""Probe mirror allowlist regressions: python tests/test_checks.py."""
import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from pbz import checks, engine, synthtest
from pbz.common import PbzError


class ProbeChecksTests(unittest.TestCase):
    def test_default_columns_use_exact_then_casefold_match(self):
        ws = SimpleNamespace(private="private")
        project = SimpleNamespace(mirror_model="mirror/Canary.SemanticModel")
        table = SimpleNamespace(name="Sales", columns={"Amount": SimpleNamespace(name="Amount")})
        other = SimpleNamespace(name="SALES", columns={"Other": SimpleNamespace(name="Other")})
        model = SimpleNamespace(tables={"Sales": table, "SALES": other})
        def call(verb, req, timeout):
            response = {"ok": True, "verb": "probe", "table": req["table"],
                        "columns": [{"column": c, "type": "double", "has_blanks": True} for c in req["columns"]]}
            return engine._project(verb, response, req)
        with patch.object(checks.policy_mod, "load", return_value={"disclosure": "strict"}), \
                patch.object(checks, "spend", return_value=True), \
                patch.object(checks.desktop, "require_port", return_value=1234), \
                patch.object(checks.tmdl, "load_model", return_value=model), \
                patch.object(checks, "engine_call", side_effect=call) as called:
            for name, column in (("sales", "Amount"), ("SALES", "Other")):
                out = checks.probe(ws, project, name, None)
                self.assertEqual(out["columns"], [{"column": column, "type": "double", "has_blanks": True}])
                self.assertEqual(called.call_args.args[1]["disclosure"], "strict")
            before = called.call_count
            with self.assertRaises(PbzError) as caught:
                checks.probe(ws, project, "unknown", None)
            self.assertEqual(caught.exception.code, "NOT_FOUND")
            self.assertEqual(called.call_count, before)
            self.assertEqual(checks.probe(ws, project, "unknown", ["Explicit"])["columns"][0]["column"], "Explicit")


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
        with patch.object(synthtest.synth, "build_info", return_value={"profile": "standard"}), \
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
        with patch.object(synthtest.synth, "build_info", return_value={"profile": "standard"}), \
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


if __name__ == "__main__":
    unittest.main()
