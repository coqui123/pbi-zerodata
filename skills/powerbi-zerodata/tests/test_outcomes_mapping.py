"""Outcome, evidence and recover mapping. Run: python tests/test_outcomes_mapping.py
"""
from __future__ import annotations

import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import cli, common, evidence, mcp, mirror, outcomes, synth, synthtest  # noqa: E402

CASES = [
    # SUCCEEDED (rc=0)
    ({"result": "OK"}, "SUCCEEDED", "OK", 0),
    ({"status": "PASS"}, "SUCCEEDED", "PASS", 0),
    ({"action": "pulled"}, "SUCCEEDED", "pulled", 0),
    ({"verb": "snapshot", "queries": [{"id": "q", "result": "SAME"}]}, "SUCCEEDED", "OK", 0),

    # PARTIAL (rc=5)
    ({"result": "PUSHED", "reload": "FAILED"}, "PARTIAL", "APPLIED_RELOAD_FAILED", 5),
    ({"result": "PARTIAL"}, "PARTIAL", "PARTIAL", 5),

    # FAILED (rc=1: assertions, internal errors, engine catch-alls)
    ({"ok": False, "error": "INTERNAL_ERROR"}, "FAILED", "INTERNAL_ERROR", 1),
    ({"result": "OTHER"}, "FAILED", "OTHER", 1),
    ({"result": "ROLLED_BACK"}, "FAILED", "ROLLED_BACK", 1),
    ({"result": "FAILED"}, "FAILED", "FAILED", 1),
    ({"result": "ERROR:SYNTAX"}, "FAILED", "ERROR:SYNTAX", 1),
    ({"queries": [{"id": "q", "result": "ERROR:TYPE_MISMATCH"}]}, "FAILED", "ASSERTION_FAILED", 1),
    ({"status": "PROTOCOL_ERROR"}, "FAILED", "ASSERTION_FAILED", 1),
    ({"gate": "FAIL"}, "FAILED", "GATE_FAILED", 1),
    ({"status": "FAIL"}, "FAILED", "ASSERTION_FAILED", 1),
    ({"result": "DIFF"}, "FAILED", "ASSERTION_FAILED", 1),
    ({"results": [{"status": "FAIL"}]}, "FAILED", "ASSERTION_FAILED", 1),
    ({"verb": "health", "ok": True, "errors": [{"kind": "measure", "class": "SYNTAX"}]},
     "FAILED", "ERROR:SYNTAX", 1),

    # FAILED (rc=2: unhandled/generic error payload)
    # Known deviation / legacy behavior: unhandled error strings fall through to line 71-72
    # which yields status "FAILED" with rc=2; tracked for future normalization.
    ({"ok": False, "error": "UNKNOWN_ERROR"}, "FAILED", "UNKNOWN_ERROR", 2),

    # INVALID (rc=2: bad request, bad arguments, invalid spec, validation failed)
    ({"ok": False, "error": "BAD_REQUEST"}, "INVALID", "BAD_REQUEST", 2),
    ({"result": "BAD_ARGUMENTS"}, "INVALID", "BAD_ARGUMENTS", 2),
    ({"result": "UNKNOWN_TOKEN"}, "INVALID", "UNKNOWN_TOKEN", 2),
    ({"result": "SPEC_INVALID"}, "INVALID", "SPEC_INVALID", 2),
    ({"result": "INVALID"}, "INVALID", "INVALID", 2),
    ({"spec_valid": False}, "INVALID", "SPEC_INVALID", 2),
    ({"findings": [{"severity": "error"}]}, "INVALID", "VALIDATION_FAILED", 2),

    # BLOCKED (rc=3: locks, state unknown, inconclusive evidence, budget)
    # All canonical BLOCKED codes:
    ({"result": "DESKTOP_OPEN"}, "BLOCKED", "DESKTOP_OPEN", 3),
    ({"result": "DESKTOP_DIRTY"}, "BLOCKED", "DESKTOP_DIRTY", 3),
    ({"result": "DESKTOP_STATE_UNKNOWN"}, "BLOCKED", "DESKTOP_STATE_UNKNOWN", 3),
    ({"result": "WAITING_ON_DIALOG"}, "BLOCKED", "WAITING_ON_DIALOG", 3),
    ({"result": "CONFLICT"}, "BLOCKED", "CONFLICT", 3),
    ({"result": "CONFLICT_RISK"}, "BLOCKED", "CONFLICT_RISK", 3),
    ({"result": "PENDING_PQ_CHANGES"}, "BLOCKED", "PENDING_PQ_CHANGES", 3),
    ({"status": "BUDGET"}, "BLOCKED", "BUDGET", 3),
    ({"result": "RECOVERY_REQUIRED"}, "BLOCKED", "RECOVERY_REQUIRED", 3),
    ({"result": "INCOMPARABLE"}, "BLOCKED", "INCOMPARABLE", 3),
    ({"result": "PENDING_PUSH"}, "BLOCKED", "PENDING_PUSH", 3),
    ({"result": "INCOMPLETE"}, "BLOCKED", "INCOMPLETE", 3),
    ({"result": "HUMAN_REVIEW_REQUIRED"}, "BLOCKED", "HUMAN_REVIEW_REQUIRED", 3),
    ({"result": "DEPENDENCY_PENDING"}, "BLOCKED", "DEPENDENCY_PENDING", 3),
    ({"result": "STALE_EVIDENCE"}, "BLOCKED", "STALE_EVIDENCE", 3),
    ({"result": "RECOVERY_CONFLICT"}, "BLOCKED", "RECOVERY_CONFLICT", 3),
    ({"result": "COMMIT_BUSY"}, "BLOCKED", "COMMIT_BUSY", 3),
    ({"result": "AMBIGUOUS_DESKTOP"}, "BLOCKED", "AMBIGUOUS_DESKTOP", 3),
    ({"result": "NOT_COMPARABLE"}, "BLOCKED", "NOT_COMPARABLE", 3),
    ({"ok": False, "error": "LOCAL_STATE_UNAVAILABLE"}, "BLOCKED", "LOCAL_STATE_UNAVAILABLE", 3),
    ({"result": "ADOPTION_CLAIMED"}, "BLOCKED", "ADOPTION_CLAIMED", 3),
    ({"result": "ADOPTION_IN_PROGRESS"}, "BLOCKED", "ADOPTION_IN_PROGRESS", 3),
    ({"result": "ADOPTION_RECOVERY_BLOCKED"}, "BLOCKED", "ADOPTION_RECOVERY_BLOCKED", 3),
    ({"result": "AMBIGUOUS_PROJECT"}, "BLOCKED", "AMBIGUOUS_PROJECT", 3),
    ({"result": "IDENTITY_IN_USE"}, "BLOCKED", "IDENTITY_IN_USE", 3),
    ({"result": "LEGACY_BASELINE_UNADOPTED"}, "BLOCKED", "LEGACY_BASELINE_UNADOPTED", 3),
    ({"result": "PROJECT_IDENTITY_CHANGED"}, "BLOCKED", "PROJECT_IDENTITY_CHANGED", 3),
    ({"result": "PROJECT_IDENTITY_DUPLICATE"}, "BLOCKED", "PROJECT_IDENTITY_DUPLICATE", 3),
    ({"result": "PROJECT_IDENTITY_UNBOUND"}, "BLOCKED", "PROJECT_IDENTITY_UNBOUND", 3),
    ({"result": "REGISTRY_MISSING"}, "BLOCKED", "REGISTRY_MISSING", 3),
    # Inconclusive evidence rules:
    ({"verb": "smoke", "visuals": [{"status": "OK", "coverage": "PARTIAL", "note": "filter"}],
      "summary": {"executed": {"OK": 1}, "not_executed": {"UNSUPPORTED": 1}}},
     "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3),
    ({"results": [{"status": "EMPTY"}]}, "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3),
    ({"results": [{"result": "STALE_DATA"}]}, "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3),
    ({"verb": "snapshot", "queries": [{"id": "q", "result": "NEW"}]},
     "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3),
    ({"verb": "snapshot", "queries": [{"id": "q", "result": "MISSING"}]},
     "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3),
    ({"verb": "health", "ok": True, "errors": [], "unprocessed_tables": ["Sales"]},
     "BLOCKED", "INCOMPLETE", 3),

    # UNAVAILABLE (rc=4: engine down, timeout, unsupported)
    ({"ok": False, "error": "ENGINE_UNAVAILABLE"}, "UNAVAILABLE", "ENGINE_UNAVAILABLE", 4),
    ({"result": "TIMEOUT"}, "UNAVAILABLE", "TIMEOUT", 4),
    ({"result": "UNSUPPORTED"}, "UNAVAILABLE", "UNSUPPORTED", 4),
    ({"result": "NOT_AVAILABLE"}, "UNAVAILABLE", "NOT_AVAILABLE", 4),
    ({"result": "NOT_READY"}, "UNAVAILABLE", "NOT_READY", 4),
    ({"result": "CLI_UNAVAILABLE"}, "UNAVAILABLE", "CLI_UNAVAILABLE", 4),
    ({"result": "ENGINE_VERSION"}, "UNAVAILABLE", "ENGINE_VERSION", 4),
]


def _mcp():
    def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
        prefix = [sys.executable, "-I", mcp.CLI]
        if list(command[:3]) != prefix:
            raise AssertionError(f"launcher prefix {command[:3]!r} != {prefix!r}")
        fake_bounded.calls.append(list(command))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(command[3:])
        fake_bounded.stderr.append(err.getvalue())
        return code, out.getvalue().encode("utf-8"), None
    fake_bounded.calls = []
    fake_bounded.stderr = []
    return fake_bounded


def recover_problems(out, env, rc):
    problems = []
    if out["result"] != "NOT_FOUND":
        problems.append(f"recover result: {out['result']}")
    if rc != 0:
        problems.append(f"recover exit code: {rc}")
    if env["outcome"]["status"] != "SUCCEEDED":
        problems.append(f"recover outcome status: {env['outcome']['status']}")
    if env["outcome"]["code"] != "NOT_FOUND":
        problems.append(f"recover outcome code: {env['outcome']['code']}")
    if env["outcome"].get("exit_code") != 0:
        problems.append(f"recover outcome exit_code: {env['outcome'].get('exit_code')}")
    return problems


class OutcomeMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="pbz-parity-template-")
        cls.addClassCleanup(tmp.cleanup)
        cls._template = os.path.join(tmp.name, "ws")
        test_parity.build(cls._template)
        private = os.path.join(tmp.name, "private")
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            ws = common.Workspace(cls._template)
            cls._template_private = ws.private
            mirror.pull(ws, ws.project())

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        private = os.path.join(self.tmp.name, "private")
        env_patch = patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        root = os.path.join(self.tmp.name, "ws")
        shutil.copytree(self._template, root)
        self.ws = common.Workspace(root)
        self.assertEqual(self.ws.private, os.path.join(private, self.ws.id))
        self.project = self.ws.project()
        shutil.copytree(self._template_private, self.ws.private)

    def _cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", self.ws.root, "--project", "Parity", *argv])
        return rc, json.loads(buf.getvalue())

    def test_envelope_cli_and_mcp_agree(self):
        for payload, status, code, rc in CASES:
            with self.subTest(payload=payload):
                env, got = outcomes.envelope(copy.deepcopy(payload))
                self.assertEqual((env["outcome"]["status"], env["outcome"]["code"], got), (status, code, rc))
                with patch("pbz.mirror.recover", lambda *a, **k: copy.deepcopy(payload)):
                    cli_rc, body = self._cli(["recover"])
                    fake_bounded = _mcp()
                    with patch("pbz.mcp._bounded_output", fake_bounded):
                        mcp_out = mcp.call_tool("recover", {"workspace": self.ws.root, "project": "Parity"}, self.ws.root, None)
                self.assertTrue(fake_bounded.calls)
                self.assertEqual(cli_rc, rc)
                self.assertEqual(body["outcome"]["status"], status)
                self.assertEqual(body["outcome"]["code"], code)
                self.assertEqual(body["outcome"]["exit_code"], rc)
                self.assertEqual(mcp_out["isError"], rc != 0)
                text = mcp_out["content"][0]["text"]
                mcp_outcome = json.loads(text)["outcome"]
                self.assertEqual(mcp_outcome["status"], status)
                self.assertEqual(mcp_outcome["code"], code)
                self.assertEqual(mcp_outcome["exit_code"], rc)

    def test_invalid_row_fails_like_evidence(self):
        # evidence._outcome maps INVALID to FAIL; envelope must agree.
        out, rc = outcomes.envelope({"results": [{"id": "x", "status": "INVALID"}]})
        self.assertEqual(out["outcome"]["status"], "FAILED")
        self.assertEqual(out["outcome"]["code"], "ASSERTION_FAILED")
        self.assertEqual(rc, 1)
        out, rc = outcomes.envelope({"results": [{"id": "x", "status": "INVALID"}]}, diagnostic=True)
        self.assertEqual(out["outcome"]["status"], "FINDINGS")
        self.assertEqual(rc, 0)
        self.assertEqual(evidence._outcome(["INVALID"]), "FAIL")

    def test_null_row_collections_behave_like_missing(self):
        failing = [{"id": "x", "status": "INVALID"}]
        # results null, queries populated: same classification as results absent,
        # the populated rows still classify, and the null key is preserved.
        env_null, rc_null = outcomes.envelope({"results": None, "queries": failing})
        env_absent, rc_absent = outcomes.envelope({"queries": failing})
        self.assertEqual(env_null["outcome"], env_absent["outcome"])
        self.assertEqual(rc_null, rc_absent)
        self.assertEqual(rc_null, 1)
        self.assertIsNone(env_null["results"])
        # queries null, results populated: symmetric.
        env_null, rc_null = outcomes.envelope({"results": failing, "queries": None})
        env_absent, rc_absent = outcomes.envelope({"results": failing})
        self.assertEqual(env_null["outcome"], env_absent["outcome"])
        self.assertEqual(rc_null, rc_absent)
        self.assertEqual(rc_null, 1)
        self.assertIsNone(env_null["queries"])
        # both null: same as both absent, both keys preserved.
        env_null, rc_null = outcomes.envelope({"results": None, "queries": None})
        env_absent, rc_absent = outcomes.envelope({})
        self.assertEqual(env_null["outcome"], env_absent["outcome"])
        self.assertEqual(rc_null, rc_absent)
        self.assertEqual(rc_null, 0)
        self.assertIsNone(env_null["results"])
        self.assertIsNone(env_null["queries"])

    def test_malformed_row_collections_still_raise(self):
        # Only null is normalized; malformed falsy values keep raising TypeError.
        for bad in (False, ""):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    outcomes.envelope({"results": bad})
                with self.assertRaises(TypeError):
                    outcomes.envelope({"results": bad, "queries": []})
                with self.assertRaises(TypeError):
                    outcomes.envelope({"queries": bad})

    def test_diagnostic_stays_exit_zero(self):
        payload = {"verb": "check", "results": [{"id": "c1", "status": "FAIL"}]}
        env, rc = outcomes.envelope(payload, diagnostic=True)
        self.assertEqual(rc, 0)
        self.assertEqual(env["outcome"]["status"], "FINDINGS")
        self.assertEqual(env["outcome"]["code"], "DIAGNOSTIC_FINDINGS")
        with patch("pbz.checks.run_checks", lambda *a, **k: payload):
            cli_rc, body = self._cli(["check", "--diagnostic", "{}"])
        self.assertEqual(cli_rc, 0)
        self.assertEqual(body["outcome"]["status"], "FINDINGS")
        self.assertEqual(body["outcome"]["code"], "DIAGNOSTIC_FINDINGS")

        # Execution error under diagnostic also produces FINDINGS / DIAGNOSTIC_FINDINGS / 0
        payload_err = {"result": "ERROR:SYNTAX"}
        env_err, rc_err = outcomes.envelope(payload_err, diagnostic=True)
        self.assertEqual(rc_err, 0)
        self.assertEqual(env_err["outcome"]["status"], "FINDINGS")
        self.assertEqual(env_err["outcome"]["code"], "DIAGNOSTIC_FINDINGS")

    def test_all_canonical_category_codes_covered(self):
        """Ensure all canonical BLOCKED, UNAVAILABLE, and INVALID set members map cleanly."""
        categories = (
            ("BLOCKED", outcomes.BLOCKED, 3, {"INCONCLUSIVE_EVIDENCE"}),
            ("UNAVAILABLE", outcomes.UNAVAILABLE, 4, set()),
            ("INVALID", outcomes.INVALID, 2, {"VALIDATION_FAILED"}),
        )
        cases_by_status = {}
        for _payload, status, code, _rc in CASES:
            cases_by_status.setdefault(status, set()).add(code)
        for status, codes, expected_rc, derived in categories:
            with self.subTest(status=status):
                self.assertTrue(codes)
                self.assertEqual(cases_by_status.get(status, set()), set(codes) | derived)
            for code in sorted(codes):
                shapes = (("result", {"result": code}),
                          ("error", {"ok": False, "error": code}))
                for shape, payload in shapes:
                    with self.subTest(code=code, shape=shape):
                        env, rc = outcomes.envelope(payload)
                        self.assertEqual(env["outcome"]["status"], status)
                        self.assertEqual(env["outcome"]["code"], code)
                        self.assertEqual(rc, expected_rc)
                        self.assertEqual(env["outcome"]["exit_code"], expected_rc)

    def test_recover_unknown_id_is_not_found(self):
        out = mirror.recover(self.ws, self.project, "does-not-exist")
        env, rc = outcomes.envelope(out)
        self.assertFalse(recover_problems(out, env, rc))

    def test_recover_problems_detects_failed_outcome(self):
        out = {"verb": "recover", "result": "NOT_FOUND"}
        valid = {"status": "SUCCEEDED", "code": "NOT_FOUND", "exit_code": 0}
        bad_status = {"outcome": dict(valid, status="FAILED")}
        self.assertTrue(any("outcome status:" in p
                            for p in recover_problems(out, bad_status, 0)))
        bad_code = {"outcome": dict(valid, code="NOTHING_TO_RECOVER")}
        self.assertTrue(any("outcome code:" in p
                            for p in recover_problems(out, bad_code, 0)))

    def test_recover_problems_pins_envelope_exit_code(self):
        out = {"verb": "recover", "result": "NOT_FOUND"}
        good = {"outcome": {"status": "SUCCEEDED", "code": "NOT_FOUND", "exit_code": 0}}
        self.assertFalse(recover_problems(out, good, 0))
        bad = {"outcome": {"status": "SUCCEEDED", "code": "NOT_FOUND", "exit_code": 1}}
        self.assertTrue(recover_problems(out, bad, 0))

    def test_validate_only_appends_no_evidence(self):
        # The same valid spec as test_plan_cli.test_check_accepts_rls_and_perf_specs.
        spec_doc = {"checks": [
            {"id": "r1", "kind": "rls", "expect": "EMPTY", "role": "Region Reader"},
            {"id": "p1", "kind": "perf", "query": "EVALUATE {1}", "expect": "NOT_SLOWER"},
        ]}
        spec = json.dumps(spec_doc)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")

        def evidence_text():
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    return f.read()
            return ""

        rc, body = self._cli(["check", spec, "--validate-only"])
        self.assertEqual(rc, 0, body)
        self.assertIs(body["spec_valid"], True)
        text = evidence_text()
        self.assertEqual(text.strip(), "")
        self.assertIsNone(evidence.summarize("check", None, {"verb": "check validate", "spec_valid": True}))

        # Control: the same spec without --validate-only does append evidence. The engine-bound run is
        # replaced by a fixed result; the CLI's evidence path is the real one.
        seen = []

        def run_checks(ws, project, spec_arg):
            seen.append(spec_arg)
            return {"verb": "check", "results": [{"id": "r1", "status": "PASS"}, {"id": "p1", "status": "PASS"}]}

        with patch("pbz.checks.run_checks", run_checks):
            rc, body = self._cli(["check", spec])
        self.assertEqual(rc, 0, body)
        self.assertEqual(seen, [spec_doc])
        lines = [json.loads(line) for line in evidence_text().splitlines() if line.strip()]
        self.assertEqual(sorted(line["scope"] for line in lines), ["check:p1", "check:r1"])

    def test_synth_evidence_is_scoped_by_name(self):
        evidence.record(self.ws, self.project, "synth-test", "run", {"name": "alpha", "result": "ERROR:SYNTAX"})
        evidence.record(self.ws, self.project, "synth-test", "run", {"name": "beta", "result": "SAME"})
        with open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), encoding="utf-8") as f:
            records = [json.loads(line) for line in f if line.strip()]
        scopes = [record["scope"] for record in records]
        self.assertIn("synth-test:alpha", scopes)
        self.assertIn("synth-test:beta", scopes)
        alpha = [record for record in records if record["scope"] == "synth-test:alpha"]
        beta = [record for record in records if record["scope"] == "synth-test:beta"]
        self.assertEqual(len(alpha), 1)
        self.assertEqual(len(beta), 1)
        self.assertEqual(alpha[0]["summary"]["outcome"], "FAIL")
        self.assertEqual(beta[0]["summary"]["outcome"], "PASS")

    def test_identical_errors_never_same(self):
        gold = {"error": "SYNTAX", "columns": [], "rows": []}
        now = {"error": "SYNTAX", "columns": [], "rows": []}
        compared = synthtest.compare(gold, now)
        self.assertNotEqual(compared["result"], "SAME")
        self.assertTrue(str(compared["result"]).startswith("ERROR"))
        env_patch = patch.dict(os.environ, {"PBZ_SYNTH_ROOT": os.path.join(self.tmp.name, "synth")})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        root = synth.synth_project(self.ws, self.project).ws.root
        os.makedirs(os.path.join(root, ".pbz"), exist_ok=True)
        built = (datetime.now() + timedelta(days=1)).isoformat(timespec="seconds")
        with open(os.path.join(root, ".pbz", "policy.json"), "w", encoding="utf-8") as f:
            json.dump({"synthetic": True}, f)
        with open(os.path.join(root, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
            json.dump({"source_project": "Parity", "built": built, "seed": 1, "rows": 20,
                       "tables": {}, "profile": "standard"}, f)
        path = synthtest._path(self.ws, "err")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        doc = {"name": "err", "model_hash": synthtest.model_hash(self.project),
               "synth": {"seed": 1, "rows": 20, "profile": "standard", "built": built},
               "queries": [{"id": "q", "dax": "EVALUATE ROW()", "error": "SYNTAX"}]}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)

        def query(*a, **k):
            return {"error": "SYNTAX"}

        with patch("pbz.synthtest.QUERY", query), patch("pbz.cli.find_workspace", return_value=self.ws):
            cli_rc, body = self._cli(["synth-test", "run", "err"])
            fake_bounded = _mcp()
            with patch("pbz.mcp._bounded_output", fake_bounded):
                mcp_out = mcp.call_tool("synth_test", {"action": "run", "name": "err",
                                                       "workspace": self.ws.root, "project": "Parity"}, self.ws.root, None)
        self.assertTrue(fake_bounded.calls)
        blob = json.dumps(body) + mcp_out["content"][0]["text"]
        self.assertEqual(cli_rc, 1)
        self.assertTrue(mcp_out["isError"])
        self.assertNotIn('"SAME"', blob)
        self.assertNotIn('"PASS"', blob)
        self.assertIn("ERROR:SYNTAX", blob)
        with open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), encoding="utf-8") as f:
            records = [json.loads(line) for line in f if line.strip()]
        self.assertEqual(len(records), 2)
        self.assertEqual([record["scope"] for record in records],
                         ["synth-test:err", "synth-test:err"])
        self.assertEqual([record["summary"]["outcome"] for record in records],
                         ["FAIL", "FAIL"])



class McpLauncherProbeTests(unittest.TestCase):
    """T43-16 red probe: fake_bounded rejects a wrong launcher prefix."""

    def test_wrong_launcher_prefix_is_rejected(self):
        fake_bounded = _mcp()
        with self.assertRaises(AssertionError):
            fake_bounded(["wrong-python", "-I", "wrong-cli.py", "--help"])


class T310T4312WitnessTests(unittest.TestCase):
    def test_class_setup_builds_template(self):
        import ast
        import inspect

        source = inspect.getsource(OutcomeMappingTests)
        test_class = ast.parse(source).body[0]
        methods = {node.name for node in test_class.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("setUpClass", methods)
        self.assertIn("_template", source)


if __name__ == "__main__":
    unittest.main()
