"""Saved synth comparisons stay honest, and a private recovery leak stays closed.

Run: python tests/test_synthtest_honesty.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import cli, common, consumers, mcp, mirror, synth, synthtest  # noqa: E402

SECRET = "SECRET_EXC_TEXT_9f3a"
PNG = b"\x89PNG-BYTES-NOT-A-PATH"


def _query_ok(ws, project, dax, max_rows=500):
    return {"columns": ["v"], "rows": [[1]], "truncated": False}


def _decoded_strings(value, _depth=0):
    """Every string value in a decoded JSON structure, re-decoding any
    string that itself parses as JSON (depth bound 4)."""
    out = []
    if isinstance(value, str):
        out.append(value)
        if _depth < 4:
            try:
                inner = json.loads(value)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list, str)):
                out.extend(_decoded_strings(inner, _depth + 1))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(_decoded_strings(v, _depth))
    elif isinstance(value, list):
        for v in value:
            out.extend(_decoded_strings(v, _depth))
    return out


class SynthtestHonestyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env_patch = patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(self.tmp.name, "synth"))
        env_patch.start()
        self.addCleanup(env_patch.stop)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.calls = {"query": 0, "info": 0}

    def _save(self, name, doc):
        path = synthtest._path(self.ws, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)

    def _mark(self, built):
        root = synth.synth_project(self.ws, self.project).ws.root
        os.makedirs(os.path.join(root, ".pbz"), exist_ok=True)
        with open(os.path.join(root, ".pbz", "policy.json"), "w", encoding="utf-8") as f:
            json.dump({"synthetic": True}, f)
        with open(os.path.join(root, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
            json.dump({"source_project": "Parity", "built": built, "seed": 1, "rows": 20,
                       "tables": {}, "profile": "standard"}, f)

    def _counted_query(self, ws, project, dax, max_rows=500):
        self.calls["query"] += 1
        return _query_ok(ws, project, dax, max_rows)

    def test_truncation_empty_and_malformed_are_never_same(self):
        gold = {"id": "q", "dax": "EVALUATE ROW()", "columns": ["v"], "rows": [[1]]}
        same = {"columns": ["v"], "rows": [[1]], "truncated": False}
        self.assertEqual(synthtest.compare(dict(gold, truncated=True), same)["result"], "NOT_COMPARABLE")
        self.assertEqual(synthtest.compare(gold, dict(same, truncated=True))["result"], "NOT_COMPARABLE")
        self.assertNotEqual(synthtest.compare(dict(gold, truncated=True), dict(same, truncated=True))["result"], "SAME")

        def info(ws, project):
            self.calls["info"] += 1
            raise AssertionError("build_info")

        self._save("empty", {"queries": [], "synth": {"seed": 1, "rows": 20}})
        self._save("bad", {"queries": [{"id": "q"}]})
        with patch("pbz.synthtest.QUERY", self._counted_query), patch("pbz.synthtest.synth.build_info", info):
            empty = synthtest.run(self.ws, self.project, "empty")
            bad = synthtest.run(self.ws, self.project, "bad")
        self.assertEqual(empty["result"], "NOT_COMPARABLE")
        self.assertNotEqual(empty["result"], "SAME")
        self.assertEqual(bad["result"], "NOT_COMPARABLE")
        self.assertEqual(bad["queries"], [])
        self.assertEqual(self.calls, {"query": 0, "info": 0})

    def test_malformed_saved_query_records_are_not_comparable(self):
        info = {"seed": 1, "rows": 20, "profile": "standard"}
        gold = {"id": "q", "dax": "EVALUATE ROW()", "columns": ["v"], "rows": [[1]]}
        doc = {"model_hash": synthtest.model_hash(self.project), "synth": info}
        self._mark(datetime.now().isoformat())
        cases = {
            "short-row": {"rows": [[]]},
            "string-row": {"rows": ["1"]},
            "nested-cell": {"rows": [[{"value": 1}]]},
            "bad-keys": {"keys": ["missing"]},
            "error-zero": {"error": 0},
            "error-false": {"error": False},
            "error-empty-string": {"error": ""},
            "error-empty-list": {"error": []},
        }
        with patch("pbz.synthtest.QUERY", self._counted_query):
            self._save("valid", dict(doc, queries=[gold]))
            self.assertEqual(synthtest.run(self.ws, self.project, "valid")["result"], "SAME")
            self.assertEqual(self.calls["query"], 1)
            for name, malformed in cases.items():
                with self.subTest(case=name):
                    self._save(name, dict(doc, queries=[dict(gold, **malformed)]))
                    path = Path(synthtest._path(self.ws, name))
                    before = path.read_bytes()
                    self.calls["query"] = 0
                    out = synthtest.run(self.ws, self.project, name)
                    self.assertEqual(self.calls["query"], 0)
                    self.assertEqual(out, {
                        "verb": "synth-test", "action": "run", "name": name,
                        "result": "NOT_COMPARABLE", "summary": {}, "tolerance": 1e-9,
                        "queries": [], "data": "synthetic", "note": "saved envelope is malformed",
                    })
                    self.assertEqual(path.read_bytes(), before)

    def test_list_reports_array_document_as_unreadable(self):
        self._save("valid", {"synth": {"seed": 1, "rows": 20}, "queries": []})
        expected = {"verb": "synth-test", "action": "list", "tests": [
            {"name": "valid", "saved": None, "queries": 0, "seed": 1, "rows": 20},
        ]}
        self.assertEqual(synthtest.list_(self.ws), expected)
        self._save("array", [])
        expected["tests"].insert(0, {"name": "array", "error": "unreadable"})
        self.assertEqual(synthtest.list_(self.ws), expected)

    def test_invalid_and_stale_builds_are_not_comparable(self):
        doc = {"name": "q", "model_hash": synthtest.model_hash(self.project),
               "synth": {"seed": 1, "rows": 20, "profile": "standard"},
               "queries": [{"id": "q", "dax": "EVALUATE ROW()", "columns": ["v"], "rows": [[1]]}]}
        self._save("when", doc)
        self._mark("not-a-timestamp")
        with patch("pbz.synthtest.QUERY", self._counted_query):
            bad = synthtest.run(self.ws, self.project, "when")
        self.assertEqual(bad["result"], "NOT_COMPARABLE")
        self.assertNotEqual(bad["result"], "SAME")
        old = (datetime.now() - timedelta(days=2)).isoformat(timespec="seconds")
        self._mark(old)
        for path in synthtest._model_files(self.project):
            os.utime(path, None)
        with patch("pbz.synthtest.QUERY", self._counted_query):
            stale = synthtest.run(self.ws, self.project, "when")
        self.assertEqual(stale["result"], "NOT_COMPARABLE")
        self.assertIn("synth_stale", stale.get("drift", {}))
        self.assertEqual(self.calls["query"], 0)

    def test_check_refuses_stale_evidence_before_executing(self):
        spec = {"checks": [{"id": "e", "kind": "executes", "expr": "1"}]}
        self._mark("not-a-timestamp")
        with patch("pbz.synthtest.QUERY", self._counted_query):
            bad = synthtest.check(self.ws, self.project, spec)
        self.assertEqual(bad["result"], "NOT_COMPARABLE")
        self.assertIn("built", bad.get("drift", {}))
        self.assertEqual(bad["results"], [])
        self.assertEqual(self.calls["query"], 0)
        old = (datetime.now() - timedelta(days=2)).isoformat(timespec="seconds")
        self._mark(old)
        for path in synthtest._model_files(self.project):
            os.utime(path, None)
        with patch("pbz.synthtest.QUERY", self._counted_query):
            stale = synthtest.check(self.ws, self.project, spec)
        self.assertEqual(stale["result"], "NOT_COMPARABLE")
        self.assertIn("synth_stale", stale.get("drift", {}))
        self.assertEqual(stale["results"], [])
        self.assertEqual(self.calls["query"], 0)
        # Guard: a fresh build still executes the check.
        self._mark(datetime.now().isoformat(timespec="seconds"))
        with patch("pbz.synthtest.QUERY", self._counted_query):
            fresh = synthtest.check(self.ws, self.project, spec)
        self.assertEqual(fresh["results"][0]["status"], "PASS")
        self.assertNotIn("drift", fresh)
        self.assertEqual(self.calls["query"], 1)

    def _grouped_stub(self, truncated, grouped, total):
        """Synth-query stub: grouped (SUMMARIZECOLUMNS) answers carry `truncated`; ROW totals never do."""
        def stub(ws, project, dax, max_rows=500):
            if "SUMMARIZECOLUMNS" in dax:
                return {"columns": ["k", "a", "b"][:len(grouped[0])], "rows": [list(r) for r in grouped],
                        "truncated": truncated}
            return {"columns": ["t"], "rows": [[total]], "truncated": False}
        return stub

    def _model(self):
        from pbz import tmdl
        return tmdl.load_model(os.path.join(self.project.mirror_model, "definition"),
                               root=os.path.dirname(self.project.mirror_model))

    def test_truncated_grouped_equal_is_not_comparable(self):
        model = self._model()
        by = ["'Customer'[Segment]"]
        equal_rows = [["Corporate", 10.0, 10.0], ["Retail", 20.0, 20.0]]
        with patch("pbz.synthtest.QUERY", self._grouped_stub(True, equal_rows, 30.0)):
            out = synthtest._equal(self.ws, self.project, model, "[Total Sales]", "SUM('Sales'[Amount])",
                                   by, [], 1e-9)
        self.assertEqual(out["status"], "NOT_COMPARABLE", out)
        self.assertEqual(out["mismatch"], "UNKNOWN", out)
        self.assertEqual(out["groups_compared"], 2, out)
        self.assertEqual(out["note"], f"only the first {synthtest.MAX_ROWS} groups were returned", out)
        # Control: the same equal values untruncated still PASS.
        with patch("pbz.synthtest.QUERY", self._grouped_stub(False, equal_rows, 30.0)):
            ok = synthtest._equal(self.ws, self.project, model, "[Total Sales]", "SUM('Sales'[Amount])",
                                  by, [], 1e-9)
        self.assertEqual(ok["status"], "PASS", ok)

    def test_truncated_additive_is_not_comparable(self):
        model = self._model()
        check = {"kind": "additive", "expr": "[Total Sales]", "by": ["'Customer'[Segment]"]}
        rows = [["Corporate", 10.0], ["Retail", 20.0]]
        with patch("pbz.synthtest.QUERY", self._grouped_stub(True, rows, 30.0)):
            out = synthtest._check_one(self.ws, self.project, model, check)
        self.assertEqual(out["status"], "NOT_COMPARABLE", out)
        self.assertEqual(out["groups"], 2, out)
        self.assertEqual(out["note"], f"only the first {synthtest.MAX_ROWS} groups were returned", out)
        with patch("pbz.synthtest.QUERY", self._grouped_stub(False, rows, 30.0)):
            ok = synthtest._check_one(self.ws, self.project, model, check)
        self.assertEqual(ok["status"], "PASS", ok)

    def test_private_recovery_cli_and_mcp_redact(self):
        reg = consumers._reg_path(self.ws)
        cache = consumers._cache_path(self.ws, "c1")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        real_write = common.write_text
        real_replace = common.replace_bytes
        argv = ["--workspace", self.ws.root, "--project", "Parity", "consumers", "add",
                "--label", "notes", "--object", "[Total Sales]"]
        for via_mcp in (False, True):
            with self.subTest(via_mcp=via_mcp):
                with open(reg, "w", encoding="utf-8") as f:
                    f.write('{"version": 1, "consumers": []}\n')
                calls = []

                def boom(path, text, bom=b"", *, root=None, **kw):
                    calls.append(("write_text", path))
                    if path == reg:
                        # write_text uses replace_bytes for the forward write too.
                        with patch("pbz.common.replace_bytes", real_replace):
                            return real_write(path, text, bom, root=root, **kw)
                    self.assertEqual(path, cache)
                    raise OSError(SECRET + PNG.decode("latin1"))

                def bad_restore(path, data, *, root=None, **_kw):
                    calls.append(("replace_bytes", path))
                    raise OSError(SECRET + PNG.decode("latin1"))

                def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
                    fake_bounded.calls.append(command)
                    out = io.StringIO()
                    with redirect_stdout(out):
                        code = cli.main(command[3:])
                    return code, out.getvalue().encode("utf-8"), None
                fake_bounded.calls = []

                with patch("pbz.cli.find_workspace", return_value=self.ws), \
                        patch("pbz.common.write_text", boom), patch("pbz.common.replace_bytes", bad_restore):
                    if via_mcp:
                        with patch("pbz.mcp._bounded_output", fake_bounded):
                            mcp_out = mcp.call_tool("consumers", {"action": "add", "objects": ["[Total Sales]"],
                                                          "label": "notes", "workspace": self.ws.root,
                                                          "project": "Parity"}, self.ws.root, None)
                        self.assertTrue(fake_bounded.calls)
                        self.assertTrue(mcp_out["isError"])
                        text = json.dumps(mcp_out)
                    else:
                        buf = io.StringIO()
                        with redirect_stdout(buf):
                            rc = cli.main(argv)
                        self.assertNotEqual(rc, 0)
                        text = buf.getvalue()
                self.assertIn(("write_text", cache), calls)
                self.assertIn(("replace_bytes", reg), calls)
                self.assertIn("RECOVERY_REQUIRED", text)
                banned = (SECRET, "PNG-BYTES-NOT-A-PATH", self.ws.private, self.ws.root,
                          json.dumps(self.ws.private)[1:-1], json.dumps(self.ws.root)[1:-1],
                          "OSError", ".pbz-restore", PNG.decode("latin1"))
                surfaces = [text]
                if via_mcp:
                    raw_fields = [c.get("text", "") for c in mcp_out.get("content", [])
                                  if isinstance(c, dict)]
                    surfaces.append("\n".join(raw_fields))
                    decoded = []
                    for field in raw_fields:
                        try:
                            decoded.extend(_decoded_strings(json.loads(field)))
                        except ValueError:
                            pass
                    surfaces.append("\n".join(decoded))
                else:
                    try:
                        surfaces.append("\n".join(_decoded_strings(json.loads(text))))
                    except ValueError:
                        pass
                self.assertIn("RECOVERY_REQUIRED", surfaces[-1])
                for surface in surfaces:
                    for needle in banned:
                        self.assertNotIn(needle, surface)


class SynthtestCompareTests(unittest.TestCase):
    def test_identical_errors_are_not_same(self):
        compared = synthtest.compare({"error": "SYNTAX"}, {"error": "SYNTAX"})
        self.assertNotEqual(compared["result"], "SAME")
        self.assertTrue(str(compared["result"]).startswith("ERROR"))



class SynthRootRestoreProbeTests(unittest.TestCase):
    def _run_honesty_case(self):
        # DPAPI can fail in setUp on Linux. Observe the env after unittest cleanups either way.
        case = SynthtestHonestyTests("test_list_reports_array_document_as_unreadable")
        case.run(unittest.TestResult())

    def test_restores_existing_synth_root(self):
        sentinel = "T29-1 honesty synth root sentinel"
        with patch.dict(os.environ, PBZ_SYNTH_ROOT=sentinel):
            self._run_honesty_case()
            # RED on base.
            self.assertEqual(os.environ.get("PBZ_SYNTH_ROOT"), sentinel,
                             "T29-1 honesty: previous PBZ_SYNTH_ROOT was not restored")

    def test_restores_unset_synth_root(self):
        with patch.dict(os.environ):
            os.environ.pop("PBZ_SYNTH_ROOT", None)
            self._run_honesty_case()
            # RED on base.
            self.assertFalse("PBZ_SYNTH_ROOT" in os.environ,
                             "T29-1 honesty: initially unset PBZ_SYNTH_ROOT was left set")



class SynthtestHonestyT317WitnessTests(unittest.TestCase):
    def test_identical_errors_needs_no_project_fixture(self):
        method = "test_identical_errors_are_not_same"
        loader = unittest.TestLoader()
        owners = [
            case for case in vars(sys.modules[__name__]).values()
            if isinstance(case, type) and issubclass(case, unittest.TestCase)
            and method in loader.getTestCaseNames(case)
        ]
        self.assertEqual(len(owners), 1, owners)
        with (
            patch.dict(os.environ, PBZ_FAKE_DPAPI="1", PBZ_TEST_HARNESS="1"),
            patch.object(test_parity, "build", wraps=test_parity.build) as build,
            patch.object(mirror, "pull", wraps=mirror.pull) as pull,
        ):
            result = owners[0](method).run()
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.errors + result.failures + result.skipped, [])
        self.assertEqual(
            {"build": build.call_count, "pull": pull.call_count},
            {"build": 0, "pull": 0},
        )



if __name__ == "__main__":
    unittest.main()
