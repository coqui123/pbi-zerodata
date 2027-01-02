"""Strict disclosure strips bands, including a shape-mode cache.
Run: python tests/test_memory_disclosure.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import checks, cli, common, describe, dpapi, engine, index_store, mcp, memory, mirror, policy  # noqa: E402

SENTINEL = "SECRET_ENGINE_SENTINEL_9f3a"


def _bands(blob):
    return "size_band" in blob or "share_band" in blob


def _surface_problems(cli_rc, cli_text, mcp_out, needle, expect_ok=True, forbidden=()):
    problems = []
    if (cli_rc == 0) != expect_ok:
        problems.append(f"CLI: unexpected return code {cli_rc!r}")
    is_error = mcp_out.get("isError")
    if is_error is not (not expect_ok):
        problems.append(f"MCP: unexpected isError {is_error!r}")
    for surface, text in (("CLI", cli_text), ("MCP", mcp_out["content"][0]["text"])):
        if needle not in text:
            problems.append(f"{surface}: missing {needle!r}")
        for token in forbidden:
            if token in text:
                problems.append(f"{surface}: found forbidden {token!r}")
    return problems


class SurfaceProblemsTests(unittest.TestCase):
    def setUp(self):
        self.needle = "EXPECTED"
        self.mcp_out = {"content": [{"text": self.needle}], "isError": False}

    def assert_surface_problem(self, surface, problems):
        self.assertTrue(problems, f"Expected a {surface} problem")
        self.assertTrue(any(surface in problem for problem in problems), problems)

    def test_surface_problems_detect_cli_rc(self):
        self.assert_surface_problem("CLI", _surface_problems(1, self.needle, self.mcp_out, self.needle))

    def test_surface_problems_detect_cli_needle_missing(self):
        self.assert_surface_problem("CLI", _surface_problems(0, "other", self.mcp_out, self.needle))

    def test_surface_problems_detect_mcp_needle_missing(self):
        self.mcp_out["content"][0]["text"] = "other"
        self.assert_surface_problem("MCP", _surface_problems(0, self.needle, self.mcp_out, self.needle))

    def test_surface_problems_detect_mcp_is_error(self):
        for fields in ({"isError": True}, {}, {"isError": "False"}):
            with self.subTest(fields=fields):
                mcp_out = {"content": self.mcp_out["content"], **fields}
                self.assert_surface_problem("MCP", _surface_problems(0, self.needle, mcp_out, self.needle))

    def test_surface_problems_detect_wrong_expected_error_classification(self):
        for surface, rc, is_error in (("CLI", 0, True), ("MCP", 1, False)):
            with self.subTest(surface=surface):
                self.mcp_out["isError"] = is_error
                self.assert_surface_problem(surface, _surface_problems(
                    rc, self.needle, self.mcp_out, self.needle, expect_ok=False))

    def test_surface_problems_detect_forbidden_on_either_surface(self):
        for surface in ("CLI", "MCP"):
            with self.subTest(surface=surface):
                cli_text = self.needle + (" forbidden" if surface == "CLI" else "")
                self.mcp_out["content"][0]["text"] = self.needle + (" forbidden" if surface == "MCP" else "")
                self.assertTrue(_surface_problems(
                    0, cli_text, self.mcp_out, self.needle, forbidden=("forbidden",)))

    def test_surface_problems_accept_success(self):
        self.assertEqual(_surface_problems(0, self.needle, self.mcp_out, self.needle), [])

    def test_surface_problems_accept_expected_error(self):
        self.mcp_out["isError"] = True
        self.assertEqual(_surface_problems(
            1, self.needle, self.mcp_out, self.needle, expect_ok=False), [])


class MemoryDisclosureFixtureTests(unittest.TestCase):
    def test_t36_12_template_copies_match_fresh_fixtures_in_both_orders(self):
        from contextlib import ExitStack
        from datetime import datetime

        class FixtureClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 1, 3, 3, 4, 5, tzinfo=tz)

        self.enterContext(patch.object(mirror.dt, "datetime", FixtureClock))
        names = unittest.TestLoader().getTestCaseNames(MemoryDisclosureTests)
        self.assertEqual(len(names), 13)
        excluded = {"private/key.bin", "private/index.json", "private/categories.bin"}

        def snapshot(root, private):
            return {
                f"{label}/{path.relative_to(base).as_posix()}": path.read_bytes() if path.is_file() else None
                for label, base in (("ws", Path(root)), ("private", Path(private)))
                for path in base.rglob("*")
                if f"{label}/{path.relative_to(base).as_posix()}" not in excluded
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ws")
            test_parity.build(root)
            fresh = common.Workspace(root)
            fresh.private = os.path.join(tmp, "private")
            os.makedirs(fresh.private)
            mirror.pull(fresh, fresh.project())
            pol = policy.load(fresh)
            pol["disclosure"] = "strict"
            policy.save(fresh, pol)
            excluded.update(f"private/{path.name}" for path in Path(fresh.private).glob("tokens.*"))
            expected = snapshot(root, fresh.private)

        mutators = {name: getattr(MemoryDisclosureTests, name) for name in (
            "test_summary_drops_unknown_band_vocabulary_and_keeps_siblings",
            "test_summary_is_project_bound_on_every_describe_path",
        )}

        def exercise(case):
            ws, project = case.ws, case.project
            self.assertEqual(list(Path(ws.private).glob("tokens.*")), [])
            actual = snapshot(ws.root, ws.private)
            self.assertEqual(actual.keys(), expected.keys())
            differences = [path for path in actual if actual[path] != expected[path]]
            self.assertEqual(differences, [])
            template_root = os.path.dirname(build.call_args.args[0])
            if template_root != os.path.dirname(ws.root):
                marker = template_root.encode("utf-8")
                escaped = json.dumps(template_root)[1:-1].encode("utf-8")
                for name, data in actual.items():
                    if data is not None:
                        self.assertNotIn(marker, data, name)
                        self.assertNotIn(escaped, data, name)
                for path in (project.mirror_model, project.mirror_report, ws.policy_path, ws.private):
                    self.assertNotIn(template_root, path)
            method = mutators.get(case._testMethodName)
            if method is not None:
                method(case)
            # Every case mutates both trees. The following case must still start pristine.
            (Path(ws.pbz_dir) / "fixture-mutation").touch()
            (Path(ws.private) / "fixture-mutation").touch()

        real_copy = shutil.copytree
        for order in (names, names[::-1]):
            with self.subTest(first=order[0]):
                copies = []
                copying = False

                def copytree(src, dst, *args, **kwargs):
                    nonlocal copying
                    if copying:
                        return real_copy(src, dst, *args, **kwargs)
                    if pull.call_args and os.fspath(src) in (
                        pull.call_args.args[0].root, pull.call_args.args[0].private,
                    ):
                        copies.append((src, dst))
                    copying = True
                    try:
                        return real_copy(src, dst, *args, **kwargs)
                    finally:
                        copying = False

                with ExitStack() as stack:
                    build = stack.enter_context(patch.object(test_parity, "build", wraps=test_parity.build))
                    pull = stack.enter_context(patch.object(mirror, "pull", wraps=mirror.pull))
                    stack.enter_context(patch.object(shutil, "copytree", side_effect=copytree))
                    for name in names:
                        stack.enter_context(patch.object(MemoryDisclosureTests, name, exercise))
                    result = unittest.TestResult()
                    unittest.TestSuite(MemoryDisclosureTests(name) for name in order).run(result)
                self.assertEqual(result.testsRun, len(names))
                self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
                self.assertEqual((build.call_count, pull.call_count, len(copies)), (1, 1, 2 * len(names)))


class MemoryDisclosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        template = cls.enterClassContext(tempfile.TemporaryDirectory())
        root = os.path.join(template, "ws")
        test_parity.build(root)
        cls.template = common.Workspace(root)
        cls.template.private = os.path.join(template, "private")
        os.makedirs(cls.template.private)
        mirror.pull(cls.template, cls.template.project())
        pol = policy.load(cls.template)
        pol["disclosure"] = "strict"
        policy.save(cls.template, pol)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        private = os.path.join(self.tmp.name, "private")
        shutil.copytree(self.template.root, root)
        shutil.copytree(self.template.private, private)
        for path in Path(private).glob("tokens.*"):
            path.unlink()
        self.ws = common.Workspace(root)
        self.ws.private = private
        self.project = self.ws.project()

    def _engine(self, verb, payload, timeout=30):
        return {"ok": True, "model": {"size_band": "<1 MiB"},
                "tables": [{"name": "Sales", "size_band": "1-10 MiB", "share_band": ">=20%",
                            "columns": [{"name": "Date", "size_band": "<1 MiB", "share_band": "<1%",
                                         "time_part": True}],
                            "hierarchies": []}],
                "relationships": [], "coverage": "FULL", "predicates": "DONE"}

    # PKG-T4-04 T36-13
    def test_shape_run_and_load_retain_bands(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        policy.save(self.ws, pol)
        with patch.object(memory, "engine_call", side_effect=self._engine), \
                patch.object(memory.desktop, "require_port", return_value=1):
            live = memory.run(self.ws, self.project)
        loaded = memory.load(self.ws, self.project)
        self.assertEqual(loaded["disclosure"], "shape")
        self.assertIs(loaded["stale"], False)
        for source, result in (("run", live), ("load", loaded)):
            with self.subTest(source=source):
                self.assertEqual(result["model"], {"size_band": "<1 MiB"})
                self.assertEqual(result["tables"], [{
                    "name": "Sales", "size_band": "1-10 MiB", "share_band": ">=20%",
                    "columns": [{"name": "Date", "size_band": "<1 MiB", "share_band": "<1%",
                                 "time_part": True}],
                    "hierarchies": [],
                }])

    # PKG-T4-04 T36-13
    def test_strict_nested_projection_is_exact_and_idempotent(self):
        metadata = {"verb": "memory", "project": self.project.name,
                    "saved_at": "2026-01-01T00:00:00", "mirror_rev": memory._rev(self.ws, self.project),
                    "disclosure": "shape"}
        path = Path(self.ws.pbz_dir) / "memory.json"
        for name, field, value, projected in (
            ("nested columns and hierarchies", "tables",
             [{"name": "Sales", "size_band": "1-10 MiB", "share_band": ">=20%",
               "columns": [{"name": "Date", "size_band": "<1 MiB", "share_band": "<1%",
                            "segment_band": "1-9", "encoding": "Hash", "time_part": True}],
               "hierarchies": [{"name": "Calendar", "size_band": "<1 MiB"}]}],
             [{"name": "Sales", "columns": [{"name": "Date", "encoding": "Hash", "time_part": True}],
               "hierarchies": [{"name": "Calendar"}]}]),
            ("relationship count", "relationships",
             [{"name": "r", "from": "Sales[Date]", "to": "Calendar[Date]",
               "size_band": "<1 MiB", "ri_count": "1-9", "ri": "RI_OK"}],
             [{"name": "r", "from": "Sales[Date]", "to": "Calendar[Date]", "ri": "RI_OK"}]),
        ):
            with self.subTest(case=name):
                base = {"tables": [], "relationships": [], "coverage": "FULL", "predicates": "DONE"}
                body = {**base, field: value}
                expected = {**base, field: projected}
                once = memory._strip_bands(body)
                self.assertEqual(once, expected)
                self.assertEqual(memory._strip_bands(once), expected)

                path.write_text(json.dumps({**metadata, **body}), encoding="utf-8")
                loaded = memory.load(self.ws, self.project)
                self.assertEqual(loaded, {**metadata, **expected, "disclosure": "strict",
                                          "stale": False, "saved": ".pbz/memory.json"})
                path.write_text(json.dumps(loaded), encoding="utf-8")
                self.assertEqual(memory.load(self.ws, self.project), loaded)

    # PKG-T4-04 T36-13
    def test_exhausted_probe_budget_refuses_run_but_allows_load(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        pol["budgets"]["probes_per_day"] = 1
        policy.save(self.ws, pol)
        path = Path(self.ws.pbz_dir) / "memory.json"
        with patch.object(memory, "engine_call", side_effect=self._engine) as engine_call, \
                patch.object(memory.desktop, "require_port", return_value=1):
            first = memory.run(self.ws, self.project)
            self.assertEqual(first["saved"], ".pbz/memory.json")
            engine_call.assert_called_once()
            budget = checks.budget_status(self.ws, "probes")
            self.assertEqual(budget, {"used_today": 1, "limit": 1, "remaining": 0})
            saved_bytes = path.read_bytes()
            engine_call.reset_mock()

            self.assertEqual(memory.run(self.ws, self.project), {
                "verb": "memory", "status": "BUDGET",
                "note": "daily probe budget reached; the user can reset it",
            })
            engine_call.assert_not_called()
            self.assertEqual(path.read_bytes(), saved_bytes)
            self.assertEqual(checks.budget_status(self.ws, "probes"), budget)

            doc = json.loads(saved_bytes)
            self.assertEqual(memory.load(self.ws, self.project), {
                **first, "disclosure": "shape", "saved_at": doc["saved_at"],
                "mirror_rev": doc["mirror_rev"], "stale": False,
            })
            engine_call.assert_not_called()
            self.assertEqual(checks.budget_status(self.ws, "probes"), budget)

    def test_strict_live_and_cached_shape_drop_bands(self):
        """A-memory-3: one policy read supplies the live disclosure projection."""
        for disclosure in ("strict", "shape"):
            with self.subTest(disclosure=disclosure):
                with patch.object(memory.policy_mod, "load", return_value={"disclosure": disclosure}) as load, \
                        patch.object(memory, "engine_call", side_effect=self._engine) as engine_call, \
                        patch.object(memory.desktop, "require_port", return_value=1), \
                        patch.object(memory.checks, "spend", return_value=True), \
                        patch.object(memory, "_rev", return_value="m-fixture"):
                    result = memory.run(self.ws, self.project)
                self.assertEqual(engine_call.call_args.args[1]["disclosure"], disclosure)
                self.assertEqual(bool(_bands(json.dumps(result))), disclosure == "shape")
                saved = json.loads((Path(self.ws.pbz_dir) / "memory.json").read_text(encoding="utf-8"))
                self.assertTrue(saved.pop("saved_at"))
                self.assertEqual(saved, {**{k: v for k, v in result.items() if k != "saved"},
                                         "disclosure": disclosure, "mirror_rev": "m-fixture"})
                self.assertEqual(load.call_count, 1)
        with patch.object(memory.policy_mod, "load", side_effect=common.PbzError("REFUSED")), \
                patch.object(memory.desktop, "require_port") as port:
            with self.assertRaises(common.PbzError) as caught:
                memory.run(self.ws, self.project)
            self.assertEqual(caught.exception.code, "REFUSED")
            port.assert_not_called()
        with patch("pbz.memory.engine_call", self._engine), patch("pbz.memory.desktop.require_port", lambda p: 1), \
                patch("pbz.memory.checks.spend", lambda *a, **k: True):
            live = memory.run(self.ws, self.project)
        blob = json.dumps(live)
        self.assertFalse(_bands(blob))
        self.assertTrue(live["tables"][0]["columns"][0]["time_part"])
        cached = {"verb": "memory", "project": self.project.name, "disclosure": "shape",
                  "saved_at": "2026-01-01T00:00:00", "mirror_rev": "m-old",
                  "model": {"size_band": "<1 MiB"},
                  "tables": [{"name": "Sales", "size_band": "1-10 MiB", "share_band": "<1%",
                              "columns": [{"name": "Date", "time_part": True, "size_band": "<1 MiB",
                                           "share_band": "1-5%"}],
                              "hierarchies": [{"name": "Cal", "size_band": "<1 MiB"}]}],
                  "relationships": [{"name": "r", "size_band": "<1 MiB"}],
                  "coverage": "FULL", "predicates": "DONE"}
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(os.path.join(self.ws.pbz_dir, "memory.json"), "w", encoding="utf-8") as f:
            json.dump(cached, f)
        loaded = memory.load(self.ws, self.project)
        text = json.dumps(loaded)
        self.assertFalse(_bands(text))
        self.assertEqual(loaded["disclosure"], "strict")
        self.assertTrue(loaded["tables"][0]["columns"][0]["time_part"])
        buf = io.StringIO()
        with patch("pbz.memory.engine_call", self._engine), patch("pbz.memory.desktop.require_port", lambda p: 1), \
                patch("pbz.memory.checks.spend", lambda *a, **k: True), redirect_stdout(buf):
            rc = cli.main(["--workspace", self.ws.root, "--project", "Parity", "audit", "memory"])

            def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
                fake_bounded.calls.append(command)
                out = io.StringIO()
                with redirect_stdout(out):
                    code = cli.main(command[3:])
                return code, out.getvalue().encode("utf-8"), None
            fake_bounded.calls = []

            with patch("pbz.mcp._bounded_output", fake_bounded):
                mcp_out = mcp.call_tool("audit", {"action": "memory", "workspace": self.ws.root,
                                                  "project": "Parity"}, self.ws.root, None)
        self.assertTrue(fake_bounded.calls)
        self.assertEqual(_surface_problems(
            rc, buf.getvalue(), mcp_out, "time_part", forbidden=("size_band", "share_band")), [])

    def test_describe_reprojects_shape_index_on_all_four_paths(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        policy.save(self.ws, pol)

        def index_engine(verb, payload, timeout=30):
            dpapi.load_key(self.ws.private)
            with open(os.path.join(self.ws.private, "index.json"), "w") as handle:
                json.dump({"columns": {"Sales[Comment]": {"type": "string", "class": "high"}}}, handle)
            dpapi.write_protected(os.path.join(self.ws.private, "categories.bin"), b"{}")
            return {"ok": True, "tables": [{"table": "Sales", "rows_bucket": "10-99", "columns": [
                {"column": "Comment", "class": "high", "card_bucket": "10-99", "blank_bucket": "none"}]}]}

        with patch("pbz.checks.engine_call", index_engine), patch("pbz.checks.desktop.require_port", return_value=1):
            checks.index(self.ws, self.project)
        paths = (lambda: describe.overview(self.ws, self.project),
                 lambda: describe.describe(self.ws, self.project, "Sales"),
                 lambda: describe.describe(self.ws, self.project, "Sales[Comment]"),
                 lambda: describe.values(self.ws, self.project, "Sales[Comment]"))
        for read in paths:
            self.assertIn("_bucket", json.dumps(read()))  # Shape positive control on every path.
        self.assertEqual(describe._index_summary(self.ws, self.project)["Sales"]["columns"], [
            {"column": "Comment", "class": "high", "card_bucket": "10-99", "blank_bucket": "none"}])
        column = describe.describe(self.ws, self.project, "Sales[Comment]")
        self.assertEqual(column, {"verb": "describe", "column": "Sales[Comment]", "type": "string",
            "class": "sensitive", "calculated": False, "hidden": False,
            "card_bucket": "10-99", "blank_bucket": "none", "used_by_visuals": []})
        pol["disclosure"] = "strict"
        policy.save(self.ws, pol)  # Same stored generation, no reindex.
        for read in paths:
            self.assertNotIn("_bucket", json.dumps(read()))

    def test_summary_drops_unknown_band_vocabulary_and_keeps_siblings(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        policy.save(self.ws, pol)
        summary = {"project": self.project.name, "tables": [{"table": "Sales", "rows_bucket": "lots",
            "columns": [{"column": "Bad", "card_bucket": "lots", "blank_bucket": "lots"},
                        {"column": "Good", "card_bucket": "1-9", "blank_bucket": "<1%"}]}]}
        stored = {"index-summary.json": json.dumps(summary).encode()}
        self.assertEqual(describe._index_summary(self.ws, self.project, stored=stored), {
            "Sales": {"table": "Sales", "columns": [{"column": "Bad"},
                {"column": "Good", "card_bucket": "1-9", "blank_bucket": "<1%"}]}})

    def test_probe_defaults_to_mirror_columns_and_preserves_flags(self):
        def probe_engine(verb, payload, timeout=30):
            self.assertEqual(verb, "probe")
            self.assertEqual(payload["disclosure"], "strict")
            self.assertIn("Comment", payload["columns"])
            return engine._project(verb, {"ok": True, "verb": "probe", "table": "Sales", "rows_bucket": "1-9",
                "columns": [{"column": "Comment", "type": "string", "has_blanks": True, "card_bucket": "1-9"},
                            {"column": SENTINEL, "type": "string", "has_blanks": False}]}, payload)
        with patch("pbz.checks.engine_call", probe_engine), patch("pbz.checks.desktop.require_port", return_value=1), \
                patch("pbz.checks.spend", return_value=True):
            out = checks.probe(self.ws, self.project, "Sales", None)
        self.assertEqual(out["columns"], [{"column": "Comment", "type": "string", "has_blanks": True}])
        self.assertNotIn("_bucket", json.dumps(out))
        self.assertNotIn(SENTINEL, json.dumps(out))

    def test_summary_is_project_bound_on_every_describe_path(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        policy.save(self.ws, pol)
        dpapi.load_key(self.ws.private)
        with open(os.path.join(self.ws.private, "index.json"), "w") as handle:
            json.dump({"columns": {}}, handle)
        dpapi.write_protected(os.path.join(self.ws.private, "categories.bin"), b"{}")
        summary = {"project": self.project.name, "tables": [{"table": "Sales", "rows_bucket": "10-99", "columns": [
            {"column": "Comment", "card_bucket": "10-99"}]}]}
        index_store.publish(self.ws.private, self.project.name, summary)
        self.assertIn("Sales", describe._index_summary(self.ws, self.project))
        other = common.Project(self.ws, "Other")
        shutil.copytree(self.project.mirror_model, other.mirror_model)
        shutil.copytree(self.project.mirror_report, other.mirror_report)
        paths = (lambda p: describe.overview(self.ws, p),
                 lambda p: describe.describe(self.ws, p, "Sales"),
                 lambda p: describe.describe(self.ws, p, "Sales[Comment]"),
                 lambda p: describe.values(self.ws, p, "Sales[Comment]"))
        for read in paths:
            self.assertIn("_bucket", json.dumps(read(self.project)))
            self.assertNotIn("10-99", json.dumps(read(other)))
        for legacy in ({"tables": summary["tables"]}, {**summary, "project": "Other"}):
            index_store.publish(self.ws.private, self.project.name, legacy)
            self.assertEqual(describe._index_summary(self.ws, self.project), {})

    def test_summary_malformed_entries_and_shared_recursive_stripper(self):
        dpapi.load_key(self.ws.private)
        with open(os.path.join(self.ws.private, "index.json"), "w") as handle:
            json.dump({"columns": {}}, handle)
        dpapi.write_protected(os.path.join(self.ws.private, "categories.bin"), b"{}")
        for malformed in (None, [], {"tables": None}):
            index_store.publish(self.ws.private, self.project.name,
                                {**malformed, "project": self.project.name} if isinstance(malformed, dict) else malformed)
            self.assertEqual(describe._index_summary(self.ws, self.project), {})
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        policy.save(self.ws, pol)
        for malformed in (None, 3, [], {}, {"table": []}):
            with self.subTest(summary=malformed):
                index_store.publish(self.ws.private, self.project.name, {"project": self.project.name,
                    "tables": [malformed, {"table": "Sales", "rows_bucket": {"secret": SENTINEL},
                        "extra": SENTINEL, "columns": [None, 5, {}, {"column": "Comment",
                            "card_bucket": "1-9", "nested": [{"custom_bucket": "1-9"}]}]}]})
                out = describe._index_summary(self.ws, self.project)
                self.assertIn("Sales", out)
                self.assertEqual(out["Sales"], {"table": "Sales", "columns": [
                    {"column": "Comment", "card_bucket": "1-9"}]})
                self.assertNotIn("rows_bucket", out["Sales"])
                self.assertNotIn(SENTINEL, json.dumps(out))
        pol["disclosure"] = "strict"
        policy.save(self.ws, pol)
        self.assertNotIn("_bucket", json.dumps(describe._index_summary(self.ws, self.project)))
        body = {"rows_bucket": "1-9", "nested": [{"custom_bucket": "1-9", "ri": "RI_OK"}]}
        self.assertEqual(memory._strip_bands(body), {"nested": [{"ri": "RI_OK"}]})

    def test_grouped_equal_cli_returns_tokens_for_the_ten_engine_groups(self):
        pol = policy.load(self.ws)
        pol["disclosure"] = "shape"
        pol["reveal_columns"] = ["Sales[Comment]"]
        policy.save(self.ws, pol)
        hashes = [dpapi.hmac_hex(dpapi.load_key(self.ws.private), f"private-{i}") for i in range(10)]

        def engine(verb, payload, timeout=30):
            self.assertIn("Sales[Comment]", payload["reveal"])
            return {"ok": True, "checks": [{"id": "equal", "status": "FAIL", "groups": [
                {"Sales[Comment]": {"hmac": h}} for h in hashes] + [
                    {"Sales[Comment]": {"reveal": "Known member"}}]}]}

        spec = {"checks": [{"id": "equal", "kind": "equal", "left": "1", "right": "0",
                            "by": ["Sales[Comment]"]}]}
        outputs = []
        for _ in range(2):
            buf = io.StringIO()
            with patch("pbz.checks.engine_call", engine), patch("pbz.checks.desktop.require_port", return_value=1), \
                    patch("pbz.cli.find_workspace", return_value=self.ws), redirect_stdout(buf):
                cli.main(["--workspace", self.ws.root, "--project", self.project.name, "check", json.dumps(spec)])
            out = json.loads(buf.getvalue())
            self.assertIn("results", out)
            groups = out["results"][0]["groups"]
            self.assertEqual(len(groups), 11)
            emitted = [g["Sales[Comment]"] for g in groups[:10]]
            self.assertTrue(all("«" in value for value in emitted))
            self.assertEqual(len(set(emitted)), 10)
            self.assertEqual(groups[10]["Sales[Comment]"], "Known member")
            self.assertTrue(all(h not in buf.getvalue() for h in hashes))
            outputs.append(emitted)
        self.assertEqual(outputs[0], outputs[1])

    def test_no_index_rows_bucket_defaults_follow_disclosure(self):
        for mode in ("shape", "strict"):
            pol = policy.load(self.ws)
            pol["disclosure"] = mode
            policy.save(self.ws, pol)
            overview = describe.overview(self.ws, self.project)
            detail = describe.describe(self.ws, self.project, "Sales")
            sales = next(t for t in overview["tables"] if t["table"] == "Sales")
            if mode == "shape":
                self.assertEqual(sales["rows_bucket"], "unknown")
                self.assertEqual(detail["rows_bucket"], "unknown (run pbz index)")
            else:
                self.assertNotIn("rows_bucket", sales)
                self.assertNotIn("rows_bucket", detail)

    def test_status_reports_linked_manifest_as_index_error(self):
        target = Path(self.tmp.name) / "manifest.json"
        target.write_text("{}")
        try:
            Path(self.ws.private, "index-current.json").symlink_to(target)
        except OSError:
            self.skipTest("file symlink is unavailable")
        with patch("pbz.cli.engine_call", return_value={"ok": True}):
            out = cli.cmd_status(self.ws, self.project, None)
        self.assertFalse(out["index"])
        self.assertEqual(out["index_error"], "UNSAFE_PATH")

    def test_unexpected_engine_class_is_closed(self):
        def bad(verb, payload, timeout=30):
            return {"ok": False, "class": SENTINEL, "detail": SENTINEL}

        buf = io.StringIO()
        with patch("pbz.memory.engine_call", bad), patch("pbz.memory.desktop.require_port", lambda p: 1), \
                patch("pbz.memory.checks.spend", lambda *a, **k: True), redirect_stdout(buf):
            rc = cli.main(["--workspace", self.ws.root, "--project", "Parity", "audit", "memory"])

            def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
                fake_bounded.calls.append(command)
                out = io.StringIO()
                with redirect_stdout(out):
                    code = cli.main(command[3:])
                return code, out.getvalue().encode("utf-8"), None
            fake_bounded.calls = []

            with patch("pbz.mcp._bounded_output", fake_bounded):
                mcp_out = mcp.call_tool("audit", {"action": "memory", "workspace": self.ws.root,
                                                  "project": "Parity"}, self.ws.root, None)
        self.assertTrue(fake_bounded.calls)
        self.assertNotEqual(rc, 0)
        self.assertTrue(mcp_out["isError"])
        self.assertEqual(_surface_problems(
            rc, buf.getvalue(), mcp_out, "ENGINE_UNAVAILABLE", expect_ok=False, forbidden=(SENTINEL,)), [])


if __name__ == "__main__":
    unittest.main()
