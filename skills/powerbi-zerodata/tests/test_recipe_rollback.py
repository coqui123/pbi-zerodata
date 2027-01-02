"""Recipes parse every step first, then roll the mirror back as one commit.

Run: python tests/test_recipe_rollback.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import cli, common, recipes, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402

SENTINEL = "SENTINEL_ARG_9f3a"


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


def _spec(steps, **extra) -> str:
    body = {"recipe": "t", "version": 1, "steps": steps}
    body.update(extra)
    return json.dumps(body)


class RecipeRollbackTests(unittest.TestCase):
    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        private_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(private_tmp.cleanup)
        env_patch = patch.dict(
            os.environ, {"PBZ_PRIVATE_ROOT": private_tmp.name})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        _write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1400\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure Keep = 1\n\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        _write(os.path.join(project.mirror_report, "definition.pbir"),
               '{"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}\n')
        _write(os.path.join(project.mirror_report, "definition", "report.json"), "{}\n")
        return ws, project

    def _evidence(self, ws) -> str:
        path = os.path.join(ws.pbz_dir, "evidence.jsonl")
        if not os.path.isfile(path):
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read()

    def _assert_mutating_recipe_persists(self, via_cli):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "set", "args": ["[Keep]", "formatString=0.00"]},
        ])
        if via_cli:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = cli.main(["--workspace", ws.root, "--project", project.name, "recipe", "run", spec])
            self.assertEqual(code, 0)
            out = json.loads(stdout.getvalue())
        else:
            out = recipes.run(ws, project, spec)

        self.assertEqual(out["result"], "APPLIED")
        after = _bytes(ws.mirror)
        definition = os.path.join(project.mirror_model, "definition")
        sales = os.path.relpath(os.path.join(definition, "tables", "Sales.tmdl"), ws.mirror)
        database = os.path.relpath(os.path.join(definition, "database.tmdl"), ws.mirror)
        self.assertIn(b"\t\tdisplayFolder: KPIs", after[sales])
        self.assertIn(b"\t\tformatString: 0.00", after[sales])
        self.assertEqual(after[database], before[database])
        changed = {path.replace(os.sep, "/") for path in before.keys() | after.keys()
                   if before.get(path) != after.get(path)}
        self.assertEqual(changed, {sales.replace(os.sep, "/")})
        self.assertCountEqual(out["files_changed"], changed)

    def test_mutating_recipe_persists(self):
        self._assert_mutating_recipe_persists(via_cli=False)

    def test_cli_mutating_recipe_persists(self):
        self._assert_mutating_recipe_persists(via_cli=True)

    def test_dry_run_restores(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([{"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]}])
        out = recipes.run(ws, project, spec, dry_run=True)
        self.assertEqual(out["result"], "DRY_RUN")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertNotIn("displayFolder", self._evidence(ws))

    def test_failed_step_rolls_back_create_delete_modify(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        definition = os.path.join(project.mirror_model, "definition")
        sales = os.path.join(definition, "tables", "Sales.tmdl")
        database = os.path.join(definition, "database.tmdl")
        created = os.path.join(definition, "created.txt")
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "relationship", "args": ["add", "'No'[Such]", "'No'[Other]"]},
        ])
        calls = []

        def spy(ws_, project_, verb, args):
            calls.append(verb)
            if len(calls) == 1:
                with open(sales, "a", encoding="utf-8", newline="\n") as handle:
                    handle.write("\tmeasure Partial = 2\n")
                _write(created, "created\n")
                os.remove(database)
                return 0, {"result": "APPLIED"}
            return 1, {"error": "NAME_TAKEN"}

        with patch("pbz.recipes._call", spy):
            out = recipes.run(ws, project, spec)
        self.assertEqual(calls, ["set", "relationship"])
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(out["files_changed"], [])

    def test_failed_step_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "relationship", "args": ["add", "'No'[Such]", "'No'[Other]"]},
        ])
        real_call = recipes._call
        calls = {"return_codes": [], "after_first": None}

        def spy(*args, **kwargs):
            rc, out = real_call(*args, **kwargs)
            calls["return_codes"].append(rc)
            if len(calls["return_codes"]) == 1:
                calls["after_first"] = _bytes(ws.mirror)
            return rc, out

        with patch("pbz.recipes._call", spy):
            out = recipes.run(ws, project, spec)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(len(calls["return_codes"]), 2)
        self.assertEqual(calls["return_codes"][0], 0)
        self.assertNotEqual(calls["return_codes"][1], 0)
        self.assertIsNotNone(calls["after_first"])
        self.assertTrue(any(b"displayFolder" in data
                            for data in calls["after_first"].values()),
                        "displayFolder was not present after the first step")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(out["files_changed"], [])

    def test_restore_failure_is_recovery_required(self):
        ws, project = self._project()
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "relationship", "args": ["add", "'No'[Such]", "'No'[Other]"]},
        ])
        real = common.commit_bytes

        def boom(ops, private=False, *, root=None, roots=None, **_kw):
            if any(op[0] == "write_bytes" for op in ops):
                raise PbzError("FAILED", "SECRET_RESTORE_PATH")
            return real(ops, private=private, root=root, roots=roots)

        with patch("pbz.recipes.commit_bytes", boom):
            with self.assertRaises(PbzError) as caught:
                recipes.run(ws, project, spec)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertNotIn("SECRET_RESTORE_PATH", caught.exception.detail)
        self.assertNotIn("OSError", caught.exception.detail)

    def test_forbidden_steps_execute_zero(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        calls = {"n": 0}
        real = recipes._call

        def spy(*a, **k):
            calls["n"] += 1
            return real(*a, **k)

        with patch("pbz.recipes._call", spy):
            with self.assertRaises(PbzError):
                recipes.run(ws, project, _spec([{"verb": "image", "args": ["list"]}]))
            with self.assertRaises(PbzError):
                recipes.run(ws, project, _spec([{"verb": "unused", "args": ["--verify-engine"]}]))
            with self.assertRaises(PbzError):
                recipes.run(ws, project, _spec([{"verb": "unused", "args": ["{flag}"]}],
                                               params={"flag": "--verify-engine"}), {"flag": "--verify-engine"})
        self.assertEqual(calls["n"], 0)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_malformed_step_hides_sentinel(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "set", "args": ["--not-a-flag", SENTINEL]},
        ])
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(PbzError) as caught:
                recipes.run(ws, project, spec)
        self.assertIn("step 2", caught.exception.detail)
        self.assertNotIn(SENTINEL, caught.exception.detail + buf.getvalue())
        self.assertNotIn("unrecognized", caught.exception.detail.lower())
        self.assertEqual(_bytes(ws.mirror), before)

    def test_validation_exception_restores(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([{"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]}])

        real = validate.run_mirror
        calls = {"n": 0, "at_validation_2": None}

        def boom(*a, **k):
            calls["n"] += 1
            if calls["n"] >= 2:
                if calls["at_validation_2"] is None:
                    calls["at_validation_2"] = _bytes(ws.mirror)
                raise RuntimeError(SENTINEL)
            return real(*a, **k)

        with patch("pbz.validate.run_mirror", boom):
            out = recipes.run(ws, project, spec)
        blob = json.dumps(out)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(calls["n"], 2)
        self.assertIsNotNone(calls["at_validation_2"])
        self.assertTrue(any(b"displayFolder" in data
                            for data in calls["at_validation_2"].values()),
                        "displayFolder was not present at post-step validation")
        self.assertNotIn(SENTINEL, blob)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertNotIn("displayFolder", self._evidence(ws))

    def test_cli_dry_run_records_no_step_success(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([{"verb": "validate", "args": []}])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", ws.root, "--project", project.name, "recipe", "run", spec, "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertEqual(_bytes(ws.mirror), before)
        text = buf.getvalue() + self._evidence(ws)
        self.assertIn("DRY_RUN", text)
        self.assertNotIn("PARSED", self._evidence(ws))

    # ---------------------------------------------------------------- T53-3: preflight before any step

    def _spy_calls(self):
        calls = {"n": 0}
        real = recipes._call

        def spy(*a, **k):
            calls["n"] += 1
            return real(*a, **k)

        return calls, spy

    def test_malformed_step_executes_zero_steps(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "set", "args": ["--not-a-flag", SENTINEL]},
        ])
        calls, spy = self._spy_calls()
        buf = io.StringIO()
        with patch("pbz.recipes._call", spy):
            with redirect_stdout(buf):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(ws, project, spec)
        self.assertEqual(calls["n"], 0)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "step 2: arguments are not valid")
        self.assertNotIn(SENTINEL, caught.exception.detail + buf.getvalue())
        self.assertEqual(_bytes(ws.mirror), before)

    def test_forbidden_second_step_executes_zero_steps(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        valid = {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]}
        cases = (
            (_spec([valid, {"verb": "image", "args": ["list"]}]), None),
            (_spec([valid, {"verb": "unused", "args": ["--verify-engine"]}]), None),
            (_spec([valid, {"verb": "unused", "args": ["--remove"]}]), None),
            (_spec([valid, {"verb": "unused", "args": ["{flag}"]}], params={"flag": "--verify-engine"}),
             {"flag": "--verify-engine"}),
        )
        calls, spy = self._spy_calls()
        with patch("pbz.recipes._call", spy):
            for spec, params in cases:
                with self.assertRaises(PbzError) as caught:
                    recipes.run(ws, project, spec, params)
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(caught.exception.detail, "step 2: that action is not allowed in a recipe")
        self.assertEqual(calls["n"], 0)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertNotIn("displayFolder", self._evidence(ws))

    def test_forbidden_single_steps_have_specific_codes(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        calls, spy = self._spy_calls()
        with patch("pbz.recipes._call", spy):
            for spec, params in (
                (_spec([{"verb": "image", "args": ["list"]}]), None),
                (_spec([{"verb": "unused", "args": ["--verify-engine"]}]), None),
                (_spec([{"verb": "unused", "args": ["{flag}"]}], params={"flag": "--verify-engine"}),
                 {"flag": "--verify-engine"}),
            ):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(ws, project, spec, params)
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(caught.exception.detail, "step 1: that action is not allowed in a recipe")
        self.assertEqual(calls["n"], 0)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_cli_dry_run_stdout_reports_dry_run(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([{"verb": "validate", "args": []}])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", ws.root, "--project", project.name, "recipe", "run", spec, "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("DRY_RUN", buf.getvalue())
        self.assertEqual(_bytes(ws.mirror), before)


def _style_visual(name: str) -> dict:
    return {"name": name, "position": {"x": 0, "y": 0, "width": 100, "height": 40},
            "visual": {"visualType": "card"}}


class StyleBatchRefusalTests(unittest.TestCase):
    """A-style-3: a refused op in a multi-target batch leaves no empty structures behind."""

    OK = "container.border.show=true"
    BAD = "container.title.fontSize=not-a-number"  # refused by encode(); title is absent beforehand

    def _project(self, visuals=("v1", "v2")):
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
               "table Sales\n\tmeasure Keep = 1\n\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        _write(os.path.join(project.mirror_report, "definition.pbir"),
               '{"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}\n')
        base = os.path.join(project.mirror_report, "definition")
        _write(os.path.join(base, "report.json"), "{}\n")
        pages = os.path.join(base, "pages")
        _write(os.path.join(pages, "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(pages, "p1", "page.json"),
               '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n')
        for vid in visuals:
            _write(os.path.join(pages, "p1", "visuals", vid, "visual.json"), json.dumps(_style_visual(vid), indent=2) + "\n")
        return ws, project

    def _visual_bytes(self, project, vid: str) -> bytes:
        path = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals", vid, "visual.json")
        with open(path, "rb") as f:
            return f.read()

    def test_multi_target_refused_op_leaves_successful_only_document(self):
        from pbz import style
        ref_ws, ref_project = self._project()
        style.run(ref_ws, ref_project, None, None, sets=[self.OK], vtype="card")
        want = {vid: self._visual_bytes(ref_project, vid) for vid in ("v1", "v2")}
        for vid in ("v1", "v2"):
            doc = json.loads(want[vid])
            self.assertIn("border", doc["visual"]["visualContainerObjects"])
            self.assertNotIn("title", doc["visual"]["visualContainerObjects"])

        ws, project = self._project()
        out = style.run(ws, project, None, None, sets=[self.OK, self.BAD], vtype="card")
        self.assertEqual(sorted(c["visual"] for c in out["changed"]), ["v1", "v2"])
        self.assertTrue(all(c["changes"] == ["container.border.show"] for c in out["changed"]), out)
        self.assertEqual(sorted(s["visual"] for s in out.get("skipped", [])), ["v1", "v2"])
        for vid in ("v1", "v2"):
            got = self._visual_bytes(project, vid)
            self.assertNotIn("title", json.loads(got)["visual"]["visualContainerObjects"])
            self.assertEqual(got, want[vid])

    def test_single_target_refused_op_raises_and_writes_nothing(self):
        from pbz import style
        ws, project = self._project(visuals=("v1",))
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            style.run(ws, project, "p1", "v1", sets=[self.OK, self.BAD])
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(_bytes(ws.mirror), before)


class RecipeSkipRestoreTests(unittest.TestCase):
    """A-recipes-2: a skipped failed step leaves the mirror as it was before the step."""

    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        private_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(private_tmp.cleanup)
        env_patch = patch.dict(
            os.environ, {"PBZ_PRIVATE_ROOT": private_tmp.name})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        _write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1400\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure Keep = 1\n\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        _write(os.path.join(project.mirror_report, "definition.pbir"),
               '{"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}\n')
        _write(os.path.join(project.mirror_report, "definition", "report.json"), "{}\n")
        return ws, project

    @staticmethod
    def _sales(project):
        return os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")

    def test_skipped_step_partial_edit_restored(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        sales = self._sales(project)
        calls = {"n": 0}

        def fake(ws_, project_, verb, args):
            calls["n"] += 1
            if calls["n"] == 1:
                with open(sales, "a", encoding="utf-8", newline="\n") as handle:
                    handle.write("\tmeasure Partial = 2\n")
                return 1, {"error": "NAME_TAKEN"}
            return 0, {"result": "APPLIED"}

        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=X"], "on_error": {"NAME_TAKEN": "skip"}},
            {"verb": "set", "args": ["[Keep]", "displayFolder=Y"]},
        ])
        with patch("pbz.recipes._call", fake):
            out = recipes.run(ws, project, spec)
        self.assertEqual(out["result"], "APPLIED")
        self.assertTrue(out["steps"][0]["skipped"])
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(out["files_changed"], [])

    def test_skip_then_real_step_applies(self):
        ws, project = self._project()
        real = recipes._call
        calls = {"n": 0}

        def fake(ws_, project_, verb, args):
            calls["n"] += 1
            if calls["n"] == 1:
                return 1, {"error": "NAME_TAKEN"}
            return real(ws_, project_, verb, args)

        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=Nope"], "on_error": {"NAME_TAKEN": "skip"}},
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
        ])
        with patch("pbz.recipes._call", fake):
            out = recipes.run(ws, project, spec)
        self.assertEqual(out["result"], "APPLIED")
        with open(self._sales(project), encoding="utf-8") as handle:
            self.assertIn("KPIs", handle.read())
        self.assertTrue(any(name.endswith("Sales.tmdl") for name in out["files_changed"]))

    def test_success_before_skip_keeps_changes(self):
        ws, project = self._project()
        real = recipes._call
        calls = {"n": 0}
        database = os.path.join(project.mirror_model, "definition", "database.tmdl")

        def fake(ws_, project_, verb, args):
            calls["n"] += 1
            if calls["n"] == 2:
                with open(database, "a", encoding="utf-8", newline="\n") as handle:
                    handle.write("\tname: Partial\n")
                return 1, {"error": "NAME_TAKEN"}
            return real(ws_, project_, verb, args)

        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "set", "args": ["[Keep]", "displayFolder=Z"], "on_error": {"NAME_TAKEN": "skip"}},
        ])
        with patch("pbz.recipes._call", fake):
            out = recipes.run(ws, project, spec)
        self.assertEqual(out["result"], "APPLIED")
        with open(self._sales(project), encoding="utf-8") as handle:
            sales_now = handle.read()
        self.assertIn("KPIs", sales_now)
        with open(database, encoding="utf-8") as handle:
            self.assertNotIn("Partial", handle.read())
        self.assertTrue(any(name.endswith("Sales.tmdl") for name in out["files_changed"]))
        self.assertFalse(any(name.endswith("database.tmdl") for name in out["files_changed"]))

    def test_fail_policy_still_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        spec = _spec([
            {"verb": "set", "args": ["[Keep]", "displayFolder=KPIs"]},
            {"verb": "relationship", "args": ["add", "'No'[Such]", "'No'[Other]"]},
        ])
        out = recipes.run(ws, project, spec)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(out["files_changed"], [])


class RollbackPrivateRootProbeTests(unittest.TestCase):
    """T53-2 red probe: rollback fixture private root is fixture-owned."""

    def test_rollback_private_root_is_fixture_owned(self):
        import shutil
        external = tempfile.mkdtemp(prefix="pbz-external-root-")
        self.addCleanup(lambda: shutil.rmtree(external, ignore_errors=True))
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": external}):
            case = RecipeRollbackTests("test_dry_run_restores")
            ws, _project = case._project()
            try:
                self.assertFalse(
                    os.path.abspath(ws.private).startswith(
                        os.path.abspath(external) + os.sep),
                    f"rollback private root inherited environment: {ws.private}")
            finally:
                case.doCleanups()


if __name__ == "__main__":
    unittest.main()
