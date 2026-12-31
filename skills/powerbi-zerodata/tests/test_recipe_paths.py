"""Recipe snapshot and restore refuse aliased mirror trees.

Run: python tests/test_recipe_paths.py
"""
from __future__ import annotations

import ast
from contextlib import redirect_stdout
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from _junction import make_junction  # noqa: E402
from pbz import cli, common, recipes  # noqa: E402
from pbz.common import PbzError  # noqa: E402

CANARY = b"CANARY-LITERAL-99"


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _spec() -> str:
    return json.dumps({"recipe": "t", "version": 1, "steps": [{"verb": "validate", "args": []}]})


class RecipePathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.private_tmp.cleanup)
        env_patch = patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": self.private_tmp.name})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        root = self.tmp.name
        self.ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        self.project = common.Project(self.ws, "Mini")
        model = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(model, "model.tmdl"), "model Model\n")
        report = os.path.join(self.project.mirror_report, "definition")
        _write(os.path.join(report, "report.json"), "{}\n")
        self.pages = os.path.join(report, "pages")
        self.visual = os.path.join(self.pages, "p1", "visuals", "v1", "visual.json")
        self.outside = os.path.join(root, "outside")
        os.makedirs(self.outside, exist_ok=True)
        self.canary = os.path.join(self.outside, "secret.txt")
        with open(self.canary, "wb") as handle:
            handle.write(CANARY)

    def _reads(self, extra: str | None = None):
        hits: list[str] = []
        real = open
        watched = {os.path.normcase(os.path.abspath(self.canary))}
        prefixes = [os.path.normcase(os.path.abspath(self.outside)) + os.sep]
        if extra:
            watched.add(os.path.normcase(os.path.abspath(extra)))
            prefixes.append(os.path.normcase(os.path.abspath(extra)) + os.sep)

        def spy(path, *args, **kwargs):
            try:
                text = os.path.normcase(os.path.abspath(str(path)))
            except (TypeError, ValueError):
                text = ""
            if text in watched or any(text.startswith(prefix) for prefix in prefixes):
                hits.append(text)
            return real(path, *args, **kwargs)

        return hits, spy

    def test_junction_under_pages_refuses_with_zero_steps(self):
        os.makedirs(self.pages, exist_ok=True)
        link = os.path.join(self.pages, "p1")
        make_junction(self, link, self.outside)
        hits, spy = self._reads(link)
        calls = []
        with patch("pbz.recipes._call", side_effect=lambda *args: calls.append(args)):
            with patch("builtins.open", spy):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(self.ws, self.project, _spec())
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn(b"CANARY", str(caught.exception).encode())
        self.assertEqual(calls, [])
        self.assertEqual(hits, [])
        with open(self.canary, "rb") as handle:
            self.assertEqual(handle.read(), CANARY)

    def test_hardlink_under_visuals_refuses_with_zero_steps(self):
        os.makedirs(os.path.dirname(self.visual), exist_ok=True)
        try:
            os.link(self.canary, self.visual)
        except OSError:
            self.skipTest("hardlink is unavailable")
        hits, spy = self._reads(self.visual)
        calls = []
        with patch("pbz.recipes._call", side_effect=lambda *args: calls.append(args)):
            with patch("builtins.open", spy):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(self.ws, self.project, _spec())
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(calls, [])
        self.assertEqual(hits, [])
        with open(self.canary, "rb") as handle:
            self.assertEqual(handle.read(), CANARY)

    def test_mid_run_junction_is_recovery_required(self):
        os.makedirs(self.pages, exist_ok=True)
        link = os.path.join(self.pages, "p1")

        def plant(*_args):
            make_junction(self, link, self.outside)
            return 0, {"result": "OK"}

        hits, spy = self._reads(link)
        with patch("pbz.recipes._call", plant):
            with patch("builtins.open", spy):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(self.ws, self.project, _spec())
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(caught.exception.detail, "the recipe could not be restored")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertNotIn(self.outside, str(caught.exception))
        self.assertEqual(hits, [])
        with open(self.canary, "rb") as handle:
            self.assertEqual(handle.read(), CANARY)

    # ---------------------------------------------------------------- T53-3: preflight precedes staging

    def _preflight_refused(self, steps, detail, params=None):
        """A step refused by preflight: no step call, no snapshot read under the planted junction."""
        os.makedirs(self.pages, exist_ok=True)
        link = os.path.join(self.pages, "p1")
        make_junction(self, link, self.outside)
        hits, spy = self._reads(link)
        calls = []
        spec = json.dumps({"recipe": "t", "version": 1, "steps": steps, **({"params": params} if params else {})})
        with patch("pbz.recipes._call", side_effect=lambda *args: calls.append(args)), \
                patch("pbz.recipes._snapshot", side_effect=AssertionError("snapshot before preflight")) as snap:
            with patch("builtins.open", spy):
                with self.assertRaises(PbzError) as caught:
                    recipes.run(self.ws, self.project, spec, params)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, detail)
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(calls, [])
        self.assertEqual(snap.call_count, 0)
        self.assertEqual(hits, [])
        with open(self.canary, "rb") as handle:
            self.assertEqual(handle.read(), CANARY)

    def test_forbidden_second_step_refused_before_snapshot(self):
        valid = {"verb": "validate", "args": []}
        self._preflight_refused([valid, {"verb": "image", "args": ["list"]}],
                                "step 2: that action is not allowed in a recipe")

    def test_substituted_forbidden_flag_refused_before_snapshot(self):
        valid = {"verb": "validate", "args": []}
        self._preflight_refused([valid, {"verb": "unused", "args": ["{flag}"]}],
                                "step 2: that action is not allowed in a recipe", {"flag": "--verify-engine"})

    def test_malformed_second_step_refused_before_snapshot(self):
        valid = {"verb": "validate", "args": []}
        self._preflight_refused([valid, {"verb": "validate", "args": ["--not-a-flag"]}],
                                "step 2: arguments are not valid")

    def test_missing_parameter_refused_before_snapshot(self):
        valid = {"verb": "validate", "args": []}
        self._preflight_refused([valid, {"verb": "get", "args": ["{missing}"]}], "step 2")


    def _check_recipe(self, spec):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["--workspace", self.ws.root, "recipe", "check", spec])
        return rc, json.loads(out.getvalue())

    def test_malformed_recipe_fields_refused_before_snapshot_or_steps(self):
        details = {
            "params": "recipe params must be an object with scalar values",
            "limits": "recipe limits must be an object",
            "max_files": "recipe limits.max_files must be a non-negative integer",
            "verb": f"step 1: verb must be one of the mirror-editing verbs ({', '.join(sorted(recipes.ALLOWED))})",
            "expect": "step 1: expect must be an object",
            "on_error": "step 1: on_error must be an object with skip or fail values",
        }
        for case, field, value in (
            ("params-not-mapping", "params", "CANARY_RECIPE_VALUE"),
            ("params-nonscalar", "params", {"x": ["CANARY_RECIPE_VALUE"]}),
            ("params-bool", "params", {"x": True}),
            ("limits-not-mapping", "limits", "CANARY_RECIPE_VALUE"),
            ("max-files-nonnumeric", "max_files", "abc"),
            ("max-files-numeric-string", "max_files", "1"),
            ("max-files-float", "max_files", 1.5),
            ("max-files-bool", "max_files", True),
            ("max-files-negative", "max_files", -1),
            ("verb-list", "verb", ["validate"]),
            ("verb-dict", "verb", {"x": "CANARY_RECIPE_VALUE"}),
            ("expect-not-mapping", "expect", "CANARY_RECIPE_VALUE"),
            ("on-error-not-mapping", "on_error", "CANARY_RECIPE_VALUE"),
            ("on-error-unknown-policy", "on_error", {"BAD_REQUEST": "CANARY_RECIPE_VALUE"}),
        ):
            recipe = json.loads(_spec())
            if field in ("verb", "expect", "on_error"):
                recipe["steps"][0][field] = value
            elif field == "max_files":
                recipe["limits"] = {field: value}
            else:
                recipe[field] = value
            spec = json.dumps(recipe)
            for entry in ("load", "check", "run"):
                with self.subTest(case=case, entry=entry), \
                        patch.object(recipes, "_snapshot", return_value={}) as snap, \
                        patch.object(recipes, "_call", return_value=(0, {"result": "OK"})) as call, \
                        patch("pbz.validate.run_mirror", return_value=[]):
                    try:
                        if entry == "check":
                            rc, out = self._check_recipe(spec)
                            self.assertEqual((rc, out.get("error")), (2, "BAD_REQUEST"))
                            self.assertEqual(out, {
                                "ok": False, "error": "BAD_REQUEST", "detail": details[field],
                                "outcome": {"version": 1, "status": "INVALID",
                                            "code": "BAD_REQUEST", "exit_code": 2},
                            })
                        else:
                            with self.assertRaises(PbzError) as caught:
                                if entry == "load":
                                    recipes.load(spec, root=self.ws.root)
                                else:
                                    recipes.run(self.ws, self.project, spec)
                            self.assertEqual(caught.exception.code, "BAD_REQUEST")
                            self.assertEqual(caught.exception.detail, details[field])
                    finally:
                        self.assertEqual((snap.call_count, call.call_count), (0, 0))

    def test_valid_recipe_fields_pass_load_and_check(self):
        recipe = json.loads(_spec())
        recipe.update(params={"label": "Synthetic", "count": 1, "ratio": 1.5}, limits={"max_files": 0})
        recipe["steps"][0].update(expect={"result": {"nested": [True]}}, on_error={"BAD_REQUEST": "skip"})
        spec = json.dumps(recipe)
        self.assertEqual(recipes.load(spec, root=self.ws.root), recipe)
        self.assertEqual(self._check_recipe(spec), (0, {
            "verb": "recipe", "action": "check", "recipe": "t", "steps": ["validate"], "result": "VALID",
            "outcome": {"version": 1, "status": "SUCCEEDED", "code": "VALID", "exit_code": 0},
        }))


class RecipeEnvRestoreProbeTests(unittest.TestCase):
    """T53-2 red probe: caller PBZ_PRIVATE_ROOT survives recipe-path cleanup."""

    def test_caller_private_root_survives_recipe_cleanup(self):
        outer = patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": ""})
        outer.start()
        self.addCleanup(outer.stop)
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(
            unittest.TestSuite([RecipePathTests(
                "test_forbidden_second_step_refused_before_snapshot")]))
        self.assertTrue(result.wasSuccessful(), stream.getvalue())
        self.assertTrue("PBZ_PRIVATE_ROOT" in os.environ, "caller value was popped")
        self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), "")


class CanaryHandleProbeTests(unittest.TestCase):
    def test_no_bare_open_read_calls(self):
        with open(__file__, encoding="utf-8") as source:
            tree = ast.parse(source.read(), filename=__file__)

        lines = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            reader = node.func
            if not isinstance(reader, ast.Attribute) or reader.attr != "read":
                continue
            opener = reader.value
            if isinstance(opener, ast.Call) and isinstance(opener.func, ast.Name) and opener.func.id == "open":
                lines.append(node.lineno)

        self.assertEqual(sorted(lines), [], f"Bare open().read() calls on lines {sorted(lines)}")


if __name__ == "__main__":
    unittest.main()
