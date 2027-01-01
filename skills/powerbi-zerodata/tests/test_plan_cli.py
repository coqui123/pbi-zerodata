"""CLI and MCP wiring for the plan-mode library functions. Offline; no Desktop.

Run: python tests/test_plan_cli.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import cli, common, mcp, mirror, recipes, tmdl, validate  # noqa: E402

LEAK_EXPR = "SUM(Sales[Amount])"


def _dumps(obj):
    return json.dumps(obj, ensure_ascii=False)


def _subcommands(parser):
    import argparse
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    raise AssertionError("pbz parser has no subcommands")


class PlanCliParseTests(unittest.TestCase):
    def test_dumps_keeps_literal_token_visible(self):
        self.assertIn("«lit#1»", _dumps({"x": "«lit#1»"}))

    @classmethod
    def setUpClass(cls):
        cls.parser = cli.argument_parser()
        cls.commands = _subcommands(cls.parser)

    def test_relationship_paths_parses_without_requiring_columns(self):
        from_col = next(a for a in self.commands["relationship"]._actions if a.dest == "from_col")
        to_col = next(a for a in self.commands["relationship"]._actions if a.dest == "to_col")
        self.assertFalse(from_col.required)
        self.assertFalse(to_col.required)
        self.assertIn("paths", next(a for a in self.commands["relationship"]._actions if a.dest == "action").choices)
        args = self.parser.parse_args(["relationship", "paths", "Sales", "Date"])
        self.assertEqual(args.action, "paths")
        self.assertEqual(args.from_col, "Sales")
        self.assertEqual(args.to_col, "Date")
        added = self.parser.parse_args(["relationship", "add", "'Sales'[CustomerKey]", "'Customer'[CustomerKey]"])
        self.assertEqual(added.action, "add")
        self.assertEqual(added.from_col, "'Sales'[CustomerKey]")
        self.assertEqual(added.to_col, "'Customer'[CustomerKey]")

    def test_bpa_import_rules_stays_beside_the_overlay(self):
        args = self.parser.parse_args(["bpa", "--rules", "overlay.json", "--import-rules", "custom.json",
                                        "--fail-on", "high", "--since", "base"])
        self.assertEqual(args.rules, "overlay.json")
        self.assertEqual(args.import_rules, "custom.json")
        self.assertEqual(args.fail_on, "high")
        self.assertEqual(args.since, "base")

    def test_validate_ci_flags_parse(self):
        args = self.parser.parse_args(["validate", "--fail-on", "new", "--ci", "github", "--format", "junit",
                                        "--out", "report.xml", "--save-baseline", "nightly"])
        self.assertEqual(args.fail_on, "new")
        self.assertIsNone(args.since)
        self.assertEqual(args.ci, "github")
        self.assertEqual(args.format, "junit")
        self.assertEqual(args.out, "report.xml")
        self.assertEqual(args.save_baseline, "nightly")

    def test_function_import_is_a_choice(self):
        choices = next(a for a in self.commands["function"]._actions if a.dest == "action").choices
        self.assertIn("import", choices)
        args = self.parser.parse_args(["function", "import", "funcs.dax"])
        self.assertEqual(args.action, "import")
        self.assertEqual(args.name, "funcs.dax")

    def test_translate_export_parses_without_culture(self):
        args = self.parser.parse_args(["translate", "--export", "captions.json"])
        self.assertEqual(args.export, "captions.json")
        self.assertIsNone(args.code)
        self.assertIsNone(args.target)
        imported = self.parser.parse_args(["translate", "--import", "captions.json"])
        self.assertEqual(imported.import_path, "captions.json")
        caption = self.parser.parse_args(["translate", "fr-FR", "Sales", "--caption", "Ventes"])
        self.assertEqual(caption.code, "fr-FR")
        self.assertEqual(caption.target, "Sales")
        self.assertEqual(caption.caption, "Ventes")
        self.assertIsNone(caption.export)

    def test_invalid_numeric_options_exit_two(self):
        for command, flag, invalid, valid in (
            (["perf", "--dax", "EVALUATE {1}"], "--runs", ("0", "21"), ("1", "20")),
            (["similar"], "--threshold", ("-0.5", "1.1", "nan", "inf"), ("0", "1")),
            (["synth-test", "run"], "--tol", ("-0.5", "nan", "inf"), ("0", "10")),
        ):
            for value in valid:
                args = self.parser.parse_args([*command, flag, value])
                self.assertEqual(getattr(args, flag[2:]), float(value))
            for value in invalid:
                with self.subTest(flag=flag, value=value), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        self.parser.parse_args([*command, flag, value])
                    self.assertEqual(caught.exception.code, 2)

    def test_similar_models_parses(self):
        args = self.parser.parse_args(["similar", "--models", "A", "--models", "B", "--against", "C"])
        self.assertEqual(args.models, ["A", "B"])
        self.assertEqual(args.against, "C")
        plain = self.parser.parse_args(["similar", "--threshold", "0.5"])
        self.assertEqual(plain.models, [])
        self.assertIsNone(plain.against)
        self.assertEqual(plain.threshold, 0.5)

    def test_unused_what_if_parses(self):
        args = self.parser.parse_args(["unused", "--what-if"])
        self.assertTrue(args.what_if)
        self.assertFalse(args.remove)

    def test_rewrite_strict_parses(self):
        # PKG-T1-02 (A-rewrite-2): --strict is opt-in and defaults off.
        args = self.parser.parse_args(["rewrite", "qualify", "[X]", "--strict"])
        self.assertTrue(args.strict)
        plain = self.parser.parse_args(["rewrite", "qualify", "[X]"])
        self.assertFalse(plain.strict)

    def test_changes_against_parses(self):
        args = self.parser.parse_args(["changes", "--against", "other-workspace"])
        self.assertEqual(args.against, "other-workspace")
        plain = self.parser.parse_args(["changes", "--from", "previous", "--to", "last"])
        self.assertIsNone(plain.against)
        self.assertEqual(plain.from_, "previous")
        self.assertEqual(plain.to, "last")

    def test_lineage_from_source_parses(self):
        args = self.parser.parse_args(["lineage", "--from-source", "Sales", "Amount"])
        self.assertEqual(args.from_source, ["Sales", "Amount"])
        self.assertIsNone(args.target)
        native = self.parser.parse_args(["lineage", "--native-sql"])
        self.assertTrue(native.native_sql)
        exported = self.parser.parse_args(["lineage", "[Total Sales]", "--format", "json", "--out", "line.json"])
        self.assertEqual(exported.target, "[Total Sales]")
        self.assertEqual(exported.format, "json")
        self.assertEqual(exported.out, "line.json")
        impact = self.parser.parse_args(["impact", "--drop-source-column", "Amount"])
        self.assertEqual(impact.drop_source_column, "Amount")
        renamed = self.parser.parse_args(["impact", "--rename-source-column", "Amount", "--to", "Amt"])
        self.assertEqual(renamed.rename_source_column, "Amount")
        self.assertEqual(renamed.to, "Amt")

    def test_set_has_no_separate_property_allowlist(self):
        items = next(a for a in self.commands["set"]._actions if a.dest == "items")
        self.assertIsNone(items.choices)
        from pbz import props
        for prop in ("encodingHint", "isNullable", "lineageTag", "detailRowsExpression", "alternateOf"):
            self.assertIn(prop, props.PROPS)

    def test_check_spec_is_not_filtered_by_kind(self):
        check = self.commands["check"]
        self.assertFalse(any(a.dest == "kind" and a.choices for a in check._actions))

    def test_mcp_twins_keep_rename_required(self):
        self.assertEqual(set(mcp.BY_NAME["rename"].schema()["required"]), {"kind", "old", "new"})
        self.assertEqual(set(mcp.BY_NAME["relationship"].schema()["required"]), {"action", "from_col", "to_col"})
        self.assertNotIn("paths", mcp.BY_NAME["relationship"].schema()["properties"]["action"]["enum"])
        paths = mcp.BY_NAME["relationship_paths"]
        self.assertEqual(paths.verb, ["relationship", "paths"])
        self.assertEqual(set(paths.schema()["required"]), {"left", "right"})
        self.assertTrue(paths.read_only)
        self.assertNotIn("--dry-run", {spec[0] for spec in paths.opts.values()})
        self.assertIn("import", mcp.BY_NAME["function"].schema()["properties"]["action"]["enum"])
        self.assertIn("target", mcp.BY_NAME["lineage"].schema()["required"])
        source = mcp.BY_NAME["lineage_source"].schema()
        self.assertNotIn("target", source.get("required", []))
        self.assertIn("from_source", source["properties"])
        self.assertIn("native_sql", source["properties"])
        self.assertIn("--replay", {opt for a in self.commands["perf-import"]._actions for opt in a.option_strings})
        self.assertNotIn("--replay", {spec[0] for spec in mcp.BY_NAME["perf_import"].opts.values()})
        for name, flag in (("bpa", "--import-rules"), ("bpa", "--fail-on"), ("validate", "--fail-on"),
                           ("validate", "--save-baseline"), ("unused", "--what-if"), ("changes", "--against"),
                           ("similar", "--models"), ("similar", "--against"), ("translate", "--export"),
                           ("translate", "--import"), ("impact", "--drop-source-column"),
                           ("lineage_source", "--from-source"), ("lineage_source", "--format")):
            flags = {spec[0] for spec in mcp.BY_NAME[name].opts.values()}
            self.assertIn(flag, flags, name)


class McpStartupBoundaryTests(unittest.TestCase):
    def _run_mcp(self, *, side_effect=None, return_value=None):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"PBZ_UNSAFE": "0"}):
            with patch.object(mcp, "serve", side_effect=side_effect, return_value=return_value) as serve:
                with redirect_stdout(out), redirect_stderr(err):
                    rc = cli.main(["mcp"])
        return rc, out.getvalue(), err.getvalue(), serve

    def _assert_error(self, exception, code, expected_rc, *, canary=None):
        rc, out, err, _ = self._run_mcp(side_effect=exception)
        self.assertEqual(rc, expected_rc)
        self.assertEqual(out, "")
        if canary is not None:
            self.assertNotIn(canary, out)
            self.assertNotIn(canary, err)
        envelope = json.loads(err)
        self.assertIs(envelope["ok"], False)
        self.assertEqual(envelope["error"], code)
        return envelope

    def test_pbz_error_preserves_detail(self):
        envelope = self._assert_error(common.PbzError("BAD_REQUEST", "synthetic detail"), "BAD_REQUEST", 2)
        self.assertEqual(envelope["detail"], "synthetic detail")

    def test_os_error_is_sanitized(self):
        canary = "CANARY-OSERROR-7f3"
        self._assert_error(OSError(canary), "LOCAL_STATE_UNAVAILABLE", 3, canary=canary)

    def test_value_error_is_sanitized(self):
        canary = "CANARY-VALUEERROR-4b2"
        self._assert_error(ValueError(canary), "LOCAL_STATE_UNAVAILABLE", 3, canary=canary)

    def test_unicode_error_is_sanitized(self):
        canary = "CANARY-UNICODE-5c8"
        self._assert_error(UnicodeError(canary), "LOCAL_STATE_UNAVAILABLE", 3, canary=canary)

    def test_runtime_error_is_sanitized(self):
        canary = "CANARY-GENERIC-9a1"
        self._assert_error(RuntimeError(canary), "INTERNAL_ERROR", 1, canary=canary)

    def test_import_error_is_sanitized(self):
        import builtins

        canary = "CANARY-IMPORT-2d6"
        real_import = builtins.__import__

        def import_with_mcp_failure(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "pbz.mcp" or (name == "pbz" and fromlist and "mcp" in fromlist):
                raise RuntimeError(canary)
            return real_import(name, globals, locals, fromlist, level)

        with patch.dict(sys.modules, {"pbz.mcp": None}):
            with patch.object(builtins, "__import__", import_with_mcp_failure):
                self._assert_error(None, "INTERNAL_ERROR", 1, canary=canary)

    def test_serve_return_code_is_preserved(self):
        rc, out, err, serve = self._run_mcp(return_value=7)
        self.assertEqual(rc, 7)
        self.assertEqual(out, "")
        self.assertEqual(err, "")
        serve.assert_called_once_with(None, None)

    def test_keyboard_interrupt_propagates(self):
        with self.assertRaises(KeyboardInterrupt):
            self._run_mcp(side_effect=KeyboardInterrupt)

    def test_system_exit_propagates(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"PBZ_UNSAFE": "0"}):
            with patch.object(mcp, "serve", side_effect=SystemExit(3)):
                with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    cli.main(["mcp"])
        self.assertEqual(raised.exception.code, 3)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "")


class RecipeParamValidationTests(unittest.TestCase):
    def _run_recipe(self, action, *entries):
        argv = ["recipe", action, "synthetic.json"]
        for entry in entries:
            argv.extend(["--param", entry])
        project = object()
        ws = SimpleNamespace(root=SKILL, project=lambda name: project)
        out = io.StringIO()
        with (
            patch.dict(os.environ, {"PBZ_UNSAFE": "0"}),
            patch.object(cli, "find_workspace", return_value=ws),
            patch.object(recipes, "run", return_value={"verb": "recipe", "result": "OK"}) as run,
            patch.object(recipes, "load", return_value={
                "recipe": "synthetic", "steps": [{"verb": "noop"}],
            }) as load,
            redirect_stdout(out),
        ):
            rc = cli.main(argv)
        return rc, json.loads(out.getvalue()), run, load

    def _assert_bad_request(self, rc, envelope, position, absent=()):
        self.assertEqual(rc, 2)
        self.assertIs(envelope["ok"], False)
        self.assertEqual(envelope["error"], "BAD_REQUEST")
        self.assertRegex(envelope["detail"], rf"#{position}(?!\d)")
        for sentinel in absent:
            self.assertNotIn(sentinel, envelope["detail"])

    def test_run_rejects_param_without_equals(self):
        rc, envelope, run, _ = self._run_recipe("run", "foo")
        self._assert_bad_request(rc, envelope, 1)
        run.assert_not_called()

    def test_run_rejects_empty_param_name(self):
        rc, envelope, run, _ = self._run_recipe("run", "=SENTINEL-EMPTY-7f3")
        self._assert_bad_request(rc, envelope, 1, absent=("SENTINEL-EMPTY-7f3",))
        run.assert_not_called()

    def test_run_rejects_whitespace_only_param_name(self):
        rc, envelope, run, _ = self._run_recipe("run", " =SENTINEL-WS-4b2")
        self._assert_bad_request(rc, envelope, 1, absent=("SENTINEL-WS-4b2",))
        run.assert_not_called()

    def test_run_rejects_duplicate_param_name(self):
        rc, envelope, run, _ = self._run_recipe(
            "run", "a=SENTINEL-FIRST-1c8", "a=SENTINEL-SECOND-9d4",
        )
        self._assert_bad_request(
            rc, envelope, 2, absent=("SENTINEL-FIRST-1c8", "SENTINEL-SECOND-9d4"),
        )
        run.assert_not_called()

    def test_run_reports_first_invalid_param_in_order(self):
        rc, envelope, run, _ = self._run_recipe(
            "run", "ok=1", "badentry", "=SENTINEL-LATER-3e6",
        )
        self._assert_bad_request(rc, envelope, 2, absent=("SENTINEL-LATER-3e6",))
        run.assert_not_called()

    def test_check_rejects_param_without_equals(self):
        rc, envelope, _, load = self._run_recipe("check", "foo")
        self._assert_bad_request(rc, envelope, 1)
        load.assert_not_called()

    def test_run_preserves_param_names_and_values(self):
        rc, _, run, _ = self._run_recipe("run", "a=", "b=x=y", "c = spaced")
        self.assertEqual(rc, 0)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[3], {"a": "", "b": "x=y", "c ": " spaced"})

    def test_check_accepts_valid_param(self):
        rc, _, _, load = self._run_recipe("check", "a=1")
        self.assertEqual(rc, 0)
        load.assert_called_once()


class SynthTestAliasTests(unittest.TestCase):
    def assert_parser_argv(self, argv, expected):
        with patch("argparse.ArgumentParser.parse_args", side_effect=SystemExit(0)) as parse_args:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    cli.main(argv)
        self.assertEqual(raised.exception.code, 0)
        self.assertTrue(parse_args.called)
        self.assertEqual(parse_args.call_args_list[0].args[0], expected)

    def test_synth_test_alias(self):
        self.assert_parser_argv(["synth", "test", "list"], ["synth-test", "list"])

    def test_alias_after_workspace_option(self):
        self.assert_parser_argv(
            ["--workspace", "/tmp/x", "synth", "test", "list"],
            ["--workspace", "/tmp/x", "synth-test", "list"],
        )

    def test_alias_after_inline_project_and_unsafe_options(self):
        self.assert_parser_argv(
            ["--project=P", "--unsafe", "synth", "test", "run", "n"],
            ["--project=P", "--unsafe", "synth-test", "run", "n"],
        )

    def test_rename_positionals_are_preserved(self):
        self.assert_parser_argv(["rename", "table", "synth", "test"], ["rename", "table", "synth", "test"])

    def test_describe_positionals_are_preserved(self):
        self.assert_parser_argv(["describe", "synth", "test"], ["describe", "synth", "test"])

    def test_synth_as_project_value_is_preserved(self):
        self.assert_parser_argv(["--project", "synth", "test", "list"], ["--project", "synth", "test", "list"])

    def test_synth_status_is_preserved(self):
        self.assert_parser_argv(["synth", "status"], ["synth", "status"])

    def test_canonical_synth_test_is_preserved(self):
        self.assert_parser_argv(["synth-test", "list"], ["synth-test", "list"])


class PlanCliWireTests(unittest.TestCase):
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
        self.tmp = tempfile.TemporaryDirectory(prefix="pbzplancli-")
        self.addCleanup(self.tmp.cleanup)
        private = os.path.join(self.tmp.name, "private")
        env_patch = patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.root = os.path.join(self.tmp.name, "ws")
        shutil.copytree(self._template, self.root)
        self.ws = common.Workspace(self.root)
        self.assertEqual(self.ws.private, os.path.join(private, self.ws.id))
        self.project = self.ws.project()
        shutil.copytree(self._template_private, self.ws.private)

    def _cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["--workspace", self.root, "--project", "Parity", *argv])
        return rc, json.loads(out.getvalue()), err.getvalue()

    def test_rewrite_strict_reaches_run(self):
        # PKG-T1-02 (A-rewrite-2): dispatch forwards --strict to rewrite.run, default off.
        from unittest.mock import Mock, patch
        with patch("pbz.rewrite.run", Mock(return_value={"verb": "rewrite", "result": "CHANGED"})) as run_mock:
            rc, _body, _err = self._cli(["rewrite", "qualify", "[Total Sales]", "--strict"])
            self.assertEqual(rc, 0)
            self.assertIs(run_mock.call_args.kwargs.get("strict"), True)
            run_mock.reset_mock()
            rc, _body, _err = self._cli(["rewrite", "qualify", "[Total Sales]"])
            self.assertEqual(rc, 0)
            self.assertIs(run_mock.call_args.kwargs.get("strict"), False)

    def test_relationship_paths_on_the_parity_model(self):
        rc, body, _err = self._cli(["relationship", "paths", "Date", "Sales"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["action"], "paths")
        self.assertEqual(body["status"], "ONE")
        self.assertEqual(body["relationships"], ["r2"])
        self.assertEqual(body["from"], "Date")
        self.assertEqual(body["to"], "Sales")
        missing, rejected, _err = self._cli(["relationship", "add"])
        self.assertNotEqual(missing, 0)
        self.assertEqual(rejected["error"], "BAD_REQUEST")
        rc, body, _err = self._cli(["relationship", "paths", "Sales", "Date"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["action"], "paths")
        self.assertEqual(body["status"], "NONE")
        self.assertEqual(body["relationships"], [])
        self.assertEqual(body["from"], "Sales")
        self.assertEqual(body["to"], "Date")

    def test_what_if_and_circular_dependencies(self):
        rc, body, _err = self._cli(["unused", "--what-if"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["action"], "what-if")
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["reason"], "NO_BANDS")
        self.assertNotIn("summary", body)
        model = tmdl.load_model(os.path.join(self.project.mirror_model, "definition"))
        self.assertEqual(validate.circular_dependencies(model), [])

    def test_check_spec_given_twice_is_refused(self):
        # PKG-T1-22 (A-cli-4): a positional spec and --spec together silently
        # resolved to the positional value (an empty positional silently yielded
        # to the option); supplying both must refuse before any spec is loaded.
        detail = "spec given twice: pass it once, as the positional argument or with --spec"
        for argv in (
            ["check", "{}", "--spec", "{}"],
            ["check", "{\"checks\":[]}", "--spec", "{\"checks\":[{\"name\":\"x\"}]}"],
            ["check", "", "--spec", "{\"checks\":[]}"],
            ["check", "{\"checks\":[]}", "--spec", ""],
        ):
            rc, body, _err = self._cli(argv)
            self.assertNotEqual(rc, 0, (argv, body))
            self.assertEqual(body["error"], "BAD_REQUEST", (argv, body))
            self.assertEqual(body["detail"], detail, (argv, body))

    def test_check_single_spec_paths_unchanged(self):
        # Controls for A-cli-4: single-spec and no-spec behavior is unchanged.
        for argv in (
            ["check", "{\"checks\":[]}", "--validate-only"],
            ["check", "--spec", "{\"checks\":[]}", "--validate-only"],
        ):
            rc, body, _err = self._cli(argv)
            self.assertEqual(rc, 0, (argv, body))
            self.assertEqual(body["verb"], "check validate", (argv, body))
            self.assertTrue(body["spec_valid"], (argv, body))
        for argv in (["check"], ["check", ""]):
            rc, body, _err = self._cli(argv)
            self.assertNotEqual(rc, 0, (argv, body))
            self.assertEqual(body["error"], "BAD_REQUEST", (argv, body))
            self.assertEqual(body["detail"], "spec required", (argv, body))

    def _unused_with_mocks(self, argv):
        from unittest.mock import Mock, patch
        names = ("restore", "remove", "report", "what_if")
        mocks = {n: Mock(return_value={"verb": "unused", "action": n}) for n in names}
        verify = Mock(return_value={"verb": "unused", "action": "verify"})
        with patch("pbz.unused.restore", mocks["restore"]), \
                patch("pbz.unused.remove", mocks["remove"]), \
                patch("pbz.unused.report", mocks["report"]), \
                patch("pbz.unused.what_if", mocks["what_if"]), \
                patch("pbz.engdeps.verify", verify):
            rc, body, _err = self._cli(argv)
        mocks["verify"] = verify
        return rc, body, mocks

    def _assert_conflict_refused(self, argv, base_called):
        rc, body, mocks = self._unused_with_mocks(argv)
        self.assertNotEqual(rc, 0, (argv, body))
        self.assertEqual(body["error"], "BAD_REQUEST", (argv, body))
        self.assertEqual(body["detail"], "use only one of --remove, --restore, --verify-engine",
                         (argv, body))
        called = [n for n, m in mocks.items() if m.call_count]
        self.assertEqual(called, [], (argv, called))

    def test_unused_remove_and_restore_conflict(self):
        # PKG-T1-22 (A-cli-3): on base the restore handler silently runs.
        self._assert_conflict_refused(["unused", "--remove", "--restore", "STAMP"], "restore")

    def test_unused_remove_and_verify_conflict(self):
        self._assert_conflict_refused(["unused", "--remove", "--verify-engine"], "remove")

    def test_unused_restore_and_verify_conflict(self):
        self._assert_conflict_refused(["unused", "--restore", "STAMP", "--verify-engine"], "restore")

    def test_unused_all_three_actions_conflict(self):
        self._assert_conflict_refused(
            ["unused", "--remove", "--restore", "STAMP", "--verify-engine"], "restore")

    def test_unused_empty_restore_and_remove_conflict(self):
        # An explicitly supplied empty stamp still counts as selecting --restore;
        # on base it is falsy in the elif chain and remove silently runs.
        self._assert_conflict_refused(["unused", "--restore", "", "--remove"], "remove")

    def test_unused_single_action_paths_unchanged(self):
        # Controls for A-cli-3: single-action, report, and --what-if behavior.
        rc, _body, mocks = self._unused_with_mocks(["unused", "--restore", "STAMP"])
        self.assertEqual(rc, 0)
        self.assertEqual(mocks["restore"].call_count, 1)
        rc, _body, mocks = self._unused_with_mocks(["unused", "--restore", ""])
        self.assertEqual(rc, 0)
        self.assertEqual(mocks["restore"].call_count, 0)
        self.assertEqual(mocks["report"].call_count, 1)
        rc, _body, mocks = self._unused_with_mocks(["unused", "--verify-engine"])
        self.assertEqual(rc, 0)
        self.assertEqual(mocks["verify"].call_count, 1)
        rc, _body, mocks = self._unused_with_mocks(["unused", "--remove"])
        self.assertEqual(rc, 0)
        self.assertEqual(mocks["remove"].call_count, 1)
        self.assertEqual(mocks["restore"].call_count, 0)
        self.assertEqual(mocks["verify"].call_count, 0)
        rc, _body, mocks = self._unused_with_mocks(["unused", "--what-if", "--restore", ""])
        self.assertEqual(rc, 0)
        self.assertEqual(mocks["what_if"].call_count, 1)
        whatif_detail = "--what-if does not run with remove, restore or verify-engine"
        for argv in (
            ["unused", "--what-if", "--remove"],
            ["unused", "--what-if", "--remove", "--verify-engine"],
            ["unused", "--what-if", "--restore", "", "--remove"],
        ):
            rc, body, _mocks = self._unused_with_mocks(argv)
            self.assertNotEqual(rc, 0, (argv, body))
            self.assertEqual(body["error"], "BAD_REQUEST", (argv, body))
            self.assertEqual(body["detail"], whatif_detail, (argv, body))

    def test_changes_against_a_semantic_model_is_refused(self):
        raw = os.path.join(self.root, "Parity.SemanticModel")
        rc, body, _err = self._cli(["changes", "--against", raw])
        self.assertNotEqual(rc, 0)
        self.assertEqual(body["error"], "REFUSED")
        plain, snapshot, _err = self._cli(["changes", "--list"])
        self.assertEqual(plain, 0, snapshot)
        self.assertNotEqual(snapshot.get("action"), "against")

    def test_validate_fail_on_new_requires_since_and_gate_stays(self):
        rc, body, _err = self._cli(["validate", "--fail-on", "new"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(body["error"], "BAD_REQUEST")
        self.assertIn("since", body.get("detail", ""))
        self.assertNotIn("gate", body)
        finding = {"rule": "PLAN_RULE", "code": "PLAN_RULE", "object": "[Total Sales]",
                   "where": "definition/tables/Sales.tmdl", "severity": "error",
                   "message": LEAK_EXPR, "expression": LEAK_EXPR + " «lit#1»"}
        with patch("pbz.cli.validate.run_mirror", return_value=[finding]):
            rc, body, err = self._cli(["validate", "--fail-on", "any", "--ci", "github"])
        self.assertEqual(body["gate"], "FAIL")
        self.assertEqual(rc, 1)
        self.assertEqual(body["outcome"]["code"], "GATE_FAILED")
        ann = body["annotations"][0]
        self.assertTrue(set(ann) <= {"rule", "object", "path", "severity"})
        blob = _dumps(ann) + err
        self.assertNotIn(LEAK_EXPR, blob)
        self.assertNotIn("«lit#1»", blob)
        self.assertIn("::error", err)

    def test_bpa_import_rules_reaches_run_and_the_gate(self):
        seen = {}
        finding = {"rule": "CUSTOM", "object": "[Total Sales]", "where": "rules.json", "severity": 3,
                   "message": LEAK_EXPR}

        def fake(ws, project, scope="all", rules_path=None, opinion=False, labels="letters", extra_reports=(),
                 import_rules=None):
            seen["rules_path"] = rules_path
            seen["import_rules"] = import_rules
            return {"verb": "bpa", "findings": [finding]}

        with patch("pbz.bpa.run", fake):
            rc, body, err = self._cli(["bpa", "--rules", "overlay.json", "--import-rules", "custom.json",
                                       "--fail-on", "any", "--ci", "azdo"])
        self.assertEqual(seen["rules_path"], "overlay.json")
        self.assertEqual(seen["import_rules"], "custom.json")
        self.assertEqual(body["gate"], "FAIL")
        self.assertEqual(rc, 1)
        blob = json.dumps(body["annotations"]) + err
        self.assertNotIn(LEAK_EXPR, blob)
        self.assertIn("##vso[task.logissue", err)

    def test_check_accepts_rls_and_perf_specs(self):
        spec = json.dumps({"checks": [
            {"id": "r1", "kind": "rls", "expect": "EMPTY", "role": "Region Reader"},
            {"id": "p1", "kind": "perf", "query": "EVALUATE {1}", "expect": "NOT_SLOWER"},
        ]})
        rc, body, _err = self._cli(["check", spec, "--validate-only"])
        self.assertEqual(rc, 0, body)
        self.assertTrue(body["spec_valid"])
        self.assertEqual(body["findings"], [])

    def test_set_passes_new_properties_to_props(self):
        rc, body, _err = self._cli(["set", "'Sales'[Amount]", "encodingHint=Hash", "isNullable=true", "--dry-run"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["result"], "DRY_RUN")
        changed = body["changed"][0]["changes"]
        self.assertIn("encodingHint", changed)
        self.assertIn("isNullable", changed)
        rc, body, _err = self._cli(["set", "[Total Sales]", "lineageTag=regenerate",
                                    "detailRowsExpression=Sales[Amount]", "alternateOf=sum: Sales[Amount]", "--dry-run"])
        self.assertEqual(rc, 0, body)
        changed = body["changed"][0]["changes"]
        self.assertIn("lineageTag", changed)
        self.assertIn("detailRowsExpression", changed)
        self.assertIn("alternateOf", changed)

    def test_translate_export_returns_counts_and_import_refuses_tokens(self):
        rc, body, _err = self._cli(["translate", "--export", "captions.json"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["action"], "export")
        self.assertNotIn("file", body)
        self.assertIn("translations", body)
        self.assertNotIn("value", body)
        self.assertNotIn(LEAK_EXPR, _dumps(body))
        bad = os.path.join(self.root, "bad-translations.json")
        with open(bad, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "translations": [{
                "culture": "fr-FR", "objectType": "measure", "table": "Sales", "object": "Total Sales",
                "property": "caption", "value": "«lit#1»",
            }]}, handle)
        rc, body, _err = self._cli(["translate", "--import", "bad-translations.json"])
        self.assertEqual(body["error"], "BAD_REQUEST")
        self.assertNotEqual(rc, 0, body)
        self.assertNotIn("«lit#1»", _dumps(body))

    def test_function_import_stays_inside_the_workspace(self):
        rc, body, _err = self._cli(["function", "import", "https://example.invalid/fn.json"])
        self.assertEqual(body["error"], "REFUSED")
        self.assertNotEqual(rc, 0, body)
        outside = os.path.join(self.tmp.name, "outside.dax")
        rc, body, _err = self._cli(["function", "import", outside])
        self.assertEqual(body["error"], "UNSAFE_PATH")
        self.assertNotEqual(rc, 0, body)

    def test_lineage_source_impact_and_local_output(self):
        rc, body, _err = self._cli(["lineage", "--from-source", "Sales", "Amount"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["from_source"], {"table": "Sales", "column": "Amount"})
        self.assertIn(("Sales", "Amount"), {(c.get("table"), c.get("column")) for c in body["columns"]})
        rc, body, _err = self._cli(["lineage", "--native-sql"])
        self.assertEqual(rc, 0, body)
        self.assertIn("native_sql", body)
        self.assertNotIn("SalesDbSecret", json.dumps(body))
        self.assertTrue(all(item.get("status") == "OPAQUE" for item in body["native_sql"]))
        rc, body, _err = self._cli(["impact", "--drop-source-column", "Amount"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["verb"], "impact")
        self.assertEqual(body["action"], "drop")
        self.assertEqual(body["source_column"], "Amount")
        rc, body, _err = self._cli(["impact", "--rename-source-column", "Amount", "--to", "Amt"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["action"], "rename")
        self.assertEqual(body["to"], "Amt")
        rc, body, _err = self._cli(["lineage", "--format", "openlineage", "--out", "https://example.invalid/x.json"])
        self.assertEqual(body["error"], "REFUSED")
        self.assertNotEqual(rc, 0, body)
        rc, body, _err = self._cli(["lineage", "[Total Sales]", "--format", "json", "--out", "https://example.invalid/x.json"])
        self.assertEqual(body["error"], "REFUSED")
        self.assertNotEqual(rc, 0, body)
        rc, body, _err = self._cli(["lineage", "[Total Sales]", "--format", "json", "--out", "lineage.json"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["format"], "json")
        self.assertEqual(body["file"], "lineage.json")
        with open(os.path.join(self.root, "lineage.json"), encoding="utf-8") as handle:
            written = handle.read()
        self.assertNotIn(LEAK_EXPR, written)
        self.assertIn("Total Sales", written)
        rc, body, _err = self._cli(["lineage", "--format", "openlineage", "--out", "lineage.ol.json"])
        self.assertEqual(rc, 0, body)
        self.assertEqual(body["format"], "openlineage")
        self.assertEqual(body["file"], "lineage.ol.json")
        self.assertIsInstance(body["inputs"], int)
        self.assertNotIn("SalesDbSecret", json.dumps(body))

    def test_mcp_paths_argv_matches_the_cli(self):
        argv, _cwd = mcp.build_argv(mcp.BY_NAME["relationship_paths"],
                                    {"left": "Sales", "right": "Date", "workspace": self.root}, None, "Parity")
        self.assertEqual(argv[argv.index("relationship"):], ["relationship", "paths", "Sales", "Date"])
        argv, _cwd = mcp.build_argv(mcp.BY_NAME["lineage_source"],
                                    {"from_source": ["Sales", "Amount"], "workspace": self.root}, None, None)
        self.assertEqual(argv[argv.index("lineage"):], ["lineage", "--from-source", "Sales", "Amount"])
        with self.assertRaises(mcp.ToolError):
            mcp.build_argv(mcp.BY_NAME["lineage"], {"depth": 3, "workspace": self.root}, None, None)


class T310T4312WitnessTests(unittest.TestCase):
    def test_class_setup_builds_template(self):
        import ast
        import inspect

        source = inspect.getsource(PlanCliWireTests)
        test_class = ast.parse(source).body[0]
        methods = {node.name for node in test_class.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("setUpClass", methods)
        self.assertIn("_template", source)


if __name__ == "__main__":
    unittest.main()
