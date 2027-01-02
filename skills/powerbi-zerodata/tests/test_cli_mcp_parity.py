"""CLI / MCP contract: every MCP tool argv is a real pbz subcommand, and new verbs need a twin or an exclusion.

Run: python tests/test_cli_mcp_parity.py
"""
from __future__ import annotations

import argparse
import contextlib
import inspect
import io
import itertools
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import cli, mcp  # noqa: E402

# Top-level verbs that stay on the CLI on purpose (no MCP twin).
CLI_ONLY = {"admin", "mcp"}

# Human-only surfaces MCP already omits. A new exposure should fail this test.
HUMAN_ONLY = (
    ("consent", "approve"),
    ("requirements", "accept"),
    ("admin",),
    ("memscrub", "--apply"),
)


def _subcommands(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    raise AssertionError("pbz parser has no subcommands")


# T42-2 complete-vector tables. Every entry below is an intentional
# MCP/CLI difference enumerated with its reason, never a silent skip; the
# test asserts each table exactly matches what the vectors encounter, so a
# stale entry or a new unenumerated difference fails.

# MCP argument name -> CLI argparse dest, where they differ: shared
# subparsers reuse one dest across actions (requirements/consent "target",
# add "name"/"field", snapshot "snapshot_cmd"), plural MCP names map to the
# singular repeated-option dest, and Python keywords / generic names get a
# suffixed or renamed dest (as_, from_, vtype, sets/unsets).
_DEST_ALIASES = {
    ("requirements_import", "spec"): "target",
    ("requirements_verify", "id"): "target",
    ("consent_request", "path"): "target",
    ("consent_status", "id"): "target",
    ("consent_read", "id"): "target",
    ("style", "set"): "sets",
    ("style", "unset"): "unsets",
    ("style", "type"): "vtype",
    ("visual", "as"): "as_",
    ("visual", "roles"): "role",
    ("consumers", "objects"): "object",
    ("consumers", "model_names"): "model_name",
    ("changes", "from"): "from_",
    ("relationship_paths", "left"): "from_col",
    ("relationship_paths", "right"): "to_col",
    ("add_visual", "type"): "name",
    ("add_visual", "fields"): "field",
    ("snapshot", "action"): "snapshot_cmd",
    ("copy", "as"): "as_",
    ("hierarchy", "levels"): "level",
    ("recipe", "params"): "param",
    ("synth_test", "measures"): "measure",
}

# Tools whose options cannot all appear in one vector because the CLI
# parser declares mutually exclusive groups; the test derives the groups
# from the parser and emits one vector per compatible combination.
_HAND_GROUPED = {
    "relationship": "argparse mutually exclusive --active/--inactive and --both/--single",
}

# MCP-required arguments the CLI parser itself leaves optional (shared or
# conditional grammar: one parser serves several actions/modes, so omission
# is rejected by the MCP required check in build_argv and by CLI semantic
# validation, not by parse_args). Dropping one of these must still parse;
# dropping any other required argument must exit.
_CLI_OPTIONAL_REQUIRED = {
    ("freshness_compare", "spec"), ("requirements_import", "spec"),
    ("requirements_verify", "id"), ("edit", "page"), ("edit", "visual"),
    ("edit", "path"), ("perspective", "name"), ("role", "name"),
    ("rename", "old"), ("rename", "new"), ("lineage", "target"),
    ("relationship_paths", "left"), ("relationship_paths", "right"),
    ("relationship", "from_col"), ("relationship", "to_col"),
    ("interaction", "page"), ("interaction", "source"),
    ("interaction", "target"), ("interaction", "mode"),
    ("add_visual", "page"), ("check", "spec"), ("set_props", "items"),
    ("copy", "page"), ("format_expr", "measure"),
}

# Options where the MCP schema enum is stricter than the CLI parser (no
# argparse choices; the MCP layer rejects other values before argv is
# built). An invalid choice must still parse here; every other declared
# enum must exit at parse time.
_MCP_STRICTER_ENUM = {
    ("visual", "as"), ("consumers", "kind"), ("role", "permission"),
    ("add_visual", "fit"),
}

# Multi-mode options whose CLI grammar accepts zero values (argparse
# nargs="*"): a bare flag parses to an empty list, so there is no
# missing-value SystemExit to assert. Every other multi-mode option
# requires at least one value (nargs="+" or a fixed count) and gets a
# bare-flag negative below; these are the only exceptions, enumerated
# here so a new zero-or-more multi option fails until it is listed.
_MULTI_BARE_EMPTY = {
    ("unused", "kinds"), ("unused", "only"),
    ("new", "items"), ("new", "fields"), ("new", "labels"),
    ("probe", "columns"), ("refresh", "tables"),
}

_INVALID_CHOICE = "syn-invalid-choice"


def _synthetic(arg: str, schema: dict):
    """One synthetic token for an argument, and the namespace value it must
    parse to (typed where the schema is numeric, JSON text for objects)."""
    if schema.get("enum"):
        return schema["enum"][0], schema["enum"][0]
    kind = schema.get("type")
    if kind == "integer":
        return "7", 7
    if kind == "number":
        return "0.5", 0.5
    if kind == "object":
        return "{}", "{}"
    return f"syn-{arg}", f"syn-{arg}"


def _vector(tool: mcp.Tool, *, opt_subset=None, drop_pos=None, drop_opt=None,
            bad_choice=None, bare_opt=None):
    """Complete argv for one tool, built from verb + pos + opts exactly as
    mcp.build_argv encodes them (flag bare, value/json/append as
    flag=value repeated, multi as flag followed by its values, array
    positionals as repeated tokens), plus the namespace values the parse
    must produce for every included argument."""
    argv = list(tool.verb)
    expected = {}
    bare_flag = None
    for arg, schema, _required in tool.pos:
        if arg == drop_pos:
            continue
        if schema.get("type") == "array":
            values = [f"syn-{arg}-1", f"syn-{arg}-2"]
            argv += values
            expected[arg] = values
        else:
            token, value = _synthetic(arg, schema)
            argv.append(_INVALID_CHOICE if arg == bad_choice else token)
            expected[arg] = _INVALID_CHOICE if arg == bad_choice else value
    for arg, (flag, schema, mode) in tool.opts.items():
        if arg == drop_opt or (opt_subset is not None and arg not in opt_subset):
            continue
        if arg == bare_opt:
            # Defer to the end: a bare flag followed by other options is
            # version-dependent (newer argparse consumes option-like
            # tokens as fixed-nargs values), while a trailing bare flag
            # is unambiguously missing its value on every version.
            bare_flag = flag
            continue
        if mode == "flag":
            argv.append(flag)
            expected[arg] = True
        elif mode in ("value", "json"):
            token, value = _synthetic(arg, schema)
            if arg == bad_choice:
                token = value = _INVALID_CHOICE
            argv.append(f"{flag}={token}")
            expected[arg] = value
        elif mode == "append":
            values = [f"syn-{arg}-1", f"syn-{arg}-2"]
            argv += [f"{flag}={value}" for value in values]
            expected[arg] = values
        elif mode == "multi":
            values = [f"syn-{arg}-1", f"syn-{arg}-2"]
            argv += [flag, *values]
            expected[arg] = values
        else:  # a new mode must be encoded here deliberately, not skipped
            raise AssertionError(f"{tool.name} {arg}: unknown opt mode {mode!r}")
    if bare_flag is not None:
        argv.append(bare_flag)
    return argv, expected


def _dest(tool: mcp.Tool, arg: str) -> str:
    return _DEST_ALIASES.get((tool.name, arg), arg)


def _parse(parser, argv):
    with contextlib.redirect_stderr(io.StringIO()):
        return parser.parse_args(argv)


def _mutex_groups(commands, tool: mcp.Tool) -> list[list[str]]:
    """Mutually exclusive option groups (as MCP arg names) declared by the
    parser chain the tool's verb selects."""
    parsers = [commands[tool.verb[0]]]
    for token in tool.verb[1:]:
        for action in parsers[-1]._actions:
            if isinstance(action, argparse._SubParsersAction) and token in action.choices:
                parsers.append(action.choices[token])
                break
    by_flag = {flag: arg for arg, (flag, _schema, _mode) in tool.opts.items()}
    groups = []
    for parser in parsers:
        for group in parser._mutually_exclusive_groups:
            args = [by_flag[opt] for action in group._group_actions
                    for opt in action.option_strings if opt in by_flag]
            if len(args) > 1:
                groups.append(args)
    return groups


def _opt_nargs(commands, tool: mcp.Tool, flag: str):
    """argparse nargs declared for one option flag on the parser chain
    the tool's verb selects."""
    parsers = [commands[tool.verb[0]]]
    for token in tool.verb[1:]:
        for action in parsers[-1]._actions:
            if isinstance(action, argparse._SubParsersAction) and token in action.choices:
                parsers.append(action.choices[token])
                break
    for parser in parsers:
        for action in parser._actions:
            if flag in action.option_strings:
                return action.nargs
    raise AssertionError(f"{tool.name} {flag}: no CLI action declares it")


def _compatible_subset(tool: mcp.Tool, subsets, opt_arg=None):
    """First positive-vector opt subset, restricted to one containing opt_arg
    when the negative mutation targets that option, so the baseline and the
    mutated vector differ only by the single invalidating change and never
    by a mutually exclusive flag conflict."""
    for subset in subsets:
        if opt_arg is None or opt_arg in subset:
            return subset
    raise AssertionError(f"{tool.name} {opt_arg}: no compatible opt subset contains it")


def _advertised_values(schema):
    yield from schema.get("enum", ())
    for key in ("default", "const"):
        if key in schema:
            yield schema[key]


def _human_only_probes(tool, prohibited):
    """Exercise the required arguments, then vary one property at a time."""
    schema = tool.schema()
    properties = schema["properties"]
    fallback = {"array": ["syn-item"], "boolean": True, "object": {}}
    samples = {
        name: list(_advertised_values(spec)) or [
            fallback.get(spec.get("type"), _synthetic(name, spec)[1])]
        for name, spec in properties.items()
    }
    baseline = {name: samples[name][0] for name in schema.get("required", ())}
    yield baseline

    positionals = {name for name, _spec, _required in tool.pos}
    for name, spec in properties.items():
        if name in ("workspace", "project"):
            continue
        values = samples[name]
        if prohibited is not None and name in positionals and spec.get("type") == "string":
            values.append(prohibited)
        elif spec.get("type") == "boolean" and True not in values:
            values.append(True)
        for value in values:
            if name not in baseline or value != baseline[name]:
                yield {**baseline, name: value}


def _builder_enforced(properties, required, args, prohibited, error):
    """Recognize a targeted enum or dash rejection in a well-formed probe."""
    if (not isinstance(args, dict) or args.keys() - properties.keys()
            or not required <= args.keys()):
        return False
    rejected = False
    for name, value in args.items():
        spec = properties[name]
        if value == prohibited and isinstance(value, str):
            if (error == f"argument {name} has the wrong type or value"
                    and "enum" in spec and value not in spec["enum"]
                    and mcp._type_ok(value, {**spec, "enum": [value]})):
                rejected = True
                continue
            if error == f"{name} cannot start with '-'" and value.startswith("-"):
                rejected = True
        if not mcp._type_ok(value, spec):
            return False
    return rejected


def _human_only_problems(tools, verb, prohibited, workspace=None, probes=None):
    """Check every targeting tool and classify each rejected or exposing probe."""
    problems = []
    parser = cli.argument_parser() if probes else None
    is_option = prohibited is not None and prohibited.startswith("--")
    option_key = prohibited[2:].replace("-", "_") if is_option else None
    option_dest = None
    if parser and is_option:
        option_dest = next(action.dest for action in _subcommands(parser)[verb]._actions
                           if prohibited in action.option_strings)
    for tool in tools.values():
        if tool.verb[:1] != [verb]:
            continue

        schema = tool.schema()
        properties = schema["properties"]
        flags = {flag for flag, _spec, _mode in tool.opts.values()}
        if (prohibited is None or prohibited in tool.verb[1:] or prohibited in flags
                or prohibited in properties or option_key in properties
                or any(prohibited in _advertised_values(spec) for spec in properties.values())):
            problems.append(("static", tool.name, prohibited if prohibited is not None else verb))

        for args in (probes or {}).get(tool.name, ()):
            try:
                if not isinstance(args, dict):
                    raise ValueError(f"malformed arguments: {args!r}")
                argv, _cwd = mcp.build_argv(tool, args, workspace, None)
            except mcp.ToolError as exc:
                message = str(exc)
                enforced = _builder_enforced(
                    properties, set(schema.get("required", ())), args, prohibited, message)
                kind = "builder-enforcement" if enforced else "failed-probe"
                problems.append((kind, tool.name, message))
                continue
            except (Exception, SystemExit) as exc:
                problems.append(("failed-probe", tool.name, f"builder {type(exc).__name__}: {exc}"))
                continue
            try:
                if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
                    raise ValueError(f"malformed argv: {argv!r}")
                parsed = _parse(parser, argv)
                if parsed.cmd != verb:
                    raise ValueError(f"expected CLI verb {verb!r}, got {parsed.cmd!r}")
            except SystemExit as exc:
                problems.append(("failed-probe", tool.name, f"parser exit {exc.code}: {argv!r}"))
                continue
            except Exception as exc:
                problems.append(("failed-probe", tool.name, f"parser {type(exc).__name__}: {exc}"))
                continue
            exposed = (getattr(parsed, option_dest, False) if is_option
                       else getattr(parsed, "action", None) == prohibited)
            if prohibited is None or exposed:
                problems.append(("dynamic", tool.name, prohibited if prohibited is not None else verb))
    return problems


class RecordingStream(io.StringIO):
    def __init__(self):
        super().__init__()
        self.calls = []

    def reconfigure(self, **kwargs):
        self.calls.append(kwargs)


class CliMcpParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commands = _subcommands(cli.argument_parser())

    def test_probe_envelope_and_exit_code_match_mcp(self):
        from pbz import checks
        from pbz.common import PbzError

        with tempfile.TemporaryDirectory() as workspace:
            with open(os.path.join(workspace, "Mini.pbip"), "w", encoding="utf-8") as handle:
                handle.write("{}")
            argv = ["--workspace", workspace, "--project=Mini", "probe", "Sales", "--columns", "Amount"]
            for error in (None, "ENGINE_UNAVAILABLE", "REFUSED"):
                with self.subTest(error=error):
                    stdout = io.StringIO()
                    failure = PbzError(error, "synthetic failure") if error else None
                    with patch.object(checks, "probe", return_value={"verb": "probe", "table": "Sales"},
                                      side_effect=failure) as probe, contextlib.redirect_stdout(stdout):
                        code = cli.main(argv.copy())
                    self.assertEqual(probe.call_count, 1)
                    self.assertEqual(probe.call_args.args[2:], ("Sales", ["Amount"]))
                    raw = stdout.getvalue().encode("utf-8")
                    payload = json.loads(raw)
                    self.assertEqual(code != 0, error is not None)
                    if error:
                        self.assertIs(payload["ok"], False)
                        self.assertEqual(payload["error"], error)
                    else:
                        self.assertEqual(payload["verb"], "probe")
                        self.assertEqual(payload["table"], "Sales")

                    with patch.object(mcp, "_bounded_output", return_value=(code, raw, None)) as child:
                        result = mcp.call_tool("probe", {"table": "Sales", "columns": ["Amount"]},
                                               workspace, "Mini")
                    self.assertEqual(child.call_count, 1)
                    self.assertEqual(child.call_args.args[0][3:], argv)
                    self.assertEqual(result, {"content": [{"type": "text", "text": raw.decode("utf-8").strip()}],
                                              "isError": code != 0})

    def test_parser_construction_preserves_streams_and_argv(self):
        for build in (cli.argument_parser, lambda: cli.main(parser_only=True)):
            out, err = RecordingStream(), RecordingStream()
            argv = ["pbz", "synth", "test", "run"]
            with self.subTest(builder=build.__name__), patch.object(sys, "argv", argv.copy()), \
                    patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
                parser = build()
                self.assertEqual(sys.argv, argv)
                self.assertEqual(parser.prog, "pbz")
                self.assertEqual(parser.parse_args(["status"]).cmd, "status")
                self.assertEqual((out.calls, err.calls), ([], []))

    def test_help_reconfigures_both_streams_once(self):
        out, err = RecordingStream(), RecordingStream()
        with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err), \
                self.assertRaises(SystemExit) as exit_info:
            cli.main(["--help"])
        self.assertEqual(exit_info.exception.code, 0)
        expected = [{"encoding": "utf-8", "errors": "replace"}]
        self.assertEqual((out.calls, err.calls), (expected, expected))

    def test_mcp_argv_matches_cli(self):
        for tool in mcp.TOOLS:
            verb = list(tool.verb)
            self.assertTrue(verb, tool.name)
            self.assertIn(verb[0], self.commands, tool.name)
            parser = self.commands[verb[0]]
            choice_actions = [a for a in parser._actions if a.choices and not a.option_strings]
            for token in verb[1:]:
                self.assertTrue(any(token in a.choices for a in choice_actions), f"{tool.name} argv {verb}")
            flags = {opt for action in parser._actions for opt in action.option_strings}
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    # Only the subparser the verb selects contributes its
                    # flags; a sibling subcommand's flags must not mask a
                    # flag missing from the selected verb.
                    selected = action.choices.get(verb[1]) if len(verb) > 1 else None
                    if selected is not None:
                        flags |= {opt for sub_action in selected._actions for opt in sub_action.option_strings}
            for _arg, (flag, _schema, _mode) in tool.opts.items():
                self.assertIn(flag, flags, f"{tool.name} {flag}")

        # T42-2: token membership is not enough. Parse a complete argv
        # vector per tool through the real CLI parser and assert the
        # namespace values, so interpretation (positional order/identity,
        # multi/append list contents, flag True, value tokens) is pinned,
        # not just acceptance. A vector that fails to parse or parses to
        # different values is a genuine MCP/CLI mismatch: it stays
        # asserting correct behavior here and is dispositioned, never
        # weakened to fit.
        parser = cli.argument_parser()
        grouped_tools = set()
        optional_required_seen = set()
        stricter_enum_seen = set()
        multi_bare_empty_seen = set()
        for tool in mcp.TOOLS:
            groups = _mutex_groups(self.commands, tool)
            if groups:
                grouped_tools.add(tool.name)
            grouped = {arg for group in groups for arg in group}
            choices = itertools.product(*groups) if groups else [()]
            subsets = [(set(tool.opts) - grouped) | set(choice) for choice in choices]
            for subset in subsets:
                argv, expected = _vector(tool, opt_subset=subset)
                with self.subTest(tool=tool.name, argv=argv):
                    self.assertTrue(set(tool.need) <= subset,
                                    f"{tool.name}: need {tool.need} not in vector {argv}")
                    namespace = _parse(parser, argv)
                    self.assertEqual(namespace.cmd, tool.verb[0])
                    if len(tool.verb) > 1:
                        self.assertIn(tool.verb[1], vars(namespace).values(),
                                      f"{tool.name}: verb token {tool.verb[1]} not interpreted in {argv}")
                    for arg, value in expected.items():
                        dest = _dest(tool, arg)
                        self.assertIn(dest, vars(namespace),
                                      f"{tool.name} {arg}: no CLI dest {dest} for {argv}")
                        if value is True:
                            self.assertIs(vars(namespace)[dest], True,
                                          f"{tool.name} {arg}: flag not True for {argv}")
                        else:
                            self.assertEqual(vars(namespace)[dest], value,
                                             f"{tool.name} {arg}: parsed value differs for {argv}")
                    for arg in grouped - subset:
                        self.assertIs(vars(namespace)[_dest(tool, arg)], False,
                                      f"{tool.name} {arg}: unchosen exclusive flag not False for {argv}")
            # Negative vectors, per tool where the grammar applies. Each is
            # built from a compatible positive subset (the same opt_subset
            # grouping as the positives above, containing the mutated option
            # where the mutation targets one), so mutually exclusive flags
            # never supply the SystemExit. The unmodified baseline is parsed
            # first below, then the single invalidating change is applied.
            negatives = []

            def add_negative(label, kind, arg, opt_arg=None, **mutation):
                subset = _compatible_subset(tool, subsets, opt_arg)
                negatives.append((label, _vector(tool, opt_subset=subset)[0],
                                  _vector(tool, opt_subset=subset, **mutation)[0],
                                  (kind, arg)))

            for arg, _schema, required in tool.pos:
                if required:
                    add_negative(f"missing required positional {arg}",
                                 "required", arg, drop_pos=arg)
            for arg in tool.need:
                add_negative(f"missing required option {arg}",
                             "required", arg, opt_arg=arg, drop_opt=arg)
            for arg, schema, _required in tool.pos:
                if schema.get("enum"):
                    add_negative(f"invalid choice for positional {arg}",
                                 "choice", arg, bad_choice=arg)
            for arg, (flag, schema, mode) in tool.opts.items():
                if schema.get("enum"):
                    add_negative(f"invalid choice for option {arg}",
                                 "choice", arg, opt_arg=arg, bad_choice=arg)
                if mode in ("value", "json", "append"):
                    add_negative(f"value option {arg} without a value",
                                 "bare", arg, opt_arg=arg, bare_opt=arg)
                elif mode == "multi":
                    # Missing-value negative wherever the CLI grammar
                    # requires at least one value (nargs="+" or a fixed
                    # count). nargs="*" is the documented exception in
                    # _MULTI_BARE_EMPTY: the bare flag parses to [].
                    nargs = _opt_nargs(self.commands, tool, flag)
                    if nargs == "*":
                        add_negative(f"multi option {arg} without values",
                                     "bare-multi-empty", arg,
                                     opt_arg=arg, bare_opt=arg)
                    elif nargs == "+" or (isinstance(nargs, int) and nargs >= 1):
                        add_negative(f"multi option {arg} without values",
                                     "bare", arg, opt_arg=arg, bare_opt=arg)
                    else:  # a new multi grammar must be classified deliberately
                        raise AssertionError(
                            f"{tool.name} {arg}: unclassified multi nargs {nargs!r}")
            for label, baseline_argv, argv, (kind, arg) in negatives:
                with self.subTest(tool=tool.name, negative=label, argv=argv):
                    _parse(parser, baseline_argv)  # unmodified baseline parses
                    if kind == "required" and (tool.name, arg) in _CLI_OPTIONAL_REQUIRED:
                        optional_required_seen.add((tool.name, arg))
                        _parse(parser, argv)  # enumerated above: MCP enforces it, the parser does not
                    elif kind == "choice" and (tool.name, arg) in _MCP_STRICTER_ENUM:
                        stricter_enum_seen.add((tool.name, arg))
                        namespace = _parse(parser, argv)
                        self.assertEqual(vars(namespace)[_dest(tool, arg)], _INVALID_CHOICE)
                    elif kind == "bare-multi-empty":
                        multi_bare_empty_seen.add((tool.name, arg))
                        namespace = _parse(parser, argv)
                        self.assertEqual(vars(namespace)[_dest(tool, arg)], [],
                                         f"{tool.name} {arg}: bare nargs='*' multi "
                                         f"must parse to [] for {argv}")
                    else:
                        with self.assertRaises(SystemExit):
                            _parse(parser, argv)
        self.assertEqual(grouped_tools, set(_HAND_GROUPED),
                         "tools needing hand-grouping changed; enumerate the reason in _HAND_GROUPED")
        self.assertEqual(optional_required_seen, _CLI_OPTIONAL_REQUIRED,
                         "CLI-optional required arguments changed; update _CLI_OPTIONAL_REQUIRED with the reason")
        self.assertEqual(stricter_enum_seen, _MCP_STRICTER_ENUM,
                         "MCP-stricter enums changed; update _MCP_STRICTER_ENUM with the reason")
        self.assertEqual(multi_bare_empty_seen, _MULTI_BARE_EMPTY,
                         "zero-or-more multi options changed; update _MULTI_BARE_EMPTY with the reason")
        # Invalid ordering: a positional after a verb that takes none, a
        # positional before its subcommand verb, and an option placed
        # before its subcommand verb. Each baseline is the same tokens
        # in accepted order and parses first (scan accepts --dry-run
        # after the verb), so relocating a token alone, never
        # introducing a new one, supplies the SystemExit.
        for label, baseline_argv, argv in (
            ("positional after verb taking none",
             ["status"], ["status", "syn-positional"]),
            ("positional before subcommand verb",
             ["add", "page", "syn-name"], ["add", "syn-name", "page"]),
            ("positional before subcommand verb",
             ["move", "measure", "syn-name", "--to=syn-to"],
             ["move", "syn-name", "measure", "--to=syn-to"]),
            ("positional before subcommand verb",
             ["freshness", "compare", "syn-spec"],
             ["freshness", "syn-spec", "compare"]),
            ("option before subcommand verb",
             ["scan", "--dry-run"], ["--dry-run", "scan"]),
            ("option before subcommand verb",
             ["add", "visual", "syn-type", "--page=syn-page"],
             ["--page=syn-page", "add", "visual", "syn-type"]),
        ):
            with self.subTest(negative=label, argv=argv):
                _parse(parser, baseline_argv)  # unmodified baseline parses
                with self.assertRaises(SystemExit):
                    _parse(parser, argv)

    def test_new_cli_verb_needs_a_twin_or_an_exclusion(self):
        twins = {tool.verb[0] for tool in mcp.TOOLS}
        missing = set(self.commands) - twins - CLI_ONLY
        self.assertEqual(missing, set(), f"CLI verb without an MCP twin or CLI_ONLY entry: {sorted(missing)}")
        for name in CLI_ONLY:
            self.assertIn(name, self.commands, name)
        self.assertNotIn("admin", twins)
        self.assertNotIn("mcp", twins)

    def test_human_only_surfaces_stay_off_mcp(self):
        for item in HUMAN_ONLY:
            verb = item[0]
            prohibited = item[1] if len(item) == 2 else None
            self.assertEqual(_human_only_problems(mcp.BY_NAME, verb, prohibited), [], item)
            if item == ("admin",):
                self.assertIn("admin", CLI_ONLY)
                continue
            if item == ("memscrub", "--apply"):
                self.assertIn("memscrub", mcp.BY_NAME)
                mem = self.commands["memscrub"]
                self.assertIn("--apply", {opt for action in mem._actions for opt in action.option_strings})
                continue
            verb, action = item
            actions = [a for a in self.commands[verb]._actions if a.dest == "action" and a.choices]
            self.assertTrue(actions and action in actions[0].choices, item)

    def test_human_only_memscrub_static_alias(self):
        tool = mcp.Tool("memscrub_alias", "", ["memscrub"],
                        opts={"dir": ("--dir", mcp.S, "value"),
                              "commit": ("--apply", mcp.B, "flag")}, need=["dir"])
        args = {"dir": "synthetic-memory", "commit": True}
        argv, _cwd = mcp.build_argv(tool, args, None, None)
        self.assertTrue(_parse(cli.argument_parser(), argv).apply)
        tools = {"memscrub": mcp.BY_NAME["memscrub"], tool.name: tool}
        problems = _human_only_problems(tools, "memscrub", "--apply")
        self.assertIn(("static", tool.name), [problem[:2] for problem in problems])

    def test_human_only_dynamic_positional_aliases(self):
        for verb, action in (("consent", "approve"), ("requirements", "accept")):
            with self.subTest(verb=verb):
                tool = mcp.Tool(f"{verb}_alias", "", [verb],
                                pos=[("operation", mcp.S, True), ("target", mcp.S, True)])
                tools = {tool.name: tool}
                args = {"operation": action, "target": "syn-target"}
                argv, _cwd = mcp.build_argv(tool, args, None, None)
                self.assertEqual(_parse(cli.argument_parser(), argv).action, action)
                self.assertEqual(_human_only_problems(tools, verb, action), [])
                problems = _human_only_problems(tools, verb, action, probes={tool.name: [args]})
                self.assertIn(("dynamic", tool.name), [problem[:2] for problem in problems])

    def test_human_only_fixed_action_aliases(self):
        for verb, action in (("consent", "approve"), ("requirements", "accept")):
            fixed = mcp.Tool(f"{verb}_fixed_alias", "", [verb, action])
            enum = mcp.Tool(f"{verb}_enum_alias", "", [verb],
                            pos=[("action", mcp.E(action), True)])
            for tool in (fixed, enum):
                with self.subTest(tool=tool.name):
                    problems = _human_only_problems({tool.name: tool}, verb, action)
                    self.assertEqual(problems, [("static", tool.name, action)])

    def test_human_only_permitted_tools(self):
        for name, prohibited, args in (
            ("requirements_import", "accept", {"spec": "accept"}),
            ("requirements_status", "accept", {}),
            ("requirements_verify", "accept", {"id": "accept"}),
            ("consent_request", "approve", {"path": "approve"}),
            ("consent_status", "approve", {"id": "approve"}),
            ("consent_read", "approve", {"id": "approve"}),
            ("memscrub", "--apply", {"dir": "--apply"}),
        ):
            with self.subTest(tool=name):
                tool = mcp.BY_NAME[name]
                problems = _human_only_problems(
                    {name: tool}, tool.verb[0], prohibited, probes={name: [args]})
                self.assertEqual(problems, [])

    def test_human_only_admin_has_zero_tools(self):
        self.assertEqual(_human_only_problems({}, "admin", None), [])

    def test_human_only_probe_diagnostics(self):
        tool = mcp.Tool("consent_probe", "", ["consent"],
                        pos=[("operation", mcp.E("request"), True), ("target", mcp.S, False)])
        probes = {tool.name: [{"operation": "request"}, {"operation": "approve"}]}
        problems = _human_only_problems({tool.name: tool}, "consent", "approve", probes=probes)
        self.assertEqual([problem[:2] for problem in problems],
                         [("failed-probe", tool.name), ("builder-enforcement", tool.name)])
        self.assertIn("parser exit 2", problems[0][2])
        self.assertIn("argument operation has the wrong type or value", problems[1][2])

    def test_interaction_and_interactions_stay_distinct(self):
        self.assertIn("interaction", self.commands)
        self.assertIn("interactions", self.commands)
        self.assertIsNot(self.commands["interaction"], self.commands["interactions"])
        roots = [tool.verb[0] for tool in mcp.TOOLS]
        self.assertIn("interaction", roots)
        self.assertIn("interactions", roots)
        self.assertIn("capabilities", roots)

    def test_review_accept_stays_off_mcp(self):
        review = self.commands["review"]
        flags = {opt for action in review._actions for opt in action.option_strings}
        self.assertIn("--accept", flags)
        for tool in mcp.TOOLS:
            if tool.verb[0] == "review":
                exposed = {spec[0] for spec in tool.opts.values()}
                self.assertNotIn("--accept", exposed)

    def test_cli_dry_run_verbs_have_mcp_twins(self):
        for name, parser in self.commands.items():
            flags = {opt for action in parser._actions for opt in action.option_strings}
            if "--dry-run" not in flags:
                continue
            tools = [tool for tool in mcp.TOOLS if tool.verb and tool.verb[0] == name]
            self.assertTrue(tools, name)
            exposed = {spec[0] for tool in tools for spec in tool.opts.values()}
            self.assertIn("--dry-run", exposed, name)

    def test_touched_refusal_codes_share_the_envelope(self):
        """CLI and MCP both emit through outcomes.envelope. Touched Round 17 codes stay closed."""
        from pbz.outcomes import envelope
        unavailable, rc = envelope({"ok": False, "error": "ENGINE_UNAVAILABLE"})
        self.assertEqual(unavailable["outcome"]["status"], "UNAVAILABLE")
        self.assertEqual(unavailable["outcome"]["code"], "ENGINE_UNAVAILABLE")
        self.assertEqual(unavailable["error"], "ENGINE_UNAVAILABLE")
        self.assertEqual(rc, 4)
        for code in ("REFUSED", "UNSAFE_PATH", "HUMAN_ONLY", "NOT_RECORDED"):
            wrapped, code_rc = envelope({"ok": False, "error": code})
            self.assertEqual(wrapped["error"], code)
            self.assertEqual(wrapped["outcome"]["code"], code)
            self.assertNotEqual(wrapped["outcome"]["status"], "SUCCEEDED")
            self.assertNotEqual(code_rc, 0)

    def test_preview_spec_is_an_object(self):
        flag, schema, mode = mcp.BY_NAME["preview"].opts["spec"]
        self.assertEqual(flag, "--spec")
        self.assertEqual(mode, "json")
        self.assertEqual(schema["type"], "object")


class UnsafeActivationTests(unittest.TestCase):
    """PKG-N-18 chunk 1: CLI --unsafe / PBZ_UNSAFE activation, banner, refusals, and recipe nesting."""

    def setUp(self):
        from pbz import guard
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-unsafe-cli-")
        self.addCleanup(self.tmp.cleanup)
        env_updates = {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")}
        if os.name != "nt":
            env_updates["PBZ_FAKE_DPAPI"] = "1"
            env_updates["PBZ_TEST_HARNESS"] = "1"
        env_patch = patch.dict(os.environ, env_updates)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        had_unsafe = "PBZ_UNSAFE" in os.environ
        prev_unsafe = os.environ.pop("PBZ_UNSAFE", None)

        def _restore_unsafe():
            if had_unsafe:
                os.environ["PBZ_UNSAFE"] = prev_unsafe
            else:
                os.environ.pop("PBZ_UNSAFE", None)

        self.addCleanup(_restore_unsafe)
        guard._ROOT.clear()
        guard._SYN.clear()
        guard._POL.clear()
        self.addCleanup(lambda: (guard._ROOT.clear(), guard._SYN.clear(), guard._POL.clear()))

    def _run_cli(self, argv, *, env=None, human=False, extra_kwargs=None):
        with contextlib.ExitStack() as stack:
            env_updates = dict(env or {})
            stack.enter_context(patch.dict(os.environ, env_updates))
            if env is None or "PBZ_UNSAFE" not in env:
                os.environ.pop("PBZ_UNSAFE", None)
            effective_human = False if human is None else human
            if human is None:
                stack.enter_context(patch.object(sys, "stdin", io.StringIO("")))
            stack.enter_context(patch("pbz.consent._human_terminal", return_value=effective_human))
            if hasattr(cli, "_human_terminal"):
                stack.enter_context(patch.object(cli, "_human_terminal", return_value=effective_human))
            if hasattr(cli, "_is_human"):
                stack.enter_context(patch.object(cli, "_is_human", return_value=effective_human))
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            stack.enter_context(contextlib.redirect_stdout(out_buf))
            stack.enter_context(contextlib.redirect_stderr(err_buf))
            try:
                rc = cli.main(list(argv), **(extra_kwargs or {}))
                return "return", rc, out_buf.getvalue(), err_buf.getvalue()
            except SystemExit as exc:
                return "exit", exc.code, out_buf.getvalue(), err_buf.getvalue()

    def _call_envelope(self, argv, *, env=None, human=False):
        kind, code, out, err = self._run_cli(argv, env=env, human=human)
        if kind == "exit":
            self.fail(f"cli.main({argv!r}) exited via SystemExit({code}) instead of returning JSON; stderr={err!r}")
        try:
            data = json.loads(out)
        except ValueError as exc:
            self.fail(f"cli.main({argv!r}) stdout is not valid JSON ({exc}): stdout={out!r}, stderr={err!r}")
        return code, data, err

    def _project(self):
        from pbz import common, mirror
        ws_dir = tempfile.mkdtemp(dir=self.tmp.name, prefix="ws-")
        with open(os.path.join(ws_dir, "Mini.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        mdef = os.path.join(ws_dir, "Mini.SemanticModel", "definition")
        os.makedirs(os.path.join(mdef, "tables"), exist_ok=True)
        with open(os.path.join(mdef, "model.tmdl"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("model Model\n\tculture: en-US\n\nref table Sales\n")
        with open(os.path.join(mdef, "database.tmdl"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("database\n\tcompatibilityLevel: 1400\n")
        with open(os.path.join(mdef, "tables", "Sales.tmdl"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                "table Sales\n"
                "\tlineageTag: 11111111-1111-1111-1111-111111111111\n"
                '\tmeasure Keep = CALCULATE(SUM(Sales[Amount]), Sales[Customer] = "CANARY_UNSAFE_VALUE")\n'
                "\t\tlineageTag: 22222222-2222-2222-2222-222222222222\n"
                "\tcolumn Customer\n"
                "\t\tdataType: string\n"
                "\t\tlineageTag: 33333333-3333-3333-3333-333333333333\n"
                "\t\tsourceColumn: Customer\n"
                "\tcolumn Amount\n"
                "\t\tdataType: double\n"
                "\t\tlineageTag: 44444444-4444-4444-4444-444444444444\n"
                "\t\tsourceColumn: Amount\n"
                "\tpartition Sales = m\n"
                "\t\tmode: import\n"
                "\t\tsource = let x = 1 in x\n"
            )
        rdef = os.path.join(ws_dir, "Mini.Report", "definition")
        os.makedirs(rdef, exist_ok=True)
        with open(os.path.join(ws_dir, "Mini.Report", "definition.pbir"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write('{"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}\n')
        with open(os.path.join(rdef, "report.json"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("{}\n")
        ws = common.Workspace(ws_dir)
        project = ws.project("Mini")
        mirror.pull(ws, project)
        return ws, project

    def _assert_banner(self, err, expected_sources):
        lines = err.splitlines()
        self.assertTrue(lines, f"expected UNSAFE banner on stderr, got {err!r}")
        self.assertIn("UNSAFE", lines[0])
        for token in expected_sources:
            self.assertIn(token, lines[0])
        return lines

    def test_active_unsafe_flag_env_and_combined_banner_and_envelope(self):
        cases = (
            ("flag", ["--unsafe", "capabilities"], {}),
            ("env", ["capabilities"], {"PBZ_UNSAFE": "1"}),
            ("flag+env", ["--unsafe", "capabilities"], {"PBZ_UNSAFE": "1"}),
        )
        for source, argv, env in cases:
            with self.subTest(source=source):
                rc, data, err = self._call_envelope(argv, env=env, human=True)
                self.assertEqual(rc, 0)
                lines = self._assert_banner(err, (source,))
                self.assertEqual(len(lines), 1)
                self.assertEqual(data["verb"], "capabilities")
                self.assertEqual(data["outcome"]["status"], "SUCCEEDED")
                self.assertIs(data.get("unsafe"), True)
                self.assertEqual(data.get("unsafe_source"), source)

        missing_ws = os.path.join(self.tmp.name, "no-such-ws")
        rc, data, err = self._call_envelope(
            ["--unsafe", "--workspace", missing_ws, "status"], human=True,
        )
        self.assertNotEqual(rc, 0)
        lines = self._assert_banner(err, ("flag",))
        self.assertEqual(len(lines), 1)
        self.assertIs(data.get("ok"), False)
        self.assertIs(data.get("unsafe"), True)
        self.assertEqual(data.get("unsafe_source"), "flag")

    def test_invalid_unsafe_spelling_refuses_before_parse_help_and_mcp(self):
        cases = (
            ("abbrev", ["--unsaf", "capabilities"], {}, True, ("flag",)),
            ("value", ["--unsafe=x", "capabilities"], {}, True, ("flag",)),
            ("value-1", ["--unsafe=1", "capabilities"], {}, True, ("flag",)),
            ("exact+abbrev", ["--unsafe", "--unsaf", "capabilities"], {}, True, ("flag",)),
            ("env+abbrev", ["--unsaf", "capabilities"], {"PBZ_UNSAFE": "1"}, True, ("flag", "env")),
            ("abbrev+help", ["--unsaf", "--help"], {}, True, ("flag",)),
            ("value+help", ["--unsafe=x", "-h"], {}, True, ("flag",)),
            ("abbrev+mcp", ["--unsaf", "mcp"], {}, True, ("flag",)),
            ("after-global-opt", ["--project", "Mini", "--unsaf", "capabilities"], {}, False, ("flag",)),
        )
        with patch("pbz.mcp.serve", side_effect=AssertionError("mcp.serve must not run")):
            for label, argv, env, human, expected_sources in cases:
                with self.subTest(case=label):
                    rc, data, err = self._call_envelope(argv, env=env, human=human)
                    self.assertEqual(rc, 2)
                    self._assert_banner(err, expected_sources)
                    self.assertIs(data.get("ok"), False)
                    self.assertEqual(data.get("error"), "UNSAFE_REQUEST_INVALID")
                    self.assertIs(data.get("unsafe_requested"), True)
                    self.assertIs(data.get("unsafe"), False)

    def test_mcp_verb_refuses_unsafe_unconditionally(self):
        cases = (
            ("flag", ["--unsafe", "mcp"], {}),
            ("env", ["mcp"], {"PBZ_UNSAFE": "1"}),
            ("flag+env", ["--unsafe", "mcp"], {"PBZ_UNSAFE": "1"}),
        )
        with patch("pbz.mcp.serve", side_effect=AssertionError("mcp.serve must not run")):
            for human in (True, False):
                for source, argv, env in cases:
                    with self.subTest(source=source, human=human):
                        rc, data, err = self._call_envelope(argv, env=env, human=human)
                        self.assertEqual(rc, 2)
                        lines = self._assert_banner(err, (source,))
                        self.assertEqual(len(lines), 1)
                        self.assertIs(data.get("ok"), False)
                        self.assertEqual(data.get("error"), "UNSAFE_MCP_REFUSED")
                        self.assertIs(data.get("unsafe_requested"), True)
                        self.assertIs(data.get("unsafe"), False)
                        self.assertEqual(data.get("unsafe_source"), source)

    def test_non_human_terminal_refuses_unsafe(self):
        cases = (
            ("flag", ["--unsafe", "capabilities"], {}),
            ("env", ["capabilities"], {"PBZ_UNSAFE": "1"}),
            ("flag+env", ["--unsafe", "capabilities"], {"PBZ_UNSAFE": "1"}),
        )
        with patch("pbz.capabilities.matrix", side_effect=AssertionError("verb must not execute")):
            for human in (None, False):
                for source, argv, env in cases:
                    with self.subTest(source=source, human=human):
                        rc, data, err = self._call_envelope(argv, env=env, human=human)
                        self.assertEqual(rc, 2)
                        lines = self._assert_banner(err, (source,))
                        self.assertEqual(len(lines), 1)
                        self.assertIs(data.get("ok"), False)
                        self.assertEqual(data.get("error"), "UNSAFE_REQUIRES_HUMAN_TERMINAL")
                        self.assertIs(data.get("unsafe_requested"), True)
                        self.assertIs(data.get("unsafe"), False)
                        self.assertEqual(data.get("unsafe_source"), source)

    def test_misplaced_unsafe_after_verb_without_env_is_parser_error(self):
        for argv in (["capabilities", "--unsafe"], ["status", "--unsafe"]):
            with self.subTest(argv=argv):
                kind, code, out, err = self._run_cli(argv, human=True)
                self.assertEqual(kind, "exit")
                self.assertEqual(code, 2)
                self.assertNotIn("UNSAFE", err)
                self.assertEqual(out, "")

    def test_flag_after_verb_with_env_fires_banner_and_parser_error_stands(self):
        for human in (True, False):
            with self.subTest(human=human):
                kind, code, out, err = self._run_cli(
                    ["capabilities", "--unsafe"], env={"PBZ_UNSAFE": "1"}, human=human,
                )
                self.assertEqual(kind, "exit")
                self.assertEqual(code, 2)
                self._assert_banner(err, ("env",))
                self.assertEqual(out, "")

    def test_help_with_exact_flag_prints_banner_and_exits_zero(self):
        cases = (
            ("flag", ["--unsafe", "--help"], {}),
            ("env", ["--help"], {"PBZ_UNSAFE": "1"}),
        )
        for source, argv, env in cases:
            with self.subTest(source=source):
                kind, code, out, err = self._run_cli(argv, env=env, human=True)
                self.assertEqual(kind, "exit")
                self.assertEqual(code, 0)
                self._assert_banner(err, (source,))
                self.assertIn("usage:", out)
                self.assertNotIn('"outcome"', out)

    def test_unsafe_as_option_value_and_after_double_dash_are_inert(self):
        kind, code, out, err = self._run_cli(["--project", "--unsafe", "capabilities"], human=True)
        self.assertEqual(kind, "exit")
        self.assertEqual(code, 2)
        self.assertNotIn("UNSAFE", err)
        self.assertEqual(out, "")

        rc, data, err = self._call_envelope(["--project=--unsafe", "capabilities"], human=True)
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertNotIn("unsafe", data)
        self.assertNotIn("unsafe_requested", data)
        self.assertNotIn("unsafe_source", data)

        ws, _project = self._project()
        rc, data, err = self._call_envelope(
            ["--workspace", ws.root, "--project=--unsafe", "describe"], human=True,
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertEqual(data.get("error"), "NO_PROJECT")
        self.assertNotIn("unsafe", data)

        rc, data, err = self._call_envelope(
            ["--workspace", ws.root, "find", "--", "--unsafe"], human=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertNotIn("unsafe", data)
        self.assertNotIn("unsafe_requested", data)

    def test_non_exact_env_values_are_inert(self):
        for val in ("0", "true", "TRUE", "yes", "", " 1 "):
            for human in (True, False):
                with self.subTest(PBZ_UNSAFE=val, human=human):
                    rc, data, err = self._call_envelope(
                        ["capabilities"], env={"PBZ_UNSAFE": val}, human=human,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(err, "")
                    self.assertNotIn("unsafe", data)
                    self.assertNotIn("unsafe_requested", data)
                    self.assertNotIn("unsafe_source", data)

    def test_no_state_leak_across_main_calls(self):
        rc1, data1, err1 = self._call_envelope(["--unsafe", "capabilities"], human=True)
        self.assertEqual(rc1, 0)
        self._assert_banner(err1, ("flag",))
        self.assertIs(data1.get("unsafe"), True)

        rc2, data2, err2 = self._call_envelope(["capabilities"], human=True)
        self.assertEqual(rc2, 0)
        self.assertEqual(err2, "")
        self.assertNotIn("unsafe", data2)
        self.assertNotIn("unsafe_requested", data2)
        self.assertNotIn("unsafe_source", data2)

        with patch("pbz.mcp.serve", side_effect=AssertionError("mcp.serve must not run")):
            rc3, data3, _err3 = self._call_envelope(["--unsafe", "mcp"], human=True)
            self.assertEqual(rc3, 2)
            self.assertEqual(data3.get("error"), "UNSAFE_MCP_REFUSED")

        rc4, data4, err4 = self._call_envelope(["capabilities"], human=True)
        self.assertEqual(rc4, 0)
        self.assertEqual(err4, "")
        self.assertNotIn("unsafe", data4)

    def test_recipe_nested_unsafe_detokenizes_and_marks_steps(self):
        from pbz import recipes
        spec = json.dumps({
            "recipe": "nested-unsafe",
            "version": 1,
            "steps": [
                {"verb": "set", "args": ["[Keep]", "displayFolder=--unsafe"]},
                {"verb": "describe", "args": ["[Keep]"]},
                {"verb": "diff", "args": ["--patch"]},
            ],
        })
        cases = (
            ("flag", True, {}),
            ("env", False, {"PBZ_UNSAFE": "1"}),
            ("flag+env", True, {"PBZ_UNSAFE": "1"}),
        )
        for source, use_flag, env in cases:
            with self.subTest(source=source):
                ws, project = self._project()
                argv = ["--workspace", ws.root, "--project", project.name, "recipe", "run", spec]
                if use_flag:
                    argv = ["--unsafe", *argv]
                captured = []
                real_call = recipes._call

                def spy(*args, **kwargs):
                    res_rc, res_out = real_call(*args, **kwargs)
                    captured.append((res_rc, res_out))
                    return res_rc, res_out

                with patch("pbz.recipes._call", spy):
                    rc, data, err = self._call_envelope(argv, env=env, human=True)

                self.assertEqual(rc, 0)
                lines = self._assert_banner(err, (source,))
                self.assertEqual(len(lines), 1)
                self.assertEqual(data.get("result"), "APPLIED")
                self.assertIs(data.get("unsafe"), True)
                self.assertEqual(data.get("unsafe_source"), source)
                self.assertEqual(len(data.get("steps", [])), 3)
                for step_rec in data["steps"]:
                    self.assertIs(step_rec.get("unsafe"), True, step_rec)
                self.assertEqual(len(captured), 3)
                for nested_rc, nested_out in captured:
                    self.assertEqual(nested_rc, 0)
                    self.assertIs(nested_out.get("unsafe"), True)
                    self.assertEqual(nested_out.get("unsafe_source"), source)
                desc_out = captured[1][1]
                self.assertIn("CANARY_UNSAFE_VALUE", desc_out.get("dax", ""))
                self.assertNotIn("«Sales[Customer]#1»", desc_out.get("dax", ""))
                diff_out = captured[2][1]
                self.assertIn("CANARY_UNSAFE_VALUE", diff_out.get("patch", ""))
                self.assertNotIn("«Sales[Customer]#1»", diff_out.get("patch", ""))
                sales_mirror = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
                with open(sales_mirror, encoding="utf-8") as handle:
                    mirror_text = handle.read()
                self.assertIn("displayFolder: --unsafe", mirror_text)
                self.assertIn("«Sales[Customer]#1»", mirror_text)
                self.assertNotIn("CANARY_UNSAFE_VALUE", mirror_text)
                self.assertFalse(os.path.exists(os.path.join(ws.pbz_dir, "evidence.jsonl")))

                safe_rc, safe_data, safe_err = self._call_envelope(
                    ["--workspace", ws.root, "--project", project.name, "describe", "[Keep]"],
                    human=True,
                )
                self.assertEqual(safe_rc, 0)
                self.assertEqual(safe_err, "")
                self.assertNotIn("unsafe", safe_data)
                self.assertIn("«Sales[Customer]#1»", safe_data.get("dax", ""))
                self.assertNotIn("CANARY_UNSAFE_VALUE", safe_data.get("dax", ""))

    def test_recipe_nested_refusals_step_errors_and_capability_boundary(self):
        from pbz import recipes
        from pbz.common import PbzError

        ws, project = self._project()
        valid_spec = json.dumps({
            "recipe": "t",
            "version": 1,
            "steps": [{"verb": "describe", "args": ["[Keep]"]}],
        })

        with patch("pbz.recipes.run", side_effect=AssertionError("recipes.run must not execute")):
            for human in (None, False):
                with self.subTest(non_human_outer=human):
                    rc, data, err = self._call_envelope(
                        ["--unsafe", "--workspace", ws.root, "--project", project.name, "recipe", "run", valid_spec],
                        human=human,
                    )
                    self.assertEqual(rc, 2)
                    self._assert_banner(err, ("flag",))
                    self.assertIs(data.get("ok"), False)
                    self.assertEqual(data.get("error"), "UNSAFE_REQUIRES_HUMAN_TERMINAL")
                    self.assertIs(data.get("unsafe_requested"), True)
                    self.assertIs(data.get("unsafe"), False)

        for bad_arg in ("--unsafe", "--unsaf", "--unsafe=x"):
            bad_spec = json.dumps({
                "recipe": "bad-step",
                "version": 1,
                "steps": [{"verb": "validate", "args": [bad_arg]}],
            })
            for use_unsafe in (False, True):
                with self.subTest(bad_arg=bad_arg, unsafe=use_unsafe):
                    calls = {"n": 0}
                    real_call = recipes._call

                    def spy(*args, **kwargs):
                        calls["n"] += 1
                        return real_call(*args, **kwargs)

                    argv = ["--workspace", ws.root, "--project", project.name, "recipe", "run", bad_spec]
                    if use_unsafe:
                        argv = ["--unsafe", *argv]
                    with patch("pbz.recipes._call", spy):
                        rc, data, err = self._call_envelope(argv, human=True)
                    self.assertNotEqual(rc, 0)
                    self.assertEqual(calls["n"], 0)
                    self.assertIs(data.get("ok"), False)
                    self.assertEqual(data.get("error"), "BAD_REQUEST")
                    if use_unsafe:
                        self._assert_banner(err, ("flag",))
                        self.assertIs(data.get("unsafe"), True)
                    else:
                        self.assertEqual(err, "")
                        self.assertNotIn("unsafe", data)

        safe_literal_spec = json.dumps({
            "recipe": "safe-literal",
            "version": 1,
            "steps": [
                {"verb": "set", "args": ["[Keep]", "displayFolder=--unsafe"]},
                {"verb": "get", "args": ["--folder=--unsafe"]},
                {"verb": "set", "args": ["--", "[Keep]", "description=--unsafe"]},
            ],
        })
        with self.subTest(case="safe-literal"):
            rc, data, err = self._call_envelope(
                ["--workspace", ws.root, "--project", project.name, "recipe", "run", safe_literal_spec, "--dry-run"],
                human=True,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(data.get("result"), "DRY_RUN")
            self.assertNotIn("unsafe", data)

        unsafe_literal_spec = json.dumps({
            "recipe": "unsafe-literal",
            "version": 1,
            "steps": [
                {"verb": "set", "args": ["[Keep]", "displayFolder=--unsafe"]},
                {"verb": "get", "args": ["--folder=--unsafe"]},
                {"verb": "set", "args": ["--", "[Keep]", "description=--unsafe"]},
            ],
        })
        with self.subTest(case="unsafe-literal"):
            rc_u, data_u, err_u = self._call_envelope(
                ["--unsafe", "--workspace", ws.root, "--project", project.name, "recipe", "run", unsafe_literal_spec, "--dry-run"],
                human=True,
            )
            self.assertEqual(rc_u, 0)
            self._assert_banner(err_u, ("flag",))
            self.assertEqual(data_u.get("result"), "DRY_RUN")
            self.assertIs(data_u.get("unsafe"), True)

        err_spec = json.dumps({
            "recipe": "step-err",
            "version": 1,
            "steps": [{"verb": "describe", "args": ["[NoSuchMeasure]"]}],
        })
        with self.subTest(case="nested-step-error"):
            rc, data, err = self._call_envelope(
                ["--unsafe", "--workspace", ws.root, "--project", project.name, "recipe", "run", err_spec],
                human=True,
            )
            self.assertNotEqual(rc, 0)
            self._assert_banner(err, ("flag",))
            self.assertEqual(data.get("result"), "ROLLED_BACK")
            self.assertIs(data.get("unsafe"), True)
            self.assertEqual(data.get("unsafe_source"), "flag")
            self.assertEqual(len(data.get("steps", [])), 1)
            self.assertIs(data["steps"][0].get("unsafe"), True)
            self.assertEqual(data["steps"][0].get("error"), "NOT_FOUND")

        with self.subTest(case="independent-nested-env-refusal"):
            rc, data, err = self._call_envelope(
                ["--workspace", ws.root, "--project", project.name, "describe", "[Keep]"],
                env={"PBZ_UNSAFE": "1"},
                human=None,
            )
            self.assertEqual(rc, 2)
            self.assertEqual(data.get("error"), "UNSAFE_REQUIRES_HUMAN_TERMINAL")
            self.assertIs(data.get("unsafe"), False)

        with self.subTest(case="forged-unsafe-cap-refused"):
            if "_unsafe_cap" not in inspect.signature(cli.main).parameters:
                self.fail("cli.main() does not accept _unsafe_cap parameter yet")
            try:
                kind, code, out, err = self._run_cli(
                    ["--workspace", ws.root, "--project", project.name, "describe", "[Keep]"],
                    human=True,
                    extra_kwargs={"_unsafe_cap": True},
                )
            except (PbzError, TypeError, ValueError):
                pass
            else:
                self.assertNotEqual(kind, "exit")
                self.assertNotEqual(code, 0)
                payload = json.loads(out)
                self.assertIs(payload.get("ok"), False)
                self.assertIsNot(payload.get("unsafe"), True)


if __name__ == "__main__":
    unittest.main()
