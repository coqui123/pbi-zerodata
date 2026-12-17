"""CLI / MCP contract: every MCP tool argv is a real pbz subcommand, and new verbs need a twin or an exclusion.

Run: python tests/test_cli_mcp_parity.py
"""
from __future__ import annotations

import argparse
import contextlib
import io
import itertools
import os
import sys
import unittest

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
        return "1.5", 1.5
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


def _enums(tool: mcp.Tool, arg: str) -> set[str]:
    found = set()
    for name, schema, _required in tool.pos:
        if name == arg and schema.get("enum"):
            found |= set(schema["enum"])
    for name, (_flag, schema, _mode) in tool.opts.items():
        if name == arg and schema.get("enum"):
            found |= set(schema["enum"])
    return found


class CliMcpParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commands = _subcommands(cli.argument_parser())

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
            if item == ("admin",):
                self.assertIn("admin", CLI_ONLY)
                continue
            if item == ("memscrub", "--apply"):
                flags = {spec[0] for spec in mcp.BY_NAME["memscrub"].opts.values()}
                self.assertNotIn("--apply", flags)
                mem = self.commands["memscrub"]
                self.assertIn("--apply", {opt for action in mem._actions for opt in action.option_strings})
                continue
            verb, action = item
            exposed = set()
            for tool in mcp.TOOLS:
                if tool.verb[0] == verb:
                    exposed |= set(tool.verb[1:])
                    exposed |= _enums(tool, "action")
            self.assertNotIn(action, exposed, item)
            actions = [a for a in self.commands[verb]._actions if a.dest == "action" and a.choices]
            self.assertTrue(actions and action in actions[0].choices, item)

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


if __name__ == "__main__":
    unittest.main()
