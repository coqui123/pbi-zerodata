"""Offline checks for plan-mode helpers on the synthetic parity project.

Run: python tests/test_plan_pure.py
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from types import SimpleNamespace
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import (  # noqa: E402
    calendars, ciout, common, daxcatalog, expand, findreplace, lexers, mirror, mirror_txn,
    pa, perf, rewrite, ruleset, tmdl, tokens,
)
from pbz.common import PbzError  # noqa: E402

LEAK_EXPR = "SUM(Sales[Amount])"
LEAK_TOKEN = "«lit#1»"


def _tree_bytes(root: str) -> dict[str, bytes]:
    found = {}
    for dirpath, dirnames, names in os.walk(root):
        dirnames.sort()
        for name in sorted(names):
            path = os.path.join(dirpath, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, root)] = handle.read()
    return found


def _assert_same_bytes(case: unittest.TestCase, before: dict[str, bytes], after: dict[str, bytes]) -> None:
    case.assertEqual(sorted(before), sorted(after))
    for rel, data in before.items():
        case.assertTrue(after[rel] == data, rel)


def kpi_problems(block, expected_target, segment):
    if block is None or block.kind != "kpi":
        return ["expected a KPI block"]
    match = re.search(r"^\s*targetExpression\s*=\s*(.+)$", segment, re.MULTILINE)
    target = match.group(1).strip() if match else None
    if target != expected_target:
        return [f"expected KPI target {expected_target!r}, got {target!r}"]
    return []


class PlanPureTests(unittest.TestCase):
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
        self.tmp = tempfile.TemporaryDirectory(prefix="pbzplan-")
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

    def _model(self):
        return tmdl.load_model(os.path.join(self.project.mirror_model, "definition"))

    def _mirror_text(self) -> str:
        parts = []
        for data in _tree_bytes(self.ws.mirror).values():
            parts.append(data.decode("utf-8", "replace"))
        return "\n".join(parts)

    def _insert_measure(self, name: str, expression: str, tag: str) -> None:
        path = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        block = f"\tmeasure '{name}' = {expression}\n\t\tlineageTag: {tag}\n\n"
        marker = "\tpartition Sales = m\n"
        self.assertIn(marker, text)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text.replace(marker, block + marker, 1))

    def _closed_desktop(self):
        return patch("pbz.desktop.require_port", side_effect=PbzError("ENGINE_UNAVAILABLE", "closed"))

    def test_dax_numeric_dots(self):
        for expr, expected in (
            ("1..2", [("num", "1"), ("op", ".."), ("num", "2")]),
            ("1...2", [("num", "1"), ("op", "..."), ("num", "2")]),
            ("1..", [("num", "1"), ("op", "..")]),
            ("1.", [("num", "1.")]),
            ("1.5", [("num", "1.5")]),
            (".5", [("num", ".5")]),
            ("1.5..2.5", [("num", "1.5"), ("op", ".."), ("num", "2.5")]),
            ("1e3..2", [("num", "1e3"), ("op", ".."), ("num", "2")]),
        ):
            with self.subTest(expr=expr):
                tokens = lexers.significant(lexers.lex_dax(expr))
                self.assertEqual([(tok.kind, tok.text) for tok in tokens], expected)

    def test_token_patterns_are_refused_and_dot_is_not(self):
        token = "«lit#1»"
        self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(token))
        before = _tree_bytes(self.ws.mirror)
        for pattern in ("«", "»", "pre«post", token):
            with self.assertRaises(PbzError) as caught:
                findreplace.find(self.ws, self.project, pattern)
            self.assertEqual(caught.exception.code, "REFUSED", pattern)
            with self.assertRaises(PbzError) as caught:
                findreplace.replace(self.ws, self.project, pattern, "X", apply=True)
            self.assertEqual(caught.exception.code, "REFUSED", pattern)
        _assert_same_bytes(self, before, _tree_bytes(self.ws.mirror))
        found = findreplace.find(self.ws, self.project, ".")
        self.assertEqual(found["verb"], "find")
        planned = findreplace.replace(self.ws, self.project, ".", "Z", apply=False)
        self.assertEqual(planned["verb"], "replace")
        self.assertTrue(planned["dry_run"])
        _assert_same_bytes(self, before, _tree_bytes(self.ws.mirror))

    def test_name_match_does_not_also_text_replace(self):
        out = findreplace.replace(self.ws, self.project, "Sales", "SalesData", kind="table", apply=True)
        self.assertEqual(out["result"], "CHANGED")
        self.assertEqual(out["text_hits"], 0)
        self.assertTrue(any(item["from"] == "Sales" and item["to"] == "SalesData" for item in out["renames"]))
        model = self._model()
        self.assertIsNotNone(model.table("SalesData"))
        self.assertIsNone(model.table("Sales"))
        self.assertIsNone(model.table("SalesDataData"))
        self.assertIsNotNone(model.measure("Total Sales"))
        self.assertIsNone(model.measure("Total SalesData"))
        self.assertFalse("SalesDataData" in self._mirror_text(), "renamed Sales was text-replaced")

    def test_rename_match_rolls_back_when_rename_raises(self):
        before = _tree_bytes(self.ws.mirror)
        seen = {}

        def boom(ws, project, kind, old, new, table=None):
            seen["call"] = (kind, old, new, table)
            path = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")
            data = common.read_checked(path, root=ws.mirror)
            common.commit_bytes([("write_bytes", path, data + b"\nMUTATION\n")], root=ws.mirror)
            raise RuntimeError("rename failed")

        with patch("pbz.findreplace.rename_mod.rename", side_effect=boom):
            with self.assertRaises(RuntimeError):
                findreplace.rename_match(self.ws, self.project, "table", "Sales", "SalesData")
        self.assertEqual(seen["call"][0], "table")
        self.assertEqual(seen["call"][1], "Sales")
        self.assertEqual(seen["call"][2], "SalesData")
        _assert_same_bytes(self, before, _tree_bytes(self.ws.mirror))

    def test_ruleset_refuses_statistics_and_evaluates_supported(self):
        for expr in ("RowCount > 0", "Vertipaq", "Cardinality = 1", "DistinctCount", "Min", "Max"):
            status, _reason = ruleset.classify(expr)
            self.assertEqual(status, "REFUSED", expr)
            with self.assertRaises(ruleset.Refused):
                ruleset.parse(expr)
        for expr in ('Name = "X"', "IsHidden = true", 'Regex.IsMatch(Name, "^Total")'):
            status, reason = ruleset.classify(expr)
            self.assertEqual((status, reason), ("SUPPORTED", ""), expr)
            ruleset.parse(expr)
        document = ruleset.load_document(json.dumps({"Rules": [
            {"ID": "NAME_EQ", "Name": "named", "Scope": "Measure", "Expression": 'Name = "X"'},
            {"ID": "HIDDEN", "Name": "hidden", "Scope": "Column", "Expression": "IsHidden = true"},
            {"ID": "NAME_RX", "Name": "rx", "Scope": "Measure", "Expression": 'Regex.IsMatch(Name, "^Total")'},
        ]}))
        self.assertTrue(all(rule["status"] == "SUPPORTED" for rule in document["rules"]))
        result = ruleset.evaluate(self._model(), document)
        self.assertEqual(result["executed"], 3)
        hidden = {item["object"] for item in result["findings"] if item["rule"] == "HIDDEN"}
        self.assertIn("SortOrder", hidden)
        matched = {item["object"] for item in result["findings"] if item["rule"] == "NAME_RX"}
        self.assertEqual(matched, {"Total Sales"})
        fuzzed = ruleset.fuzz()
        self.assertEqual(fuzzed["fuzz_errors"], 0)
        self.assertGreaterEqual(fuzzed["cases"], 1)

    def test_ruleset_depth_refuses_size(self):
        chain = " and ".join(["true"] * 200)
        for name, expression in (
            ("parentheses", "(" * 500 + "Name" + ")" * 500),
            ("negations", "!" * 1000 + "IsHidden"),
            ("calls", "Regex.IsMatch(" * 100 + "Name" + ', "x")' * 100),
            ("and chain", chain),
            ("or chain", " or ".join(["false"] * 200)),
            ("member chain", "Table" + ".Name" * 200),
        ):
            with self.subTest(shape=name):
                self.assertEqual(ruleset.classify(expression), ("REFUSED", "SIZE"))
        document = ruleset.load_document(json.dumps({"Rules": [
            {"ID": "DEEP", "Name": "deep", "Scope": "Measure", "Expression": chain},
        ]}))
        self.assertEqual(document["rules"][0]["status"], "REFUSED")
        self.assertEqual(ruleset.evaluate(self._model(), document)["executed"], 0)
        for expression in ("(" * 32 + "Name" + ")" * 32, " and ".join(["true"] * 32)):
            self.assertEqual(ruleset.classify(expression), ("SUPPORTED", ""))

    def test_rewrite_unused_var_removes_var_and_return(self):
        with self._closed_desktop():
            out = rewrite.run(self.ws, self.project, "unused-var", "[Top Unused]")
        self.assertEqual(out["result"], "CHANGED")
        expr = self._model().measure("Top Unused").expression
        sig = lexers.significant(lexers.lex_dax(expr))
        self.assertTrue(any(tok.kind == "bracket" and tok.value == "Base Unused" for tok in sig))
        self.assertFalse(any(tok.text == "unusedVar" for tok in sig))
        self.assertFalse(any(tok.text.upper() in ("VAR", "RETURN") for tok in sig))

    def test_rewrite_divide_needs_accept_semantic(self):
        self._insert_measure("Slash", "a/b", "10000000-0000-0000-0000-000000000091")
        with self._closed_desktop():
            with self.assertRaises(PbzError) as caught:
                rewrite.run(self.ws, self.project, "divide", "[Slash]")
            self.assertEqual(caught.exception.code, "REFUSED")
            unchanged = self._model().measure("Slash").expression
            self.assertEqual(unchanged.strip(), "a/b")
            self.assertNotIn("DIVIDE", unchanged)
            changed = rewrite.run(self.ws, self.project, "divide", "[Slash]", accept_semantic=True)
            self.assertEqual(changed["result"], "CHANGED")
            expr = self._model().measure("Slash").expression
            self.assertIn("DIVIDE(a, b)", expr)
            self.assertNotIn("/", expr)
            before = self._model().measure("Total Sales").expression
            skipped = rewrite.run(self.ws, self.project, "divide", "[Total Sales]", accept_semantic=True)
        self.assertEqual(skipped["result"], "NOTHING_TO_CHANGE")
        self.assertEqual(self._model().measure("Total Sales").expression, before)
        self.assertNotIn("/", before)

    # --- A-rewrite-3: divide preserves comments between the operands ---
    def _assert_divide_exact(self, expr, expected, prefix, suffix, sig, comment=None):
        actual = rewrite._divide(expr)
        self.assertIsNotNone(actual, expr)
        self.assertTrue(expr.startswith(prefix) and expr.endswith(suffix), expr)
        self.assertTrue(actual.startswith(prefix), f"prefix changed: {actual!r}")
        self.assertTrue(actual.endswith(suffix), f"suffix changed: {actual!r}")
        self.assertEqual([(tok.kind, tok.text) for tok in lexers.significant(lexers.lex_dax(actual))], sig)
        self.assertEqual(actual, expected)
        if comment is not None:
            self.assertIn(comment, actual)

    def test_rewrite_divide_preserves_comments_between_operands(self):
        # Red on the base: _divide rebuilds from the significant operands only and
        # drops every comment below. The expected text keeps the trivia on each
        # side of the slash verbatim, with the slash replaced by the comma.
        prefix, suffix = "  ", " "
        sig = [("ident", "DIVIDE"), ("op", "("), ("bracket", "[A]"),
               ("op", ","), ("bracket", "[B]"), ("op", ")")]
        cases = [
            ("block comment left of slash",
             "[A] /* left note */ / [B]",
             "DIVIDE([A] /* left note */ , [B])",
             "/* left note */"),
            ("block comment right of slash",
             "[A] / /* right note */ [B]",
             "DIVIDE([A] , /* right note */ [B])",
             "/* right note */"),
            ("line comment left of slash, LF, tab continuation",
             "[A] // left note\n\t/ [B]",
             "DIVIDE([A] // left note\n\t, [B])",
             "// left note\n\t"),
            ("line comment right of slash, LF, tab continuation",
             "[A] / // right note\n\t[B]",
             "DIVIDE([A] , // right note\n\t[B])",
             "// right note\n\t"),
            ("dash comment left of slash, LF, tab continuation",
             "[A] -- dash note\n\t/ [B]",
             "DIVIDE([A] -- dash note\n\t, [B])",
             "-- dash note\n\t"),
            ("comments on both sides of slash",
             "[A] /* left note */ / // right note\n\t[B]",
             "DIVIDE([A] /* left note */ , // right note\n\t[B])",
             "/* left note */"),
            ("line comment left of slash, CRLF, tab continuation",
             "[A] // crlf note\r\n\t/ [B]",
             "DIVIDE([A] // crlf note\r\n\t, [B])",
             "// crlf note\r\n\t"),
            ("line comment right of slash, CRLF, tab continuation",
             "[A] / // crlf note\r\n\t[B]",
             "DIVIDE([A] , // crlf note\r\n\t[B])",
             "// crlf note\r\n\t"),
        ]
        for label, core, expected_core, comment in cases:
            with self.subTest(case=label):
                self._assert_divide_exact(prefix + core + suffix,
                                          prefix + expected_core + suffix,
                                          prefix, suffix, sig, comment)

    def test_rewrite_divide_comment_controls(self):
        # Controls, green on the base by design: only a comment between the two
        # operands and the slash changes the output shape.
        prefix, suffix = "  ", " "
        sig = [("ident", "DIVIDE"), ("op", "("), ("bracket", "[A]"),
               ("op", ","), ("bracket", "[B]"), ("op", ")")]
        # No comment: the canonical output is byte-for-byte unchanged.
        self._assert_divide_exact(prefix + "[A] / [B]" + suffix,
                                  prefix + "DIVIDE([A], [B])" + suffix,
                                  prefix, suffix, sig)
        # Comments outside the operand span already survive as prefix and suffix.
        self._assert_divide_exact("/* before */ [A] / [B] /* after */",
                                  "/* before */ DIVIDE([A], [B]) /* after */",
                                  "/* before */ ", " /* after */", sig, "/* before */")
        self._assert_divide_exact("[A] / [B] // tail note",
                                  "DIVIDE([A], [B]) // tail note",
                                  "", " // tail note", sig, "// tail note")
        # Comment markers inside a bracket name are part of the operand, not trivia.
        self._assert_divide_exact(
            prefix + "[A /* not a comment */] / [B -- also not]" + suffix,
            prefix + "DIVIDE([A /* not a comment */], [B -- also not])" + suffix,
            prefix, suffix,
            [("ident", "DIVIDE"), ("op", "("), ("bracket", "[A /* not a comment */]"),
             ("op", ","), ("bracket", "[B -- also not]"), ("op", ")")])
        self._assert_divide_exact(
            prefix + "[A // not a comment] / [B]" + suffix,
            prefix + "DIVIDE([A // not a comment], [B])" + suffix,
            prefix, suffix,
            [("ident", "DIVIDE"), ("op", "("), ("bracket", "[A // not a comment]"),
             ("op", ","), ("bracket", "[B]"), ("op", ")")])
        # An unterminated block comment swallows the slash and the right operand,
        # so the expression is not eligible and nothing changes.
        self.assertIsNone(rewrite._divide("[A] /* unterminated / [B]"))
        # Complex expressions stay ineligible, with or without a comment.
        for expr in ("[A] + [B] / [C]", "([A] / [B])", "[A] / [B] / [C]",
                     "SUM([A]) / [B]", "[A] / ([B])", "[A] /* note */ + [B] / [C]"):
            with self.subTest(expr=expr):
                self.assertIsNone(rewrite._divide(expr))
        # A second application to an already converted expression changes nothing.
        for expr in ("DIVIDE([A], [B])",
                     "DIVIDE([A] /* left note */ , [B])",
                     "DIVIDE([A] // left note\n\t, [B])"):
            with self.subTest(expr=expr):
                self.assertIsNone(rewrite._divide(expr))

    def test_rewrite_divide_stored_expression_retains_comment(self):
        # Integration, red on the base: the stored expression loses the comment.
        # The slash sits on a three-tab continuation line so it stays inside the
        # measure expression region instead of reading as a property line.
        self._insert_measure("Comment Slash",
                             "[Total Sales] // keep note\n\t\t\t/ [Base Unused]",
                             "10000000-0000-0000-0000-000000000097")
        expected = "DIVIDE([Total Sales] // keep note\n\t\t\t, [Base Unused])"
        with self._closed_desktop():
            out = rewrite.run(self.ws, self.project, "divide", "[Comment Slash]",
                              accept_semantic=True)
            self.assertEqual(out["result"], "CHANGED")
            expr = self._model().measure("Comment Slash").expression
            self.assertEqual(expr, expected)
            self.assertIn("// keep note\n\t\t\t", expr)
            self.assertEqual(
                [(tok.kind, tok.text) for tok in lexers.significant(lexers.lex_dax(expr))],
                [("ident", "DIVIDE"), ("op", "("), ("bracket", "[Total Sales]"),
                 ("op", ","), ("bracket", "[Base Unused]"), ("op", ")")])
            second = rewrite.run(self.ws, self.project, "divide", "[Comment Slash]",
                                 accept_semantic=True)
        self.assertEqual(second["result"], "NOTHING_TO_CHANGE")
        self.assertEqual(self._model().measure("Comment Slash").expression, expected)

    def test_expand_returns_define_without_executing(self):
        with patch("pbz.desktop.require_port", side_effect=AssertionError("expand executed")), \
             patch("pbz.common.engine_call", side_effect=AssertionError("expand executed")):
            out = expand.run(self.ws, self.project, "[Base Unused]")
        self.assertIn("DEFINE", out["dax"])
        self.assertIn("Total Sales", out["dax"])
        self.assertIn("Total Sales", out["measures"])
        self.assertIn("Base Unused", out["measures"])

    def test_calendar_and_kpi_parse_back(self):
        added = calendars.add_calendar(self.ws, self.project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(added["unit"], "Day")
        kpi = calendars.set_kpi(self.ws, self.project, "[Total Sales]", "[Base Unused]", None, None)
        self.assertIn("target", kpi["set"])
        model = self._model()
        date_nodes = model.docs["tables/Date.tmdl"].nodes
        calendar = next(node for node in date_nodes if node.kind == "calendar" and node.name == "Order")
        group = next(node for node in calendar.children if node.kind == "calendarColumnGroup")
        self.assertEqual(group.props.get("unit", "").strip(), "Day")
        self.assertEqual(group.props.get("column", "").strip(), "Date")
        doc = model.docs["tables/Sales.tmdl"]
        sales_nodes = doc.nodes
        block = next(node for node in sales_nodes
                     if node.kind == "kpi" and node.parent is not None and node.parent.name == "Total Sales")
        self.assertFalse(kpi_problems(block, "[Base Unused]", doc.text[block.block_start:block.block_end]))

    def test_kpi_problems_detects_wrong_target(self):
        calendars.set_kpi(self.ws, self.project, "[Base Unused]", "[Total Sales]", None, None)
        doc = self._model().docs["tables/Sales.tmdl"]
        sales_nodes = doc.nodes
        block2 = next(node for node in sales_nodes
                      if node.kind == "kpi" and node.parent is not None and node.parent.name == "Base Unused")
        self.assertTrue(kpi_problems(block2, "[Base Unused]", doc.text[block2.block_start:block2.block_end]))

    # ---------------------------------------------------------- PKG-T1-02: calendars verified-state gating (A-calendars-2)
    def _file_bytes(self, rel: str) -> bytes:
        with open(os.path.join(self.project.mirror_model, "definition", *rel.split("/")), "rb") as handle:
            return handle.read()

    def _append_file(self, rel: str, data: bytes) -> bytes:
        path = os.path.join(self.project.mirror_model, "definition", *rel.split("/"))
        with open(path, "ab") as handle:
            handle.write(data)
        with open(path, "rb") as handle:
            return handle.read()

    def test_calendar_refuses_when_file_changes_between_parse_and_read(self):
        real_model = calendars._model
        before = self._file_bytes("tables/Date.tmdl")

        edited = {"done": False}

        def parse_then_edit(project):
            out = real_model(project)
            if not edited["done"]:
                edited["done"] = True
                self._append_file("tables/Date.tmdl", b"\n")
            return out

        with patch.object(calendars, "_model", side_effect=parse_then_edit):
            with self.assertRaises(PbzError) as caught:
                calendars.add_calendar(self.ws, self.project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(self._file_bytes("tables/Date.tmdl"), before + b"\n",
                         "the verb wrote over a file that no longer matched what it parsed")

    def test_calendar_refuses_when_file_changes_between_read_and_commit(self):
        real_insert = calendars._insert

        def edit_then_insert(*args, **kwargs):
            # Signature-agnostic seam: locate the target file from whichever
            # calling convention _insert uses (positional or keyword), land
            # the concurrent edit, then call through with the original call.
            values = list(args) + list(kwargs.values())
            doc = next((a for a in values if hasattr(a, "path")), None)
            mdef = next((a for a in values if isinstance(a, str) and os.path.isdir(a)), None)
            direct = next((a for a in values if isinstance(a, str) and a.endswith(".tmdl")), None)
            path = direct or os.path.join(mdef, *doc.path.split("/"))
            with open(path, "ab") as handle:
                handle.write(b"\n")
            return real_insert(*args, **kwargs)

        before = self._file_bytes("tables/Date.tmdl")
        with patch.object(calendars, "_insert", side_effect=edit_then_insert):
            with self.assertRaises(PbzError) as caught:
                calendars.add_calendar(self.ws, self.project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(self._file_bytes("tables/Date.tmdl"), before + b"\n",
                         "the commit overwrote the concurrent edit (or restored over it)")

    def _restore_race(self, rel: str, invoke) -> None:
        real_load = tmdl.load_model
        calls = {"n": 0}
        mutated: dict[str, bytes] = {}

        def load_then_break(mdef, *args, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_load(mdef, *args, **kw)
            mutated["bytes"] = self._append_file(rel, b"\n// concurrent\n")
            raise RuntimeError("verification reload failed")

        with patch.object(tmdl, "load_model", side_effect=load_then_break):
            with self.assertRaises(PbzError) as caught:
                invoke()
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(self._file_bytes(rel), mutated["bytes"],
                         "the restore overwrote the concurrent edit")

    def test_calendar_restore_refuses_over_concurrent_edit(self):
        self._restore_race("tables/Date.tmdl",
                           lambda: calendars.add_calendar(self.ws, self.project, "Date", "Order", "Date", unit="Day"))

    def test_kpi_restore_refuses_over_concurrent_edit(self):
        self._restore_race("tables/Sales.tmdl",
                           lambda: calendars.set_kpi(self.ws, self.project, "[Total Sales]", "[Base Unused]", None, None))

    # ---------------------------------------------------------- PKG-T1-02: rewrite strict mode (A-rewrite-2)
    def test_rewrite_strict_refuses_not_run_with_closed_desktop(self):
        self._insert_measure("Strict Div", "a/b", "10000000-0000-0000-0000-000000000094")
        before = self._file_bytes("tables/Sales.tmdl")
        with self._closed_desktop():
            with self.assertRaises(PbzError) as caught:
                rewrite.run(self.ws, self.project, "divide", "[Strict Div]", accept_semantic=True, strict=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._file_bytes("tables/Sales.tmdl"), before,
                         "the strict refusal changed the measure file")
        self.assertEqual(self._model().measure("Strict Div").expression.strip(), "a/b")

    def test_rewrite_strict_verdicts(self):
        from unittest.mock import Mock
        self._insert_measure("Strict Div", "a/b", "10000000-0000-0000-0000-000000000095")
        stub = Mock(return_value={"status": "NOT_RUN"})
        before = self._file_bytes("tables/Sales.tmdl")
        with self._closed_desktop(), patch("pbz.rewrite.compile_candidate", stub):
            with self.assertRaises(PbzError) as caught:
                rewrite.run(self.ws, self.project, "divide", "[Strict Div]", accept_semantic=True, strict=True)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(stub.call_count, 1, "the verdict must be computed exactly once")
            self.assertEqual(self._file_bytes("tables/Sales.tmdl"), before,
                             "the strict refusal changed the measure file")
            self.assertEqual(self._model().measure("Strict Div").expression.strip(), "a/b")
            stub.return_value = {"status": "FAIL"}
            with self.assertRaises(PbzError) as caught:
                rewrite.run(self.ws, self.project, "divide", "[Strict Div]", accept_semantic=True, strict=True)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertIn("failed validation", caught.exception.detail)
            stub.return_value = {"status": "PASS"}
            out = rewrite.run(self.ws, self.project, "divide", "[Strict Div]", accept_semantic=True, strict=True)
            self.assertEqual(out["result"], "CHANGED")
            self.assertIn("DIVIDE(a, b)", self._model().measure("Strict Div").expression)

    def test_rewrite_default_mode_not_run_still_writes(self):
        # Control, passes on the base by design: without strict, a NOT_RUN verdict
        # still writes, exactly as today. Kept in its own method so the base run
        # reaches it (the strict methods above are red on the base).
        from unittest.mock import Mock
        self._insert_measure("Loose Div", "a/b", "10000000-0000-0000-0000-000000000096")
        stub = Mock(return_value={"status": "NOT_RUN"})
        with self._closed_desktop(), patch("pbz.rewrite.compile_candidate", stub):
            out = rewrite.run(self.ws, self.project, "divide", "[Loose Div]", accept_semantic=True)
        self.assertEqual(out["result"], "CHANGED", "default mode keeps today's unverified-write behavior")
        self.assertIn("DIVIDE(a, b)", self._model().measure("Loose Div").expression,
                      "the default-mode write did not land")

    def test_dax_arity_names_the_function(self):
        before = daxcatalog.findings(self._model())
        self.assertFalse(any(item["object"] == "'Sales'[Total Sales]" for item in before))
        self._insert_measure("Bad Related", "RELATED()", "10000000-0000-0000-0000-000000000092")
        self._insert_measure("Mystery", "NopeFunc(Sales[Amount])", "10000000-0000-0000-0000-000000000093")
        found = daxcatalog.findings(self._model())
        self.assertFalse(any(item["object"] == "'Sales'[Total Sales]" for item in found))
        hits = [item for item in found if item.get("object") == "'Sales'[Bad Related]"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["message"], "RELATED has the wrong number of arguments")
        self.assertNotIn("RELATED()", hits[0]["message"])
        self.assertNotIn("RELATED()", hits[0]["object"])
        self.assertFalse(any(item["object"] == "'Sales'[Mystery]" or "NOPEFUNC" in item["message"].upper() for item in found))

    def test_dax_arity_empty_table_constructor_argument(self):
        # A-daxcatalog-1: SUM({}) has one (table-constructor) argument, so it
        # is not an arity finding; ALL() keeps its zero arguments.
        self._insert_measure("Empty Table Sum", "SUM({})", "10000000-0000-0000-0000-000000000098")
        self._insert_measure("Empty All", "ALL()", "10000000-0000-0000-0000-000000000099")
        found = daxcatalog.findings(self._model())
        self.assertFalse(any(item.get("object") == "'Sales'[Empty Table Sum]" for item in found),
                         "A-daxcatalog-1: SUM({}) was flagged as an arity error")
        self.assertFalse(any(item.get("object") == "'Sales'[Empty All]" for item in found),
                         "A-daxcatalog-1: ALL() was flagged as an arity error")

    def test_ci_gate_and_annotations_omit_expressions(self):
        finding = {
            "rule": "PLAN_RULE",
            "code": "PLAN_RULE",
            "object": "[Total Sales]",
            "where": "definition/tables/Sales.tmdl",
            "severity": "error",
            "message": LEAK_EXPR,
            "expression": LEAK_EXPR + " " + LEAK_TOKEN,
        }
        out = {}
        with self.assertRaises(PbzError) as caught:
            ciout.attach(self.ws, out, [finding], fail_on="new")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertIn("since", caught.exception.detail)
        self.assertNotIn("gate", out)
        buf = io.StringIO()
        with redirect_stderr(buf):
            attached = ciout.attach(self.ws, {}, [finding], fail_on="any", ci="github")
        self.assertEqual(attached["gate"], "FAIL")
        self.assertEqual(attached["gate_count"], 1)
        annotations = attached["annotations"]
        self.assertEqual(len(annotations), 1)
        ann = annotations[0]
        self.assertTrue(set(ann) <= {"rule", "object", "path", "severity"})
        self.assertEqual(ann["rule"], "PLAN_RULE")
        self.assertEqual(ann["object"], "[Total Sales]")
        self.assertEqual(ann["path"], "definition/tables/Sales.tmdl")
        blob = json.dumps(annotations, ensure_ascii=False) + buf.getvalue()
        self.assertFalse(LEAK_EXPR in blob, "annotation contains a measure expression")
        self.assertFalse("«" in blob, "annotation contains a token")
        self.assertFalse(LEAK_TOKEN in blob, "annotation contains a token")

    # --- A-findreplace-2 / A-pa-6: capped lists disclose their totals ---

    def _matching_lines(self, pattern: str) -> int:
        rx = re.compile(pattern)
        return sum(1 for text in mirror.mirror_texts(self.ws, self.project).values()
                   for line in text.split("\n") if rx.search(line))

    def _pa_file(self, count: int, ids=None) -> str:
        path = os.path.join(self.tmp.name, f"pa_{count}_{'known' if ids else 'new'}.json")
        events = [{"visualId": ids[i % len(ids)] if ids else f"visual{i:04d}",
                   "metrics": {"queryDuration": 10, "renderDuration": 600}}
                  for i in range(count)]
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"events": events}, handle)
        return path

    def test_find_discloses_snippet_total_and_truncation(self):
        expected = self._matching_lines(".")
        self.assertGreater(expected, 50, "fixture must have more than 50 matching lines")
        found = findreplace.find(self.ws, self.project, ".")
        self.assertEqual(len(found["snippets"]), 50)
        self.assertEqual(found["snippet_count"], 50, "snippet_count keeps its capped meaning")
        self.assertEqual(found.get("snippet_total"), expected)
        self.assertIs(found.get("snippets_truncated"), True)

        small = self._matching_lines("Named Sales")
        self.assertTrue(1 <= small <= 50, small)
        found = findreplace.find(self.ws, self.project, "Named Sales")
        self.assertEqual(found["snippet_count"], small)
        self.assertEqual(found.get("snippet_total"), small)
        self.assertIs(found.get("snippets_truncated"), False)
        # Control: the names side keeps its existing split (names[:100] beside the full count).
        self.assertEqual(found["name_count"], len(found["names"]))
        wide = findreplace.find(self.ws, self.project, ".")
        self.assertEqual(len(wide["names"]), min(100, wide["name_count"]))

    def test_pa_load_discloses_total_and_truncation(self):
        for count, truncated in ((0, False), (3, False), (200, False), (201, True), (250, True)):
            with self.subTest(count=count):
                out = pa.load(self.ws, self.project, self._pa_file(count))
                self.assertEqual(len(out["visuals"]), min(count, 200))
                self.assertEqual(out.get("total"), count)
                self.assertIs(out.get("truncated"), truncated)
                self.assertEqual(out["mapped"], 0, "unknown visual ids stay UNMAPPED")

    def test_pa_load_mapped_counts_the_whole_list(self):
        # Control (D8): `mapped` counts every accumulated visual, not only the capped 200.
        known = sorted(pa._visuals(self.project))
        self.assertTrue(known, "parity project must have report visuals")
        out = pa.load(self.ws, self.project, self._pa_file(230, ids=known))
        self.assertEqual(len(out["visuals"]), 200)
        self.assertEqual(out.get("total"), 230)
        self.assertIs(out.get("truncated"), True)
        self.assertEqual(out["mapped"], 230)

    def test_pa_load_parse_error_carries_no_source_document(self):
        # A-pa-2: the sanitized BAD_REQUEST for an unreadable analyzer file must not
        # retain the parse exception: a JSONDecodeError holds the source document
        # (and with it any query text) in its `doc` attribute, so no such exception
        # may be reachable from the raised error through __cause__ or __context__.
        secret = "EVALUATE SUMMARIZECOLUMNS('Secret Table')"
        path = os.path.join(self.tmp.name, "pa_malformed.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"events": [{"queryText": "' + secret + '", }]}')
        with self.assertRaises(PbzError) as caught:
            pa.load(self.ws, self.project, path)
        err = caught.exception
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertIsNone(err.__cause__)
        self.assertIsNone(err.__context__)
        seen, stack = set(), [err]
        while stack:
            cur = stack.pop()
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            self.assertNotIsInstance(cur, json.JSONDecodeError)
            self.assertNotIn(secret, str(cur))
            doc = getattr(cur, "doc", None)
            if isinstance(doc, str):
                self.assertNotIn(secret, doc)
            for nxt in (cur.__cause__, cur.__context__):
                if nxt is not None:
                    stack.append(nxt)
        # Control: a missing file raises the same sanitized error.
        with self.assertRaises(PbzError) as missing:
            pa.load(self.ws, self.project, os.path.join(self.tmp.name, "pa_absent.json"))
        self.assertEqual(missing.exception.code, "BAD_REQUEST")
        self.assertIsNone(missing.exception.__context__)

    def test_truncation_disclosure_class(self):
        """Every capped surface in this package reports its own total and truncation flag."""
        # findreplace find(): 50 snippets
        expected_lines = self._matching_lines(".")
        self.assertGreater(expected_lines, 50)
        found = findreplace.find(self.ws, self.project, ".")
        # pa load(): 200 visuals
        perf_out = pa.load(self.ws, self.project, self._pa_file(230))
        # ciout SARIF: 500 results
        findings = [{"rule": f"R{i}", "object": f"T[M{i}]", "where": "tables/T.tmdl", "severity": 2}
                    for i in range(520)]
        sarif_path = os.path.join(self.tmp.name, "class.sarif")
        ciout._write_report("sarif", sarif_path, findings, self.tmp.name)
        with open(sarif_path, encoding="utf-8") as handle:
            run = json.load(handle)["runs"][0]
        props = run.get("properties") or {}

        surfaces = {
            "findreplace.find": (len(found["snippets"]), found.get("snippet_total"), found.get("snippets_truncated"),
                                 50, expected_lines),
            "pa.load": (len(perf_out["visuals"]), perf_out.get("total"), perf_out.get("truncated"), 200, 230),
            "ciout.sarif": (len(run["results"]),
                            int(props["pbz.total_findings"]) if "pbz.total_findings" in props else None,
                            (str(props["pbz.truncated"]).lower() == "true") if "pbz.truncated" in props else None,
                            500, 520),
        }
        for name, (emitted, total, truncated, cap, expected_total) in surfaces.items():
            with self.subTest(surface=name):
                self.assertEqual(emitted, cap)
                self.assertEqual(total, expected_total, f"{name} must report its uncapped total")
                self.assertIs(truncated, True, f"{name} must flag truncation")
        self.assertEqual(str(props.get("pbz.emitted_findings")), "500")
        self.assertEqual(str(props.get("pbz.omitted_findings")), "20")


class DaxCatalogArgcTests(unittest.TestCase):
    """A-daxcatalog-1: a nested empty group is argument content.

    daxcatalog.calls() is the entry point that exposes the argument count
    (findings() only reports known functions outside their arity bounds).
    An opening delimiter nested inside the call counts as content; the
    call's own parentheses do not, so F() and ALL() stay at zero.
    """

    def test_a_daxcatalog_4_nested_calls_text_accesses(self):
        names = [f"F{i}" for i in range(1, 33)]
        expr = "".join(f"{name}(" for name in names) + "1" + ")" * len(names)
        accesses = 0
        lex_dax = daxcatalog.lexers.lex_dax

        class CountedToken(daxcatalog.lexers.Tok):
            def __getattribute__(self, name):
                nonlocal accesses
                accesses += name == "text"
                return super().__getattribute__(name)

        def counted_tokens(*args, **kwargs):
            return [CountedToken(**vars(token)) for token in lex_dax(*args, **kwargs)]

        with patch.object(daxcatalog.lexers, "lex_dax", counted_tokens):
            self.assertEqual(daxcatalog.calls(expr), [(name, 1) for name in names])
        for source, expected in (
            ("F({)}", []), ("F(,)", [("F", 1)]), ("F(,1)", [("F", 2)]),
            ("F(G(),)", [("F", 1), ("G", 0)]), ("F(1", []),
            ("F({1,2},3)", [("F", 2)]), ("F({)}(1)", [("F", 1)]),
            ("F(}G())", [("F", 0), ("G", 0)]),
            ("F(1}G())", [("F", 1), ("G", 0)]), ("F(})()", []),
        ):
            with self.subTest(source=source):
                self.assertEqual(daxcatalog.calls(source), expected)
        self.assertLessEqual(accesses, 194, "A-daxcatalog-4 token text accesses")

    def test_nested_empty_groups_count_as_arguments(self):
        cases = [
            ("F({})", [("F", 1)]),
            ("SUM({})", [("SUM", 1)]),
            ("F(1,{})", [("F", 2)]),
            ("F({},{})", [("F", 2)]),
            ("CALCULATE([M],{})", [("CALCULATE", 2)]),
            ("F(())", [("F", 1)]),
            ("F()", [("F", 0)]),
            ("ALL()", [("ALL", 0)]),
        ]
        for expr, expected in cases:
            with self.subTest(expr=expr):
                self.assertEqual(daxcatalog.calls(expr), expected)

    def test_generated_call_argument_counts(self):
        # Class-level sweep: every sequence of k top-level arguments drawn
        # from the atom set, for k in 0..4, counts exactly k arguments.
        from itertools import product
        atoms = ("1", "[A]", "{}", "()", "{1}", "(1+2)")
        mismatches = []
        for k in range(5):
            for args in product(atoms, repeat=k):
                expr = "F(" + ",".join(args) + ")"
                got = daxcatalog.calls(expr)
                if got != [("F", k)]:
                    mismatches.append((expr, k, got))
        self.assertEqual(mismatches[:10], [],
                         f"A-daxcatalog-1 sweep: {len(mismatches)} mismatch(es) in total")


class DaxCatalogUnknownUdfTests(unittest.TestCase):
    """A-daxcatalog-2: unavailable UDF signatures leave arity unchecked."""

    def _findings(self, name, expression, docs):
        node = SimpleNamespace(file="missing.tmdl")
        measure = SimpleNamespace(name="M", expression=expression)
        table = SimpleNamespace(name="T", measures={"M": measure}, columns={})
        model = SimpleNamespace(functions={name: node}, docs=docs, tables={"T": table})
        return daxcatalog.findings(model)

    def _docs(self, text, kind="dax"):
        region = SimpleNamespace(kind=kind, start=0, end=len(text))
        return {"missing.tmdl": SimpleNamespace(text=text, regions_for=lambda node: [region])}

    def test_missing_document(self):
        self.assertEqual(self._findings("MyFunc", "MyFunc(1, 2)", {}), [])

    def test_missing_dax_region(self):
        docs = self._docs("MyFunc() => 1", kind="other")
        self.assertEqual(self._findings("MyFunc", "MyFunc(1, 2)", docs), [])

    def test_missing_parameter_list(self):
        docs = self._docs("MyFunc => 1")
        self.assertEqual(self._findings("MyFunc", "MyFunc(1, 2)", docs), [])

    def test_unavailable_udf_shadows_catalog(self):
        self.assertEqual(self._findings("SUM", "SUM(1, 2)", {}), [])

    def test_known_zero_parameter_list(self):
        docs = self._docs("Zero() => 1")
        findings = self._findings("Zero", "Zero(1)", docs)
        self.assertEqual([finding["code"] for finding in findings], ["DAX_ARITY"])

    def test_known_two_parameter_list(self):
        docs = self._docs("Pair(x, y) => x")
        findings = self._findings("Pair", "Pair(1)", docs)
        self.assertEqual([finding["code"] for finding in findings], ["DAX_ARITY"])
        self.assertEqual(self._findings("Pair", "Pair(1, 2)", docs), [])


class DaxCatalogMeasureLabelTests(unittest.TestCase):
    """A-daxcatalog-3: measure findings use table-qualified labels."""

    def _objects(self, **expressions):
        tables = {}
        for name, expression in expressions.items():
            measure = SimpleNamespace(name="Total", expression=expression)
            tables[name] = SimpleNamespace(name=name, measures={"Total": measure}, columns={})
        model = SimpleNamespace(functions={}, docs={}, tables=tables)
        return [finding["object"] for finding in daxcatalog.findings(model)]

    def test_same_measure_name_in_different_tables(self):
        self.assertEqual(self._objects(Sales="RELATED()", Returns="RELATED()"),
                         ["'Sales'[Total]", "'Returns'[Total]"])

    def test_same_wrong_arity_in_one_measure_is_deduplicated(self):
        self.assertEqual(self._objects(Sales="RELATED()+RELATED()"), ["'Sales'[Total]"])

    def test_different_wrong_arities_in_one_measure_are_distinct(self):
        self.assertEqual(self._objects(Sales="RELATED() + RELATED(1,2)"),
                         ["'Sales'[Total]", "'Sales'[Total]"])


class PerfVerdictTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(perf.verdict(100, 100, 0), "SAME")
        self.assertEqual(perf.verdict(100, 130, 40), "NOISY")
        self.assertEqual(perf.verdict(100, 130, 10), "SLOWER")
        self.assertEqual(perf.verdict(100, 70, 10), "FASTER")
        self.assertEqual(perf.verdict(0, 100, 10), "NOISY")


class MirrorTransactionTests(unittest.TestCase):
    def test_restores_prior_bytes_when_fn_raises(self):
        tmp = tempfile.TemporaryDirectory(prefix="pbztxn-")
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "pbz-workspace", "Txn.SemanticModel")
        os.makedirs(os.path.join(root, "sub"))
        kept = os.path.join(root, "sub", "kept.txt")
        prior = b"prior-bytes\n"
        with open(kept, "wb") as handle:
            handle.write(prior)
        created = os.path.join(root, "created.txt")

        from pbz.common import Workspace, Project
        ws = Workspace(tmp.name)
        ws.private = os.path.join(tmp.name, "private")
        project = Project(ws, "Txn")

        def fn():
            from pbz.common import commit_bytes
            commit_bytes([("write_bytes", kept, b"changed\n"), ("write_bytes", created, b"new\n")], root=root)
            raise RuntimeError("edit failed")

        with self.assertRaises(RuntimeError):
            mirror_txn.transaction(root, fn, ws=ws, project=project)
        with open(kept, "rb") as handle:
            self.assertEqual(handle.read(), prior)
        self.assertFalse(os.path.lexists(created))


    def _transaction_fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix="pbztxn-")
        self.addCleanup(tmp.cleanup)
        ws = common.Workspace(tmp.name)
        ws.private = os.path.join(tmp.name, "private")
        project = common.Project(ws, "Txn")
        root = project.mirror_model
        os.makedirs(root)
        return ws, project, root

    def test_commit_happy_path_keeps_bytes(self):
        ws, project, root = self._transaction_fixture()
        path = os.path.join(root, "kept.txt")

        def fn():
            common.commit_bytes([("write_bytes", path, b"changed\n")], root=root)
            return 7

        self.assertEqual(mirror_txn.transaction(root, fn, ws=ws, project=project), 7)
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), b"changed\n")
        self.assertFalse(mirror.pending_recovery(ws, project))

    def test_deleted_file_restored_on_rollback(self):
        ws, project, root = self._transaction_fixture()
        path = os.path.join(root, "deleted.txt")
        prior = b"prior\x00\r\n"
        with open(path, "wb") as handle:
            handle.write(prior)

        def fn():
            common.commit_bytes([("delete", path)], root=root)
            raise RuntimeError("edit failed")

        with self.assertRaisesRegex(RuntimeError, "edit failed"):
            mirror_txn.transaction(root, fn, ws=ws, project=project)
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), prior)

    def test_created_subdirectory_removed_on_rollback(self):
        ws, project, root = self._transaction_fixture()
        subdir = os.path.join(root, "newdir")
        path = os.path.join(subdir, "file.txt")

        def fn():
            common.commit_bytes([("write_bytes", path, b"new")], root=root)
            raise RuntimeError("edit failed")

        with self.assertRaisesRegex(RuntimeError, "edit failed"):
            mirror_txn.transaction(root, fn, ws=ws, project=project)
        self.assertFalse(os.path.lexists(path))
        self.assertFalse(os.path.lexists(subdir))


class PaVisualsTypeTests(unittest.TestCase):
    def _mirror_project(self, cases):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = os.path.join(tmp.name, "report")
        for dirname, content in cases:
            visual_dir = os.path.join(report, "pages", "page1", dirname)
            os.makedirs(visual_dir)
            with open(os.path.join(visual_dir, "visual.json"), "w", encoding="utf-8") as handle:
                handle.write(content)

        class ProjectStub:
            mirror_report = report

        return ProjectStub()

    def test_non_dict_visual_metadata_is_skipped(self):
        for content in ("[1, 2]", '"text"', "42", "null", "true"):
            with self.subTest(content=content):
                project = self._mirror_project([("bad", content)])
                self.assertEqual(pa._visuals(project), {})

    def test_dict_visual_metadata_still_mapped_and_invalid_skipped(self):
        cases = [
            ("good", '{"name": "vgood"}'),
            ("noname", "{}"),
            ("broken", "{not json"),
        ]
        project = self._mirror_project(cases)
        self.assertEqual(pa._visuals(project), {"vgood": "page1"})

    def test_non_dict_metadata_does_not_block_valid_visual(self):
        cases = [
            ("good", '{"name": "vgood"}'),
            ("arr", "[1, 2]"),
            ("nullcase", "null"),
        ]
        project = self._mirror_project(cases)
        self.assertEqual(pa._visuals(project), {"vgood": "page1"})


class PaReplayAuthorizationTests(unittest.TestCase):
    REPLAY_DETAIL = "replay is the reviewer's: run it yourself in a terminal"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = tmp.name
        report = os.path.join(self.directory, "report")
        os.mkdir(report)

        class ProjectStub:
            mirror_report = report

        self.project = ProjectStub()
        self.missing_path = os.path.join(self.directory, "missing.json")

    def _events_file(self, content_dict):
        path = os.path.join(self.directory, "events.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(content_dict, handle)
        return path

    def _assert_human_only(self, path):
        with self.assertRaises(PbzError) as caught:
            pa.load(None, self.project, path, replay=True, human=False)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        self.assertEqual(caught.exception.detail, self.REPLAY_DETAIL)

    def test_nonhuman_replay_refused_before_open_or_visuals(self):
        with (
            patch("builtins.open", side_effect=AssertionError("open must not be called")),
            patch.object(pa, "_visuals", side_effect=AssertionError("visuals must not be called")),
        ):
            self._assert_human_only("unused-path.json")

    def test_nonhuman_replay_missing_file_is_human_only(self):
        self._assert_human_only(self.missing_path)

    def test_nonhuman_replay_valid_file_is_human_only(self):
        self._assert_human_only(self._events_file({"events": []}))

    def test_human_replay_missing_file_is_bad_request(self):
        with self.assertRaises(PbzError) as caught:
            pa.load(None, self.project, self.missing_path, replay=True, human=True)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")

    def test_human_replay_no_query(self):
        path = self._events_file({"events": [{"visualId": "v1", "metrics": {}}]})
        out = pa.load(None, self.project, path, replay=True, human=True)
        self.assertEqual(out["replay"], "NO_QUERY")
        self.assertEqual(out["total"], 1)

    def test_no_replay_valid_file_loads(self):
        path = self._events_file({"events": [{"visualId": "v1", "metrics": {}}]})
        out = pa.load(None, self.project, path, replay=False, human=False)
        self.assertEqual(out["verb"], "perf")
        self.assertEqual(out["total"], 1)
        self.assertNotIn("replay", out)


class PaLoadHandleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = os.path.join(tmp.name, "report")
        os.mkdir(report)

        class ProjectStub:
            mirror_report = report

        self.project = ProjectStub()
        self.path = os.path.join(tmp.name, "events.json")
        self.opened = []

    def _fake_open(self, content):
        class TrackingHandle:
            closed = False

            def read(self):
                return content

            def close(self):
                self.closed = True

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                self.close()
                return False

        handle = TrackingHandle()

        def fake(path, *, encoding=None):
            self.opened.append(path)
            self.assertEqual(encoding, "utf-8")
            return handle

        return fake, handle

    def test_load_closes_handle_for_valid_json(self):
        content = json.dumps({"events": [{"visualId": "v1", "metrics": {}}]})
        fake, handle = self._fake_open(content)
        with patch("builtins.open", fake):
            out = pa.load(None, self.project, self.path)
        self.assertEqual(out["verb"], "perf")
        self.assertEqual(out["total"], 1)
        self.assertEqual(self.opened, [self.path])
        self.assertIs(handle.closed, True)

    def test_load_closes_handle_for_invalid_json(self):
        fake, handle = self._fake_open("{not json")
        with patch("builtins.open", fake):
            with self.assertRaises(PbzError) as caught:
                pa.load(None, self.project, self.path)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(self.opened, [self.path])
        self.assertIs(handle.closed, True)


class T310T4312WitnessTests(unittest.TestCase):
    def test_class_setup_builds_template(self):
        import ast
        import inspect

        source = inspect.getsource(PlanPureTests)
        test_class = ast.parse(source).body[0]
        methods = {node.name for node in test_class.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("setUpClass", methods)
        self.assertIn("_template", source)


if __name__ == "__main__":
    unittest.main()
