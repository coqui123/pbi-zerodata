"""Offline checks for token-safe DAX formatting.

Run: python tests/test_daxfmt.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, daxfmt, lexers, tmdl  # noqa: E402

SMALL = "SUM ( Sales[Amount] )"
TOKENS = 'CALCULATE(SUM(Sales[Amount]), Sales[Region] = "North", Sales[Qty] > «num#2», Sales[Code] = «lit#1»)'
COMMENTED = "SUM(Sales[Amount]) // keep this comment"
COUNTISH = "COUNT(Sales[Amount]) + COUNTROWS(Sales)"


def _sig(expr: str):
    out = []
    for tok in lexers.significant(lexers.lex_dax(expr)):
        text = tok.text.upper() if tok.kind == "ident" else tok.text
        out.append((tok.kind, text))
    return out


class DaxFmtTests(unittest.TestCase):
    def test_a_core_8_dax_operator_sorts(self):
        expr = "+".join(["1"] * 51)
        expected = [lexers.Tok("num" if i % 2 == 0 else "op", i, i + 1, char)
                    for i, char in enumerate(expr)]
        with patch.object(lexers, "sorted", create=True, wraps=sorted) as sort_ops:
            self.assertEqual(lexers.lex_dax(expr), expected)
        self.assertEqual(sort_ops.call_count, 0, "A-core-8 DAX operator sorts")

    def test_a_core_8_m_suffix_slice_lengths(self):
        requested = 0

        class CountingSource(str):
            def __getitem__(self, key):
                nonlocal requested
                if isinstance(key, slice) and key.stop is None:
                    requested += len(range(*key.indices(len(self))))
                return super().__getitem__(key)

        x, y = "x" * 1000, "y" * 1000
        src = CountingSource(f"[A] {x} [B] {y}")
        self.assertEqual(lexers.lex_m(src, base=30), [
            lexers.Tok(kind, start + 30, end + 30, raw, value)
            for kind, start, end, raw, value in [
                ("bracket", 0, 3, "[A]", "A"), ("ws", 3, 4, " ", ""),
                ("ident", 4, 1004, x, x), ("ws", 1004, 1005, " ", ""),
                ("bracket", 1005, 1008, "[B]", "B"), ("ws", 1008, 1009, " ", ""),
                ("ident", 1009, 2009, y, y),
            ]
        ])
        edges = '[a = 1] [#"Name"]'
        self.assertEqual(lexers.lex_m(edges, base=30), [
            lexers.Tok(kind, 30 + start, 30 + start + len(raw), raw, value)
            for kind, start, raw, value in [
                ("op", 0, "[", ""), ("ident", 1, "a", "a"), ("ws", 2, " ", ""),
                ("op", 3, "=", ""), ("ws", 4, " ", ""), ("num", 5, "1", ""),
                ("op", 6, "]", ""), ("ws", 7, " ", ""), ("op", 8, "[", ""),
                ("qident", 9, '#"Name"', "Name"), ("op", 16, "]", ""),
            ]
        ])
        self.assertEqual(requested, 0, "A-core-8 requested open-ended slice lengths")

    def test_small_measure_is_idempotent(self):
        once = daxfmt.format_dax(SMALL)
        self.assertIsNotNone(once)
        self.assertEqual(daxfmt.format_dax(once), once)
        self.assertIn("Sales[Amount]", once)

    def test_preserves_tokens_and_string_literals(self):
        once = daxfmt.format_dax(TOKENS)
        self.assertIsNotNone(once)
        self.assertIn("«lit#1»", once)
        self.assertIn("«num#2»", once)
        self.assertIn('"North"', once)
        self.assertEqual(daxfmt.format_dax(once), once)
        self.assertEqual(_sig(TOKENS), _sig(once))

    def test_preserves_comments(self):
        self.assertIsNone(daxfmt.format_dax(COMMENTED))
        self.assertIsNone(daxfmt.format_dax("SUM(Sales[Amount])\n/* block */"))

    def test_does_not_invent_counta_or_change_references(self):
        once = daxfmt.format_dax(COUNTISH)
        self.assertIsNotNone(once)
        self.assertNotIn("COUNTA", once)
        self.assertRegex(once, r"\bCOUNT\b")
        self.assertIn("COUNTROWS", once)
        self.assertIn("Sales[Amount]", once)
        self.assertEqual(_sig(COUNTISH), _sig(once))

    def test_adjacent_groups_do_not_raise(self):
        # A-daxfmt-1: an operand that is a parenthesized group directly followed by
        # another group crashed the spacing pass (TypeError on the _Group node).
        # The formatter must emit a token-preserving spacing instead.
        self.assertEqual(daxfmt.format_dax("(1)(2)"), "(1) (2)")
        self.assertEqual(daxfmt.format_dax("SUM((1)(2))"), "SUM((1) (2))")

    def test_grouping_forms_never_raise_and_preserve_tokens(self):
        # Class-level (parsing and format exactness): a deterministic enumerated
        # corpus of nested and adjacent groupings. Formatting must never raise on
        # a lexable expression, and every non-None output must re-lex to the
        # identical significant-token stream.
        atoms = ["1", "X", "T[C]", "'T T'[C]", '"s"']
        exprs = set()
        for a in atoms:
            exprs.add(f"({a})")
            exprs.add(f"({a})({a})")
            exprs.add(f"(({a}))")
            exprs.add(f"SUM(({a}))")
        for a, b in zip(atoms, atoms[1:] + atoms[:1]):
            exprs.add(f"({a})({b})")
            exprs.add(f"({a} + {b})({b})")
            exprs.add(f"SUM(({a})({b}))")
            exprs.add(f"({a}) ( {b} )")
        # Brace groups, unary signs, and mixed operators around adjacent groups.
        exprs.update({
            "{1, 2}(1)", "({1, 2})({3})", "SUM({1,2})", "({1})", "(1)={2}", "({1, 2})",
            "({1,2},{3,4})", "-(1)(2)", "+(1)(2)", "-(1)", "-(1)(2)+(3)(4)",
            "(1)*(2)", "(1)-(2)", "(1)=(2)", "(1)/(2)", "(1)(2)*(3)", "((1)+(2))((3))",
            "ROW(\"a\", (1)(2))", "(1)&&(2)", "(1)||(2)", "(1)<=(2)", "((1))((2))",
            "NOT((1)(2))", "(1) & (2)", "(1)^(2)",
        })
        for src in sorted(exprs):
            with self.subTest(src=src):
                out = daxfmt.format_dax(src)
                if out is not None:
                    self.assertEqual(_sig(src), _sig(out))

    def test_run_formats_a_measure_and_leaves_comments(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        with open(os.path.join(root, "Fmt.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        project = common.Project(ws, "Fmt")
        path = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        original = (
            "table Sales\n\n"
            "\tmeasure Total = SUM ( Sales[Amount] )\n\n"
            "\tmeasure Noted = SUM(Sales[Amount]) // keep this comment\n"
            "\t\tformatString: #,0\n\n"
            "\tmeasure Blocked = SUM(Sales[Qty]) /* keep block */\n\n"
            "\tmeasure Refs = COUNT ( Sales[Amount] ) + COUNTROWS ( Sales )\n\n"
            "\tmeasure Tok = CALCULATE ( SUM ( Sales[Amount] ) , Sales[Region] = \"North\" , "
            "Sales[Code] = «lit#1» )\n"
        )
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(original)
        definition = os.path.join(project.mirror_model, "definition")

        def snapshot():
            model = tmdl.load_model(definition)
            measures = model.tables["Sales"].measures
            doc = model.docs["tables/Sales.tmdl"]
            # A swap of Total and Refs preserves every file-wide substring.
            tokens = {name: _sig(m.expression) for name, m in measures.items()}
            blocks = {}
            for name in ("Noted", "Blocked"):
                start, end = tmdl.block_span(doc, measures[name].node)
                blocks[name] = doc.text[start:end]
            return tokens, blocks

        tokens, blocks = snapshot()
        self.assertEqual(set(tokens), {"Total", "Noted", "Blocked", "Refs", "Tok"})
        first = daxfmt.run(ws, project, apply=True)
        formatted, preserved = snapshot()
        self.assertEqual(set(formatted), set(tokens))
        for name in tokens:
            self.assertEqual(formatted[name], tokens[name], name)
        for name in blocks:
            self.assertEqual(preserved[name], blocks[name], name)
            self.assertIn({"object": f"Sales[{name}]", "reason": "comments or unparsed syntax"},
                          first["skipped"])
        self.assertEqual(first["verb"], "format")
        self.assertGreaterEqual(first["formatted"], 1)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("// keep this comment", text)
        self.assertIn("«lit#1»", text)
        self.assertIn('"North"', text)
        self.assertNotIn("COUNTA", text)
        self.assertRegex(text, r"\bCOUNT\b")
        self.assertIn("Sales[Amount]", text)
        again = daxfmt.run(ws, project, apply=True)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), text)
        self.assertEqual(again["formatted"], 0)


class DaxFmtStaleTextTests(unittest.TestCase):
    """An edit that lands after the model was loaded is never overwritten by the format write."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = common.Workspace(tmp.name)
        with open(os.path.join(tmp.name, "Fmt.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        self.project = common.Project(self.ws, "Fmt")
        self.tables = os.path.join(self.project.mirror_model, "definition", "tables")
        os.makedirs(self.tables)

    def _table(self, name: str, text: str) -> str:
        path = os.path.join(self.tables, name + ".tmdl")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def _read(self, path: str) -> bytes:
        with open(path, "rb") as handle:
            return handle.read()

    def test_a_daxfmt_2_declaration_offsets_visit_linear_number_of_lines(self):
        visits = []

        class CountingLines(list):
            def __iter__(self):
                for line in super().__iter__():
                    visits.append(None)
                    yield line

            def __getitem__(self, index):
                value = super().__getitem__(index)
                return CountingLines(value) if isinstance(index, slice) else value

        class CountingText(str):
            def splitlines(self, keepends=False):
                return CountingLines(super().splitlines(keepends))

        prefix = "table Sales\r\n" + "\r\n" * 1874
        rows = [
            ("\tmeasure M{0} = sum ( Sales[Amount] )\r\n",
             "\tmeasure M{0} = SUM(Sales[Amount])\r\n"),
            ("\tmeasure M{0} =\r\n\t\t\tSUM(Sales[Amount])\r\n",
             "\tmeasure M{0} = SUM(Sales[Amount])\r\n"),
            ("\tmeasure M{0} = 1\r\n", "\tmeasure M{0} = 1\r\n"),
            ("\tmeasure M{0} = VAR N=1 RETURN N\r\n",
             "\tmeasure M{0} =\r\n\t\t\tVAR N = 1\r\n\t\t\tRETURN N\r\n"),
        ]
        source = prefix + "".join(rows[i % len(rows)][0].format(i) for i in range(100))
        expected = prefix + "".join(rows[i % len(rows)][1].format(i) for i in range(100))
        self.assertEqual(len(source.splitlines()), 2000)
        path = self._table("Sales", source)
        mdef = os.path.dirname(self.tables)
        model = tmdl.load_model(mdef, root=os.path.dirname(self.project.mirror_model))
        doc = model.docs["tables/Sales.tmdl"]
        self.assertEqual(len(doc.regions), 100)
        doc.text = CountingText(doc.text)
        with patch.object(tmdl, "load_model", return_value=model):
            result = daxfmt.run(self.ws, self.project, apply=True)
        self.assertEqual(self._read(path), expected.encode("utf-8"))
        self.assertEqual(result, {
            "verb": "format", "mode": "apply", "formatted": 75, "unchanged": 25,
            "objects": [f"Sales[M{i}]" for i in range(100) if i % len(rows) != 2],
            "skipped": [], "next": "pbz diff, then pbz push",
        })
        self.assertLessEqual(len(visits), 4000)

    def test_edit_after_load_refuses_and_keeps_the_edit(self):
        path = self._table("Sales", "table Sales\n\n\tmeasure Total = SUM ( Sales[Amount] )\n\n"
                                    "\tmeasure Noted = SUM(Sales[Amount]) // keep this comment\n")
        real = tmdl.load_model
        calls = []
        edited = []

        def load_then_edit(*args, **kwargs):
            model = real(*args, **kwargs)
            calls.append(args)
            if len(calls) == 1:
                data = self._read(path).replace(b"// keep this comment", b"// edited after load")
                with open(path, "wb") as handle:
                    handle.write(data)
                edited.append(self._read(path))
            return model

        with patch("pbz.tmdl.load_model", load_then_edit):
            with self.assertRaises(common.PbzError) as caught:
                daxfmt.run(self.ws, self.project, apply=True)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(len(calls), 1)
        self.assertIn(b"// edited after load", edited[0])
        self.assertEqual(self._read(path), edited[0])

    def test_external_edit_at_commit_refuses_whole_format(self):
        for index in (0, -1):  # the first and the last planned file must both be bound
            with self.subTest(mutated=index):
                sales = self._table("Sales", "table Sales\n\n\tmeasure Total = SUM ( Sales[Amount] )\n")
                metrics = self._table("Metrics", "table Metrics\n\n\tmeasure Rows = COUNTROWS ( Sales )\n")
                before = {path: self._read(path) for path in (sales, metrics)}
                real = daxfmt.commit_bytes
                planned = []

                def edit_then_commit(ops, *args, **kwargs):
                    planned.append(sorted(op[1] for op in ops))
                    with open(ops[index][1], "ab") as handle:
                        handle.write(b"// external save\n")
                    before[ops[index][1]] = self._read(ops[index][1])
                    return real(ops, *args, **kwargs)

                with patch("pbz.daxfmt.commit_bytes", edit_then_commit):
                    with self.assertRaises(common.PbzError) as caught:
                        daxfmt.run(self.ws, self.project, apply=True)
                self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
                self.assertEqual(planned, [sorted([sales, metrics])])
                self.assertEqual({path: self._read(path) for path in (sales, metrics)}, before)


if __name__ == "__main__":
    unittest.main()
