"""Follow-up checks for expand, unused-var rewrite, scripts, native SQL and CI lines.

Run: python tests/test_followup_author.py
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from copy import copy
from unittest import mock
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import ciout, common, dpapi, expand, lexers, rewrite, scripts, sourceline, tmdl, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402

LEAK = "DO_NOT_LEAK_EXPR"
NATIVE_KEY = b"synthetic-native-sql-key"
TOTAL = "SUM(Sales[Amount])"
EDITS = {"Total Sales": TOTAL + " + 0", "Rows": "COUNTROWS(Sales) + 0"}


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _bytes(root: str) -> dict[str, bytes]:
    found = {}
    for dirpath, dirnames, names in os.walk(root):
        dirnames.sort()
        for name in sorted(names):
            path = os.path.join(dirpath, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, root)] = handle.read()
    return found


class FollowupAuthorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbzfollow-")
        self.addCleanup(self.tmp.cleanup)
        private = os.path.join(self.tmp.name, "private")
        env_patch = mock.patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        self.ws = common.Workspace(self.root)
        self.ws.private = private
        _write(os.path.join(self.root, "Mini.pbip"), "{}\n")
        self.project = self.ws.project()

    def _model(self, table: str, functions: str = "") -> str:
        mdef = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), table)
        if functions:
            _write(os.path.join(mdef, "functions.tmdl"), functions)
        return mdef

    def test_a_expand_4_case_insensitive_indexes_bound_walks(self):
        refs = [f"fn{i}()" for i in range(150, 200)]
        expression = " + ".join(refs)
        mdef = self._model(
            f"table Sales\n\tmeasure Total = {expression}\n",
            "".join(f"function Fn{i} = () => {i}\n" for i in range(200)),
        )
        model = tmdl.load_model(mdef, root=os.path.dirname(self.project.mirror_model))
        class CountingDict(dict):
            yields = 0

            def items(self):
                for item in super().items():
                    self.yields += 1
                    yield item

        expected = {
            "verb": "expand", "project": self.project.name, "measure": "Total",
            "measures": ["Total"], "functions": [f"Fn{i}" for i in range(150, 200)],
            "dax": "\n".join(["DEFINE", f"MEASURE 'Sales'[Total] = {expression}"]
                             + [f"FUNCTION Fn{i} = () => {i}" for i in range(150, 200)]),
        }
        # Use requested spelling at the resolver seam. The normal resolver
        # canonicalizes names before expand sees them, avoiding this fallback.
        real_resolver = expand.deps.Resolver

        def resolver(model):
            resolved = real_resolver(model)
            resolved.functions = {name: name for name in resolved.functions}
            return resolved

        self.assertEqual(len(model.functions), 200)
        for index in ("functions", "docs"):
            with self.subTest(index=index):
                candidate = copy(model)
                if index == "functions":
                    counted = CountingDict(model.functions)
                    candidate.functions = counted
                else:
                    docs = {}
                    candidate.functions = {}
                    for i, name in enumerate(model.functions):
                        path = f"Function{i}.tmdl"
                        doc = tmdl.parse(path.lower(), f"function {name} = () => {i}\n")
                        docs[path] = doc
                        candidate.functions[name] = doc.nodes[0]
                    counted = CountingDict(docs)
                    candidate.docs = counted
                with patch.object(tmdl, "load_model", return_value=candidate):
                    if index == "functions":
                        with patch.object(expand.deps, "Resolver", side_effect=resolver):
                            actual = expand.run(self.ws, self.project, "Total")
                    else:
                        actual = expand.run(self.ws, self.project, "Total")
                self.assertEqual(actual, expected)
                self.assertLessEqual(counted.yields, 250)

        with self.subTest(parity="exact first, fallback first, no alias deduplication"):
            mdef = self._model(
                "table Sales\n\tmeasure Total = collide() + ALIAS() + COLLIDE()\n",
                "function First = () => 1\nfunction Second = () => 2\n",
            )
            candidate = tmdl.load_model(mdef, root=os.path.dirname(self.project.mirror_model))
            first, second = candidate.functions["First"], candidate.functions["Second"]
            candidate.functions = {"Collide": first, "COLLIDE": second, "Alias": first}

            def colliding_resolver(model):
                resolved = real_resolver(model)
                resolved.functions = {"collide": "collide", "alias": "ALIAS"}
                return resolved

            with patch.object(tmdl, "load_model", return_value=candidate), \
                    patch.object(expand.deps, "Resolver", side_effect=colliding_resolver):
                actual = expand.run(self.ws, self.project, "Total")
                self.assertEqual(actual["functions"], ["First", "First"])
                self.assertTrue(actual["dax"].endswith("FUNCTION First = () => 1\nFUNCTION First = () => 1"))
            with patch.object(tmdl, "load_model", return_value=candidate):
                actual = expand.run(self.ws, self.project, "Total")
                self.assertEqual(actual["functions"], ["Second", "First"])

    def test_expand_walks_functions_and_keeps_dax(self):
        self._model(
            "table Sales\n"
            "\tmeasure 'Total Sales' = SUM(Sales[Amount])\n"
            "\tmeasure Leaf = 1\n"
            "\tmeasure HiddenM = [Leaf] + 0\n"
            "\tmeasure Root = sCaLe([Total Sales])\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
            "function Scale = (x : int64) => innerfn(x) + [HiddenM]\n"
            "\tlineageTag: f1\n\n"
            "function InnerFn = (y : int64) => y + [Leaf]\n"
            "\tlineageTag: f2\n",
        )
        out = expand.run(self.ws, self.project, "[Root]")
        self.assertIn("dax", out)
        self.assertIsInstance(out["dax"], str)
        self.assertIn("DEFINE", out["dax"])
        self.assertEqual(set(out["measures"]), {"Leaf", "HiddenM", "Total Sales", "Root"})
        self.assertEqual(set(out["functions"]), {"InnerFn", "Scale"})
        self.assertEqual(len(out["functions"]), 2)
        self.assertIn("FUNCTION Scale = (x : int64) => innerfn(x) + [HiddenM]", out["dax"])
        self.assertIn("FUNCTION InnerFn = (y : int64) => y + [Leaf]", out["dax"])
        self.assertIn("MEASURE 'Sales'[HiddenM]", out["dax"])
        self.assertIn("MEASURE 'Sales'[Total Sales]", out["dax"])
        self.assertNotIn("FUNCTION sCaLe =", out["dax"])
        self.assertNotIn("FUNCTION innerfn =", out["dax"])
        for line in out["dax"].splitlines():
            if line.startswith("FUNCTION"):
                self.assertFalse(line.rstrip().endswith("="), line)
                self.assertIn("=>", line)

    def test_expand_escapes_measure_identifiers(self):
        mdef = self._model("table Sales\n\tmeasure Leaf = 1\n")
        _write(
            os.path.join(mdef, "tables", "Other.tmdl"),
            "table 'O''Brien'\n\tmeasure 'A]B' = [Leaf] + 1\n",
        )
        out = expand.run(self.ws, self.project, "A]B")
        self.assertEqual(
            out["dax"],
            "DEFINE\nMEASURE 'Sales'[Leaf] = 1\nMEASURE 'O''Brien'[A]]B] = [Leaf] + 1",
        )

    def test_expand_omits_unresolved_functions_and_stops_on_cycles(self):
        self._model(
            "table Sales\n"
            "\tmeasure Leaf = 1\n"
            "\tmeasure Root = Ping(1) + MissingFn([Leaf])\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
            "function Ping = (x : int64) => Pong(x)\n\tlineageTag: f1\n\n"
            "function Pong = (x : int64) => Ping(x) + [Leaf]\n\tlineageTag: f2\n",
        )
        out = expand.run(self.ws, self.project, "[Root]")
        self.assertIn("dax", out)
        self.assertEqual(set(out["functions"]), {"Ping", "Pong"})
        self.assertEqual(out["functions"].count("Ping"), 1)
        self.assertEqual(out["functions"].count("Pong"), 1)
        self.assertIn("Leaf", out["measures"])
        self.assertIn("FUNCTION Ping = (x : int64) => Pong(x)", out["dax"])
        self.assertIn("FUNCTION Pong = (x : int64) => Ping(x) + [Leaf]", out["dax"])
        self.assertNotIn("FUNCTION MissingFn", out["dax"])
        for line in out["dax"].splitlines():
            if line.startswith("FUNCTION"):
                self.assertNotEqual(line.split("=", 1)[1].strip(), "")

    def test_expand_preserves_literal_whitespace_and_comment_newlines(self):
        """Expand must not collapse spaces inside string literals or remove newline after line comments."""
        self._model(
            "table Sales\n"
            '\tmeasure M1 = "hello  world // not a comment"\n'
            "\tmeasure M2 =\n"
            "\t\t\t/* block comment */\n"
            "\t\t\t[M1] + 1\n"
            "\tmeasure M3 =\n"
            "\t\t\t-- dash comment\n"
            "\t\t\tFn1([M2]) // trailing comment\n"
            "\tmeasure Root = [M3] + Fn2(1)\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
            "function Fn1 = (x : int64) =>\n"
            "\t\t// fn comment\n"
            '\t\tx + "two  spaces" // fn1 trailing comment\n'
            "\tlineageTag: f1\n\n"
            "function Fn2 = (y : int64) =>\n"
            "\t\ty * 2\n"
            "\tlineageTag: f2\n",
        )
        out = expand.run(self.ws, self.project, "[Root]")
        self.assertIn('"hello  world // not a comment"', out["dax"])
        self.assertRegex(out["dax"], r"/\* block comment \*/\s*\[M1\] \+ 1")
        self.assertRegex(out["dax"], r"-- dash comment\n\s*Fn1\(\[M2\]\) // trailing comment\nMEASURE 'Sales'\[Root\] = \[M3\] \+ Fn2\(1\)")
        self.assertRegex(out["dax"], r"// fn comment\n\s*x \+ \"two  spaces\" // fn1 trailing comment\nFUNCTION Fn2 = \(y : int64\) => y \* 2")
        self.assertIn('"two  spaces"', out["dax"])

    def test_expand_compact_dax_unit(self):
        """Test _compact_dax token adjacency, escaped quotes, and empty/whitespace handling."""
        self.assertEqual(expand._compact_dax("SUM(Sales[Amount])"), "SUM(Sales[Amount])")
        line_comment = chr(47) + chr(47) + " c\n1"
        self.assertEqual(expand._compact_dax(line_comment), line_comment)
        self.assertEqual(expand._compact_dax(' "hello   world" '), '"hello   world"')
        self.assertEqual(expand._compact_dax(' "a ""b"" c" '), '"a ""b"" c"')
        self.assertEqual(expand._compact_dax("   \n\t   "), "")
        self.assertEqual(expand._compact_dax("/* comment */ 123"), "/* comment */ 123")

    def test_unused_keeps_return_of_a_remaining_var(self):
        with self.subTest(shape="keep-and-drop"):
            expr = "VAR keep = [Stay]\nVAR drop = [Gone]\nRETURN keep"
            out = rewrite._unused(expr)
            self.assertIsNotNone(out)
            self.assertIn("RETURN", out.upper())
            self.assertIn("[Stay]", out)
            self.assertIn("keep", out)
            self.assertNotIn("drop", out)
            self.assertNotIn("[Gone]", out)
        with self.subTest(shape="nested-refused"):
            with self.assertRaises(PbzError) as nested:
                rewrite._unused("VAR keep =\n    VAR drop = [Gone]\n    RETURN [Stay]\nRETURN keep")
            self.assertEqual(nested.exception.code, "REFUSED")
            self.assertEqual(nested.exception.detail, "unused-var rewrite did not keep the rest of the expression")
        with self.subTest(shape="two-returns"):
            still = rewrite._unused("VAR u = 0\nVAR a = 1\nRETURN a +\nVAR b = [Stay]\nRETURN b")
            self.assertIsNotNone(still)
            self.assertIn("[Stay]", still)
            self.assertNotIn("VAR u", still)
            self.assertEqual(still.upper().count("RETURN"), 2)
        with self.subTest(shape="table"):
            table = rewrite._unused("VAR u = 0\nVAR a = {1, 2}\nRETURN a")
            self.assertIsNotNone(table)
            self.assertIn("{1, 2}", table)
            self.assertIn("RETURN", table.upper())
            self.assertNotIn("VAR u", table)
        with self.subTest(shape="followed"):
            followed = rewrite._unused("VAR z = 0\nVAR t = {1}\nRETURN VAR u = [Stay]\nRETURN u + COUNTROWS(t)")
            self.assertIsNotNone(followed)
            self.assertIn("[Stay]", followed)
            self.assertEqual(followed.upper().count("RETURN"), 2)
            self.assertNotIn("VAR z", followed)
        with self.subTest(shape="leading-refused"):
            with self.assertRaises(PbzError) as leading:
                rewrite._unused("[Stay] + [End] + VAR drop = [Gone]\nRETURN 0")
            self.assertEqual(leading.exception.code, "REFUSED")
            self.assertEqual(leading.exception.detail, "unused-var rewrite did not keep the rest of the expression")

    def test_unused_refuses_a_leading_return_left_by_a_nested_var(self):
        expr = "VAR x = 1 RETURN SUMX(T, VAR y = [a] RETURN y)"
        with self.assertRaises(PbzError) as caught:
            rewrite._unused(expr)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "unused-var rewrite did not keep the rest of the expression")
        plain = rewrite._unused("VAR x = 1\nRETURN [Stay]")
        self.assertIsNotNone(plain)
        self.assertNotIn("RETURN", plain.upper())
        self.assertIn("[Stay]", plain)
        self.assertNotIn("VAR", plain.upper())
        with self.assertRaises(PbzError) as nested_call:
            rewrite._unused("SUMX(T, VAR x = 1 RETURN [M])")
        self.assertEqual(nested_call.exception.code, "REFUSED")
        self.assertEqual(nested_call.exception.detail, "unused-var rewrite did not keep the rest of the expression")
        for expr in (
            "IF(x, VAR a = 1 RETURN a, VAR u = 1 RETURN [M])",
            "VAR a = 1 RETURN VAR u = 1 RETURN a",
            "VAR t = {1} VAR u = 2 RETURN VAR unused = 1 RETURN COUNTROWS(t) + u",
        ):
            with self.assertRaises(PbzError) as borrowed:
                rewrite._unused(expr)
            self.assertEqual(borrowed.exception.code, "REFUSED")
            self.assertEqual(borrowed.exception.detail, "unused-var rewrite did not keep the rest of the expression")

    def test_unused_refuses_when_an_outside_bracket_disappears(self):
        expr = "[Stay] + VAR drop = [Gone]\nRETURN [End]"
        spans = [(expr.index("VAR drop"), expr.index("RETURN"))]
        with self.assertRaises(PbzError) as caught:
            rewrite._require_outside_brackets(expr, spans, "[Stay] + RETURN ")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("rewrite", caught.exception.detail)
        with self.assertRaises(PbzError) as unused:
            rewrite._unused(expr)
        self.assertEqual(unused.exception.code, "REFUSED")
        self.assertEqual(unused.exception.detail, "unused-var rewrite did not keep the rest of the expression")

    def test_a_scripts_4_expression_only_bounds_node_and_region_visits(self):
        rel = "tables/Sales.tmdl"
        before = "table Sales\n" + "".join(f"\tmeasure M{i} = 1\n" for i in range(200))
        after = before.replace(" = 1\n", " = 2\n", 50)
        expected = {("Sales", f"M{i}"): "2" for i in range(50)}
        for old, new, edits in (
            (before, after, {**expected, ("Sales", "missing"): "2"}),
            (before, after, {**expected, ("Sales", "m0"): "2"}),
            (before, after, {**expected, ("Sales", "M0"): "3"}),
            (before, after.replace("M99", "Renamed"), expected),
            (before + "\tmeasure M0 = 1\n", after + "\tmeasure M0 = 2\n", expected),
        ):
            with self.subTest(parity=(len(old), len(new), list(edits.items())[-1])):
                self.assertFalse(scripts._expressions_only(rel, old, new, edits))

        yielded = []

        class CountingList(list):
            def __iter__(self):
                for item in super().__iter__():
                    yielded.append(None)
                    yield item

        docs = [tmdl.parse(rel, text) for text in (before, after)]
        for doc in docs:
            self.assertEqual((len(doc.nodes), len(doc.regions)), (201, 200))
            doc.nodes = CountingList(doc.nodes)
            doc.regions = CountingList(doc.regions)
        with patch.object(tmdl, "parse", side_effect=docs):
            self.assertTrue(scripts._expressions_only(rel, before, after, expected))
        self.assertLessEqual(len(yielded), 1253)

    def test_script_export_then_apply_is_nothing_to_change(self):
        self._model(
            "table Sales\n"
            "\tmeasure 'Total Sales' = SUM(Sales[Amount])\n"
            "\tmeasure Padded =\n"
            "\t\t\tSUM(Sales[Amount]) + [Total Sales]\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
        )
        path = os.path.join(self.root, "measures.json")
        before = _bytes(self.project.mirror_model)
        exported = scripts.export(self.ws, self.project, path)
        self.assertEqual(exported["action"], "export")
        applied = scripts.apply(self.ws, self.project, path)
        self.assertEqual(applied["result"], "NOTHING_TO_CHANGE")
        self.assertEqual(applied["measures"], [])
        self.assertEqual(_bytes(self.project.mirror_model), before)
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        padded = next(item for item in doc["measures"] if item["name"] == "Padded")
        self.assertFalse(padded["expression"].startswith("\t"))
        self.assertIn("SUM(Sales[Amount])", padded["expression"])

    def test_script_duplicate_measure_is_refused(self):
        self._model(
            "table Sales\n"
            "\tmeasure 'Total Sales' = SUM(Sales[Amount])\n"
            "\tmeasure Padded =\n"
            "\t\t\tSUM(Sales[Amount]) + [Total Sales]\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
        )
        path = os.path.join(self.root, "measures.json")
        before = _bytes(self.project.mirror_model)
        scripts.export(self.ws, self.project, path)
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        padded = next(item for item in doc["measures"] if item["name"] == "Padded")
        doc["measures"].append(dict(padded))
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertIn("duplicate", caught.exception.detail)
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_changed_apply_round_trip(self):
        self._model(
            "table Sales\n"
            "\tmeasure 'Total Sales' = SUM(Sales[Amount])\n"
            "\tmeasure Padded =\n"
            "\t\t\tSUM(Sales[Amount]) + [Total Sales]\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
        )
        path = os.path.join(self.root, "measures.json")
        before = _bytes(self.project.mirror_model)
        scripts.export(self.ws, self.project, path)
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        padded = next(item for item in doc["measures"] if item["name"] == "Padded")
        padded_expression = padded["expression"]
        changed = next(item for item in doc["measures"] if item["name"] == "Total Sales")
        changed["expression"] = "SUM(Sales[Amount]) + 0"
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        updated = scripts.apply(self.ws, self.project, path)
        self.assertEqual(updated["result"], "CHANGED")
        self.assertEqual(updated["measures"], ["Total Sales"])
        # A CHANGED report alone proves nothing: only the Sales table file may
        # differ in the mirror, and re-export must read back the exact edited
        # expression with Padded unchanged (a report-only apply fails here).
        after = _bytes(self.project.mirror_model)
        changed_files = {name for name in set(before) | set(after)
                         if before.get(name) != after.get(name)}
        self.assertEqual(changed_files,
                         {os.path.join("definition", "tables", "Sales.tmdl")})
        again = scripts.export(self.ws, self.project, path)
        self.assertGreater(again["measures"], 0)
        with open(path, encoding="utf-8") as handle:
            exported_doc = json.load(handle)
        by_name = {item["name"]: item["expression"] for item in exported_doc["measures"]}
        self.assertEqual(by_name["Total Sales"], "SUM(Sales[Amount]) + 0")
        self.assertEqual(by_name["Padded"], padded_expression)
        quiet = scripts.apply(self.ws, self.project, path)
        self.assertEqual(quiet["result"], "NOTHING_TO_CHANGE")

    def _script_model(self) -> str:
        self._model(
            "table Sales\n"
            "\tmeasure 'Total Sales' = SUM(Sales[Amount])\n"
            "\tmeasure Padded =\n"
            "\t\t\tSUM(Sales[Amount]) + [Total Sales]\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
        )
        path = os.path.join(self.root, "measures.json")
        scripts.export(self.ws, self.project, path)
        return path

    def test_script_apply_outside_workspace_refused(self):
        path = self._script_model()
        outside = os.path.join(self.tmp.name, "outside.json")
        with open(path, "rb") as source, open(outside, "wb") as target:
            target.write(source.read())
        before = _bytes(self.project.mirror_model)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, outside)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_apply_missing_outside_workspace_refused(self):
        self._script_model()
        outside = os.path.join(self.tmp.name, "missing-outside.json")
        before = _bytes(self.project.mirror_model)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, outside)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_apply_oversize_refused(self):
        self._script_model()
        path = os.path.join(self.root, "big.json")
        with open(path, "wb") as handle:
            handle.truncate(getattr(scripts, "MAX_SCRIPT_BYTES", 10 * 1024 * 1024) + 1)
        before = _bytes(self.project.mirror_model)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "SIZE_CAP")
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_apply_symlink_refused(self):
        path = self._script_model()
        link = os.path.join(self.root, "link.json")
        try:
            os.symlink(path, link)
        except OSError as exc:
            self.skipTest(f"symlink unavailable: {exc}")
        before = _bytes(self.project.mirror_model)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, link)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_apply_missing_file_pin(self):
        """Compatibility pin that passes on the base implementation."""
        self._script_model()
        path = os.path.join(self.root, "missing.json")
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")

    def test_script_read_error_contract(self):
        path = self._script_model()
        cases = [
            (PbzError("UNSAFE_PATH", "refusing to write through a link"),
             "UNSAFE_PATH", "refusing to write through a link"),
            (OSError("synthetic read failure"), "BAD_REQUEST", "script file could not be read"),
        ]
        before = _bytes(self.project.mirror_model)
        for error, code, detail in cases:
            with self.subTest(code=code):
                with patch.object(scripts, "read_checked", create=True, side_effect=error):
                    with self.assertRaises(PbzError) as caught:
                        scripts.apply(self.ws, self.project, path)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(caught.exception.detail, detail)
                self.assertEqual(_bytes(self.project.mirror_model), before)

    def _two_tables(self) -> dict[str, str]:
        mdef = self._model(
            "table Sales\n"
            f"\tmeasure 'Total Sales' = {TOTAL}\n"
            "\t\tformatString: #,0\n"
            "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n",
        )
        _write(os.path.join(mdef, "tables", "Metrics.tmdl"),
               "table Metrics\n"
               "\tmeasure Rows = COUNTROWS(Sales)\n"
               "\tpartition Metrics = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        return {table: os.path.join(mdef, "tables", table + ".tmdl") for table in ("Sales", "Metrics")}

    def _script(self, doc: dict) -> str:
        path = os.path.join(self.root, "measures.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        return path

    def _exported(self, edits: dict[str, str]) -> tuple[str, dict]:
        path = os.path.join(self.root, "measures.json")
        scripts.export(self.ws, self.project, path)
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        for item in doc["measures"]:
            if item["name"] in edits:
                item["expression"] = edits[item["name"]]
        return self._script(doc), doc

    def test_script_edit_after_load_on_first_file_refuses_both_files(self):
        tables = self._two_tables()
        path, doc = self._exported(EDITS)
        # apply() processes files in the order of their first changed measure in the script
        first = tables[next(item["table"] for item in doc["measures"] if item["name"] in EDITS)]
        real = tmdl.load_model
        calls = []
        after = {}

        def load_then_edit(*args, **kwargs):
            model = real(*args, **kwargs)
            calls.append(args)
            if len(calls) == 1:
                with open(first, "ab") as handle:
                    handle.write(b"\tmeasure 'Edited Elsewhere' = 1\n")
                after.update(_bytes(self.project.mirror_model))
            return model

        with patch("pbz.tmdl.load_model", load_then_edit):
            with self.assertRaises(PbzError) as caught:
                scripts.apply(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(len(calls), 1)
        self.assertEqual(_bytes(self.project.mirror_model), after)

    def test_script_external_edit_at_commit_refuses_whole_apply(self):
        for index in (0, -1):  # the first and the last planned file must both be bound
            with self.subTest(mutated=index):
                tables = self._two_tables()
                path, _doc = self._exported(EDITS)
                before = _bytes(self.project.mirror_model)
                real = scripts.commit_bytes
                planned = []

                def edit_then_commit(ops, *args, **kwargs):
                    planned.append({op[1] for op in ops})
                    with open(ops[index][1], "ab") as handle:
                        handle.write(b"// external save\n")
                    before.update(_bytes(self.project.mirror_model))
                    return real(ops, *args, **kwargs)

                with patch("pbz.scripts.commit_bytes", edit_then_commit):
                    with self.assertRaises(PbzError) as caught:
                        scripts.apply(self.ws, self.project, path)
                self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
                self.assertEqual(planned, [set(tables.values())])
                self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_stale_script_is_refused(self):
        for edited in (False, True):
            with self.subTest(edited=edited):
                tables = self._two_tables()
                path, _doc = self._exported({"Total Sales": EDITS["Total Sales"]} if edited else {})
                with open(tables["Sales"], "rb") as handle:
                    newer = handle.read().replace(TOTAL.encode(), (TOTAL + " * 2").encode(), 1)
                with open(tables["Sales"], "wb") as handle:
                    handle.write(newer)
                before = _bytes(self.project.mirror_model)
                with self.assertRaises(PbzError) as caught:
                    scripts.apply(self.ws, self.project, path)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIn("stale", caught.exception.detail)
                self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_script_base_absent_or_matching_applies(self):
        item = {"table": "Sales", "name": "Total Sales", "expression": EDITS["Total Sales"]}
        digest = hashlib.sha256(TOTAL.encode("utf-8")).hexdigest()
        for extra in ({}, {"base": digest}):
            with self.subTest(base=extra.get("base")):
                tables = self._two_tables()
                path = self._script({"version": 1, "measures": [{**item, **extra}]})
                applied = scripts.apply(self.ws, self.project, path)
                self.assertEqual(applied["result"], "CHANGED")
                self.assertEqual(applied["measures"], ["Total Sales"])
                with open(tables["Sales"], encoding="utf-8") as handle:
                    self.assertIn(f"measure 'Total Sales' = {EDITS['Total Sales']}\n", handle.read())

    def test_malformed_script_base_is_bad_request(self):
        item = {"table": "Sales", "name": "Total Sales", "expression": EDITS["Total Sales"]}
        for bad in (None, 123, "z" * 64):
            with self.subTest(base=bad):
                self._two_tables()
                path = self._script({"version": 1, "measures": [{**item, "base": bad}]})
                before = _bytes(self.project.mirror_model)
                with self.assertRaises(PbzError) as caught:
                    scripts.apply(self.ws, self.project, path)
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertIn("malformed", caught.exception.detail)
                self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_applied_script_reapplies_as_nothing_to_change(self):
        self._two_tables()
        path, _doc = self._exported({"Total Sales": EDITS["Total Sales"]})
        self.assertEqual(scripts.apply(self.ws, self.project, path)["result"], "CHANGED")
        before = _bytes(self.project.mirror_model)
        self.assertEqual(scripts.apply(self.ws, self.project, path)["result"], "NOTHING_TO_CHANGE")
        self.assertEqual(_bytes(self.project.mirror_model), before)

    def test_applied_script_is_single_use_for_that_measure(self):
        self._two_tables()
        path, _doc = self._exported({"Total Sales": EDITS["Total Sales"]})
        with open(path, "rb") as handle:
            script = handle.read()
        self.assertEqual(scripts.apply(self.ws, self.project, path)["result"], "CHANGED")
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), script)
        before = _bytes(self.project.mirror_model)
        doc = json.loads(script)
        next(item for item in doc["measures"] if item["name"] == "Total Sales")["expression"] = TOTAL + " + 1"
        self._script(doc)
        with self.assertRaises(PbzError) as caught:
            scripts.apply(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("stale", caught.exception.detail)
        self.assertEqual(_bytes(self.project.mirror_model), before)
        path, _doc = self._exported({"Total Sales": TOTAL + " + 1"})
        self.assertEqual(scripts.apply(self.ws, self.project, path)["result"], "CHANGED")

    def test_select_list_exact_or_empty(self):
        cases = [
            ("a + b", []),
            ("COALESCE(a,b) AS c", ["c"]),
            ("a + b AS c", ["c"]),
            ("1+1 AS x", ["x"]),
            ("1 AS x", []),
            ("Alpha, *", []),
            ("[My Col], [Other]", ["My Col", "Other"]),
            ("t.[First, Last] AS [Full Name]", ["Full Name"]),
            ("Alpha, Beta", ["Alpha", "Beta"]),
            ("DISTINCT Alpha", ["Alpha"]),
            ("TOP 10 Alpha", ["Alpha"]),
            ("TOP (10) PERCENT Alpha", ["Alpha"]),
            ("t.Alpha, Beta AS B", ["Alpha", "B"]),
            ("t.Alpha A", ["A"]),
            ("COUNT(*) AS n", ["n"]),
            ("Alpha, COALESCE(a,b AS c", []),
            ("Alpha, [Broken", []),
            ("'a,b' AS label", []),
            ("'a) b' AS label", []),
            ("'it''s, fine' AS label", []),
            ("'a AS b' AS label", []),
            ("CASE WHEN a=1 THEN 'x,y' ELSE b END AS result", []),
            ("'unfinished AS label", []),
            ("Alpha, 'a,b' AS label", []),
            ("(1) AS amount", []),
            ("((2.5)) AS amount", []),
            ("-(1) AS amount", []),
            ("( -1e3 ) AS amount", []),
            ("(true) AS flag", []),
            ("((TRUE)) AS x", []),
            ("(NULL) AS missing", []),
            ("Alpha, (NULL) AS missing", []),
            ("Alpha, ((false)) AS flag, Beta", []),
            ("- 1 AS amount", []),
            ("(+ 2.5) AS amount", []),
            ("(( - 1e3 )) AS amount", []),
            ("Alpha, (- 1) AS amount, Beta", []),
            ("0xFF AS mask", []),
            ("(0xFF) AS mask", []),
            ("- 0xff AS mask", []),
            ("Alpha, (0xFF) AS mask, Beta", []),
            ("0x AS mask", []),
            ("(0x) AS mask", []),
            ("-0x AS mask", []),
            ("-(0x) AS mask", []),
            ("Alpha, (0X) AS mask, Beta", []),
            ("(*) AS x", []),
            ("((t.*)) AS x", []),
            ("Alpha, (*) AS x, Beta", []),
            ("COUNT(*) AS total", ["total"]),
            ("-+1 AS amount", []),
            ("-+(1) AS amount", []),
            ("- NULL AS x", []),
            ("+ NULL", []),
            ("+ NULL AS x", []),
            ("() AS x", []),
            ("(()) AS x", []),
            ("Alpha, () AS x, Beta", []),
            ("a - 1 AS c", ["c"]),
            ("0xFF + Alpha AS c", ["c"]),
            ("$5 AS m", []),
            ("$1.00 AS p", []),
            ("($5) AS m", []),
            ("-$5 AS m", []),
            ("$-5 AS m", []),
            ("(+($.5)) AS m", []),
            ("Alpha, ($1.00) AS p, Beta", []),
            ("$5 + Alpha AS c", ["c"]),
            ("£5 AS m", []),
            ("€12.50 AS m", []),
            ("¥100 AS m", []),
            ("-€ 5 AS m", []),
            ("($1,234.56) AS m", []),
            ("(€1,234,567) AS m", []),
            ("Alpha, (£5) AS amount, Beta", []),
            ("(1,234.56) AS m", []),
            ("Alpha, (1,234) AS m, Beta", []),
            ("£5 + Alpha AS c", ["c"]),
            ("$ AS x", []),
            ("£ AS x", []),
            ("($) AS x", []),
            ("-(€) AS x", []),
            ("Alpha, (¥) AS x, Beta", []),
            ("$ + Alpha AS c", ["c"]),
            ("₩5 AS m", []),
            ("₹100 AS m", []),
            ("-₩5 AS m", []),
            ("₹-5 AS m", []),
            ("(₩1,234) AS m", []),
            ("-(₹1,234.56) AS m", []),
            ("Alpha, (₩5) AS amount, Beta", []),
            ("₩ AS x", []),
            ("(₹) AS x", []),
            ("₪5 AS m", []),
            ("₩5 + Alpha AS c", ["c"]),
            ("ALL 1 AS amount", []),
            ("ALL NULL", []),
            ("ALL NULL AS x", []),
            ("ALL ($5) AS m", []),
            ("ALL ($5)", []),
            ("ALL (₩5) AS m", []),
            ("ALL Alpha, (1) AS amount", []),
            ("ALL Alpha", ["Alpha"]),
            ("ALL Alpha Beta", ["Beta"]),
            ("ALL COUNT(*) AS total", ["total"]),
            ("ALL TOP 5 Alpha", ["Alpha"]),
            ("TOP (5) WITH TIES 1 AS amount", []),
            ("TOP 5 WITH TIES NULL", []),
            ("TOP (@n) 1", []),
            ("TOP (@n) Alpha", []),
            ("ALL TOP (@n) Alpha", []),
            ("ALL TOP (@n) ($5)", []),
            ("DISTINCT TOP (5) PERCENT WITH TIES ~1", []),
            ("TOP (5) WITH TIES Alpha", ["Alpha"]),
            ("TOP 5 PERCENT WITH TIES Alpha Beta", ["Beta"]),
            ("TOP 1.5 PERCENT 1 AS amount", []),
            ("TOP 2.5 PERCENT NULL", []),
            ("TOP 1.5 PERCENT WITH TIES ($5)", []),
            ("DISTINCT TOP 1.5 PERCENT 1 AS x, Beta", []),
            ("TOP 1.5 PERCENT Alpha", ["Alpha"]),
            ("TOP (1.5) PERCENT Alpha Beta", ["Beta"]),
            ("TOP 1.5 Alpha", []),
            ("TOP (1.5) Alpha", []),
            ("~1 AS x", []),
            ("~(1) AS x", []),
            ("~$5 AS m", []),
            ("~ 1 AS x", []),
            ("(~1) AS x", []),
            ("-~1 AS x", []),
            ("~-(1) AS x", []),
            ("~(+(1)) AS x", []),
            ("~0xFF AS mask", []),
            ("~NULL AS x", []),
            ("~(₩5) AS m", []),
            ("ALL ~1 AS x", []),
            ("Alpha, ~(1) AS x, Beta", []),
            ("~Alpha AS c", ["c"]),
            ("~(Alpha) AS c", ["c"]),
            ("~Alpha + 1 AS c", ["c"]),
            ("1e AS x", []),
            ("(1e) AS x", []),
            ("1e+ AS x", []),
            ("1E- AS x", []),
            ("-1e AS x", []),
            ("~(1e+) AS x", []),
            ("$1e AS m", []),
            ("Alpha, (1e) AS x, Beta", []),
            ("1e3 AS x", []),
            ("1e + Alpha AS c", []),
            ("1e+ + Beta AS c", []),
            ("1e + Beta AS c", []),
            ("1e- + Beta AS c", []),
            ("1E+ + [Beta] AS c", []),
            ("1e - [Beta] AS c", []),
            ("[Beta] + 1E- AS c", []),
            ("Alpha, 1e+ + Beta AS c, Gamma", []),
            ("COALESCE(1e+ + Beta, 1) AS c", []),
            (".5e + Beta AS c", []),
            ("0xE + Beta AS c", ["c"]),
            ("1e2+Beta AS c", ["c"]),
            ("1e+2+Beta AS c", ["c"]),
            ("1E-2 + [Beta] AS c", ["c"]),
            ("COALESCE(a, 1) AS c", ["c"]),
            ("(Alpha) AS A", ["A"]),
            ("((Alpha)) AS A", ["A"]),
            ("CURRENT_TIMESTAMP", []),
            ("current_user", []),
            ("SYSTEM_USER", []),
            ("Session_User", []),
            ("Alpha, CURRENT_TIMESTAMP", []),
            ("CURRENT_USER, Beta", []),
            ("Alpha, SYSTEM_USER, Beta", []),
            ("Alpha, SESSION_USER", []),
            ("CURRENT_TIMESTAMP AS ts", ["ts"]),
            ("Alpha, CURRENT_USER AS who", ["Alpha", "who"]),
            ("SYSTEM_USER AS [Sys User], SESSION_USER AS s", ["Sys User", "s"]),
            ("[CURRENT_TIMESTAMP]", ["CURRENT_TIMESTAMP"]),
            ("Alpha, [SESSION_USER]", ["Alpha", "SESSION_USER"]),
            ("CURRENT_USER_ID", ["CURRENT_USER_ID"]),
            ("USER", []),
            ("current_date", []),
            ("Alpha, USER", []),
            ("CURRENT_DATE, Beta", []),
            ("USER AS u", ["u"]),
            ("Alpha, CURRENT_DATE AS d", ["Alpha", "d"]),
            ("[USER]", ["USER"]),
            ("[CURRENT_DATE], Alpha", ["CURRENT_DATE", "Alpha"]),
            ("UserName, CURRENT_DATE_KEY", ["UserName", "CURRENT_DATE_KEY"]),
            ("Beta + AS b", []),
            ("Beta / AS b", []),
            ("Beta = AS b", []),
            ("Beta >= AS b", []),
            ("Beta, AS b", []),
            ("(Beta +) AS b", []),
            ("(Beta *) AS b", []),
            ("COALESCE(Beta,) AS b", []),
            ("COALESCE(, Beta) AS b", []),
            ("COALESCE( AS b", []),
            ("Alpha, Beta + AS b, Gamma", []),
            ("Alpha, COALESCE(Beta,) AS b", []),
            ("Beta+1 AS b", ["b"]),
            ("COALESCE(Beta,1) AS b", ["b"]),
            ("COUNT(*) AS n", ["n"]),
            ("COUNT( * ) AS n", ["n"]),
            ("(Alpha) AS a", ["a"]),
            ("[Beta +] AS b", ["b"]),
            ("COALESCE([a,], 1) AS b", ["b"]),
            ("COALESCE(Beta +,1) AS b", []),
            ("COALESCE(Beta / , 1) AS b", []),
            ("COALESCE(Beta *, 1) AS b", []),
            ("COALESCE(Beta,,1) AS b", []),
            ("COALESCE(Beta, ,1) AS b", []),
            ("Beta. AS b", []),
            ("t.Beta. AS b", []),
            ("COALESCE(t.,1) AS b", []),
            ("COALESCE(1,t.) AS b", []),
            ("(t.) AS b", []),
            ("t..Beta AS b", []),
            ("t. .Beta AS b", []),
            ("Alpha, COALESCE(Beta +,1) AS b, Gamma", []),
            ("Alpha, Beta. AS b", []),
            ("COALESCE(Beta,,1) AS b, Alpha", []),
            ("t.Col AS c", ["c"]),
            ("t . Col AS c", ["c"]),
            ("Beta+1 AS b, COALESCE(Beta,1) AS c", ["b", "c"]),
            ("COALESCE(Beta, 1.) AS b", ["b"]),
            ("COALESCE(Beta,.5) AS b", ["b"]),
            ("Beta * 1. AS b", ["b"]),
            ("[a.] + Beta AS b", ["b"]),
            ("COUNT(*) AS n, t.Col AS c", ["n", "c"]),
            # operand/operator alternation, every depth
            ("COALESCE(Beta -,1) AS b", []),
            ("Alpha, COALESCE(Beta - , 1) AS b", []),
            ("* Beta AS b", []),
            ("/ Beta AS b", []),
            ("(/ Beta) AS b", []),
            ("Beta + * 1 AS b", []),
            ("Beta + / Gamma AS b", []),
            ("(Beta.) AS b", []),
            ("Beta AND AS b", []),
            ("(Beta AND) AS b", []),
            ("CASE WHEN AS b", []),
            ("CASE WHEN a THEN AS b", []),
            ("CASE WHEN a THEN 1 ELSE AS b", []),
            ("CASE WHEN a THEN 1 ELSE 2 AS b", []),
            ("CASE END AS b", []),
            ("Alpha Beta Gamma AS b", []),
            ("Alpha Beta AS b", []),
            ("COALESCE(Alpha Beta, 1) AS b", []),
            ("(1)(2) AS b", []),
            ("COUNT(*) + AS n", []),
            ("Alpha, Beta + * 1 AS b", []),
            ("CAST(a AS int) AS b", ["b"]),
            ("CAST(a AS decimal(10, 2)) AS b", ["b"]),
            ("Beta AND Gamma AS b", ["b"]),
            ("CASE WHEN a THEN 1 ELSE 2 END AS b", ["b"]),
            ("CASE a WHEN 1 THEN 2 WHEN 3 THEN 4 END AS b", ["b"]),
            ("CAST(CASE WHEN a > 1 THEN 1 END AS int) AS b", ["b"]),
            ("a IS NOT NULL AS b", ["b"]),
            ("a NOT IN (1, 2) AS b", ["b"]),
            ("a BETWEEN 1 AND 2 AS b", ["b"]),
            ("COUNT(DISTINCT a) AS n", ["n"]),
            ("GETDATE() AS d", ["d"]),
            ("ROW_NUMBER() OVER (PARTITION BY a ORDER BY b DESC) AS rn", ["rn"]),
            ("[dbo].[fn]([Beta +], 1) AS b", ["b"]),
            ("-Beta * (Gamma - 1) AS b", ["b"]),
            ("Alpha Beta", ["Beta"]),
            # An operator word is no bare alias; bracketed it is.
            ("Beta AND", []),
            ("Beta OR", []),
            ("Beta LIKE", []),
            ("Beta IN", []),
            ("Beta IS", []),
            ("Beta BETWEEN", []),
            ("Beta and", []),
            ("Alpha, Beta AND", []),
            ("Beta OR, Alpha", []),
            ("Alpha, Beta LIKE, Gamma", []),
            ("Alpha, Beta IN, [Gamma]", []),
            ("Beta IS, Alpha AS a", []),
            ("Alpha, Beta BETWEEN", []),
            ("Beta [AND]", ["AND"]),
            ("Alpha, Beta [OR]", ["Alpha", "OR"]),
            # BETWEEN owes its AND.
            ("Beta BETWEEN 1 AS b", []),
            ("Beta NOT BETWEEN 1 AS b", []),
            ("Beta BETWEEN 1 OR 5 AS b", []),
            ("COALESCE(Beta BETWEEN 1, 2) AS b", []),
            ("CASE WHEN Beta BETWEEN 1 THEN 1 END AS b", []),
            ("Alpha, Beta BETWEEN 1 AS b", []),
            ("Beta BETWEEN 1 AND 5 AS b", ["b"]),
            ("Beta NOT BETWEEN 1 AND 5 AS b", ["b"]),
            ("Beta BETWEEN (1) AND 5 AND Gamma AS b", ["b"]),
            ("CASE WHEN Beta BETWEEN 1 AND 5 THEN 1 END AS b", ["b"]),
            # OR before BETWEEN's AND at the same level splits it; after the AND or inside a call
            # it is fine. Inside a group it no longer splits, but the group is then a predicate,
            # which is never a BETWEEN bound (see the grouped-predicate cases below).
            ("Beta BETWEEN 1 OR 5 AND Gamma AS b", []),
            ("Beta BETWEEN 1 or 5 AND Gamma AS b", []),
            ("Beta NOT BETWEEN 1 OR 5 AND Gamma AS b", []),
            ("CASE WHEN Beta BETWEEN 1 OR 5 AND Gamma THEN 1 END AS b", []),
            ("Alpha, Beta BETWEEN 1 OR 5 AND Gamma AS b", []),
            ("COALESCE(Beta BETWEEN 1 OR 5 AND Gamma, 2) AS b", []),
            ("Beta BETWEEN 1 + 2 OR 5 AND Gamma AS b", []),
            ("Beta BETWEEN 1 AND 5 OR Gamma AS b", ["b"]),
            ("CASE WHEN Beta BETWEEN 1 AND 5 OR Gamma THEN 1 END AS b", ["b"]),
            ("Beta BETWEEN (1 OR 5) AND Gamma AS b", []),
            ("Beta BETWEEN COALESCE(1 OR 5, 2) AND Gamma AS b", ["b"]),
            # * and AS only inside a call.
            ("Beta + (*) AS b", []),
            ("Beta + (t.*) AS b", []),
            ("(Beta AS x) AS b", []),
            ("COALESCE((Beta AS x), 1) AS b", []),
            ("COUNT(t.*) AS n", ["n"]),
            ("COUNT(*) + 1 AS n", ["n"]),
            # A qualified * is a whole argument only, like COUNT(*).
            ("COUNT(*) AS n", ["n"]),
            ("COUNT(s.t.*) AS n", ["n"]),
            ("COUNT([t].*) AS n", ["n"]),
            ("COUNT(Beta+t.Col) AS n", ["n"]),
            ("COUNT(Beta+t.*) AS n", []),
            ("COUNT(-t.*) AS n", []),
            ("COUNT(Beta + s.t.*) AS n", []),
            ("COUNT(a, t.*) AS n", []),
            ("COUNT(DISTINCT t.*) AS n", []),
            ("COUNT(t.* + 1) AS n", []),
            # Only COUNT takes a wildcard argument.
            ("SUM(*) AS n", []),
            ("COALESCE(*) AS n", []),
            ("SUM(t.*) AS n", []),
            ("SUM(s.t.*) AS n", []),
            ("Alpha, SUM(*) AS n", []),
            ("COUNT(*) AS n, SUM(t.*) AS s", []),
            ("count(*) AS n", ["n"]),
            ("Count(t.*) AS n", ["n"]),
            ("COUNT(*) + COUNT(t.*) AS n", ["n"]),
            ("dbo.COUNT(*) AS n", []),
            ("x.y.COUNT(t.*) AS n", []),
            ("[dbo].COUNT(*) AS n", []),
            ("COUNT(*) OVER (PARTITION BY x.COUNT(*)) AS n", []),
            # COUNT takes exactly one argument.
            ("COUNT() AS n", []),
            ("Alpha, COUNT() AS n", []),
            ("COUNT(a, b) AS n", []),
            ("Alpha, COUNT(a, b) AS n", []),
            ("COUNT(COALESCE(a, b)) AS n", ["n"]),
            ("COUNT(DISTINCT a) AS n", ["n"]),
            ("COUNT(*) OVER () AS n", ["n"]),
            ("dbo.COUNT() AS n", ["n"]),
            ("dbo.COUNT(a, b) AS n", ["n"]),
            # Window items must be complete.
            ("ROW_NUMBER() OVER (ORDER BY Beta +) AS rn", []),
            ("ROW_NUMBER() OVER (PARTITION BY Beta, ORDER BY a) AS rn", []),
            ("ROW_NUMBER() OVER (ORDER BY) AS rn", []),
            ("ROW_NUMBER() OVER (w ORDER BY a) AS rn", []),
            ("ROW_NUMBER() OVER (ORDER BY Beta) AS rn", ["rn"]),
            ("ROW_NUMBER() OVER (ORDER BY Beta ASC, Gamma + 1 DESC) AS rn", ["rn"]),
            ("SUM(a) OVER () AS s", ["s"]),
            ("SUM(a) OVER (PARTITION BY b ORDER BY c ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS s",
             ["s"]),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY Beta) OVER () AS p", ["p"]),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY Beta *) OVER () AS p", []),
            # Operator words, stray AS and misplaced windows fail closed.
            ("NOT Beta", []),
            ("ALL ALL Alpha", []),
            ("Alpha AS AND", []),
            ("Alpha AS over", []),
            ("COALESCE(a AS b,1) AS c", []),
            ("CAST(a) AS b", []),
            ("CAST(a AS int, 1) AS b", []),
            ("SUM(a) OVER (ORDER BY ,, * /) AS s", []),
            ("Alpha OVER (x) AS b", []),
            ("Alpha OVER (ORDER BY c) AS b", []),
            ("(SUM(a)) OVER () AS s", []),
            ("SUM(a) OVER () OVER () AS s", []),
            ("SUM(a) OVER () WITHIN GROUP (ORDER BY b) AS s", []),
            ("(*) + 1 AS b", []),
            ("ALL Alpha", ["Alpha"]),
            ("NOT (Beta) AS b", ["b"]),
            ("Alpha AS [AND]", ["AND"]),
            ("TRY_CAST(a AS int) AS b", ["b"]),
            ("SUM(a) OVER (PARTITION BY b ORDER BY c) AS s", ["s"]),
            ("COUNT(*) OVER () AS n", ["n"]),
            # Window clauses come once each, in order; a frame must be complete.
            ("SUM(a) OVER (ORDER BY b ORDER BY c) AS s", []),
            ("SUM(a) OVER (PARTITION BY b PARTITION BY c) AS s", []),
            ("SUM(a) OVER (ORDER BY b PARTITION BY c) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN UNBOUNDED PRECEDING AND) AS s", []),
            ("SUM(a) OVER (ROWS UNBOUNDED PRECEDING) AS s", []),
            ("Alpha, SUM(a) OVER (ORDER BY b ORDER BY c) AS s", []),
            ("Alpha, SUM(a) OVER (ORDER BY b ROWS) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS UNBOUNDED PRECEDING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 2 PRECEDING AND UNBOUNDED FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b RANGE 2 PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN UNBOUNDED FOLLOWING AND CURRENT ROW) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS UNBOUNDED PRECEDING c) AS s", []),
            ("Alpha, SUM(a) OVER (PARTITION BY b ORDER BY c) AS s", ["Alpha", "s"]),
            # Clause keywords and operator words are no alias or name part unbracketed.
            ("Alpha AS WHERE", []),
            ("Alpha AS SELECT", []),
            ("Beta ORDER", []),
            ("NOT.Beta", []),
            ("AND.Beta", []),
            ("Alpha, AND.Beta", []),
            ("AND.Beta, [Gamma]", []),
            ("[NOT].Beta", ["Beta"]),
            ("Alpha AS [WHERE]", ["WHERE"]),
            ("Beta [ORDER]", ["ORDER"]),
            # ASC/DESC only on ORDER BY items; a frame end never precedes its start;
            # WITHIN GROUP is exactly one ORDER BY.
            ("SUM(a) OVER (PARTITION BY b DESC ORDER BY c) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 FOLLOWING AND CURRENT ROW) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 FOLLOWING AND 2 PRECEDING) AS s", []),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP () OVER () AS p", []),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (PARTITION BY b) OVER () AS p", []),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (PARTITION BY b ORDER BY c) OVER () AS p", []),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY b ROWS UNBOUNDED PRECEDING) OVER () AS p", []),
            ("SUM(a) OVER () AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b DESC) AS s", ["s"]),
            ("SUM(a) OVER (PARTITION BY b ORDER BY c DESC, d ASC) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN CURRENT ROW AND 1 FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 FOLLOWING AND 2 FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS s", ["s"]),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY b) OVER () AS p", ["p"]),
            ("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY b DESC) OVER () AS p", ["p"]),
            # JOIN words are no alias or name part unbracketed; LEFT()/RIGHT() stay calls.
            ("Alpha AS JOIN", []),
            ("Beta ON", []),
            ("JOIN.Beta", []),
            ("LEFT.Beta AS b", []),
            ("Alpha, Beta AS INNER", []),
            ("Alpha AS OUTER", []),
            ("Beta CROSS", []),
            ("Alpha AS [JOIN]", ["JOIN"]),
            ("[LEFT].Beta", ["Beta"]),
            ("Beta [ON]", ["ON"]),
            ("LEFT(a, 3) AS l", ["l"]),
            ("RIGHT(a, 3) AS r", ["r"]),
            # Same-direction frame offsets: the end never lies before the start.
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 PRECEDING AND 2 PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 3 FOLLOWING AND 1 FOLLOWING) AS s", []),
            ("SUM(a) OVER (Order By b Rows Between 1 Preceding And 2 Preceding) AS s", []),
            ("SUM(a) OVER (order by b rows between 3 following and 1 following) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 FOLLOWING AND 2 FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 2 PRECEDING AND 2 PRECEDING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 2 FOLLOWING AND 2 FOLLOWING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 10 PRECEDING AND 9 PRECEDING) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 9 FOLLOWING AND 10 FOLLOWING) AS s", ["s"]),
            # A comma list only after IN; any other group holds one expression.
            ("(Alpha, Beta) AS x", []),
            ("((Alpha, Beta)) AS x", []),
            ("COALESCE((Alpha, Beta), 1) AS x", []),
            ("Gamma, (Alpha, Beta) AS x", []),
            ("(Alpha, Beta) AS x, Gamma", []),
            ("Gamma IN ((Alpha, Beta)) AS x", []),
            ("Gamma IN (1, (Alpha, Beta)) AS x", []),
            ("COALESCE(Alpha, Beta) AS x", ["x"]),
            ("(Alpha + Beta) AS x", ["x"]),
            ("a IN (1, 2) AS b", ["b"]),
            ("a IN ((1), 2) AS b", ["b"]),
            ("Gamma, COALESCE(Alpha, Beta) AS x", ["Gamma", "x"]),
            # Nesting beyond the depth cap fails closed rather than raising RecursionError.
            ("SUM(a) OVER (ORDER BY " * 520 + "b" + ")" * 520 + " AS s", []),
            ("(" * 4000 + "a" + ")" * 4000 + " AS x", []),
            ("-(" * 4000 + "a" + ")" * 4000 + " AS x", []),
            ("COALESCE(" * 4000 + "a" + ")" * 4000 + " AS x", []),
            ("(" * 64 + "a" + ")" * 64 + " AS x", ["x"]),
            ("SUM(a) OVER (ORDER BY " * 3 + "b" + ")" * 3 + " AS s", ["s"]),
            # The cap is cumulative: enclosing levels + the OVER body + its own levels (40+1+23 = 64).
            ("(" * 40 + "SUM(a) OVER (ORDER BY " + "(" * 23 + "b" + ")" * 24 + ")" * 40 + " AS s", ["s"]),
            ("(" * 40 + "SUM(a) OVER (ORDER BY " + "(" * 24 + "b" + ")" * 25 + ")" * 40 + " AS s", []),
            ("(" * 40 + "SUM(a) OVER (ORDER BY " + "(" * 40 + "b" + ")" * 41 + ")" * 40 + " AS s", []),
            # Reserved scalar functions need arguments; a non-reserved niladic call does not.
            ("COALESCE() AS x", []),
            ("NULLIF() AS x", []),
            ("CONVERT() AS x", []),
            ("LEFT() AS x", []),
            ("coalesce( ) AS x", []),
            ("RIGHT() AS x", []),
            ("TRY_CONVERT() AS x", []),
            ("Alpha + LEFT() AS x", []),
            ("COALESCE(NULLIF(), 1) AS x", []),
            ("GETDATE() + 1 AS d", ["d"]),
            ("COALESCE(GETDATE(), 1) AS d", ["d"]),
            ("LEFT(GETDATE(), 1) AS d", ["d"]),
            # Frame offsets past bigint fail closed, never ValueError from int()'s digit limit.
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN " + "9" * 5000 + " PRECEDING AND 1 PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 PRECEDING AND " + "9" * 5000 + " PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN " + "9" * 5000 + " FOLLOWING AND 1 FOLLOWING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 1 FOLLOWING AND " + "9" * 5000 + " FOLLOWING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN " + "9" * 5000 + " PRECEDING AND CURRENT ROW) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN CURRENT ROW AND " + "9" * 5000 + " FOLLOWING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS " + "9" * 5000 + " PRECEDING) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 9223372036854775808 PRECEDING AND CURRENT ROW) AS s", []),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN 9223372036854775807 PRECEDING AND CURRENT ROW) AS s", ["s"]),
            ("SUM(a) OVER (ORDER BY b ROWS BETWEEN " + "0" * 5000 + "2 PRECEDING AND 1 PRECEDING) AS s", ["s"]),
            # ASC/DESC are reserved: never an alias or name part unbracketed; bracketed they are.
            ("Alpha AS DESC", []),
            ("Alpha ASC", []),
            ("DESC.Beta", []),
            ("Beta AS aSc", []),
            ("Alpha AS [DESC]", ["DESC"]),
            ("[ASC].Beta", ["Beta"]),
            # IN takes a parenthesized list only.
            ("Alpha IN Beta AS x", []),
            ("Alpha NOT IN Beta AS x", []),
            # IS takes only [NOT] NULL.
            ("Beta IS Gamma AS b", []),
            ("Beta IS NOT Gamma AS b", []),
            ("Beta IS NOT AS b", []),
            ("Beta IS 1 AS b", []),
            ("CASE WHEN Beta IS Gamma THEN 1 ELSE 0 END AS b", []),
            ("Alpha, Beta IS Gamma AS b", []),
            ("Beta IS NULL AS b, Gamma IS NOT Delta AS c", []),
            ("Beta IS NULL AS b", ["b"]),
            ("Beta is not null AS b", ["b"]),
            ("CASE WHEN Beta IS NULL THEN 1 ELSE 0 END AS b", ["b"]),
            ("Alpha, Beta IS NOT NULL AND Gamma IS NULL AS b", ["Alpha", "b"]),
            # A finished IS NULL or BETWEEN predicate is never IS's or BETWEEN's operand.
            ("a IS NULL IS NULL AS b", []),
            ("a IS NOT NULL IS NOT NULL AS b", []),
            ("[a] IS NULL IS NOT NULL AS b", []),
            ("a BETWEEN 1 AND 2 BETWEEN 3 AND 4 AS b", []),
            ("[a] NOT BETWEEN 1 AND 2 NOT BETWEEN 3 AND 4 AS b", []),
            ("a IS NULL BETWEEN 1 AND 2 AS b", []),
            ("[a] BETWEEN 1 AND 2 IS NULL AS b", []),
            ("a BETWEEN 1 AND 2 + 3 IS NULL AS b", []),
            ("a BETWEEN 1 AND COALESCE(c, 2) IS NULL AS b", []),
            ("a BETWEEN b IS NULL AND 2 AS b", []),
            ("a BETWEEN b BETWEEN 1 AND 2 AND 3 AS b", []),
            ("CASE WHEN a IS NULL IS NULL THEN 1 END AS b", []),
            ("Alpha, [a] BETWEEN 1 AND 2 BETWEEN 3 AND 4 AS b", []),
            ("a IS NULL AND b IS NOT NULL AS c", ["c"]),
            ("[a] IS NULL OR [b] IS NULL AS c", ["c"]),
            ("a BETWEEN 1 AND 2 OR b BETWEEN 3 AND 4 AS c", ["c"]),
            ("a BETWEEN 1 AND 2 AND b IS NULL AS c", ["c"]),
            ("a IS NULL OR b BETWEEN 1 AND 2 + 3 AS c", ["c"]),
            ("(a IS NULL) OR (b IS NULL) AS c", ["c"]),
            ("CASE WHEN a IS NULL THEN 1 WHEN b IS NULL THEN 2 END AS c", ["c"]),
            ("CASE WHEN a BETWEEN 1 AND 2 THEN 1 WHEN b BETWEEN 3 AND 4 THEN 2 END AS c", ["c"]),
            ("IIF(a IS NULL, 1, 2) AS c", ["c"]),
            # Predicate state is kept per nesting scope: an inner call's predicate neither hides
            # the outer one nor leaks out; a group over a predicate is one; IS NULL takes no operator.
            ("a BETWEEN 1 AND IIF(c IS NULL, 1, 2) IS NULL AS b", []),
            ("a BETWEEN 1 AND IIF(c IS NULL, 1, 2) BETWEEN 3 AND 4 AS b", []),
            ("a BETWEEN 1 AND COALESCE(c, d) IS NULL AS b", []),
            ("(a IS NULL) IS NULL AS b", []),
            ("((a IS NULL)) IS NOT NULL AS b", []),
            ("(a BETWEEN 1 AND 2) IS NULL AS b", []),
            ("(a IS NULL OR b IS NULL) BETWEEN 1 AND 2 AS c", []),
            ("a IS NULL + 1 AS b", []),
            ("a IS NOT NULL = 1 AS b", []),
            ("(a IS NULL) * 2 AS b", []),
            ("a IS NULL LIKE 'x' AS b", []),
            ("CASE WHEN (a IS NULL) IS NULL THEN 1 END AS b", []),
            ("a BETWEEN 1 AND IIF(c IS NULL, 1, 2) AS b", ["b"]),
            ("a BETWEEN 1 AND IIF(c IS NULL, 1, 2) + 3 AS b", ["b"]),
            ("IIF(a IS NULL, 1, 2) IS NULL AS b", ["b"]),
            ("COALESCE(IIF(a IS NULL, 1, 2), 0) + 1 AS b", ["b"]),
            ("(a IS NULL) AND (b BETWEEN 1 AND 2) AS c", ["c"]),
            ("(a IS NULL) OR b IS NULL AS c", ["c"]),
            ("a IS NULL AND b + 1 IS NULL AS c", ["c"]),
            ("(a + 1) IS NULL AS b", ["b"]),
            ("IIF(a IS NULL, b IS NULL, c BETWEEN 1 AND 2) AS d", ["d"]),
            ("CASE WHEN a IS NULL THEN 1 END IS NULL AS b", ["b"]),
            # A grouped predicate is never a BETWEEN bound, low or high, however deeply nested;
            # scalar groups and a call taking a predicate argument stay valid bounds.
            ("a BETWEEN (b IS NULL) AND 1 AS c", []),
            ("a BETWEEN ((b IS NOT NULL)) AND 1 AS c", []),
            ("a BETWEEN (b BETWEEN 1 AND 2) AND 3 AS c", []),
            ("a NOT BETWEEN (b IS NULL) AND 1 AS c", []),
            ("a BETWEEN 1 AND (b IS NULL) AS c", []),
            ("a BETWEEN 1 AND ((b IS NOT NULL)) AS c", []),
            ("a BETWEEN 1 AND (b BETWEEN 2 AND 3) AS c", []),
            ("a BETWEEN 1 AND 2 + (b IS NULL) AS c", []),
            ("a BETWEEN (b IS NULL) AND (c IS NULL) AS d", []),
            ("CASE WHEN a BETWEEN 1 AND (b IS NULL) THEN 1 END AS c", []),
            ("COALESCE(a BETWEEN (b IS NULL) AND 1, 0) AS c", []),
            ("Alpha, a BETWEEN 1 AND ((b IS NULL)) AS c", []),
            ("a BETWEEN (1) AND (2 + 3) AS c", ["c"]),
            ("a BETWEEN ((1)) AND ((2)) AS c", ["c"]),
            ("a BETWEEN IIF(b IS NULL, 1, 2) AND 3 AS c", ["c"]),
            ("a BETWEEN 1 AND IIF((b IS NULL), 2, 3) AS c", ["c"]),
            ("a BETWEEN 1 AND 2 AND (b IS NULL) AS c", ["c"]),
            ("a BETWEEN 1 AND 2 OR ((b IS NULL)) AS c", ["c"]),
            # A group joining operands with AND or OR is a predicate too, however nested, and a
            # predicate group is never an arithmetic, comparison or unary operator's operand.
            ("(a IS NULL OR b = 1) IS NULL AS c", []),
            ("(a = 1 AND b = 2) IS NOT NULL AS c", []),
            ("((a OR b)) IS NULL AS c", []),
            ("(a OR b) BETWEEN 1 AND 2 AS c", []),
            ("(a AND b) + 1 AS c", []),
            ("(a = 1 OR b BETWEEN 1 AND 2) = 1 AS c", []),
            ("a BETWEEN (b OR c) AND 1 AS d", []),
            ("a BETWEEN (b = 1 AND c = 2) AND 3 AS d", []),
            ("a BETWEEN 1 AND (b OR c) AS d", []),
            ("a BETWEEN 1 AND ((b = 1 AND c = 2)) AS d", []),
            ("a BETWEEN 1 AND 2 + (b OR c) AS d", []),
            ("CASE WHEN a BETWEEN (b OR c) AND 1 THEN 1 END AS d", []),
            ("1 + (a IS NULL) AS b", []),
            ("1 + ((a IS NULL)) AS b", []),
            ("a = (b IS NULL) AS c", []),
            ("-(a IS NULL) AS b", []),
            ("~(a OR b) AS c", []),
            ("1 * (a OR b) AS c", []),
            ("a LIKE (b IS NULL) AS c", []),
            ("IIF(1 + (a IS NULL), 1, 2) AS b", []),
            ("(a IS NULL OR b = 1) AS c", ["c"]),
            ("NOT (a IS NULL OR b IS NULL) AS c", ["c"]),
            ("a = 1 OR (b IS NULL AND c = 2) AS d", ["d"]),
            ("(a OR b) AND (c IS NULL OR d = 1) AS e", ["e"]),
            ("a BETWEEN (1 + 2) AND (3 * 4) AS b", ["b"]),
            ("a BETWEEN 1 AND 2 + (3) AS b", ["b"]),
            ("1 + (a + 2) AS b", ["b"]),
            ("-(a) * (b - 1) AS c", ["c"]),
            ("1 + IIF(a IS NULL OR b = 1, 1, 2) AS c", ["c"]),
            ("1 + (CASE WHEN a IS NULL OR b = 1 THEN 1 END) AS c", ["c"]),
            ("a BETWEEN IIF(b OR c, 1, 2) AND CASE WHEN d AND e THEN 3 END AS f", ["f"]),
            ("(IIF(a OR b, 1, 2)) IS NULL AS c", ["c"]),
            ("CASE WHEN (a OR b) THEN 1 END + 1 AS c", ["c"]),
            # A group over a comparison or NOT is a predicate too: never IS's or BETWEEN's
            # operand, nor a BETWEEN bound; scalar groups keep every use.
            ("(b = 1) IS NULL AS c", []),
            ("((b <> 1)) IS NOT NULL AS c", []),
            ("(b LIKE 'x') IS NULL AS c", []),
            ("(b IN (1, 2)) IS NULL AS c", []),
            ("(b NOT IN (1, 2)) IS NULL AS c", []),
            ("(NOT a) IS NULL AS c", []),
            ("((NOT a)) IS NOT NULL AS c", []),
            ("(NOT a = 1) IS NULL AS c", []),
            ("(b >= 1) BETWEEN 1 AND 2 AS c", []),
            ("(NOT a) BETWEEN 1 AND 2 AS c", []),
            ("a BETWEEN (b = 1) AND 2 AS c", []),
            ("a BETWEEN (NOT b) AND 2 AS c", []),
            ("a BETWEEN ((b < 1)) AND 2 AS c", []),
            ("a NOT BETWEEN (b LIKE 'x') AND 2 AS c", []),
            ("a BETWEEN 1 AND (b = 2) AS c", []),
            ("a BETWEEN 1 AND (NOT b) AS c", []),
            ("a BETWEEN 1 AND ((b != 2)) AS c", []),
            ("a BETWEEN 1 AND 2 + (b = 1) AS c", []),
            ("a BETWEEN b = 1 AND 2 AS c", []),
            ("a BETWEEN NOT b AND 2 AS c", []),
            # Ungrouped, a comparison or NOT is no high bound either.
            ("a BETWEEN 1 AND b = 2 AS c", []),
            ("a BETWEEN 1 AND NOT b AS c", []),
            ("a NOT BETWEEN 1 AND b <> 2 AS c", []),
            ("a BETWEEN 1 AND 2 + b >= 3 AS c", []),
            ("a BETWEEN 1 AND b LIKE c AS d", []),
            ("a BETWEEN 1 AND b NOT IN (1, 2) AS c", []),
            ("CASE WHEN a BETWEEN 1 AND b = 2 THEN 1 END AS c", []),
            ("COALESCE(a BETWEEN 1 AND NOT b, 0) AS c", []),
            ("Alpha, a BETWEEN 1 AND b = 2 AS c", []),
            ("a BETWEEN 1 AND 2 AND b = 1 AS c", ["c"]),
            ("a BETWEEN 1 AND 2 OR NOT b AS c", ["c"]),
            ("a BETWEEN 1 AND IIF(b = 1, 2, 3) AS c", ["c"]),
            ("a BETWEEN 1 AND CASE WHEN b = 1 THEN 2 END AS c", ["c"]),
            ("CASE WHEN a BETWEEN (b = 1) AND 2 THEN 1 END AS c", []),
            ("1 + (b = 1) AS c", []),
            ("-(NOT a) AS c", []),
            ("(b + 1) IS NULL AS c", ["c"]),
            ("((-b)) IS NOT NULL AS c", ["c"]),
            ("(~b & 1) IS NULL AS c", ["c"]),
            ("(b COLLATE Latin1_General_CI_AS) IS NULL AS c", ["c"]),
            ("(IIF(b = 1, 1, 2)) IS NULL AS c", ["c"]),
            ("(CASE WHEN b = 1 THEN 1 END) IS NULL AS c", ["c"]),
            ("a BETWEEN (b + 1) AND (-c) AS d", ["d"]),
            ("a BETWEEN IIF(b = 1, 1, 2) AND IIF(NOT c, 3, 4) AS d", ["d"]),
            ("(b = 1) AS c", ["c"]),
            ("(NOT a) AS c", ["c"]),
            ("NOT (b = 1) AND (c <> 2) AS d", ["d"]),
            ("(b = 1) OR (NOT c) AS d", ["d"]),
            ("a BETWEEN 1 AND 2 AND (b = 1) AS c", ["c"]),
            # An ungrouped comparison is a finished predicate: never IS's, BETWEEN's or another
            # comparison's operand; an IN list ends its predicate; NOT starts a predicate only;
            # a finished predicate takes no COLLATE. Scalar operands keep every use.
            ("a = 1 IS NULL AS c", []),
            ("a = 1 IS NOT NULL AS c", []),
            ("a = 1 BETWEEN 2 AND 3 AS c", []),
            ("a = 1 NOT BETWEEN 2 AND 3 AS c", []),
            ("a = 1 = 2 AS c", []),
            ("a < 1 LIKE b AS c", []),
            ("a = 1 + 2 = 3 AS c", []),
            ("a LIKE b IS NULL AS c", []),
            ("a NOT LIKE b IS NULL AS c", []),
            ("a IN (1, 2) IS NULL AS c", []),
            ("a NOT IN (1) IS NOT NULL AS c", []),
            ("a IN (1, 2) BETWEEN 1 AND 2 AS c", []),
            ("a IN (1, 2) + 1 AS c", []),
            ("a IN (1) * b AS c", []),
            ("a IN (1) = 1 AS c", []),
            ("1 + NOT a AS c", []),
            ("-NOT a AS c", []),
            ("~NOT a AS c", []),
            ("a = NOT b AS c", []),
            ("a LIKE NOT b AS c", []),
            ("CASE WHEN a = 1 IS NULL THEN 1 END AS c", []),
            ("COALESCE(a = 1 = 2, 0) AS c", []),
            ("a IS NULL COLLATE Latin1_General_CI_AS AS c", []),
            ("(a = 1) COLLATE Latin1_General_CI_AS AS c", []),
            ("a IN (1) COLLATE Latin1_General_CI_AS AS c", []),
            ("(NOT a) COLLATE Latin1_General_CI_AS AS c", []),
            ("a = 1 + 2 AS c", ["c"]),
            ("a = b * (c - 1) AS d", ["d"]),
            ("a LIKE b + c AS d", ["d"]),
            ("NOT a AND b AS c", ["c"]),
            ("NOT NOT a AS c", ["c"]),
            ("NOT a = 1 AS c", ["c"]),
            ("a = 1 AND b = 2 AS c", ["c"]),
            ("a = 1 OR b IS NULL AS c", ["c"]),
            ("a = 1 AND b BETWEEN 1 AND 2 AS c", ["c"]),
            ("a IN (1, 2) AND b IN (3) AS c", ["c"]),
            ("a IN (1) OR NOT b AS c", ["c"]),
            ("CASE WHEN NOT a THEN 1 END AS c", ["c"]),
            ("CASE WHEN a = 1 THEN 1 WHEN b = 2 THEN 2 END AS c", ["c"]),
            ("IIF(a = 1, 1, 2) = 1 AS c", ["c"]),
            ("a COLLATE Latin1_General_CI_AS AS c", ["c"]),
            ("a = b COLLATE Latin1_General_CI_AS AS c", ["c"]),
            ("NOT a COLLATE Latin1_General_CI_AS AS c", ["c"]),
            ("a IN (b COLLATE Latin1_General_CI_AS) AS c", ["c"]),
            # An IN list element is a scalar, never a predicate, in any position, bare or grouped;
            # scalar groups, IIF and CASE (whose predicates sit in their own scope) stay valid.
            ("a IN (b IS NULL) AS c", []),
            ("a IN (b IS NOT NULL, 1) AS c", []),
            ("a IN (1, b IS NULL) AS c", []),
            ("a IN (1, b IS NULL, 2) AS c", []),
            ("a IN (b = 1) AS c", []),
            ("a IN (1, b <> 2) AS c", []),
            ("a IN (b LIKE 'x', 1) AS c", []),
            ("a IN (1, b BETWEEN 1 AND 2) AS c", []),
            ("a IN (b BETWEEN 1 AND 2, 3) AS c", []),
            ("a IN (b IN (1), 2) AS c", []),
            ("a IN (NOT b) AS c", []),
            ("a IN (1, NOT b, 2) AS c", []),
            ("a IN (b AND d, 1) AS c", []),
            ("a IN (1, b OR d) AS c", []),
            ("a IN ((b IS NULL)) AS c", []),
            ("a IN (1, ((b = 2))) AS c", []),
            ("a IN ((b OR d), 1) AS c", []),
            ("a NOT IN (1, b IS NULL) AS c", []),
            ("CASE WHEN a IN (b = 1) THEN 1 END AS c", []),
            ("IIF(a IN (1, b IS NULL), 1, 2) AS c", []),
            ("Alpha, a IN (2, (NOT b)) AS c", []),
            ("a IN (1, b + 2, (d * 3)) AS c", ["c"]),
            ("a NOT IN ((1), -b, 2) AS c", ["c"]),
            ("a IN (IIF(b IS NULL, 1, 2), 3) AS c", ["c"]),
            ("a IN (1, IIF(b = 1 OR d BETWEEN 1 AND 2, 1, 2)) AS c", ["c"]),
            ("a IN (CASE WHEN b IS NULL THEN 1 END, 2) AS c", ["c"]),
            ("a IN (1, CASE WHEN NOT b AND d = 1 THEN 2 END) AS c", ["c"]),
            ("a IN (COALESCE(b, 1), (IIF(d IN (1), 2, 3))) AS c", ["c"]),
            ("a IN (1, 2) AND b IN (3, 4) OR d IN (5) AS c", ["c"]),
            # NULL is a literal only: never a call, name part or CAST type.
            ("Beta IS NULL() AS b", []),
            ("Beta IS NOT NULL.Gamma AS b", []),
            ("CASE WHEN Beta IS NULL() THEN 1 ELSE 0 END AS b", []),
            ("Alpha, Beta IS NULL() AS b", []),
            ("CAST(a AS NULL) AS b", []),
            ("TRY_CAST(a AS NULL) AS b", []),
            ("Alpha, CAST(a AS int) AS x, TRY_CAST(a AS null) AS b", []),
            ("CAST(NULL AS int) AS b", ["b"]),
            ("Alpha, TRY_CAST(null AS int) AS b", ["Alpha", "b"]),
            # A CAST/TRY_CAST type is one name with an optional (max), (n) or (p, s).
            ("CAST(a AS 1) AS b", []),
            ("CAST(a AS int + 1) AS b", []),
            ("TRY_CAST(a AS (b+c)) AS b", []),
            ("CAST(a AS) AS b", []),
            ("CAST(a AS @t) AS b", []),
            ("CAST(a AS WHERE) AS b", []),
            ("CAST(a AS decimal(10, 2, 3)) AS b", []),
            ("CAST(a AS decimal(b)) AS b", []),
            ("CAST(a AS decimal(1.5)) AS b", []),
            ("CAST(a AS varchar()) AS b", []),
            ("CAST(a AS varchar(max) + 1) AS b", []),
            ("CAST(a AS int) OVER () AS b", []),
            ("Alpha, CAST(a AS int + 1) AS b", []),
            ("CAST(a AS int) AS x, TRY_CAST(a AS (b+c)) AS b", []),
            ("CAST(a AS decimal(10,2)) AS b", ["b"]),
            ("CAST(a AS varchar(max)) AS b", ["b"]),
            ("CAST(a AS VARCHAR(MAX)) AS b", ["b"]),
            ("CAST(a AS datetime2(7)) AS b", ["b"]),
            ("CAST(a AS [int]) AS b", ["b"]),
            ("CAST(a AS int) + 1 AS b", ["b"]),
            ("Alpha, TRY_CAST(a AS int) AS b, CAST(a AS decimal(10,2)) AS c", ["Alpha", "b", "c"]),
            # T-SQL numbers are ASCII digits only; other Unicode digits are no literal and no name.
            ("１２３ AS x", []),
            ("١٢٣ AS x", []),
            ("1٢ AS x", []),
            ("-١ AS x", []),
            ("+１ AS x", []),
            ("$١ AS x", []),
            ("€١٢ AS x", []),
            ("1e١ AS x", []),
            ("1.٥ AS x", []),
            ("² AS x", []),
            ("1² AS x", []),
            ("½ AS x", []),
            ("Alpha + ½ AS x", []),
            ("Alpha, ١ AS x", []),
            ("CAST(a AS ²) AS b", []),
            ("CAST(a AS decimal(١٠)) AS b", []),
            ("TOP ١ Alpha", []),
            ("TOP (١) Alpha", []),
            ("TOP １ PERCENT Alpha", []),
            ("ROW_NUMBER() OVER (ORDER BY a ROWS ١ PRECEDING) AS r", []),
            ("ROW_NUMBER() OVER (ORDER BY a ROWS BETWEEN ١ PRECEDING AND CURRENT ROW) AS r", []),
            ("ROW_NUMBER() OVER (ORDER BY a ROWS BETWEEN 2 PRECEDING AND ١ PRECEDING) AS r", []),
            ("ROW_NUMBER() OVER (ORDER BY a ROWS BETWEEN CURRENT ROW AND ١ FOLLOWING) AS r", []),
            ("Alpha + 1 AS x", ["x"]),
            ("Alpha + 1e5 AS x", ["x"]),
            ("Alpha + $5 AS x", ["x"]),
            ("TOP 5 Alpha", ["Alpha"]),
            ("TOP (5) Alpha", ["Alpha"]),
            ("ROW_NUMBER() OVER (ORDER BY a ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) AS r", ["r"]),
            # TOP is reserved: only the leading TOP clause; never an operand, name or CAST type unbracketed.
            ("TOP AS b", []),
            ("Beta+TOP AS x", []),
            ("CAST(a AS TOP) AS b", []),
            ("TRY_CAST(a AS top) AS b", []),
            ("Alpha, TRY_CAST(a AS [int]) AS x, TRY_CAST(a AS TOP) AS b", []),
            ("[TOP] AS b", ["b"]),
            ("TOP 10 Alpha", ["Alpha"]),
            ("TRY_CAST(a AS [TOP]) AS b", ["b"]),
            # Grammatical uses of reserved words stay valid.
            ("TOP 5 PERCENT Alpha", ["Alpha"]),
            ("TOP (5) PERCENT WITH TIES Alpha, Beta", ["Alpha", "Beta"]),
            ("LEFT(a, 1) AS l, RIGHT(a, 2) AS r", ["l", "r"]),
            ("NULLIF(a, 0) AS n", ["n"]),
            ("CONVERT(int, a) AS c", ["c"]),
            ("TRY_CONVERT(decimal(10,2), a) AS c", ["c"]),
            ("COALESCE(NULLIF(a, 0), CONVERT(int, b)) + 1 AS c", ["c"]),
            ("CURRENT_TIMESTAMP + 1 AS t", ["t"]),
            ("SUM(a) OVER (PARTITION BY b ORDER BY c DESC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS s",
             ["s"]),
            ("CASE WHEN a IS NULL THEN 1 ELSE 0 END AS f", ["f"]),
            ("CAST(a AS [percent]) AS b", ["b"]),
            # Reserved function names only start a call; niladic builtins only stand alone.
            ("NULLIF AS x", []),
            ("CONVERT + 1 AS x", []),
            ("TRY_CONVERT.Beta AS x", []),
            ("CURRENT_USER() AS x", []),
            ("USER.Beta AS x", []),
            ("CURRENT_TIME AS t", []),
            ("CAST(a AS PRIMARY) AS b", []),
            *[(f"CAST(a AS {w}) AS b", []) for w in ("ANY", "IF", "PIVOT", "UNIQUE", "PERCENT")],
            *[(f"CAST(a AS [{w}]) AS b", ["b"]) for w in ("ANY", "IF", "PIVOT", "UNIQUE", "PERCENT")],
            ("TOP 5 PERCENT Alpha AS PERCENT", []),
            ("Alpha AS DEFAULT, Beta", []),
            ("Beta + PRIMARY AS x", []),
            ("Alpha, CONSTRAINT", []),
        ]
        # Every other T-SQL reserved keyword: never an alias, operand or name part unbracketed;
        # bracketed it is. Niladic builtins (CURRENT_TIMESTAMP, USER, ...) are covered above.
        for word in ("VALUES", "EXISTS", "TABLE", "SET", "WITH", "FOR", "OPTION",
                     "INSERT", "UPDATE", "DELETE", "CREATE", "DROP",
                     "PERCENT", "DEFAULT", "PRIMARY", "CONSTRAINT",
                     "ADD", "ALTER", "ANY", "AUTHORIZATION", "BACKUP", "BEGIN", "BREAK", "BROWSE", "BULK",
                     "CASCADE", "CHECK", "CHECKPOINT", "CLOSE", "CLUSTERED", "COALESCE", "COLUMN", "COMMIT",
                     "COMPUTE", "CONTAINS", "CONTAINSTABLE", "CONTINUE", "CONVERT", "CURRENT", "CURRENT_TIME",
                     "CURSOR", "DATABASE", "DBCC", "DEALLOCATE", "DECLARE", "DENY", "DISK", "DISTRIBUTED",
                     "DOUBLE", "DUMP", "ERRLVL", "ESCAPE", "EXEC", "EXECUTE", "EXIT", "EXTERNAL", "FETCH",
                     "FILE", "FILLFACTOR", "FOREIGN", "FREETEXT", "FREETEXTTABLE", "FUNCTION", "GOTO",
                     "GRANT", "HOLDLOCK", "IDENTITY", "IDENTITY_INSERT", "IDENTITYCOL", "IF", "INDEX", "KEY",
                     "KILL", "LINENO", "LOAD", "MERGE", "NATIONAL", "NOCHECK", "NONCLUSTERED", "NULLIF", "OF",
                     "OFF", "OFFSETS", "OPEN", "OPENDATASOURCE", "OPENQUERY", "OPENROWSET", "OPENXML",
                     "PIVOT", "PLAN", "PRECISION", "PRINT", "PROC", "PROCEDURE", "PUBLIC", "RAISERROR",
                     "READ", "READTEXT", "RECONFIGURE", "REFERENCES", "REPLICATION", "RESTORE", "RESTRICT",
                     "RETURN", "REVERT", "REVOKE", "ROLLBACK", "ROWCOUNT", "ROWGUIDCOL", "RULE", "SAVE",
                     "SCHEMA", "SECURITYAUDIT", "SEMANTICKEYPHRASETABLE", "SEMANTICSIMILARITYDETAILSTABLE",
                     "SEMANTICSIMILARITYTABLE", "SETUSER", "SHUTDOWN", "SOME", "STATISTICS", "TABLESAMPLE",
                     "TEXTSIZE", "TO", "TRAN", "TRANSACTION", "TRIGGER", "TRUNCATE", "TRY_CONVERT", "TSEQUAL",
                     "UNIQUE", "UNPIVOT", "UPDATETEXT", "USE", "VARYING", "VIEW", "WAITFOR", "WHILE",
                     "WRITETEXT"):
            cases += [
                (f"Alpha AS {word}", []),
                (f"Alpha AS {word.lower()}", []),
                (f"Alpha {word}", []),
                (f"{word}.Beta", []),
                (f"Alpha.{word}", []),
                (f"Alpha + 1 AS {word}", []),
                (f"{word} + 1 AS x", []),
                (f"Alpha AS [{word}]", [word]),
                (f"Alpha [{word}]", [word]),
                (f"[{word}].Beta", ["Beta"]),
                (f"Alpha.[{word}]", [word]),
            ]
        for projection, expected in cases:
            with self.subTest(projection=projection):
                self.assertEqual(sourceline._select_list(f"SELECT {projection} FROM Fact"), expected)

    def test_select_list_every_reserved_keyword_fails_closed_unbracketed(self):
        # Independent literal copy of Microsoft's "Reserved Keywords (Transact-SQL)" table
        # (WITHIN GROUP as WITHIN and GROUP), all but FROM; never derived from sourceline._RESERVED.
        reserved = (
            "ADD", "ALL", "ALTER", "AND", "ANY", "AS", "ASC", "AUTHORIZATION", "BACKUP", "BEGIN",
            "BETWEEN", "BREAK", "BROWSE", "BULK", "BY", "CASCADE", "CASE", "CHECK", "CHECKPOINT", "CLOSE",
            "CLUSTERED", "COALESCE", "COLLATE", "COLUMN", "COMMIT", "COMPUTE", "CONSTRAINT", "CONTAINS",
            "CONTAINSTABLE", "CONTINUE", "CONVERT", "CREATE", "CROSS", "CURRENT", "CURRENT_DATE",
            "CURRENT_TIME", "CURRENT_TIMESTAMP", "CURRENT_USER", "CURSOR", "DATABASE", "DBCC",
            "DEALLOCATE", "DECLARE", "DEFAULT", "DELETE", "DENY", "DESC", "DISK", "DISTINCT",
            "DISTRIBUTED", "DOUBLE", "DROP", "DUMP", "ELSE", "END", "ERRLVL", "ESCAPE", "EXCEPT", "EXEC",
            "EXECUTE", "EXISTS", "EXIT", "EXTERNAL", "FETCH", "FILE", "FILLFACTOR", "FOR", "FOREIGN",
            "FREETEXT", "FREETEXTTABLE", "FULL", "FUNCTION", "GOTO", "GRANT", "GROUP", "HAVING",
            "HOLDLOCK", "IDENTITY", "IDENTITY_INSERT", "IDENTITYCOL", "IF", "IN", "INDEX", "INNER",
            "INSERT", "INTERSECT", "INTO", "IS", "JOIN", "KEY", "KILL", "LEFT", "LIKE", "LINENO", "LOAD",
            "MERGE", "NATIONAL", "NOCHECK", "NONCLUSTERED", "NOT", "NULL", "NULLIF", "OF", "OFF",
            "OFFSETS", "ON", "OPEN", "OPENDATASOURCE", "OPENQUERY", "OPENROWSET", "OPENXML", "OPTION",
            "OR", "ORDER", "OUTER", "OVER", "PERCENT", "PIVOT", "PLAN", "PRECISION", "PRIMARY", "PRINT",
            "PROC", "PROCEDURE", "PUBLIC", "RAISERROR", "READ", "READTEXT", "RECONFIGURE", "REFERENCES",
            "REPLICATION", "RESTORE", "RESTRICT", "RETURN", "REVERT", "REVOKE", "RIGHT", "ROLLBACK",
            "ROWCOUNT", "ROWGUIDCOL", "RULE", "SAVE", "SCHEMA", "SECURITYAUDIT", "SELECT",
            "SEMANTICKEYPHRASETABLE", "SEMANTICSIMILARITYDETAILSTABLE", "SEMANTICSIMILARITYTABLE",
            "SESSION_USER", "SET", "SETUSER", "SHUTDOWN", "SOME", "STATISTICS", "SYSTEM_USER", "TABLE",
            "TABLESAMPLE", "TEXTSIZE", "THEN", "TO", "TOP", "TRAN", "TRANSACTION", "TRIGGER", "TRUNCATE",
            "TRY_CONVERT", "TSEQUAL", "UNION", "UNIQUE", "UNPIVOT", "UPDATE", "UPDATETEXT", "USE", "USER",
            "VALUES", "VARYING", "VIEW", "WAITFOR", "WHEN", "WHERE", "WHILE", "WITH", "WITHIN",
            "WRITETEXT",
        )
        for word in reserved:
            for projection in (f"Alpha AS {word}", f"Alpha {word}", f"Alpha.{word}",
                               f"CAST(a AS {word}) AS b"):
                with self.subTest(projection=projection):
                    self.assertEqual(sourceline._select_list(f"SELECT {projection} FROM Fact"), [])

    def test_select_list_as_inside_identifier_is_no_alias_keyword(self):
        # AS ending an identifier (Price$AS, @AS, #AS) is part of the name, not the alias keyword.
        cases = [
            ("Beta+Price$AS AS total", ["total"]),
            ("Beta+Price$AS total", []),
            ("Beta+Price$AS AS [total]", ["total"]),
            ("Beta+Price$As aS [Grand Total]", ["Grand Total"]),
            ("Beta+@AS AS total", ["total"]),
            ("Beta+@as As total", ["total"]),
            ("Beta+@aS total", []),
            ("Beta+#AS AS total", ["total"]),
            ("Beta+#As AS [total]", ["total"]),
            ("Beta+#as total", []),
            ("Beta+@As+#aS+Price$as AS total", ["total"]),
        ]
        for projection, expected in cases:
            with self.subTest(projection=projection):
                self.assertEqual(sourceline._select_list(f"SELECT {projection} FROM Fact"), expected)

    def test_select_list_collate_takes_one_collation_name(self):
        cases = [
            ("Beta COLLATE Latin1_General_CI_AS AS b", ["b"]),
            ("t.Beta COLLATE SQL_Latin1_General_CP1_CI_AS AS [B b]", ["B b"]),
            ("COALESCE(Beta COLLATE Latin1_General_CI_AS, Gamma) AS b", ["b"]),
            ("Beta COLLATE Latin1_General_CI_AS + Gamma AS b", ["b"]),
            ("Beta COLLATE 1 AS b", []),
            ("Beta COLLATE NULL AS b", []),
            ("Beta COLLATE (Gamma+1) AS b", []),
            ("Beta COLLATE Gamma+1 AS b", ["b"]),  # COLLATE Gamma, then + 1
            ("Beta COLLATE AS b", []),
            ("Beta COLLATE", []),
            ("COALESCE(Beta COLLATE) AS b", []),
            ("Beta COLLATE [Latin1_General_CI_AS] AS b", []),
            ("Beta COLLATE Latin1_General[CI_AS] AS b", []),
            ("Beta COLLATE [Latin1]_General_CI_AS AS b", []),
            ("Beta COLLATE Latin1_General_CI_AS.x AS b", []),
            ("Beta COLLATE Latin1_General_CI_AS() AS b", []),
            ("Beta COLLATE @c AS b", []),
            ("Beta COLLATE WHERE AS b", []),
            ("Beta COLLATE Latin1_General_CI_AS Gamma AS b", []),
            ("COLLATE Latin1_General_CI_AS AS b", []),
        ]
        for projection, expected in cases:
            with self.subTest(projection=projection):
                self.assertEqual(sourceline._select_list(f"SELECT {projection} FROM Fact"), expected)

    def test_expr_complete_depth_cap_fails_closed(self):
        self.assertFalse(sourceline._expr_complete("(" * 65 + "a" + ")" * 65))
        self.assertTrue(sourceline._expr_complete("(" * 64 + "a" + ")" * 64))
        self.assertFalse(sourceline._window_complete(["ORDER", "BY", "b"], level=65))
        # Cumulative across OVER bodies: 64 total open levels pass, 65 fail.
        for outer in (0, 1, 32, 63):
            for inner, ok in ((63 - outer, True), (64 - outer, False)):
                expr = ("(" * outer + "SUM(a) OVER (ORDER BY " + "(" * inner + "b" + ")" * inner
                        + ")" + ")" * outer)
                with self.subTest(outer=outer, inner=inner):
                    self.assertIs(sourceline._expr_complete(expr), ok)
        self.assertTrue(sourceline._window_complete(["ORDER", "BY"] + ["("] * 63 + ["b"] + [")"] * 63, level=1))
        self.assertFalse(sourceline._window_complete(["ORDER", "BY"] + ["("] * 64 + ["b"] + [")"] * 64, level=1))
        self.assertTrue(sourceline._expr_complete("SUM(a) OVER (ORDER BY " * 64 + "b" + ")" * 64))
        self.assertFalse(sourceline._expr_complete("SUM(a) OVER (ORDER BY " * 65 + "b" + ")" * 65))
        # Reserved scalar calls never take zero arguments; GETDATE() still does.
        for name in ("COALESCE", "NULLIF", "CONVERT", "LEFT", "right", "Try_Convert"):
            with self.subTest(name=name):
                self.assertFalse(sourceline._expr_complete(f"{name}()"))
                self.assertFalse(sourceline._expr_complete(f"{name} ( )"))
        self.assertTrue(sourceline._expr_complete("GETDATE()"))
        self.assertTrue(sourceline._expr_complete("COALESCE(GETDATE(), 1)"))
        self.assertEqual(sourceline._unwrap_parens("(" * 65 + "a" + ")" * 65), "")
        self.assertEqual(sourceline._unwrap_parens("-(" * 3 + "a" + ")" * 3), "a")

    def test_repeated_cast_type_lookahead_is_bounded(self):
        # Each CAST type's (p, s) lookahead must not copy or scan the rest of the expression:
        # a tail copy per CAST made 40000 repeated CASTs quadratic (billions of element copies).
        import time
        cast = "CAST(a AS decimal(10, 2))"
        for expr, expected in ((" + ".join([cast] * 40000), True),
                               (" + ".join([cast] * 40000) + " + CAST(a AS decimal(10, 2, 3))", False),
                               (" + ".join([cast] * 40000) + " + CAST(a AS decimal(10", False)):
            with self.subTest(tail=expr[-30:]):
                start = time.perf_counter()
                self.assertIs(sourceline._expr_complete(expr), expected)
                self.assertLess(time.perf_counter() - start, 5.0)
        self.assertEqual(sourceline._select_list(f"SELECT {' + '.join([cast] * 2000)} AS x FROM Fact"), ["x"])

    def test_pbir_inner_restores_stored_spelling_for_raw_kind_only(self):
        from pbz import tokens
        tm = tokens.TokenMap(self.tmp.name)
        full = '"https:\\/\\/x"'
        for kind, shown in (("raw", "https:\\/\\/x"), ("mystery", "https://x")):
            with self.subTest(kind=kind):
                tok = f"«payload:{kind}#1»"
                tm.data["tokens"][tok] = {"label": f"payload:{kind}", "kind": kind,
                                          "value": "https://x", "raws": {"pbir_full": full}}
                self.assertEqual(tokens.detokenize_pbir(f"x {tok} y", tm), (f"x {shown} y", []))

    def test_native_sql_balances_database_call(self):
        secret_server = "ServerSecretXYZ"
        secret_db = "DatabaseSecretXYZ"
        queries = {
            "Parsed": (
                f'let Source = Value.NativeQuery(Sql.Database("{secret_server}", "{secret_db}"), '
                '"SELECT Alpha, Beta FROM Fact", null, [EnableFolding=true]) in Source'
            ),
            "Combined": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT COALESCE(Alpha, Beta) AS Combined, Gamma FROM Fact") in Source'
            ),
            "Nested": (
                'let Source = Value.NativeQuery(Sql.Database("ser,ver(1)", "db"), '
                '"SELECT Kept FROM Fact") in Source'
            ),
            "Quoted": (
                'let Source = Value.NativeQuery(Sql.Database(ServerName, "db"), '
                '"SELECT \'Alpha\' AS Name FROM Fact") in Source'
            ),
            "Comment": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT Alpha -- note FROM Fact") in Source'
            ),
            "Block": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT Alpha /* note */ FROM Fact") in Source'
            ),
            "Tokenized": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT «lit#1», Alpha FROM Fact") in Source'
            ),
            "NonSelect": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"UPDATE Fact SET Alpha = 1") in Source'
            ),
            "InsertSelect": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"INSERT INTO dst SELECT Amount FROM Sales") in Source'
            ),
            "Tripled": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"""SELECT Amount FROM Sales""") in Source'
            ),
            "EscapedQuote": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT #(0022)Amount#(0022) FROM Sales") in Source'
            ),
            "Concat": (
                'let Source = Value.NativeQuery(Sql.Database("s", "d"), '
                '"SELECT Amount FROM Sales" & «lit#1») in Source'
            ),
            "Plain": (
                'let Source = Sql.Database("s", "d") in Source'
            ),
        }
        blocks = []
        for name, source in queries.items():
            blocks.append(
                f"table {name}\n"
                f"\tpartition {name} = m\n"
                f"\t\tmode: import\n"
                f"\t\tsource =\n\t\t\t\t{source}\n"
            )
        mdef = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n")
        for block in blocks:
            first = block.splitlines()[0].split()[1]
            _write(os.path.join(mdef, "tables", first + ".tmdl"), block)
        report = sourceline.native_sql(self.ws, self.project)
        by_table = {item["table"]: item for item in report["native_sql"]}
        blob = json.dumps(report)
        self.assertNotIn(secret_server, blob)
        self.assertNotIn(secret_db, blob)
        parsed = by_table["Parsed"]
        self.assertEqual(parsed["status"], "PARSED")
        self.assertEqual(parsed["columns"], ["Alpha", "Beta"])
        nested = by_table["Nested"]
        self.assertEqual(nested["status"], "PARSED")
        self.assertEqual(nested["columns"], ["Kept"])
        self.assertEqual(by_table["Quoted"]["status"], "PARSED")
        self.assertEqual(by_table["Quoted"]["columns"], [])
        self.assertEqual(by_table["Comment"]["status"], "PARSED")
        self.assertEqual(by_table["Comment"]["columns"], [])
        self.assertEqual(by_table["Block"]["status"], "PARSED")
        self.assertEqual(by_table["Block"]["columns"], [])
        self.assertEqual(by_table["Tokenized"]["status"], "OPAQUE")
        self.assertNotIn("columns", by_table["Tokenized"])
        self.assertNotIn("«lit#1»", blob)
        self.assertEqual(by_table["NonSelect"]["status"], "OPAQUE")
        self.assertEqual(by_table["InsertSelect"]["status"], "OPAQUE")
        self.assertNotIn("columns", by_table["InsertSelect"])
        self.assertNotIn("Amount", json.dumps(by_table["InsertSelect"]))
        self.assertEqual(by_table["Tripled"]["status"], "OPAQUE")
        self.assertNotIn("columns", by_table["Tripled"])
        self.assertNotIn("Amount", json.dumps(by_table["Tripled"]))
        self.assertEqual(by_table["EscapedQuote"]["status"], "OPAQUE")
        self.assertNotIn("columns", by_table["EscapedQuote"])
        self.assertNotIn("Amount", json.dumps(by_table["EscapedQuote"]))
        self.assertEqual(by_table["Concat"]["status"], "OPAQUE")
        self.assertNotIn("columns", by_table["Concat"])
        self.assertNotIn("Amount", json.dumps(by_table["Concat"]))
        self.assertEqual(by_table["Plain"]["status"], "OPAQUE")
        self.assertEqual(by_table["Combined"]["status"], "PARSED")
        self.assertEqual(by_table["Combined"]["columns"], ["Combined", "Gamma"])

    def test_native_sql_record_lookup_is_one_argument(self):
        source = (
            'let Source = Value.NativeQuery(Source{[Schema="x",Item="y"]}[Data], '
            '"select Amount from Sales") in Source'
        )
        block = (
            "table Lookup\n"
            "\tpartition Lookup = m\n"
            "\t\tmode: import\n"
            f"\t\tsource =\n\t\t\t\t{source}\n"
        )
        mdef = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n")
        _write(os.path.join(mdef, "tables", "Lookup.tmdl"), block)
        report = sourceline.native_sql(self.ws, self.project)
        blob = json.dumps(report)
        self.assertNotIn("select Amount from Sales", blob)
        self.assertNotIn('Schema="x"', blob)
        self.assertNotIn('Item="y"', blob)
        self.assertEqual(len(report["native_sql"]), 1)
        item = report["native_sql"][0]
        self.assertEqual(item["status"], "PARSED")
        self.assertEqual(item["columns"], ["Amount"])
        for name in ("Schema", "Item", "y"):
            self.assertNotIn(name, item["columns"])
        self.assertNotIn("server", item)
        self.assertNotIn("database", item)

    def _native_report(self, sources: dict[str, str]) -> dict:
        mdef = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), "model Model\n")
        for name, source in sources.items():
            indented = "\n".join("\t\t\t\t" + line for line in source.split("\n"))
            _write(
                os.path.join(mdef, "tables", name + ".tmdl"),
                f"table {name}\n"
                f"\tpartition {name} = m\n"
                "\t\tmode: import\n"
                f"\t\tsource =\n{indented}\n",
            )
        with patch("pbz.sourceline.dpapi.load_key", return_value=NATIVE_KEY):
            return sourceline.native_sql(self.ws, self.project)

    def _run_native_cases(self, cases) -> None:
        # Each case: (table, source, expected, forbidden). Expected is None for an
        # absent partition, else (status, columns or None, server, database) where
        # server and database are raw synthetic values, "OPAQUE", or None when the
        # field must be absent. Forbidden markers must appear neither raw nor as
        # their protected HMAC anywhere in the JSON report.
        report = self._native_report({case[0]: case[1] for case in cases})
        by_table = {item["table"]: item for item in report["native_sql"]}
        blob = json.dumps(report)
        for name, _source, expected, forbidden in cases:
            with self.subTest(case=name):
                if expected is None:
                    self.assertNotIn(name, by_table)
                else:
                    status, columns, server, database = expected
                    item = {"table": name, "partition": name, "status": status}
                    if columns is not None:
                        item["columns"] = columns
                    for field, raw in (("server", server), ("database", database)):
                        if raw is None:
                            continue
                        if raw == "OPAQUE":
                            item[field] = "OPAQUE"
                        else:
                            item[field] = dpapi.hmac_hex(NATIVE_KEY, raw)
                            self.assertNotIn(raw, blob)
                    self.assertEqual(by_table.get(name), item)
                for marker in forbidden:
                    self.assertNotIn(marker, blob)
                    self.assertNotIn(dpapi.hmac_hex(NATIVE_KEY, marker), blob)

    def test_native_sql_fake_only_partitions_are_absent(self):
        self._run_native_cases([
            ("LineFake",
             'let // Value.NativeQuery(Sql.Database("FakeLineSrv", "FakeLineDb"), '
             '"SELECT FakeLineCol FROM Fact")\nSource = 1 in Source',
             None, ("FakeLineCol", "FakeLineSrv", "FakeLineDb")),
            ("BlockFake",
             'let /* Value.NativeQuery(Sql.Database("FakeBlockSrv", "FakeBlockDb"), '
             '"SELECT FakeBlockCol FROM Fact") */ Source = 1 in Source',
             None, ("FakeBlockCol", "FakeBlockSrv", "FakeBlockDb")),
            ("StringFake",
             'let Note = "Value.NativeQuery(Sql.Database(""FakeStringSrv"", ""FakeStringDb""), '
             '""SELECT FakeStringCol FROM Fact"")", Source = 1 in Source',
             None, ("FakeStringCol", "FakeStringSrv", "FakeStringDb")),
            ("StringDbOnly",
             'let Note = "Sql.Database(""FakeStrOnlySrv"", ""FakeStrOnlyDb"")", Source = 1 in Source',
             None, ("FakeStrOnlySrv", "FakeStrOnlyDb")),
            ("QuotedFake",
             'let Source = #"Value.NativeQuery"(#"Sql.Database"("FakeQuotedSrv", "FakeQuotedDb"), '
             '"SELECT FakeQuotedCol FROM Fact") in Source',
             None, ("FakeQuotedCol", "FakeQuotedSrv", "FakeQuotedDb")),
            ("BracketFake",
             'let Source = Holder[NativeQuery](Holder[Sql.Database]("FakeBracketSrv", "FakeBracketDb"), '
             '"SELECT FakeBracketCol FROM Fact") in Source',
             None, ("FakeBracketCol", "FakeBracketSrv", "FakeBracketDb")),
            ("LongerFake",
             'let A = MyNativeQuery(MySql.Database("FakeLongSrv", "FakeLongDb"), '
             '"SELECT FakeLongCol FROM Fact"), '
             'B = NativeQueryExtra(Sql.DatabaseExtra("FakeLongSrvB", "FakeLongDbB"), '
             '"SELECT FakeLongColB FROM Fact") in A',
             None, ("FakeLongCol", "FakeLongSrv", "FakeLongDb",
                    "FakeLongColB", "FakeLongSrvB", "FakeLongDbB")),
            ("LongerQualified",
             'let Source = Value.NativeQueryExtra(Sql.DatabaseExtra("FakeLongQSrv", "FakeLongQDb"), '
             '"SELECT FakeLongQCol FROM Fact") in Source',
             None, ("FakeLongQCol", "FakeLongQSrv", "FakeLongQDb")),
            ("SpacedFake",
             'let Source = Value . NativeQuery(Sql . Database("FakeSpacedSrv", "FakeSpacedDb"), '
             '"SELECT FakeSpacedCol FROM Fact") in Source',
             None, ("FakeSpacedCol", "FakeSpacedSrv", "FakeSpacedDb")),
            ("LowerFake",
             'let Source = value.nativequery(sql.database("FakeLowerSrv", "FakeLowerDb"), '
             '"SELECT FakeLowerCol FROM Fact") in Source',
             None, ("FakeLowerCol", "FakeLowerSrv", "FakeLowerDb")),
            ("LowerMixed",
             'let Source = Value.Nativequery(Sql.database("FakeLowerMixSrv", "FakeLowerMixDb"), '
             '"SELECT FakeLowerMixCol FROM Fact") in Source',
             None, ("FakeLowerMixCol", "FakeLowerMixSrv", "FakeLowerMixDb")),
        ])

    def test_native_sql_comment_only_sql_database_class_level(self):
        # Class-level assertion, labeled independently: non-code text must not be
        # treated as a binding source description, here through Sql.Database
        # alone rather than through the NativeQuery reproduction.
        self._run_native_cases([
            ("CommentDbOnly",
             'let /* Sql.Database("FakeOnlySrv", "FakeOnlyDb") */ Source = 1 in Source',
             None, ("FakeOnlySrv", "FakeOnlyDb")),
        ])

    def test_native_sql_fake_then_real_shadowing(self):
        self._run_native_cases([
            ("LineShadow",
             'let // Value.NativeQuery(Sql.Database("FakeShadowSrv", "FakeShadowDb"), '
             '"SELECT FakeShadowCol FROM Fact")\n'
             'Source = Value.NativeQuery(Sql.Database("RealShadowSrv", "RealShadowDb"), '
             '"SELECT RealShadowCol FROM Fact") in Source',
             ("PARSED", ["RealShadowCol"], "RealShadowSrv", "RealShadowDb"),
             ("FakeShadowCol", "FakeShadowSrv", "FakeShadowDb")),
            ("BlockShadow",
             'let /* Value.NativeQuery(Sql.Database("FakeBlockShadowSrv", "FakeBlockShadowDb"), '
             '"SELECT FakeBlockShadowCol FROM Fact") */ '
             'Source = Value.NativeQuery(Sql.Database("RealBlockShadowSrv", "RealBlockShadowDb"), '
             '"SELECT RealBlockShadowCol FROM Fact") in Source',
             ("PARSED", ["RealBlockShadowCol"], "RealBlockShadowSrv", "RealBlockShadowDb"),
             ("FakeBlockShadowCol", "FakeBlockShadowSrv", "FakeBlockShadowDb")),
            ("FakeDbThenReal",
             'let /* Sql.Database("FakeDbSrv", "FakeDbDb") */ '
             'Source = Value.NativeQuery(Sql.Database("RealDbSrv", "RealDbDb"), '
             '"SELECT RealDbCol FROM Fact") in Source',
             ("PARSED", ["RealDbCol"], "RealDbSrv", "RealDbDb"),
             ("FakeDbSrv", "FakeDbDb")),
            ("CommentFakeRealDb",
             'let /* Value.NativeQuery(Sql.Database("FakeMixSrv", "FakeMixDb"), '
             '"SELECT FakeMixCol FROM Fact") */ '
             'Source = Sql.Database("RealMixSrv", "RealMixDb") in Source',
             ("OPAQUE", None, "RealMixSrv", "RealMixDb"),
             ("FakeMixCol", "FakeMixSrv", "FakeMixDb")),
            ("FakeDbRealQuery",
             'let /* Sql.Database("FakeQueryDbSrv", "FakeQueryDbDb") */ '
             'Source = Value.NativeQuery(Source, "SELECT RealFakeDbCol FROM Fact") in Source',
             ("PARSED", ["RealFakeDbCol"], None, None),
             ("FakeQueryDbSrv", "FakeQueryDbDb")),
            ("LowerRealDb",
             'let Source = value.nativequery(Sql.Database("RealLowerSrv", "RealLowerDb"), '
             '"SELECT FakeLowerRealCol FROM Fact") in Source',
             ("OPAQUE", None, "RealLowerSrv", "RealLowerDb"),
             ("FakeLowerRealCol",)),
            ("BracketRealDb",
             'let Source = Holder[NativeQuery](Sql.Database("RealBracketSrv", "RealBracketDb"), '
             '"SELECT FakeBracketRealCol FROM Fact") in Source',
             ("OPAQUE", None, "RealBracketSrv", "RealBracketDb"),
             ("FakeBracketRealCol",)),
        ])

    def test_native_sql_sql_database_argument_bounds(self):
        self._run_native_cases([
            ("LitNonlitLater",
             'let Source = Value.NativeQuery(Sql.Database("FirstLitSrv", DbName), '
             '"SELECT RealLitCol FROM Fact"), '
             'Other = Sql.Database("LaterLitSrv", "LaterLitDb") in Source',
             ("PARSED", ["RealLitCol"], "LaterLitSrv", "LaterLitDb"),
             ("FirstLitSrv",)),
            ("ConcatFirstLater",
             'let Source = Value.NativeQuery(Sql.Database("ConcatFirstSrv" & "ConcatFirstTail", '
             '"ConcatFirstDb"), "SELECT RealConcatFirstCol FROM Fact"), '
             'Other = Sql.Database("LaterConcatFirstSrv", "LaterConcatFirstDb") in Source',
             ("PARSED", ["RealConcatFirstCol"], "LaterConcatFirstSrv", "LaterConcatFirstDb"),
             ("ConcatFirstSrv", "ConcatFirstTail", "ConcatFirstDb")),
            ("ConcatSecondLater",
             'let Source = Value.NativeQuery(Sql.Database("ConcatSecondSrv", '
             '"ConcatSecondDb" & "ConcatSecondTail"), "SELECT RealConcatSecondCol FROM Fact"), '
             'Other = Sql.Database("LaterConcatSecondSrv", "LaterConcatSecondDb") in Source',
             ("PARSED", ["RealConcatSecondCol"], "LaterConcatSecondSrv", "LaterConcatSecondDb"),
             ("ConcatSecondSrv", "ConcatSecondDb", "ConcatSecondTail")),
            ("InvalidDbThenValid",
             'let A = Sql.Database("InvalidDbSrv", DbName), '
             'B = Sql.Database("ValidDbSrv", "ValidDbDb") in B',
             ("OPAQUE", None, "ValidDbSrv", "ValidDbDb"),
             ("InvalidDbSrv",)),
            ("UnrelatedQuoted",
             'let A = Sql.Database("UnrelSrv", DbName), '
             'Note = {"BorrowedSrv", "BorrowedDb"} in A',
             ("OPAQUE", None, None, None),
             ("UnrelSrv", "BorrowedSrv", "BorrowedDb")),
            ("EscapedQuotes",
             'let Source = Value.NativeQuery(Sql.Database("RealEsc""Srv", "RealEsc""Db"), '
             '"SELECT RealEscCol FROM Fact") in Source',
             ("PARSED", ["RealEscCol"], 'RealEsc"Srv', 'RealEsc"Db'),
             ('RealEsc""Srv', 'RealEsc""Db')),
            ("LitNonlitOnly",
             'let Source = Value.NativeQuery(Sql.Database("OnlyLitSrv", DbName), '
             '"SELECT RealOnlyLitCol FROM Fact") in Source',
             ("PARSED", ["RealOnlyLitCol"], None, None),
             ("OnlyLitSrv",)),
            ("NonliteralDb",
             'let Source = Value.NativeQuery(Sql.Database(ServerName, DbName), '
             '"SELECT RealNonlitCol FROM Fact") in Source',
             ("PARSED", ["RealNonlitCol"], None, None),
             ()),
            ("QuotedTokenDb",
             'let Source = Value.NativeQuery(Sql.Database("«lit#7»", "«lit#8»"), '
             '"SELECT RealTokenDbCol FROM Fact") in Source',
             ("PARSED", ["RealTokenDbCol"], "OPAQUE", "OPAQUE"),
             ("«lit#7»", "«lit#8»")),
            ("SpacedDbRealQuery",
             'let Source = Value.NativeQuery(Sql . Database("SpacedDbSrv", "SpacedDbDb"), '
             '"SELECT RealSpacedDbCol FROM Fact") in Source',
             ("PARSED", ["RealSpacedDbCol"], None, None),
             ("SpacedDbSrv", "SpacedDbDb")),
        ])

    def test_native_sql_real_call_controls(self):
        self._run_native_cases([
            ("BareNative",
             'let Source = NativeQuery(Sql.Database("RealBareSrv", "RealBareDb"), '
             '"SELECT RealBareCol FROM Fact") in Source',
             ("PARSED", ["RealBareCol"], "RealBareSrv", "RealBareDb"),
             ()),
            ("NameCommentParen",
             'let Source = Value.NativeQuery /* note */ '
             '(Sql.Database("RealNameCommentSrv", "RealNameCommentDb"), '
             '"SELECT RealNameCommentCol FROM Fact") in Source',
             ("PARSED", ["RealNameCommentCol"], "RealNameCommentSrv", "RealNameCommentDb"),
             ()),
            ("ArgsComments",
             'let Source = Value.NativeQuery(Sql.Database("RealArgCommentSrv", "RealArgCommentDb") '
             '/* note */, /* note */ "SELECT RealArgCommentCol FROM Fact" /* note */) in Source',
             ("PARSED", ["RealArgCommentCol"], "RealArgCommentSrv", "RealArgCommentDb"),
             ()),
            ("SqlMarkers",
             'let Source = Value.NativeQuery(Sql.Database("RealMarkerSrv", "RealMarkerDb"), '
             '"SELECT RealMarkerCol FROM Fact WHERE Note = \'NativeQuery( /* marker */ // marker\'") '
             'in Source',
             ("PARSED", ["RealMarkerCol"], "RealMarkerSrv", "RealMarkerDb"),
             ()),
            ("InvalidNativeThenValid",
             'let A = Value.NativeQuery(Sql.Database("FirstNativeSrv", "FirstNativeDb"), '
             '"SELECT FakeInvalidCol FROM Fact" & Suffix), '
             'Source = Value.NativeQuery(Sql.Database("RealValidSrv", "RealValidDb"), '
             '"SELECT RealValidCol FROM Fact") in Source',
             ("PARSED", ["RealValidCol"], "FirstNativeSrv", "FirstNativeDb"),
             ("FakeInvalidCol", "RealValidSrv", "RealValidDb")),
            ("CommentDbName",
             'let Source = Value.NativeQuery(Sql.Database /* note */ '
             '("CommentNameSrv", "CommentNameDb"), '
             '"SELECT RealCommentNameCol FROM Fact") in Source',
             ("PARSED", ["RealCommentNameCol"], None, None),
             ("CommentNameSrv", "CommentNameDb")),
            ("CommentDbBefore",
             'let Source = Value.NativeQuery(Sql.Database(/* note */ '
             '"CommentBeforeSrv", "CommentBeforeDb"), '
             '"SELECT RealCommentBeforeCol FROM Fact") in Source',
             ("PARSED", ["RealCommentBeforeCol"], None, None),
             ("CommentBeforeSrv", "CommentBeforeDb")),
            ("CommentDbBetween",
             'let Source = Value.NativeQuery(Sql.Database("CommentBetweenSrv" /* note */, '
             '"CommentBetweenDb"), "SELECT RealCommentBetweenCol FROM Fact") in Source',
             ("PARSED", ["RealCommentBetweenCol"], None, None),
             ("CommentBetweenSrv", "CommentBetweenDb")),
            ("CommentDbAfterComma",
             'let Source = Value.NativeQuery(Sql.Database("CommentAfterSrv", /* note */ '
             '"CommentAfterDb"), "SELECT RealCommentAfterCol FROM Fact") in Source',
             ("PARSED", ["RealCommentAfterCol"], None, None),
             ("CommentAfterSrv", "CommentAfterDb")),
        ])

    def test_m_numeric_range(self):
        self.assertEqual([(tok.kind, tok.text) for tok in lexers.lex_m("{1..10}")],
                         [("op", "{"), ("num", "1"), ("op", ".."), ("num", "10"), ("op", "}")])

    def test_native_sql_lexer_tokenization_controls(self):
        tokens = [(tok.kind, tok.text) for tok in lexers.lex_m(
            'Value.NativeQuery Sql.Database MyNativeQuery #"NativeQuery" Holder[NativeQuery]')
            if tok.kind != "ws"]
        self.assertEqual(tokens, [
            ("ident", "Value.NativeQuery"),
            ("ident", "Sql.Database"),
            ("ident", "MyNativeQuery"),
            ("qident", '#"NativeQuery"'),
            ("ident", "Holder"),
            ("bracket", "[NativeQuery]"),
        ])

    def _many_mapping(self, n: int) -> list[dict]:
        """n model columns that all come from Sales.Amount, each through its own step."""
        return [{"table": "Sales", "column": f"Col{i:02d}", "source": "Amount",
                 "origin": f"renamed from Amount in Step{i:02d}"} for i in range(n)]

    @staticmethod
    def _wide_lineage(n_deps: int, n_visuals: int):
        def lineage(ws, project, ref, direction, depth):
            node = {"object": ref,
                    "children": [{"object": f"[Dep{i:02d}]"} for i in range(n_deps)],
                    "used_in": {f"page{i:02d}/visual{i:02d}": [] for i in range(n_visuals)}}
            return {"verb": "lineage", "trees": [node]}
        return lineage

    def test_from_source_discloses_totals_past_caps(self):
        rows = self._many_mapping(25)
        with mock.patch.object(sourceline, "_mapping", return_value=rows), \
                mock.patch.object(sourceline.unused, "lineage", side_effect=self._wide_lineage(1, 1)):
            out = sourceline.from_source(self.ws, self.project, "Sales", "Amount")
        self.assertEqual(len(out["trees"]), 5)
        self.assertEqual(out["trees_total"], 25)
        self.assertIs(out["trees_truncated"], True)
        self.assertEqual(len(out["columns"]), 25, "from_source columns are not capped")

    def test_from_source_under_caps_is_not_truncated(self):
        rows = self._many_mapping(3)
        with mock.patch.object(sourceline, "_mapping", return_value=rows), \
                mock.patch.object(sourceline.unused, "lineage", side_effect=self._wide_lineage(1, 1)):
            out = sourceline.from_source(self.ws, self.project, "Sales", "Amount")
        self.assertEqual((out["trees_total"], out["trees_truncated"]), (3, False))
        self.assertEqual(len(out["trees"]), 3)
        self.assertEqual(len(out["columns"]), 3)

    def test_impact_discloses_dependents_visuals_and_steps_past_caps(self):
        rows = self._many_mapping(25)
        with mock.patch.object(sourceline, "_mapping", return_value=rows), \
                mock.patch.object(sourceline.unused, "lineage", side_effect=self._wide_lineage(15, 14)):
            out = sourceline.impact(self.ws, self.project, "Amount", "remove")
        self.assertEqual(len(out["columns"]), 8)
        self.assertEqual(out["columns_total"], 25)
        self.assertIs(out["columns_truncated"], True)
        for obj in out["columns"]:
            self.assertEqual(len(obj["dependents"]), 12)
            self.assertEqual(obj["dependents_total"], 15)
            self.assertIs(obj["dependents_truncated"], True)
            self.assertEqual(len(obj["visuals"]), 12)
            self.assertEqual(obj["visuals_total"], 14)
            self.assertIs(obj["visuals_truncated"], True)
        self.assertEqual(len(out["steps"]), 20)
        self.assertEqual(out["steps_total"], 25)
        self.assertIs(out["steps_truncated"], True)

    def test_impact_under_caps_is_not_truncated(self):
        rows = self._many_mapping(2)
        with mock.patch.object(sourceline, "_mapping", return_value=rows), \
                mock.patch.object(sourceline.unused, "lineage", side_effect=self._wide_lineage(3, 2)):
            out = sourceline.impact(self.ws, self.project, "Amount", "remove")
        self.assertEqual((out["columns_total"], out["columns_truncated"]), (2, False))
        for obj in out["columns"]:
            self.assertEqual((obj["dependents_total"], obj["dependents_truncated"]), (3, False))
            self.assertEqual((obj["visuals_total"], obj["visuals_truncated"]), (2, False))
        self.assertEqual((out["steps_total"], out["steps_truncated"]), (2, False))

    def test_ci_lines_escape_github_and_azdo_separately(self):
        finding = {
            "rule": "RULE",
            "object": "A,B:C;D]E%\nF\rG",
            "where": "a;b]c,d:e%",
            "severity": "error",
            "message": LEAK,
            "expression": LEAK + " SUM(Sales[Amount])",
        }
        github = ciout._ci_lines("github", [finding])
        azdo = ciout._ci_lines("azdo", [finding])
        self.assertEqual(len(github), 1)
        self.assertEqual(len(azdo), 1)
        gline, aline = github[0], azdo[0]
        self.assertNotIn(LEAK, gline)
        self.assertNotIn(LEAK, aline)
        self.assertNotIn("SUM(Sales[Amount])", gline + aline)
        self.assertTrue(gline.startswith("::error file="))
        g_props, g_message = gline.split("::", 2)[1:]
        self.assertEqual(g_message, "RULE A,B:C;D]E%25%0AF%0DG")
        self.assertIn("file=a;b]c%2Cd%3Ae%25", g_props)
        self.assertIn("title=RULE", g_props)
        self.assertNotIn("%3B", gline)
        self.assertNotIn("%5D", gline)
        self.assertTrue(aline.startswith("##vso[task.logissue type=error;sourcepath="))
        a_message = aline.split("]", 1)[1]
        self.assertEqual(a_message, "RULE A,B:C%3BD%5DE%25%0AF%0DG")
        self.assertIn("sourcepath=a%3Bb%5Dc,d:e%25]", aline)
        self.assertNotIn("%3A", aline)
        self.assertNotIn("%2C", aline)
        literal = {"rule": "PCT", "object": "%0A", "where": "p", "severity": "error",
                   "expression": LEAK}
        pct = ciout._ci_lines("github", [literal])[0]
        self.assertEqual(pct.split("::", 2)[2], "PCT %250A")
        self.assertNotIn(LEAK, pct)


class HarnessHonestyClassTests(unittest.TestCase):
    """PKG-T2-14 class-level case: poisoned ambient state restored across suites."""

    def test_poisoned_ambient_state_restored_across_suites(self):
        outer = mock.patch.dict(os.environ)
        outer.start()
        self.addCleanup(outer.stop)
        sentinel = os.path.join(tempfile.gettempdir(), "pbz-sentinel-private-root")
        os.environ["PBZ_PRIVATE_ROOT"] = sentinel
        validator = validate.report_author

        def run_inner(case):
            stream = io.StringIO()
            result = unittest.TextTestRunner(stream=stream, verbosity=0).run(
                unittest.TestSuite([case]))
            self.assertTrue(result.wasSuccessful(), stream.getvalue())
            self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), sentinel)
            self.assertIs(validate.report_author, validator)

        run_inner(FollowupAuthorTests("test_expand_compact_dax_unit"))
        import test_recipe_paths

        run_inner(test_recipe_paths.RecipePathTests(
            "test_forbidden_second_step_refused_before_snapshot"))


class FollowupEnvRestoreProbeTests(unittest.TestCase):
    """T34-1 red probe: caller PBZ_PRIVATE_ROOT (including empty) survives cleanup."""

    def test_empty_caller_private_root_survives_author_cleanup(self):
        outer = mock.patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": ""})
        outer.start()
        self.addCleanup(outer.stop)
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(
            unittest.TestSuite([FollowupAuthorTests("test_expand_compact_dax_unit")]))
        self.assertTrue(result.wasSuccessful(), stream.getvalue())
        self.assertTrue("PBZ_PRIVATE_ROOT" in os.environ, "caller value was popped")
        self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), "")


class ScenarioSeparationProbeTests(unittest.TestCase):
    """T34-12 probe: independent scenarios are named tests or subTests."""

    def test_scenarios_are_separated(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "test_followup_author.py"), encoding="utf-8") as handle:
            author_src = handle.read()
        body = author_src.split("class ScenarioSeparationProbeTests")[0]
        self.assertIn("def test_script_duplicate_measure_is_refused", body)
        self.assertIn("def test_script_changed_apply_round_trip", body)
        unused = body.split("def test_unused_keeps_return_of_a_remaining_var")[1]
        unused = unused.split("\n    def test_")[0]
        self.assertIn("subTest", unused)
        with open(os.path.join(here, "test_followup_state.py"), encoding="utf-8") as handle:
            state_src = handle.read()
        self.assertIn("def test_save_state_serialization_failure_keeps_prior_state", state_src)


if __name__ == "__main__":
    unittest.main()
