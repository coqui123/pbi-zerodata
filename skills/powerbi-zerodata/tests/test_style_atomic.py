"""Offline checks that style edits parse every candidate, then commit once.

Run: python tests/test_style_atomic.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, style  # noqa: E402
from pbz import tmdl  # noqa: E402
from pbz.common import PbzError  # noqa: E402
from tests.test_a11y_atomic import assert_recovery_failure  # noqa: E402

MODEL = "model Model\n\tculture: en-US\n\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"


def _visual(name):
    return {"name": name, "position": {"x": 0, "y": 0, "width": 100, "height": 40},
            "visual": {"visualType": "card"}}


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


class StyleAtomicTests(unittest.TestCase):
    def _project(self, *, broken_visual=False, broken_page=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "model.tmdl"), MODEL)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        base = os.path.join(project.mirror_report, "definition", "pages")
        _write(os.path.join(base, "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "p1", "page.json"),
               "{" if broken_page else '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n')
        _write(os.path.join(base, "p1", "visuals", "v_ok", "visual.json"), json.dumps(_visual("v_ok")))
        _write(os.path.join(base, "p1", "visuals", "v_next", "visual.json"),
               "{" if broken_visual else json.dumps(_visual("v_next")))
        return ws, project

    # PKG-T4-03 T20-8
    def test_style_failed_restoration_requires_recovery(self):
        for canvas in (False, True):
            for transport in ("api", "cli", "mcp"):
                with self.subTest(canvas=canvas, transport=transport):
                    ws, project = self._project()
                    if canvas:
                        targets = self._second_canvas_page(project)
                        setting = "background.color=#123456"
                        invoke = lambda: style.run_canvas(ws, project, all_=True, sets=[setting])
                        argv, args = ["--canvas"], {"canvas": True}
                    else:
                        base = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
                        targets = {base / vid / "visual.json" for vid in ("v_ok", "v_next")}
                        setting = "title.show=true"
                        invoke = lambda: style.run(ws, project, page="Page", all_=True, sets=[setting])
                        argv, args = ["Page"], {"page": "Page"}
                    assert_recovery_failure(self, ws, targets, invoke, "style",
                                            [*argv, "--all", "--set", setting],
                                            {**args, "all": True, "set": [setting]}, transport)

    def test_later_write_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError("disk")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                style.run(ws, project, page="Page", all_=True, sets=["title.show=true"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_one_shot_failure_on_second_target_rolls_back(self):
        # Path-aware one-shot companion to the persistent-failure test above:
        # unrelated writes do not consume the fault, the first intended
        # visual.json mutation lands, and the fault fires exactly once on the
        # second distinct intended target so rollback must undo a real change.
        ws, project = self._project()
        before = _bytes(ws.mirror)
        base = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals")
        intended = {os.path.join(base, vid, "visual.json") for vid in ("v_ok", "v_next")}
        real = common.write_text
        attempted, successful, at_fault = [], [], {}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            attempted.append(str(path))
            distinct = list(dict.fromkeys(p for p in attempted if p in intended))
            if len(distinct) == 2 and "target" not in at_fault:
                at_fault["target"] = str(path)
                at_fault["attempted"] = list(attempted)
                at_fault["successful"] = list(successful)
                raise OSError("disk")
            result = real(path, text, bom, root=root)
            successful.append(str(path))
            return result

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                style.run(ws, project, page="Page", all_=True, sets=["title.show=true"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertIn("target", at_fault, "second intended target was never attempted")
        self.assertIn(at_fault["target"], intended)
        self.assertIn(at_fault["target"], at_fault["attempted"])
        landed = [p for p in at_fault["successful"] if p in intended]
        self.assertGreaterEqual(len(landed), 1, at_fault)
        self.assertNotIn(at_fault["target"], landed)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def _assert_refusal_rejects_rollback(self, refusal, operation):
        original = getattr(style, operation)
        restored = []

        def mutate_then_refuse(ws, project, *args, **kwargs):
            target = Path(project.mirror_report, "definition", "pages", "p1",
                          "visuals", "v_ok", "visual.json")
            before = target.read_bytes()
            changed = b"T20-1 temporary mutation"
            style.commit_bytes([("write_bytes", str(target), changed)], root=ws.mirror)
            try:
                self.assertEqual(target.read_bytes(), changed)
            finally:
                style.commit_bytes([("write_bytes", str(target), before)], root=ws.mirror)
            self.assertEqual(target.read_bytes(), before)
            restored.append(True)
            return original(ws, project, *args, **kwargs)

        with patch.object(style, operation, side_effect=mutate_then_refuse):
            try:
                with self.assertRaisesRegex(AssertionError, "T20-1 mutation before refusal"):
                    refusal()
            finally:
                self.assertEqual(restored, [True])

    def test_mutation_spy_records_successful_commit(self):
        ws, project = self._project()
        with patch.object(style, "commit_bytes", wraps=style.commit_bytes) as commit:
            style.run(ws, project, page="Page", visual="v_ok", sets=["title.show=true"])
        self.assertGreater(commit.call_count, 0)

    def test_rollback_witness_malformed_visual_refuses(self):
        self._assert_refusal_rejects_rollback(self.test_malformed_visual_refuses, "run")

    def test_rollback_witness_malformed_page_canvas_refuses(self):
        self._assert_refusal_rejects_rollback(self.test_malformed_page_canvas_refuses, "run_canvas")

    def test_malformed_visual_refuses(self):
        ws, project = self._project(broken_visual=True)
        before = _bytes(ws.mirror)
        with patch.object(style, "commit_bytes", wraps=style.commit_bytes) as commit:
            with self.assertRaises(PbzError) as caught:
                style.run(ws, project, page="Page", visual="v_ok", sets=["title.show=true"])
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("v_next/visual.json", caught.exception.detail.replace("\\", "/"))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(commit.call_count, 0, "T20-1 mutation before refusal")

    def test_malformed_page_canvas_refuses(self):
        ws, project = self._project(broken_page=True)
        before = _bytes(ws.mirror)
        with patch.object(style, "commit_bytes", wraps=style.commit_bytes) as commit:
            with self.assertRaises(PbzError) as caught:
                style.run_canvas(ws, project, all_=True, sets=["background.color=#112233"])
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("page.json", caught.exception.detail.replace("\\", "/"))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(commit.call_count, 0, "T20-1 mutation before refusal")

    def _second_canvas_page(self, project, *, malformed=False):
        pages = Path(project.mirror_report, "definition", "pages")
        second = pages / "p2" / "page.json"
        _write(second, "{" if malformed else
               '{"name": "p2", "displayName": "Another", "width": 1280, "height": 720}')
        _write(pages / "pages.json", '{"pageOrder": ["p1", "p2"]}')
        return {pages / "p1" / "page.json", second}

    def test_canvas_all_refuses_later_malformed_page(self):
        ws, project = self._project()
        self._second_canvas_page(project, malformed=True)
        before = _bytes(ws.mirror)
        with patch.object(common, "write_text", side_effect=AssertionError("write before preflight")):
            with self.assertRaises(PbzError) as caught:
                style.run_canvas(ws, project, sets=["background.color=#123456"], all_=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("p2/page.json", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_canvas_all_later_write_rolls_back(self):
        ws, project = self._project()
        targets = self._second_canvas_page(project)
        before = _bytes(ws.mirror)
        landed = set()
        at_fault = []
        real = common.write_text

        def interrupt(path, *args, **kwargs):
            path = Path(path)
            if path in targets and path not in landed and landed and not at_fault:
                at_fault.append(path)
                raise OSError("injected later canvas write")
            real(str(path), *args, **kwargs)
            if path in targets:
                self.assertNotEqual(path.read_bytes(), before[os.path.relpath(path, ws.mirror)])
                landed.add(path)

        with patch.object(common, "write_text", interrupt), self.assertRaises(PbzError) as caught:
            style.run_canvas(ws, project, sets=["background.color=#123456"], all_=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(landed), 1)
        self.assertEqual(at_fault, list(targets - landed))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_show_only_is_read_only(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        out = style.run(ws, project, page="Page", visual="v_ok", show=True)
        self.assertIn("formatting", out)
        self.assertEqual(out["files"], [])
        self.assertEqual(_bytes(ws.mirror), before)

    # PKG-T4-01 GREEN T20-5
    def test_style_sets_title_show_on_both_visuals(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
        style.run(ws, project, page="Page", all_=True, sets=["title.show=true"])
        after = _bytes(ws.mirror)
        for name in ("v_ok", "v_next"):
            key = os.path.relpath(visuals / name / "visual.json", ws.mirror)
            actual = json.loads(after.pop(key))
            title = actual["visual"].pop("visualContainerObjects")["title"]
            self.assertEqual(title[0]["properties"]["show"]["expr"]["Literal"]["Value"], "true")
            self.assertEqual(actual, json.loads(before.pop(key)))
        self.assertEqual(after, before)


class StyleMeasureQualifierTests(unittest.TestCase):
    """A table qualifier on a measure reference names that table (A-style-2)."""

    def _model(self):
        def table(name, *measures):
            return tmdl.Table(name=name, measures={
                m: tmdl.Measure(table=name, name=m) for m in measures})

        tables = [table("Sales", "Total Sales"), table("Returns", "Total Sales"),
                  table("O'Brien", "Margin"), table("Customer")]
        return tmdl.Model(tables={t.name: t for t in tables})

    def _assert_not_found(self, fn):
        with self.assertRaises(PbzError) as caught:
            fn()
        self.assertEqual(caught.exception.code, "NOT_FOUND")

    def _entity_property(self, expr):
        measure = expr["expr"]["Measure"]
        return measure["Expression"]["SourceRef"]["Entity"], measure["Property"]

    def test_wrong_table_qualifier_refused(self):
        model = self._model()
        for ref in ("Customer[Total Sales]", "'Customer'[Total Sales]"):
            with self.subTest(ref=ref):
                self._assert_not_found(lambda: style._measure_expr(model, ref))

    def test_nonexistent_table_qualifier_refused(self):
        model = self._model()
        self._assert_not_found(lambda: style._measure_expr(model, "Nope[Total Sales]"))

    def test_duplicate_name_wrong_owner_refused(self):
        model = self._model()
        self._assert_not_found(lambda: style._measure_expr(model, "Returns[Total Sales]"))

    def test_space_only_quoted_qualifier_refused(self):
        model = self._model()
        self._assert_not_found(lambda: style._measure_expr(model, "' '[Total Sales]"))

    def test_public_paths_refuse_wrong_table(self):
        model = self._model()
        for code in ("color", "text"):
            with self.subTest(code=code):
                self._assert_not_found(
                    lambda: style.encode(code, "measure:Customer[Total Sales]", model))

    def test_correct_and_unqualified_controls_resolve(self):
        model = self._model()
        for ref in ("[Total Sales]", "Sales[Total Sales]", "'Sales'[Total Sales]",
                    "sales[total sales]", "Sales [Total Sales]", " [Total Sales]"):
            with self.subTest(ref=ref):
                self.assertEqual(self._entity_property(style._measure_expr(model, ref)),
                                 ("Sales", "Total Sales"))
        self.assertEqual(
            self._entity_property(style._measure_expr(model, "'O''Brien'[Margin]")),
            ("O'Brien", "Margin"))

    def test_unknown_and_malformed_controls_refused(self):
        model = self._model()
        for ref in ("Sales[Nope]", "garbage", "''[Total Sales]", "O'Brien[Margin]"):
            with self.subTest(ref=ref):
                self._assert_not_found(lambda: style._measure_expr(model, ref))

    def test_decode_round_trip_controls(self):
        model = self._model()
        node = style.encode("color", "measure:Sales[Total Sales]", model)
        self.assertEqual(style.decode(node), "measure:[Total Sales]")
        self.assertEqual(style.encode("color", style.decode(node), model), node)
        node = style.encode("text", "measure:'O''Brien'[Margin]", model)
        self.assertEqual(style.decode(node), "measure:[Margin]")
        self.assertEqual(style.encode("text", style.decode(node), model), node)
        self.assertEqual(self._entity_property(node), ("O'Brien", "Margin"))


if __name__ == "__main__":
    unittest.main()
