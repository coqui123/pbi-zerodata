"""Offline checks that page and visual adds commit as one edit.

Run: python tests/test_author_atomic.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import author, common  # noqa: E402
from pbz.common import PbzError  # noqa: E402

SALES = "table Sales\n\n\tmeasure M = 1\n\n"
MODEL = "model Model\n\tculture: en-US\n\nref table Sales\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"
ROLLBACK_REGISTRY = []
PAGE = '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n'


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


def _new_files(before, after):
    return [k for k in after if k not in before]


def visual_orphans(after):
    orphans = []
    for key in after:
        normalized = key.replace("\\", "/")
        if normalized == "visual.json" or normalized.endswith("/visual.json"):
            orphans.append(key)
    return orphans


class AuthorAtomicTests(unittest.TestCase):
    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), SALES)
        _write(os.path.join(mdef, "model.tmdl"), MODEL)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        base = os.path.join(project.mirror_report, "definition")
        _write(os.path.join(base, "report.json"), "{}\n")
        _write(os.path.join(base, "pages", "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "pages", "p1", "page.json"), PAGE)
        contract = {"guid": "VizAbc", "register_as": "public",
                    "roles": [{"name": "Values", "kind": "measure"}]}
        _write(os.path.join(ws.root, ".pbz", "visuals", "VizAbc.json"), json.dumps(contract))
        return ws, project

    def test_unknown_after_refuses(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            author.add_page(ws, project, "Later", after="Missing")
        self.assertEqual(caught.exception.code, "NOT_FOUND")
        self.assertEqual(_new_files(before, _bytes(ws.mirror)), [])
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])
        self.assertEqual(_bytes(ws.mirror), before)

    def test_unknown_after_refuses_detects_in_place_modification(self):
        def modifies_pages(ws, project, *_args, **_kwargs):
            path = Path(project.mirror_report) / "definition" / "pages" / "pages.json"
            path.write_text('{"pageOrder": []}\n', encoding="utf-8")
            raise common.PbzError("NOT_FOUND", "missing page")

        case = AuthorAtomicTests("test_unknown_after_refuses")
        self.addCleanup(case.doCleanups)
        with patch("pbz.author.add_page", modifies_pages):
            case.setUp()
            try:
                with self.assertRaises(AssertionError):
                    case.test_unknown_after_refuses()
            finally:
                case.tearDown()

    def test_visual_orphans_flags_p1_visual(self):
        after = {"pages/p1/visuals/v1/visual.json": b"{}"}
        self.assertTrue(visual_orphans(after))

    def test_page_write_failure_leaves_no_orphan_files(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                ROLLBACK_REGISTRY.append(("add_page", calls["n"], "page-existing", "persistent"))
                raise OSError("disk")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                author.add_page(ws, project, "Later")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_new_files(before, _bytes(ws.mirror)), [])
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_registration_failure_leaves_report_unchanged(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                ROLLBACK_REGISTRY.append(("add_visual", calls["n"], "public-contract", "persistent"))
                raise OSError("disk")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                author.add_visual(ws, project, "VizAbc", "Page", ["[M]"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        after = _bytes(ws.mirror)
        self.assertEqual(after, before)
        self.assertFalse(visual_orphans(after))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])


    def _add_operation(self, operation, ws, project):
        if operation == "add_page":
            return author.add_page(ws, project, "Later")
        return author.add_visual(ws, project, "VizAbc", "Page", ["[M]"])

    def _assert_rollback(self, operation, position, prestate, mode="persistent"):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = 0

        def boom(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == position or (calls > position and mode == "persistent"):
                ROLLBACK_REGISTRY.append((operation, calls, prestate, mode))
                raise OSError("disk")
            return real(*args, **kwargs)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                self._add_operation(operation, ws, project)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls, position)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_page_first_write_rolls_back(self):
        self._assert_rollback("add_page", 1, "page-existing")

    def test_visual_first_write_rolls_back(self):
        self._assert_rollback("add_visual", 1, "public-contract")

    def test_every_write_position_rolls_back(self):
        for operation, prestate in (("add_page", "page-existing"),
                                    ("add_visual", "public-contract")):
            ws, project = self._project()
            with patch("pbz.common.write_text", wraps=common.write_text) as counter:
                self._add_operation(operation, ws, project)
            for position in range(1, counter.call_count + 1):
                with self.subTest(operation=operation, position=position):
                    self._assert_rollback(operation, position, prestate)

    def test_page_fail_once_rolls_back(self):
        self._assert_rollback("add_page", 1, "page-existing", mode="fail-once")


class ZRollbackCensus(unittest.TestCase):
    def test_rollback_census(self):
        ROLLBACK_REGISTRY.clear()
        suite = unittest.TestLoader().loadTestsFromTestCase(AuthorAtomicTests)
        unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        required = {("add_page", 1), ("add_page", 2), ("add_visual", 1), ("add_visual", 2)}
        covered = {(operation, position) for operation, position, _, _ in ROLLBACK_REGISTRY}
        with self.subTest(requirement="write positions"):
            self.assertEqual(sorted(required - covered), [], "missing author rollback positions")
        with self.subTest(requirement="fail-once"):
            self.assertTrue(any(operation in {"add_page", "add_visual"} and mode == "fail-once"
                                for operation, _, _, mode in ROLLBACK_REGISTRY),
                            "missing fail-once author rollback")


if __name__ == "__main__":
    unittest.main()
