"""Offline checks that bookmark add and remove commit as one edit.

Run: python tests/test_bookmarks_atomic.py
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

from pbz import bookmarks, common  # noqa: E402
from pbz.common import PbzError  # noqa: E402

ROLLBACK_REGISTRY = []
PAGE = '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n'
VISUAL = {
    "name": "v1",
    "position": {"x": 10, "y": 10, "z": 0, "width": 100, "height": 80, "tabOrder": 0},
    "visual": {"visualType": "card"},
}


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


class BookmarkAtomicTests(unittest.TestCase):
    def _project(self, meta="{}"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        base = os.path.join(project.mirror_report, "definition")
        _write(os.path.join(base, "pages", "p1", "page.json"), PAGE)
        _write(os.path.join(base, "pages", "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "pages", "p1", "visuals", "v1", "visual.json"), json.dumps(VISUAL))
        if meta is not None:
            _write(os.path.join(base, "bookmarks", "bookmarks.json"), meta)
        return ws, project

    def test_add_second_write_rolls_back(self):
        ws, project = self._project(meta=None)
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                ROLLBACK_REGISTRY.append(("add", calls["n"], "meta-absent", "persistent"))
                raise OSError("disk")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_remove_meta_failure_restores_bookmark(self):
        ws, project = self._project(meta=None)
        made = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        before = _bytes(ws.mirror)
        real = common.write_text

        def boom(path, text, bom=b"", *, root=None, **_kw):
            ROLLBACK_REGISTRY.append(("remove", 1, "single-bookmark", "persistent"))
            raise OSError("disk")

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                bookmarks.remove(ws, project, "Shown")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertTrue(any(made["name"] in k for k in before))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def _assert_rollback(self, ws, operation, position, prestate, action):
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = 0

        def boom(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls >= position:
                ROLLBACK_REGISTRY.append((operation, calls, prestate, "persistent"))
                raise OSError("disk")
            return real(*args, **kwargs)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                action()
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls, position)
        after = _bytes(ws.mirror)
        self.assertEqual(after, before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])
        return after

    def test_add_rollback_with_existing_metadata(self):
        ws, project = self._project(meta="{}")
        self._assert_rollback(
            ws, "add", 2, "meta-existing",
            lambda: bookmarks.add(ws, project, "Shown", "Page", hide=["v1"]),
        )

    def test_add_rollback_with_sibling(self):
        ws, project = self._project()
        sibling = bookmarks.add(ws, project, "Sibling", "Page", hide=["v1"])
        after = self._assert_rollback(
            ws, "add", 2, "sibling",
            lambda: bookmarks.add(ws, project, "Shown", "Page", hide=["v1"]),
        )
        self.assertTrue(any(Path(path).name == sibling["name"] + ".bookmark.json" for path in after))

    def test_remove_rollback_with_sibling(self):
        ws, project = self._project()
        shown = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        sibling = bookmarks.add(ws, project, "Sibling", "Page", hide=["v1"])
        after = self._assert_rollback(
            ws, "remove", 1, "sibling", lambda: bookmarks.remove(ws, project, "Shown"),
        )
        self.assertIn(shown["name"] + ".bookmark.json", {Path(path).name for path in after})
        self.assertIn(sibling["name"] + ".bookmark.json", {Path(path).name for path in after})

    def test_malformed_meta_refuses(self):
        ws, project = self._project(meta="{")
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("bookmarks.json", caught.exception.detail.replace("\\", "/"))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_files_match_touched_paths(self):
        ws, project = self._project()
        out = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        self.assertEqual(len(out["files"]), 2)
        for rel in out["files"]:
            self.assertTrue(os.path.isfile(os.path.join(ws.mirror, *rel.split("/"))))
        text = Path(os.path.join(project.mirror_report, "definition", "bookmarks", out["name"] + ".bookmark.json")).read_text(encoding="utf-8")
        self.assertIn('"suppressData": true', text)


class ZRollbackCensus(unittest.TestCase):
    def test_rollback_census(self):
        ROLLBACK_REGISTRY.clear()
        suite = unittest.TestLoader().loadTestsFromTestCase(BookmarkAtomicTests)
        unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        required = {("add", 2, "meta-absent"), ("add", 2, "meta-existing"), ("add", 2, "sibling")}
        covered = {(operation, position, prestate) for operation, position, prestate, _ in ROLLBACK_REGISTRY}
        with self.subTest(requirement="add"):
            self.assertEqual(sorted(required - covered), [], "missing bookmark add rollback cases")
        with self.subTest(requirement="remove"):
            self.assertTrue(any(operation == "remove" and prestate == "sibling"
                                for operation, _, prestate in covered),
                            "missing sibling bookmark removal rollback")


if __name__ == "__main__":
    unittest.main()
