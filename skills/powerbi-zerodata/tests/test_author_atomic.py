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


class _WriteFault:
    """Stands in for common.write_text and forwards *args/**kwargs to the real one.

    Fails once at call `at`, or at the first write to a file named `target` when given;
    with persistent=True every later call fails too. Records every attempted path.
    """

    def __init__(self, *, at=None, target=None, persistent=False, record=None):
        self.real = common.write_text
        self.at, self.target, self.persistent, self.record = at, target, persistent, record
        self.paths, self.done, self.failed = [], [], []

    def __call__(self, *args, **kwargs):
        path = args[0] if args else kwargs["path"]
        self.paths.append(path)
        n = len(self.paths)
        hit = os.path.basename(path) == self.target if self.target else n == self.at
        if (hit and not self.failed) or (self.persistent and self.failed):
            self.failed.append(path)
            if self.record:
                operation, prestate = self.record
                ROLLBACK_REGISTRY.append((operation, n, prestate, "persistent" if self.persistent else "fail-once"))
            raise OSError("disk")
        result = self.real(*args, **kwargs)
        self.done.append(path)
        return result


class AuthorAtomicTests(unittest.TestCase):
    def _assert_fired(self, fault, at, name=None):
        """The fault fired at write `at`, every earlier write completed first."""
        self.assertTrue(fault.failed, "the injected write fault never fired")
        if not fault.persistent:
            self.assertEqual(len(fault.failed), 1, fault.paths)
        self.assertGreaterEqual(len(fault.paths), at)
        self.assertEqual(fault.failed[0], fault.paths[at - 1], fault.paths)
        self.assertEqual(fault.done[:at - 1], fault.paths[:at - 1], "an earlier write did not complete")
        if name is not None:
            self.assertEqual(os.path.basename(fault.failed[0]), name, fault.paths)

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

    def _page_write_failure(self, persistent):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        fault = _WriteFault(at=2, persistent=persistent, record=("add_page", "page-existing"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(PbzError) as caught:
                author.add_page(ws, project, "Later")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(len(fault.paths), 2)
        self._assert_fired(fault, 2)
        self.assertEqual(_new_files(before, _bytes(ws.mirror)), [])
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_page_write_failure_leaves_no_orphan_files(self):
        self._page_write_failure(persistent=False)

    def test_page_write_persistent_failure_leaves_no_orphan_files(self):
        self._page_write_failure(persistent=True)

    def _registration_failure(self, persistent):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        # The registration phase is the report.json write, after visual.json.
        fault = _WriteFault(target="report.json", persistent=persistent,
                            record=("add_visual", "public-contract"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(PbzError) as caught:
                author.add_visual(ws, project, "VizAbc", "Page", ["[M]"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(len(fault.paths), 2)
        self._assert_fired(fault, 2, name="report.json")
        after = _bytes(ws.mirror)
        self.assertEqual(after, before)
        self.assertFalse(visual_orphans(after))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_registration_failure_leaves_report_unchanged(self):
        self._registration_failure(persistent=False)

    def test_registration_persistent_failure_leaves_report_unchanged(self):
        self._registration_failure(persistent=True)


    def _add_operation(self, operation, ws, project):
        if operation == "add_page":
            return author.add_page(ws, project, "Later")
        return author.add_visual(ws, project, "VizAbc", "Page", ["[M]"])

    def _assert_rollback(self, operation, position, prestate, mode="persistent"):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        fault = _WriteFault(at=position, persistent=mode == "persistent", record=(operation, prestate))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(PbzError) as caught:
                self._add_operation(operation, ws, project)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(len(fault.paths), position)
        self._assert_fired(fault, position)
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
                for mode in ("persistent", "fail-once"):
                    with self.subTest(operation=operation, position=position, mode=mode):
                        self._assert_rollback(operation, position, prestate, mode=mode)

    def test_page_and_visual_commit_once(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        pages = Path(project.mirror_report, "definition", "pages")
        with patch.object(author, "commit_bytes", wraps=common.commit_bytes) as commit:
            page = author.add_page(ws, project, "Later", after="Page")
        commit.assert_called_once()
        pid = page["id"]
        page_path = pages / pid / "page.json"
        metadata = pages / "pages.json"
        doc = json.loads(page_path.read_bytes())
        self.assertEqual((doc["name"], doc["displayName"]), (pid, "Later"))
        self.assertEqual(json.loads(metadata.read_bytes())["pageOrder"], ["p1", pid])
        self._assert_changed_paths(ws, before, page, page_path, metadata)

        before = _bytes(ws.mirror)
        with patch.object(author, "commit_bytes", wraps=common.commit_bytes) as commit:
            visual = author.add_visual(ws, project, "VizAbc", "Later", ["[M]"])
        commit.assert_called_once()
        path = pages / pid / "visuals" / visual["id"] / "visual.json"
        report = pages.parent / "report.json"
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc["name"], visual["id"])
        self.assertEqual(doc["visual"]["visualType"], "VizAbc")
        projections = doc["visual"]["query"]["queryState"]["Values"]["projections"]
        self.assertEqual([p["queryRef"] for p in projections], ["Sales.M"])
        self.assertIn(doc["visual"]["visualType"], json.loads(report.read_bytes())["publicCustomVisuals"])
        self._assert_changed_paths(ws, before, visual, path, report)

    def _assert_changed_paths(self, ws, before, result, *expected):
        after = _bytes(ws.mirror)
        changed = {rel for rel in before.keys() | after.keys() if before.get(rel) != after.get(rel)}
        self.assertEqual(changed, {os.path.relpath(path, ws.mirror) for path in expected})
        self.assertEqual(changed, {os.path.normpath(rel) for rel in result["files"]})

    def test_author_retries_after_rollback(self):
        for operation, prestate in (("add_page", "page-existing"), ("add_visual", "public-contract")):
            with self.subTest(operation=operation):
                ws, project = self._project()
                before = _bytes(ws.mirror)
                fault = _WriteFault(at=2, persistent=False, record=(operation, prestate))
                with patch.object(common, "write_text", fault), self.assertRaises(PbzError) as caught:
                    self._add_operation(operation, ws, project)
                self.assertEqual(caught.exception.code, "FAILED")
                self._assert_fired(fault, 2)
                self.assertEqual(_bytes(ws.mirror), before)
                result = self._add_operation(operation, ws, project)
                files = [Path(ws.mirror, rel) for rel in result["files"]]
                self.assertEqual(len(files), 2)
                self.assertTrue(all(path.is_file() for path in files))
                self._assert_changed_paths(ws, before, result, *files)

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



class T185WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_author_atomic.py": {
                "test_page_and_visual_commit_once": (
                    'author.add_page',
                    'author.add_visual',
                    'commit_bytes',
                ),
            },
            "test_bookmarks_atomic.py": {
                "test_bookmark_add_and_remove_commit_once": (
                    'bookmarks.add',
                    'bookmarks.remove',
                    'commit_bytes',
                ),
            },
            "test_bpafix_atomic.py": {
                "test_fix_commit_matches_dry_run": (
                    'fix.run',
                    'dry_run=True',
                    'commit_bytes',
                ),
            },
        }
        for filename, scenarios in required.items():
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            functions = {node.name: node for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.FunctionDef)}
            for name, markers in scenarios.items():
                with self.subTest(file=filename, scenario=name):
                    self.assertIn(name, functions.keys() & scenarios.keys())
                    body = ast.get_source_segment(source, functions[name])
                    for marker in markers:
                        self.assertIn(marker, body)


class T187WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_author_atomic.py": {
                "test_author_retries_after_rollback": (
                    '_add_operation',
                    'add_page',
                    'add_visual',
                    '_WriteFault',
                ),
            },
            "test_bookmarks_atomic.py": {
                "test_bookmark_retries_after_rollback": (
                    'bookmarks.add',
                    'bookmarks.remove',
                    '_assert_rollback',
                ),
            },
            "test_bpafix_atomic.py": {
                "test_fix_retries_after_rollback": (
                    'fix.run',
                    'dry_run=True',
                    '_second_write_failure',
                ),
            },
        }
        for filename, scenarios in required.items():
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            functions = {node.name: node for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.FunctionDef)}
            for name, markers in scenarios.items():
                with self.subTest(file=filename, scenario=name):
                    self.assertIn(name, functions.keys() & scenarios.keys())
                    body = ast.get_source_segment(source, functions[name])
                    for marker in markers:
                        self.assertIn(marker, body)

if __name__ == "__main__":
    unittest.main()
