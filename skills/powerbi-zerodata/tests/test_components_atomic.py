"""Offline checks that page and visual copies commit as one edit.

Run: python tests/test_components_atomic.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, components  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _visual(name, y=0):
    return {"name": name, "position": {"x": 0, "y": y, "z": 0, "width": 100, "height": 40, "tabOrder": 0},
            "visual": {"visualType": "card"}}


def _visual_path_token(detail: str) -> str:
    """The whitespace/punctuation-delimited token in `detail` naming v_next/visual.json.

    Scoped to the v_next token specifically, so another visual.json path in
    the same detail cannot satisfy (or mask) the separator check.
    """
    tokens = [t for t in re.split(r"[\s,;:'\"()\[\]{}<>]+", detail)
              if "v_next" in t and "visual.json" in t]
    assert tokens, detail
    return tokens[0]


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


def _call(args, kwargs):
    """(path, bytes written) for a common.write_text(path, text, bom=b"", ...) call."""
    path = args[0] if args else kwargs["path"]
    text = args[1] if len(args) > 1 else kwargs["text"]
    bom = args[2] if len(args) > 2 else kwargs.get("bom", b"")
    return path, bom + text.encode("utf-8")


def _observe(action):
    """Run `action` with common.write_text spied; return the file names it wrote, in order."""
    real, names = common.write_text, []

    def spy(*args, **kwargs):
        names.append(os.path.basename(_call(args, kwargs)[0]))
        return real(*args, **kwargs)

    with patch("pbz.common.write_text", spy):
        action()
    return names


class _WriteFault:
    """Stands in for common.write_text, forwarding *args/**kwargs to the real one.

    Fails at call `at`, once or (persistent) from there on. Records every attempted path,
    the writes that completed, and, when the fault fires, the on-disk bytes of those writes.
    """

    def __init__(self, at, persistent=False):
        self.real, self.at, self.persistent = common.write_text, at, persistent
        self.paths, self.done, self.fired, self.landed = [], [], 0, None

    def __call__(self, *args, **kwargs):
        path, data = _call(args, kwargs)
        self.paths.append(path)
        if len(self.paths) == self.at or (self.persistent and len(self.paths) > self.at):
            self.fired += 1
            if self.landed is None:
                self.landed = {p: Path(p).read_bytes() if os.path.isfile(p) else None for p, _d in self.done}
            raise OSError("disk")
        result = self.real(*args, **kwargs)
        self.done.append((path, data))
        return result


class ComponentsAtomicTests(unittest.TestCase):
    def _assert_write_failures(self, action, project_kw, check=None):
        """Fail the first, an intermediate (the second) and the final write of a successful run.

        Each case uses a fresh fixture, fail-once and persistent. Every write is a
        commit_bytes publication, so the earlier writes must hold their new bytes when
        the fault fires, and the rollback must then restore the whole mirror.
        """
        ws, project = self._project(**project_kw)
        observed = _observe(lambda: action(ws, project))
        self.assertGreaterEqual(len(observed), 2, observed)
        stages = {"first": 1, "final": len(observed)}
        if len(observed) >= 3:
            stages["intermediate"] = 2
        for stage, at in stages.items():
            for persistent in (False, True):
                with self.subTest(stage=stage, at=at, persistent=persistent, observed=observed):
                    ws, project = self._project(**project_kw)
                    before = _bytes(ws.mirror)
                    fault = _WriteFault(at, persistent)
                    with patch("pbz.common.write_text", fault):
                        with self.assertRaises(PbzError) as caught:
                            action(ws, project)
                        self.assertEqual(caught.exception.code, "FAILED")
                    self.assertGreaterEqual(fault.fired, 1, "the injected write fault never fired")
                    if not persistent:
                        self.assertEqual(fault.fired, 1)
                    self.assertGreaterEqual(len(fault.paths), at)
                    self.assertEqual([os.path.basename(p) for p in fault.paths[:at]], observed[:at])
                    self.assertEqual([p for p, _d in fault.done], fault.paths[:at - 1])
                    self.assertEqual(fault.landed, dict(fault.done), "an earlier write had not published")
                    self.assertEqual(_bytes(ws.mirror), before)
                    self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])
                    if check:
                        check(ws, project, before)
        return observed

    def _project(self, *, broken=False, mobile=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        base = os.path.join(project.mirror_report, "definition", "pages")
        _write(os.path.join(base, "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "p1", "page.json"),
               '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n')
        _write(os.path.join(base, "p1", "visuals", "v_ok", "visual.json"), json.dumps(_visual("v_ok", 0)))
        _write(os.path.join(base, "p1", "visuals", "v_next", "visual.json"),
               "{" if broken else json.dumps(_visual("v_next", 80)))
        if mobile:
            _write(os.path.join(base, "p1", "visuals", "v_ok", "mobile.json"), '{"position": {"x": 0, "y": 0}}\n')
        return ws, project

    def test_copy_page_write_failure_leaves_no_destination_files(self):
        self._assert_write_failures(lambda ws, project: components.copy_page(ws, project, "Page", "Copy"), {})

    def test_broken_source_visual_refuses(self):
        ws, project = self._project(broken=True)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            components.copy_page(ws, project, "Page", "Copy")
        self.assertEqual(caught.exception.code, "REFUSED")
        # Diagnostic paths are forward-slash by contract (components normalizes
        # them before reporting); the extracted path token must carry no
        # backslash, so this does not silently tolerate a separator regression.
        self.assertIn("v_next/visual.json", caught.exception.detail)
        self.assertNotIn("\\", _visual_path_token(caught.exception.detail))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_copy_visual_failure_restores_pages_json_and_children(self):
        def pages_unchanged(ws, project, before):
            pages = os.path.join(project.mirror_report, "definition", "pages", "pages.json")
            self.assertEqual(Path(pages).read_bytes(), before[os.path.relpath(pages, ws.mirror)])

        observed = self._assert_write_failures(
            lambda ws, project: components.copy_visual(ws, project, "Page", "v_ok"), {"mobile": True},
            pages_unchanged)
        self.assertIn("mobile.json", observed)


    # PKG-T4-01 GREEN T19-5
    def test_copy_page_commits_and_preserves_source(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        pages = Path(project.mirror_report, "definition", "pages")
        result = components.copy_page(ws, project, "Page", "Copy")
        destination = pages / result["id"]
        self.assertNotEqual(destination.name, "p1")
        page = json.loads((destination / "page.json").read_bytes())
        self.assertEqual(page, {"name": destination.name, "displayName": "Copy",
                                "width": 1280, "height": 720})
        self.assertEqual(json.loads((pages / "pages.json").read_bytes())["pageOrder"],
                         ["p1", destination.name])
        copied = []
        for path in (destination / "visuals").glob("*/visual.json"):
            visual = json.loads(path.read_bytes())
            self.assertEqual(visual.pop("name"), path.parent.name)
            copied.append(visual)
        expected = [_visual("v_ok", 0), _visual("v_next", 80)]
        for visual in expected:
            del visual["name"]
        self.assertCountEqual(copied, expected)
        del before[os.path.relpath(pages / "pages.json", ws.mirror)]
        after = {key: data for key, data in _bytes(ws.mirror).items()
                 if not Path(key).is_relative_to(destination.relative_to(ws.mirror))
                 and key != os.path.relpath(pages / "pages.json", ws.mirror)}
        self.assertEqual(after, before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_copy_visual_commits_mobile_and_preserves_source(self):
        ws, project = self._project(mobile=True)
        before = _bytes(ws.mirror)
        visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
        result = components.copy_visual(ws, project, "Page", "v_ok", pos="20,120,110,50")
        self.assertNotIn(result["id"], {"v_ok", "v_next"})
        destination = visuals / result["id"]
        visual_path, mobile = destination / "visual.json", destination / "mobile.json"
        visual = json.loads(visual_path.read_bytes())
        self.assertEqual(visual["name"], destination.name)
        self.assertEqual(visual["visual"], _visual("v_ok")["visual"])
        self.assertEqual([visual["position"][key] for key in ("x", "y", "width", "height")],
                         [20, 120, 110, 50])
        self.assertEqual(json.loads(mobile.read_bytes()),
                         json.loads((visuals / "v_ok" / "mobile.json").read_bytes()))
        after = _bytes(ws.mirror)
        for path in (visual_path, mobile):
            del after[os.path.relpath(path, ws.mirror)]
        self.assertEqual(after, before)




# PKG-T4-01 RED WITNESS T19-5
class T195WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_components_atomic.py", "test_copy_page_commits_and_preserves_source",
             ('components.copy_page(', 'assertEqual(')),
            ("test_components_atomic.py", "test_copy_visual_commits_mobile_and_preserves_source",
             ('components.copy_visual(', 'mobile', 'assertEqual(')),
            ("test_consolidate_atomic.py", "test_merge_rewrites_visual_measure_and_query_ref",
             ('consolidate.merge(', 'queryRef', 'Sales.Copy', 'assertEqual(')),
            ("test_consolidate_atomic.py", "test_calc_group_commits_model_and_verification_spec",
             ('consolidate.calc_group(', 'model.tmdl', 'database.tmdl', 'assertEqual(')),
            ("test_consumers_atomic.py", "test_add_commits_registry_and_cache",
             ('consumers.add(', '_cache_path(', 'assertEqual(')),
            ("test_consumers_atomic.py", "test_remove_commits_registry_and_cache",
             ('consumers.remove(', '_cache_path(', 'assertEqual(')),
            ("test_consumers_atomic.py", "test_discover_commits_batch_registry_and_cache",
             ('consumers.discover(', 'add_matches=True', '_cache_path(', 'assertEqual(')),
        )
        missing = []
        for filename, method, markers in scenarios:
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            body = next((ast.get_source_segment(source, node)
                         for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.FunctionDef) and node.name == method), None)
            if body is None:
                missing.append(f"{method} is missing")
            else:
                missing.extend(
                    f"{method} lacks {marker}" for marker in markers if marker not in body
                )
        self.assertFalse(missing, "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
