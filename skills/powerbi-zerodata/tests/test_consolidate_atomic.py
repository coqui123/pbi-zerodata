"""Offline checks that consolidate merge and calc-group commit as one edit.

A PBIR parse failure or an injected write failure must leave every mirrored file
byte-identical, including no leftover .pbz-tmp and no orphan calculation-group table.

Run: python tests/test_consolidate_atomic.py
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

from pbz import common, consolidate  # noqa: E402
from pbz.common import PbzError  # noqa: E402

SALES = "table Sales\n\n\tmeasure Keep = 1\n\n\tmeasure Copy = 1\n\n"
FAMILY = (
    "table Sales\n\n"
    "\tmeasure A = 1\n\n"
    "\tmeasure B = 2\n\n"
    "\tmeasure C = 3\n\n"
    "\tmeasure 'A YTD' = CALCULATE([A], 1)\n\n"
    "\tmeasure 'B YTD' = CALCULATE([B], 1)\n\n"
    "\tmeasure 'C YTD' = CALCULATE([C], 1)\n\n"
)
MODEL = "model Model\n\tculture: en-US\n\nref table Sales\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"
VISUAL = {
    "visual": {"query": {"queryState": {"Y": {"projections": [
        {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Copy"}},
         "queryRef": "Sales.Copy"}
    ]}}}}
}


def _visual_path_token(detail: str) -> str:
    """The whitespace/punctuation-delimited token in `detail` naming visual.json."""
    tokens = [t for t in re.split(r"[\s,;:'\"()\[\]{}<>]+", detail) if "visual.json" in t]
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
    """Run `action` with common.write_text spied; return the paths it wrote, in order."""
    real, paths = common.write_text, []

    def spy(*args, **kwargs):
        paths.append(_call(args, kwargs)[0])
        return real(*args, **kwargs)

    with patch("pbz.common.write_text", spy):
        action()
    return paths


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


class ConsolidateAtomicTests(unittest.TestCase):
    def _project(self, *, family=False, broken=False, unreadable=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        ws.private = os.path.join(root, "private")
        os.makedirs(ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), FAMILY if family else SALES)
        _write(os.path.join(mdef, "model.tmdl"), MODEL)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        page = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals")
        _write(os.path.join(page, "v_ok", "visual.json"), json.dumps(VISUAL))
        if broken:
            _write(os.path.join(page, "v_broken", "visual.json"), "{")
        if unreadable:
            path = os.path.join(page, "v_bad", "visual.json")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(b"\xff\xfe not utf-8")
        os.makedirs(project.model_dir, exist_ok=True)
        return ws, project

    def test_exact_numeric_literals(self):
        for left, right in (("9007199254740993", "9007199254740992"),
                            ("0.1", "0.10000000000000001")):
            with self.subTest(left=left):
                ws, project = self._project()
                path = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
                _write(path, f"table Sales\n\tmeasure Keep = {left}\n\tmeasure Copy = {right}\n")
                before = _bytes(ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    consolidate.merge(ws, project, "Copy", "Keep")
                self.assertEqual(caught.exception.code, "NOT_EQUIVALENT")
                self.assertEqual(before, _bytes(ws.mirror))

    def test_equivalent_numeric_duplicate_and_calculate_alias(self):
        for expression, equivalent in (("1.0", "identical"), ("1", "identical"),
                                       ("CALCULATE([Keep])", "alias")):
            with self.subTest(expression=expression):
                ws, project = self._project()
                path = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
                _write(path, f"table Sales\n\tmeasure Keep = 1\n\tmeasure Copy = {expression}\n")
                out = consolidate.merge(ws, project, "Copy", "Keep", keep_alias=False)
                self.assertEqual(out["equivalence"], equivalent)
                self.assertNotIn("measure Copy", Path(path).read_text())

    def test_literal_hash_collision_cannot_decide(self):
        from pbz import deps, similar, tmdl
        model = tmdl.load_model("", texts={"tables/T.tmdl": "table T\n"})
        with patch("pbz.similar._h", return_value="collision"):
            self.assertNotEqual(similar.canon("1", "T", deps.Resolver(model)).words(),
                                similar.canon("2", "T", deps.Resolver(model)).words())

    def test_merge_write_failure_rolls_back(self):
        # Fail the first, an intermediate (the second) and the final write of a successful
        # merge, each on a fresh fixture, fail-once and persistent. Every write is a
        # commit_bytes publication: earlier writes hold their new bytes when the fault
        # fires, then the rollback restores the whole mirror.
        ws, project = self._project()
        observed = [os.path.basename(p) for p in _observe(lambda: consolidate.merge(ws, project, "Copy", "Keep"))]
        self.assertGreaterEqual(len(observed), 2, observed)
        stages = {"first": 1, "final": len(observed)}
        if len(observed) >= 3:
            stages["intermediate"] = 2
        for stage, at in stages.items():
            for persistent in (False, True):
                with self.subTest(stage=stage, at=at, persistent=persistent, observed=observed):
                    ws, project = self._project()
                    before = _bytes(ws.mirror)
                    fault = _WriteFault(at, persistent)
                    with patch("pbz.common.write_text", fault):
                        with self.assertRaises(PbzError) as caught:
                            consolidate.merge(ws, project, "Copy", "Keep")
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

    def test_merge_broken_pbir_refuses(self):
        ws, project = self._project(broken=True)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            consolidate.merge(ws, project, "Copy", "Keep")
        self.assertEqual(caught.exception.code, "REFUSED")
        # Diagnostic paths are forward-slash by contract (consolidate normalizes
        # them before reporting), so the raw assertion is intentional, not a
        # Windows oversight; the extracted path token must carry no backslash.
        self.assertIn("v_broken/visual.json", caught.exception.detail)
        self.assertNotIn("\\", _visual_path_token(caught.exception.detail))
        self.assertEqual(_bytes(ws.mirror), before)

    def test_merge_dry_run_unchanged(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        out = consolidate.merge(ws, project, "Copy", "Keep", dry_run=True)
        self.assertEqual(out["result"], "DRY_RUN")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_calc_group_check_spec_failure_rolls_back(self):
        ws, project = self._project(family=True)
        before = _bytes(ws.mirror)
        real = common.write_text
        fired = []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            if str(path).endswith(".check.json"):
                fired.append(path)
                raise OSError("spec")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                consolidate.calc_group(ws, project, measures=["[A YTD]", "[B YTD]", "[C YTD]"], name="Time Variants")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(fired, "the .check.json write fault never fired")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertFalse(os.path.exists(os.path.join(
            project.mirror_model, "definition", "tables", "Time Variants.tmdl")))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])
        self.assertEqual(list(Path(ws.mirror).glob("consolidate-*.check.json")), [])

    def test_calc_group_broken_visual_refuses(self):
        ws, project = self._project(family=True, broken=True)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            consolidate.calc_group(ws, project, measures=["[A YTD]", "[B YTD]", "[C YTD]"], name="Time Variants")
        self.assertEqual(caught.exception.code, "REFUSED")
        # Forward-slash diagnostic contract, as above: raw path, no backslash
        # in the extracted visual.json path token.
        self.assertIn("v_broken/visual.json", caught.exception.detail)
        self.assertNotIn("\\", _visual_path_token(caught.exception.detail))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).glob("consolidate-*.check.json")), [])

    def test_calc_group_unreadable_visual_refuses(self):
        ws, project = self._project(family=True, unreadable=True)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            consolidate.calc_group(ws, project, measures=["[A YTD]", "[B YTD]", "[C YTD]"], name="Time Variants")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIsInstance(caught.exception, OSError)
        # Forward-slash diagnostic contract, as above.
        self.assertIn("v_bad/visual.json", caught.exception.detail)
        self.assertNotIn("\\", _visual_path_token(caught.exception.detail))
        self.assertEqual(_bytes(ws.mirror), before)

    def test_calc_group_dry_run_unchanged(self):
        ws, project = self._project(family=True)
        before = _bytes(ws.mirror)
        out = consolidate.calc_group(ws, project, measures=["[A YTD]", "[B YTD]", "[C YTD]"],
                                     name="Time Variants", dry_run=True)
        self.assertEqual(out["result"], "DRY_RUN")
        self.assertFalse(out["verify"]["written"])
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertFalse(os.path.exists(out["verify"]["spec"]))


if __name__ == "__main__":
    unittest.main()
