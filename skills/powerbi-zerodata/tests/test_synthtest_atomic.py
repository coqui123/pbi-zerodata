"""Synth test save and remove are one commit, and a stale save does not query.
Run: python tests/test_synthtest_atomic.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, mirror, synth, synthtest  # noqa: E402

SPEC = {"queries": [{"id": "q", "dax": "EVALUATE ROW(\"v\", 1)"}]}


def file_map(root):
    out = {}
    if not os.path.isdir(root):
        return out
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


class SynthtestAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ["PBZ_SYNTH_ROOT"] = os.path.join(self.tmp.name, "synth")
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.calls = {"query": 0}

    def _mark(self, built):
        root = synth.synth_project(self.ws, self.project).ws.root
        os.makedirs(os.path.join(root, ".pbz"), exist_ok=True)
        with open(os.path.join(root, ".pbz", "policy.json"), "w", encoding="utf-8") as f:
            json.dump({"synthetic": True}, f)
        with open(os.path.join(root, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
            json.dump({"source_project": "Parity", "built": built, "seed": 1, "rows": 20,
                       "tables": {}, "profile": "standard"}, f)

    def _query(self, *a, **k):
        self.calls["query"] += 1
        return {"columns": ["v"], "rows": [[1]]}

    def test_stale_save_queries_nothing(self):
        old = (datetime.now() - timedelta(days=2)).isoformat(timespec="seconds")
        self._mark(old)
        for path in synthtest._model_files(self.project):
            os.utime(path, None)
        with patch("pbz.synthtest.QUERY", self._query):
            out = synthtest.save(self.ws, self.project, "stale", SPEC)
        self.assertEqual(out["result"], "NOT_COMPARABLE")
        self.assertEqual(out["error"], "STALE_EVIDENCE")
        self.assertEqual(out["queries"], [])
        self.assertEqual(self.calls["query"], 0)
        self.assertFalse(os.path.exists(synthtest._path(self.ws, "stale")))

    def test_mid_save_failure_restores(self):
        built = (datetime.now() + timedelta(hours=1)).isoformat(timespec="seconds")
        self._mark(built)
        path = synthtest._path(self.ws, "keep")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"name":"keep"}\n')
        before = file_map(os.path.dirname(path))
        with patch("pbz.synthtest.QUERY", self._query), patch("pbz.common.write_text", side_effect=OSError("disk")):
            with self.assertRaises(common.PbzError) as caught:
                synthtest.save(self.ws, self.project, "keep", SPEC, replace=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(file_map(os.path.dirname(path)), before)
        self.assertFalse(any(name.endswith(".pbz-tmp") for _d, _x, names in os.walk(self.ws.root) for name in names))

    def test_mid_save_replace_failure_after_temp_write_restores(self):
        # T24-3: temporary-write progress, not partial destination publication.
        # Save is a single commit_bytes write op; inject at the os.replace
        # boundary inside replace_bytes, after the temp write has succeeded.
        built = (datetime.now() + timedelta(hours=1)).isoformat(timespec="seconds")
        self._mark(built)
        path = synthtest._path(self.ws, "keep")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"name":"keep"}\n')
        before = file_map(os.path.dirname(path))
        real_replace = os.replace
        faults, temp_bytes = [], []

        def counted_replace(src, dst, *args, **kwargs):
            if os.path.abspath(dst) == os.path.abspath(path) and not faults:
                faults.append((src, dst))
                with open(src, "rb") as f:
                    temp_bytes.append(f.read())
                raise OSError("replace failed after temp write")
            return real_replace(src, dst, *args, **kwargs)

        with patch("pbz.synthtest.QUERY", self._query), patch("os.replace", counted_replace):
            with self.assertRaises(common.PbzError) as caught:
                synthtest.save(self.ws, self.project, "keep", SPEC, replace=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(faults), 1)
        self.assertTrue(faults[0][0].endswith(".pbz-tmp"))
        self.assertEqual(len(temp_bytes), 1)
        self.assertTrue(temp_bytes[0])
        self.assertNotEqual(temp_bytes[0], before[os.path.basename(path)])
        self.assertEqual(json.loads(temp_bytes[0].decode("utf-8"))["name"], "keep")
        self.assertEqual(file_map(os.path.dirname(path)), before)
        self.assertFalse(any(name.endswith(".pbz-tmp") for _d, _x, names in os.walk(self.ws.root) for name in names))
        with patch("pbz.synthtest.QUERY", self._query):
            out = synthtest.save(self.ws, self.project, "keep", SPEC, replace=True)
        self.assertEqual(out["action"], "save")
        with open(path, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["name"], "keep")
        self.assertEqual(saved["queries"][0]["id"], "q")

    # PKG-T4-01 GREEN T24-8
    def _seed_saved_synthtests(self):
        built = (datetime.now() + timedelta(hours=1)).isoformat(timespec="seconds")
        self._mark(built)
        with patch.object(synthtest, "QUERY", self._query):
            for name in ("selected", "neighbor"):
                synthtest.save(self.ws, self.project, name, SPEC)
        return synthtest._path(self.ws, "selected")

    def test_remove_only_selected_saved_synthtest(self):
        target = self._seed_saved_synthtests()
        directory = os.path.dirname(target)
        before = file_map(directory)
        self.assertIn(os.path.basename(synthtest._path(self.ws, "neighbor")), before)
        del before[os.path.basename(target)]

        with patch.object(synthtest, "QUERY", side_effect=AssertionError("remove queried")):
            out = synthtest.remove(self.ws, "selected")

        self.assertEqual(out["action"], "remove")
        self.assertEqual(out["name"], "selected")
        self.assertEqual(out["result"], "REMOVED")
        self.assertEqual(file_map(directory), before)

    def test_remove_delete_failure_preserves_both_saved_synthtests_and_retries(self):
        target = self._seed_saved_synthtests()
        directory = os.path.dirname(target)
        before = file_map(directory)
        self.assertIn(os.path.basename(synthtest._path(self.ws, "neighbor")), before)
        real_remove = os.remove

        def fail_target_remove(path, *args, **kwargs):
            if path == target:
                raise OSError("injected target deletion failure")
            return real_remove(path, *args, **kwargs)

        with patch.object(synthtest, "QUERY", side_effect=AssertionError("remove queried")):
            with patch.object(os, "remove", side_effect=fail_target_remove) as remove:
                with self.assertRaises(common.PbzError) as caught:
                    synthtest.remove(self.ws, "selected")
            remove.assert_any_call(target)
            self.assertEqual(caught.exception.code, "FAILED")
            self.assertEqual(file_map(directory), before)
            self.assertFalse(any(name.endswith(".pbz-tmp")
                                 for _, _, names in os.walk(self.ws.root) for name in names))

            retry = synthtest.remove(self.ws, "selected")

        self.assertEqual(retry["result"], "REMOVED")
        del before[os.path.basename(target)]
        self.assertEqual(file_map(directory), before)

    # PKG-T4-01 GREEN T24-9
    def test_save_commits_expected_query_and_result_once(self):
        built = (datetime.now() + timedelta(hours=1)).isoformat(timespec="seconds")
        self._mark(built)
        with patch.object(synthtest, "QUERY", self._query), patch.object(
            synthtest, "commit_bytes", wraps=synthtest.commit_bytes
        ) as commit:
            synthtest.save(self.ws, self.project, "baseline", SPEC)

        commit.assert_called_once()
        self.assertEqual(self.calls["query"], 1)
        with open(synthtest._path(self.ws, "baseline"), encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["name"], "baseline")
        self.assertEqual(saved["queries"], [{
            "id": SPEC["queries"][0]["id"],
            "dax": SPEC["queries"][0]["dax"],
            "columns": ["v"],
            "rows": [[1]],
        }])
        self.assertFalse(any(name.endswith(".pbz-tmp")
                             for _, _, names in os.walk(self.tmp.name) for name in names))

    def test_unreadable_is_refused_and_run_short_circuits(self):
        path = synthtest._path(self.ws, "gone")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("{}\n")
        real = open

        def wrapped(file, *args, **kwargs):
            if isinstance(file, str) and file == path:
                raise PermissionError("secret-path")
            return real(file, *args, **kwargs)

        with patch("builtins.open", wrapped):
            with self.assertRaises(common.PbzError) as caught:
                synthtest._load(self.ws, "gone")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("secret-path", str(caught.exception))
        old = (datetime.now() - timedelta(days=2)).isoformat(timespec="seconds")
        self._mark(old)
        for model_path in synthtest._model_files(self.project):
            os.utime(model_path, None)
        doc = {"name": "when", "model_hash": synthtest.model_hash(self.project),
               "synth": {"seed": 1, "rows": 20, "profile": "standard"},
               "queries": [{"id": "q", "dax": "EVALUATE ROW()", "columns": ["v"], "rows": [[1]]}]}
        saved = synthtest._path(self.ws, "when")
        with open(saved, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        with patch("pbz.synthtest.QUERY", self._query):
            out = synthtest.run(self.ws, self.project, "when")
        self.assertEqual(out["result"], "NOT_COMPARABLE")
        self.assertEqual(out["queries"], [])
        self.assertIn("synth_stale", out.get("drift", {}))
        self.assertEqual(self.calls["query"], 0)



class SynthEnvRestoreWitnessTests(unittest.TestCase):
    """T24-1: setUp must restore prior PBZ_SYNTH_ROOT after cleanups."""

    def _exercise(self):
        case = SynthtestAtomicTests("setUp")
        case.setUp()
        try:
            # Control: during the case the variable points at its tmp root.
            self.assertTrue(os.environ["PBZ_SYNTH_ROOT"].startswith(case.tmp.name))
        finally:
            case.doCleanups()

    def test_prior_value_restored(self):
        with patch.dict(os.environ, {"PBZ_SYNTH_ROOT": "t24-1-sentinel"}):
            self._exercise()
            self.assertEqual(os.environ.get("PBZ_SYNTH_ROOT"), "t24-1-sentinel")

    def test_prior_absence_restored(self):
        with patch.dict(os.environ):
            os.environ.pop("PBZ_SYNTH_ROOT", None)
            self._exercise()
            self.assertNotIn("PBZ_SYNTH_ROOT", os.environ)


# PKG-T4-01 RED WITNESS T24-8
class T248WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        # remove commits a delete through synthtest.commit_bytes, which calls os.remove.
        scenarios = (
            ("test_remove_only_selected_saved_synthtest",
             ('synthtest.remove(', 'REMOVED', 'file_map(', 'assertEqual(')),
            ("test_remove_delete_failure_preserves_both_saved_synthtests_and_retries",
             ('synthtest.remove(', 'os.remove', 'assertRaises(', 'file_map(', 'REMOVED', '.pbz-tmp')),
        )
        missing = []
        with open(__file__, encoding="utf-8") as handle:
            source = handle.read()
        for method, markers in scenarios:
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

# PKG-T4-01 RED WITNESS T24-9
class T249WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_save_commits_expected_query_and_result_once",
             ("synthtest.save(", "SPEC", "_query", "synthtest.commit_bytes",
              "assert_called_once", "json.load(", "dax", "rows", ".pbz-tmp")),
        )
        missing = []
        with open(__file__, encoding="utf-8") as handle:
            source = handle.read()
        for method, markers in scenarios:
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
