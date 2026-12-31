"""Synth-test goldens use anchored state paths and checked IO.

Run: python tests/test_synthtest_state_paths.py
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz.common import PbzError, Project, Workspace  # noqa: E402
from pbz import synthtest  # noqa: E402

INFO = {"seed": 1, "rows": 2, "built": "2026-01-01T00:00:00", "tables": [], "profile": "standard"}
SPEC = {"queries": [{"id": "q", "dax": "EVALUATE ROW(\"v\", 1)"}]}


class SynthtestStatePathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env_patch = patch.dict(
            os.environ, {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        root = os.path.join(self.tmp.name, "ws")
        os.makedirs(root)
        self.ws = Workspace(root)
        open(os.path.join(root, "Canary.pbip"), "w", encoding="utf-8").close()
        self.project = Project(self.ws, "Canary")
        self.outside = tempfile.TemporaryDirectory()
        self.addCleanup(self.outside.cleanup)
        self.queries = 0
        self.builds = 0

    def _query(self, ws, project, dax, max_rows):
        self.queries += 1
        return {"columns": ["v"], "rows": [[1]], "truncated": False}

    def _info(self, ws, project):
        self.builds += 1
        return dict(INFO)

    def _save(self, name="golden", replace=False):
        with patch("pbz.synthtest.QUERY", self._query), \
             patch("pbz.synth.build_info", self._info), \
             patch("pbz.synthtest.model_hash", return_value="abcd"), \
             patch("pbz.synthtest._stale", return_value=False):
            return synthtest.save(self.ws, self.project, name, SPEC, replace=replace)

    @contextlib.contextmanager
    def _no_build_or_query(self):
        """Fail-fast QUERY/build doubles: any build or query in the guarded
        operation is a contract violation, not a counter checked afterwards."""
        def forbidden_query(*_args, **_kwargs):
            self.queries += 1
            raise AssertionError("QUERY must not run before the state path refuses")

        def forbidden_build(*_args, **_kwargs):
            self.builds += 1
            raise AssertionError("build_info must not run before the state path refuses")

        with patch("pbz.synthtest.QUERY", forbidden_query), \
                patch("pbz.synth.build_info", forbidden_build):
            yield

    @staticmethod
    def _watcher(opened, *spellings):
        """builtins.open watcher matching every spelling (alias and resolved)."""
        real = open
        wanted = {os.path.normcase(os.path.abspath(path)) for path in spellings}

        def watch(path, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(path))) in wanted:
                opened.append(path)
            return real(path, *args, **kwargs)

        return watch

    def test_absent_name_is_not_found(self):
        with self._no_build_or_query():
            with self.assertRaises(PbzError) as caught:
                synthtest.run(self.ws, self.project, "missing")
            self.assertEqual(caught.exception.code, "NOT_FOUND")
            with self.assertRaises(PbzError) as removed:
                synthtest.remove(self.ws, "missing")
            self.assertEqual(removed.exception.code, "NOT_FOUND")
        self.assertEqual(self.queries, 0)
        self.assertEqual(self.builds, 0)

    def test_hardlink_refuses_before_build_and_is_unreadable(self):
        os.makedirs(os.path.join(self.ws.pbz_dir, "synth-tests"), exist_ok=True)
        outside = os.path.join(self.outside.name, "golden.json")
        with open(outside, "wb") as handle:
            handle.write(b"CANARY")
        leaf = os.path.join(self.ws.pbz_dir, "synth-tests", "golden.json")
        try:
            os.link(outside, leaf)
        except OSError:
            self.skipTest("hardlink is unavailable")
        original = os.stat(leaf)
        opened = []
        # Watch the leaf alias and the external target spelling alike.
        watch = self._watcher(opened, leaf, outside, os.path.realpath(leaf))
        with patch("builtins.open", side_effect=watch), self._no_build_or_query():
            with self.assertRaises(PbzError) as caught:
                synthtest.save(self.ws, self.project, "golden", SPEC)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            listed = synthtest.list_(self.ws)
            with self.assertRaises(PbzError):
                synthtest.run(self.ws, self.project, "golden")
            with self.assertRaises(PbzError):
                synthtest.remove(self.ws, "golden")
        self.assertEqual(self.builds, 0)
        self.assertEqual(self.queries, 0)
        self.assertEqual(opened, [])
        self.assertEqual(listed["tests"], [{"name": "golden", "error": "unreadable"}])
        self.assertEqual(open(outside, "rb").read(), b"CANARY")
        self.assertEqual(list(Path(self.ws.pbz_dir).rglob("*.pbz-tmp")), [])
        self.assertTrue(os.path.lexists(leaf))
        self.assertTrue(os.path.samestat(os.stat(leaf), original))
        self.assertTrue(os.path.samefile(leaf, outside))

    def test_junctioned_pbz_refuses_save(self):
        from _junction import make_junction
        external = self.outside.name
        canary = os.path.join(external, "kept.txt")
        with open(canary, "wb") as handle:
            handle.write(b"OUT")
        make_junction(self, self.ws.pbz_dir, external)
        with self._no_build_or_query():
            with self.assertRaises(PbzError) as caught:
                synthtest.save(self.ws, self.project, "golden", SPEC)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(self.builds, 0)
        self.assertEqual(self.queries, 0)
        self.assertEqual(open(canary, "rb").read(), b"OUT")

    def test_dangling_alias_is_not_not_found(self):
        os.makedirs(os.path.join(self.ws.pbz_dir, "synth-tests"), exist_ok=True)
        leaf = os.path.join(self.ws.pbz_dir, "synth-tests", "dangling.json")
        try:
            os.symlink(os.path.join(self.outside.name, "missing.json"), leaf)
        except OSError:
            self.skipTest("symlink is unavailable")
        with self._no_build_or_query():
            for call in (lambda: synthtest.run(self.ws, self.project, "dangling"),
                         lambda: synthtest.remove(self.ws, "dangling")):
                with self.assertRaises(PbzError) as caught:
                    call()
                self.assertNotEqual(caught.exception.code, "NOT_FOUND")
                self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(self.builds, 0)
        self.assertEqual(self.queries, 0)

    def test_failed_replace_keeps_prior_bytes(self):
        self._save("golden")
        path = os.path.join(self.ws.pbz_dir, "synth-tests", "golden.json")
        before = open(path, "rb").read()
        real = os.replace

        def boom(src, dst):
            if str(src).endswith(".pbz-tmp"):
                raise OSError("replace")
            return real(src, dst)

        with patch("os.replace", side_effect=boom):
            with self.assertRaises(PbzError):
                self._save("golden", replace=True)
        self.assertEqual(open(path, "rb").read(), before)
        self.assertEqual(list(Path(self.ws.pbz_dir).rglob("*.pbz-tmp")), [])

    def test_aliased_leaf_lists_unreadable_without_open(self):
        os.makedirs(os.path.join(self.ws.pbz_dir, "synth-tests"), exist_ok=True)
        outside = os.path.join(self.outside.name, "alias.json")
        with open(outside, "wb") as handle:
            handle.write(b"{}")
        leaf = os.path.join(self.ws.pbz_dir, "synth-tests", "alias.json")
        try:
            os.symlink(outside, leaf)
        except OSError:
            self.skipTest("symlink is unavailable")
        opened = []
        watch = self._watcher(opened, leaf, outside, os.path.realpath(leaf))
        with patch("builtins.open", side_effect=watch), self._no_build_or_query():
            listed = synthtest.list_(self.ws)
        self.assertEqual(listed["tests"][0]["error"], "unreadable")
        self.assertEqual(opened, [])
        self.assertEqual(self.builds, 0)
        self.assertEqual(self.queries, 0)


class PrivateRootRestoreProbeTests(unittest.TestCase):
    """T30-1: fixture setup must restore the caller's PBZ_PRIVATE_ROOT."""

    def _run_one_case(self):
        case = SynthtestStatePathTests("test_absent_name_is_not_found")
        result = unittest.TestResult()
        case.run(result)
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)

    def test_prior_private_root_value_is_restored(self):
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": "sentinel-private-root"}):
            self._run_one_case()
            self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), "sentinel-private-root")

    def test_unset_private_root_stays_unset(self):
        with patch.dict(os.environ):
            os.environ.pop("PBZ_PRIVATE_ROOT", None)
            self._run_one_case()
            self.assertNotIn("PBZ_PRIVATE_ROOT", os.environ)


class HardlinkRefusalProbeTests(unittest.TestCase):
    # T30-3 RED: the original case passes even when either defect is present.

    def test_detects_nested_temp_residue(self):
        case = SynthtestStatePathTests("test_hardlink_refuses_before_build_and_is_unreadable")
        try:
            case.setUp()
            golden_dir = Path(case.ws.pbz_dir) / "synth-tests"
            golden_dir.mkdir(parents=True, exist_ok=True)
            (golden_dir / "planted.pbz-tmp").touch()
            with self.assertRaises(
                AssertionError, msg="T30-3: hardlink case did not detect nested .pbz-tmp residue"
            ):
                case.test_hardlink_refuses_before_build_and_is_unreadable()
        finally:
            case.doCleanups()

    def test_detects_hardlink_replacement(self):
        def fake(ws, name):
            leaf = Path(os.path.join(ws.pbz_dir, "synth-tests", "golden.json"))
            leaf.unlink()
            # Path.write_bytes bypasses the case's builtins.open watcher.
            leaf.write_bytes(b"CANARY")
            raise PbzError("UNSAFE_PATH", "simulated refusal after replacing the hardlink")

        case = SynthtestStatePathTests("test_hardlink_refuses_before_build_and_is_unreadable")
        try:
            case.setUp()
            with patch.object(synthtest, "remove", fake), self.assertRaises(
                AssertionError, msg="T30-3: hardlink case did not detect replacement with identical bytes"
            ):
                case.test_hardlink_refuses_before_build_and_is_unreadable()
        finally:
            case.doCleanups()


if __name__ == "__main__":
    unittest.main()
