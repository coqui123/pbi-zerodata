"""diff --patch and push refuse aliased or hardlinked mirror files.

Run: python tests/test_mirror_alias_disclosure.py
"""
from __future__ import annotations

import hashlib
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
from pbz import dpapi, guard, mirror, validate  # noqa: E402

CANARY = "CANARY-LITERAL-99"


def _reset():
    guard._ROOT.clear()
    guard._SYN.clear()
    guard._POL.clear()


class MirrorAliasDisclosureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.private_tmp.cleanup)
        env_patch = patch.dict(os.environ, PBZ_PRIVATE_ROOT=self.private_tmp.name)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.addCleanup(_reset)
        self.ws = Workspace(self.tmp.name)
        open(os.path.join(self.tmp.name, "X.pbip"), "w", encoding="utf-8").close()
        self.project = Project(self.ws, "X")
        os.makedirs(self.project.model_dir + os.sep + "definition", exist_ok=True)
        os.makedirs(self.project.mirror_model + os.sep + "definition", exist_ok=True)
        self.real = os.path.join(self.project.model_dir, "definition", "model.tmdl")
        self.mirror_file = os.path.join(self.project.mirror_model, "definition", "model.tmdl")
        with open(self.real, "w", encoding="utf-8") as handle:
            handle.write(CANARY + "\n")
        self.rel = "X.SemanticModel/definition/model.tmdl"
        os.makedirs(self.ws.private, exist_ok=True)
        _reset()

    def _manifest(self, mirror_hash):
        mirror.save_manifest(self.ws, self.project, {"version": 1, "project": "X", "files": {
            self.rel: {"real": "abc", "mirror": mirror_hash}}})

    def test_hardlink_diff_and_push_refuse_without_canary(self):
        try:
            os.link(self.real, self.mirror_file)
        except OSError:
            self.skipTest("hardlink is unavailable")
        digest = hashlib.sha256(Path(self.real).read_bytes()).hexdigest()
        self._manifest("0" * 64)
        before = Path(self.real).read_bytes()
        man_before = Path(mirror.manifest_path(self.ws, self.project)).read_bytes()
        with self.assertRaises(PbzError) as caught:
            mirror.diff(self.ws, self.project, patch=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn(CANARY, str(caught.exception))
        self.assertNotIn(CANARY, caught.exception.detail)
        with self.assertRaises(PbzError) as pushed:
            mirror.push(self.ws, self.project)
        self.assertEqual(pushed.exception.code, "REFUSED")
        self.assertNotIn(CANARY, str(pushed.exception))
        self.assertEqual(Path(self.real).read_bytes(), before)
        self.assertEqual(Path(mirror.manifest_path(self.ws, self.project)).read_bytes(), man_before)
        self.assertEqual(list(__import__("pathlib").Path(self.ws.root).rglob("*.pbz-tmp")), [])
        self.assertNotEqual(digest, "")

    def _swap_open(self, path, secret, reads):
        real_open = open

        class Guard:
            def __init__(self, raw):
                self.raw = raw

            def read(self, *args, **kwargs):
                reads["n"] += 1
                return self.raw.read(*args, **kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.raw.close()

            def fileno(self):
                return self.raw.fileno()

            def close(self):
                self.raw.close()

        def swapped(target, *args, **kwargs):
            if os.path.normcase(str(target)) != os.path.normcase(path):
                return real_open(target, *args, **kwargs)
            return Guard(real_open(secret, *args, **kwargs))

        return swapped

    def test_substituted_handle_during_diff_discovery_refuses(self):
        text = "table T\n"
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write(text)
        self._manifest("0" * 64)
        secret = os.path.join(self.tmp.name, "outside-model.tmdl")
        with open(secret, "wb") as handle:
            handle.write(CANARY.encode())
        reads = {"n": 0}
        before = Path(self.real).read_bytes()
        man_before = Path(mirror.manifest_path(self.ws, self.project)).read_bytes()
        with patch("builtins.open", self._swap_open(self.mirror_file, secret, reads)):
            with self.assertRaises(PbzError) as caught:
                mirror.diff(self.ws, self.project, patch=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn(CANARY, str(caught.exception))
        self.assertEqual(reads["n"], 0)
        self.assertEqual(Path(self.real).read_bytes(), before)
        self.assertEqual(Path(mirror.manifest_path(self.ws, self.project)).read_bytes(), man_before)
        self.assertEqual(Path(secret).read_bytes(), CANARY.encode())

    def test_substituted_handle_during_push_post_hash_refuses(self):
        text = "table T\n"
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write(text)
        digest = hashlib.sha256(text.encode()).hexdigest()
        real_digest = hashlib.sha256(Path(self.real).read_bytes()).hexdigest()
        mirror.save_manifest(self.ws, self.project, {"version": 1, "project": "X", "files": {
            self.rel: {"real": real_digest, "mirror": "0" * 64}}})
        secret = os.path.join(self.tmp.name, "swap-model.tmdl")
        with open(secret, "wb") as handle:
            handle.write(CANARY.encode())
        reads = {"n": 0}
        before = Path(self.real).read_bytes()
        man_before = Path(mirror.manifest_path(self.ws, self.project)).read_bytes()
        swap = self._swap_open(self.mirror_file, secret, reads)
        real_open = open
        state = {"phase": "pre"}

        def after_validate(*args, **kwargs):
            state["phase"] = "post"
            return []

        def phased(target, *args, **kwargs):
            if state["phase"] == "post" and os.path.normcase(str(target)) == os.path.normcase(self.mirror_file):
                return swap(target, *args, **kwargs)
            return real_open(target, *args, **kwargs)

        with patch("pbz.mirror.validate.run_stage", side_effect=after_validate), \
             patch("pbz.mirror._select", return_value=({"changed": [self.rel], "added": [], "deleted": []}, [])), \
             patch("pbz.mirror.project_files", return_value=[]), \
             patch("pbz.mirror.excluded_mirror_additions", return_value=[]), \
             patch("pbz.mirror.desktop.find_instance", return_value=None), \
             patch("builtins.open", side_effect=phased):
            with self.assertRaises(PbzError) as caught:
                mirror._push(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn(CANARY, str(caught.exception))
        self.assertEqual(reads["n"], 0)
        self.assertEqual(Path(self.real).read_bytes(), before)
        self.assertEqual(Path(mirror.manifest_path(self.ws, self.project)).read_bytes(), man_before)
        self.assertEqual(list(__import__("pathlib").Path(self.ws.root).rglob("*.pbz-tmp")), [])
        stage = os.path.join(self.ws.private, "stage")
        if os.path.isdir(stage):
            self.assertEqual(list(__import__("pathlib").Path(stage).iterdir()), [])
        self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "transactions",
                                                      self.project.name, ".commit-lock")))
        self.assertNotEqual(digest, None)

    def test_deleted_and_added_are_not_refused(self):
        real_digest = hashlib.sha256(Path(self.real).read_bytes()).hexdigest()
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write("table T\n")
        mirror.save_manifest(self.ws, self.project, {"version": 1, "project": "X", "files": {
            self.rel: {"real": real_digest, "mirror": "0" * 64}}})
        out = mirror.diff(self.ws, self.project, patch=True)
        self.assertIn(self.rel, out["changed"] + out["added"])
        self.assertNotIn(CANARY, out.get("patch", ""))
        os.remove(self.mirror_file)
        deleted = mirror.diff(self.ws, self.project, patch=True)
        self.assertIn(self.rel, deleted["deleted"])
        added_rel = "X.SemanticModel/definition/extra.tmdl"
        with open(os.path.join(self.project.mirror_model, "definition", "extra.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table Extra\n")
        added = mirror.diff(self.ws, self.project, patch=True)
        self.assertIn(added_rel, added["added"])
        validated = {"n": 0}

        def mark(*args, **kwargs):
            validated["n"] += 1
            return []

        with patch("pbz.mirror.validate.run_stage", side_effect=mark), \
             patch("pbz.mirror.desktop.find_instance", return_value=None):
            result = mirror._push(self.ws, self.project, dry_run=True)
        self.assertNotEqual(result.get("result"), "REFUSED")
        self.assertNotEqual(result.get("error"), "REFUSED")
        self.assertIn(result.get("result"), ("DRY_RUN_OK", "CONFLICT", "INVALID", "NOTHING_TO_PUSH"))
        self.assertGreaterEqual(validated["n"], 1)

    def _write_exact_baseline(self, files):
        manifest_files = {}
        for rel, content in files.items():
            digest = hashlib.sha256(content).hexdigest()
            manifest_files[rel] = {"real": digest, "mirror": digest}
            for root in (self.ws.root, self.ws.mirror, mirror.base_dir(self.ws, self.project)):
                path = Path(root) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
        mirror.save_manifest(self.ws, self.project, {
            "version": 1, "project": "X", "files": manifest_files,
        })

    def _assert_stage_files(self, stage, expected):
        root = Path(stage)
        self.assertEqual({path.relative_to(root).as_posix(): path.read_bytes()
                          for path in root.rglob("*") if path.is_file()}, expected)
        return []

    def test_addition_only_stages_and_creates_extra_table(self):
        model = b"model Model\n\tculture: en-US\n"
        extra = b"table Extra\n"
        extra_rel = "X.SemanticModel/definition/extra.tmdl"
        self._write_exact_baseline({self.rel: model})
        (Path(self.ws.mirror) / extra_rel).write_bytes(extra)
        real_extra = Path(self.ws.root) / extra_rel
        manifest = Path(mirror.manifest_path(self.ws, self.project))
        manifest_before = manifest.read_bytes()
        pbip_before = Path(self.project.pbip).read_bytes()

        changes = mirror.diff(self.ws, self.project, patch=True)
        self.assertEqual(changes["added"], [extra_rel])
        self.assertEqual(changes["changed"], [])
        self.assertEqual(changes["deleted"], [])

        def validate_stage(ws, project, stage, tm):
            return self._assert_stage_files(stage, {self.rel: model, extra_rel: extra, "X.pbip": pbip_before})

        with patch.object(validate, "run_stage", side_effect=validate_stage) as validator, \
                patch.object(mirror.desktop, "find_instance", return_value=None):
            dry = mirror._push(self.ws, self.project, dry_run=True)
            validator.assert_called_once()
            self.assertEqual(dry["result"], "DRY_RUN_OK")
            self.assertEqual(dry["objects"], ["+ table Extra"])
            self.assertFalse(os.path.lexists(real_extra))
            self.assertEqual(Path(self.real).read_bytes(), model)
            self.assertEqual(Path(self.project.pbip).read_bytes(), pbip_before)
            self.assertEqual(manifest.read_bytes(), manifest_before)

            pushed = mirror._push(self.ws, self.project)
        self.assertEqual(validator.call_count, 2)
        self.assertEqual(pushed["result"], "PUSHED")
        self.assertEqual(real_extra.read_bytes(), extra)

    def test_deletion_only_stages_and_removes_extra_table(self):
        model = b"model Model\n\tculture: en-US\n"
        extra = b"table Extra\n"
        extra_rel = "X.SemanticModel/definition/tables/Extra.tmdl"
        self._write_exact_baseline({self.rel: model, extra_rel: extra})
        (Path(self.ws.mirror) / extra_rel).unlink()
        real_extra = Path(self.ws.root) / extra_rel
        manifest = Path(mirror.manifest_path(self.ws, self.project))
        manifest_before = manifest.read_bytes()
        pbip_before = Path(self.project.pbip).read_bytes()

        changes = mirror.diff(self.ws, self.project, patch=True)
        self.assertEqual(changes["deleted"], [extra_rel])
        self.assertEqual(changes["changed"], [])
        self.assertEqual(changes["added"], [])

        def validate_stage(ws, project, stage, tm):
            self.assertFalse(os.path.lexists(Path(stage) / extra_rel))
            return self._assert_stage_files(stage, {self.rel: model, "X.pbip": pbip_before})

        with patch.object(validate, "run_stage", side_effect=validate_stage) as validator, \
                patch.object(mirror.desktop, "find_instance", return_value=None):
            dry = mirror._push(self.ws, self.project, dry_run=True)
            validator.assert_called_once()
            self.assertEqual(dry["result"], "DRY_RUN_OK")
            self.assertEqual(real_extra.read_bytes(), extra)
            self.assertEqual(Path(self.real).read_bytes(), model)
            self.assertEqual(Path(self.project.pbip).read_bytes(), pbip_before)
            self.assertEqual(manifest.read_bytes(), manifest_before)

            pushed = mirror._push(self.ws, self.project)
        self.assertEqual(validator.call_count, 2)
        self.assertEqual(pushed["result"], "PUSHED")
        self.assertFalse(os.path.lexists(real_extra))

    def test_t25_4_independent_addition_and_deletion_detect_sabotage(self):
        legacy = "test_deleted_and_added_are_not_refused"
        mutations = ("CONFLICT", "NOTHING_TO_PUSH", "wrong staged set")
        push = mirror._push

        def run_target(name, mutation=None):
            delivered = []
            validated = []

            def push_with_mutation(ws, project, *args, **kwargs):
                validator = validate.run_stage
                calls_before = len(validated)

                def inspect_stage(stage_ws, stage_project, stage, tm):
                    real = mirror._staged_inventory(ws.root, project)
                    staged = mirror._staged_inventory(stage, project)
                    added = staged.keys() - real.keys()
                    deleted = real.keys() - staged.keys()
                    validated.append((bool(added), bool(deleted)))
                    if mutation == "wrong staged set" and (added or deleted):
                        for rel in added:
                            (Path(stage) / rel).unlink()
                        for rel in deleted:
                            path = Path(stage) / rel
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_bytes((Path(ws.root) / rel).read_bytes())
                        delivered.append(mutation)
                    return validator(stage_ws, stage_project, stage, tm)

                with patch.object(validate, "run_stage", inspect_stage):
                    result = push(ws, project, *args, **kwargs)
                if (mutation in ("CONFLICT", "NOTHING_TO_PUSH")
                        and len(validated) > calls_before and result.get("result") == "DRY_RUN_OK"):
                    delivered.append(mutation)
                    return {**result, "result": mutation}
                return result

            result = unittest.TestResult()
            with patch.object(mirror, "_push", push_with_mutation), \
                    patch.multiple(guard, _ROOT={}, _SYN={}, _POL={}):
                type(self)(name).run(result)
            details = result.failures + result.errors + result.skipped
            self.assertEqual(result.testsRun, 1, name)
            self.assertFalse(result.errors or result.skipped, (name, mutation, details))
            self.assertTrue(validated, (name, mutation, "validation did not run"))
            if mutation is not None:
                self.assertIn(mutation, delivered, (name, "mutation did not reach the target"))
            return result, validated

        for mutation in (None, *mutations):
            result, _ = run_target(legacy, mutation)
            self.assertTrue(result.wasSuccessful(), (legacy, mutation, result.failures))

        diagnostic = f"{legacy} accepts CONFLICT, NOTHING_TO_PUSH, and the wrong staged set"
        names = unittest.defaultTestLoader.getTestCaseNames(type(self))
        for pattern, expected in (("addition_only", (True, False)), ("deletion_only", (False, True))):
            with self.subTest(pattern=pattern):
                targets = [name for name in names
                           if pattern in name and "t25_4" not in name and name != legacy]
                self.assertTrue(targets, f"no independent {pattern} targets found; {diagnostic}")
                for name in targets:
                    with self.subTest(target=name):
                        clean, validated = run_target(name)
                        self.assertTrue(clean.wasSuccessful(), clean.failures)
                        self.assertEqual(set(validated), {expected}, name)
                        for mutation in mutations:
                            with self.subTest(mutation=mutation):
                                result, validated = run_target(name, mutation)
                                self.assertEqual(set(validated), {expected}, name)
                                self.assertTrue(result.failures, f"{name} accepts {mutation}")

    def test_post_validation_delete_is_conflict(self):
        text = "table T\n"
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write(text)
        digest = hashlib.sha256(text.encode()).hexdigest()
        real_digest = hashlib.sha256(Path(self.real).read_bytes()).hexdigest()
        mirror.save_manifest(self.ws, self.project, {"version": 1, "project": "X", "files": {
            self.rel: {"real": real_digest, "mirror": "0" * 64}}})
        before = Path(self.real).read_bytes()
        man_before = Path(mirror.manifest_path(self.ws, self.project)).read_bytes()
        ran = {"n": 0}

        def drop(*args, **kwargs):
            ran["n"] += 1
            os.remove(self.mirror_file)
            return []

        with patch("pbz.mirror.validate.run_stage", side_effect=drop), \
             patch("pbz.mirror._select", return_value=({"changed": [self.rel], "added": [], "deleted": []}, [])), \
             patch("pbz.mirror.project_files", return_value=[]), \
             patch("pbz.mirror.excluded_mirror_additions", return_value=[]), \
             patch("pbz.mirror.desktop.find_instance", return_value=None):
            try:
                result = mirror._push(self.ws, self.project)
            except PbzError as err:
                self.fail(err.code)
        self.assertEqual(ran["n"], 1)
        self.assertFalse(os.path.lexists(self.mirror_file))
        self.assertEqual(result.get("result"), "CONFLICT")
        self.assertEqual(Path(self.real).read_bytes(), before)
        self.assertEqual(Path(mirror.manifest_path(self.ws, self.project)).read_bytes(), man_before)
        stage = os.path.join(self.ws.private, "stage")
        if os.path.isdir(stage):
            self.assertEqual(list(__import__("pathlib").Path(stage).iterdir()), [])
        self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "transactions",
                                                      self.project.name, ".commit-lock")))
        self.assertEqual(list(__import__("pathlib").Path(self.ws.root).rglob("*.pbz-tmp")), [])
        self.assertNotEqual(digest, None)

    def test_guard_denies_hardlinked_mirror_read_and_search(self):
        try:
            os.link(self.real, self.mirror_file)
        except OSError:
            self.skipTest("hardlink is unavailable")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        _reset()
        event = {"tool_name": "Read", "cwd": self.ws.root, "tool_input": {"file_path": self.mirror_file}}
        self.assertEqual(guard.decide(event), "definition")
        _reset()
        grep = {"tool_name": "Grep", "cwd": self.ws.root, "tool_input": {"path": self.ws.mirror}}
        self.assertEqual(guard.decide(grep), "search")
        _reset()
        self.assertEqual(self._shell("rg secret pbz-workspace", self.ws.root), "search")
        clean = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "clean.tmdl")
        with open(clean, "w", encoding="utf-8") as handle:
            handle.write("table Clean\n")
        _reset()
        # The hardlinked sibling still makes a directory search denied. A direct read of the clean file is allowed.
        self.assertIsNone(guard.classify_path(guard.norm(clean)))

    def _shell(self, cmd, cwd):
        _reset()
        return guard.check_shell(cmd, cwd)

    def test_status_does_not_use_file_sha(self):
        # Proven boundary: the status path (mirror_changes with the default
        # checked=False) never calls the unchecked file_sha helper; it hashes
        # through the alias-safe checked read. (The checked parameter itself
        # is vestigial in production, so file_sha non-use is what is pinned.)
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write("table T\n")
        with open(self.mirror_file, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        self._manifest(digest)
        manifest = mirror.load_manifest(self.ws, self.project)
        with patch("pbz.mirror.file_sha", side_effect=AssertionError("file_sha must not run")):
            changes = mirror.mirror_changes(self.ws, self.project, manifest)
            self.assertEqual(changes["changed"], [])
            # Changed-file classification still works under the same ban.
            with open(self.mirror_file, "w", encoding="utf-8") as handle:
                handle.write("table U\n")
            changes = mirror.mirror_changes(self.ws, self.project, manifest)
        self.assertEqual(changes["changed"], [self.rel])
        self.assertEqual(changes["deleted"], [])

    def test_checked_missing_never_calls_file_sha(self):
        self._manifest("0" * 64)
        if os.path.lexists(self.mirror_file):
            os.remove(self.mirror_file)
        with patch("pbz.mirror.file_sha", side_effect=AssertionError("file_sha must not run")):
            out = mirror.mirror_changes(self.ws, self.project,
                                        mirror.load_manifest(self.ws, self.project), checked=True)
        self.assertEqual(out["deleted"], [self.rel])
        self.assertEqual(out["changed"], [])

    def test_push_summary_does_not_reread_deleted_mirror(self):
        text = "table T\n"
        with open(self.mirror_file, "w", encoding="utf-8") as handle:
            handle.write(text)
        real_digest = hashlib.sha256(Path(self.real).read_bytes()).hexdigest()
        mirror.save_manifest(self.ws, self.project, {"version": 1, "project": "X", "files": {
            self.rel: {"real": real_digest, "mirror": hashlib.sha256(text.encode()).hexdigest()}}})
        os.remove(self.mirror_file)
        secret = os.path.join(self.tmp.name, "alias-target.tmdl")
        with open(secret, "wb") as handle:
            handle.write(CANARY.encode())
        reads = {"n": 0}
        real_open = open

        def watch(target, *args, **kwargs):
            handle = real_open(target, *args, **kwargs)
            if os.path.normcase(str(target)) == os.path.normcase(self.mirror_file):
                raw_read = handle.read

                def counted(*a, **k):
                    reads["n"] += 1
                    return raw_read(*a, **k)

                handle.read = counted
            return handle

        def plant_alias(*args, **kwargs):
            try:
                os.link(secret, self.mirror_file)
            except OSError:
                self.skipTest("hardlink is unavailable")
            return []

        with patch("pbz.mirror.validate.run_stage", side_effect=plant_alias), \
             patch("pbz.mirror._select", return_value=({"changed": [], "added": [], "deleted": [self.rel]}, [])), \
             patch("pbz.mirror.project_files", return_value=[]), \
             patch("pbz.mirror.excluded_mirror_additions", return_value=[]), \
             patch("pbz.mirror.desktop.find_instance", return_value=None), \
             patch("builtins.open", side_effect=watch):
            result = mirror._push(self.ws, self.project, dry_run=True)
        self.assertEqual(result.get("result"), "CONFLICT")
        self.assertEqual(reads["n"], 0)
        self.assertNotIn(CANARY, json.dumps(result))
        self.assertEqual(Path(secret).read_bytes(), CANARY.encode())

    def test_guard_denies_mirror_root_junction_and_page_leaf(self):
        from _junction import make_junction
        import shutil
        outside = os.path.join(self.tmp.name, "outside-mirror")
        os.makedirs(outside)
        with open(os.path.join(outside, "secret.tmdl"), "wb") as handle:
            handle.write(CANARY.encode())
        shutil.rmtree(self.ws.mirror)
        make_junction(self, self.ws.mirror, outside)
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        _reset()
        leaf = os.path.join(self.ws.mirror, "secret.tmdl")
        event = {"tool_name": "Read", "cwd": self.ws.root, "tool_input": {"file_path": leaf}}
        self.assertIsNotNone(guard.decide(event))
        # Separate tree: junctioned pages directory under a fresh mirror root.
        _reset()
        if os.path.isdir(self.ws.mirror) or os.path.islink(self.ws.mirror) or os.path.lexists(self.ws.mirror):
            try:
                os.remove(self.ws.mirror)
            except OSError:
                shutil.rmtree(self.ws.mirror, ignore_errors=True)
        report_def = os.path.join(self.ws.mirror, "X.Report", "definition")
        os.makedirs(report_def, exist_ok=True)
        page_outside = os.path.join(self.tmp.name, "page-out")
        os.makedirs(page_outside)
        pages = os.path.join(report_def, "pages")
        make_junction(self, pages, page_outside)
        visual = os.path.join(pages, "p1", "visuals", "v1", "visual.json")
        os.makedirs(os.path.dirname(visual), exist_ok=True)
        with open(visual, "w", encoding="utf-8") as handle:
            handle.write("{}")
        _reset()
        page_event = {"tool_name": "Read", "cwd": self.ws.root, "tool_input": {"file_path": visual}}
        self.assertIsNotNone(guard.decide(page_event))


class MirrorFixtureLifecycleTests(unittest.TestCase):
    def test_mirror_fixtures_release_state(self):
        from test_mirror import main
        from test_mirror_writers_root import MirrorWriterTests

        def prior_validator(*args, **kwargs):
            return []

        with tempfile.TemporaryDirectory() as sandbox:
            prior_root = os.path.join(sandbox, "prior-private")
            with patch.dict(os.environ, PBZ_PRIVATE_ROOT=prior_root), \
                    patch.object(validate, "run_stage", prior_validator), \
                    patch.object(tempfile, "tempdir", sandbox), \
                    patch.multiple(guard, _ROOT={}, _SYN={}, _POL={}):
                # Keep the real synthetic pull and edit. Stop at the edited
                # push, after main installs its validator stub.
                push_results = [
                    {"result": "NOTHING_TO_PUSH"},
                    RuntimeError("synthetic push failure"),
                ]
                # Pass through DPAPI for this synthetic pull on any platform.
                with patch.object(dpapi, "protect", side_effect=lambda data: data), \
                        patch.object(dpapi, "unprotect", side_effect=lambda data: data), \
                        patch.object(mirror, "push", side_effect=push_results):
                    with self.assertRaisesRegex(RuntimeError, "^synthetic push failure$"):
                        main()
                with self.subTest(state="main validator"):
                    self.assertIs(validate.run_stage, prior_validator)
                with self.subTest(state="main environment"):
                    self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), prior_root)
                with self.subTest(state="main temporary paths"):
                    self.assertEqual(os.listdir(sandbox), [])

                alias = MirrorAliasDisclosureTests()
                try:
                    alias.setUp()
                    guard._ROOT[alias.tmp.name] = alias.tmp.name
                    guard._SYN[alias.tmp.name] = True
                    guard._POL[alias.tmp.name] = {"version": 1}
                    alias.tearDown()
                finally:
                    alias.doCleanups()
                with self.subTest(state="alias environment"):
                    self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), prior_root)
                for cache_name in ("_ROOT", "_SYN", "_POL"):
                    with self.subTest(state=f"alias guard cache {cache_name}"):
                        self.assertFalse(getattr(guard, cache_name))
                for path in (alias.tmp.name, alias.private_tmp.name):
                    with self.subTest(state="alias temporary path", path=path):
                        self.assertFalse(os.path.lexists(path))

                # Seed the writer independently of the alias cleanup result.
                with patch.dict(os.environ, PBZ_PRIVATE_ROOT=prior_root):
                    writer = MirrorWriterTests()
                    try:
                        writer.setUp()
                        with self.subTest(state="writer private root"):
                            fixture_root = Path(writer.tmp.name).resolve()
                            private_root = Path(writer.ws.private).resolve()
                            self.assertIn(fixture_root, private_root.parents,
                                          f"{private_root} must be inside {fixture_root}")
                        writer.tearDown()
                    finally:
                        writer.doCleanups()
                with self.subTest(state="writer temporary path"):
                    self.assertFalse(os.path.lexists(writer.tmp.name))


if __name__ == "__main__":
    unittest.main()

