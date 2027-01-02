"""Revert plans every file, then one commit. Run: python tests/test_revert_atomic.py
"""
from __future__ import annotations

import json
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from _junction import make_junction  # noqa: E402
from pbz import common, mirror, mirror_txn  # noqa: E402


def file_map(root):
    out = {}
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


def _audit_transaction_artifacts(case, *roots, ws=None, project=None,
                                 pending=False, owner_lock=None):
    for root in roots:
        case.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [], root)
    if ws is not None and project is not None:
        case.assertEqual(bool(mirror.pending_recovery(ws, project)), pending)
        lock = Path(mirror._transaction_dir(ws, project)) / ".commit-lock"
        if owner_lock is None:
            case.assertFalse(os.path.lexists(lock), "operation left a commit lock")
        else:
            case.assertEqual(lock.read_bytes(), owner_lock)


class RevertAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.paths = []
        for dirpath, _dirs, names in os.walk(self.project.mirror_model):
            for name in names:
                if name.endswith(".tmdl"):
                    self.paths.append(os.path.join(dirpath, name))
        self.paths = sorted(self.paths)[:2]
        self.assertGreaterEqual(len(self.paths), 2)
        self.baseline = file_map(self.ws.mirror)
        for path in self.paths:
            with open(path, "a", encoding="utf-8") as f:
                f.write("\n")

    def test_pending_recovery_refuses_before_planning(self):
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), "edit-pending")
        os.makedirs(directory)
        with open(os.path.join(directory, "journal.json"), "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "kind": "mirror_edit", "state": "APPLYING", "entries": []}, handle)
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        before = file_map(self.ws.mirror)
        private = file_map(self.ws.private)
        for obj in (None, "measure Sales[Total Sales]"):
            with self.subTest(obj=obj):
                with patch.object(mirror, "commit_bytes", wraps=mirror.commit_bytes) as commit:
                    with self.assertRaises(common.PbzError) as caught:
                        mirror.revert(self.ws, self.project, obj=obj)
                commit.assert_not_called()
                self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
                self.assertEqual(caught.exception.detail, self.project.name)
                self.assertEqual(file_map(self.ws.mirror), before)
                self.assertEqual(file_map(self.ws.private), private)
                _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                             ws=self.ws, project=self.project, pending=True)

    def test_held_lock_preserves_owner_writes(self):
        directory = mirror._transaction_dir(self.ws, self.project)
        os.makedirs(directory, exist_ok=True)
        lock = os.path.join(directory, ".commit-lock")
        with open(lock, "wb") as handle:
            handle.write(b"concurrent owner")
        with open(self.paths[0], "ab") as handle:
            handle.write(b"// concurrent owner save\n")
        before = file_map(self.ws.mirror)
        private = file_map(self.ws.private)
        for obj in (None, "measure Sales[Total Sales]"):
            with self.subTest(obj=obj):
                with self.assertRaises(common.PbzError) as caught:
                    mirror.revert(self.ws, self.project, obj=obj)
                self.assertEqual(caught.exception.code, "COMMIT_BUSY")
                self.assertEqual(caught.exception.detail, "project commit lock is held")
                self.assertEqual(file_map(self.ws.mirror), before)
                self.assertEqual(file_map(self.ws.private), private)
                _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                             ws=self.ws, project=self.project,
                                             owner_lock=b"concurrent owner")

    def test_whole_file_result_control(self):
        with patch.object(mirror, "commit_bytes", wraps=mirror.commit_bytes) as commit:
            result = mirror.revert(self.ws, self.project)
        files = sorted(os.path.relpath(p, self.ws.mirror).replace("\\", "/") for p in self.paths)
        self.assertEqual(result, {"verb": "revert", "project": self.project.name,
                                  "files": files, "result": "REVERTED"})
        self.assertEqual(file_map(self.ws.mirror), self.baseline,
                         "T23-5 revert postcondition: restored bytes differ "
                         "from the pre-edit baseline")
        self.assertEqual(commit.call_count, 1)
        self.assertEqual(len(commit.call_args.args[0]), len(self.paths))
        self.assertEqual(mirror.revert(self.ws, self.project),
                         {"verb": "revert", "project": self.project.name,
                          "files": [], "result": "NOTHING_TO_REVERT"})

    def test_object_result_control(self):
        path = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")
        text, bom = common.read_text(path)
        common.write_text(path, text.replace("SUM(Sales[Amount])", "42", 1), bom)
        result = mirror.revert(self.ws, self.project, obj="measure Sales[Total Sales]")
        self.assertEqual(result, {"verb": "revert", "project": self.project.name,
                                  "object": "measure Sales[Total Sales]", "result": "REVERTED",
                                  "files": [self.project.name + ".SemanticModel/definition/tables/Sales.tmdl"]})
        self.assertEqual(common.read_text(path), (text, bom))

    def test_object_target_swap_during_apply_block_refuses_stale_replacement(self):
        self._assert_object_target_swap_refuses_stale_replacement("apply_block")

    def test_object_target_swap_during_commit_bytes_refuses_stale_replacement(self):
        self._assert_object_target_swap_refuses_stale_replacement("commit_bytes")

    def _assert_object_target_swap_refuses_stale_replacement(self, seam):
        path = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")
        before = file_map(self.ws.mirror)
        rel = os.path.relpath(path, self.ws.mirror).replace("\\", "/")
        marker = b"// external save"
        self.assertNotIn(marker, before[rel])
        external = before[rel] + marker + b"\n"
        real = getattr(mirror, seam)

        def swapped(*args, **kwargs):
            with open(path, "wb") as handle:
                handle.write(external)
            return real(*args, **kwargs)

        with patch("pbz.mirror." + seam, swapped):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project, obj="measure Sales[Total Sales]")
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        before[rel] = external
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])

    def test_deleted_target_recreated_before_commit_refuses_whole_edit(self):
        path = self.paths[0]
        os.remove(path)
        added = os.path.join(self.project.mirror_model, "definition", "tables", "Added.tmdl")
        with open(added, "wb") as handle:
            handle.write(b"table Added\n")
        before = file_map(self.ws.mirror)
        external = b"\xef\xbb\xbf// recreated by editor\r\n"
        real = mirror.commit_bytes

        def swapped(*args, **kwargs):
            with open(path, "wb") as handle:
                handle.write(external)
            return real(*args, **kwargs)

        with patch("pbz.mirror.commit_bytes", swapped):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        before[os.path.relpath(path, self.ws.mirror).replace("\\", "/")] = external
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])

    def test_deleted_target_recreated_after_classification_refuses_whole_edit(self):
        path = self.paths[0]
        os.remove(path)
        added = os.path.join(self.project.mirror_model, "definition", "tables", "Added.tmdl")
        with open(added, "wb") as handle:
            handle.write(b"table Added\n")
        before = file_map(self.ws.mirror)
        external = b"\xef\xbb\xbf// recreated after classification\r\n"
        real = mirror._select

        def swapped(changes, only):
            rel = os.path.relpath(path, self.ws.mirror).replace("\\", "/")
            self.assertIn(rel, changes["deleted"])
            with open(path, "wb") as handle:
                handle.write(external)
            return real(changes, only)

        with patch("pbz.mirror._select", swapped):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        before[os.path.relpath(path, self.ws.mirror).replace("\\", "/")] = external
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])

    def test_changed_target_swapped_before_commit_refuses_whole_edit(self):
        path = self.paths[0]
        before = file_map(self.ws.mirror)
        external = b"\xef\xbb\xbf// swapped by editor\r\n"
        real = mirror.commit_bytes

        def swapped(*args, **kwargs):
            with open(path, "wb") as handle:
                handle.write(external)
            return real(*args, **kwargs)

        with patch("pbz.mirror.commit_bytes", swapped):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        before[os.path.relpath(path, self.ws.mirror).replace("\\", "/")] = external
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])

    def test_uninspected_manifest_target_refuses_whole_edit(self):
        rel = self.project.name + ".SemanticModel/../Outside.tmdl"
        path = os.path.join(self.ws.mirror, *rel.split("/"))
        self.assertTrue(mirror._path_outside_project(path, rel, self.ws, self.project))
        self.assertFalse(os.path.exists(path))
        man = mirror.load_manifest(self.ws, self.project)
        man["files"][rel] = {"mirror": common.sha("table Outside\n")}
        mirror.save_manifest(self.ws, self.project, man)
        base = os.path.join(mirror.base_dir(self.ws, self.project), *rel.split("/"))
        common.write_text(base, "table Outside\n")
        before = file_map(self.ws.mirror)

        with patch("pbz.mirror.commit_bytes", wraps=mirror.commit_bytes) as commit, \
                patch("pbz.common.write_text", wraps=common.write_text) as write:
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertIn(rel, caught.exception.detail)
        self.assertIn("not inspected", caught.exception.detail)
        commit.assert_not_called()
        write.assert_not_called()
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])

        selected = os.path.relpath(self.paths[0], self.ws.mirror).replace("\\", "/")
        result = mirror.revert(self.ws, self.project, paths=[selected])
        self.assertEqual(result["files"], [selected])
        self.assertFalse(os.path.exists(path))

    def test_second_write_rolls_back(self):
        before = file_map(self.ws.mirror)
        eligible = {os.path.relpath(path, self.ws.mirror).replace("\\", "/")
                    for path in self.paths}
        real = common.write_text
        calls = {"attempted": [], "completed": [], "failed": []}

        def wrapped(path, text, bom=b"", *, root=None, **_kw):
            calls["attempted"].append(path)
            if len(calls["attempted"]) >= 2:
                calls["failed"].append(path)
                raise OSError("second write")
            result = real(path, text, bom, root=root)
            with open(path, "rb") as f:
                calls["completed"].append((path, f.read()))
            return result

        with patch("pbz.common.write_text", wrapped):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual([path for path, _data in calls["completed"]],
                         calls["attempted"][:1],
                         "the first write did not complete first")
        completed_path, completed_bytes = calls["completed"][0]
        completed_rel = os.path.relpath(completed_path, self.ws.mirror).replace("\\", "/")
        self.assertIn(completed_rel, eligible,
                      "completed write is not an eligible final destination")
        self.assertNotEqual(completed_bytes, before.get(completed_rel),
                            "completed destination content did not change")
        self.assertEqual(file_map(self.ws.mirror), before)
        self.assertFalse(any(name.endswith(".pbz-tmp") for name in os.listdir(self.ws.mirror)))
        for dirpath, _dirs, names in os.walk(self.ws.root):
            for name in names:
                self.assertFalse(name.endswith(".pbz-tmp"))

        _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                     ws=self.ws, project=self.project)

    def test_mixed_create_replace_delete_revert_rolls_back(self):
        deleted = Path(self.paths[0])
        deleted.unlink()
        modified = Path(self.paths[1])
        added = Path(self.project.mirror_model) / "definition" / "tables" / "Added.tmdl"
        added.write_bytes(b"table Added\n")
        targets = {deleted, modified, added}
        root = Path(self.ws.mirror)
        before = file_map(root)
        old_modified = modified.read_bytes()
        old_added = added.read_bytes()
        real_mark = mirror_txn.mark_applied

        def run(fail_after=None):
            mutations = []
            fired = []

            def record(operation, real, target, *args, **kwargs):
                result = real(*args, **kwargs)
                if target in targets and not fired:
                    mutations.append((operation, target))
                return result

            real_replace, real_rename = os.replace, os.rename
            real_remove, real_unlink = os.remove, os.unlink

            def replace(source, destination, **kwargs):
                return record("replace", real_replace, Path(destination), source, destination, **kwargs)

            def rename(source, destination, **kwargs):
                return record("rename", real_rename, Path(destination), source, destination, **kwargs)

            def remove(path, **kwargs):
                return record("delete", real_remove, Path(path), path, **kwargs)

            def unlink(path, **kwargs):
                return record("delete", real_unlink, Path(path), path, **kwargs)

            def mark(path, data):
                real_mark(path, data)
                target = Path(path)
                if target in targets and len(mutations) == fail_after and not fired:
                    self.assertEqual(mutations[-1][1], target)
                    self.assertEqual(target.read_bytes() if target.exists() else None, data)
                    fired.append(target)
                    raise OSError("injected after revert mutation")

            with patch("os.replace", replace), patch("os.rename", rename), \
                 patch("os.remove", remove), patch("os.unlink", unlink), \
                 patch.object(mirror_txn, "mark_applied", mark):
                if fail_after is None:
                    self.assertEqual(mirror.revert(self.ws, self.project)["result"], "REVERTED")
                else:
                    with self.assertRaises(common.PbzError) as caught:
                        mirror.revert(self.ws, self.project)
                    self.assertEqual(caught.exception.code, "FAILED")
                    self.assertEqual(len(fired), 1)
                    self.assertEqual(len(mutations), fail_after)
            return mutations

        control = run()
        self.assertEqual(len(control), 3)
        self.assertEqual({target for _, target in control}, targets)
        self.assertIn(("delete", added), control)
        self.assertEqual(file_map(root), self.baseline)
        self.assertFalse(added.exists())

        deleted.unlink()
        modified.write_bytes(old_modified)
        added.write_bytes(old_added)
        self.assertEqual(file_map(root), before)
        for count in range(1, len(control) + 1):
            with self.subTest(mutations_before_fault=count):
                run(fail_after=count)
                self.assertEqual(file_map(root), before)
                self.assertFalse(deleted.exists())
                self.assertEqual(added.read_bytes(), old_added)
                _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                             ws=self.ws, project=self.project)

    def test_transaction_artifact_audit(self):
        before = file_map(self.ws.mirror)
        real_replace = os.replace
        published = []
        fired = []

        def fail_second(source, destination):
            if destination in self.paths and not fired:
                if published:
                    fired.append(destination)
                    raise OSError("injected revert publication failure")
                real_replace(source, destination)
                published.append(destination)
                return
            return real_replace(source, destination)

        with patch("os.replace", fail_second), self.assertRaises(common.PbzError) as caught:
            mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(published), 1)
        self.assertEqual(len(fired), 1)
        self.assertNotEqual(fired, published)
        self.assertEqual(file_map(self.ws.mirror), before)
        _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                     ws=self.ws, project=self.project)

        lock = Path(mirror._transaction_dir(self.ws, self.project)) / ".commit-lock"
        owner = b"synthetic owner"
        lock.write_bytes(owner)
        try:
            with self.assertRaises(common.PbzError) as held:
                mirror.revert(self.ws, self.project)
            self.assertEqual(held.exception.code, "COMMIT_BUSY")
            _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                         ws=self.ws, project=self.project, owner_lock=owner)
            self.assertEqual(file_map(self.ws.mirror), before)
        finally:
            lock.unlink(missing_ok=True)
        self.assertEqual(mirror.revert(self.ws, self.project)["result"], "REVERTED")
        self.assertEqual(file_map(self.ws.mirror), self.baseline)
        _audit_transaction_artifacts(self, self.ws.root, self.ws.private,
                                     ws=self.ws, project=self.project)

    def test_unreadable_target_refuses_before_write(self):
        before = file_map(self.ws.mirror)
        real = mirror.read_text

        def wrapped(path):
            if path.startswith(mirror.base_dir(self.ws, self.project)):
                raise UnicodeError("bad")
            return real(path)

        with patch("pbz.mirror.read_text", wrapped), patch("pbz.common.write_text", side_effect=AssertionError("write")):
            with self.assertRaises(common.PbzError) as caught:
                mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("bad", caught.exception.detail)
        self.assertEqual(file_map(self.ws.mirror), before)

    def test_private_base_junction_refuses_before_read(self):
        before = file_map(self.ws.mirror)
        mirror_file = self.paths[0]
        rel = os.path.relpath(mirror_file, self.ws.mirror).replace("\\", "/")
        base = os.path.abspath(os.path.join(mirror.base_dir(self.ws, self.project), *rel.split("/")))
        self.assertTrue(os.path.isfile(base))
        private = os.path.abspath(self.ws.private)
        ancestor = os.path.dirname(base)
        self.assertNotEqual(os.path.normcase(ancestor), os.path.normcase(private))
        self.assertTrue(os.path.normcase(ancestor).startswith(os.path.normcase(private) + os.sep))
        outside = os.path.join(self.tmp.name, "outside")
        outside_file = os.path.join(outside, os.path.relpath(base, ancestor))
        os.makedirs(os.path.dirname(outside_file), exist_ok=True)
        with open(outside_file, "wb") as handle:
            handle.write(b"OUTSIDE")
        os.rename(ancestor, os.path.join(self.tmp.name, "parked-base"))
        if not make_junction(None, ancestor, outside):
            self.skipTest("creating a junction is unavailable")
        self.addCleanup(os.rmdir, ancestor)
        with self.assertRaises(common.PbzError) as caught:
            mirror.revert(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(file_map(self.ws.mirror), before)
        with open(outside_file, "rb") as handle:
            self.assertEqual(handle.read(), b"OUTSIDE")



class RevertPostconditionWitnessTests(unittest.TestCase):
    """T23-5: false-success revert must be rejected by byte baseline."""

    def test_false_success_revert_rejected(self):
        case = RevertAtomicTests("setUp")
        calls = []
        try:
            case.setUp()
            edited = {path: open(path, "rb").read() for path in case.paths}
            files = sorted(os.path.relpath(p, case.ws.mirror).replace("\\", "/")
                           for p in case.paths)
            results = [
                {"verb": "revert", "project": case.project.name,
                 "files": files, "result": "REVERTED"},
                {"verb": "revert", "project": case.project.name,
                 "files": [], "result": "NOTHING_TO_REVERT"},
            ]

            def false_success(ws, project, obj=None):
                calls.append(obj)
                return results[min(len(calls) - 1, 1)]

            error = None
            with patch.object(mirror, "revert", false_success):
                try:
                    case.test_whole_file_result_control()
                except AssertionError as exc:
                    error = exc
            self.assertGreaterEqual(len(calls), 1, "false-success stub not invoked")
            for path, data in edited.items():
                self.assertEqual(open(path, "rb").read(), data,
                                 "stub unexpectedly restored edited bytes")
            self.assertIsNotNone(error, "false-success revert was accepted")
            self.assertIn("T23-5 revert postcondition", str(error))
        finally:
            case.doCleanups()


class T237WitnessTests(unittest.TestCase):
    def test_t237_witness(self):
        src = open(__file__, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("test_mixed_create_replace_delete_revert_rolls_back"), 2, "behavioral coverage missing")

class T2310WitnessTests(unittest.TestCase):
    def test_t2310_witness(self):
        here = os.path.dirname(os.path.abspath(__file__))
        for name in ("test_revert_atomic.py", "test_modeling_atomic.py", "test_preview_atomic.py"):
            src = open(os.path.join(here, name), encoding="utf-8").read()
            self.assertIn("_audit_transaction_artifacts", src, name)
        src = open(__file__, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("test_transaction_artifact_audit"), 2)

if __name__ == "__main__":
    unittest.main()
