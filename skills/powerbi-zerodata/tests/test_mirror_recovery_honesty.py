"""Pending recovery blocks every pull, and a bad journal is not echoed.
Run: python tests/test_mirror_recovery_honesty.py
"""
from __future__ import annotations

import base64
import builtins
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from _junction import make_junction  # noqa: E402
from pbz import common, mirror, mirror_txn  # noqa: E402

SECRET = "SECRET_JOURNAL_PAYLOAD_9f3a"


def file_map(root):
    out = {}
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


def _rename_with_recreate_hook(real_rename, target, recreated):
    def rename_with_recreate(src, dst):
        if src == target:
            try:
                return real_rename(src, dst)
            except FileNotFoundError:
                with open(target, "wb") as handle:
                    handle.write(recreated)
                raise
        return real_rename(src, dst)

    return rename_with_recreate


_RECOVER_CHILD_CODE = """
import json, os, sys
from pbz import common, mirror
mirror.desktop.find_instance = lambda *a, **k: None
ws = common.Workspace(sys.argv[1]); ws.private = sys.argv[2]
print(json.dumps(mirror.recover(ws, ws.project())))
"""

class RecoveryHonestyTests(unittest.TestCase):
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

    def _journal(self, body):
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), "tx1")
        os.makedirs(directory)
        with open(os.path.join(directory, "journal.json"), "w", encoding="utf-8") as f:
            json.dump(body, f)

    def _journal_raw(self, data):
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), "tx1")
        os.makedirs(directory)
        with open(os.path.join(directory, "journal.json"), "wb") as f:
            f.write(data)

    def _push_journal(self, before):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        after = b"push bytes"
        if before is not None:
            common.replace_bytes(target, before, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "between-passes", [("workspace", rel, common.sha(after))])
        common.replace_bytes(target, after, root=self.ws.root)
        return rel, target, directory, journal

    def _recover_with_between_passes_save(self, before, editor):
        rel, target, directory, _journal = self._push_journal(before)
        real_sha = mirror.file_sha
        reads = 0

        def save_before_second_read(path):
            nonlocal reads
            if path == target:
                reads += 1
                if reads == 2:
                    if editor is None:
                        os.remove(target)
                    else:
                        with open(target, "wb") as handle:
                            handle.write(editor)
            return real_sha(path)

        with patch.object(mirror.desktop, "find_instance", return_value=None), patch.object(
                mirror, "file_sha", side_effect=save_before_second_read):
            out = mirror.recover(self.ws, self.project, "between-passes")
        with open(os.path.join(directory, "journal.json")) as handle:
            state = json.load(handle)["state"]
        current = None
        if os.path.exists(target):
            with open(target, "rb") as handle:
                current = handle.read()
        self.maxDiff = None
        self.assertEqual(
            {"content": current, "recovery": out, "state": state,
             "pending": mirror.pending_recovery(self.ws, self.project)},
            {"content": editor, "recovery": {
                "verb": "recover", "result": "RECOVERY_REQUIRED",
                "transactions": [{"id": "between-passes", "result": "RECOVERY_CONFLICT",
                                  "conflicts": [rel]}]},
             "state": "RECOVERY_REQUIRED",
             "pending": [{"id": "between-passes", "state": "RECOVERY_REQUIRED"}]})
        self.assertEqual(reads, 2)

    def test_recover_preserves_between_passes_save(self):
        self._recover_with_between_passes_save(b"before bytes", b"editor bytes")

    def test_recover_preserves_between_passes_save_to_added_target(self):
        self._recover_with_between_passes_save(None, b"editor bytes")

    def test_recover_preserves_between_passes_external_deletion(self):
        self._recover_with_between_passes_save(b"before bytes", None)

    def test_recover_preserves_external_deletion_immediately_after_second_check(self):
        rel, target, directory, _journal = self._push_journal(b"before bytes")
        real_must_stay = mirror._must_stay
        calls = 0

        def delete_after_second_check(path, trust):
            nonlocal calls
            real_must_stay(path, trust)
            if path == target:
                calls += 1
                if calls == 2:
                    os.remove(target)

        with patch.object(mirror.desktop, "find_instance", return_value=None), \
             patch.object(mirror, "_must_stay", side_effect=delete_after_second_check):
            out = mirror.recover(self.ws, self.project, "between-passes")

        self.assertEqual(calls, 2)
        with open(os.path.join(directory, "journal.json")) as handle:
            state = json.load(handle)["state"]
        current = None
        if os.path.lexists(target):
            with open(target, "rb") as handle:
                current = handle.read()
        self.assertEqual(
            {"content": current, "recovery": out, "state": state,
             "pending": mirror.pending_recovery(self.ws, self.project)},
            {"content": None, "recovery": {
                "verb": "recover", "result": "RECOVERY_REQUIRED",
                "transactions": [{"id": "between-passes", "result": "RECOVERY_CONFLICT",
                                  "conflicts": [rel]}]},
             "state": "RECOVERY_REQUIRED",
             "pending": [{"id": "between-passes", "state": "RECOVERY_REQUIRED"}]})

    def test_recover_preserves_external_recreation_after_second_check_deletion(self):
        rel, target, directory, _journal = self._push_journal(b"before bytes")
        recreated = b"external replacement bytes"
        real_must_stay = mirror._must_stay
        calls = 0

        def delete_and_recreate_after_second_check(path, trust):
            nonlocal calls
            real_must_stay(path, trust)
            if path == target:
                calls += 1
                if calls == 2:
                    os.remove(target)

        rename_with_recreate = _rename_with_recreate_hook(os.rename, target, recreated)

        with patch.object(mirror.desktop, "find_instance", return_value=None), \
             patch.object(mirror, "_must_stay", side_effect=delete_and_recreate_after_second_check), \
             patch.object(mirror.os, "rename", side_effect=rename_with_recreate):
            out = mirror.recover(self.ws, self.project, "between-passes")

        self.assertEqual(calls, 2)
        with open(os.path.join(directory, "journal.json")) as handle:
            state = json.load(handle)["state"]
        current = None
        if os.path.lexists(target):
            with open(target, "rb") as handle:
                current = handle.read()
        self.assertEqual(
            {"content": current, "recovery": out, "state": state,
             "pending": mirror.pending_recovery(self.ws, self.project)},
            {"content": recreated, "recovery": {
                "verb": "recover", "result": "RECOVERY_REQUIRED",
                "transactions": [{"id": "between-passes", "result": "RECOVERY_CONFLICT",
                                  "conflicts": [rel]}]},
             "state": "RECOVERY_REQUIRED",
             "pending": [{"id": "between-passes", "state": "RECOVERY_REQUIRED"}]})

    def test_restore_transaction_preserves_external_deletion_immediately_after_second_check(self):
        rel, target, directory, journal = self._push_journal(b"before bytes")
        real_must_stay = mirror._must_stay
        calls = 0

        def delete_after_second_check(path, trust):
            nonlocal calls
            real_must_stay(path, trust)
            if path == target:
                calls += 1
                if calls == 2:
                    os.remove(target)

        with patch.object(mirror, "_must_stay", side_effect=delete_after_second_check):
            out = mirror._restore_transaction(self.ws, self.project, directory, journal, preserve_external=True)

        self.assertEqual(calls, 2)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertIn("conflicts", out)
        self.assertEqual(out["conflicts"], [rel])
        self.assertFalse(os.path.lexists(target))
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")

    def test_restore_transaction_multi_entry_preserves_deletion_and_restores_uncontested(self):
        rels = [self.project.name + ".Report/definition/" + name + ".json"
                for name in ("racing", "owned")]
        targets = [mirror._real_path(self.ws, rel) for rel in rels]
        before = (b"racing before bytes", b"owned before bytes")
        after = (b"racing after bytes", b"owned after bytes")
        for target, content in zip(targets, before):
            common.replace_bytes(target, content, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "multi-entry-deletion",
            [("workspace", rel, common.sha(aft)) for rel, aft in zip(rels, after)])
        for target, content in zip(targets, after):
            common.replace_bytes(target, content, root=self.ws.root)

        real_must_stay = mirror._must_stay
        calls = 0

        def delete_racing_after_second_check(path, trust):
            nonlocal calls
            real_must_stay(path, trust)
            if path == targets[0]:
                calls += 1
                if calls == 2:
                    os.remove(targets[0])

        with patch.object(mirror, "_must_stay", side_effect=delete_racing_after_second_check):
            out = mirror._restore_transaction(self.ws, self.project, directory, journal, preserve_external=True)

        self.assertEqual(calls, 2)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertIn("conflicts", out)
        self.assertEqual(out["conflicts"], [rels[0]])
        self.assertFalse(os.path.lexists(targets[0]))
        self.assertTrue(os.path.lexists(targets[1]))
        with open(targets[1], "rb") as handle:
            self.assertEqual(handle.read(), before[1])
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")

    def test_recover_retries_after_partway_between_passes_conflict(self):
        rels = [self.project.name + ".Report/definition/" + name + ".json"
                for name in ("racing", "owned")]
        targets = [mirror._real_path(self.ws, rel) for rel in rels]
        before = (b"racing before bytes", b"owned before bytes")
        after, editor = b"push bytes", b"editor bytes"
        for target, content in zip(targets, before):
            common.replace_bytes(target, content, root=self.ws.root)
        directory, _journal = mirror._begin_transaction(
            self.ws, self.project, "partway-between-passes",
            [("workspace", rel, common.sha(after)) for rel in rels])
        for target in targets:
            common.replace_bytes(target, after, root=self.ws.root)
        real_sha = mirror.file_sha
        reads = 0

        def save_before_second_read(path):
            nonlocal reads
            if path == targets[0]:
                reads += 1
                if reads == 2:
                    with open(targets[1], "rb") as handle:
                        self.assertEqual(handle.read(), before[1])
                    with open(path, "wb") as handle:
                        handle.write(editor)
            return real_sha(path)

        with patch.object(mirror.desktop, "find_instance", return_value=None), patch.object(
                mirror, "file_sha", side_effect=save_before_second_read):
            out = mirror.recover(self.ws, self.project, "partway-between-passes")
        for target, expected in zip(targets, (editor, before[1])):
            with open(target, "rb") as handle:
                self.assertEqual(handle.read(), expected)
        self.assertEqual(reads, 2)
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERY_REQUIRED",
                               "transactions": [{"id": "partway-between-passes",
                                                 "result": "RECOVERY_CONFLICT",
                                                 "conflicts": [rels[0]]}]})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                         [{"id": "partway-between-passes", "state": "RECOVERY_REQUIRED"}])

        common.replace_bytes(targets[0], after, root=self.ws.root)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "partway-between-passes")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERED",
                               "transactions": [{"id": "partway-between-passes",
                                                 "result": "ROLLED_BACK"}]})
        for target, expected in zip(targets, before):
            with open(target, "rb") as handle:
                self.assertEqual(handle.read(), expected)
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    # PKG-T4-01 GREEN T10-4
    def test_recover_mixed_transactions_then_retry(self):
        before = b"original recoverable bytes"
        _, target, directory, _ = self._push_journal(before)
        recoverable_id = os.path.basename(directory)
        conflict_id = "conflicted-push"
        rel = self.project.name + ".Report/definition/conflicted.json"
        conflicted = mirror._real_path(self.ws, rel)
        conflict_before = b"original conflicted bytes"
        push_bytes = b"conflicted push bytes"
        editor = b"external editor bytes"
        common.replace_bytes(conflicted, conflict_before, root=self.ws.root)
        mirror._begin_transaction(
            self.ws, self.project, conflict_id, [("workspace", rel, common.sha(push_bytes))])
        common.replace_bytes(conflicted, push_bytes, root=self.ws.root)
        common.replace_bytes(conflicted, editor, root=self.ws.root)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project)
            self.assertEqual(out["result"], "RECOVERY_REQUIRED")
            self.assertCountEqual(out["transactions"], [
                {"id": recoverable_id, "result": "ROLLED_BACK"},
                {"id": conflict_id, "result": "RECOVERY_CONFLICT", "conflicts": [rel]},
            ])
            with open(target, "rb") as handle:
                self.assertEqual(handle.read(), before)
            with open(conflicted, "rb") as handle:
                self.assertEqual(handle.read(), editor)
            self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                             [{"id": conflict_id, "state": "RECOVERY_REQUIRED"}])

            common.replace_bytes(conflicted, push_bytes, root=self.ws.root)
            retry = mirror.recover(self.ws, self.project)
        self.assertEqual(retry["result"], "RECOVERED")
        self.assertEqual(retry["transactions"], [{"id": conflict_id, "result": "ROLLED_BACK"}])
        self.assertEqual(mirror.pending_recovery(self.ws, self.project), [])
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), before)
        with open(conflicted, "rb") as handle:
            self.assertEqual(handle.read(), conflict_before)

    def test_recover_without_external_save_rolls_back(self):
        before = b"before bytes"
        _rel, target, directory, _journal = self._push_journal(before)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "between-passes")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERED",
                               "transactions": [{"id": "between-passes", "result": "ROLLED_BACK"}]})
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), before)
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_recover_rolls_back_added_target(self):
        _rel, target, directory, _journal = self._push_journal(None)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "between-passes")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERED",
                               "transactions": [{"id": "between-passes", "result": "ROLLED_BACK"}]})
        self.assertFalse(os.path.exists(target))
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_recover_rolls_back_deleted_target(self):
        before = b"before bytes"
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        common.replace_bytes(target, before, root=self.ws.root)
        directory, _journal = mirror._begin_transaction(
            self.ws, self.project, "between-passes", [("workspace", rel, None)])
        os.remove(target)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "between-passes")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERED",
                               "transactions": [{"id": "between-passes", "result": "ROLLED_BACK"}]})
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), before)
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_recover_preserves_save_present_before_first_pass(self):
        rel, target, directory, _journal = self._push_journal(b"before bytes")
        editor = b"editor bytes"
        with open(target, "wb") as handle:
            handle.write(editor)
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "between-passes")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERY_REQUIRED",
                               "transactions": [{"id": "between-passes", "result": "RECOVERY_CONFLICT",
                                                 "conflicts": [rel]}]})
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), editor)
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                         [{"id": "between-passes", "state": "RECOVERY_REQUIRED"}])

    def test_live_restore_skips_between_passes_save_and_unapplied_entry(self):
        rels = [self.project.name + ".Report/definition/" + name + ".json"
                for name in ("owned", "racing", "unapplied")]
        targets = [mirror._real_path(self.ws, rel) for rel in rels]
        before, after, editor = b"before bytes", b"push bytes", b"editor bytes"
        for target in targets:
            common.replace_bytes(target, before, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "live-between-passes",
            [("workspace", rel, common.sha(after)) for rel in rels])
        for target in targets:
            common.replace_bytes(target, after, root=self.ws.root)
        real_sha = mirror.file_sha
        reads = 0

        def save_before_second_read(path):
            nonlocal reads
            if path == targets[1]:
                reads += 1
                if reads == 2:
                    with open(path, "wb") as handle:
                        handle.write(editor)
            return real_sha(path)

        with patch.object(mirror, "file_sha", side_effect=save_before_second_read):
            out = mirror._restore_transaction(
                self.ws, self.project, directory, journal, preserve_external=True,
                applied={("workspace", rel) for rel in rels[:2]})
        self.assertEqual(out, {"result": "ROLLED_BACK", "conflicts": [rels[1]]})
        self.assertEqual(reads, 2)
        for target, expected in zip(targets, (before, editor, after)):
            with open(target, "rb") as handle:
                self.assertEqual(handle.read(), expected)

    def _restore_with_editor_after_mutation(self, before):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        after = b"push bytes"
        editor = b"editor bytes"
        if before is not None:
            common.replace_bytes(target, before, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "restore-race", [("workspace", rel, common.sha(after))])
        common.replace_bytes(target, after, root=self.ws.root)
        owner = mirror.os if before is None else mirror
        operation = "remove" if before is None else "_install_before_image"
        real = getattr(owner, operation)

        def mutate(path, *args, **kwargs):
            result = real(path, *args, **kwargs)
            if (path.startswith(target + ".pbz-restore-") if before is None else path == target):
                with open(target, "wb") as handle:
                    handle.write(editor)
            return result

        with patch.object(owner, operation, mutate):
            out = mirror._restore_transaction(self.ws, self.project, directory, journal)
        self.assertEqual(out, {"result": "RECOVERY_CONFLICT", "conflicts": [rel]})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), editor)

    def test_editor_after_restore_replace_requires_recovery(self):
        self._restore_with_editor_after_mutation(b"before bytes")

    def test_editor_after_restore_remove_requires_recovery(self):
        self._restore_with_editor_after_mutation(None)

    def _restore_with_editor_at_rename(self, before, *, after_rename):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        after = b"push bytes"
        editor = b"editor bytes"
        if before is not None:
            common.replace_bytes(target, before, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "restore-race", [("workspace", rel, common.sha(after))])
        common.replace_bytes(target, after, root=self.ws.root)
        real = os.rename
        quarantines = []

        def rename(source, destination, *args, **kwargs):
            if source != target or not destination.startswith(target + ".pbz-restore-"):
                return real(source, destination, *args, **kwargs)
            quarantines.append(destination)
            if after_rename:
                result = real(source, destination, *args, **kwargs)
            with open(target, "wb") as handle:
                handle.write(editor)
            if after_rename:
                return result
            return real(source, destination, *args, **kwargs)

        with patch.object(os, "rename", rename):
            out = mirror._restore_transaction(self.ws, self.project, directory, journal)
        self.assertEqual(out, {"result": "RECOVERY_CONFLICT", "conflicts": [rel]})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), editor)
        self.assertEqual(len(quarantines), 1)
        remaining = [os.path.join(os.path.dirname(target), name)
                     for name in os.listdir(os.path.dirname(target))
                     if name.startswith(os.path.basename(target) + ".pbz-restore-")]
        if not after_rename:
            self.assertEqual(remaining, quarantines)
            with open(quarantines[0], "rb") as handle:
                self.assertEqual(handle.read(), editor)
        elif before is not None:
            self.assertEqual(remaining, quarantines)
            with open(quarantines[0], "rb") as handle:
                self.assertEqual(handle.read(), after)
        else:
            self.assertEqual(remaining, quarantines)
            with open(quarantines[0], "rb") as handle:
                self.assertEqual(handle.read(), after)

    def test_editor_before_restore_rename_replace_requires_recovery(self):
        self._restore_with_editor_at_rename(b"before bytes", after_rename=False)

    def test_editor_before_restore_rename_remove_requires_recovery(self):
        self._restore_with_editor_at_rename(None, after_rename=False)

    def test_editor_after_restore_rename_replace_requires_recovery(self):
        self._restore_with_editor_at_rename(b"before bytes", after_rename=True)

    def test_editor_after_restore_rename_remove_requires_recovery(self):
        self._restore_with_editor_at_rename(None, after_rename=True)

    def test_second_editor_save_during_quarantine_return_is_preserved(self):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        after = b"push bytes"
        first_editor = b"first editor version\n"
        second_editor = b"second editor version\n"
        common.replace_bytes(target, b"before bytes", root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "restore-return-race",
            [("workspace", rel, common.sha(after))])
        common.replace_bytes(target, after, root=self.ws.root)
        real_rename = os.rename
        real_install = mirror._install_before_image

        def rename(source, destination, *args, **kwargs):
            if source == target and destination.startswith(target + ".pbz-restore-"):
                with open(target, "wb") as handle:
                    handle.write(first_editor)
            return real_rename(source, destination, *args, **kwargs)

        def install_with_second_save(path, content, *args):
            with open(target, "wb") as handle:
                handle.write(second_editor)
            return real_install(path, content, *args)

        with patch.object(os, "rename", rename), patch.object(
                mirror, "_install_before_image", side_effect=install_with_second_save) as attempted:
            out = mirror._restore_transaction(self.ws, self.project, directory, journal)
        self.assertEqual(out, {"result": "RECOVERY_CONFLICT", "conflicts": [rel]})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), second_editor)
        self.assertEqual(attempted.call_count, 1)
        self.assertEqual(attempted.call_args.args[:2], (target, first_editor))
        remaining = [os.path.join(os.path.dirname(target), name)
                     for name in os.listdir(os.path.dirname(target))
                     if name.startswith(os.path.basename(target) + ".pbz-restore-")]
        self.assertEqual(len(remaining), 1)
        with open(remaining[0], "rb") as handle:
            self.assertEqual(handle.read(), first_editor)

    # PKG-T4-01 GREEN T10-7
    def test_recover_again_preserves_quarantined_versions(self):
        rel, target, directory, _ = self._push_journal(b"original bytes")
        transaction_id = os.path.basename(directory)
        first_editor = b"first editor version\n"
        second_editor = b"second editor version\n"
        real_rename = os.rename
        real_install = mirror._install_before_image

        def rename_with_first_save(source, destination, *args, **kwargs):
            if source == target:
                with open(target, "wb") as handle:
                    handle.write(first_editor)
            return real_rename(source, destination, *args, **kwargs)

        def install_with_second_save(path, content, *args):
            with open(target, "wb") as handle:
                handle.write(second_editor)
            return real_install(path, content, *args)

        with patch.object(mirror.desktop, "find_instance", return_value=None):
            with patch.object(os, "rename", rename_with_first_save), patch.object(
                    mirror, "_install_before_image", side_effect=install_with_second_save) as install:
                first = mirror.recover(self.ws, self.project)
            self.assertEqual(install.call_count, 1)
            self.assertEqual(install.call_args.args[:2], (target, first_editor))
            expected_conflict = [{"id": transaction_id, "result": "RECOVERY_CONFLICT",
                                  "conflicts": [rel]}]
            self.assertEqual(first["result"], "RECOVERY_REQUIRED")
            self.assertEqual(first["transactions"], expected_conflict)
            with open(target, "rb") as handle:
                self.assertEqual(handle.read(), second_editor)
            parent = os.path.dirname(target)
            quarantined = file_map(parent)
            self.assertIn(first_editor, quarantined.values())

            retry = mirror.recover(self.ws, self.project)

        self.assertEqual(retry["result"], "RECOVERY_REQUIRED")
        self.assertEqual(retry["transactions"], expected_conflict)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                         [{"id": transaction_id, "state": "RECOVERY_REQUIRED"}])
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), second_editor)
        self.assertLessEqual(set(quarantined.values()), set(file_map(parent).values()))

    @unittest.skipUnless(os.name == "posix", "open editor handle follows renamed inode")
    def test_open_editor_save_during_successful_quarantine_return_is_preserved(self):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        after = b"push bytes"
        first_editor = b"first editor version\n"
        newest_editor = b"newest editor version through held handle\n"
        common.replace_bytes(target, b"before bytes", root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "restore-open-handle-race",
            [("workspace", rel, common.sha(after))])
        common.replace_bytes(target, after, root=self.ws.root)
        real_rename = os.rename
        real_install = mirror._install_before_image

        def rename(source, destination, *args, **kwargs):
            if source == target and destination.startswith(target + ".pbz-restore-"):
                with open(target, "wb") as handle:
                    handle.write(first_editor)
            return real_rename(source, destination, *args, **kwargs)

        with open(target, "r+b") as editor_handle:
            def install_with_open_editor_save(path, content, *args):
                editor_handle.seek(0)
                editor_handle.write(newest_editor)
                editor_handle.truncate()
                editor_handle.flush()
                editor_handle.close()
                return real_install(path, content, *args)

            with patch.object(os, "rename", rename), patch.object(
                    mirror, "_install_before_image",
                    side_effect=install_with_open_editor_save) as attempted:
                out = mirror._restore_transaction(self.ws, self.project, directory, journal)
        self.assertEqual(out, {"result": "RECOVERY_CONFLICT", "conflicts": [rel]})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), first_editor)
        self.assertEqual(attempted.call_count, 1)
        self.assertEqual(attempted.call_args.args[:2], (target, first_editor))
        remaining = [os.path.join(os.path.dirname(target), name)
                     for name in os.listdir(os.path.dirname(target))
                     if name.startswith(os.path.basename(target) + ".pbz-restore-")]
        self.assertEqual(len(remaining), 1)
        with open(remaining[0], "rb") as handle:
            self.assertEqual(handle.read(), newest_editor)

    def test_restore_transaction_deleted_target_uses_no_clobber_install(self):
        rel = self.project.name + ".Report/definition/restore.json"
        target = mirror._real_path(self.ws, rel)
        before = b"before bytes"
        editor = b"editor bytes"
        install = mirror._install_before_image
        for racing in (False, True):
            with self.subTest(racing=racing):
                common.replace_bytes(target, before, root=self.ws.root)
                directory, journal = mirror._begin_transaction(
                    self.ws, self.project, "restore-deleted-" + str(racing),
                    [("workspace", rel, None)])
                os.remove(target)

                def install_with_editor(path, content, *args):
                    if racing:
                        with open(path, "wb") as handle:
                            handle.write(editor)
                    return install(path, content, *args)

                with patch.object(mirror, "_install_before_image",
                                  side_effect=install_with_editor) as attempted:
                    out = mirror._restore_transaction(self.ws, self.project, directory, journal)
                self.assertEqual(attempted.call_count, 1)
                self.assertEqual(attempted.call_args.args[:2], (target, before))
                self.assertEqual(out, {"result": "RECOVERY_CONFLICT", "conflicts": [rel]}
                                 if racing else {"result": "ROLLED_BACK"})
                with open(os.path.join(directory, "journal.json")) as handle:
                    self.assertEqual(json.load(handle)["state"],
                                     "RECOVERY_REQUIRED" if racing else "ROLLED_BACK")
                with open(target, "rb") as handle:
                    self.assertEqual(handle.read(), editor if racing else before)

    def test_restore_transaction_recreates_deleted_target_and_parent(self):
        rel = self.project.name + ".Report/definition/restore-parent/restore.json"
        target = mirror._real_path(self.ws, rel)
        before = b'{"before": "exact bytes"}\n'
        common.replace_bytes(target, before, root=self.ws.root)
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, "restore-deleted-parent", [("workspace", rel, None)])
        os.remove(target)
        os.rmdir(os.path.dirname(target))
        self.assertFalse(os.path.lexists(target))
        self.assertFalse(os.path.lexists(os.path.dirname(target)))

        out = mirror._restore_transaction(self.ws, self.project, directory, journal)

        self.assertEqual(out, {"result": "ROLLED_BACK"})
        with open(os.path.join(directory, "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "ROLLED_BACK")
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), before)

    # PKG-T4-01 GREEN T10-11
    def test_pending_recovery_blocks_every_pull(self):
        states = ("APPLYING", "PREPARING", "PREPARED", "RECOVERY_REQUIRED",
                  "ROLLED_BACK", "INVALID", "UNREADABLE")
        for state in states:
            with self.subTest(state=state):
                directory = os.path.join(mirror._transaction_dir(self.ws, self.project), "tx1")
                if state == "UNREADABLE":
                    self._journal_raw(b'{"version": 1, "state":')
                else:
                    journal = {"version": 1, "state": state, "entries": []}
                    if state == "ROLLED_BACK":
                        journal["kind"] = "mirror_edit"
                    self._journal(journal)
                try:
                    pending = [{"id": "tx1", "state": state}]
                    self.assertEqual(mirror.pending_recovery(self.ws, self.project), pending)
                    before = file_map(self.ws.mirror)
                    before_root = file_map(self.ws.root)
                    before_private = file_map(self.ws.private)
                    for kwargs in ({}, {"force": True}, {"rebase": True}):
                        with self.subTest(pull=kwargs):
                            out = mirror.pull(self.ws, self.project, **kwargs)
                            self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                            self.assertEqual(out["transactions"], pending)
                            self.assertEqual(file_map(self.ws.mirror), before)
                            self.assertEqual(file_map(self.ws.root), before_root)
                            self.assertEqual(file_map(self.ws.private), before_private)
                finally:
                    shutil.rmtree(directory)

    def _assert_private_evidence_preserved(self, before_private):
        # A refused operation leaves the private recovery evidence untouched:
        # no key is removed and every pre-existing non-guard key survives
        # byte-identical.
        # The single tolerated addition is the recovery guard at its exact
        # path under the transaction directory: recover() creates
        # .commit-lock.recover (one NUL byte) on every attempt and never
        # removes it, by design, so all recoverers share one inode across the
        # rename/create gap. A leftover .commit-lock or .claim-<pid> file is
        # not tolerated: both are removed before recover() returns.
        after_private = file_map(self.ws.private)
        guard = os.path.relpath(
            os.path.join(mirror._transaction_dir(self.ws, self.project),
                         ".commit-lock.recover"),
            self.ws.private).replace("\\", "/")
        self.assertEqual(set(before_private) - set(after_private), set())
        self.assertLessEqual(set(after_private) - set(before_private), {guard})
        for key, payload in before_private.items():
            if key != guard:
                self.assertEqual(after_private[key], payload)

    def test_malformed_journal_refuses_restore_without_payload(self):
        self._journal({"version": 1, "state": SECRET, "entries": [{"note": SECRET}]})
        before = file_map(self.ws.root)
        before_private = file_map(self.ws.private)
        before_outside = sorted(os.listdir(self.tmp.name))
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(pending, [{"id": "tx1", "state": "INVALID"}])
        self.assertNotIn(SECRET, json.dumps(pending))
        out = mirror.recover(self.ws, self.project, "tx1")
        blob = json.dumps(out)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("note", blob)
        self.assertEqual(file_map(self.ws.root), before)
        self._assert_private_evidence_preserved(before_private)
        self.assertEqual(sorted(os.listdir(self.tmp.name)), before_outside)

    def _assert_journal_refused(self, state):
        # One isolated journal fault, written for tx1 by the caller. The pending
        # classification is pinned per fault, neither the sentinel nor any entry
        # key is echoed, recover refuses, and both the workspace and the journal
        # file itself (the recovery evidence) are byte-identical afterwards.
        journal_path = os.path.join(
            mirror._transaction_dir(self.ws, self.project), "tx1", "journal.json")
        with open(journal_path, "rb") as handle:
            journal_bytes = handle.read()
        before = file_map(self.ws.root)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(pending, [{"id": "tx1", "state": state}])
        self.assertNotIn(SECRET, json.dumps(pending))
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "tx1")
        blob = json.dumps(out)
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERY_REQUIRED",
                               "transactions": [{"id": "tx1", "result": "RECOVERY_REQUIRED"}]})
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("note", blob)
        self.assertEqual(file_map(self.ws.root), before)
        with open(journal_path, "rb") as handle:
            self.assertEqual(handle.read(), journal_bytes)

    def test_malformed_journal_invalid_state_alone(self):
        self._journal({"version": 1, "state": SECRET, "entries": []})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_malformed_entry_alone(self):
        self._journal({"version": 1, "state": "APPLYING", "entries": [{"note": SECRET}]})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_truncated_json(self):
        self._journal_raw(b'{"version": 1, "state": "APPLYING", "entries": '
                          b'[{"scope": "workspace", "path": "' + SECRET.encode()
                          + b'", "before": null')
        self._assert_journal_refused("UNREADABLE")

    def test_malformed_journal_invalid_utf8(self):
        self._journal_raw(b'\xff\xfe{"version": 1, "state": "' + SECRET.encode() + b'"}')
        self._assert_journal_refused("UNREADABLE")

    def test_malformed_journal_list_root(self):
        self._journal([1, 2, 3])
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_scalar_root(self):
        self._journal(42)
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_empty_object(self):
        self._journal({})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_missing_entries(self):
        self._journal({"version": 1, "state": "APPLYING"})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_wrong_version(self):
        self._journal({"version": 2, "state": "APPLYING", "entries": []})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_boolean_version(self):
        self._journal({"version": True, "state": "APPLYING", "entries": []})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_float_version(self):
        self._journal({"version": 1.0, "state": "APPLYING", "entries": []})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_unknown_kind(self):
        self._journal({"version": 1, "kind": "unknown", "state": "APPLYING", "entries": []})
        self._assert_journal_refused("INVALID")

    def test_malformed_journal_null_kind(self):
        self._journal({"version": 1, "kind": None, "state": "APPLYING", "entries": []})
        self._assert_journal_refused("INVALID")

    def test_legacy_journal_without_kind_remains_valid(self):
        _rel, _target, directory, journal = self._push_journal(b"before bytes")
        self.assertNotIn("kind", journal)
        journal_path = os.path.join(directory, "journal.json")
        with open(journal_path, "rb") as handle:
            journal_bytes = handle.read()
        before = file_map(self.ws.root)
        self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                         [{"id": "between-passes", "state": "PREPARED"}])
        self.assertEqual(file_map(self.ws.root), before)
        with open(journal_path, "rb") as handle:
            self.assertEqual(handle.read(), journal_bytes)

    def test_journal_entry_path_is_not_echoed(self):
        self._journal({"version": 1, "state": "APPLYING", "entries": [
            {"scope": "workspace", "path": SECRET, "before": None, "after": None}]})
        journal_path = os.path.join(
            mirror._transaction_dir(self.ws, self.project), "tx1", "journal.json")
        with open(journal_path, "rb") as handle:
            journal_bytes = handle.read()
        before = file_map(self.ws.root)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(pending, [{"id": "tx1", "state": "APPLYING"}])
        self.assertNotIn(SECRET, json.dumps(pending))
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project, "tx1")
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERY_REQUIRED",
                               "transactions": [{"id": "tx1", "result": "RECOVERY_REQUIRED"}]})
        self.assertNotIn(SECRET, json.dumps(out))
        self.assertEqual(file_map(self.ws.root), before)
        with open(journal_path, "rb") as handle:
            self.assertEqual(handle.read(), journal_bytes)

    def test_broken_neighbor_does_not_contaminate_valid_transaction(self):
        # Class-level (PKG-T1-28): a syntactically broken journal and a valid
        # in-flight push journal share one transaction directory. Each must be
        # classified and handled on its own terms.
        self._journal_raw(b'{"version": 1, "state": "APP')
        before = b"before bytes"
        _rel, target, _directory, _journal = self._push_journal(before)
        journal_path = os.path.join(
            mirror._transaction_dir(self.ws, self.project), "tx1", "journal.json")
        with open(journal_path, "rb") as handle:
            journal_bytes = handle.read()
        self.assertEqual(mirror.pending_recovery(self.ws, self.project),
                         [{"id": "between-passes", "state": "PREPARED"},
                          {"id": "tx1", "state": "UNREADABLE"}])
        with patch.object(mirror.desktop, "find_instance", return_value=None):
            out = mirror.recover(self.ws, self.project)
        self.assertEqual(out, {"verb": "recover", "result": "RECOVERY_REQUIRED",
                               "transactions": [
                                   {"id": "between-passes", "result": "ROLLED_BACK"},
                                   {"id": "tx1", "result": "RECOVERY_REQUIRED"}]})
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), before)
        with open(journal_path, "rb") as handle:
            self.assertEqual(handle.read(), journal_bytes)

    def test_pending_recovery_refuses_transaction_junction(self):
        outside = os.path.join(self.tmp.name, "outside-journal")
        os.makedirs(outside)
        with open(os.path.join(outside, "journal.json"), "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "state": "APPLYING", "entries": []}, handle)
        link = os.path.join(mirror._transaction_dir(self.ws, self.project), "tx1")
        make_junction(self, link, outside)
        journal = os.path.join(outside, "journal.json")
        with open(journal, encoding="utf-8") as handle:
            before = handle.read()
        trees = (self.ws.root, self.ws.mirror, self.ws.private)
        before_trees = [file_map(tree) for tree in trees]
        before_outside = sorted(os.listdir(self.tmp.name))
        try:
            pending = mirror.pending_recovery(self.ws, self.project)
            self.assertEqual(pending, [{"id": "tx1", "state": "UNREADABLE"}])
            self.assertNotIn("APPLYING", json.dumps(pending))
            out = mirror.recover(self.ws, self.project, "tx1")
            self.assertEqual(out["result"], "RECOVERY_REQUIRED")
            with open(journal, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), before)
            self.assertEqual(file_map(self.ws.root), before_trees[0])
            self.assertEqual(file_map(self.ws.mirror), before_trees[1])
            self._assert_private_evidence_preserved(before_trees[2])
            self.assertEqual(sorted(os.listdir(self.tmp.name)), before_outside)
        finally:
            os.rmdir(link)


_CRASH_CHILD_TIMEOUT = 30


class MirrorEditJournalTests(unittest.TestCase):
    def setUp(self):
        discovery = patch.object(mirror.desktop, "find_instance", return_value=None)
        discovery.start()
        self.addCleanup(discovery.stop)
        from test_mirror_writers_root import _tiny
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        _tiny(self.root)
        self.ws = common.Workspace(self.root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.path = os.path.join(self.project.mirror_model, "definition", "tables", "T.tmdl")
        self.before = common.read_checked(self.path, root=self.ws.mirror)

    def _run(self, fn):
        from pbz.mirror_txn import transaction
        return transaction(self.ws.mirror, fn, ws=self.ws, project=self.project)

    def _write(self, path, data):
        common.commit_bytes([("write_bytes", path, data)], root=self.ws.mirror)

    def test_edit_journal_operations_do_not_scan_entry_paths(self):
        class CountingStr(str):
            comparisons = 0
            __hash__ = str.__hash__

            def __eq__(self, other):
                CountingStr.comparisons += 1
                return super().__eq__(other)

        def edit():
            tables = os.path.dirname(self.path)
            paths = [os.path.join(tables, f"F{i}.tmdl") for i in range(31)]
            for path in paths[:-1]:
                mirror_txn.enlist(path, before=None, after=b"x")
            journal = mirror_txn._active.get()[3]
            for entry in journal["entries"]:
                entry["path"] = CountingStr(entry["path"])

            CountingStr.comparisons = 0
            existing, new = paths[-2:]
            mirror_txn.mark_intended(existing, b"x")
            mirror_txn.mark_applied(existing, b"x")
            mirror_txn.enlist(existing, before=b"x", after=b"x")
            mirror_txn.enlist(new, before=None, after=b"x")
            return CountingStr.comparisons

        self.assertEqual(self._run(edit), 0)

    def test_failed_replace_restores_only_own_writes_after_other_project_push(self):
        import shutil
        from unittest.mock import patch
        from pbz import findreplace
        for suffix in ("SemanticModel", "Report"):
            shutil.copytree(os.path.join(self.root, "Canary." + suffix),
                            os.path.join(self.root, "Other." + suffix))
        open(os.path.join(self.root, "Other.pbip"), "w").close()
        other = common.Project(self.ws, "Other")
        with open(os.path.join(other.report_dir, "definition.pbir"), "w") as handle:
            json.dump({"version": "4.0", "datasetReference": {"byPath": {"path": "../Other.SemanticModel"}}}, handle)
        mirror.pull(self.ws, other)
        other_path = os.path.join(other.mirror_model, "definition", "tables", "T.tmdl")
        other_real = os.path.join(other.model_dir, "definition", "tables", "T.tmdl")
        commit = common.commit_bytes
        calls = []
        def fail_after_write(ops, **kwargs):
            commit(ops, **kwargs)
            self.assertNotEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
            # Other creates and modifies real files, pulls, then authors and pushes an actual change.
            extra = os.path.join(other.report_dir, "definition", "extra.json")
            with open(extra, "w") as handle:
                handle.write("{}")
            with open(other_real, "ab") as handle:
                handle.write(b"\n")
            self.assertEqual(mirror.pull(self.ws, other)["result"], "PULLED")
            real_before = common.read_text(other_real)[0]
            # The outsider has its own context, as a separate process would.
            from contextvars import Context
            Context().run(self._write, other_path, common.read_checked(other_path, root=self.ws.mirror) + b"\n")
            with patch("pbz.validate.engine_call", return_value={"ok": True}), \
                 patch("pbz.validate.report_author", return_value=[]):
                pushed = Context().run(mirror.push, self.ws, other)
            self.assertEqual(pushed["result"], "PUSHED", pushed)
            self.assertNotEqual(common.read_text(other_real)[0], real_before)
            calls.append(file_map(other.mirror_model))
            raise RuntimeError("inert failure")
        with patch.object(findreplace, "commit_bytes", fail_after_write):
            with self.assertRaises(RuntimeError):
                findreplace.replace(self.ws, self.project, "= 1", "= 2", apply=True)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertEqual(file_map(other.mirror_model), calls[0])
        self.assertFalse(any(mirror.mirror_changes(self.ws, other, mirror.load_manifest(self.ws, other)).values()))
        extra_rel = "Other.Report/definition/extra.json"
        self.assertFalse(os.path.exists(os.path.join(other.mirror_report, "definition", "extra.json")))
        self.assertEqual(mirror.load_manifest(self.ws, other)["files"][extra_rel],
                         {"real": hashlib.sha256(b"{}").hexdigest(), "mirror": None, "lossy": True})
        with open(os.path.join(other.report_dir, "definition", "extra.json"), "rb") as handle:
            self.assertEqual(handle.read(), b"{}")

    def test_same_path_conflict_preserves_newer_bytes(self):
        newer = b"table T\n\tmeasure M = 3\n"
        def edit():
            self._write(self.path, b"table T\n\tmeasure M = 2\n")
            common.replace_bytes(self.path, newer, root=self.ws.mirror)
            raise RuntimeError("inert")
        with self.assertRaises(common.PbzError) as caught:
            self._run(edit)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), newer)
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), newer)

    def test_create_delete_and_rename_undo(self):
        from pbz import rename
        made = os.path.join(self.project.mirror_model, "definition", "created.tmdl")
        before = file_map(self.ws.mirror)
        def edit():
            self._write(made, b"table Created\n")
            common.commit_bytes([("delete", self.path)], root=self.ws.mirror)
            self.assertTrue(os.path.isfile(made))
            self.assertFalse(os.path.exists(self.path))
            raise RuntimeError("inert")
        with self.assertRaises(RuntimeError):
            self._run(edit)
        self.assertEqual(file_map(self.ws.mirror), before)
        def rename_then_fail():
            rename.rename(self.ws, self.project, "table", "T", "Renamed")
            self.assertFalse(os.path.exists(self.path))
            self.assertTrue(os.path.exists(os.path.join(os.path.dirname(self.path), "Renamed.tmdl")))
            raise RuntimeError("inert")
        with self.assertRaises(RuntimeError):
            self._run(rename_then_fail)
        self.assertEqual(file_map(self.ws.mirror), before)

    def test_same_project_lock_contention(self):
        from pbz import findreplace
        def edit():
            with self.assertRaises(common.PbzError) as caught:
                findreplace.replace(self.ws, self.project, "= 1", "= 2", apply=True)
            self.assertEqual(caught.exception.code, "COMMIT_BUSY")
            self.assertEqual(mirror.push(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
            self.assertEqual(mirror.pull(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self._run(edit)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)

    def test_kill_mid_operation_recovers_durable_before_image(self):
        import subprocess
        code = """
import os, sys
from pbz import common
from pbz.mirror_txn import transaction
ws = common.Workspace(sys.argv[1]); ws.private = sys.argv[2]
project = ws.project()
def edit():
    common.commit_bytes([('write_bytes', sys.argv[3], b'table T\\n\\tmeasure M = 9\\n')], root=ws.mirror)
    os._exit(17)
transaction(ws.mirror, edit, ws=ws, project=project)
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        child = self._run_crash_child([sys.executable, "-c", code, self.ws.root, self.ws.private, self.path], env)
        self.assertEqual(child.returncode, 17, child.stderr)
        self.assertNotEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(len(pending), 1)
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), pending[0]["id"])
        with open(os.path.join(directory, "journal.json")) as handle:
            journal = json.load(handle)
        self.assertEqual(len(journal["entries"]), 1)
        self.assertEqual(journal["entries"][0]["before"], common.sha(self.before))
        self.assertEqual(mirror.pull(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(os.path.exists(directory))

    def test_previous_written_version_is_an_external_conflict(self):
        v1 = b"table T\n\tmeasure M = 2\n"
        v2 = b"table T\n\tmeasure M = 3\n"
        def edit():
            self._write(self.path, v1)
            self._write(self.path, v2)
            self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), v2)
            common.replace_bytes(self.path, v1, root=self.ws.mirror)
            raise RuntimeError("inert")
        with self.assertRaises(common.PbzError) as caught:
            self._run(edit)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), v1)
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), v1)

    def test_failed_second_write_undo_uses_successful_version(self):
        from unittest.mock import patch
        write = common.write_bytes
        calls = []
        def fail_second(path, data, **kwargs):
            calls.append(data)
            if len(calls) == 2:
                raise OSError("inert")
            write(path, data, **kwargs)
        def edit():
            with patch.object(common, "write_bytes", fail_second):
                common.commit_bytes([("write_bytes", self.path, b"v1"),
                                     ("write_bytes", self.path, b"v2")], root=self.ws.mirror)
        with self.assertRaises(common.PbzError) as caught:
            self._run(edit)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(calls, [b"v1", b"v2"])
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_edit_directory_lifecycle(self):
        from pbz import findreplace
        parent = mirror._transaction_dir(self.ws, self.project)
        for pattern, result in (("= 1", "CHANGED"), ("ABSENT_INERT", "NOTHING_TO_CHANGE")):
            out = findreplace.replace(self.ws, self.project, pattern, "= 2", apply=True)
            self.assertEqual(out["result"], result)
            self.assertFalse([n for n in os.listdir(parent) if n.startswith("edit-")])
        def edit():
            self._write(self.path, b"owned")
            common.replace_bytes(self.path, b"outsider", root=self.ws.mirror)
            raise RuntimeError("inert")
        with self.assertRaises(common.PbzError) as caught:
            self._run(edit)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        edits = [n for n in os.listdir(parent) if n.startswith("edit-")]
        self.assertEqual(len(edits), 1)
        with open(os.path.join(parent, edits[0], "journal.json")) as handle:
            self.assertEqual(json.load(handle)["state"], "RECOVERY_REQUIRED")

    def test_enlist_refuses_outside_project_only_when_active(self):
        from pbz import mirror_txn
        path = os.path.join(self.ws.mirror, "Other.Report", "inert.json")
        mirror_txn.enlist(path, None, b"inert")
        def edit():
            with self.assertRaises(common.PbzError) as caught:
                mirror_txn.enlist(path, None, b"inert")
            self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
            self.assertEqual(caught.exception.detail, "Other.Report/inert.json")
        self._run(edit)
        self.assertFalse(os.path.exists(path))

    def _assert_rename_write_set(self, kind, old):
        from pbz import mirror_txn, rename
        # Include a separate file referencing all three rename targets.
        common.replace_bytes(self.path, b"table T\n\tmeasure M = 1\n\tcolumn C\n\t\tdataType: int64\n",
                             root=self.ws.mirror)
        reference = os.path.join(os.path.dirname(self.path), "Uses.tmdl")
        common.replace_bytes(reference, b"table Uses\n\tmeasure Ref = [M] + SUM(T[C])\n", root=self.ws.mirror)
        def edit():
            before = file_map(self.ws.mirror)
            rename.rename(self.ws, self.project, kind, old, "Renamed", table="T")
            after = file_map(self.ws.mirror)
            changed = {os.path.abspath(os.path.join(self.ws.mirror, *rel.split("/")))
                       for rel in before.keys() | after.keys() if before.get(rel) != after.get(rel)}
            _ws, _project, directory, _journal = mirror_txn._active.get()
            with open(os.path.join(directory, "journal.json")) as handle:
                journal = json.load(handle)
            recorded = {os.path.abspath(os.path.join(self.ws.mirror, *e["path"].split("/")))
                        for e in journal["entries"]}
            self.assertTrue(recorded)
            self.assertEqual(changed, recorded)
            for path in recorded:
                self.assertTrue(any(common._path_inside(path, root) for root in
                                    (self.project.mirror_model, self.project.mirror_report)), path)
            self.assertIn(reference, changed)
            if kind == "table":
                self.assertIn(self.path, changed)
                self.assertIn(os.path.join(os.path.dirname(self.path), "Renamed.tmdl"), changed)
        self._run(edit)

    def test_table_rename_write_set_is_inside_project(self):
        self._assert_rename_write_set("table", "T")
        self.assertFalse(os.path.exists(self.path))
        self.assertTrue(os.path.isfile(os.path.join(os.path.dirname(self.path), "Renamed.tmdl")))

    def test_measure_rename_write_set_is_inside_project(self):
        self._assert_rename_write_set("measure", "M")

    def test_column_rename_write_set_is_inside_project(self):
        self._assert_rename_write_set("column", "C")

    def _run_crash_child(self, argv, env, timeout=_CRASH_CHILD_TIMEOUT):
        import subprocess
        try:
            return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            self.fail(f"crash child did not exit within {timeout} seconds; "
                      f"stdout tail: {out[-500:]!r}; stderr tail: {err[-500:]!r}")

    def _killed_child(self, *, write, before_mark=False):
        import subprocess
        code = """
import os, sys
from pbz import common, mirror_txn
ws = common.Workspace(sys.argv[1]); ws.private = sys.argv[2]
project = ws.project()
def edit():
    path = sys.argv[3]
    after = b'table T\\n\\tmeasure M = 9\\n'
    if sys.argv[4] == 'before_mark':
        mirror_txn.mark_applied = lambda *args: os._exit(23)
        common.commit_bytes([('write_bytes', path, after)], root=ws.mirror)
    elif sys.argv[4] == 'write':
        common.commit_bytes([('write_bytes', path, after)], root=ws.mirror)
    else:
        mirror_txn.enlist(path, common.read_checked(path, root=ws.mirror), after)
    os._exit(17)
mirror_txn.transaction(ws.mirror, edit, ws=ws, project=project)
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        child = self._run_crash_child([sys.executable, "-c", code, self.ws.root, self.ws.private,
                                       self.path, "before_mark" if before_mark else "write" if write else "enlist"], env)
        self.assertEqual(child.returncode, 23 if before_mark else 17, child.stderr)

    def test_kill_between_journal_and_write(self):
        self._killed_child(write=False)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["state"], "APPLYING")
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), pending[0]["id"])
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        self.assertFalse(os.path.exists(directory))

    def test_two_process_stale_lock_recovery(self):
        import subprocess
        import time
        self._killed_child(write=True)
        self.assertNotEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        hold = os.path.join(self.tmp.name, "recover-hold")
        os.makedirs(hold)
        code = _RECOVER_CHILD_CODE
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        env["PBZ_RECOVER_HOLD"] = hold
        children = [subprocess.Popen([sys.executable, "-c", code, self.ws.root, self.ws.private],
                                     env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    for _ in range(2)]
        try:
            deadline = time.monotonic() + 20
            collided = False
            while time.monotonic() < deadline:
                held = [name for name in os.listdir(hold) if name.startswith("held-")]
                finished = [child for child in children if child.poll() is not None]
                if len(held) > 1:
                    self.fail("both recoverers entered the guard: " + " ".join(held))
                if len(held) == 1 and len(finished) == 1:
                    collided = True
                    break
                time.sleep(.01)
            self.assertTrue(collided, "recoverers did not collide inside the guard")
            with open(os.path.join(hold, "release"), "w"):
                pass
            results = []
            for child in children:
                stdout, stderr = child.communicate(timeout=30)
                self.assertEqual(child.returncode, 0, stderr)
                results.append(json.loads(stdout)["result"])
            self.assertEqual(sorted(results), ["COMMIT_BUSY", "RECOVERED"], results)
            self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
            self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        finally:
            release = os.path.join(hold, "release")
            if not os.path.exists(release):
                with open(release, "w"):
                    pass
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.communicate()

    def test_kill_after_write_before_mark_applied_recovers(self):
        self._killed_child(write=True, before_mark=True)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(len(pending), 1)
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), pending[0]["id"])
        with open(os.path.join(directory, "journal.json")) as handle:
            entry = json.load(handle)["entries"][0]
        current = common.read_checked(self.path, root=self.ws.mirror)
        self.assertNotEqual(current, self.before)
        self.assertEqual(entry["after"], common.sha(current))
        self.assertEqual(entry["applied"], common.sha(self.before))
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(os.path.exists(directory))

    def test_local_undo_resyncs_prior_transaction_write(self):
        from unittest.mock import patch
        other = os.path.join(os.path.dirname(self.path), "Fail.tmdl")
        write = common.write_bytes
        def fail_other(path, data, **kwargs):
            if path == other:
                raise OSError("inert")
            return write(path, data, **kwargs)
        def edit():
            self._write(self.path, b"B")
            with patch.object(common, "write_bytes", fail_other):
                common.commit_bytes([("write_bytes", self.path, b"C"),
                                     ("write_bytes", other, b"fail")], root=self.ws.mirror)
        with self.assertRaises(common.PbzError) as caught:
            self._run(edit)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def _killed_local_undo(self, interrupted):
        import subprocess
        code = """
import os, sys
from unittest.mock import patch
from pbz import common
from pbz.mirror_txn import transaction
ws = common.Workspace(sys.argv[1]); ws.private = sys.argv[2]
project = ws.project()
path = sys.argv[3]
other = os.path.join(os.path.dirname(path), 'Fail.tmdl')
write, replace = common.write_bytes, common.replace_bytes
def fail_other(target, data, **kwargs):
    if target == other:
        raise OSError('inert')
    return write(target, data, **kwargs)
def interrupt_undo(target, data, **kwargs):
    result = replace(target, data, **kwargs)
    if target == path and data == b'B' and sys.argv[4] == 'True':
        os._exit(94)
    return result
def edit():
    common.commit_bytes([('write_bytes', path, b'B')], root=ws.mirror)
    try:
        with patch.object(common, 'write_bytes', fail_other), patch.object(common, 'replace_bytes', interrupt_undo):
            common.commit_bytes([('write_bytes', path, b'C'),
                                 ('write_bytes', other, b'fail')], root=ws.mirror)
    except common.PbzError as error:
        if error.code != 'FAILED':
            raise
        os._exit(95)
transaction(ws.mirror, edit, ws=ws, project=project)
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        child = self._run_crash_child([sys.executable, "-c", code, self.ws.root, self.ws.private,
                                       self.path, str(interrupted)], env)
        self.assertEqual(child.returncode, 94 if interrupted else 95, child.stderr)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), b"B")
        self.assertEqual(len(mirror.pending_recovery(self.ws, self.project)), 1)

    def test_interrupted_local_undo_recovers(self):
        self._killed_local_undo(True)
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_superseded_version_after_local_undo_is_external_conflict(self):
        self._killed_local_undo(False)
        common.replace_bytes(self.path, b"C", root=self.ws.mirror)
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), b"C")
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def test_crash_child_invocations_are_bounded(self):
        import subprocess
        calls = []
        real_run = subprocess.run

        def recording_run(argv, *args, **kwargs):
            calls.append((argv, kwargs))
            return real_run(argv, *args, **kwargs)

        with patch.object(mirror.desktop, "find_instance", return_value=None), \
                patch.object(subprocess, "run", recording_run):
            self._killed_child(write=True)
            self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
            self.assertFalse(mirror.pending_recovery(self.ws, self.project))
            self._killed_local_undo(True)
            self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
            self.assertFalse(mirror.pending_recovery(self.ws, self.project))
            self.test_kill_mid_operation_recovers_durable_before_image()
        children = [(argv, kwargs) for argv, kwargs in calls
                    if isinstance(argv, list) and len(argv) > 1
                    and argv[0] == sys.executable and argv[1] == "-c"]
        self.assertEqual(len(children), 3)
        for argv, kwargs in children:
            self.assertIn("timeout", kwargs, "crash child invocation without a timeout bound")
            self.assertGreater(kwargs["timeout"], 0)

    def test_crash_child_that_never_exits_fails_bounded_with_its_output(self):
        import time
        code = "import time; print('crash-child-marker', flush=True); time.sleep(600)"
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        start = time.monotonic()
        with self.assertRaises(AssertionError) as caught:
            self._run_crash_child([sys.executable, "-c", code], env, timeout=2)
        self.assertLess(time.monotonic() - start, 30)
        self.assertIn("crash-child-marker", str(caught.exception))

    def _terminal_save_interrupt(self, persisted):
        from pbz import mirror_txn
        save = mirror_txn._save
        def interrupt_commit(directory, journal):
            if journal["state"] == "COMMITTED":
                if persisted:
                    save(directory, journal)
                raise KeyboardInterrupt("terminal save interrupted")
            return save(directory, journal)
        def edit():
            self._write(self.path, b"new")
            return "fn result"
        with patch.object(mirror_txn, "_save", interrupt_commit):
            if persisted:
                self.assertEqual(self._run(edit), "fn result")
            else:
                with self.assertRaisesRegex(KeyboardInterrupt, "terminal save interrupted"):
                    self._run(edit)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror),
                         b"new" if persisted else self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        parent = mirror._transaction_dir(self.ws, self.project)
        self.assertFalse([n for n in os.listdir(parent) if n.startswith("edit-")])

    def test_terminal_save_interrupted_before_persisting(self):
        self._terminal_save_interrupt(False)

    def test_terminal_save_interrupted_after_persisting(self):
        self._terminal_save_interrupt(True)

    def _terminal_save_failure(self, persisted):
        from pbz import mirror_txn
        from unittest.mock import patch
        save = mirror_txn._save
        def fail_commit(directory, journal):
            if journal["state"] == "COMMITTED":
                if persisted:
                    save(directory, journal)
                raise OSError("terminal save failed")
            return save(directory, journal)
        def edit():
            self._write(self.path, b"new")
            return "fn result"
        with patch.object(mirror_txn, "_save", fail_commit):
            if persisted:
                self.assertEqual(self._run(edit), "fn result")
            else:
                with self.assertRaisesRegex(OSError, "terminal save failed"):
                    self._run(edit)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror),
                         b"new" if persisted else self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        parent = mirror._transaction_dir(self.ws, self.project)
        self.assertFalse([n for n in os.listdir(parent) if n.startswith("edit-")])

    def test_terminal_save_fails_before_persisting(self):
        self._terminal_save_failure(False)

    def test_terminal_save_fails_after_persisting(self):
        self._terminal_save_failure(True)

    def test_killed_edit_external_conflict_keeps_directory(self):
        self._killed_child(write=True)
        pending = mirror.pending_recovery(self.ws, self.project)
        self.assertEqual(len(pending), 1)
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), pending[0]["id"])
        common.replace_bytes(self.path, b"outsider", root=self.ws.mirror)
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), b"outsider")
        self.assertTrue(os.path.isdir(directory))

    def test_unrelatable_paths_raise_recovery_required(self):
        from pbz import mirror_txn
        from unittest.mock import patch
        def edit():
            mirror_txn.enlist(self.path, self.before, b"new")
            with patch.object(os.path, "relpath", side_effect=ValueError("inert")):
                for call in (lambda: mirror_txn.enlist(self.path, self.before, b"new"),
                             lambda: mirror_txn.mark_applied(self.path, self.before)):
                    with self.assertRaises(common.PbzError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
                    self.assertEqual(caught.exception.detail, os.path.basename(self.path))
        self._run(edit)

    @unittest.skipIf(os.name == "nt", "fcntl recovery guard seam")
    def test_recovery_guard_excludes_concurrent_recovery(self):
        import subprocess
        import time
        self._killed_child(write=True)
        current = common.read_checked(self.path, root=self.ws.mirror)
        pending = mirror.pending_recovery(self.ws, self.project)
        guard = os.path.join(mirror._transaction_dir(self.ws, self.project), ".commit-lock.recover")
        ready = os.path.join(self.tmp.name, "guard-ready")
        release = os.path.join(self.tmp.name, "guard-release")
        code = """
import fcntl, os, sys, time
with open(sys.argv[1], 'a+b') as handle:
    fcntl.flock(handle, fcntl.LOCK_EX)
    with open(sys.argv[2], 'w'): pass
    while not os.path.exists(sys.argv[3]): time.sleep(.01)
"""
        child = subprocess.Popen([sys.executable, "-c", code, guard, ready, release],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 20
            while not os.path.exists(ready):
                if child.poll() is not None or time.monotonic() > deadline:
                    self.fail("guard child failed to signal readiness")
                time.sleep(.01)
            self.assertEqual(mirror.recover(self.ws, self.project)["result"], "COMMIT_BUSY")
            self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), current)
            self.assertEqual(mirror.pending_recovery(self.ws, self.project), pending)
            with open(release, "w"): pass
            _stdout, stderr = child.communicate(timeout=30)
            self.assertEqual(child.returncode, 0, stderr)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()
        self.assertEqual(mirror.recover(self.ws, self.project)["result"], "RECOVERED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_recover_propagates_anchor_refusal(self):
        from unittest.mock import patch
        with patch.object(mirror, "anchor_mirror", side_effect=common.PbzError("UNSAFE_PATH", "inert")):
            with self.assertRaises(common.PbzError) as caught:
                mirror.recover(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertFalse(os.path.exists(os.path.join(mirror._transaction_dir(self.ws, self.project), ".commit-lock")))

    def test_restore_rejects_completed_journal(self):
        from pbz import mirror_txn
        directory = os.path.join(mirror._transaction_dir(self.ws, self.project), "edit-test")
        os.makedirs(directory)
        for state in ("COMMITTED", "ROLLED_BACK", "PREPARED", "INVALID"):
            result = mirror_txn.restore(self.ws, self.project, directory,
                                        {"state": state, "entries": []})
            self.assertEqual(result["result"], "RECOVERY_REQUIRED")

    # ------------------------------------------------------ PKG-T1-02: commit durability unknown (A-mirror-8)
    def _commit_save_and_reread_fail(self, persisted):
        """The COMMITTED journal save fails and the reread of the journal fails too, so
        durability is unknown. The caller is told the operation failed (RECOVERY_REQUIRED),
        so the transaction's writes must be rolled back from the in-memory journal."""
        import builtins
        from pbz import mirror_txn
        from pbz.common import PbzError
        real_save = mirror_txn._save
        real_open = builtins.open
        armed = {"on": False}

        def fail_commit(directory, journal):
            if journal["state"] == "COMMITTED":
                armed["on"] = True
                if persisted:
                    real_save(directory, journal)
                raise OSError("commit save failed")
            return real_save(directory, journal)

        hits = {"n": 0}

        def flaky_open(file, mode="r", *args, **kwargs):
            if armed["on"] and str(file).endswith("journal.json") and mode in ("r", "rt"):
                hits["n"] += 1
                raise OSError("journal reread failed")
            return real_open(file, mode, *args, **kwargs)

        def edit():
            self._write(self.path, b"new")
            return "fn result"

        with patch.object(mirror_txn, "_save", fail_commit), patch("builtins.open", flaky_open):
            with self.assertRaises(PbzError) as caught:
                self._run(edit)
        self.assertGreaterEqual(hits["n"], 1, "the journal reread seam never fired")
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before,
                         "the failed transaction left its writes in place")
        parent = mirror._transaction_dir(self.ws, self.project)
        self.assertFalse([n for n in os.listdir(parent) if n.startswith("edit-")],
                         "the rolled-back transaction left its journal directory behind")
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_commit_save_fails_before_persisting_and_reread_fails(self):
        self._commit_save_and_reread_fail(False)

    def test_commit_save_fails_after_persisting_and_reread_fails(self):
        self._commit_save_and_reread_fail(True)

    def test_transaction_rolls_back_all_writes_on_late_failure(self):
        # Class-level assertion for PKG-T1-02: a transaction whose writes are all in place
        # and verified inside fn() still ends byte-identical to its start when a late
        # verification step fails; the exact error propagates and no journal remains.
        second = os.path.join(self.project.mirror_model, "definition", "tables", "U.tmdl")
        common.replace_bytes(second, b"table U\n", root=self.ws.mirror)
        second_before = common.read_checked(second, root=self.ws.mirror)

        def edit():
            self._write(self.path, b"new one")
            self._write(second, b"new two")
            self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), b"new one")
            self.assertEqual(common.read_checked(second, root=self.ws.mirror), b"new two")
            raise RuntimeError("late verification failed")

        with self.assertRaisesRegex(RuntimeError, "late verification failed"):
            self._run(edit)
        self.assertEqual(common.read_checked(self.path, root=self.ws.mirror), self.before)
        self.assertEqual(common.read_checked(second, root=self.ws.mirror), second_before)
        parent = mirror._transaction_dir(self.ws, self.project)
        self.assertFalse([n for n in os.listdir(parent) if n.startswith("edit-")])


class MirrorTxnRestoreHonestyTests(unittest.TestCase):
    """PKG-T2-01 A-mirror-1: mirror-edit rollback preserves intervening saves.

    Synthetic journals only. Targets live under a stub mirror root; restore
    needs only ws.mirror and project.name.
    """

    # Native no-replace rename exists on Windows and Linux; other POSIX
    # fails closed by design. Success scenarios are scoped to supported
    # platforms; the platform-dispatch tests run everywhere.
    _PLATFORM_TESTS = {
        "test_no_replace_rename_primitive",
        "test_non_linux_posix_fails_closed",
        "test_windows_rename_path_uses_os_rename",
    }

    def setUp(self):
        if (os.name != "nt" and not sys.platform.startswith("linux")
                and self._testMethodName not in self._PLATFORM_TESTS):
            self.skipTest("native no-replace rename unsupported on this platform")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mirror_root = os.path.join(self.tmp.name, "mirror")
        os.makedirs(self.mirror_root)
        self.ws = types.SimpleNamespace(
            mirror=self.mirror_root, private=os.path.join(self.tmp.name, "private"))
        os.makedirs(self.ws.private)
        self.project = types.SimpleNamespace(name="Canary")
        self._case = 0

    # -- helpers ---------------------------------------------------------
    def _rel(self, name="Sales.tmdl", sub="definition"):
        return "Canary.SemanticModel/%s/%s" % (sub, name)

    def _path(self, rel):
        return os.path.join(self.mirror_root, *rel.split("/"))

    def _entry(self, rel, before, applied, after, marker=None, omit_applied=False):
        entry = {"scope": "mirror", "path": rel,
                 "before": None if before is None else common.sha(before),
                 "data": None if before is None else base64.b64encode(before).decode("ascii"),
                 "after": None if after is None else common.sha(after)}
        if not omit_applied:
            entry["applied"] = None if applied is None else common.sha(applied)
        if marker is not None:
            entry["recovery"] = marker
        return entry

    def _completed(self):
        return {"state": "completed", "stage": "verified"}

    def _setup(self, entries, files, state="APPLYING"):
        """files: rel -> bytes or None (absent). Returns (directory, journal)."""
        self._case += 1
        directory = os.path.join(self.tmp.name, "journal-%d" % self._case)
        os.makedirs(directory)
        for rel, data in files.items():
            if data is None:
                continue
            path = self._path(rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data)
        journal = {"version": 1, "kind": "mirror_edit", "state": state,
                   "entries": copy.deepcopy(entries)}
        with open(os.path.join(directory, "journal.json"), "w", encoding="utf-8") as handle:
            json.dump(journal, handle)
        return directory, copy.deepcopy(journal)

    def _disk(self, directory):
        with open(os.path.join(directory, "journal.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def _bytes(self, rel):
        path = self._path(rel)
        if not os.path.lexists(path):
            return None
        with open(path, "rb") as handle:
            return handle.read()

    def _write_rel(self, rel, data):
        path = self._path(rel)
        if data is None:
            if os.path.lexists(path):
                os.remove(path)
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)

    def _artifacts(self, rel):
        directory = os.path.dirname(self._path(rel))
        base = os.path.basename(rel)
        if not os.path.isdir(directory):
            return []
        out = []
        for name in sorted(os.listdir(directory)):
            suffix = name[len(base) + len(".pbz-restore-"):] \
                if name.startswith(base + ".pbz-restore-") else None
            if suffix is not None and len(suffix) == 32 and \
                    all(c in "0123456789abcdef" for c in suffix):
                out.append(os.path.join(directory, name))
        return out

    def _artifact_bytes(self, rel):
        out = []
        for artifact in self._artifacts(rel):
            with open(artifact, "rb") as handle:
                out.append(handle.read())
        return out

    def _restore(self, directory, journal):
        return mirror_txn.restore(self.ws, self.project, directory, journal)

    def _retry(self, directory):
        return self._restore(directory, self._disk(directory))

    def _raw_hook(self, fn):
        """Wrap mirror_txn._raw; fn(path, data, count_for_path) runs after the
        real read and may mutate the filesystem (intervening writer)."""
        real = mirror_txn._raw
        counts = {}

        def wrapper(path, root):
            data = real(path, root)
            counts[path] = counts.get(path, 0) + 1
            fn(path, data, counts[path])
            return data
        return patch.object(mirror_txn, "_raw", wrapper)

    def _save_fault(self, predicate, mode, armed=None):
        """Patch mirror_txn._save. mode: 'pre' raise before publishing,
        'post' publish then raise. predicate(journal) selects the save.
        Returns (patcher, calls list). If armed is a dict, armed['on'] is set
        when the fault fires (for reload-failure injection)."""
        real = mirror_txn._save
        calls = []

        def wrapper(directory, journal):
            calls.append(copy.deepcopy(journal))
            if predicate(journal):
                if mode == "post":
                    real(directory, journal)
                if armed is not None:
                    armed["on"] = True
                raise OSError("injected save failure (%s)" % mode)
            return real(directory, journal)
        return patch.object(mirror_txn, "_save", wrapper), calls

    def _reload_blocker(self, armed):
        real_open = builtins.open

        def wrapper(file, mode="r", *args, **kwargs):
            if armed.get("on") and str(file).endswith("journal.json") \
                    and mode in ("r", "rt"):
                raise OSError("injected journal reload failure")
            return real_open(file, mode, *args, **kwargs)
        return patch.object(builtins, "open", wrapper)

    # -- core red witnesses ---------------------------------------------
    def test_intervening_save_after_ownership_check_preserved(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        target = self._path(rel)

        def editor(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"editor bytes")
        with self._raw_hook(editor):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"editor bytes")
        self.assertEqual(self._artifact_bytes(rel), [b"editor bytes"])
        disk = self._disk(directory)
        self.assertEqual(disk["state"], "RECOVERY_REQUIRED")
        self.assertEqual(disk["entries"][0]["recovery"]["state"], "failed")
        # Retry from disk preserves both and never clears the obligation.
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"editor bytes")
        self.assertEqual(self._artifact_bytes(rel), [b"editor bytes"])

    def test_intervening_save_delete_created_preserved(self):
        rel = self._rel()
        entry = self._entry(rel, None, b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        target = self._path(rel)

        def editor(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"editor bytes")
        with self._raw_hook(editor):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"editor bytes")
        self.assertEqual(self._artifact_bytes(rel), [b"editor bytes"])
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")

    def test_class_level_two_entry_conflict_then_unaffected_restore(self):
        # Section 5: conflicted entry stored last (processed first under
        # reversed traversal), unaffected entry restored after the conflict.
        good_rel = self._rel("Good.tmdl")
        bad_rel = self._rel("Bad.tmdl")
        good = self._entry(good_rel, b"good before", b"good applied", b"good applied")
        bad = self._entry(bad_rel, b"bad before", b"bad applied", b"bad applied")
        directory, journal = self._setup(
            [good, bad], {good_rel: b"good applied", bad_rel: b"bad applied"})
        events = []
        bad_target = self._path(bad_rel)
        good_target = self._path(good_rel)

        def editor(path, data, count):
            if path == bad_target and count == 1:
                events.append("conflict")
                self._write_rel(bad_rel, b"editor bytes")
        real_install = getattr(mirror_txn, "_install_no_clobber", None)
        real_replace = mirror_txn.replace_bytes

        def install(path, data, root=None):
            if path == good_target:
                events.append("good-restore")
            return real_install(path, data, root=root)

        def replace(path, data, root=None):
            if path == good_target:
                events.append("good-restore")
            return real_replace(path, data, root=root)
        with self._raw_hook(editor), \
                patch.object(mirror_txn, "_install_no_clobber", install, create=True), \
                patch.object(mirror_txn, "replace_bytes", replace):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(bad_rel), b"editor bytes")
        self.assertEqual(self._artifact_bytes(bad_rel), [b"editor bytes"])
        self.assertEqual(self._bytes(good_rel), b"good before")
        self.assertEqual(self._artifacts(good_rel), [])
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")
        self.assertIn("conflict", events)
        self.assertIn("good-restore", events)
        self.assertLess(events.index("conflict"), events.index("good-restore"))

    def test_success_restore_delete_recreate_no_quarantine_left(self):
        cases = [
            ("restore", b"before", b"applied", b"applied", b"applied", b"before"),
            ("delete", None, b"applied", b"applied", b"applied", None),
            ("recreate", b"before", None, None, None, b"before"),
            ("already-before", b"before", b"applied", b"applied", b"before", b"before"),
            ("already-absent", None, b"applied", b"applied", None, None),
        ]
        for name, before, applied, after, current, expected in cases:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, applied, after)
                directory, journal = self._setup([entry], {rel: current})
                out = self._restore(directory, journal)
                self.assertEqual(out["result"], "ROLLED_BACK")
                self.assertEqual(self._bytes(rel), expected)
                self.assertEqual(self._artifacts(rel), [])
                disk = self._disk(directory)
                self.assertEqual(disk["state"], "ROLLED_BACK")
                self.assertEqual(disk["entries"][0]["recovery"]["state"], "completed")

    def test_current_unowned_untouched_and_before_benign(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"after")
        directory, journal = self._setup([entry], {rel: b"stranger"})
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"stranger")
        self.assertEqual(self._artifacts(rel), [])
        # Retry still refuses; matching an owned hash later does not clear
        # the failed marker.
        self._write_rel(rel, b"applied")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")

    def test_captured_before_benign_restoration_succeeds(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        target = self._path(rel)

        def restore_before(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"before")
        with self._raw_hook(restore_before):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._artifacts(rel), [])

    def test_captured_before_quarantine_modified_before_cleanup_retained(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        target = self._path(rel)

        def hook(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"before")
            elif ".pbz-restore-" in path and count == 1:
                with open(path, "wb") as handle:
                    handle.write(b"open-handle bytes")
        with self._raw_hook(hook):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._artifact_bytes(rel), [b"open-handle bytes"])
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")

    def test_owned_quarantine_modified_after_inspection_retained(self):
        for before in (b"before", None):
            with self.subTest(before=before):
                rel = self._rel("Q%s.tmdl" % ("absent" if before is None else "present"))
                entry = self._entry(rel, before, b"applied", b"applied")
                directory, journal = self._setup([entry], {rel: b"applied"})

                def hook(path, data, count):
                    if ".pbz-restore-" in path and count == 1:
                        with open(path, "wb") as handle:
                            handle.write(b"open-handle bytes")
                with self._raw_hook(hook):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), before)
                self.assertEqual(self._artifact_bytes(rel), [b"open-handle bytes"])

    def test_captured_other_owned_hash_is_intervening_modification(self):
        # applied -> after and after -> applied between inspection and
        # capture: ownership requires captured == inspected owned hash.
        for name, before, inspected, captured in [
                ("applied-to-after", b"before", b"applied", b"after"),
                ("after-to-applied", b"before", b"after", b"applied"),
                ("applied-to-after-delete", None, b"applied", b"after"),
                ("after-to-applied-delete", None, b"after", b"applied")]:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, b"applied", b"after")
                directory, journal = self._setup([entry], {rel: inspected})
                target = self._path(rel)

                def hook(path, data, count, captured=captured, target=target, rel=rel):
                    if path == target and count == 1:
                        self._write_rel(rel, captured)
                with self._raw_hook(hook):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), captured)
                self.assertEqual(self._artifact_bytes(rel), [captured])

    def test_disappearance_before_quarantine(self):
        # before present: absence preserved, RECOVERY_REQUIRED even with an
        # older absent applied hash. before absent: desired state, success.
        cases = [
            ("present", b"before", b"applied", b"applied", "RECOVERY_REQUIRED", None),
            ("stale-applied-deletion", b"before", None, b"intended", "RECOVERY_REQUIRED", None),
            ("absent", None, b"applied", b"applied", "ROLLED_BACK", None),
        ]
        for name, before, applied, after, expected, final in cases:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, applied, after)
                current = b"applied" if applied is not None else b"intended"
                directory, journal = self._setup([entry], {rel: current})
                target = self._path(rel)

                def hook(path, data, count, target=target, rel=rel):
                    if path == target and count == 1:
                        self._write_rel(rel, None)
                with self._raw_hook(hook):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], expected)
                self.assertEqual(self._bytes(rel), final)
                self.assertEqual(self._artifacts(rel), [])
                if expected == "RECOVERY_REQUIRED":
                    # Retry must not recreate: marker blocks automatic work.
                    out = self._retry(directory)
                    self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                    self.assertIsNone(self._bytes(rel))

    def test_target_recreation_after_quarantine_preserved(self):
        for name, before in [("restore", b"before"), ("delete", None)]:
            with self.subTest(name=name):
                rel = self._rel(name + "-recreate.tmdl")
                entry = self._entry(rel, before, b"applied", b"applied")
                directory, journal = self._setup([entry], {rel: b"applied"})

                def hook(path, data, count, rel=rel):
                    if ".pbz-restore-" in path and count == 1:
                        self._write_rel(rel, b"competing")
                with self._raw_hook(hook):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), b"competing")
                if before is None:
                    # Delete branch removed its verified quarantine, then
                    # found the competing target and preserved it.
                    self.assertEqual(self._artifacts(rel), [])
                else:
                    self.assertEqual(self._artifact_bytes(rel), [b"applied"])
                # Retry never deletes the competing bytes, even though in
                # the delete branch they could later match an owned hash.
                self._write_rel(rel, b"applied")
                out = self._retry(directory)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), b"applied")

    def test_preservation_collision_newer_target_wins_path(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        target = self._path(rel)

        def hook(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"captured editor")
            elif ".pbz-restore-" in path and count == 1:
                self._write_rel(rel, b"newer editor")
        with self._raw_hook(hook):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"newer editor")
        self.assertEqual(self._artifact_bytes(rel), [b"captured editor"])

    # -- absence ownership ----------------------------------------------
    def test_absence_ownership_rules(self):
        cases = [
            # name, before, applied, after, omit_applied, expected, final
            ("owned-deletion", b"before", None, None, False, "ROLLED_BACK", b"before"),
            ("intended-unapplied", b"before", b"present", None, False,
             "RECOVERY_REQUIRED", None),
            ("intended-no-applied", b"before", None, None, True,
             "RECOVERY_REQUIRED", None),
            ("applied-present-after-present", b"before", b"applied", b"after", False,
             "RECOVERY_REQUIRED", None),
        ]
        for name, before, applied, after, omit, expected, final in cases:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, applied, after, omit_applied=omit)
                directory, journal = self._setup([entry], {rel: None})
                # Parent directory exists (as in a real mirror).
                os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
                out = self._restore(directory, journal)
                self.assertEqual(out["result"], expected)
                self.assertEqual(self._bytes(rel), final)
                if expected == "RECOVERY_REQUIRED":
                    out = self._retry(directory)
                    self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                    self.assertIsNone(self._bytes(rel))

    def test_competing_creation_during_recreation_preserved(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", None, None)
        directory, journal = self._setup([entry], {rel: None})
        os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
        target = self._path(rel)

        def hook(path, data, count):
            if path == target and count == 1:
                self._write_rel(rel, b"competing")
        with self._raw_hook(hook):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"competing")

    def test_partial_recreation_and_verification_failures(self):
        # Partial recreation matching `after`, empty partial for an empty
        # owned version, and verification failure with wrong bytes: the
        # marker, not the hash, carries the obligation on retry.
        scenarios = [
            ("partial-matches-after", b"abcdef", b"abc", b"abc"),
            ("empty-partial", b"before", b"", b""),
            ("wrong-bytes", b"before", b"applied", b"wrong"),
        ]
        for name, before, after, partial in scenarios:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, None, after)
                directory, journal = self._setup([entry], {rel: None})
                os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
                real_install = mirror_txn._install_no_clobber

                def install(path, data, root=None, partial=partial, name=name):
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(partial)
                    if name != "wrong-bytes":
                        raise OSError("injected partial write")
                with patch.object(mirror_txn, "_install_no_clobber", install):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), partial)
                disk = self._disk(directory)
                self.assertEqual(disk["entries"][0]["recovery"]["state"], "failed")
                # Even an intervening replacement matching an owned hash
                # does not discharge the obligation.
                self._write_rel(rel, after if after else b"applied")
                out = self._retry(directory)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), after if after else b"applied")

    def test_interruption_after_partial_write_marker_survives_reload(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", None, b"abc")
        directory, journal = self._setup([entry], {rel: None})
        os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)

        def install(path, data, root=None):
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(b"abc")
            raise KeyboardInterrupt()
        with patch.object(mirror_txn, "_install_no_clobber", install):
            with self.assertRaises(KeyboardInterrupt):
                self._restore(directory, journal)
        disk = self._disk(directory)
        self.assertIn(disk["entries"][0]["recovery"]["state"],
                      ("in_progress", "failed"))
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"abc")

    # -- artifact grammar, discovery, collisions -------------------------
    def test_artifact_grammar_discovery_rules(self):
        # Overlapping basenames: an artifact of Sales.tmdl.bak is not an
        # artifact of Sales.tmdl.
        rel = self._rel("Sales.tmdl")
        bak_rel = self._rel("Sales.tmdl.bak")
        entries = [self._entry(rel, b"before", b"applied", b"applied"),
                   self._entry(bak_rel, b"bak before", b"bak applied", b"bak applied")]
        artifact_rel = bak_rel + ".pbz-restore-" + "a" * 32
        directory, journal = self._setup(
            entries, {rel: b"applied", bak_rel: b"bak applied",
                      artifact_rel: b"retained"})
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._bytes(bak_rel), b"bak applied")
        self.assertEqual(self._bytes(artifact_rel), b"retained")

        # Unrelated lookalikes do not match the grammar exactly.
        for lookalike in ("Sales.tmdl.pbz-restore-" + "A" * 32,
                          "Sales.tmdl.pbz-restore-" + "a" * 31,
                          "Sales.tmdl.pbz-restore-" + "a" * 32 + ".bak",
                          "Sales.tmdl.pbz-restore-" + "g" * 32):
            with self.subTest(lookalike=lookalike):
                rel2 = self._rel("Sales.tmdl", sub="other")
                look_rel = self._rel(lookalike, sub="other")
                entry = self._entry(rel2, b"before", b"applied", b"applied")
                directory, journal = self._setup(
                    [entry], {rel2: b"applied", look_rel: b"lookalike"})
                out = self._restore(directory, journal)
                self.assertEqual(out["result"], "ROLLED_BACK")
                self.assertEqual(self._bytes(rel2), b"before")
                self.assertEqual(self._bytes(look_rel), b"lookalike")

        # A grammar-matching pre-existing sibling blocks the entry even
        # when the visible target already matches before.
        rel3 = self._rel("Blocked.tmdl")
        art_rel = rel3 + ".pbz-restore-" + "b" * 32
        entry = self._entry(rel3, b"before", b"applied", b"applied")
        directory, journal = self._setup(
            [entry], {rel3: b"before", art_rel: b"retained"})
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel3), b"before")
        self.assertEqual(self._bytes(art_rel), b"retained")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(art_rel), b"retained")

    def test_enumeration_failure_blocks_only_affected_directory(self):
        rel = self._rel("Sales.tmdl")
        other_rel = self._rel("Other.tmdl", sub="elsewhere")
        entries = [self._entry(other_rel, b"other before", b"other applied",
                               b"other applied"),
                   self._entry(rel, b"before", b"applied", b"applied")]
        directory, journal = self._setup(
            entries, {rel: b"applied", other_rel: b"other applied"})
        real_listdir = os.listdir
        bad_dir = os.path.dirname(self._path(rel))

        def listdir(path="."):
            if os.path.abspath(str(path)) == bad_dir:
                raise PermissionError("injected enumeration failure")
            return real_listdir(path)
        with patch.object(os, "listdir", listdir):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        self.assertEqual(self._bytes(other_rel), b"other before")
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")

    def _collision_case(self, order, enumerate_fail=False):
        base_rel = self._rel("Sales.tmdl")
        art_rel = base_rel + ".pbz-restore-" + "c" * 32
        third_rel = self._rel("Third.tmdl", sub="elsewhere")
        a = self._entry(base_rel, b"a before", b"a applied", b"a applied")
        b = self._entry(art_rel, b"b before", b"b applied", b"b applied")
        third = self._entry(third_rel, b"third before", b"third applied",
                            b"third applied")
        pair = [a, b] if order == "ab" else [b, a]
        entries = [third] + pair
        directory, journal = self._setup(
            entries, {base_rel: b"a applied", art_rel: b"b applied",
                      third_rel: b"third applied"})
        if enumerate_fail:
            real_listdir = os.listdir
            bad_dir = os.path.dirname(self._path(base_rel))

            def listdir(path="."):
                if os.path.abspath(str(path)) == bad_dir:
                    raise PermissionError("injected enumeration failure")
                return real_listdir(path)
            ctx = patch.object(os, "listdir", listdir)
        else:
            import contextlib
            ctx = contextlib.nullcontext()
        with ctx:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(base_rel), b"a applied")
        self.assertEqual(self._bytes(art_rel), b"b applied")
        self.assertEqual(self._bytes(third_rel), b"third before")
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")
        # Retry keeps the conflicting bytes untouched.
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(base_rel), b"a applied")
        self.assertEqual(self._bytes(art_rel), b"b applied")

    def test_journal_wide_artifact_target_collision_both_orders(self):
        for order in ("ab", "ba"):
            with self.subTest(order=order):
                self._collision_case(order)

    def test_collision_with_enumeration_failure_both_orders(self):
        for order in ("ab", "ba"):
            with self.subTest(order=order):
                self._collision_case(order, enumerate_fail=True)

    def test_destination_collision_after_prepass_retained(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        fixed = "d" * 32
        dest_rel = rel + ".pbz-restore-" + fixed
        real_uuid4 = mirror_txn.uuid.uuid4

        def uuid4():
            # Competing sibling appears after the pre-pass, before the move.
            self._write_rel(dest_rel, b"competing sibling")
            return types.SimpleNamespace(hex=fixed)
        with patch.object(mirror_txn.uuid, "uuid4", uuid4):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        self.assertEqual(self._bytes(dest_rel), b"competing sibling")
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(dest_rel), b"competing sibling")
        self.assertEqual(self._bytes(rel), b"applied")

    def test_capture_boundary_source_replacement_and_deletion(self):
        for name, before in [("restore", b"before"), ("delete", None)]:
            for action in ("replace", "delete"):
                with self.subTest(name=name, action=action):
                    rel = self._rel("%s-%s.tmdl" % (name, action))
                    entry = self._entry(rel, before, b"applied", b"applied")
                    directory, journal = self._setup([entry], {rel: b"applied"})
                    real_rename = mirror_txn._rename_no_replace

                    def rename(src, dst, action=action, rel=rel):
                        if action == "replace":
                            self._write_rel(rel, b"editor bytes")
                        else:
                            self._write_rel(rel, None)
                        return real_rename(src, dst)
                    with patch.object(mirror_txn, "_rename_no_replace", rename):
                        out = self._restore(directory, journal)
                    if action == "replace":
                        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                        self.assertEqual(self._bytes(rel), b"editor bytes")
                        self.assertEqual(self._artifact_bytes(rel),
                                         [b"editor bytes"])
                    elif before is None:
                        self.assertEqual(out["result"], "ROLLED_BACK")
                        self.assertIsNone(self._bytes(rel))
                    else:
                        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                        self.assertIsNone(self._bytes(rel))
                    self.assertEqual(self._disk(directory)["state"], out["result"])

    def test_no_replace_rename_primitive(self):
        src = os.path.join(self.tmp.name, "src.bin")
        dst = os.path.join(self.tmp.name, "dst.bin")
        with open(src, "wb") as handle:
            handle.write(b"src")
        with open(dst, "wb") as handle:
            handle.write(b"dst")
        with self.assertRaises(OSError):
            mirror_txn._rename_no_replace(src, dst)
        with open(src, "rb") as handle:
            self.assertEqual(handle.read(), b"src")
        with open(dst, "rb") as handle:
            self.assertEqual(handle.read(), b"dst")
        os.remove(dst)
        if os.name != "nt" and not sys.platform.startswith("linux"):
            # Unsupported platform: fail closed, source untouched.
            with self.assertRaises(OSError):
                mirror_txn._rename_no_replace(src, dst)
            with open(src, "rb") as handle:
                self.assertEqual(handle.read(), b"src")
            self.assertFalse(os.path.lexists(dst))
            return
        mirror_txn._rename_no_replace(src, dst)
        self.assertFalse(os.path.lexists(src))
        with open(dst, "rb") as handle:
            self.assertEqual(handle.read(), b"src")
        with self.assertRaises(FileNotFoundError):
            mirror_txn._rename_no_replace(src, dst + ".other")

    def test_non_linux_posix_fails_closed(self):
        # Primitive level: platform identity patched only around the
        # direct dispatch call.
        src = os.path.join(self.tmp.name, "src.bin")
        dst = os.path.join(self.tmp.name, "dst.bin")
        with open(src, "wb") as handle:
            handle.write(b"src")
        with patch.object(os, "name", "posix"), \
                patch.object(sys, "platform", "darwin"):
            with self.assertRaises(OSError):
                mirror_txn._rename_no_replace(src, dst)
        with open(src, "rb") as handle:
            self.assertEqual(handle.read(), b"src")
        self.assertFalse(os.path.lexists(dst))
        # Restore level: rename seam raising fails the entry closed.
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        with patch.object(mirror_txn, "_rename_no_replace",
                          side_effect=OSError("unsupported platform")):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        self.assertEqual(self._artifacts(rel), [])

    def test_windows_rename_path_uses_os_rename(self):
        calls = []

        def fake_rename(src, dst):
            calls.append((src, dst))
            raise FileExistsError("destination exists")
        with patch.object(os, "name", "nt"), \
                patch.object(os, "rename", fake_rename):
            with self.assertRaises(FileExistsError):
                mirror_txn._rename_no_replace("src", "dst")
        self.assertEqual(calls, [("src", "dst")])

    # -- post-quarantine failure stages ----------------------------------
    def test_post_quarantine_failure_stages(self):
        # Inspection failure.
        rel = self._rel("Inspect.tmdl")
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        real_raw = mirror_txn._raw

        def raw(path, root):
            if ".pbz-restore-" in path:
                raise common.PbzError("UNSAFE_PATH", "injected")
            return real_raw(path, root)
        with patch.object(mirror_txn, "_raw", raw):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertIsNone(self._bytes(rel))
        self.assertEqual(self._artifact_bytes(rel), [b"applied"])
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._artifact_bytes(rel), [b"applied"])

        # Partial installation and verification failure.
        for name, payload, raises in [("partial", b"bef", True),
                                      ("verify", b"wrong", False)]:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, b"before", b"applied", b"applied")
                directory, journal = self._setup([entry], {rel: b"applied"})

                def install(path, data, root=None, payload=payload, raises=raises):
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(payload)
                    if raises:
                        raise OSError("injected partial install")
                with patch.object(mirror_txn, "_install_no_clobber", install):
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), payload)
                self.assertEqual(self._artifact_bytes(rel), [b"applied"])

        # Cleanup failure after otherwise successful restoration.
        rel = self._rel("Cleanup.tmdl")
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        real_remove = mirror_txn.remove_file

        def remove(path, root=None):
            if ".pbz-restore-" in path:
                raise OSError("injected cleanup failure")
            return real_remove(path, root=root)
        with patch.object(mirror_txn, "remove_file", remove):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._artifact_bytes(rel), [b"applied"])
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._artifact_bytes(rel), [b"applied"])

    def test_mixed_artifact_and_artifact_free_failures_retry(self):
        art_rel = self._rel("Art.tmdl")
        free_rel = self._rel("Free.tmdl", sub="elsewhere")
        entries = [self._entry(free_rel, b"free before", b"free applied",
                               b"free applied"),
                   self._entry(art_rel, b"art before", b"art applied",
                               b"art applied")]
        sibling = art_rel + ".pbz-restore-" + "e" * 32
        directory, journal = self._setup(
            entries, {art_rel: b"art applied", sibling: b"retained",
                      free_rel: b"stranger"})
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        # Resolve only the artifact; the artifact-free obligation remains.
        os.remove(self._path(sibling))
        self._write_rel(art_rel, b"art before")
        self._write_rel(free_rel, b"free before")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(free_rel), b"free before")
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")

    # -- markers, transitions, authoritative reload ----------------------
    def test_initialization_save_failure_before_publication_no_mutation(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", None, None)
        directory, journal = self._setup([entry], {rel: None})
        os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
        # First save is initialization; it fails before publication.
        patcher, calls = self._save_fault(lambda j: True, "pre")
        with patcher:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertIsNone(self._bytes(rel))
        self.assertEqual(len(calls), 1)
        disk = self._disk(directory)
        self.assertNotIn("recovery", disk["entries"][0])
        self.assertEqual(disk["state"], "APPLYING")

    def test_initialization_save_raising_after_publication_continues(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        seen = {"n": 0}

        def first_save(j):
            seen["n"] += 1
            return seen["n"] == 1
        patcher, _calls = self._save_fault(first_save, "post")
        with patcher:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._disk(directory)["state"], "ROLLED_BACK")

    def test_discovery_interruption_leaves_durable_marker(self):
        # Artifact present; interruption during discovery, after the
        # initialization markers were persisted.
        rel = self._rel()
        sibling = rel + ".pbz-restore-" + "f" * 32
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup(
            [entry], {rel: b"applied", sibling: b"retained"})
        real_listdir = os.listdir
        bad_dir = os.path.dirname(self._path(rel))

        def listdir(path="."):
            if os.path.abspath(str(path)) == bad_dir:
                raise KeyboardInterrupt()
            return real_listdir(path)
        with patch.object(os, "listdir", listdir):
            with self.assertRaises(KeyboardInterrupt):
                self._restore(directory, journal)
        disk = self._disk(directory)
        self.assertEqual(disk["entries"][0]["recovery"]["state"], "in_progress")
        # Even after the artifact is removed and target matches before,
        # the marker keeps retry at RECOVERY_REQUIRED.
        os.remove(self._path(sibling))
        self._write_rel(rel, b"before")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")

    def test_collision_discovery_interruption_both_orders(self):
        for order in ("ab", "ba"):
            with self.subTest(order=order):
                base_rel = self._rel("Sales-%s.tmdl" % order)
                art_rel = base_rel + ".pbz-restore-" + "c" * 32
                a = self._entry(base_rel, b"a before", b"a applied", b"a applied")
                b = self._entry(art_rel, b"b before", b"b applied", b"b applied")
                entries = [a, b] if order == "ab" else [b, a]
                directory, journal = self._setup(
                    entries, {base_rel: b"a applied", art_rel: b"b applied"})
                real_listdir = os.listdir
                bad_dir = os.path.dirname(self._path(base_rel))

                def listdir(path=".", bad_dir=bad_dir):
                    if os.path.abspath(str(path)) == bad_dir:
                        raise KeyboardInterrupt()
                    return real_listdir(path)
                with patch.object(os, "listdir", listdir):
                    with self.assertRaises(KeyboardInterrupt):
                        self._restore(directory, journal)
                disk = self._disk(directory)
                self.assertTrue(all(
                    e["recovery"]["state"] == "in_progress"
                    for e in disk["entries"]))
                out = self._retry(directory)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(base_rel), b"a applied")
                self.assertEqual(self._bytes(art_rel), b"b applied")

    def test_completion_transition_publication_matrix(self):
        for mode, expected, marker in [
                ("pre", "RECOVERY_REQUIRED", "in_progress"),
                ("post", "ROLLED_BACK", "completed")]:
            with self.subTest(mode=mode):
                rel = self._rel("Complete-%s.tmdl" % mode)
                entry = self._entry(rel, b"before", b"applied", b"applied")
                directory, journal = self._setup([entry], {rel: b"applied"})

                def is_completion(j):
                    return any(e.get("recovery", {}).get("state") == "completed"
                               for e in j["entries"])
                patcher, _calls = self._save_fault(is_completion, mode)
                with patcher:
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], expected)
                self.assertEqual(self._bytes(rel), b"before")
                disk = self._disk(directory)
                self.assertEqual(disk["entries"][0]["recovery"]["state"], marker)
                if mode == "pre":
                    # In-progress marker: retry fails untouched even though
                    # the target already matches before.
                    out = self._retry(directory)
                    self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                    self.assertEqual(self._bytes(rel), b"before")
                    # Operator removes the marker; retry then verifies.
                    disk = self._disk(directory)
                    del disk["entries"][0]["recovery"]
                    disk["state"] = "RECOVERY_REQUIRED"
                    with open(os.path.join(directory, "journal.json"), "w",
                              encoding="utf-8") as handle:
                        json.dump(disk, handle)
                    out = self._retry(directory)
                    self.assertEqual(out["result"], "ROLLED_BACK")

    def test_failure_transition_matrix_with_subsequent_entry_save(self):
        for mode in ("pre", "post"):
            with self.subTest(mode=mode):
                bad_rel = self._rel("Bad-%s.tmdl" % mode)
                good_rel = self._rel("Good-%s.tmdl" % mode, sub="elsewhere")
                # Bad stored last: processed first; good saves afterwards.
                entries = [self._entry(good_rel, b"good before", b"good applied",
                                       b"good applied"),
                           self._entry(bad_rel, b"bad before", b"bad applied",
                                       b"bad applied")]
                directory, journal = self._setup(
                    entries, {bad_rel: b"stranger", good_rel: b"good applied"})

                def is_bad_failure(j, bad_rel=bad_rel):
                    return any(e["path"] == bad_rel and
                               e.get("recovery", {}).get("state") == "failed"
                               for e in j["entries"])
                patcher, _calls = self._save_fault(is_bad_failure, mode)
                with patcher:
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(bad_rel), b"stranger")
                self.assertEqual(self._bytes(good_rel), b"good before")
                disk = self._disk(directory)
                by_path = {e["path"]: e for e in disk["entries"]}
                self.assertEqual(by_path[bad_rel]["recovery"]["state"],
                                 "in_progress" if mode == "pre" else "failed")
                self.assertEqual(by_path[good_rel]["recovery"]["state"],
                                 "completed")
                out = self._retry(directory)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(bad_rel), b"stranger")

    def test_authoritative_reload_failure_stops_invocation(self):
        bad_rel = self._rel("Bad.tmdl")
        good_rel = self._rel("Good.tmdl", sub="elsewhere")
        entries = [self._entry(good_rel, b"good before", b"good applied",
                               b"good applied"),
                   self._entry(bad_rel, b"bad before", b"bad applied",
                               b"bad applied")]
        directory, journal = self._setup(
            entries, {bad_rel: b"stranger", good_rel: b"good applied"})
        armed = {}

        def is_bad_failure(j):
            return any(e["path"] == bad_rel and
                       e.get("recovery", {}).get("state") == "failed"
                       for e in j["entries"])
        patcher, calls = self._save_fault(is_bad_failure, "pre", armed=armed)
        with patcher, self._reload_blocker(armed):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        # No further entries processed and no further saves attempted.
        self.assertEqual(self._bytes(good_rel), b"good applied")
        self.assertEqual(len(calls), 2)  # initialization + failed transition

    def test_mixed_state_reload_retry(self):
        for mode in ("ok", "pre", "post"):
            with self.subTest(mode=mode):
                done_rel = self._rel("Done-%s.tmdl" % mode)
                stuck_rel = self._rel("Stuck-%s.tmdl" % mode, sub="elsewhere")
                free_rel = self._rel("Free-%s.tmdl" % mode, sub="third")
                entries = [
                    self._entry(free_rel, b"free before", b"free applied",
                                b"free applied"),
                    self._entry(stuck_rel, b"stuck before", b"stuck applied",
                                b"stuck applied",
                                marker={"state": "failed", "stage": "conflict"}),
                    self._entry(done_rel, b"done before", b"done applied",
                                b"done applied", marker=self._completed()),
                ]
                directory, journal = self._setup(
                    entries, {done_rel: b"done applied",
                              stuck_rel: b"stuck applied",
                              free_rel: b"free applied"},
                    state="RECOVERY_REQUIRED")
                if mode == "ok":
                    out = self._restore(directory, journal)
                else:
                    seen = {"n": 0}

                    def first_save(j, seen=seen):
                        seen["n"] += 1
                        return seen["n"] == 1
                    patcher, _calls = self._save_fault(first_save, mode)
                    with patcher:
                        out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(done_rel), b"done applied")
                self.assertEqual(self._bytes(stuck_rel), b"stuck applied")
                self.assertEqual(
                    self._bytes(free_rel),
                    b"free applied" if mode == "pre" else b"free before")
                disk = self._disk(directory)
                self.assertEqual(disk["state"], "RECOVERY_REQUIRED")
                by_path = {e["path"]: e for e in disk["entries"]}
                self.assertEqual(by_path[done_rel]["recovery"]["state"],
                                 "completed")
                self.assertEqual(by_path[stuck_rel]["recovery"]["state"],
                                 "failed")
                if mode != "pre":
                    self.assertEqual(by_path[free_rel]["recovery"]["state"],
                                     "completed")

    def test_completed_entry_retry_rules(self):
        cases = [
            ("still-before", b"before", b"before", "ROLLED_BACK"),
            ("owned-again", b"before", b"applied", "RECOVERY_REQUIRED"),
            ("disappeared", b"before", None, "RECOVERY_REQUIRED"),
            ("reappeared", None, b"applied", "RECOVERY_REQUIRED"),
            ("still-absent", None, None, "ROLLED_BACK"),
        ]
        for name, before, current, expected in cases:
            with self.subTest(name=name):
                rel = self._rel(name + ".tmdl")
                entry = self._entry(rel, before, b"applied", b"applied",
                                    marker=self._completed())
                directory, journal = self._setup(
                    [entry], {rel: current}, state="RECOVERY_REQUIRED")
                if current is None:
                    os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
                out = self._restore(directory, journal)
                self.assertEqual(out["result"], expected)
                self.assertEqual(self._bytes(rel), current)
                disk = self._disk(directory)
                self.assertEqual(disk["entries"][0]["recovery"]["state"],
                                 "completed")

    def test_completed_entry_protected_after_other_failure_and_terminal_fault(self):
        # Separate entry failure, then an intervening save matching an old
        # owned hash at the completed target.
        done_rel = self._rel("Done.tmdl")
        bad_rel = self._rel("Bad.tmdl", sub="elsewhere")
        entries = [self._entry(done_rel, b"done before", b"done applied",
                               b"done applied"),
                   self._entry(bad_rel, b"bad before", b"bad applied",
                               b"bad applied")]
        directory, journal = self._setup(
            entries, {done_rel: b"done applied", bad_rel: b"stranger"})
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(done_rel), b"done before")
        self._write_rel(done_rel, b"done applied")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(done_rel), b"done applied")

        # Pre-publication terminal-save failure, then the same intervening
        # save; retry preserves it.
        rel = self._rel("Term.tmdl", sub="third")
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        patcher, _calls = self._save_fault(
            lambda j: j["state"] == "ROLLED_BACK", "pre")
        with patcher:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self._write_rel(rel, b"applied")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")

    def test_operator_marker_removal_allows_retry(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied",
                            marker={"state": "in_progress", "stage": "restore"})
        directory, journal = self._setup(
            [entry], {rel: b"applied"}, state="RECOVERY_REQUIRED")
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        disk = self._disk(directory)
        del disk["entries"][0]["recovery"]
        with open(os.path.join(directory, "journal.json"), "w",
                  encoding="utf-8") as handle:
            json.dump(disk, handle)
        out = self._retry(directory)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")

    # -- terminal-state publication protocol -----------------------------
    def test_terminal_save_matrix(self):
        # ROLLED_BACK pre-publication: RECOVERY_REQUIRED, retry eligible.
        rel = self._rel("TermPre.tmdl")
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        patcher, _c = self._save_fault(lambda j: j["state"] == "ROLLED_BACK", "pre")
        with patcher:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertTrue(os.path.isdir(directory))
        self.assertNotEqual(self._disk(directory)["state"], "ROLLED_BACK")
        out = self._retry(directory)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")

        # ROLLED_BACK post-publication: adopted, cleanup permitted.
        rel = self._rel("TermPost.tmdl")
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        patcher, _c = self._save_fault(lambda j: j["state"] == "ROLLED_BACK", "post")
        with patcher:
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._disk(directory)["state"], "ROLLED_BACK")
        shutil.rmtree(directory)
        self.assertFalse(os.path.exists(directory))

        # RECOVERY_REQUIRED terminal, pre and post publication.
        for mode in ("pre", "post"):
            with self.subTest(mode=mode):
                rel = self._rel("TermRec-%s.tmdl" % mode)
                entry = self._entry(rel, b"before", b"applied", b"applied")
                directory, journal = self._setup([entry], {rel: b"stranger"})
                patcher, _c = self._save_fault(
                    lambda j: j["state"] == "RECOVERY_REQUIRED", mode)
                with patcher:
                    out = self._restore(directory, journal)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertTrue(os.path.isdir(directory))
                self.assertEqual(self._bytes(rel), b"stranger")
                out = self._retry(directory)
                self.assertEqual(out["result"], "RECOVERY_REQUIRED")
                self.assertEqual(self._bytes(rel), b"stranger")

    def test_terminal_save_unknown_then_retained_reconciliation(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied")
        directory, journal = self._setup([entry], {rel: b"applied"})
        armed = {}
        patcher, _c = self._save_fault(
            lambda j: j["state"] == "ROLLED_BACK", "post", armed=armed)
        with patcher, self._reload_blocker(armed):
            out = self._restore(directory, journal)
        # Authoritative state unestablishable in that invocation.
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertTrue(os.path.isdir(directory))
        self.assertEqual(self._disk(directory)["state"], "ROLLED_BACK")
        # Later invocation reading the retained journal reconciles it
        # without rerunning destructive restoration.
        out = self._retry(directory)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")
        shutil.rmtree(directory)
        self.assertFalse(os.path.exists(directory))

    def test_retained_terminal_journal_not_verifying(self):
        rel = self._rel()
        entry = self._entry(rel, b"before", b"applied", b"applied",
                            marker=self._completed())
        directory, journal = self._setup(
            [entry], {rel: b"applied"}, state="ROLLED_BACK")
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        self.assertEqual(self._disk(directory)["state"], "RECOVERY_REQUIRED")
        self.assertTrue(os.path.isdir(directory))

        # Artifacts present: also retained, nothing modified.
        rel2 = self._rel("Art.tmdl", sub="elsewhere")
        sibling = rel2 + ".pbz-restore-" + "a" * 32
        entry2 = self._entry(rel2, b"before", b"applied", b"applied",
                             marker=self._completed())
        directory, journal = self._setup(
            [entry2], {rel2: b"before", sibling: b"retained"},
            state="ROLLED_BACK")
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel2), b"before")
        self.assertEqual(self._bytes(sibling), b"retained")

    def test_transaction_caller_terminal_publication(self):
        from test_mirror_writers_root import _tiny
        for mode in ("pre", "post", "unknown"):
            with self.subTest(mode=mode):
                root = os.path.join(self.tmp.name, "ws-" + mode)
                os.makedirs(root)
                _tiny(root)
                ws = common.Workspace(root)
                ws.private = os.path.join(self.tmp.name, "private-" + mode)
                os.makedirs(ws.private)
                project = ws.project()
                mirror.pull(ws, project)
                path = os.path.join(project.mirror_model, "definition",
                                    "tables", "T.tmdl")
                before = common.read_checked(path, root=ws.mirror)
                armed = {}
                patcher, _c = self._save_fault(
                    lambda j: j["state"] == "ROLLED_BACK",
                    "pre" if mode == "pre" else "post", armed=armed)

                def edit():
                    common.commit_bytes(
                        [("write_bytes", path, b"table T\n\tmeasure M = 2\n")],
                        root=ws.mirror)
                    raise RuntimeError("inert")
                ctx = [patcher]
                if mode == "unknown":
                    ctx.append(self._reload_blocker(armed))
                for c in ctx:
                    c.__enter__()
                try:
                    if mode == "post":
                        with self.assertRaises(RuntimeError):
                            mirror_txn.transaction(ws.mirror, edit, ws=ws,
                                                   project=project)
                    else:
                        with self.assertRaises(common.PbzError) as caught:
                            mirror_txn.transaction(ws.mirror, edit, ws=ws,
                                                   project=project)
                        self.assertEqual(caught.exception.code,
                                         "RECOVERY_REQUIRED")
                finally:
                    for c in reversed(ctx):
                        c.__exit__(None, None, None)
                self.assertEqual(common.read_checked(path, root=ws.mirror),
                                 before)
                parent = mirror._transaction_dir(ws, project)
                edits = [n for n in os.listdir(parent)
                         if n.startswith("edit-")]
                if mode == "post":
                    self.assertEqual(edits, [])
                else:
                    self.assertEqual(len(edits), 1)
                    if mode == "unknown":
                        directory = os.path.join(parent, edits[0])
                        with open(os.path.join(directory, "journal.json"),
                                  encoding="utf-8") as handle:
                            disk = json.load(handle)
                        self.assertEqual(disk["state"], "ROLLED_BACK")
                        out = mirror_txn.restore(ws, project, directory, disk)
                        self.assertEqual(out["result"], "ROLLED_BACK")
                        shutil.rmtree(directory)


    def test_additional_marker_and_verification_controls(self):
        # Initialization save failure, then reload and retry succeeds.
        rel = self._rel("InitRetry.tmdl")
        entry = self._entry(rel, b"before", None, None)
        directory, journal = self._setup([entry], {rel: None})
        os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
        patcher, _c = self._save_fault(lambda j: True, "pre")
        with patcher:
            self.assertEqual(self._restore(directory, journal)["result"],
                             "RECOVERY_REQUIRED")
        self.assertIsNone(self._bytes(rel))
        out = self._retry(directory)
        self.assertEqual(out["result"], "ROLLED_BACK")
        self.assertEqual(self._bytes(rel), b"before")

        # Malformed marker is unresolved evidence, never overwritten.
        rel = self._rel("Malformed.tmdl", sub="elsewhere")
        entry = self._entry(rel, b"before", b"applied", b"applied",
                            marker={"state": "bogus", "stage": "x"})
        directory, journal = self._setup(
            [entry], {rel: b"applied"}, state="RECOVERY_REQUIRED")
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"applied")
        self.assertEqual(self._disk(directory)["entries"][0]["recovery"],
                         {"state": "bogus", "stage": "x"})

        # Verification failure with correct target bytes still obligates.
        rel = self._rel("VerifyCorrect.tmdl", sub="third")
        entry = self._entry(rel, b"before", None, None)
        directory, journal = self._setup([entry], {rel: None})
        os.makedirs(os.path.dirname(self._path(rel)), exist_ok=True)
        target = self._path(rel)
        real_raw = mirror_txn._raw
        counts = {}

        def raw(path, root):
            counts[path] = counts.get(path, 0) + 1
            if path == target and counts[path] == 2:
                return b"wrong"
            return real_raw(path, root)
        with patch.object(mirror_txn, "_raw", raw):
            out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        out = self._retry(directory)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")

        # Completed entry with a retained artifact fails verification.
        rel = self._rel("DoneArt.tmdl", sub="fourth")
        sibling = rel + ".pbz-restore-" + "a" * 32
        entry = self._entry(rel, b"before", b"applied", b"applied",
                            marker=self._completed())
        directory, journal = self._setup(
            [entry], {rel: b"before", sibling: b"retained"},
            state="RECOVERY_REQUIRED")
        out = self._restore(directory, journal)
        self.assertEqual(out["result"], "RECOVERY_REQUIRED")
        self.assertEqual(self._bytes(rel), b"before")
        self.assertEqual(self._bytes(sibling), b"retained")
        self.assertEqual(
            self._disk(directory)["entries"][0]["recovery"]["state"],
            "completed")


class JournalEntryShapeTests(unittest.TestCase):
    def test_malformed_entries_are_invalid_and_recovery_leaves_bytes_unchanged(self):
        for case in ("missing-before", "missing-data", "data-before-mismatch",
                     "missing-backup", "applied-wrong-type"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as root:
                ws = common.Workspace(os.path.join(root, "ws"))
                ws.private = os.path.join(root, "private")
                project = common.Project(ws, "Mini")
                os.makedirs(ws.mirror)
                rel = "Mini.SemanticModel/definition/tables/Sales.tmdl"
                before, after = b"table Sales\n", b"table Sales\n\tmeasure M = 1\n"
                if case == "missing-backup":
                    target = os.path.join(ws.root, rel)
                    common.replace_bytes(target, before, root=ws.root)
                    directory, journal = mirror._begin_transaction(
                        ws, project, "tx1", [("workspace", rel, common.sha(after))])
                    del journal["entries"][0]["backup"]
                else:
                    target = os.path.join(ws.mirror, rel)
                    directory = os.path.join(mirror._transaction_dir(ws, project), "tx1")
                    os.makedirs(directory)
                    entry = {"scope": "mirror", "path": rel, "before": common.sha(before),
                             "after": common.sha(after), "data": base64.b64encode(before).decode("ascii")}
                    if case == "missing-before":
                        del entry["before"]
                    elif case == "missing-data":
                        del entry["data"]
                    elif case == "data-before-mismatch":
                        entry["data"] = None
                    else:
                        entry["applied"] = 42
                    journal = {"version": 1, "kind": "mirror_edit", "state": "APPLYING",
                               "entries": [entry]}
                common.replace_bytes(target, after, root=ws.root)
                with open(os.path.join(directory, "journal.json"), "w", encoding="utf-8") as handle:
                    json.dump(journal, handle)
                # Public recovery keeps this coordination file even on refusal.
                with open(os.path.join(os.path.dirname(directory), ".commit-lock.recover"), "wb") as handle:
                    handle.write(b"\0")
                trees = (ws.root, ws.mirror, ws.private)
                before_trees = [file_map(tree) for tree in trees]
                pending = mirror.pending_recovery(ws, project)
                with patch.object(mirror.desktop, "find_instance", return_value=None):
                    outcome = mirror.recover(ws, project, "tx1")
                self.assertEqual(
                    (pending, outcome, [file_map(tree) for tree in trees]),
                    ([{"id": "tx1", "state": "INVALID"}],
                     {"verb": "recover", "result": "RECOVERY_REQUIRED",
                      "transactions": [{"id": "tx1", "result": "RECOVERY_REQUIRED"}]},
                     before_trees),
                )



class RenameHookWitnessTests(unittest.TestCase):
    """T10-9: hook must rename an existing target exactly once."""

    def test_existing_target_renamed_once(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = os.path.join(tmp.name, "src.bin")
        dst = os.path.join(tmp.name, "dst.bin")
        with open(src, "wb") as handle:
            handle.write(b"original bytes")
        calls = []

        def counting_rename(a, b):
            calls.append((a, b))
            return os.rename(a, b)

        hook = _rename_with_recreate_hook(counting_rename, src, b"recreated")
        error = None
        try:
            hook(src, dst)
        except BaseException as exc:  # reported as assertion below
            error = exc
        self.assertIsNone(error, f"hook raised {error!r} after {len(calls)} rename calls")
        self.assertEqual(calls, [(src, dst)])
        with open(dst, "rb") as handle:
            self.assertEqual(handle.read(), b"original bytes")



class DesktopIsolationWitnessTests(unittest.TestCase):
    """T10-10: MirrorEditJournalTests recovery must not consult Desktop."""

    def _sentinel(self):
        calls = []

        def sentinel(*args, **kwargs):
            calls.append((args, kwargs))
            return {"unsaved": True}

        return sentinel, calls

    def test_in_process_recovery_isolated(self):
        sentinel, calls = self._sentinel()
        case = MirrorEditJournalTests("setUp")
        with patch.object(mirror.desktop, "find_instance", sentinel):
            try:
                case.setUp()
                case._killed_child(write=True)
                out = mirror.recover(case.ws, case.project)
                self.assertEqual(
                    (out.get("result"), len(calls)), ("RECOVERED", 0),
                    f"result={out.get('result')!r} discovery_calls={len(calls)}")
                self.assertEqual(common.read_checked(case.path, root=case.ws.mirror), case.before)
                self.assertFalse(mirror.pending_recovery(case.ws, case.project))
            finally:
                case.doCleanups()
            self.assertIs(mirror.desktop.find_instance, sentinel)

    def test_child_code_recovery_isolated(self):
        import contextlib
        import io

        sentinel, calls = self._sentinel()
        case = MirrorEditJournalTests("setUp")
        try:
            case.setUp()
            case._killed_child(write=True)
            self.assertIs(sys.modules["pbz.mirror"].desktop, mirror.desktop)
            argv = sys.argv
            buf = io.StringIO()
            try:
                sys.argv = ["recover-child", case.ws.root, case.ws.private]
                with patch.object(mirror.desktop, "find_instance", sentinel):
                    with contextlib.redirect_stdout(buf):
                        exec(_RECOVER_CHILD_CODE, {"__name__": "__main__"})
            finally:
                sys.argv = argv
            result = json.loads(buf.getvalue())["result"]
            self.assertEqual(
                (result, len(calls)), ("RECOVERED", 0),
                f"result={result!r} discovery_calls={len(calls)}")
            self.assertEqual(common.read_checked(case.path, root=case.ws.mirror), case.before)
        finally:
            case.doCleanups()


# PKG-T4-01 RED WITNESS T10-4
class T104WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_recover_mixed_transactions_then_retry",
             ('mirror.recover(self.ws, self.project)', 'pending_recovery(', 'transactions', 'ROLLED_BACK', 'RECOVERY_REQUIRED', 'RECOVERED', 'read(')),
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

# PKG-T4-01 RED WITNESS T10-7
class T107WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_recover_again_preserves_quarantined_versions",
             ('mirror.recover(', 'RECOVERY_REQUIRED', 'quarantine', 'read(', 'assertEqual(')),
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

# PKG-T4-01 RED WITNESS T10-11
class T1011WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_pending_recovery_blocks_every_pull",
             ("mirror.pull(", "APPLYING", "PREPARING", "PREPARED", "INVALID", "UNREADABLE",
              "ROLLED_BACK", "subTest(", "force", "rebase",
              "file_map(self.ws.root)", "file_map(self.ws.mirror)")),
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
                if body.count("RECOVERY_REQUIRED") < 2:
                    missing.append(f"{method} must cover RECOVERY_REQUIRED as a pending state")
        self.assertFalse(missing, "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
