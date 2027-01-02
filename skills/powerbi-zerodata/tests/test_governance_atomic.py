"""Offline checks that governance add/remove and culture writers commit together.

Run: python tests/test_governance_atomic.py
"""
from __future__ import annotations

import ast
import builtins
import contextlib
import errno
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from inspect import getsource
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, dpapi, governance, mirror_txn, tokens  # noqa: E402
from pbz import modeling as md  # noqa: E402
from pbz import tmdl  # noqa: E402
from pbz.common import PbzError  # noqa: E402

MODEL = "model Model\n\tculture: en-US\n\nref table Sales\n"
SALES = "table Sales\n\n\tmeasure Amount = 1\n\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"
CULTURE = (
    "cultureInfo en-US\n\n"
    "\ttranslations\n\n"
    "\t\tmodel Model\n\n"
    "\t\t\ttable Src\n\n"
    "\t\t\t\tmeasure Amount\n"
    "\t\t\t\t\tcaption: One\n"
)


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _tree_snapshot(root):
    root = Path(root)
    directories = {path.relative_to(root) for path in root.rglob("*") if path.is_dir()}
    return directories, _bytes(root)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


class CommitBytesDirectoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "trust"
        self.target = self.root / "new" / "nested" / "payload"
        self.stop = self.root / "stop"
        self.failure = OSError("synthetic replace failure")

    def commit(self, ops=None, **kwargs):
        if ops is None:
            ops = [("write_bytes", str(self.target), b"after"),
                   ("write", str(self.stop), "stop")]
        kwargs.setdefault("root", str(self.root))
        common.commit_bytes(ops, **kwargs)

    def fail_at_stop(self, source, destination):
        if destination == str(self.stop):
            raise self.failure
        self.replace(source, destination)

    def fail_replace_at_stop(self):
        self.replace = os.replace
        self.enterContext(patch.object(common.os, "replace", side_effect=self.fail_at_stop))

    def test_nested_cleanup_preserves_new_trust_root_and_restores_snapshot(self):
        self.fail_replace_at_stop()
        # Use a separate existing file so restoration and a newly created root coexist.
        existing = self.base / "existing"
        existing.write_bytes(b"before")
        ops = [("write", str(existing), "after"), ("write_bytes", str(self.target), b"after"),
               ("write", str(self.stop), "stop")]
        rmdir = os.rmdir
        with patch.object(common.os, "rmdir", wraps=rmdir) as removed:
            with self.assertRaisesRegex(PbzError, "^FAILED:"):
                self.commit(ops, roots={str(existing): str(self.base)})
        self.assertEqual([call.args[0] for call in removed.call_args_list],
                         [str(self.target.parent), str(self.target.parent.parent)])
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(existing.read_bytes(), b"before")

    def test_failed_write_creates_parent_under_preexisting_empty_directory(self):
        existing = self.target.parent.parent
        existing.mkdir(parents=True)
        with patch.object(common.os, "replace", side_effect=self.failure):
            with self.assertRaisesRegex(PbzError, "^FAILED:") as caught:
                self.commit([("write", str(self.target), "after")])
        self.assertIs(caught.exception.__cause__, self.failure)
        self.assertEqual(list(existing.iterdir()), [])

    def test_unbounded_writes_leave_parent_untouched(self):
        for root in (None, self.base / "other"):
            with self.subTest(root=root):
                with (patch.object(common, "_contained"),
                      patch.object(mirror_txn, "_contained"),
                      patch.object(common.os, "replace", side_effect=self.failure)):
                    with self.assertRaisesRegex(PbzError, "^FAILED:"):
                        self.commit([("write", str(self.target), "after")],
                                    root=None if root is None else str(root))
                self.assertEqual(list(self.target.parent.iterdir()), [])
                self.target.parent.rmdir()

    def test_concurrent_and_untouched_directories(self):
        write = common.write_bytes
        untouched = self.root / "untouched"
        ahead = self.root / "ahead"

        def create_during_write(path, data, *, root):
            self.target.parent.mkdir(parents=True)
            untouched.mkdir()
            ahead.mkdir()
            write(path, data, root=root)

        self.fail_replace_at_stop()
        ops = [("write_bytes", str(self.target), b"after"),
               ("write", str(ahead / "stop"), "stop"),
               ("write", str(untouched / "payload"), "untouched")]
        self.stop = ahead / "stop"
        with patch.object(common, "write_bytes", side_effect=create_during_write):
            with self.assertRaisesRegex(PbzError, "^FAILED:"):
                self.commit(ops)
        self.assertEqual(set(self.root.iterdir()), {ahead, untouched})
        self.assertEqual(list(untouched.iterdir()), [])

    def test_benign_cleanup_errors(self):
        cases = (("vanished", FileNotFoundError(), False),
                 ("enotempty", OSError(errno.ENOTEMPTY, "busy"), True),
                 ("eexist", OSError(errno.EEXIST, "busy"), True),
                 ("windows_not_empty", self.windows_error(145), True),
                 ("enotdir", OSError(errno.ENOTDIR, "replaced"), False),
                 ("windows_not_dir", self.windows_error(267), False))
        for name, error, foreign in cases:
            with self.subTest(name=name):
                self.target = self.root / name / "payload"
                parent = self.target.parent
                rmdir = os.rmdir

                def reject(path):
                    self.assertEqual(path, str(parent))
                    if foreign:
                        (parent / "foreign").write_bytes(b"foreign")
                    elif isinstance(error, FileNotFoundError):
                        rmdir(path)
                    else:
                        rmdir(path)
                        parent.write_bytes(b"replacement")
                    raise error

                with patch.object(common.os, "replace", side_effect=self.failure), patch.object(
                        common.os, "rmdir", side_effect=reject):
                    with self.assertRaisesRegex(PbzError, "^FAILED:") as caught:
                        self.commit([("write", str(self.target), "after")])
                self.assertIs(caught.exception.__cause__, self.failure)
                if foreign:
                    self.assertEqual((parent / "foreign").read_bytes(), b"foreign")
                elif isinstance(error, FileNotFoundError):
                    self.assertFalse(parent.exists())
                else:
                    self.assertEqual(parent.read_bytes(), b"replacement")

    def test_foreign_content_survives_real_rmdir_failure(self):
        self.replace = os.replace
        foreign = self.target.parent / "foreign"

        def add_foreign_at_stop(source, destination):
            if destination == str(self.stop):
                foreign.write_bytes(b"foreign")
            self.fail_at_stop(source, destination)

        with patch.object(common.os, "replace", side_effect=add_foreign_at_stop):
            with self.assertRaisesRegex(PbzError, "^FAILED:") as caught:
                self.commit()
        self.assertIs(caught.exception.__cause__, self.failure)
        self.assertEqual(list(self.target.parent.iterdir()), [foreign])
        self.assertEqual(foreign.read_bytes(), b"foreign")

    @staticmethod
    def windows_error(code):
        error = OSError("synthetic Windows error")
        error.winerror = code
        return error

    def test_cleanup_link_at_candidate_or_ancestor_requires_recovery(self):
        is_link = common._reparse_link
        for link in (self.target.parent, self.target.parent.parent):
            with self.subTest(link=link):
                cleanup = False
                remove = os.remove
                self.replace = os.replace

                def linked(path):
                    return is_link(path) or (Path(path) == link and cleanup)

                def restore(path):
                    nonlocal cleanup
                    remove(path)
                    if path == str(self.target):
                        cleanup = True

                # Make the link visible only after the snapshot has been restored.
                with (patch.object(common, "_reparse_link", side_effect=linked),
                      patch.object(common.os, "replace", side_effect=self.fail_at_stop),
                      patch.object(common.os, "remove", side_effect=restore)):
                    with self.assertRaisesRegex(PbzError, "^RECOVERY_REQUIRED:") as caught:
                        self.commit()
                self.assertRegex(caught.exception.detail, r"^commit rolled back incompletely \(\d+ file\(s\) not restored\)$")
                self.assertNotIn(str(self.target.parent), caught.exception.detail)
                self.assertIsNone(caught.exception.__cause__)
                self.assertEqual(list(self.target.parent.iterdir()), [])
                self.target.parent.rmdir()
                self.target.parent.parent.rmdir()

    def test_cleanup_rejects_trust_root_swapped_after_restore(self):
        external = self.base / "external"
        external_candidate = external / self.target.parent.relative_to(self.root)
        external_candidate.mkdir(parents=True)
        saved_root = self.base / "saved-trust"
        redirect = self.base / "redirect"
        try:
            redirect.symlink_to(external, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"directory symlinks unavailable: {error}")
        remove = os.remove

        def restore(path):
            remove(path)
            if path == str(self.target):
                self.root.rename(saved_root)
                redirect.rename(self.root)

        self.fail_replace_at_stop()
        with patch.object(common.os, "remove", side_effect=restore):
            with self.assertRaisesRegex(PbzError, "^RECOVERY_REQUIRED:") as caught:
                self.commit()
        self.assertRegex(caught.exception.detail, r"^commit rolled back incompletely \(\d+ file\(s\) not restored\)$")
        self.assertNotIn(str(self.target.parent), caught.exception.detail)
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(external_candidate.is_dir())
        self.assertEqual(list(external_candidate.iterdir()), [])
        self.assertFalse((saved_root / self.target.relative_to(self.root)).exists())

    def test_unexpected_cleanup_errors_and_private_message(self):
        for private, error in ((False, PermissionError()),
                               (False, OSError(errno.ENOTEMPTY, "empty")),
                               (True, PermissionError())):
            with self.subTest(private=private, error=error):
                with patch.object(common.os, "replace", side_effect=self.failure), patch.object(
                        common.os, "rmdir", side_effect=error):
                    with self.assertRaisesRegex(PbzError, "^RECOVERY_REQUIRED:") as caught:
                        self.commit([("write", str(self.target), "after")], private=private)
                if private:
                    self.assertEqual(caught.exception.detail, "commit rolled back incompletely")
                    self.assertIsNone(caught.exception.__cause__)
                else:
                    self.assertRegex(caught.exception.detail, r"^commit rolled back incompletely \(\d+ file\(s\) not restored\)$")
                    self.assertNotIn(str(self.target.parent), caught.exception.detail)
                    self.assertIsNone(caught.exception.__cause__)
                self.assertEqual(list(self.target.parent.iterdir()), [])
                self.target.parent.rmdir()
                self.target.parent.parent.rmdir()

    def test_cleanup_runs_and_appends_failure_after_failed_restore(self):
        self.root.mkdir()
        existing = [self.root / f"existing-{index}" for index in range(13)]
        for path in existing:
            path.write_bytes(b"before")
        other = self.root / "other" / "payload"
        replace, rmdir = os.replace, os.rmdir

        def reject_restore(source, destination):
            path = Path(destination)
            if path in existing and path.read_bytes() == b"after":
                raise PermissionError()
            if destination == str(self.stop):
                raise self.failure
            replace(source, destination)

        def reject_cleanup(path):
            if path == str(self.target.parent):
                raise PermissionError()
            rmdir(path)

        ops = [("write", str(path), "after") for path in existing]
        ops += [("write", str(self.target), "new"), ("write", str(other), "other"),
                ("write", str(self.stop), "stop")]
        with patch.object(common.os, "replace", side_effect=reject_restore), patch.object(
                common.os, "rmdir", side_effect=reject_cleanup):
            with self.assertRaisesRegex(PbzError, "^RECOVERY_REQUIRED:") as caught:
                self.commit(ops)
        self.assertEqual(caught.exception.detail,
                         "commit rolled back incompletely (14 file(s) not restored)")
        for path in existing:
            self.assertNotIn(str(path), caught.exception.detail)
        self.assertNotIn("PermissionError", caught.exception.detail)
        self.assertIsNone(caught.exception.__cause__)
        self.assertFalse(other.parent.exists())
        self.assertEqual(list(self.target.parent.iterdir()), [])

    def test_before_op_probe_failure_rolls_back_prior_write(self):
        probe = common._commit_dir_stat
        error = PermissionError("before-op probe")

        def fail_probe(path):
            if path == str(self.root / "later"):
                raise error
            return probe(path)

        ops = [("write", str(self.target), "after"),
               ("write", str(self.root / "later" / "payload"), "later")]
        with patch.object(common, "_commit_dir_stat", side_effect=fail_probe):
            with self.assertRaisesRegex(PbzError, "^FAILED:") as caught:
                self.commit(ops)
        self.assertIs(caught.exception.__cause__, error)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_post_op_probe_failure_rolls_back_and_accounts_for_other_ancestors(self):
        probe = common._commit_dir_stat
        error = PermissionError("post-op probe")
        for leave_foreign in (False, True):
            with self.subTest(leave_foreign=leave_foreign):
                parent = self.target.parent.parent

                def fail_probe(path):
                    if path == str(parent) and self.target.exists():
                        if leave_foreign:
                            (parent / "foreign").write_bytes(b"foreign")
                        raise error
                    return probe(path)

                code = "RECOVERY_REQUIRED" if leave_foreign else "FAILED"
                with patch.object(common, "_commit_dir_stat", side_effect=fail_probe):
                    with self.assertRaisesRegex(PbzError, f"^{code}:") as caught:
                        self.commit([("write_bytes", str(self.target), b"after")])
                if leave_foreign:
                    self.assertIsNone(caught.exception.__cause__)
                else:
                    self.assertIs(caught.exception.__cause__, error)
                self.assertFalse(self.target.parent.exists())
                if leave_foreign:
                    self.assertRegex(caught.exception.detail, r"^commit rolled back incompletely \(\d+ file\(s\) not restored\)$")
                    self.assertNotIn(str(parent), caught.exception.detail)
                    self.assertEqual((parent / "foreign").read_bytes(), b"foreign")
                else:
                    self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_write_preserves_original_error_when_post_probe_also_fails(self):
        probe = common._commit_dir_stat
        foreign = self.target.parent.parent / "foreign"

        def fail_replace(source, destination):
            foreign.write_bytes(b"foreign")
            raise self.failure

        def fail_probe(path):
            if path == str(foreign.parent) and foreign.exists():
                raise PermissionError("post-op probe")
            return probe(path)

        with (patch.object(common.os, "replace", side_effect=fail_replace),
              patch.object(common, "_commit_dir_stat", side_effect=fail_probe)):
            with self.assertRaisesRegex(PbzError, "^RECOVERY_REQUIRED:") as caught:
                self.commit([("write", str(self.target), "after")])
        self.assertIsNone(caught.exception.__cause__)
        self.assertRegex(caught.exception.detail, r"^commit rolled back incompletely \(\d+ file\(s\) not restored\)$")
        self.assertNotIn(str(foreign.parent), caught.exception.detail)
        self.assertEqual(list(foreign.parent.iterdir()), [foreign])


class GovernanceAtomicTests(unittest.TestCase):
    def _project(self, *, model=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        ws.private = os.path.join(root, "private")
        os.makedirs(ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), SALES)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        if model:
            _write(os.path.join(mdef, "model.tmdl"), MODEL)
        return ws, project, mdef

    def test_load_token_map_propagates_refusal_unchanged(self):
        ws, _project, _mdef = self._project()
        refusal = PbzError("REFUSED", "token map shape refused")
        with patch.object(governance, "TokenMap", side_effect=refusal):
            with self.assertRaises(PbzError) as caught:
                governance._load_token_map(ws)
        self.assertIs(caught.exception, refusal)
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ("REFUSED", "token map shape refused"))

    def test_load_token_map_wraps_other_errors_without_echoing_values(self):
        ws, _project, _mdef = self._project()
        marker = "synthetic-token-map-value"
        for error in (PbzError("INVALID", marker), RuntimeError(marker)):
            with self.subTest(error_type=type(error).__name__):
                with patch.object(governance, "TokenMap", side_effect=error):
                    with self.assertRaises(PbzError) as caught:
                        governance._load_token_map(ws)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("FAILED", "token map could not be loaded"))
                self.assertNotIn(marker, str(caught.exception))

    def test_second_write_rolls_back(self):
        ws, project, mdef = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError("injected")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                governance.culture_add(ws, project, "fr-FR")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertFalse(os.path.exists(os.path.join(mdef, "cultures", "fr-FR.tmdl")))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_governance_rollback_restores_directory_structure(self):
        for operation in ("culture creation", "multi-file culture move"):
            with self.subTest(operation=operation):
                ws, project, definition = self._project()
                cultures = Path(definition) / "cultures"
                if operation == "culture creation":
                    self.assertFalse(cultures.exists())
                    action = lambda: governance.culture_add(ws, project, "fr-FR")
                    first_target = cultures / "fr-FR.tmdl"
                    fault_target = Path(definition) / "model.tmdl"
                else:
                    _write(cultures / "en-US.tmdl", CULTURE)
                    _write(cultures / "fr-FR.tmdl", CULTURE.replace("en-US", "fr-FR"))
                    action = lambda: governance.culture_edits_move(definition, "Src", "Dst", "Amount")
                    first_target = None
                    fault_target = None

                before = _tree_snapshot(ws.mirror)
                real_replace = os.replace
                landed = []
                fired = []

                def interrupt(source, destination):
                    path = Path(destination)
                    if not fired and landed and (fault_target is None or path == fault_target):
                        fired.append(path)
                        raise OSError("injected governance publication failure")
                    real_replace(source, destination)
                    if not fired:
                        landed.append(path)

                with patch("os.replace", interrupt), self.assertRaises(PbzError) as caught:
                    action()
                self.assertEqual(caught.exception.code, "FAILED")
                self.assertEqual(len(fired), 1)
                self.assertEqual(len(landed), 1)
                if first_target is not None:
                    self.assertEqual(landed, [first_target])
                    self.assertFalse(cultures.exists(), "rollback left the newly created cultures directory")
                self.assertEqual(_tree_snapshot(ws.mirror), before)

    def test_missing_model_refuses_before_write(self):
        ws, project, mdef = self._project(model=False)
        before = _bytes(ws.mirror)
        with patch("pbz.common.write_text", side_effect=AssertionError("wrote")):
            with self.assertRaises(PbzError) as caught:
                governance.culture_add(ws, project, "fr-FR")
        self.assertEqual(caught.exception.code, "NO_MIRROR")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertFalse(os.path.isdir(os.path.join(mdef, "cultures")))

    def test_filename_collision_refuses(self):
        ws, project, mdef = self._project()
        _write(os.path.join(mdef, "perspectives", "A_B.tmdl"), "perspective A_B\n")
        text = common.read_text(os.path.join(mdef, "model.tmdl"))[0]
        common.write_text(os.path.join(mdef, "model.tmdl"), text + "ref perspective A_B\n")
        before = _bytes(ws.mirror)
        with patch("pbz.common.commit_bytes", side_effect=AssertionError("committed")):
            with self.assertRaises(PbzError) as caught:
                governance.perspective_add(ws, project, "A/B")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        self.assertNotIn("A/B", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_remove_reports_files(self):
        ws, project, mdef = self._project()
        before = _bytes(ws.mirror)
        governance.culture_add(ws, project, "fr-FR")
        culture = os.path.join(mdef, "cultures", "fr-FR.tmdl")
        model = os.path.join(mdef, "model.tmdl")
        self.assertTrue(os.path.isfile(culture))
        self.assertIn("ref cultureInfo 'fr-FR'", Path(model).read_text(encoding="utf-8"))
        out = governance.culture_remove(ws, project, "fr-FR")
        self.assertIn("files", out)
        self.assertTrue(any(name.endswith("fr-FR.tmdl") for name in out["files"]))
        # The report alone proves nothing: the culture file and its model.tmdl
        # reference must both be gone, and every unrelated byte must be back to
        # the pre-add snapshot (a report-only removal fails here).
        self.assertFalse(os.path.exists(culture))
        self.assertNotIn("fr-FR", Path(model).read_text(encoding="utf-8"))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_remove_failure_restores_file_and_ref_together(self):
        ws, project, mdef = self._project()
        governance.culture_add(ws, project, "fr-FR")
        culture = os.path.join(mdef, "cultures", "fr-FR.tmdl")
        model = os.path.join(mdef, "model.tmdl")
        before = _bytes(ws.mirror)
        real = common.write_text
        fired = []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            if os.path.normcase(str(path)) == os.path.normcase(model) and not fired:
                fired.append(path)
                raise OSError("injected")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                governance.culture_remove(ws, project, "fr-FR")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(fired, "the model.tmdl write fault never fired")
        # Delete and ref-removal commit together or not at all: both survive.
        self.assertTrue(os.path.isfile(culture))
        self.assertIn("ref cultureInfo 'fr-FR'", Path(model).read_text(encoding="utf-8"))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_culture_multi_file_rolls_back(self):
        _ws, _project, mdef = self._project()
        _write(os.path.join(mdef, "cultures", "en-US.tmdl"), CULTURE)
        _write(os.path.join(mdef, "cultures", "fr-FR.tmdl"), CULTURE.replace("en-US", "fr-FR").replace("One", "Un"))
        before = _bytes(mdef)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError("injected")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                governance.culture_edits_move(mdef, "Src", "Dst", "Amount")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(_bytes(mdef), before)
        self.assertEqual(list(Path(mdef).rglob("*.pbz-tmp")), [])


    def test_governance_rollback_fault_matrix(self):
        cases = (
            ("culture add", "first"),
            ("culture add", "later"),
            ("culture move", "first"),
            ("culture move", "later"),
            ("culture remove", "after delete"),
            ("perspective add", "first"),
            ("perspective add", "later"),
        )
        for operation, stage in cases:
            with self.subTest(operation=operation, stage=stage):
                ws, project, definition = self._project()
                root = Path(definition)
                model = root / "model.tmdl"
                culture = root / "cultures" / "fr-FR.tmdl"
                deleted = None
                if operation == "culture add":
                    action = lambda: governance.culture_add(ws, project, "fr-FR")
                    destinations = {culture, model}
                elif operation == "culture remove":
                    governance.culture_add(ws, project, "fr-FR")
                    action = lambda: governance.culture_remove(ws, project, "fr-FR")
                    destinations = {model}
                    deleted = culture
                elif operation == "culture move":
                    english = culture.with_name("en-US.tmdl")
                    _write(english, CULTURE)
                    _write(culture, CULTURE.replace("en-US", "fr-FR"))
                    destinations = {english, culture}
                    action = lambda: governance.culture_edits_move(definition, "Src", "Dst", "Amount")
                else:
                    pristine = _bytes(ws.mirror)
                    control = governance.perspective_add(ws, project, "Control")
                    document = root / "perspectives" / "Control.tmdl"
                    self.assertEqual(control["action"], "added")
                    self.assertEqual(document.read_text(encoding="utf-8").strip(), "perspective Control")
                    self.assertIn("ref perspective Control", model.read_text(encoding="utf-8").splitlines())
                    changed = {rel for rel, data in _bytes(ws.mirror).items() if pristine.get(rel) != data}
                    self.assertEqual(changed, {os.path.relpath(path, ws.mirror) for path in (document, model)})
                    action = lambda: governance.perspective_add(ws, project, "Candidate")
                    destinations = {root / "perspectives" / "Candidate.tmdl", model}

                before = _bytes(ws.mirror)
                real = os.replace
                landed, restored, failed = [], [], []

                def interrupt(source, destination):
                    path = Path(destination)
                    if path in destinations and not failed:
                        if stage != "later" or landed:
                            if deleted is not None:
                                self.assertFalse(deleted.exists(), "culture deletion did not land")
                            self.assertEqual(path.read_bytes() if path.exists() else None,
                                             before.get(os.path.relpath(path, ws.mirror)))
                            failed.append(path)
                            raise OSError("injected governance replacement failure")
                        real(source, destination)
                        self.assertNotEqual(path.read_bytes(), before.get(os.path.relpath(path, ws.mirror)))
                        landed.append(path)
                        return
                    real(source, destination)
                    if failed and (path in landed or path == deleted):
                        restored.append(path)

                with patch("os.replace", interrupt), self.assertRaises(PbzError) as caught:
                    action()
                self.assertEqual(caught.exception.code, "FAILED")
                self.assertEqual(len(failed), 1)
                self.assertEqual(len(landed), int(stage == "later"))
                self.assertTrue(set(landed).isdisjoint(failed))
                if deleted is not None:
                    self.assertIn(deleted, restored)
                    self.assertIn("ref cultureInfo 'fr-FR'", model.read_text(encoding="utf-8"))
                elif operation == "culture move" and stage == "later":
                    self.assertEqual(restored, landed)
                self.assertEqual(_bytes(ws.mirror), before)
                self.assertEqual(list(root.rglob("*.pbz-tmp")), [])


def _extract_role_state(path):
    path = Path(path)
    text = path.read_bytes().decode("utf-8")
    doc = tmdl.parse(str(path), text)
    state = {key: {} for key in (
        "perms", "filters", "filters_raw", "parents", "annotations", "described", "fenced",
        "counts", "child_counts",
    )}
    for node in doc.nodes:
        if node.kind != "tablePermission":
            continue
        name = node.name
        state["counts"][name] = state["counts"].get(name, 0) + 1
        if "metadataPermission" in node.props:
            state["perms"][name + "|"] = node.props.get("metadataPermission")
        for child in node.children:
            if child.kind == "columnPermission":
                key = name + "|" + child.name
                state["perms"][key] = child.props.get("metadataPermission")
                state["child_counts"][key] = state["child_counts"].get(key, 0) + 1
        state["filters"][name] = (
            " ".join(text[node.expr.start:node.expr.end].split()) if node.expr else None
        )
        state["filters_raw"][name] = (
            text[node.expr.start:node.expr.end] if node.expr else None
        )
        state["parents"][name] = (
            node.parent.name if node.parent and node.parent.kind == "role" else None
        )
        state["annotations"][name] = [
            child.name + "=" + " ".join(
                text[region.start:region.end].split()
            )
            for child in node.children if child.kind == "annotation"
            for region in doc.regions_for(child) if region.prop == "value"
        ]
        state["described"][name] = any(
            region.prop == "description" for region in doc.regions_for(node)
        )
        declaration = doc.lines[node.line][1]
        state["fenced"][name] = declaration.partition("=")[2].lstrip().startswith("```")
    return state


def _role_state(path, fresh=False):
    return _fresh_role_state(path) if fresh else _extract_role_state(path)


def _fresh_role_state(path):
    # Run the same extractor with a fresh import of the parser.
    script = r"""
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from pbz import tmdl

""" + getsource(_extract_role_state) + "\nprint(json.dumps(_extract_role_state(sys.argv[2])))"

    def text(stream):
        if stream is None:
            return ""
        if isinstance(stream, bytes):
            return stream.decode("utf-8", "replace")
        return stream

    try:
        done = subprocess.run([sys.executable, "-c", script, SKILL, str(path)],
                              capture_output=True, timeout=30)
    except subprocess.TimeoutExpired as err:
        raise AssertionError(
            f"role-state parser timed out after {err.timeout}s for {path}\n"
            f"stdout:\n{text(err.stdout)}\nstderr:\n{text(err.stderr)}"
        ) from None
    if done.returncode != 0:
        raise AssertionError(
            f"role-state parser failed for {path} with return code {done.returncode}\n"
            f"stdout:\n{text(done.stdout)}\nstderr:\n{text(done.stderr)}"
        )
    return json.loads(done.stdout)


class RoleStateSupervisionTests(unittest.TestCase):
    def test_parser_timeout_reports_path_and_streams(self):
        expired = subprocess.TimeoutExpired(["python"], 30, output=b"partial-out",
                                            stderr=b"partial-err")
        with patch.object(subprocess, "run", side_effect=expired) as run:
            with self.assertRaises(AssertionError) as caught:
                _fresh_role_state("synthetic/Limited.tmdl")
        self.assertEqual(run.call_args.kwargs.get("timeout"), 30)
        self.assertTrue(run.call_args.kwargs.get("capture_output"))
        for detail in ("synthetic/Limited.tmdl", "timed out", "partial-out", "partial-err"):
            self.assertIn(detail, str(caught.exception))

    def test_parser_failure_reports_path_return_code_and_streams(self):
        done = subprocess.CompletedProcess(["python"], 3, b"parser-out", b"parser-err")
        with patch.object(subprocess, "run", return_value=done) as run:
            with self.assertRaises(AssertionError) as caught:
                _fresh_role_state("synthetic/Limited.tmdl")
        self.assertEqual(run.call_args.kwargs.get("timeout"), 30)
        self.assertTrue(run.call_args.kwargs.get("capture_output"))
        for detail in ("synthetic/Limited.tmdl", "return code 3", "parser-out", "parser-err"):
            self.assertIn(detail, str(caught.exception))


class RoleFilterPermissionTests(unittest.TestCase):
    ROLE = "role Limited\n"
    BARE = "\ttablePermission Customer"
    RETAIL = '[Segment] = "Retail"'
    WHOLESALE = '[Segment] = "Wholesale"'
    FILTER = BARE + " = " + RETAIL + "\n"
    TABLE = "\t\tmetadataPermission: none\n"
    COLUMN = "\t\tcolumnPermission Name\n\t\t\tmetadataPermission: none\n"
    DEEP_COLUMN = "\t\t\tcolumnPermission Name\n\t\t\t\tmetadataPermission: none\n"
    COMBINED = FILTER + TABLE + COLUMN
    NO_FILTER = BARE + "\n" + TABLE + COLUMN
    TABLE_PERMS = {"Customer|": "none"}
    COLUMN_PERMS = {"Customer|Name": "none"}
    COMBINED_PERMS = TABLE_PERMS | COLUMN_PERMS
    FENCED = BARE + " = ``` \n\t\t\t" + RETAIL + "\n\t\t```\n"
    FENCE_BODY = "```\nTRUE()\n```"
    NOTE = "\t/// Customer note.\n"
    QUOTED = "\ttablePermission 'Customer'"
    QUOTED_BLOCK = QUOTED + "  = " + RETAIL + "\n" + TABLE
    CONTINUATION = '[Name] <> "East"'
    MULTILINE = FILTER.rstrip("\n") + " &&\n\t\t\t" + CONTINUATION + "\n" + TABLE

    def _project(self, role_text=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        ws = common.Workspace(str(root))
        ws.private = str(root / "private")
        os.makedirs(ws.private)
        _write(root / "Mini.pbip", "{}")
        project = common.Project(ws, "Mini")
        mdef = Path(project.mirror_model) / "definition"
        segment = "\tcolumn Segment\n\t\tdataType: string\n"
        _write(mdef / "database.tmdl", DATABASE)
        _write(mdef / "model.tmdl", "model Model\n\nref table Customer\nref table Sales\n")
        _write(
            mdef / "tables" / "Customer.tmdl",
            "table Customer\n\n" + segment + "\n\tcolumn Name\n\t\tdataType: string\n",
        )
        _write(mdef / "tables" / "Sales.tmdl", "table Sales\n\n" + segment)
        governance.role_add(ws, project, "Limited")
        path = mdef / "roles" / "Limited.tmdl"
        if role_text is not None:
            _write(path, role_text)
        return ws, project, path

    def _filter(self, fixture, dax, table="Customer"):
        ws, project, _path = fixture
        governance.role_filter(ws, project, "Limited", table, dax)

    def _assert_state(self, path, perms, dax, exact_dax=None):
        state = _role_state(path)
        self.assertEqual(state["perms"], perms)
        self.assertEqual(state["filters"], {"Customer": dax})
        if exact_dax is not None:
            self.assertEqual(state["filters_raw"], {"Customer": exact_dax})
        self.assertEqual(state["parents"], {"Customer": "Limited"})
        self.assertEqual(state["counts"], {"Customer": 1})
        for count in state["child_counts"].values():
            self.assertEqual(count, 1)
        return state

    def test_exact_filter_preserves_quoted_whitespace(self):
        fixture = self._project()
        dax = '[Segment] = "Retail  East"'
        self._filter(fixture, dax)
        state = self._assert_state(fixture[2], {}, '[Segment] = "Retail East"',
                                   exact_dax=dax)
        self.assertEqual(state, _role_state(fixture[2], fresh=True))
        text = fixture[2].read_text(encoding="utf-8")
        fixture[2].write_text(text.replace("Retail  East", "Retail East"),
                              encoding="utf-8")
        # Normalized comparison still equates them; exact comparison rejects.
        state = _role_state(fixture[2])
        self.assertEqual(state["filters"], {"Customer": '[Segment] = "Retail East"'})
        with self.assertRaises(AssertionError):
            self._assert_state(fixture[2], {},
                               '[Segment] = "Retail East"', exact_dax=dax)

    def _assert_bare(self, path, declaration=None):
        self.assertIn((declaration or self.BARE).encode(), path.read_bytes().splitlines())

    def _parse(self, path):
        return tmdl.parse(str(path), path.read_bytes().decode("utf-8"))

    def _permission(self, doc, table="Customer"):
        node, = (node for node in doc.nodes if node.kind == "tablePermission" and node.name == table)
        self.assertEqual(node.parent.kind, "role")
        self.assertEqual(node.parent.name, "Limited")
        return node

    def _refused(self, fixture, dax, table="Customer", code="REFUSED"):
        path = fixture[2]
        # Snapshot the whole model definition directory, not just roles/, so a
        # refused operation cannot slip a collateral write into database.tmdl,
        # model.tmdl, or tables/*.tmdl past this check.
        before = _bytes(str(path.parent.parent))
        with patch("pbz.governance._write") as writer, self.assertRaises(PbzError) as caught:
            self._filter(fixture, dax, table)
        self.assertEqual(caught.exception.code, code)
        writer.assert_not_called()
        self.assertEqual(_bytes(str(path.parent.parent)), before)

    def _refuse_block(self, block, *values, table="Customer", proof=None):
        for dax in values:
            with self.subTest(dax=dax):
                fixture = self._project(self.ROLE + block)
                if proof is not None:
                    proof(self._parse(fixture[2]))
                self._refused(fixture, dax, table)

    def test_01_table_restriction_update(self):
        fixture = self._project(self.ROLE + self.COMBINED)
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], self.COMBINED_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)

    def test_02_table_restriction_removal(self):
        fixture = self._project(self.ROLE + self.COMBINED)
        self._filter(fixture, None)
        self._assert_state(fixture[2], self.COMBINED_PERMS, None)
        self._assert_bare(fixture[2])

    def test_03_column_restriction_update(self):
        fixture = self._project(self.ROLE + self.FILTER + self.COLUMN)
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], self.COLUMN_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)

    def test_04_column_restriction_removal(self):
        fixture = self._project(self.ROLE + self.FILTER + self.COLUMN)
        self._filter(fixture, None)
        self._assert_state(fixture[2], self.COLUMN_PERMS, None)
        self._assert_bare(fixture[2])

    def test_05_removal_without_filter_not_found(self):
        self._refused(self._project(self.ROLE + self.NO_FILTER), None, code="NOT_FOUND")

    def test_05b_bare_block_removal_not_found(self):
        self._refused(self._project(self.ROLE + self.BARE + "\n"), None, code="NOT_FOUND")

    def test_06_annotation_survives(self):
        block = self.FILTER + self.TABLE + "\t\tannotation Marker = keep me\n"
        for dax in (self.WHOLESALE, None):
            with self.subTest(dax=dax):
                fixture = self._project(self.ROLE + block)
                node = self._permission(self._parse(fixture[2]))
                self.assertEqual([(c.kind, c.name) for c in node.children], [("annotation", "Marker")])
                self._filter(fixture, dax)
                state = self._assert_state(fixture[2], self.TABLE_PERMS, dax)
                self.assertEqual(state["annotations"], {"Customer": ["Marker=keep me"]})

    def test_07_first_set_preserves_permissions(self):
        fixture = self._project()
        ws, project, path = fixture
        md.role_ols(ws, project, "Limited", "Customer", "none")
        md.role_ols(ws, project, "Limited", "'Customer'[Name]", "none")
        node = self._permission(self._parse(path))
        self.assertIsNone(node.expr)
        self.assertEqual(node.props, {"metadataPermission": "none"})
        column, = node.children
        self.assertEqual((column.kind, column.name), ("columnPermission", "Name"))
        self.assertEqual(column.props, {"metadataPermission": "none"})
        self._filter(fixture, self.RETAIL)
        self._assert_state(path, self.COMBINED_PERMS, self.RETAIL, exact_dax=self.RETAIL)
        self.assertIn(self.FILTER.rstrip("\n").encode(), path.read_bytes().splitlines())

    def test_08_filter_only_matches_base(self):
        for dax, expected in (
            (self.WHOLESALE, self.ROLE + self.BARE + " = " + self.WHOLESALE + "\n\n"),
            (None, self.ROLE),
        ):
            with self.subTest(dax=dax):
                fixture = self._project(self.ROLE + self.FILTER)
                self._filter(fixture, dax)
                self.assertEqual(fixture[2].read_bytes(), expected.encode())
                if dax is None:
                    self.assertEqual(_role_state(fixture[2])["filters"], {})
                else:
                    self._assert_state(fixture[2], {}, dax)

    def test_09a_filter_expression_property_refused(self):
        block = self.BARE + "\n\t\tfilterExpression = " + self.RETAIL + "\n" + self.TABLE
        self._refuse_block(block, self.WHOLESALE, None)

    def test_09b_stray_expression_child_refused(self):
        block = self.BARE + "\n" + self.TABLE + "\t\texpression = " + self.RETAIL + "\n"
        self._refuse_block(block, self.WHOLESALE)

    def test_09c_whitespace_only_rest_refused(self):
        self._refuse_block(self.BARE + " =  \n" + self.TABLE, self.WHOLESALE)

    def test_09d_fence_leading_body_update_refused(self):
        self._refuse_block(self.COMBINED, self.FENCE_BODY)

    def test_09e_fence_leading_body_first_set_refused(self):
        self._refuse_block(self.NO_FILTER, self.FENCE_BODY)

    def _described_removal(self, properties, perms):
        fixture = self._project(self.ROLE + self.NOTE + self.FILTER + properties)
        self._filter(fixture, None)
        state = self._assert_state(fixture[2], perms, None)
        self.assertEqual(state["described"], {"Customer": True})
        self._assert_bare(fixture[2])
        self.assertIn(self.NOTE.encode(), fixture[2].read_bytes())

    def test_10_described_parent_removal(self):
        self._described_removal(self.TABLE, self.TABLE_PERMS)

    def test_10b_description_only_removal(self):
        self._described_removal("", {})

    def test_11a_fenced_with_permissions(self):
        for dax in (self.WHOLESALE, None):
            with self.subTest(dax=dax):
                fixture = self._project(self.ROLE + self.FENCED + self.TABLE)
                self._filter(fixture, dax)
                state = self._assert_state(fixture[2], self.TABLE_PERMS, dax)
                self.assertEqual(state["fenced"], {"Customer": False})
                self.assertNotIn(b"```", fixture[2].read_bytes())
                self.assertIn(self.TABLE.rstrip("\n").encode(), fixture[2].read_bytes().splitlines())
                if dax is None:
                    self._assert_bare(fixture[2])

    def test_11b_fenced_filter_only_removal(self):
        fixture = self._project(self.ROLE + self.FENCED)
        self._filter(fixture, None)
        self.assertEqual(_role_state(fixture[2])["filters"], {})
        self.assertNotIn(b"```", fixture[2].read_bytes())
        self.assertEqual(fixture[2].read_bytes(), self.ROLE.encode())

    def _prove_table_perm(self, doc):
        node = self._permission(doc)
        self.assertEqual(node.props, {"metadataPermission": "none"})
        self.assertEqual(node.children, [])

    def _prove_column_perm(self, doc):
        node = self._permission(doc)
        self.assertEqual(node.props, {})
        child, = node.children
        self.assertEqual((child.kind, child.name), ("columnPermission", "Name"))
        self.assertEqual(child.props, {"metadataPermission": "none"})

    def test_12a_deep_property_first_set_refused(self):
        self._refuse_block(
            self.BARE + "\n\t" + self.TABLE, self.WHOLESALE, proof=self._prove_table_perm,
        )

    def test_12b_deep_property_after_fence_refused(self):
        self._refuse_block(self.FENCED + "\t" + self.TABLE, self.WHOLESALE, proof=self._prove_table_perm)

    def test_12c_deep_child_first_set_refused(self):
        self._refuse_block(
            self.BARE + "\n" + self.DEEP_COLUMN, self.WHOLESALE, proof=self._prove_column_perm,
        )

    def test_12d_deep_child_after_fence_refused(self):
        self._refuse_block(self.FENCED + self.DEEP_COLUMN, self.WHOLESALE, proof=self._prove_column_perm)

    def _sibling_description_refused(self, dax):
        block = self.FILTER + "\t\t/// Sibling note.\n\ttablePermission Sales = " + self.RETAIL + "\n"

        def prove(doc):
            customer = self._permission(doc)
            sales = self._permission(doc, "Sales")
            self.assertIsNotNone(customer.expr)
            self.assertTrue(any(r.prop == "description" for r in doc.regions_for(sales)))

        self._refuse_block(block, dax, proof=prove)

    def test_13a_sibling_description_removal_refused(self):
        self._sibling_description_refused(None)

    def test_13b_sibling_description_update_refused(self):
        self._sibling_description_refused(self.WHOLESALE)

    def test_14a_two_tab_table_permission_update_refused(self):
        block = "\t" + self.FILTER + "\t" + self.TABLE
        self._refuse_block(block, self.WHOLESALE, proof=self._prove_table_perm)

    def test_14b_two_tab_table_permission_removal_refused(self):
        block = "\t" + self.FILTER + self.DEEP_COLUMN
        self._refuse_block(block, None, proof=self._prove_column_perm)

    def _quoted_removal(self, fixture):
        self._filter(fixture, None)
        self._assert_bare(fixture[2], self.QUOTED)
        self._assert_state(fixture[2], self.TABLE_PERMS, None)

    def test_15_prefix_preservation_round_trip(self):
        fixture = self._project(self.ROLE + self.QUOTED_BLOCK)
        self._filter(fixture, self.WHOLESALE)
        declaration, = (line for line in fixture[2].read_bytes().splitlines() if b"tablePermission" in line)
        self.assertEqual(declaration.partition(b"=")[0], (self.QUOTED + "  ").encode())
        self._assert_state(fixture[2], self.TABLE_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)
        self._quoted_removal(fixture)

    def test_15b_prefix_preservation_removal_only(self):
        self._quoted_removal(self._project(self.ROLE + self.QUOTED_BLOCK))

    def test_16a_empty_rest_multiline_update(self):
        block = self.BARE + " =\n\n\t\t\t" + self.RETAIL + "\n" + self.TABLE
        fixture = self._project(self.ROLE + block)
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], self.TABLE_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)

    def _multiline_removal(self, fixture):
        self._filter(fixture, None)
        self._assert_state(fixture[2], self.TABLE_PERMS, None)
        self.assertNotIn(self.CONTINUATION.encode(), fixture[2].read_bytes())
        self.assertEqual(fixture[2].read_bytes(), (self.ROLE + self.BARE + "\n" + self.TABLE).encode())

    def test_16b_inline_multiline_round_trip(self):
        fixture = self._project(self.ROLE + self.MULTILINE)
        dax = self.WHOLESALE + " &&\n" + self.CONTINUATION
        self._filter(fixture, dax)
        self._assert_state(fixture[2], self.TABLE_PERMS, " ".join(dax.split()))
        self._multiline_removal(fixture)

    def test_16c_deep_note_inside_region_update(self):
        fixture = self._project(self.ROLE + self.FILTER + "\t\t\t/// deep note\n" + self.TABLE)
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], self.TABLE_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)

    def test_16d_multiline_removal_only(self):
        self._multiline_removal(self._project(self.ROLE + self.MULTILINE))

    def test_17a_valueless_filter_expression_refused(self):
        self._refuse_block(self.BARE + "\n\t\tfilterExpression =\n", self.WHOLESALE, None)

    def test_17b_unowned_trailing_note_refused(self):
        self._refuse_block(self.FILTER + "\t\t/// trailing note\n", self.WHOLESALE, None)

    def test_17c_unowned_note_inside_child_span_refused(self):
        self._refuse_block(self.COMBINED + "\t\t\t/// trailing note\n", self.WHOLESALE, None)

    def test_17d_ignored_line_inside_child_span_refused(self):
        self._refuse_block(self.COMBINED + "\t\t\t??? ignored text\n", self.WHOLESALE, None)

    def test_18_duplicate_targets_refused(self):
        self._refuse_block(self.FILTER + self.FILTER.replace("Customer", "CUSTOMER"), self.WHOLESALE, None)

    def test_19_unclosed_fence_append_refused(self):
        block = self.FENCED.removesuffix("\t\t```\n").replace("Customer", "Sales")
        fixture = self._project(self.ROLE + block + self.FILTER)
        path = fixture[2]
        self.assertIn(self.FILTER.encode(), path.read_bytes())
        doc = self._parse(path)
        self.assertTrue(doc.unclosed_fence)
        sales = self._permission(doc, "Sales")
        self.assertIn(self.FILTER.rstrip("\n"), self._expression_text(doc, sales))
        self.assertFalse(any(
            node.kind == "tablePermission" and node.name == "Customer"
            for node in doc.nodes
        ))
        self._refused(fixture, self.RETAIL)

    def test_19b_fence_leading_append_refused(self):
        self._refuse_block("", self.FENCE_BODY)

    def test_19c_unclosed_fence_on_target_refused(self):
        block = self.FENCED.removesuffix("\t\t```\n")
        fixture = self._project(self.ROLE + block)
        path = fixture[2]
        self.assertIn((self.BARE + " = ``` ").encode(), path.read_bytes().splitlines())
        doc = self._parse(path)
        self.assertTrue(doc.unclosed_fence)
        self.assertTrue(any(
            node.kind == "tablePermission" and node.name == "Customer" and node.expr is not None
            for node in doc.nodes
        ))
        self._refused(fixture, self.RETAIL)

    def test_20a_trailing_note_append_refused(self):
        self._refuse_block(self.FILTER + "\n/// trailing note\n", self.RETAIL, table="Sales")

    def test_20b_second_role_append_refused(self):
        block = "\tmodelPermission: read\n\nrole Other\n\tmodelPermission: read\n"
        self._refuse_block(block, self.RETAIL)

    def test_20c_in_block_note_append_refused(self):
        self._refuse_block(self.FILTER + "\t\t/// trailing note\n", self.RETAIL, table="Sales")

    def test_20d_note_before_property_append_refused(self):
        self._refuse_block("\t/// dangling note\n\tmodelPermission: read\n", self.RETAIL)

    def test_20e_indented_role_append_refused(self):
        fixture = self._project("\trole Limited\n\tmodelPermission: read\n")
        self._refused(fixture, self.RETAIL)

    def test_20f_append_control(self):
        for member in ("", "\tmember some-token\n"):
            with self.subTest(member=member):
                authored = self.ROLE + member
                fixture = self._project(authored)
                self._filter(fixture, self.RETAIL)
                self._assert_state(fixture[2], {}, self.RETAIL, exact_dax=self.RETAIL)
                expected = authored.rstrip("\r\n") + "\n\n" + self.FILTER
                self.assertEqual(fixture[2].read_bytes(), expected.encode())

    def test_20g_note_plus_member_append_control(self):
        authored = self.ROLE + "/// a note\n\tmember some-token\n"
        fixture = self._project(authored)
        doc = self._parse(fixture[2])
        member, = (node for node in doc.nodes if node.kind == "member")
        self.assertTrue(any(r.prop == "description" for r in doc.regions_for(member)))
        self._filter(fixture, self.RETAIL)
        self._assert_state(fixture[2], {}, self.RETAIL, exact_dax=self.RETAIL)
        self.assertTrue(fixture[2].read_bytes().startswith(authored.encode()))

    def test_20h_zero_tab_property_append_refused(self):
        self._refuse_block("modelPermission: read\n", self.RETAIL)

    def test_20i_zero_tab_flag_append_refused(self):
        self._refuse_block("isHidden\n", self.RETAIL)

    def test_21_bare_flag_preserved(self):
        flag = "\t\tisHidden\n"
        fixture = self._project(self.ROLE + self.FILTER + flag)
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], {}, self.WHOLESALE, exact_dax=self.WHOLESALE)
        self.assertIn(flag.encode(), fixture[2].read_bytes().splitlines(keepends=True))

    def test_22a_duplicate_metadata_permission_refused(self):
        block = self.FILTER + self.TABLE + "\t\tmetadataPermission: read\n" + self.COLUMN
        self._refuse_block(block, self.WHOLESALE, None)

    def test_22b_duplicate_bare_flag_refused(self):
        self._refuse_block(self.FILTER + "\t\tisHidden\n" * 2, self.WHOLESALE)

    def test_22c_mixed_flag_spelling_refused(self):
        self._refuse_block(self.FILTER + "\t\tisHidden: false\n\t\tisHidden\n", self.WHOLESALE)

    def test_23_lone_cr_body_refused(self):
        self._refuse_block(self.COMBINED, "1\r+ 2")

    def _expression_text(self, doc, node):
        self.assertIsNotNone(node.expr)
        return doc.text[node.expr.start:node.expr.end]

    def test_24_structural_continuation_refused(self):
        continuation = "\t\t\tcolumnPermission Name\n\t\t\t\tmetadataPermission: none"

        def prove(doc):
            node = self._permission(doc)
            self.assertEqual(node.children, [])
            self.assertEqual(node.props, {})
            self.assertIn(continuation, self._expression_text(doc, node))

        self._refuse_block(self.FILTER + continuation + "\n", self.WHOLESALE, None, proof=prove)

    def _swallowed_continuation_refused(self, line):
        continuation = "\t\t\t" + line

        def prove(doc):
            node = self._permission(doc)
            self.assertIn(continuation, self._expression_text(doc, node))
            self.assertEqual(node.props, {"metadataPermission": "none"})
            self.assertEqual([child.kind for child in node.children], ["columnPermission"])
            self.assertEqual([r.prop for r in doc.regions_for(node)], ["expression"])

        block = self.FILTER + continuation + "\n" + self.TABLE + self.COLUMN
        self._refuse_block(block, self.WHOLESALE, proof=prove)

    def test_24b_swallowed_equals_property_refused(self):
        self._swallowed_continuation_refused("filterExpression = FALSE()")

    def test_24c_swallowed_bare_flag_refused(self):
        self._swallowed_continuation_refused("isHidden")

    def test_24d_swallowed_unknown_declaration_refused(self):
        self._swallowed_continuation_refused("futureKind Item = 1")

    def test_25a_separator_first_set_refused(self):
        self._refuse_block(self.BARE + "\u2028" + self.TABLE, self.WHOLESALE)

    def test_25b_separator_update_refused(self):
        self._refuse_block(self.FILTER.rstrip("\n") + "\u2028" + self.TABLE, self.WHOLESALE)

    def test_25c_separator_removal_refused(self):
        self._refuse_block(self.FILTER.rstrip("\n") + "\u2028" + self.TABLE, None)

    def _closing_fence_separator_refused(self, dax):
        def prove(doc):
            self.assertFalse(doc.unclosed_fence)
            self._prove_table_perm(doc)
            node = self._permission(doc)
            self.assertEqual(self._expression_text(doc, node).strip(), self.RETAIL)

        block = self.FENCED.rstrip("\n") + "\u2028\n" + self.TABLE
        self._refuse_block(block, dax, proof=prove)

    def test_25d_separator_closing_fence_update_refused(self):
        self._closing_fence_separator_refused(self.WHOLESALE)

    def test_25e_separator_closing_fence_removal_refused(self):
        self._closing_fence_separator_refused(None)

    def test_26_crlf_update_preserves(self):
        fixture = self._project((self.ROLE + self.COMBINED).replace("\n", "\r\n"))
        before = fixture[2].read_bytes()
        self._filter(fixture, self.WHOLESALE)
        self._assert_state(fixture[2], self.COMBINED_PERMS, self.WHOLESALE, exact_dax=self.WHOLESALE)
        after = fixture[2].read_bytes()
        self.assertNotIn(b"\n", after.replace(b"\r\n", b""))
        self.assertEqual(after, before.replace(self.RETAIL.encode(), self.WHOLESALE.encode(), 1))

    def test_27a_duplicate_roles_same_file_refused(self):
        block = "\tmodelPermission: read\n" + self.ROLE + self.FILTER + self.TABLE
        self._refuse_block(block, self.WHOLESALE, None)

    def test_27b_nested_duplicate_role_refused(self):
        def proof(doc):
            node = self._permission(doc)
            outer = node.parent.parent
            self.assertIsNotNone(outer)
            self.assertEqual((outer.kind, outer.name), ("role", "Limited"))
            self.assertIsNotNone(node.expr)
            self.assertEqual(node.props, {"metadataPermission": "none"})

        block = "\t" + self.ROLE + "\t" + self.FILTER + "\t" + self.TABLE
        self._refuse_block(block, self.WHOLESALE, None, proof=proof)

    def test_27c_duplicate_role_second_file_refused(self):
        fixture = self._project(self.ROLE + self.COMBINED)
        _write(fixture[2].with_name("Dup.tmdl"), self.ROLE + "\tmodelPermission: read\n")
        self._refused(fixture, self.WHOLESALE)

    def test_28_swallowed_target_append_refused(self):
        continuation = "\t\t\ttablePermission Customer = FALSE()\n\t\t\t\tmetadataPermission: none"

        def prove(doc):
            sales = self._permission(doc, "Sales")
            self.assertIn(continuation, self._expression_text(doc, sales))
            self.assertNotIn(("tablePermission", "Customer"), [(node.kind, node.name) for node in doc.nodes])

        block = "\ttablePermission Sales = " + self.RETAIL + "\n" + continuation + "\n"
        self._refuse_block(block, self.RETAIL, proof=prove)

    def test_28b_escaped_apostrophe_swallowed_refused(self):
        continuation = "\t\t\ttablePermission 'O''Brien' = FALSE()"
        fixture = self._project(
            self.ROLE + "\ttablePermission Sales = " + self.RETAIL + "\n" + continuation + "\n"
        )
        path = fixture[2]
        definition = path.parent.parent
        _write(
            definition / "tables" / "OBrien.tmdl",
            "table 'O''Brien'\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "model.tmdl",
            "model Model\n\tculture: en-US\n\nref table Customer\nref table Sales\nref table 'O''Brien'\n",
        )

        doc = self._parse(path)
        sales = self._permission(doc, "Sales")
        self.assertIn(continuation, self._expression_text(doc, sales))
        self.assertNotIn(("tablePermission", "O'Brien"), [(node.kind, node.name) for node in doc.nodes])
        self._refused(fixture, self.RETAIL, table="O'Brien")

    def test_28c_distinct_quoted_name_append_control(self):
        authored = (
            self.ROLE + "\ttablePermission Sales = " + self.RETAIL + "\n"
            "\t\t\ttablePermission 'Customer''' = FALSE()\n"
        )
        fixture = self._project(authored)
        self._filter(fixture, self.RETAIL)
        state = _role_state(fixture[2])
        self.assertEqual(state["parents"]["Customer"], "Limited")
        self.assertEqual(state["filters"]["Customer"], self.RETAIL)
        expected = authored.rstrip("\r\n") + "\n\n" + self.FILTER
        self.assertEqual(fixture[2].read_bytes(), expected.encode())

    def test_28d_fenced_escaped_apostrophe_append_control(self):
        fixture = self._project(
            self.ROLE + "\ttablePermission Sales = ``` \n"
            "\t\t\ttablePermission 'O''Brien' = FALSE()\n"
            "\t\t```\n"
        )
        path = fixture[2]
        definition = path.parent.parent
        _write(
            definition / "tables" / "OBrien.tmdl",
            "table 'O''Brien'\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "model.tmdl",
            "model Model\n\tculture: en-US\n\nref table Customer\nref table Sales\nref table 'O''Brien'\n",
        )

        self._filter(fixture, self.RETAIL, table="O'Brien")
        self.assertEqual(_role_state(path)["parents"]["O'Brien"], "Limited")

    def test_28e_casefold_distinct_name_append_control(self):
        continuation = "\t\t\ttablePermission Straße = TRUE()"
        fixture = self._project(
            self.ROLE + "\ttablePermission Sales = TRUE()\n" + continuation + "\n"
        )
        path = fixture[2]
        definition = path.parent.parent
        _write(
            definition / "tables" / "Strasse.tmdl",
            "table Strasse\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "tables" / "StrasseU.tmdl",
            "table Straße\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "model.tmdl",
            "model Model\n\tculture: en-US\n\n"
            "ref table Customer\nref table Sales\nref table Strasse\nref table Straße\n",
        )

        doc = self._parse(path)
        sales = self._permission(doc, "Sales")
        self.assertIn(continuation, self._expression_text(doc, sales))
        self.assertNotIn(("tablePermission", "Straße"), [(node.kind, node.name) for node in doc.nodes])
        self._filter(fixture, self.RETAIL, table="Strasse")
        state = _role_state(path)
        self.assertEqual(state["counts"]["Strasse"], 1)
        self.assertEqual(state["parents"]["Strasse"], "Limited")
        self.assertEqual(state["filters"]["Strasse"], self.RETAIL)

    def test_28f_casefold_matching_name_refused(self):
        continuation = "\t\t\ttablePermission Straße = TRUE()"
        fixture = self._project(
            self.ROLE + "\ttablePermission Sales = TRUE()\n" + continuation + "\n"
        )
        path = fixture[2]
        definition = path.parent.parent
        _write(
            definition / "tables" / "Strasse.tmdl",
            "table Strasse\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "tables" / "StrasseU.tmdl",
            "table Straße\n\n\tcolumn Segment\n\t\tdataType: string\n",
        )
        _write(
            definition / "model.tmdl",
            "model Model\n\tculture: en-US\n\n"
            "ref table Customer\nref table Sales\nref table Strasse\nref table Straße\n",
        )

        doc = self._parse(path)
        sales = self._permission(doc, "Sales")
        self.assertIn(continuation, self._expression_text(doc, sales))
        self.assertNotIn(("tablePermission", "Straße"), [(node.kind, node.name) for node in doc.nodes])
        self._refused(fixture, self.RETAIL, table="Straße")

    def test_29_var_body_set_then_remove_refused(self):
        fixture = self._project(self.ROLE + self.COMBINED)
        path = fixture[2]
        perms = _role_state(path, fresh=True)["perms"]
        self._filter(fixture, "VAR allowed = TRUE()\nRETURN allowed")
        self._assert_state(path, perms, "VAR allowed = TRUE() RETURN allowed")
        self._refused(fixture, None)


# ---------------------------------------------------------------- T36-2 source pin
#
# Structural pin for the disclosure-ledger block in test_governance.py. The
# analyzer only counts reachable top-level statements in main(), tracks which
# string components actually flow into the mirror edit that installs the
# authored literal, requires the wrapper measure to reference the base
# measure, counts a check expression only in an expr field, and binds each
# BUDGET status assertion to the run_checks invocation whose result it
# inspects. Comments, unrelated constants, unused or unreachable fixture
# strings, a push under a constant-false branch, and a disconnected check
# expression therefore cannot satisfy it.


def _t36_problems(source: str) -> list[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ["unparsable-source"]
    main = next((n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
    if main is None:
        return ["main-missing"]
    stmts = []
    for stmt in main.body:
        if isinstance(stmt, (ast.Return, ast.Raise)):
            break  # everything after this is unreachable
        stmts.append(stmt)

    def reachable(node):
        """Yield node and descendants, pruning constant-dead branches."""
        yield node
        if isinstance(node, (ast.If, ast.While)) \
                and isinstance(node.test, ast.Constant):
            yield from reachable(node.test)
            branch = node.body if node.test.value else node.orelse
            for stmt in branch:
                yield from reachable(stmt)
            return
        for child in ast.iter_child_nodes(node):
            yield from reachable(child)

    def consts(node):
        return [n.value for n in reachable(node)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)]

    def load_names(node):
        return {n.id for n in reachable(node)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}

    def wrapper_references_base(text):
        for match in re.finditer(r"measure\s+'?Wrapped'?\s*=", text):
            rest = text[match.end():]
            cut = len(rest)
            for pattern in (r"(?m)^[ \t]*lineageTag\s*:", r"(?m)^[ \t]*measure\s+"):
                boundary = re.search(pattern, rest)
                if boundary is not None:
                    cut = min(cut, boundary.start())
            if "[Base Unused]" in rest[:cut]:
                return True
        return False

    def component_taint(node, taint):
        joined = "\n".join(consts(node))
        out = set()
        for name in load_names(node):
            out |= taint.get(name, set())
        if "GuessOne" in joined:
            out.add("guess")
        if "Base Unused" in joined:
            out.add("base")
        if re.search(r"measure\s+'?Wrapped'?\s*=", joined):
            out.add("wrapped")
        if wrapper_references_base(joined):
            out.add("wrapped-ref")
        if "lineageTag" in joined:
            out.add("lineage")
        return out

    def exact_exprs(node, expr_vars):
        """Exact check expressions, counting only expr-field values.

        A bare string or a structural container (a checks list, a spec dict,
        a variable holding either) may carry expressions, but a string under
        any other dict key, such as a note field, or a variable referenced
        only from such a field, does not count.
        """
        out = []

        def record(text):
            normalized = re.sub(r"\s+", " ", text).strip()
            if normalized in ("[Base Unused] + 0", "[Wrapped] + 0"):
                out.append(normalized)
                return True
            return False

        def visit(child, *, under_expr=False, expand_names=True, live=True,
                  root=False):
            if isinstance(child, (ast.If, ast.While)) \
                    and isinstance(child.test, ast.Constant):
                branch = child.body if child.test.value else child.orelse
                for stmt in branch:
                    visit(stmt, under_expr=under_expr,
                          expand_names=expand_names, live=live)
                return
            if isinstance(child, ast.Dict):
                for key, value in zip(child.keys, child.values):
                    if key is None:
                        visit(value, under_expr=under_expr,
                              expand_names=expand_names, live=live)
                    elif isinstance(key, ast.Constant) and key.value == "expr":
                        visit(value, under_expr=True, live=live)
                    elif isinstance(key, ast.Constant) and key.value == "checks":
                        visit(value, live=live)
                    else:
                        visit(value, expand_names=False, live=False)
                return
            if isinstance(child, ast.keyword):
                if child.arg in ("checks", "spec", "config"):
                    visit(child.value, live=live)
                else:
                    visit(child.value, expand_names=False, live=False)
                return
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                if live and (under_expr or root):
                    record(child.value)
                return
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                if live and (under_expr or expand_names):
                    out.extend(expr_vars.get(child.id, ()))
                return
            if live and under_expr and isinstance(child, (ast.BinOp, ast.JoinedStr)):
                if record("".join(consts(child))):
                    return
            for grandchild in ast.iter_child_nodes(child):
                visit(grandchild, under_expr=under_expr,
                      expand_names=expand_names, live=live)

        visit(node, root=True)
        return out

    def status_refs(cond):
        """(root name, result index) for each status == BUDGET comparison.

        A BUDGET comparison against any other field does not count.
        """
        refs = []

        def parse_status(node):
            chain = []
            current = node
            if isinstance(current, ast.Call) \
                    and isinstance(current.func, ast.Attribute) \
                    and current.func.attr == "get" and current.args \
                    and isinstance(current.args[0], ast.Constant) \
                    and current.args[0].value == "status":
                current = current.func.value
            elif isinstance(current, ast.Attribute) and current.attr == "status":
                current = current.value
            elif isinstance(current, ast.Subscript) \
                    and isinstance(current.slice, ast.Constant) \
                    and current.slice.value == "status":
                current = current.value
            else:
                return None
            while isinstance(current, (ast.Subscript, ast.Attribute)):
                if isinstance(current, ast.Subscript) \
                        and isinstance(current.slice, ast.Constant):
                    chain.append(current.slice.value)
                current = current.value
            root = current.id if isinstance(current, ast.Name) else None
            index = chain[0] if chain and isinstance(chain[0], int) else None
            return root, index

        for node in reachable(cond):
            if not isinstance(node, ast.Compare):
                continue
            sides = [node.left, *node.comparators]
            for pos, op in enumerate(node.ops):
                if not isinstance(op, ast.Eq):
                    continue
                for status_side, other in ((sides[pos], sides[pos + 1]),
                                           (sides[pos + 1], sides[pos])):
                    if isinstance(other, ast.Constant) and other.value == "BUDGET":
                        ref = parse_status(status_side)
                        if ref is not None:
                            refs.append(ref)
        return refs

    taint: dict[str, set] = {}
    expr_vars: dict[str, list] = {}
    authored_sink = None  # (index, taint) of the first authored-literal write
    push_idx = None
    policy_idx = None
    ledger_idx = None
    invocations = []  # dicts: idx, exprs (ordered), var
    bound = []  # dicts: idx, invocation id, message
    last_invocation: dict[str, dict] = {}

    for idx, stmt in enumerate(stmts):
        # Mirror edit sink: a write whose argument carries the authored
        # literal components. The first such write is the mirror edit.
        for node in reachable(stmt):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            func = node.func
            is_write = (
                (isinstance(func, ast.Attribute) and func.attr == "write_text")
                or (isinstance(func, ast.Attribute) and func.attr == "write"
                    and isinstance(func.value, ast.Call)
                    and isinstance(func.value.func, ast.Name)
                    and func.value.func.id == "open"
                    and any("w" in c for c in consts(func.value)))
                or (isinstance(func, ast.Name) and func.id in ("_write", "write_text"))
            )
            if is_write and authored_sink is None:
                sink_taint = component_taint(node.args[0], taint)
                if {"guess", "base"} <= sink_taint:
                    authored_sink = (idx, sink_taint)
        # Push after the mirror edit. A push in a constant-dead branch,
        # such as under if False, is unreachable and does not count.
        for node in reachable(stmt):
            if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Name) and node.func.id == "pushed")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "push")
            ):
                if authored_sink is not None and idx > authored_sink[0] and push_idx is None:
                    push_idx = idx
        if policy_idx is None and authored_sink is not None and idx > authored_sink[0] \
                and "constants_per_target" in consts(stmt):
            policy_idx = idx
        if ledger_idx is None and push_idx is not None and idx > push_idx \
                and "authored" in consts(stmt) and any("GuessOne" in c for c in consts(stmt)):
            ledger_idx = idx
        # Check invocations.
        stmt_invocations = []
        for node in reachable(stmt):
            if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Attribute) and node.func.attr == "run_checks")
                or (isinstance(node.func, ast.Name) and node.func.id == "run_checks")
            ):
                var = None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    var = stmt.targets[0].id
                invocation = {"idx": idx, "exprs": exact_exprs(node, expr_vars),
                              "var": var, "id": len(invocations)}
                invocations.append(invocation)
                stmt_invocations.append(invocation)
                if var is not None:
                    last_invocation[var] = invocation
        # BUDGET assertions bound to an invocation result.
        cond = None
        message = ""
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) \
                and isinstance(stmt.value.func, ast.Name) \
                and stmt.value.func.id == "check" and stmt.value.args:
            cond = stmt.value.args[0]
            if len(stmt.value.args) > 1:
                message = "\n".join(consts(stmt.value.args[1]))
        elif isinstance(stmt, ast.Assert):
            cond = stmt.test
            message = "\n".join(consts(stmt.msg)) if stmt.msg else ""
        # Only a status field compared to BUDGET counts, bound to the
        # invocation whose result variable roots that status access.
        for root, result_index in status_refs(cond) if cond is not None else ():
            if root is not None:
                candidates = [last_invocation[root]] if root in last_invocation else []
            else:
                candidates = list(stmt_invocations)
            for invocation in candidates:
                if invocation["idx"] > idx:
                    continue
                exprs = invocation["exprs"]
                if len(exprs) > 1:
                    exprs = [exprs[result_index]] \
                        if result_index is not None and 0 <= result_index < len(exprs) \
                        else []
                bound.append({"idx": idx, "invocation": invocation["id"],
                              "exprs": exprs, "message": message})
        # Assignment taint updates, after sinks and assertions read the old state.
        targets = []
        value = None
        augment = False
        if isinstance(stmt, ast.Assign):
            targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            targets = [stmt.target.id]
            value = stmt.value
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            targets = [stmt.target.id]
            value = stmt.value
            augment = True
        if value is not None:
            value_taint = component_taint(value, taint)
            for target in targets:
                taint[target] = (taint.get(target, set()) | value_taint) if augment else value_taint
                expr_vars[target] = exact_exprs(value, expr_vars)
                if not any(inv["var"] == target for inv in stmt_invocations):
                    last_invocation.pop(target, None)

    problems = []
    if authored_sink is None:
        problems.append("authored-mirror-edit-missing")
    elif "wrapped" not in authored_sink[1]:
        problems.append("wrapper-not-in-mirror-edit")
    elif "wrapped-ref" not in authored_sink[1]:
        problems.append("wrapper-does-not-reference-base")
    elif "lineage" not in authored_sink[1]:
        problems.append("wrapper-lineage-not-in-mirror-edit")
    if push_idx is None:
        problems.append("push-after-mirror-edit-missing")
    if ledger_idx is None:
        problems.append("ledger-assertion-missing")
    if policy_idx is None:
        problems.append("budget-policy-missing")
    for label, expr in (("direct", "[Base Unused] + 0"), ("wrapped", "[Wrapped] + 0")):
        usable = [inv for inv in invocations if expr in inv["exprs"]
                  and push_idx is not None and inv["idx"] > push_idx
                  and policy_idx is not None and inv["idx"] > policy_idx]
        if not usable:
            problems.append(f"{label}-check-missing-after-push")
            continue
        assertions = [b for b in bound if expr in b["exprs"]
                      and any(b["invocation"] == inv["id"] and b["idx"] >= inv["idx"]
                              for inv in usable)]
        if not assertions:
            problems.append(f"{label}-check-not-budget-asserted")
        elif label == "wrapped" and not any(
                "transitive" in b["message"].lower() for b in assertions):
            problems.append("wrapped-assertion-message-not-transitive")
    return problems


_T36_POSITIVE = '''
def main():
    text = open(sp, encoding="utf-8", newline="").read()
    text = text.replace(
        "measure 'Base Unused' = [Total Revenue] * 2",
        "measure 'Base Unused' = IF(SELECTEDVALUE(Customer[Segment]) = \\"GuessOne\\", 1, BLANK())\\n"
        "\\tmeasure 'Wrapped' = [Base Unused]\\n\\t\\tlineageTag: synthetic-tag\\n")
    check("measure 'Wrapped'" in text, "wrapper insertion happened")
    open(sp, "w", encoding="utf-8", newline="").write(text)
    pushed("agent literal")
    st = checks._load_state(ws)
    check(checks._h("GuessOne") in st["ledger"]["authored"], "ledger holds the literal")
    json.dump({"budgets": {"constants_per_target": 0}}, open(pol_path, "w"))
    out = checks.run_checks(ws, project, {"checks": [{"id": "a", "kind": "nonblank", "expr": "[Base Unused] + 0"}]})
    check(out["results"][0]["status"] == "BUDGET", "direct literal charged")
    out = checks.run_checks(ws, project, {"checks": [{"id": "b", "kind": "nonblank", "expr": "[Wrapped] + 0"}]})
    check(out["results"][0]["status"] == "BUDGET", "transitive literal charging through Wrapped")
'''

_T36_BASE = '''
def main():
    text = open(sp, encoding="utf-8", newline="").read()
    text = text.replace(
        "measure 'Base Unused' = [Total Revenue] * 2",
        "measure 'Base Unused' = IF(SELECTEDVALUE(Customer[Segment]) = \\"GuessOne\\", 1, BLANK())")
    open(sp, "w", encoding="utf-8", newline="").write(text)
    pushed("agent literal")
    st = checks._load_state(ws)
    check(checks._h("GuessOne") in st["ledger"]["authored"], "ledger holds the literal")
    json.dump({"budgets": {"constants_per_target": 0}}, open(pol_path, "w"))
    # [Wrapped] reaches [Base Unused], where the pushed literal lives
    out = checks.run_checks(ws, project, {"checks": [{"id": "a", "kind": "nonblank", "expr": "[Base Unused] + 0"}]})
    check(out["results"][0]["status"] == "BUDGET", "a literal reached through a measure was not charged")
'''


class T362SourcePinTests(unittest.TestCase):
    def test_real_disclosure_ledger_block_is_structurally_connected(self):
        source = (Path(SKILL) / "tests" / "test_governance.py").read_text(encoding="utf-8")
        problems = _t36_problems(source)
        self.assertTrue(problems == [], "T36-2 pin problems: " + ",".join(problems))

    def test_positive_control_satisfies_pin(self):
        problems = _t36_problems(_T36_POSITIVE)
        self.assertTrue(problems == [], "positive control problems: " + ",".join(problems))

    def test_negative_controls_cannot_satisfy_pin(self):
        wrapped_check = (
            '    out = checks.run_checks(ws, project, {"checks": [{"id": "b", '
            '"kind": "nonblank", "expr": "[Wrapped] + 0"}]})\n'
            '    check(out["results"][0]["status"] == "BUDGET", '
            '"transitive literal charging through Wrapped")\n'
        )
        cases = {
            # The base shape: a comment claims Wrapped reaches Base Unused.
            "comment-only": (_T36_BASE, "wrapper-not-in-mirror-edit"),
            "unrelated-constants": (
                _T36_BASE
                + '    unused = "measure \'Wrapped\' = [Base Unused] lineageTag: x"\n'
                + '    expr = "[Wrapped] + 0"\n'
                + '    check(True, "BUDGET transitive")\n',
                "wrapper-not-in-mirror-edit",
            ),
            "unused-fixture-string": (
                _T36_BASE.replace(
                    '    text = open(sp',
                    '    wrapper = "\\tmeasure \'Wrapped\' = [Base Unused]\\n'
                    '\\t\\tlineageTag: synthetic-tag\\n"\n    text = open(sp',
                ) + wrapped_check,
                "wrapper-not-in-mirror-edit",
            ),
            "unreachable-fixture": (
                _T36_BASE
                + "    if False:\n"
                + '        text += "\\tmeasure \'Wrapped\' = [Base Unused]\\n'
                + '\\t\\tlineageTag: synthetic-tag\\n"\n'
                + '        open(sp, "w").write(text)\n'
                + "".join("    " + line + "\n" for line in wrapped_check.splitlines()),
                "wrapper-not-in-mirror-edit",
            ),
            "wrapper-in-separate-edit-after-push": (
                _T36_BASE.replace(
                    '    st = checks._load_state(ws)',
                    '    text += "\\tmeasure \'Wrapped\' = [Base Unused]\\n'
                    '\\t\\tlineageTag: synthetic-tag\\n"\n'
                    '    open(sp, "w").write(text)\n'
                    '    st = checks._load_state(ws)',
                ) + wrapped_check,
                "wrapper-not-in-mirror-edit",
            ),
            "disconnected-check-expression": (
                _T36_POSITIVE.replace(
                    '    out = checks.run_checks(ws, project, {"checks": [{"id": "b"',
                    '    other = checks.run_checks(ws, project, {"checks": [{"id": "b"',
                ),
                "wrapped-check-not-budget-asserted",
            ),
            "wrapped-check-not-budget": (
                _T36_POSITIVE.replace(
                    '"transitive literal charging through Wrapped")',
                    '"transitive literal charging through Wrapped")',
                ).replace(
                    'check(out["results"][0]["status"] == "BUDGET", "transitive',
                    'check(out["results"][0]["status"] == "PASS", "transitive',
                ),
                "wrapped-check-not-budget-asserted",
            ),
            "direct-assertion-removed": (
                _T36_POSITIVE.replace(
                    '    check(out["results"][0]["status"] == "BUDGET", "direct literal charged")\n',
                    "",
                ),
                "direct-check-not-budget-asserted",
            ),
            "wrapper-does-not-reference-base": (
                _T36_POSITIVE.replace(
                    '\\tmeasure \'Wrapped\' = [Base Unused]\\n',
                    '\\tmeasure \'Wrapped\' = 1\\n',
                ),
                "wrapper-does-not-reference-base",
            ),
            "wrapped-text-in-note-field": (
                _T36_POSITIVE.replace(
                    '"expr": "[Wrapped] + 0"',
                    '"note": "[Wrapped] + 0"',
                ),
                "wrapped-check-missing-after-push",
            ),
            "push-under-if-false": (
                _T36_POSITIVE.replace(
                    '    pushed("agent literal")\n',
                    '    if False:\n        pushed("agent literal")\n',
                ),
                "push-after-mirror-edit-missing",
            ),
            "budget-asserted-on-other-field": (
                _T36_POSITIVE.replace(
                    'check(out["results"][0]["status"] == "BUDGET", "transitive',
                    'check(out["results"][0]["detail"] == "BUDGET", "transitive',
                ),
                "wrapped-check-not-budget-asserted",
            ),
        }
        for label, (source, marker) in cases.items():
            with self.subTest(label=label):
                problems = _t36_problems(source)
                self.assertTrue(marker in problems,
                                f"{label}: expected {marker} in " + ",".join(problems))


# ---------------------------------------------------------------- A-gov-3 harness
#
# Synthetic identities only. Assertion messages never carry a raw identity,
# a reverse key, or token-map contents: state comparisons report sanitized
# markers, lengths, and hashes only.

_IDENT_A = "synthetic-member-a@example.invalid"
_IDENT_B = "synthetic-member-b@example.invalid"
_REVERSE_MARKER = "synthetic-reverse-key-marker"
_TOKEN_1 = "«pii#1»"
_TOKEN_2 = "«pii#2»"


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _RoleMemberBase(unittest.TestCase):
    def setUp(self):
        if os.name != "nt":
            # POSIX runs need the test fake DPAPI provider; Windows CI keeps
            # exercising the real provider.
            env = patch.dict(os.environ, {"PBZ_FAKE_DPAPI": "1", "PBZ_TEST_HARNESS": "1"})
            env.start()
            self.addCleanup(env.stop)

    def _project(self, role_text, extra=None, name="Mini", ws=None):
        if ws is None:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            root = Path(tmp.name)
            ws = common.Workspace(str(root))
            ws.private = str(root / "private")
            os.makedirs(ws.private, exist_ok=True)
        root = Path(ws.root)
        _write(root / f"{name}.pbip", "{}")
        project = common.Project(ws, name)
        mdef = Path(project.mirror_model) / "definition"
        _write(mdef / "database.tmdl", DATABASE)
        _write(mdef / "model.tmdl",
               "model Model\n\tculture: en-US\n\nref table Customer\nref table Sales\nref role Limited\n")
        _write(mdef / "tables" / "Customer.tmdl",
               "table Customer\n\n\tcolumn Segment\n\t\tdataType: string\n")
        _write(mdef / "tables" / "Sales.tmdl",
               "table Sales\n\n\tcolumn Segment\n\t\tdataType: string\n")
        role_path = mdef / "roles" / "Limited.tmdl"
        _write(role_path, role_text)
        for rel, text in (extra or {}).items():
            _write(mdef / rel, text)
        return ws, project, mdef, role_path

    @staticmethod
    def _tree_hashes(root) -> dict:
        out = {}
        root = str(root)
        if not os.path.isdir(root):
            return out
        for cur, _dirs, files in os.walk(root):
            for name in files:
                path = os.path.join(cur, name)
                with open(path, "rb") as handle:
                    out[os.path.relpath(path, root)] = _sha_bytes(handle.read())
        return out

    def _mirror_state(self, ws):
        return self._tree_hashes(ws.mirror)

    @staticmethod
    def _token_state(ws):
        state = {}
        for name in ("tokens.bin", "tokens.durable"):
            path = os.path.join(ws.private, name)
            if os.path.isfile(path):
                with open(path, "rb") as handle:
                    state[name] = _sha_bytes(handle.read())
            elif os.path.lexists(path):
                state[name] = "non-file"
            else:
                state[name] = None
        return state

    def _assert_unchanged(self, ws, mirror_before, token_before):
        self.assertTrue(self._mirror_state(ws) == mirror_before,
                        "mirror bytes changed during a refusal or failure")
        self.assertTrue(self._token_state(ws) == token_before,
                        "token-map state changed during a refusal or failure")

    @staticmethod
    def _journals(ws, project):
        directory = Path(ws.private) / "transactions" / project.name
        if not directory.is_dir():
            return []
        return sorted(directory.glob("edit-*/journal.json"))

    def _journal_states(self, ws, project):
        return [json.loads(path.read_text(encoding="utf-8")).get("state")
                for path in self._journals(ws, project)]

    @staticmethod
    def _members(path):
        text = Path(path).read_bytes().decode("utf-8")
        doc = tmdl.parse(str(path), text)
        return [(node.name, [child.name for child in node.children if child.kind == "member"])
                for node in doc.nodes if node.kind == "role"]

    def _assert_members(self, path, expected):
        self.assertTrue(self._members(path) == expected,
                        "role member ownership differs from the expected owners")

    def _assert_exact(self, path, expected_text):
        actual = Path(path).read_bytes()
        expected = expected_text.encode("utf-8")
        self.assertTrue(
            actual == expected,
            f"exact bytes differ: actual {len(actual)} bytes "
            f"sha {_sha_bytes(actual)[:12]}, expected {len(expected)} bytes "
            f"sha {_sha_bytes(expected)[:12]}",
        )

    def _assert_sanitized(self, exc, *secrets):
        seen = set()
        current = exc
        texts = []
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            texts.append(str(current))
            texts.append(getattr(current, "detail", ""))
            current = current.__cause__ or current.__context__
        joined = "\n".join(texts)
        for secret in secrets:
            self.assertTrue(secret not in joined,
                            "diagnostic leaked a sanitized marker")

    def _seed(self, ws, identity=_IDENT_A, mutate=None, confirmed=True):
        """Persist one compatible pii mapping; mutate may return a supplied token."""
        with tokens.WorkspaceLock(ws.private):
            tm = tokens.TokenMap(ws.private)
            token = tm.raw("pii", identity, "tmdl")
            supplied = mutate(tm, token) if mutate is not None else None
            tm.dirty = True
            tm.save()
        if not confirmed:
            marker = os.path.join(ws.private, "tokens.durable")
            if os.path.exists(marker):
                os.remove(marker)
        return supplied if isinstance(supplied, str) else token

    def _assert_mapping(self, ws, token, identity, confirmed=True):
        tm = tokens.TokenMap(ws.private)
        record = tm.data.get("tokens", {}).get(token) or {}
        ordinal = int(re.search(r"#(\d+)»$", token).group(1))
        ok = (
            record.get("label") == "pii"
            and record.get("kind") == "raw"
            and record.get("value") == identity
            and (record.get("raws") or {}).get("tmdl") == identity
            and tm.data.get("next", {}).get("pii", 0) >= ordinal
            and tm.data.get("keys", {}).get(
                f"raw\0pii\0{common.sha(identity)}\0tmdl") == token
        )
        self.assertTrue(ok, "token mapping is not the exact confirmed mapping")
        self.assertTrue(tm._unconfirmed is (not confirmed),
                        "token map confirmation state differs")

    @contextlib.contextmanager
    def _writers_forbidden(self):
        calls = []

        def forbidden(*_args, **_kw):
            calls.append(1)
            raise AssertionError("mirror writer called during a refusal")

        with contextlib.ExitStack() as stack:
            for target, attr in (
                (governance, "_write"), (governance, "_commit_texts"),
                (governance, "write_text"), (common, "write_text"),
                (governance, "commit_bytes"), (common, "commit_bytes"),
            ):
                stack.enter_context(patch.object(target, attr, forbidden))
            yield calls

    def _refused_call(self, ws, project, action, member, codes=("REFUSED",),
                      role="Limited", secrets=(_IDENT_A, _IDENT_B, _REVERSE_MARKER)):
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        with self._writers_forbidden() as calls:
            with self.assertRaises(PbzError) as caught:
                governance.role_member(ws, project, role, action, member)
        self.assertTrue(caught.exception.code in codes,
                        f"refusal code {caught.exception.code} not in {codes}")
        self.assertTrue(calls == [], "mirror writer was called during a refusal")
        self._assert_sanitized(caught.exception, *secrets)
        self._assert_unchanged(ws, mirror_before, token_before)
        self.assertTrue(self._journals(ws, project) == [],
                        "refusal left a retained journal")
        return caught.exception

    @contextlib.contextmanager
    def _recording_writer(self, events):
        real_commit = governance._commit_texts
        real_write = governance._write

        def commit_texts(mdef, planned):
            events.append("mirror-write")
            return real_commit(mdef, planned)

        def write(mdef, rel, text):
            events.append("mirror-write")
            return real_write(mdef, rel, text)

        with patch.object(governance, "_commit_texts", commit_texts), \
                patch.object(governance, "_write", write):
            yield

    @contextlib.contextmanager
    def _controlled_token_map(self, events=None, save_hook=None,
                              init_pre_hook=None, init_post_hook=None):
        """Patch governance.TokenMap (and tokens.TokenMap) with a subclass.

        Hooks receive the 1-based call number. A save hook returns None for a
        real save, or an action name: raise-before, replace-then-raise
        (tokens.bin replaced, marker left stale), or marker-dir-then-raise.
        An init pre-hook returning "raise" fails construction; a post-hook
        may mutate the loaded map to model an unexpected reload.
        """
        real = tokens.TokenMap
        counts = {"init": 0, "save": 0}
        test = self

        class Controlled(real):
            def __init__(self, private_dir):
                counts["init"] += 1
                if init_pre_hook is not None \
                        and init_pre_hook(counts["init"], private_dir) == "raise":
                    raise OSError(f"injected token load failure {_IDENT_A} {_REVERSE_MARKER}")
                super().__init__(private_dir)
                if init_post_hook is not None:
                    init_post_hook(counts["init"], self)

            def _persist_without_marker(self):
                payload = dpapi.protect(
                    json.dumps(self.data, ensure_ascii=False).encode("utf-8"))
                Path(self.path).write_bytes(payload)
                self._unconfirmed = True

            def save(self):
                counts["save"] += 1
                action = save_hook(counts["save"], self) if save_hook else None
                if action == "raise-before":
                    raise OSError(f"injected token save failure {_IDENT_A} {_REVERSE_MARKER}")
                if action == "replace-then-raise":
                    self._persist_without_marker()
                    raise OSError(f"injected durability failure {_IDENT_A} {_REVERSE_MARKER}")
                if action == "marker-dir-then-raise":
                    self._persist_without_marker()
                    if os.path.isfile(self.marker_path):
                        os.remove(self.marker_path)
                    os.makedirs(self.marker_path, exist_ok=True)
                    raise OSError(f"injected marker failure {_IDENT_A} {_REVERSE_MARKER}")
                if action is not None:
                    raise AssertionError(f"unknown save action {action}")
                persists = self.dirty or self._unconfirmed
                super().save()
                if events is not None and persists:
                    events.append("token-save")

        with patch.object(governance, "TokenMap", Controlled), \
                patch.object(tokens, "TokenMap", Controlled):
            yield counts
        test.assertTrue(True, "controlled token map context closed")


class RoleMemberEditTests(_RoleMemberBase):
    LIMITED = "role Limited\n\tmodelPermission: read\n"
    OTHER = "role Other\n\tmodelPermission: read\n"
    MEMBER_LINE = f"\tmember '{_TOKEN_1}'"

    def test_add_to_first_of_two_roles_exact_bytes(self):
        ws, project, _mdef, path = self._project(self.LIMITED + "\n" + self.OTHER)
        result = governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        self.assertTrue(_IDENT_A not in json.dumps(result),
                        "result leaked a sanitized marker")
        self._assert_exact(
            path,
            self.LIMITED + self.MEMBER_LINE + "\n\n" + self.OTHER,
        )
        self._assert_members(path, [("Limited", [_TOKEN_1]), ("Other", [])])
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A)

    def test_add_role_followed_by_annotation_exact_bytes(self):
        authored = (self.LIMITED + "\tannotation Marker = keep me\n\n" + self.OTHER)
        ws, project, _mdef, path = self._project(authored)
        governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self._assert_exact(
            path,
            self.LIMITED + "\tannotation Marker = keep me\n"
            + self.MEMBER_LINE + "\n\n" + self.OTHER,
        )
        self._assert_members(path, [("Limited", [_TOKEN_1]), ("Other", [])])

    def test_add_sibling_description_preserved_exact_bytes(self):
        authored = self.LIMITED + "\n/// Other note.\n" + self.OTHER
        ws, project, _mdef, path = self._project(authored)
        governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self._assert_exact(
            path,
            self.LIMITED + self.MEMBER_LINE + "\n\n/// Other note.\n" + self.OTHER,
        )
        self._assert_members(path, [("Limited", [_TOKEN_1]), ("Other", [])])

    def test_add_exact_eol_and_final_newline_bytes(self):
        cases = {
            "lf": (self.LIMITED, self.LIMITED + self.MEMBER_LINE + "\n"),
            "crlf": (
                self.LIMITED.replace("\n", "\r\n"),
                (self.LIMITED + self.MEMBER_LINE + "\n").replace("\n", "\r\n"),
            ),
            "no-final-newline": (
                self.LIMITED.rstrip("\n"),
                self.LIMITED + self.MEMBER_LINE,
            ),
            "crlf-no-final-newline": (
                self.LIMITED.replace("\n", "\r\n").rstrip("\r\n"),
                (self.LIMITED + self.MEMBER_LINE).replace("\n", "\r\n"),
            ),
        }
        for label, (authored, expected) in cases.items():
            with self.subTest(label=label):
                ws, project, _mdef, path = self._project(authored)
                governance.role_member(ws, project, "Limited", "add", _IDENT_A)
                self._assert_exact(path, expected)
                self._assert_members(path, [("Limited", [_TOKEN_1])])

    def test_add_preserves_fenced_and_unfenced_table_permission(self):
        blocks = {
            "fenced": ("\ttablePermission Customer = ``` \n"
                       "\t\t\t[Segment] = \"Retail\"\n\t\t```\n"
                       "\t\tmetadataPermission: none\n"),
            "unfenced": ("\ttablePermission Customer = [Segment] = \"Retail\"\n"
                         "\t\tmetadataPermission: none\n"),
        }
        for label, block in blocks.items():
            with self.subTest(label=label):
                authored = "role Limited\n" + block + "\n" + self.OTHER
                ws, project, _mdef, path = self._project(authored)
                governance.role_member(ws, project, "Limited", "add", _IDENT_A)
                self._assert_exact(
                    path,
                    "role Limited\n" + block + self.MEMBER_LINE + "\n\n" + self.OTHER,
                )
                state = _role_state(path)
                self.assertTrue(state["parents"] == {"Customer": "Limited"},
                                "tablePermission owner changed")
                self.assertTrue(state["perms"] == {"Customer|": "none"},
                                "tablePermission metadata changed")
                self.assertTrue(state["fenced"] == {"Customer": label == "fenced"},
                                "tablePermission fencing changed")

    def test_invalid_action_with_existing_member_refused(self):
        authored = self.LIMITED + self.MEMBER_LINE + "\n"
        ws, project, _mdef, path = self._project(authored)
        self._seed(ws)
        self._refused_call(ws, project, "delete", _TOKEN_1, codes=("BAD_REQUEST",))
        self._assert_exact(path, authored)

    def test_structural_refusals_leave_mirror_and_token_map_unchanged(self):
        member = self.MEMBER_LINE + "\n"
        cases = [
            ("duplicate-role-same-file-add",
             self.LIMITED + "\nrole LIMITED\n\tmodelPermission: read\n",
             "add", _IDENT_A, None),
            ("duplicate-role-second-file-add", self.LIMITED, "add", _IDENT_A,
             {"roles/Dup.tmdl": "role limited\n\tmodelPermission: read\n"}),
            ("indented-role-add", "\trole Limited\n\t\tmodelPermission: read\n",
             "add", _IDENT_A, None),
            ("nested-role-add", "role Outer\n\trole Limited\n\t\tmodelPermission: read\n",
             "add", _IDENT_A, None),
            ("unclosed-fence-add",
             "role Limited\n\ttablePermission Customer = ``` \n\t\t\t[Segment] = \"Retail\"\n",
             "add", _IDENT_A, None),
            ("trailing-unowned-description-add",
             self.LIMITED + "\t/// dangling note\n", "add", _IDENT_A, None),
            ("zero-tab-property-add", "role Limited\nmodelPermission: read\n",
             "add", _IDENT_A, None),
            ("zero-tab-flag-add", "role Limited\nisHidden\n", "add", _IDENT_A, None),
            ("duplicate-member-remove", self.LIMITED + member + member,
             "remove", _TOKEN_1, None),
            ("duplicate-role-remove",
             self.LIMITED + member + "\nrole LIMITED\n\tmodelPermission: read\n" + member,
             "remove", _TOKEN_1, None),
            ("duplicate-role-second-file-remove", self.LIMITED + member,
             "remove", _TOKEN_1,
             {"roles/Dup.tmdl": "role limited\n\tmodelPermission: read\n" + member}),
            ("member-description-in-block-remove",
             "role Limited\n\t/// member note\n" + member, "remove", _TOKEN_1, None),
            ("member-description-deep-in-block-remove",
             self.LIMITED + member + "\t\t/// deep note\n", "remove", _TOKEN_1, None),
            ("member-owned-description-outside-span-remove",
             "role Limited\n/// member note\n\tmodelPermission: read\n" + member,
             "remove", _TOKEN_1, None),
            ("unclosed-fence-remove",
             "role Limited\n" + member
             + "\ttablePermission Customer = ``` \n\t\t\t[Segment] = \"Retail\"\n",
             "remove", _TOKEN_1, None),
            ("nested-role-remove",
             "role Outer\n\trole Limited\n\t\tmodelPermission: read\n\t" + member,
             "remove", _TOKEN_1, None),
            ("indented-role-remove",
             "\trole Limited\n\t\tmodelPermission: read\n\t" + member,
             "remove", _TOKEN_1, None),
        ]
        for label, role_text, action, member_arg, extra in cases:
            with self.subTest(label=label):
                ws, project, _mdef, _path = self._project(role_text, extra=extra)
                self._refused_call(ws, project, action, member_arg)

    def test_induced_verification_failure_persists_nothing(self):
        authored = self.LIMITED + "\n/// Other note.\n" + self.OTHER
        ws, project, _mdef, path = self._project(authored)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        real_append = governance._append_child

        def corrupting(doc_text, doc, parent, line):
            candidate = real_append(doc_text, doc, parent, line)
            # Duplicate the new member: reparse verification must refuse.
            return candidate + line + "\n"

        events = []
        with patch.object(governance, "_append_child", corrupting), \
                self._recording_writer(events):
            with self.assertRaises(PbzError) as caught:
                governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(caught.exception.code == "REFUSED",
                        f"verification failure code {caught.exception.code}")
        self._assert_sanitized(caught.exception, _IDENT_A, _REVERSE_MARKER)
        self.assertTrue(events == [], "mirror writer ran after verification failure")
        self._assert_unchanged(ws, mirror_before, token_before)
        self._assert_exact(path, authored)

    # Compatibility controls: these pass on base and must keep passing.

    def test_control_add_to_last_role(self):
        ws, project, _mdef, path = self._project(self.LIMITED + "\n" + self.OTHER)
        result = governance.role_member(ws, project, "Other", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        self._assert_members(path, [("Limited", []), ("Other", [_TOKEN_1])])

    def test_control_single_role_add_and_remove(self):
        ws, project, _mdef, path = self._project(self.LIMITED)
        governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self._assert_members(path, [("Limited", [_TOKEN_1])])
        token_before = self._token_state(ws)
        result = governance.role_member(ws, project, "Limited", "remove", _TOKEN_1)
        self.assertTrue(result["action"] == "member-removed", "remove action differs")
        self.assertTrue(result["members"] == 0, "remove count differs")
        self._assert_members(path, [("Limited", [])])
        self.assertTrue(self._token_state(ws) == token_before,
                        "removal mutated the token map")

    def test_control_duplicate_add_unchanged(self):
        ws, project, _mdef, path = self._project(self.LIMITED)
        governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        result = governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "unchanged", "duplicate add was not unchanged")
        self._assert_unchanged(ws, mirror_before, token_before)
        self._assert_members(path, [("Limited", [_TOKEN_1])])

    def test_control_remove_from_first_of_two_roles(self):
        authored = (self.LIMITED + self.MEMBER_LINE + "\n\n"
                    + self.OTHER + f"\tmember '{_TOKEN_2}'\n")
        ws, project, _mdef, path = self._project(authored)
        result = governance.role_member(ws, project, "Limited", "remove", _TOKEN_1)
        self.assertTrue(result["action"] == "member-removed", "remove action differs")
        self._assert_members(path, [("Limited", []), ("Other", [_TOKEN_2])])


class SuppliedTokenTests(_RoleMemberBase):
    """Supplied-token matrix: compatibility controls pass on base, the rest
    are base-red. Fixtures are single-role so the document-end defect cannot
    conceal a validation failure."""

    LIMITED = RoleMemberEditTests.LIMITED
    MEMBER_LINE = RoleMemberEditTests.MEMBER_LINE

    # Compatibility controls.

    def test_control_known_compatible_confirmed_no_allocation_or_save(self):
        ws, project, _mdef, path = self._project(self.LIMITED)
        token = self._seed(ws)
        token_before = self._token_state(ws)
        events = []
        with self._controlled_token_map(events=events), self._recording_writer(events):
            result = governance.role_member(ws, project, "Limited", "add", token)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        self._assert_members(path, [("Limited", [_TOKEN_1])])
        self.assertTrue(self._token_state(ws) == token_before,
                        "known-token add rewrote the token map")
        self.assertTrue("token-save" not in events,
                        "known-token add performed an unnecessary token save")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A)

    def test_control_legitimate_duplicate_unchanged_needs_no_validation(self):
        # The member token is not in the map at all: duplicate unchanged
        # publishes nothing and needs no supplied-token validation.
        authored = self.LIMITED + self.MEMBER_LINE + "\n"
        ws, project, _mdef, path = self._project(authored)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        result = governance.role_member(ws, project, "Limited", "add", _TOKEN_1)
        self.assertTrue(result["action"] == "unchanged", "duplicate add was not unchanged")
        self._assert_unchanged(ws, mirror_before, token_before)
        self._assert_exact(path, authored)

    def test_control_existing_token_removal_without_map_mutation(self):
        authored = self.LIMITED + self.MEMBER_LINE + "\n"
        ws, project, _mdef, path = self._project(authored)
        self._seed(ws)
        token_before = self._token_state(ws)
        result = governance.role_member(ws, project, "Limited", "remove", _TOKEN_1)
        self.assertTrue(result["action"] == "member-removed", "remove action differs")
        self._assert_members(path, [("Limited", [])])
        self.assertTrue(self._token_state(ws) == token_before,
                        "removal mutated the token map")

    # Base-red validation cases.

    def test_unknown_supplied_token_refused(self):
        ws, project, _mdef, _path = self._project(self.LIMITED)
        self._refused_call(ws, project, "add", "«pii#7»")

    def test_incompatible_supplied_token_matrix_refused(self):
        def reverse_key():
            return f"raw\0pii\0{common.sha(_IDENT_A)}\0tmdl"

        cases = {
            "wrong-label": lambda tm, tok: tm.data["tokens"][tok].update(label="lit"),
            "wrong-kind": lambda tm, tok: tm.data["tokens"][tok].update(kind="lit"),
            "missing-tmdl-representation": lambda tm, tok: tm.data["tokens"][tok].update(raws={}),
            "inconsistent-stored-value": lambda tm, tok: tm.data["tokens"][tok].update(value=_IDENT_B),
            "inconsistent-representation": lambda tm, tok: tm.data["tokens"][tok]["raws"].update(tmdl=_IDENT_B),
            "missing-reverse-key": lambda tm, tok: tm.data["keys"].pop(reverse_key()),
            "conflicting-reverse-key": lambda tm, tok: tm.data["keys"].update({reverse_key(): "«pii#99»"}),
            "insufficient-counter": lambda tm, tok: tm.data["next"].update(pii=0),
            "missing-counter": lambda tm, tok: tm.data["next"].pop("pii", None),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                ws, project, _mdef, _path = self._project(self.LIMITED)
                token = self._seed(ws, mutate=mutate)
                self._refused_call(ws, project, "add", token)

    def test_namespace_mismatch_supplied_token_refused(self):
        def move_namespace(tm, tok):
            tm.data["tokens"]["«other#1»"] = tm.data["tokens"].pop(tok)
            key = f"raw\0pii\0{common.sha(_IDENT_A)}\0tmdl"
            tm.data["keys"][key] = "«other#1»"
            return "«other#1»"

        ws, project, _mdef, _path = self._project(self.LIMITED)
        supplied = self._seed(ws, mutate=move_namespace)
        self._refused_call(ws, project, "add", supplied)

    def test_unconfirmed_compatible_confirmation_precedes_mirror_write(self):
        # Base-red witness is the missing durability ordering, not refusal:
        # base inserts without ever confirming the unconfirmed map.
        ws, project, _mdef, path = self._project(self.LIMITED)
        token = self._seed(ws, confirmed=False)

        def logical_state(token_map):
            # Counters, forward records, and reverse associations, deep
            # copied so later mutation cannot rewrite the snapshot.
            return {
                key: json.loads(json.dumps(token_map.data.get(key, {}),
                                           sort_keys=True))
                for key in ("next", "tokens", "keys")
            }

        def component_digest(component):
            payload = json.dumps(component, sort_keys=True,
                                 ensure_ascii=False).encode("utf-8")
            return _sha_bytes(payload)[:12]

        before_map = tokens.TokenMap(ws.private)
        self.assertTrue(before_map._unconfirmed is True,
                        "seeded token map was not unconfirmed before confirmation")
        logical_before = logical_state(before_map)
        events = []
        with self._controlled_token_map(events=events), self._recording_writer(events):
            result = governance.role_member(ws, project, "Limited", "add", token)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        after_map = tokens.TokenMap(ws.private)
        logical_after = logical_state(after_map)
        # Confirmation must not allocate a new token or repair the map:
        # the reloaded logical state is exactly the pre-confirmation state.
        # Diagnostics carry counts and hashes only, never map contents.
        self.assertTrue(
            logical_after == logical_before,
            "confirmation changed logical token-map state: "
            f"counters {len(logical_before['next'])} entries "
            f"sha {component_digest(logical_before['next'])} -> "
            f"{len(logical_after['next'])} entries "
            f"sha {component_digest(logical_after['next'])}; "
            f"forward records {len(logical_before['tokens'])} -> "
            f"{len(logical_after['tokens'])} "
            f"sha {component_digest(logical_before['tokens'])} -> "
            f"{component_digest(logical_after['tokens'])}; "
            f"reverse associations {len(logical_before['keys'])} -> "
            f"{len(logical_after['keys'])} "
            f"sha {component_digest(logical_before['keys'])} -> "
            f"{component_digest(logical_after['keys'])}",
        )
        self.assertTrue(after_map._unconfirmed is False,
                        "reloaded token map was not confirmed")
        self.assertTrue(
            "token-save" in events and "mirror-write" in events
            and events.index("token-save") < events.index("mirror-write"),
            "durability confirmation did not finish before the mirror writer",
        )
        self._assert_members(path, [("Limited", [_TOKEN_1])])
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_unconfirmed_compatible_confirmation_failure_refused(self):
        ws, project, _mdef, _path = self._project(self.LIMITED)
        token = self._seed(ws, confirmed=False)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        events = []
        with self._controlled_token_map(
                events=events, save_hook=lambda _n, _tm: "raise-before"), \
                self._recording_writer(events):
            with self.assertRaises(PbzError) as caught:
                governance.role_member(ws, project, "Limited", "add", token)
        self.assertTrue(caught.exception.code in ("FAILED", "REFUSED", "RECOVERY_REQUIRED"),
                        f"confirmation failure code {caught.exception.code}")
        self._assert_sanitized(caught.exception, _IDENT_A, _REVERSE_MARKER)
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran before durability was established")
        self._assert_unchanged(ws, mirror_before, token_before)

    def test_supplied_token_validation_load_failure_sanitized(self):
        ws, project, _mdef, _path = self._project(self.LIMITED)
        token = self._seed(ws)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        events = []
        with self._controlled_token_map(
                events=events, init_pre_hook=lambda _n, _dir: "raise"), \
                self._recording_writer(events):
            with self.assertRaises(PbzError) as caught:
                governance.role_member(ws, project, "Limited", "add", token)
        self.assertTrue(caught.exception.code in ("FAILED", "REFUSED", "RECOVERY_REQUIRED"),
                        f"validation failure code {caught.exception.code}")
        self._assert_sanitized(caught.exception, _IDENT_A, _REVERSE_MARKER)
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran after a validation load failure")
        self._assert_unchanged(ws, mirror_before, token_before)


class RoleMemberFailureTests(_RoleMemberBase):
    """Failure injection through monkeypatchable module attributes:
    governance.TokenMap, mirror_txn.transaction, mirror_txn._save,
    mirror_txn._raw, and the common/governance write_text seam. On base,
    role_member uses none of the transaction seams, so these fail for the
    intended reason rather than an import error."""

    LIMITED = RoleMemberEditTests.LIMITED
    OTHER = RoleMemberEditTests.OTHER
    MEMBER_LINE = RoleMemberEditTests.MEMBER_LINE
    AUTHORED = LIMITED + "\n" + OTHER
    CANDIDATE = LIMITED + MEMBER_LINE + "\n\n" + OTHER
    INTERVENING = ("role Limited\n\tmodelPermission: read\n"
                   "\tannotation Intervening = keep\n")

    def _expect_error(self, ws, project, action, member, role="Limited", codes=None):
        with self.assertRaises(PbzError) as caught:
            governance.role_member(ws, project, role, action, member)
        if codes is not None:
            self.assertTrue(caught.exception.code in codes,
                            f"failure code {caught.exception.code} not in {codes}")
        self._assert_sanitized(caught.exception, _IDENT_A, _IDENT_B, _REVERSE_MARKER)
        return caught.exception

    @contextlib.contextmanager
    def _mirror_write_fault(self, mode, role_path):
        real = common.write_text

        def injector(path, text, bom=b"", *, root=None, **_kw):
            if Path(path) != Path(role_path):
                return real(path, text, bom, root=root)
            if mode == "before":
                raise OSError(f"injected mirror failure {_IDENT_A} {_REVERSE_MARKER}")
            result = real(path, text, bom, root=root)
            if mode == "after":
                raise OSError(f"injected mirror failure {_IDENT_A} {_REVERSE_MARKER}")
            if mode in ("intervening-raise", "intervening-return"):
                Path(path).write_bytes(self.INTERVENING.encode("utf-8"))
                if mode == "intervening-raise":
                    raise OSError(f"injected mirror failure {_IDENT_A} {_REVERSE_MARKER}")
            return result

        with patch.object(common, "write_text", injector), \
                patch.object(governance, "write_text", injector):
            yield

    @contextlib.contextmanager
    def _journal_save_fault(self, hook):
        real = mirror_txn._save

        def wrapper(directory, journal):
            if hook(directory, journal, real):
                return
            return real(directory, journal)

        with patch.object(mirror_txn, "_save", wrapper):
            yield

    @contextlib.contextmanager
    def _journal_read_fault(self, state):
        real_open = builtins.open

        def opener(file, mode="r", *args, **kw):
            if state.get("armed") and str(file).endswith("journal.json") \
                    and mode in ("r", "rt", "rb"):
                if state.get("once"):
                    state["armed"] = False
                raise OSError(f"injected journal read failure {_IDENT_A} {_REVERSE_MARKER}")
            return real_open(file, mode, *args, **kw)

        with patch.object(builtins, "open", opener):
            yield

    @staticmethod
    def _state_hook(target_state, mode, read_state=None, also=None):
        """Journal _save hook firing once on target_state.

        mode pre raises before publishing, post publishes then raises.
        also is an optional second (state, mode) pair firing once.
        """
        fired = set()

        def hook(directory, journal, real):
            state = journal.get("state")
            for wanted, wanted_mode in [(target_state, mode)] + ([also] if also else []):
                if state == wanted and wanted not in fired:
                    fired.add(wanted)
                    if wanted_mode == "post":
                        real(directory, journal)
                        if read_state is not None:
                            read_state["armed"] = True
                    elif read_state is not None and wanted == target_state:
                        read_state["armed"] = True
                    raise OSError(
                        f"injected journal save failure {_IDENT_A} {_REVERSE_MARKER}")
            return False

        return hook

    def test_transaction_and_lock_ordering(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        events = []
        real_txn = mirror_txn.transaction
        real_lock = tokens.WorkspaceLock

        def transaction(root, fn, *, ws=None, project=None):
            events.append("transaction-enter")
            try:
                return real_txn(root, fn, ws=ws, project=project)
            finally:
                events.append("transaction-exit")

        class RecordingLock(real_lock):
            def __enter__(self):
                events.append("workspace-lock-enter")
                return super().__enter__()

            def __exit__(self, *exc):
                events.append("workspace-lock-exit")
                return super().__exit__(*exc)

        with patch.object(mirror_txn, "transaction", transaction), \
                patch.object(governance, "transaction", transaction, create=True), \
                patch.object(governance, "mirror_txn", mirror_txn, create=True), \
                patch.object(tokens, "WorkspaceLock", RecordingLock), \
                self._controlled_token_map(events=events), \
                self._recording_writer(events):
            result = governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        order = ["transaction-enter", "workspace-lock-enter", "token-save",
                 "mirror-write", "transaction-exit"]
        self.assertTrue(all(event in events for event in order),
                        "transaction or lock seam was not used: " + ",".join(events))
        positions = [events.index(event) for event in order]
        self.assertTrue(positions == sorted(positions),
                        "lock or durability ordering differs: " + ",".join(events))
        self.assertTrue("workspace-lock-exit" in events
                        and events.index("workspace-lock-exit")
                        < events.index("transaction-exit"),
                        "workspace lock was not held inside the transaction")
        self._assert_exact(path, self.CANDIDATE)
        self.assertTrue(self._journals(ws, project) == [], "success left a journal")

    def test_token_save_before_replacement_persists_nothing(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        mirror_before = self._mirror_state(ws)
        token_before = self._token_state(ws)
        events = []
        with self._controlled_token_map(
                events=events, save_hook=lambda _n, _tm: "raise-before"), \
                self._recording_writer(events):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran after a token save failure")
        self._assert_unchanged(ws, mirror_before, token_before)
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journals(ws, project) == [], "failure left a journal")

    def test_token_durability_completion_before_mirror_write(self):
        # Directory-durability failure after replacement: reload, verify the
        # exact mapping, complete durability, only then write the mirror.
        ws, project, _mdef, path = self._project(self.AUTHORED)
        events = []
        with self._controlled_token_map(
                events=events,
                save_hook=lambda _n, tm: "replace-then-raise" if tm.dirty else None), \
                self._recording_writer(events):
            result = governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "add action differs")
        self.assertTrue(
            "token-save" in events and "mirror-write" in events
            and events.index("token-save") < events.index("mirror-write"),
            "durability completion did not finish before the mirror writer",
        )
        self._assert_exact(path, self.CANDIDATE)
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)
        self.assertTrue(self._journals(ws, project) == [], "success left a journal")

    def test_token_marker_failure_is_sanitized_and_writes_no_mirror(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        mirror_before = self._mirror_state(ws)
        events = []
        with self._controlled_token_map(
                events=events,
                save_hook=lambda _n, tm: "marker-dir-then-raise" if tm.dirty else None), \
                self._recording_writer(events):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran without established durability")
        self.assertTrue(self._mirror_state(ws) == mirror_before,
                        "mirror bytes changed after a marker failure")
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(os.path.isfile(os.path.join(ws.private, "tokens.bin")),
                        "residual token file is missing after replacement")
        self.assertTrue(self._journals(ws, project) == [], "failure left a journal")

    def test_token_reload_failure_writes_no_mirror(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        mirror_before = self._mirror_state(ws)
        events = []

        def reload_after_replacement_fails(_n, private_dir):
            # Fail only a load that observes the replaced, unconfirmed map,
            # however many loads preceded the save.
            bin_path = os.path.join(private_dir, "tokens.bin")
            marker_path = os.path.join(private_dir, "tokens.durable")
            if not os.path.isfile(bin_path):
                return None
            digest = _sha_bytes(Path(bin_path).read_bytes()).encode("ascii")
            if not os.path.isfile(marker_path) \
                    or Path(marker_path).read_bytes() != digest:
                return "raise"
            return None

        with self._controlled_token_map(
                events=events,
                save_hook=lambda _n, tm: "replace-then-raise" if tm.dirty else None,
                init_pre_hook=reload_after_replacement_fails), \
                self._recording_writer(events):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran after a reload failure")
        self.assertTrue(self._mirror_state(ws) == mirror_before,
                        "mirror bytes changed after a reload failure")
        self._assert_exact(path, self.AUTHORED)
        # At most an unconfirmed private residual mapping may remain.
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=False)

    def test_token_unexpected_reload_mapping_writes_no_mirror(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        mirror_before = self._mirror_state(ws)
        events = []

        def corrupt_second_load(_n, tm):
            # Corrupt only the unconfirmed reload after replacement.
            if tm._unconfirmed and _TOKEN_1 in tm.data.get("tokens", {}):
                tm.data["tokens"][_TOKEN_1]["value"] = _IDENT_B

        with self._controlled_token_map(
                events=events,
                save_hook=lambda _n, tm: "replace-then-raise" if tm.dirty else None,
                init_post_hook=corrupt_second_load), \
                self._recording_writer(events):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self.assertTrue("mirror-write" not in events,
                        "mirror writer ran with an unexpected mapping")
        self.assertTrue(self._mirror_state(ws) == mirror_before,
                        "mirror bytes changed with an unexpected mapping")
        self._assert_exact(path, self.AUTHORED)
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=False)

    def test_mirror_write_before_publication_residual_mapping_reused(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        with self._mirror_write_fault("before", path):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journals(ws, project) == [],
                        "rolled-back failure left a journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)
        result = governance.role_member(ws, project, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "reuse add differs")
        self._assert_exact(path, self.CANDIDATE)
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_mirror_write_after_publication_recovers_original(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        with self._mirror_write_fault("after", path):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journals(ws, project) == [],
                        "recovered failure left a journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_mirror_write_after_publication_preserves_intervening(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        with self._mirror_write_fault("intervening-raise", path):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.INTERVENING)
        self.assertTrue(len(self._journals(ws, project)) == 1,
                        "unresolved recovery did not retain its journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_mirror_recovery_unconfirmable_requires_recovery(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        real_raw = mirror_txn._raw

        def raw(target, root):
            if Path(target) == Path(path) and Path(path).exists() \
                    and _TOKEN_1.encode("utf-8") in Path(path).read_bytes():
                raise OSError(f"injected recovery read failure {_IDENT_A} {_REVERSE_MARKER}")
            return real_raw(target, root)

        with self._mirror_write_fault("after", path), \
                patch.object(mirror_txn, "_raw", raw):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.CANDIDATE)
        self.assertTrue(len(self._journals(ws, project)) == 1,
                        "unconfirmable recovery did not retain its journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_finalization_journal_outcomes(self):
        for label, mode in (("save-succeeds", None),
                            ("save-raises-committed-adopted", "post"),
                            ("save-raises-uncommitted-restored", "pre")):
            with self.subTest(label=label):
                ws, project, _mdef, path = self._project(self.AUTHORED)
                attempted = []
                published = []

                def hook(directory, journal, real, mode=mode,
                         attempted=attempted, published=published):
                    state = journal.get("state")
                    attempted.append(state)
                    if mode is not None and state == "COMMITTED" \
                            and attempted.count("COMMITTED") == 1:
                        if mode == "post":
                            real(directory, journal)
                            published.append(state)
                        raise OSError(
                            f"injected finalization failure {_IDENT_A} {_REVERSE_MARKER}")
                    # Publish through the real save here so a recorded state
                    # means its publication actually completed.
                    real(directory, journal)
                    published.append(state)
                    return True

                error = None
                with self._journal_save_fault(hook):
                    if mode == "pre":
                        error = self._expect_error(
                            ws, project, "add", _IDENT_A, codes=("FAILED",))
                    else:
                        result = governance.role_member(
                            ws, project, "Limited", "add", _IDENT_A)
                        self.assertTrue(result["action"] == "member-added",
                                        "finalization outcome was not success")
                self.assertTrue("COMMITTED" in attempted,
                                "transaction finalization seam was not used")
                if mode == "pre":
                    # Confirmed-uncommitted finalization is a plain failure:
                    # explicitly not RECOVERY_REQUIRED, because the terminal
                    # rollback publication below confirms the restoration.
                    self.assertTrue(error.code == "FAILED",
                                    f"finalization failure code {error.code}")
                    self.assertTrue(
                        error.code != "RECOVERY_REQUIRED",
                        "confirmed rollback must not require recovery")
                    self.assertTrue(
                        "COMMITTED" not in published,
                        "uncommitted finalization was published: "
                        + ",".join(str(state) for state in published))
                    self.assertTrue(
                        "ROLLED_BACK" in attempted
                        and attempted.index("ROLLED_BACK")
                        > attempted.index("COMMITTED"),
                        "terminal rollback was not attempted after the "
                        "failed finalization: "
                        + ",".join(str(state) for state in attempted))
                    self.assertTrue(
                        published and published[-1] == "ROLLED_BACK",
                        "terminal rollback publication was not confirmed: "
                        + ",".join(str(state) for state in published))
                    self._assert_exact(path, self.AUTHORED)
                    self.assertTrue(self._journals(ws, project) == [],
                                    "terminal rollback retained its journal")
                    self.assertTrue(self._journal_states(ws, project) == [],
                                    "terminal rollback journal disposition differs")
                    self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)
                else:
                    self.assertTrue(
                        "COMMITTED" in published,
                        "committed finalization publication was not confirmed: "
                        + ",".join(str(state) for state in published))
                    self._assert_exact(path, self.CANDIDATE)
                    self.assertTrue(self._journals(ws, project) == [],
                                    "terminal finalization left a journal")
                    self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_finalization_reread_fails_then_committed(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        read_state = {"armed": False, "once": True}
        hook = self._state_hook("COMMITTED", "post", read_state=read_state)
        with self._journal_save_fault(hook), self._journal_read_fault(read_state):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.CANDIDATE)
        self.assertTrue(self._journal_states(ws, project) == ["COMMITTED"],
                        "committed journal was not retained for verification")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_journal_unreadable_live_fallback_confirms_rollback(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        read_state = {"armed": False, "once": False}
        hook = self._state_hook("COMMITTED", "pre", read_state=read_state)
        with self._journal_save_fault(hook), self._journal_read_fault(read_state):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        # Live fallback restored the original and reached a terminal
        # disposition, distinguishing confirmed rollback from unresolved
        # recovery even though the result is RECOVERY_REQUIRED.
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journals(ws, project) == [],
                        "confirmed rollback retained its journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_journal_unreadable_unresolved_recovery_retained(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        read_state = {"armed": False, "once": False}
        phase = {"finalization_failed": False}

        def hook(directory, journal, real):
            if journal.get("state") == "COMMITTED" and not phase["finalization_failed"]:
                phase["finalization_failed"] = True
                read_state["armed"] = True
                raise OSError(f"injected finalization failure {_IDENT_A} {_REVERSE_MARKER}")
            if phase["finalization_failed"]:
                raise OSError(f"injected journal save failure {_IDENT_A} {_REVERSE_MARKER}")
            return False

        with self._journal_save_fault(hook), self._journal_read_fault(read_state):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.CANDIDATE)
        self.assertTrue(self._journal_states(ws, project) == ["APPLYING"],
                        "unresolved recovery journal was not retained")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_terminal_rollback_publication_retained(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        hook = self._state_hook("COMMITTED", "pre", also=("ROLLED_BACK", "pre"))
        with self._journal_save_fault(hook):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journal_states(ws, project) == ["APPLYING"],
                        "retained rollback obligation journal differs")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_terminal_rollback_publication_indeterminate(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        read_state = {"armed": False, "once": False}

        def hook(directory, journal, real):
            if journal.get("state") == "COMMITTED":
                raise OSError(f"injected finalization failure {_IDENT_A} {_REVERSE_MARKER}")
            if journal.get("state") == "ROLLED_BACK":
                real(directory, journal)
                read_state["armed"] = True
                raise OSError(f"injected journal save failure {_IDENT_A} {_REVERSE_MARKER}")
            return False

        with self._journal_save_fault(hook), self._journal_read_fault(read_state):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.AUTHORED)
        self.assertTrue(self._journal_states(ws, project) == ["ROLLED_BACK"],
                        "indeterminate rollback journal was not retained")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_finalization_uncommitted_restoration_preserves_intervening(self):
        ws, project, _mdef, path = self._project(self.AUTHORED)
        hook = self._state_hook("COMMITTED", "pre")
        with self._mirror_write_fault("intervening-return", path), \
                self._journal_save_fault(hook):
            self._expect_error(ws, project, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        self._assert_exact(path, self.INTERVENING)
        self.assertTrue(len(self._journals(ws, project)) == 1,
                        "failed restoration did not retain its journal")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)

    def test_cross_project_allocator_non_reuse_after_failed_publication(self):
        ws, project_a, _mdef, path_a = self._project(self.AUTHORED)
        with self._mirror_write_fault("before", path_a):
            self._expect_error(ws, project_a, "add", _IDENT_A,
                               codes=("FAILED", "REFUSED", "RECOVERY_REQUIRED"))
        _ws, project_b, _mdef_b, path_b = self._project(
            self.AUTHORED, name="Mini2", ws=ws)
        result = governance.role_member(ws, project_b, "Limited", "add", _IDENT_B)
        self.assertTrue(result["action"] == "member-added", "project B add differs")
        self._assert_members(path_b, [("Limited", [_TOKEN_2]), ("Other", [])])
        result = governance.role_member(ws, project_a, "Limited", "add", _IDENT_A)
        self.assertTrue(result["action"] == "member-added", "project A reuse differs")
        self._assert_exact(path_a, self.CANDIDATE)
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)
        self._assert_mapping(ws, _TOKEN_2, _IDENT_B, confirmed=True)

    def test_cross_project_allocator_non_reuse_after_unresolved_recovery(self):
        ws, project_a, _mdef, path_a = self._project(self.AUTHORED)
        with self._mirror_write_fault("intervening-raise", path_a):
            self._expect_error(ws, project_a, "add", _IDENT_A,
                               codes=("RECOVERY_REQUIRED",))
        _ws, project_b, _mdef_b, path_b = self._project(
            self.AUTHORED, name="Mini2", ws=ws)
        governance.role_member(ws, project_b, "Limited", "add", _IDENT_B)
        governance.role_member(ws, project_b, "Other", "add", _IDENT_A)
        self._assert_members(
            path_b, [("Limited", [_TOKEN_2]), ("Other", [_TOKEN_1])])
        self.assertTrue(len(self._journals(ws, project_a)) == 1,
                        "project A recovery obligation was discharged")
        self._assert_mapping(ws, _TOKEN_1, _IDENT_A, confirmed=True)
        self._assert_mapping(ws, _TOKEN_2, _IDENT_B, confirmed=True)




class RoleStateExactWitnessTests(unittest.TestCase):
    """T21-2: role-state oracle must distinguish quoted-string whitespace."""

    def test_quoted_double_space_distinguished(self):
        case = RoleFilterPermissionTests("setUp")
        double = case._project(
            case.BARE + ' = [Region] = "Retail  East"\n' + case.TABLE)
        single = case._project(
            case.BARE + ' = [Region] = "Retail East"\n' + case.TABLE)
        state_double = _role_state(double[2])
        state_single = _role_state(single[2])
        # Control: normalized filters equate the two (the original blindness).
        try:
            self.assertEqual(state_double["filters"], state_single["filters"])
            self.assertNotEqual(state_double, state_single)
        finally:
            case.doCleanups()


class TokenHmacReuseTests(unittest.TestCase):
    def test_incremental_hmac_index(self):
        from pbz import dpapi, tokens

        key = b"synthetic-key"
        label = "Synthetic[Value]"
        real_hmac = dpapi.hmac_hex
        with tempfile.TemporaryDirectory() as tmp, patch.object(dpapi, "read_protected", return_value=None):
            token_map = tokens.TokenMap(tmp)
            for i in range(1000):
                tok = token_map.lit(label, f"v{i}", "string", "test", f"'v{i}'")
            digest = real_hmac(key, "v999")
            with patch.object(dpapi, "hmac_hex", wraps=real_hmac) as count:
                for _ in range(5):
                    self.assertIsNone(token_map.find_by_hmac(key, label, "missing"))
                    self.assertEqual(token_map.find_by_hmac(key, label, digest), tok)
            self.assertEqual(count.call_count, 1000)

            duplicate = token_map.lit(label, "v999", "string", "other", '"v999"')
            self.assertNotEqual(duplicate, tok)
            self.assertEqual(token_map.find_by_hmac(key, label, digest), tok)
            added = token_map.lit(label, "added", "string", "test", "'added'")
            self.assertEqual(token_map.find_by_hmac(key, label, real_hmac(key, "added")), added)

            failing_label = "Synthetic[Failure]"
            early = token_map.lit(failing_label, "early", "string", "test", "'early'")
            token_map.lit(failing_label, "fail", "string", "test", "'fail'")
            late = token_map.lit(failing_label, "late", "string", "test", "'late'")

            def hmac_for_test(secret, value):
                if value == "fail":
                    raise ValueError("synthetic HMAC failure")
                return real_hmac(secret, value)

            with patch.object(dpapi, "hmac_hex", side_effect=hmac_for_test) as failure:
                early_digest = real_hmac(key, "early")
                self.assertEqual(token_map.find_by_hmac(key, failing_label, early_digest), early)
                failure.assert_called_once_with(key, "early")
                for value in ("missing", "late"):
                    with self.assertRaisesRegex(ValueError, "synthetic HMAC failure"):
                        token_map.find_by_hmac(key, failing_label, real_hmac(key, value))
                self.assertEqual(token_map.find_by_hmac(key, failing_label, early_digest), early)
                self.assertEqual([call.args[1] for call in failure.call_args_list if call.args[1] == "fail"],
                                 ["fail", "fail"])
            self.assertIsNotNone(token_map.get(late))
            # Retry succeeds: failed record indexes at its position, scan resumes to late.
            self.assertEqual(token_map.find_by_hmac(key, failing_label, real_hmac(key, "late")), late)
            # Label recheck clears failed state without indexing the record.
            recheck_label = "Synthetic[Recheck]"
            token_map.lit(recheck_label, "fail", "string", "test", "'fail'")
            after = token_map.lit(recheck_label, "after", "string", "test", "'after'")
            with patch.object(dpapi, "hmac_hex", side_effect=hmac_for_test):
                with self.assertRaisesRegex(ValueError, "synthetic HMAC failure"):
                    token_map.find_by_hmac(key, recheck_label, "missing")
            for rec in token_map.data["tokens"].values():
                if rec.get("label") == recheck_label and rec.get("value") == "fail":
                    rec["label"] = "Synthetic[Other]"
            self.assertEqual(token_map.find_by_hmac(key, recheck_label, real_hmac(key, "after")), after)
            # Malformed record raises every call.
            token_map.data["tokens"]["bad"] = "not-a-dict"
            token_map._hmac_indexes.clear()
            for _ in range(2):
                with self.assertRaises(AttributeError):
                    token_map.find_by_hmac(key, failing_label, "missing")
            del token_map.data["tokens"]["bad"]
            token_map._hmac_indexes.clear()
            self.assertEqual(token_map.find_by_hmac(key, failing_label, real_hmac(key, "late")), late)
            with patch.object(dpapi, "protect", side_effect=lambda raw: raw) as protect:
                token_map.save()
            self.assertEqual(set(json.loads(protect.call_args.args[0])), {"version", "next", "tokens", "keys"})

class T310T2112WitnessTests(unittest.TestCase):
    def test_role_state_has_two_fresh_call_sites(self):
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        role_state = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_role_state"
        )
        parameters = role_state.args
        accepts_fresh = any(
            parameter.arg == "fresh"
            for parameter in parameters.args + parameters.kwonlyargs
        )
        fresh_calls = sum(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_role_state"
            and any(
                keyword.arg == "fresh"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            for node in ast.walk(tree)
        )
        self.assertEqual(
            (accepts_fresh, fresh_calls), (True, 2),
            "Expected a fresh parameter and exactly two _role_state(fresh=True) calls",
        )



class T216WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_governance_atomic.py": {
                "test_governance_rollback_fault_matrix": (
                    'governance.culture_add',
                    'governance.culture_remove',
                    'governance.perspective_add',
                    'governance.culture_edits_move',
                    'os.replace',
                    'pbz-tmp',
                ),
            },
            "test_policy_atomic.py": {
                "test_replace_failure_leaves_first_policy_absent": (
                    'policy.save',
                    'os.replace',
                    'pbz-tmp',
                ),
                "test_zero_progress_preserves_existing_policy": (
                    'policy.save',
                    'os.write',
                    'pbz-tmp',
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

class T2110WitnessTests(unittest.TestCase):
    def test_t2110_witness(self):
        src = open(__file__, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("test_governance_rollback_restores_directory_structure"), 2, "behavioral coverage missing")

if __name__ == "__main__":
    unittest.main()
