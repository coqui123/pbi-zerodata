"""Round 16: mirror writers refuse a junction at the mirror root before work.

Run: python tests/test_mirror_writers_root.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pbz.common import PbzError, Workspace  # noqa: E402
from pbz import control, docs, handoff, mirror  # noqa: E402
from mirror_helpers import _tiny  # noqa: E402

CANARY = b"CANARY-MIRROR-LINE\n"


class MirrorWriterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        env_patch = patch.dict(os.environ, PBZ_PRIVATE_ROOT=os.path.join(self.tmp.name, "private"))
        env_patch.start()
        self.addCleanup(env_patch.stop)
        _tiny(self.root)
        self.ws = Workspace(self.root)
        self.project = self.ws.project()

    def _junction(self, link, target):
        from _junction import make_junction
        make_junction(self, link, target)

    def _outside(self):
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        return external.name

    def _map(self, root):
        out = {}
        for cur, dirs, files in os.walk(root):
            for name in files:
                path = os.path.join(cur, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    with open(path, "rb") as handle:
                        out[path] = handle.read()
        return out

    def test_junction_at_mirror_refuses_before_work(self):
        outside = self._outside()
        with open(os.path.join(outside, "canary.txt"), "wb") as handle:
            handle.write(CANARY)
        self._junction(self.ws.mirror, outside)
        before = self._map(self.root)
        external = self._map(outside)
        for call in (
            lambda: docs.run(self.ws, self.project),
            lambda: handoff.write_packet(self.ws, "HANDOFF.md", "checklist\n", "handoffs"),
            lambda: control.output_path(self.ws, "requirements", "ledger.json"),
            lambda: mirror._write_guide(self.ws, "heuristic"),
            lambda: mirror.pull(self.ws, self.project),
        ):
            with self.assertRaises(PbzError) as caught:
                call()
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn(b"CANARY", str(caught.exception).encode())
        self.assertEqual(self._map(outside), external)
        self.assertEqual(self._map(self.root), before)
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])

    def test_junction_at_pulled_mirror_refuses_before_traversal(self):
        import shutil
        mirror.pull(self.ws, self.project)
        outside = self._outside()
        with open(os.path.join(outside, "canary.txt"), "wb") as handle:
            handle.write(CANARY)
        shutil.rmtree(self.ws.mirror)
        self._junction(self.ws.mirror, outside)
        # Count traversal at the boundary under BOTH spellings of the same
        # directory: the external target and the mirror alias. Opens of
        # children count; opening/stat-ing the root itself is legitimate
        # metadata (how the junction is detected) and does not. Enumerating
        # the root or a child counts, since that lists the external tree.
        touched = {"n": 0}
        real_open, real_scandir, real_listdir = open, os.scandir, os.listdir
        roots = [os.path.normcase(outside), os.path.normcase(self.ws.mirror)]

        def _norm(path):
            if path is None or isinstance(path, int):
                return None
            return os.path.normcase(os.path.abspath(os.fsdecode(path)))

        def counting_open(path, *args, **kwargs):
            norm = _norm(path)
            if norm is not None and any(norm.startswith(root + os.sep) for root in roots):
                touched["n"] += 1
            return real_open(path, *args, **kwargs)

        def counting_scandir(path=None):
            norm = _norm(path if path is not None else ".")
            if norm is not None and any(norm == root or norm.startswith(root + os.sep) for root in roots):
                touched["n"] += 1
            return real_scandir(path) if path is not None else real_scandir()

        def counting_listdir(path=None):
            norm = _norm(path if path is not None else ".")
            if norm is not None and any(norm == root or norm.startswith(root + os.sep) for root in roots):
                touched["n"] += 1
            return real_listdir(path) if path is not None else real_listdir()

        external = self._map(outside)
        with patch("builtins.open", counting_open), \
                patch("os.scandir", counting_scandir), \
                patch("os.listdir", counting_listdir):
            # Positive control: deliberate alias/external access must trip the
            # detector, so a zero count below is evidence, not a dead watcher.
            with open(os.path.join(self.ws.mirror, "canary.txt"), "rb") as handle:
                self.assertEqual(handle.read(), CANARY)
            self.assertGreaterEqual(touched["n"], 1)
            seen = touched["n"]
            self.assertIn("canary.txt", os.listdir(self.ws.mirror))
            self.assertGreater(touched["n"], seen)
            seen = touched["n"]
            with os.scandir(outside) as entries:
                self.assertIn("canary.txt", [entry.name for entry in entries])
            self.assertGreater(touched["n"], seen)
            touched["n"] = 0
            for force in (False, True):
                with self.assertRaises(PbzError) as caught:
                    mirror.pull(self.ws, self.project, force=force)
                self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(touched["n"], 0)
        self.assertEqual(self._map(outside), external)
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])

    def test_symlinked_guide_blocks_pull_before_mutation(self):
        outside = self._outside()
        secret = os.path.join(outside, "guide.md")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        mirror.pull(self.ws, self.project)
        guide = os.path.join(self.ws.mirror, "MIRROR.md")
        os.remove(guide)
        try:
            os.symlink(secret, guide)
        except OSError:
            self.skipTest("file symlink is unavailable")
        before = self._map(self.root)
        external = self._map(outside)
        with self.assertRaises(PbzError) as caught:
            mirror.pull(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(self._map(self.root), before)
        self.assertEqual(self._map(outside), external)
        self.assertEqual(list(Path(self.root).rglob("*.pbz-tmp")), [])

    def test_junction_under_mirror_subdirs(self):
        os.makedirs(self.ws.mirror)
        outside = self._outside()
        with open(os.path.join(outside, "canary.txt"), "wb") as handle:
            handle.write(CANARY)
        for name in ("docs", "requirements", "handoffs"):
            self._junction(os.path.join(self.ws.mirror, name), outside)
        with self.assertRaises(PbzError) as caught:
            docs.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        with self.assertRaises(PbzError) as caught:
            control.output_path(self.ws, "requirements", "ledger.json")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        with self.assertRaises(PbzError) as caught:
            handoff.write_packet(self.ws, "HANDOFF.md", "checklist\n", "handoffs")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(Path(os.path.join(outside, "canary.txt")).read_bytes(), CANARY)
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])

    def test_handoff_symlink_is_not_opened(self):
        outside = self._outside()
        secret = os.path.join(outside, "notes.md")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        os.makedirs(self.ws.mirror)
        link = os.path.join(self.ws.mirror, "HANDOFF.md")
        try:
            os.symlink(secret, link)
        except OSError:
            self.skipTest("file symlink is unavailable")
        reads = {"n": 0}
        real_open = open

        def counting(path, *args, **kwargs):
            if os.path.normcase(str(path)) == os.path.normcase(link):
                reads["n"] += 1
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", counting):
            with self.assertRaises(PbzError) as caught:
                handoff.write_packet(self.ws, "HANDOFF.md", "checklist\n", "handoffs")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(reads["n"], 0)
        seen = {"n": 0}
        with patch("builtins.open", counting):
            with open(link, "rb") as handle:
                seen["n"] = 1 if handle.read() == CANARY else 0
        self.assertEqual(seen["n"], 1)
        self.assertEqual(Path(secret).read_bytes(), CANARY)

    def test_handoff_replace_failure_rolls_back(self):
        os.makedirs(self.ws.mirror)
        real = os.replace
        calls = {"n": 0}

        def boom(src, dst):
            if str(src).endswith(".pbz-tmp"):
                calls["n"] += 1
                if calls["n"] > 1:
                    raise OSError("replace")
            return real(src, dst)

        with patch("os.replace", boom):
            with self.assertRaises(PbzError) as caught:
                handoff.write_packet(self.ws, "HANDOFF.md", "checklist\n", "handoffs")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertFalse(os.path.exists(os.path.join(self.ws.mirror, "HANDOFF.md")))
        self.assertEqual(list(Path(self.ws.mirror).rglob("*.pbz-tmp")), [])
        self.assertEqual(list(Path(self.ws.mirror).rglob("*.md")), [])

    def test_handoff_replace_failure_restores_existing_packet(self):
        from pbz import mirror_txn

        os.makedirs(self.ws.mirror)
        alias = os.path.join(self.ws.mirror, "HANDOFF.md")
        old_packet = handoff.write_packet(self.ws, "HANDOFF.md", "Original checklist\n", "handoffs")
        with open(alias, "ab") as handle:
            handle.write(b"Synthetic reviewer notes\n")
        before = self._map(self.root)
        self.assertEqual(Path(self.root, old_packet).read_bytes(), b"Original checklist\n")

        def publish():
            return handoff.write_packet(self.ws, "HANDOFF.md", "Updated checklist\n", "handoffs")

        real_replace = os.replace
        publication = []

        def observe(source, destination):
            real_replace(source, destination)
            if str(source).endswith(".pbz-tmp"):
                publication.append(destination)

        with patch("os.replace", observe):
            new_packet = os.path.join(self.root, *publish().split("/"))
        self.assertCountEqual(publication, [alias, new_packet])
        self.assertNotEqual(Path(alias).read_bytes(), before[alias])
        Path(new_packet).unlink()
        Path(alias).write_bytes(before[alias])
        self.assertEqual(self._map(self.root), before)

        real_mark = mirror_txn.mark_applied
        # The immutable packet is new, and the alias is the last current publication.
        # A post-apply fault also exercises replacing the alias with its original bytes.
        for target in publication + [None]:
            with self.subTest(destination=target, post_apply=target is None):
                faults = []
                replacements = []
                rollback_replaces = []

                def interrupt(source, destination):
                    if not faults and destination == target and str(source).endswith(".pbz-tmp"):
                        faults.append(destination)
                        raise OSError("injected handoff replacement failure")
                    real_replace(source, destination)
                    if str(source).endswith(".pbz-tmp"):
                        if faults:
                            rollback_replaces.append(destination)
                        else:
                            replacements.append(destination)

                def mark_applied(path, data):
                    real_mark(path, data)
                    if target is None and path == alias and not faults:
                        self.assertNotEqual(Path(alias).read_bytes(), before[alias])
                        faults.append(path)
                        raise OSError("injected handoff post-apply failure")

                with patch("os.replace", interrupt), patch.object(mirror_txn, "mark_applied", mark_applied):
                    with self.assertRaises(PbzError) as caught:
                        publish()
                self.assertEqual(caught.exception.code, "FAILED")
                self.assertEqual(faults, [alias if target is None else target])
                expected_publications = publication if target is None else publication[:publication.index(target)]
                self.assertEqual(replacements, expected_publications)
                self.assertEqual(rollback_replaces, [path for path in reversed(replacements) if path in before])
                self.assertEqual(self._map(self.root), before)
                self.assertEqual(list(Path(self.root).rglob("*.pbz-tmp")), [])

    def test_workspace_junction_still_writes_and_docs_succeed(self):
        real = os.path.join(self.root, "real")
        os.makedirs(real)
        _tiny(real)
        link = os.path.join(self.root, "linked")
        self._junction(link, real)
        ws = Workspace(link)
        project = ws.project()
        pulled = mirror.pull(ws, project)
        self.assertEqual(pulled["result"], "PULLED")
        doc = docs.run(ws, project)
        self.assertTrue(os.path.isfile(os.path.join(real, "pbz-workspace", "docs", "Canary.md")))
        self.assertTrue(doc["file"].endswith("Canary.md"))
        control.save(os.path.join(ws.mirror, "requirements", "ledger.json"), {"version": 1}, root=ws.mirror)
        self.assertTrue(os.path.isfile(os.path.join(real, "pbz-workspace", "requirements", "ledger.json")))


class MirrorHelpersImportTests(unittest.TestCase):
    def test_mirror_helpers_does_not_import_test_module(self):
        import subprocess
        tests_dir = os.path.dirname(os.path.abspath(__file__))
        code = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "sys.path.insert(0, %r)\n"
            "import mirror_helpers\n"
            "assert 'test_mirror_writers_root' not in sys.modules\n"
            "assert mirror_helpers._tiny.__module__ == 'mirror_helpers'\n"
        ) % (SKILL, tests_dir)
        result = subprocess.run([sys.executable, "-c", code],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class T255WitnessTests(unittest.TestCase):
    def test_t255_witness(self):
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count("test_handoff_replace_failure_restores_existing_packet"), 2, "behavioral coverage missing")

if __name__ == "__main__":
    unittest.main()
