"""memscrub --apply is human-only and one private commit. A sandbox user name is not isolation.

Run: python tests/test_memscrub_atomic.py
"""
from __future__ import annotations

import errno
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import cli, common, memscrub, policy  # noqa: E402
from pbz.common import PbzError  # noqa: E402
from test_repair_props_atomic import (  # noqa: E402
    _OpenSpy, _assert_snapshot, _assert_t22_6_write_forwarding, _snapshot,
)

_HARDLINK_CAPABILITY_ERRNOS = {errno.EPERM, errno.EXDEV, errno.EMLINK, errno.ENOSYS, errno.EOPNOTSUPP}


def _hardlink(tc, src, dst):
    """Create a hardlink, skipping only when the filesystem cannot hardlink at all.

    A missing source or an occupied destination is a fixture failure and
    propagates; only capability errors (or no os.link at all) skip.
    """
    try:
        os.link(src, dst)
    except NotImplementedError:
        tc.skipTest("hardlinks unavailable")
    except OSError as exc:
        if exc.errno in _HARDLINK_CAPABILITY_ERRNOS:
            tc.skipTest("hardlinks unavailable")
        raise


class _ReadCountingHandle:
    def __init__(self, handle, reads):
        self.handle = handle
        self.reads = reads

    def __getattr__(self, name):
        attr = getattr(self.handle, name)
        if name == "readable" or not (name.startswith("read") or name == "peek"):
            return attr

        def counted(*args, **kwargs):
            self.reads["n"] += 1
            return attr(*args, **kwargs)

        return counted

    def __enter__(self):
        self.handle.__enter__()
        return self

    def __exit__(self, *exc):
        return self.handle.__exit__(*exc)

    def __iter__(self):
        return self

    def __next__(self):
        self.reads["n"] += 1
        return next(self.handle)


def isolation_problems(out):
    if not out["isolation"]:
        return ["no isolation entries"]
    if all(item["status"] == "unverified" for item in out["isolation"]):
        return []
    return ["isolation status is not unverified"]


class _EnumerationWatch:
    def __init__(self, target):
        self.target = target
        self.count = 0
        self._listdir = os.listdir
        self._scandir = os.scandir
        self._walk = os.walk

    def _record(self, path):
        if not isinstance(path, int) and os.path.abspath(os.fsdecode(path)) == os.path.abspath(self.target):
            self.count += 1

    def listdir(self, path="."):
        self._record(path)
        return self._listdir(path)

    def scandir(self, path="."):
        self._record(path)
        return self._scandir(path)

    def walk(self, top, *args, **kwargs):
        self._record(top)
        yield from self._walk(top, *args, **kwargs)


class _FakeClassifier:
    """An indexed classifier stand-in: `key` is set and free_text returns
    the given spans verbatim and in the given order, whatever the text."""
    key = b"synthetic-key"

    def __init__(self, spans):
        self.spans = spans

    def free_text(self, text, numbers=False):
        return list(self.spans)


class MemscrubAtomicT22_4Tests(unittest.TestCase):
    def _assert_t22_4_detection(self, target, mutation, run_target, mutate, call, expected_code, *, before_run=False):
        fired = []
        refusals = []
        real = memscrub.run
        invocations = 0

        def sabotaged(ws, *args, **kwargs):
            nonlocal invocations
            invocations += 1
            selected = invocations == call
            if selected and before_run:
                fired.append(mutate(ws, *args, **kwargs))
            try:
                return real(ws, *args, **kwargs)
            except PbzError as exc:
                if selected:
                    refusals.append(exc.code)
                raise
            finally:
                if selected and not before_run:
                    fired.append(mutate(ws, *args, **kwargs))

        failure = None
        with patch.object(memscrub, "run", sabotaged):
            try:
                run_target()
            except AssertionError as exc:
                failure = exc

        self.assertEqual(refusals, [expected_code])
        self.assertEqual(fired, [True], "T22-4 sabotage did not complete")
        self.assertIsNotNone(failure, f"{target} missed T22-4 {mutation}")
        # An unrelated assertion failure does not detect this mutation.
        self.assertRegex(str(failure), f"T22-4 {mutation}")

    def _t22_4_plain_swap(self, stack, case):
        private = os.path.join(case.ws.private, "secret.md")
        swapped = None
        real_islink = os.path.islink
        real_samefile = os.path.samefile
        real_fstat = os.fstat

        def copy_in_place(src, dst, *, symlink):
            nonlocal swapped
            self.assertEqual((src, dst), (private, case.a))
            Path(dst).write_bytes(Path(src).read_bytes())
            swapped = (os.stat(dst), symlink)

        def islink(path):
            if path == case.a and swapped:
                return swapped[1]
            return real_islink(path)

        def samefile(left, right):
            if swapped and (left, right) == (case.a, private):
                return True
            return real_samefile(left, right)

        def fstat(fd):
            info = real_fstat(fd)
            if swapped and os.path.samestat(info, swapped[0]):
                # The opened plain fixture represents a handle to the private file.
                return os.stat(private)
            return info

        stack.enter_context(patch("os.link", lambda src, dst: copy_in_place(src, dst, symlink=False)))
        stack.enter_context(patch("os.symlink", lambda src, dst: copy_in_place(src, dst, symlink=True)))
        stack.enter_context(patch("os.path.islink", islink))
        stack.enter_context(patch("os.path.samefile", samefile))
        stack.enter_context(patch("os.fstat", fstat))

    def _t22_4_plain_junction(self, stack, case):
        import _junction

        link = os.path.join(case.notes, "link")
        real_reparse_link = memscrub._reparse_link
        real_realpath = os.path.realpath
        junction_target = None

        def make_plain_directory(tc, path, target):
            nonlocal junction_target
            self.assertEqual(path, link)
            junction_target = real_realpath(target)
            inner = Path(path, "inner")
            inner.mkdir(parents=True)
            (inner / "secret.md").write_bytes(Path(target, "inner", "secret.md").read_bytes())

        def reparse_link(path):
            return path == link or real_reparse_link(path)

        def realpath(path, *args, **kwargs):
            # A short Windows temp path can bypass the lexical child check.
            # Model the junction's resolved target for the boundary check too.
            if junction_target is not None and path == link:
                return junction_target
            return real_realpath(path, *args, **kwargs)

        stack.enter_context(patch.object(_junction, "make_junction", make_plain_directory))
        stack.enter_context(patch.object(memscrub, "_reparse_link", reparse_link))
        stack.enter_context(patch("os.path.realpath", realpath))

    def test_t22_4_memscrub_assertions_detect_mutations(self):
        for target, fixture, call, expected_code in (
            ("test_nonhuman_apply_writes_nothing", None, 1, "HUMAN_ONLY"),
            ("test_mid_write_restores_notes", None, 1, "FAILED"),
            ("test_swap_to_private_link_refuses_before_read", self._t22_4_plain_swap, 1, "UNSAFE_PATH"),
            ("test_swap_to_private_link_refuses_before_read", self._t22_4_plain_swap, 2, "UNSAFE_PATH"),
            ("test_intermediate_junction_refuses_before_enumeration", self._t22_4_plain_junction, 1, "UNSAFE_PATH"),
        ):
            mutations = ["private snapshot", "I/O spy"]
            if fixture == self._t22_4_plain_swap:
                mutations.append("pre-swap snapshot")
            for mutation in mutations:
                with self.subTest(target=target, call=call, mutation=mutation), ExitStack() as stack:
                    case = MemscrubAtomicTests(target)
                    stack.callback(case.doCleanups)
                    case.setUp()
                    if fixture:
                        fixture(stack, case)

                    def mutate(ws, project, memory, **kwargs):
                        if mutation in ("private snapshot", "pre-swap snapshot"):
                            path = Path(ws.private, "t22_4-extra")
                            with path.open("xb") as handle:
                                handle.write(b"synthetic")
                            return path.read_bytes() == b"synthetic"
                        if fixture == self._t22_4_plain_junction:
                            # The existing watcher misses bytes paths to the same directory.
                            with os.scandir(os.fsencode(memory)) as entries:
                                return [entry.name for entry in entries] == [b"secret.md"]
                        if fixture == self._t22_4_plain_swap:
                            with open(case.a, "rb") as handle:
                                return handle.read() == b"CANARY-PRIVATE"
                        before = b"spent 1000 hours\n"
                        with open(case.a, "r+b") as handle:
                            written = handle.write(before)
                        return written == len(before) and Path(case.a).read_bytes() == before

                    self._assert_t22_4_detection(
                        target, "private snapshot" if mutation == "pre-swap snapshot" else mutation,
                        getattr(case, target), mutate, call, expected_code,
                        before_run=mutation == "pre-swap snapshot")


class MemscrubAtomicTests(unittest.TestCase):
    def test_t22_6_memscrub_write_stub_forwards_kwargs(self):
        _assert_t22_6_write_forwarding(
            self, memscrub, "run", self.test_mid_write_restores_notes)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = common.Workspace(self.tmp.name)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.notes = os.path.join(self.tmp.name, "notes")
        os.makedirs(self.notes)
        self.a = os.path.join(self.notes, "a.md")
        self.b = os.path.join(self.notes, "b.md")
        for path in (self.a, self.b):
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("spent 1000 hours\n")
        policy.save(self.ws, {**policy.DEFAULT, "memory_dirs": [self.notes]})

    def test_invalid_utf8_is_opaque_and_writes_nothing(self):
        with open(self.b, "wb") as f:
            f.write(b"private-note\xff")
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, apply=True, human=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(caught.exception.detail, "memory file is outside approved roots")
        self.assertTrue(caught.exception.__suppress_context__)
        for path, expected in ((self.a, b"spent 1000 hours\n"), (self.b, b"private-note\xff")):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), expected)

    def test_descending_overlapping_spans_hide_full_union(self):
        clf = _FakeClassifier([(14, 16, "de"), (6, 12, "efghij"), (2, 8, "abcdef")])
        self.assertEqual(memscrub.scrub_text(">>abcdefghij--de!", clf),
                         (">>[name]--[name]!", 2))

    def test_clamped_adjacent_spans_stay_separate(self):
        clf = _FakeClassifier([(-3, 2, "ab"), (2, 9, "cd"), (10, 12, "ef")])
        self.assertEqual(memscrub.scrub_text("abcd", clf), ("[name][name]", 2))

    def test_malformed_classifier_spans_refused(self):
        for span in ((True, 3, "bc"), (0, False, "a"), ("0", 2, "ab"),
                     (0, 2.5, "ab"), (0, 2), (0, 2, None)):
            with self.subTest(span=span):
                with self.assertRaises(PbzError) as caught:
                    memscrub.scrub_text("abcd", _FakeClassifier([span]))
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "classifier spans are malformed")

    def test_nonhuman_apply_writes_nothing(self):
        before = {p: open(p, "rb").read() for p in (self.a, self.b)}
        roots = (self.ws.root, self.ws.private, self.notes)
        snapshot = _snapshot(*roots)
        with _OpenSpy() as spy, self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, apply=True, human=False)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        _assert_snapshot(self, snapshot, *roots)
        spy.assert_writes(self)
        self.assertFalse([path for path in spy.reads if Path(self.notes) in path.parents],
                         "T22-4 I/O spy: note opened before the human gate")
        self.assertEqual({p: open(p, "rb").read() for p in before}, before)
        self.assertFalse(os.path.isdir(os.path.join(self.ws.private, "memory-backup")))

    def test_mid_write_restores_notes(self):
        before = {p: open(p, "rb").read() for p in (self.a, self.b)}
        eligible = {self.a, self.b}
        real = common.write_text
        calls = {"attempted": [], "completed": [], "failed": []}

        def boom(path, *args, **kwargs):
            selected = (path.replace("\\", "/").endswith(".md")
                        and "memory-backup" not in path.replace("\\", "/"))
            if selected:
                calls["attempted"].append(path)
                if len(calls["attempted"]) > 1:
                    calls["failed"].append(path)
                    raise OSError("mid")
            result = real(path, *args, **kwargs)
            if selected:
                with open(path, "rb") as f:
                    calls["completed"].append((path, f.read()))
            return result

        roots = (self.ws.root, self.ws.private, self.notes)
        snapshot = _snapshot(*roots)
        backup = Path(self.ws.private, "memory-backup")
        with patch("pbz.common.write_text", boom), _OpenSpy() as spy:
            with self.assertRaises(PbzError) as caught:
                memscrub.run(self.ws, None, self.notes, apply=True, human=True)
        self.assertEqual(caught.exception.code, "FAILED")
        backup_dirs = ([path for path in backup.iterdir() if path.is_dir()]
                       if backup.exists() else [])
        if backup_dirs:
            self.assertEqual(len(backup_dirs), 1)
            backup_dir = backup_dirs[0]
            allowed = {backup_dir / Path(path).name: data for path, data in before.items()}
            allowed.update({backup: stat.S_IFDIR, backup_dir: stat.S_IFDIR})
            _assert_snapshot(self, snapshot, *roots, allowed_additions=allowed)
            spy.assert_writes(self, backup_dir, self.notes, backup_dir, self.notes)
        else:
            # Rollback removed the commit-created empty backup directories.
            _assert_snapshot(self, snapshot, *roots)
            backup_dir = spy.fd_writes[0].parent
            self.assertEqual(backup_dir.parent, backup)
            self.assertTrue(backup_dir.name)
            spy.assert_writes(self, backup_dir, self.notes, backup_dir, self.notes)
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual([path for path, _data in calls["completed"]],
                         calls["attempted"][:1],
                         "the first write did not complete first")
        completed_path, completed_bytes = calls["completed"][0]
        self.assertIn(completed_path, eligible)
        self.assertNotIn("memory-backup", completed_path.replace("\\", "/"))
        self.assertEqual(calls["failed"][0],
                         (eligible - {completed_path}).pop(),
                         "the failed write is not the other note")
        self.assertNotEqual(completed_bytes, before[completed_path],
                            "completed note content did not change")
        self.assertNotIn(b"1000 hours", completed_bytes,
                         "completed note content is not scrubbed")
        self.assertEqual({p: open(p, "rb").read() for p in before}, before)

    def test_short_temp_path_is_inside_approved_roots(self):
        if os.name != "nt":
            self.skipTest("8.3 short names are a Windows facility")
        import ctypes
        parent = tempfile.mkdtemp(prefix="longname_memory_")
        self.addCleanup(lambda: __import__("shutil").rmtree(parent, ignore_errors=True))
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetShortPathNameW(parent, buf, len(buf))
        if n <= 0 or os.path.normcase(buf.value) == os.path.normcase(parent):
            self.skipTest("8.3 short names are unavailable")
        notes = os.path.join(buf.value, "notes")
        os.makedirs(notes)
        note = os.path.join(notes, "a.md")
        with open(note, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("spent 1000 hours\n")
        policy.save(self.ws, {**policy.DEFAULT, "memory_dirs": [notes]})
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, notes, apply=True, human=False)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        self.assertEqual(open(note, encoding="utf-8").read(), "spent 1000 hours\n")

    def test_username_alone_does_not_configure_isolation(self):
        with patch.dict(os.environ, {"USERNAME": "WDAGUtilityAccount"}):
            out = cli.cmd_doctor()
        self.assertFalse(isolation_problems(out))
        flags = {spec[0] for spec in __import__("pbz.mcp", fromlist=["mcp"]).BY_NAME["memscrub"].opts.values()}
        self.assertNotIn("--apply", flags)

    def test_substring_and_dotdot_are_not_approved(self):
        trick = os.path.join(self.tmp.name, "not", ".codex", "memories")
        os.makedirs(trick)
        secret = os.path.join(trick, "note.md")
        with open(secret, "w", encoding="utf-8") as f:
            f.write("CANARY-SECRET")
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, trick, show="note.md")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-SECRET", str(caught.exception))
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="../note.md")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_symlink_show_is_unsafe_path(self):
        outside = os.path.join(self.tmp.name, "outside.md")
        with open(outside, "w", encoding="utf-8") as f:
            f.write("CANARY-OUTSIDE")
        link = os.path.join(self.notes, "leak.md")
        try:
            os.symlink(outside, link)
        except OSError:
            self.skipTest("file symlink is unavailable")
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="leak.md", human=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-OUTSIDE", str(caught.exception))

    def test_human_show_non_markdown_is_bad_request(self):
        with open(os.path.join(self.notes, "notes.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("spent 1000 hours\n")
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="notes.txt", human=True)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail,
                         "show names a Markdown (.md) file in the memory folder")

    def test_human_show_markdown_returns_scrubbed_text(self):
        out = memscrub.run(self.ws, None, self.notes, show="a.md", human=True)
        self.assertEqual(out["scrubbed_text"], "spent [count] hours\n")

    def test_human_show_missing_non_markdown_is_unsafe_path(self):
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="notes.txt", human=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_nonhuman_show_non_markdown_is_bad_request(self):
        with open(os.path.join(self.notes, "notes.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("spent 1000 hours\n")
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="notes.txt", human=False)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail,
                         "show names a Markdown (.md) file in the memory folder")

    def test_human_show_uppercase_markdown_returns_scrubbed_text(self):
        with open(os.path.join(self.notes, "upper.MD"), "w", encoding="utf-8", newline="\n") as f:
            f.write("spent 1000 hours\n")
        out = memscrub.run(self.ws, None, self.notes, show="upper.MD", human=True)
        self.assertEqual(out["scrubbed_text"], "spent [count] hours\n")

    def test_hardlinked_private_note_is_unsafe_path(self):
        other = os.path.join(self.tmp.name, "other.md")
        with open(other, "w", encoding="utf-8") as f:
            f.write("CANARY-LINK")
        linked = os.path.join(self.notes, "linked.md")
        os.link(other, linked)
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, show="linked.md", human=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-LINK", str(caught.exception))
        self.assertIn("CANARY-LINK", open(other, encoding="utf-8").read())

    def _maps(self) -> dict[str, bytes]:
        out = {}
        for root in (self.notes, self.ws.private):
            for cur, _dirs, files in os.walk(root):
                for name in files:
                    path = os.path.join(cur, name)
                    with open(path, "rb") as f:
                        out[path] = f.read()
        return out

    def test_swap_to_private_link_refuses_before_read(self):
        private = os.path.join(self.ws.private, "secret.md")
        with open(private, "wb") as f:
            f.write(b"CANARY-PRIVATE")
        with open(self.a, "rb") as handle:
            original = handle.read()
        real_open = open

        roots = (self.ws.root, self.ws.private, self.notes)

        def run_kind(kind: str) -> None:
            done = {"n": 0}
            reads = {"n": 0}
            swapped_link = None
            snapshot = _snapshot(*roots)
            spy = _OpenSpy()

            def watch(path, *args, **kwargs):
                nonlocal swapped_link
                mode = args[0] if args else kwargs.get("mode", "r")
                if not done["n"] and os.path.abspath(str(path)) == os.path.abspath(self.a) and "rb" in str(mode):
                    done["n"] = 1
                    spy.close()
                    os.remove(path)
                    try:
                        if kind == "hardlink":
                            os.link(private, path)
                        else:
                            os.symlink(private, path)
                    except OSError:
                        with real_open(path, "wb") as restored:
                            restored.write(original)
                        raise
                    swapped_link = os.lstat(path)
                    if stat.S_ISLNK(swapped_link.st_mode):
                        snapshot[Path(self.a)] = os.readlink(path)
                    else:
                        snapshot[Path(self.a)] = (
                            swapped_link.st_dev, swapped_link.st_ino, swapped_link.st_nlink)
                    stack.enter_context(spy)
                    return _ReadCountingHandle(real_open(path, "rb"), reads)
                return real_open(path, *args, **kwargs)

            with open(private, "rb") as handle:
                before_private = handle.read()
            try:
                try:
                    with ExitStack() as stack:
                        stack.enter_context(patch("builtins.open", watch))
                        stack.enter_context(spy)
                        with self.assertRaises(PbzError) as caught:
                            memscrub.run(self.ws, None, self.notes, apply=True, human=True)
                except OSError:
                    if kind == "symlink":
                        self.skipTest("file symlink is unavailable")
                    raise

                self.assertTrue(done["n"])
                self.assertEqual(reads["n"], 0, "T22-4 I/O spy: swapped handle read")
                _assert_snapshot(self, snapshot, *roots, swapped_note=Path(self.a))
                spy.assert_writes(self)
                protected = {Path(self.a), Path(private)}
                self.assertEqual([path for path in spy.reads if path in protected], [Path(self.a)],
                                 "T22-4 I/O spy: unexpected open of swapped note or private target")
                self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                self.assertNotIn("CANARY-PRIVATE", str(caught.exception))
                self.assertTrue(os.path.samestat(os.lstat(self.a), swapped_link))
                self.assertEqual(os.path.islink(self.a), kind == "symlink")
                self.assertTrue(os.path.samefile(self.a, private))
                self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "memory-backup")))
                with open(private, "rb") as handle:
                    self.assertEqual(handle.read(), before_private)
                with open(self.b, "rb") as handle:
                    self.assertEqual(handle.read(), b"spent 1000 hours\n")
            finally:
                if os.path.lexists(self.a):
                    os.remove(self.a)
                with real_open(self.a, "wb") as restored:
                    restored.write(original)
            with open(self.a, "rb") as handle:
                self.assertEqual(handle.read(), original)

        run_kind("hardlink")
        run_kind("symlink")

    def test_read_guard_counts_alternate_reads(self):
        content = b"synthetic note\n"
        path = os.path.join(self.tmp.name, "read-probe.txt")
        with open(path, "wb") as handle:
            handle.write(content)

        for operation in ("read", "readinto", "readline", "readlines",
                          "read1", "readinto1", "peek", "iteration"):
            with self.subTest(operation=operation):
                reads = {"n": 0}
                with open(path, "rb") as handle:
                    guarded = _ReadCountingHandle(handle, reads)
                    if operation == "iteration":
                        self.assertEqual(next(iter(guarded)), content)
                    elif not hasattr(handle, operation):
                        continue
                    elif operation in ("readinto", "readinto1"):
                        buffer = bytearray(len(content))
                        self.assertEqual(getattr(guarded, operation)(buffer), len(content))
                        self.assertEqual(buffer, content)
                    elif operation == "readlines":
                        self.assertEqual(guarded.readlines(), [content])
                    else:
                        self.assertEqual(getattr(guarded, operation)(), content)
                self.assertEqual(reads["n"], 1)

    def test_intermediate_junction_refuses_before_enumeration(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from _junction import make_junction
        outside = os.path.join(self.tmp.name, "outside")
        inner = os.path.join(outside, "inner")
        os.makedirs(inner)
        secret = os.path.join(inner, "secret.md")
        with open(secret, "wb") as f:
            f.write(b"CANARY-JUNCTION")
        link = os.path.join(self.notes, "link")
        make_junction(self, link, outside)
        memory = os.path.join(link, "inner")
        watch = _EnumerationWatch(memory)
        roots = (self.ws.root, self.ws.private, self.notes)
        snapshot = _snapshot(*roots)
        with patch("os.listdir", watch.listdir), patch("os.scandir", watch.scandir), _OpenSpy() as spy:
            with self.assertRaises(PbzError) as caught:
                memscrub.run(self.ws, None, memory, apply=True, human=False)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        _assert_snapshot(self, snapshot, *roots)
        self.assertEqual(watch.count, 0, "T22-4 I/O spy: junction was enumerated")
        spy.assert_writes(self)
        self.assertFalse([path for path in spy.reads
                          if Path(link) in path.parents or Path(outside) in path.parents],
                         "T22-4 I/O spy: junction contents opened")
        self.assertEqual(open(secret, "rb").read(), b"CANARY-JUNCTION")
        self.assertFalse(os.path.isdir(os.path.join(self.ws.private, "memory-backup")))

    def test_human_gate_refuses_hardlinked_note(self):
        other = os.path.join(self.ws.private, "early.md")
        with open(other, "wb") as f:
            f.write(b"CANARY-EARLY")
        _hardlink(self, other, os.path.join(self.notes, "early.md"))
        with self.assertRaises(PbzError) as caught:
            memscrub.run(self.ws, None, self.notes, apply=True, human=False)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-EARLY", str(caught.exception))

    def test_isolation_problems_flags_empty_isolation(self):
        self.assertTrue(isolation_problems({"isolation": []}))

    def test_enumeration_watch_records_os_walk(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "child"))
            watch = _EnumerationWatch(root)
            with patch("os.listdir", watch.listdir), patch("os.scandir", watch.scandir):
                list(os.walk(root))
            self.assertGreater(watch.count, 0)

    def test_enumeration_watch_records_listdir(self):
        with tempfile.TemporaryDirectory() as target:
            watch = _EnumerationWatch(target)
            with patch("os.listdir", watch.listdir):
                os.listdir(target)
            self.assertEqual(watch.count, 1)

    def test_mcp_memscrub_counts_only_no_note_text(self):
        import json
        from contextlib import redirect_stdout
        from unittest.mock import patch
        note = os.path.join(self.notes, "spent.md")
        with open(note, "w", encoding="utf-8") as f:
            f.write("spent 1000 hours on CANARY-NOTE")

        def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
            fake_bounded.calls.append(command)
            out_buf = __import__("io").StringIO()
            with redirect_stdout(out_buf):
                code = cli.main(command[3:])
            return code, out_buf.getvalue().encode("utf-8"), None
        fake_bounded.calls = []

        with patch("pbz.mcp._bounded_output", fake_bounded):
            out = __import__("pbz.mcp", fromlist=["mcp"]).call_tool(
                "memscrub", {"dir": self.notes, "workspace": self.ws.root}, self.ws.root, None)
        self.assertTrue(fake_bounded.calls)
        body = json.loads(out["content"][0]["text"])
        dumped = json.dumps(body)
        self.assertIn("files_changed", body)
        self.assertNotIn("scrubbed_text", body)
        self.assertNotIn("spent 1000 hours", dumped)
        self.assertNotIn("CANARY-NOTE", dumped)


if __name__ == "__main__":
    unittest.main()
