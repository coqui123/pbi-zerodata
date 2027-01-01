"""`--spec` and sibling loaders refuse protected files before the first content byte.

Run: python tests/test_spec_input_gate.py
"""
from __future__ import annotations

import errno
import gc
import io
import json
import operator
import os
import sys
import tempfile
import unittest
import weakref
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _junction import make_junction  # noqa: E402
from pbz import cli, control, recipes, requirements, synthtest  # noqa: E402
from pbz.common import PbzError, Workspace  # noqa: E402

CANARY = b"CANARY-SPEC-SECRET"


class _HandleTracker:
    """Counts reads of one candidate file through the read routes a load can take.

    The counted routes are os.read on a recorded descriptor, and read,
    readline, readlines, read1, readinto, readinto1, peek, readall, and
    iteration on a wrapped handle, including handles reached through .raw,
    .buffer, and detach(). The counter records read attempts: it increments
    before the read is delegated. Metadata inspection does not count.

    Attribution follows the open call. A path open (a plain str or bytes
    path, or an ordinary os.PathLike value without competing descriptor
    semantics) counts by its requested path: a candidate path records the
    returned descriptor and returns a counting handle, even when a custom
    opener substitutes another descriptor for it. Any other path counts
    no reads and leaves existing recordings untouched at open time, but
    its handle is still wrapped, in a non-counting proxy, so that an
    owning close or collection of it can remove a recording for its
    descriptor. A descriptor open (a plain int, or an object the native
    opener resolves through __index__) counts only when the descriptor is
    already recorded, so an unrecorded descriptor never counts, even one
    that refers to the candidate through another name; the one exception
    is an unrecorded descriptor opened with closefd=False, which returns
    the native handle, because a borrowed handle can never close the
    descriptor. Opens of the candidate through os.open, builtins.open, or
    io.open record the returned descriptor. A descriptor leaves the
    recorded set when os.close closes it, when its owning handle closes
    or is collected, or when a failed open with closefd in effect leaves
    it closed. A directory-relative os.open is keyed against the
    directory its dir_fd designates, with a working-directory fallback
    when the directory cannot be resolved.

    Guaranteed scope: plain path and descriptor arguments, and plain int
    buffering and bool closefd values. The closefd value is converted to
    bool before the native opener validates the remaining arguments, so
    exact native conversion order for stateful argument objects, objects
    combining path and descriptor protocols, and subclasses whose
    __getitem__, __str__, __bytes__ or __fspath__ methods do not return
    the plain value are outside this test double's contract.
    """

    def __init__(self, candidate, base_watch=None):
        self.candidate = os.fsdecode(os.path.abspath(os.fspath(candidate)))
        try:
            self.candidate_real = os.path.join(
                os.path.realpath(os.path.dirname(self.candidate)),
                os.path.basename(self.candidate))
        except (OSError, NotImplementedError):
            self.candidate_real = self.candidate
        self.base_watch = base_watch
        self.count = 0
        self.fds = set()
        self._fd_tokens = {}
        self._token_seq = 0
        self._patches = []
        self._pending = {}

    def _track_fd(self, fd):
        if fd not in self.fds:
            self.fds.add(fd)
            self._token_seq += 1
            self._fd_tokens[fd] = self._token_seq
        for entry in self._pending.pop(fd, []):
            pending_raw = entry[0]()
            if pending_raw is not None and not getattr(pending_raw, "closed", False):
                entry[1][0] = self._register_finalizer(pending_raw, fd)

    def _untrack_fd(self, fd):
        self.fds.discard(fd)
        self._fd_tokens.pop(fd, None)
        self._pending.pop(fd, None)

    def _register_finalizer(self, raw, fd):
        token = self._fd_tokens.get(fd)
        if token is None:
            return None
        tokens = self._fd_tokens
        fds = self.fds

        pending = self._pending
        def _finalize():
            if tokens.get(fd) == token:
                tokens.pop(fd, None)
                fds.discard(fd)
                pending.pop(fd, None)

        return weakref.finalize(raw, _finalize)

    def __enter__(self):
        self._os_open = os.open
        self._os_read = os.read
        self._os_close = os.close
        self._open = open
        self._io_open = io.open
        self._patches = [
            patch("os.open", self._track_os_open),
            patch("os.read", self._track_os_read),
            patch("os.close", self._track_os_close),
            patch("builtins.open", self._track_open),
            patch("io.open", self._track_io_open),
        ]
        for entry in self._patches:
            entry.start()
        return self

    def __exit__(self, *exc):
        for entry in reversed(self._patches):
            entry.stop()
        return False

    def _key(self, target):
        if isinstance(target, (str, bytes, os.PathLike)):
            return os.fsdecode(os.path.abspath(os.fspath(target)))
        return None

    def _os_key(self, target, dir_fd):
        if dir_fd is None or not isinstance(target, (str, bytes, os.PathLike)):
            return self._key(target)
        raw = os.fspath(target)
        if os.path.isabs(raw):
            return None
        try:
            base = os.readlink("/proc/self/fd/%d" % dir_fd)
            joined = os.path.join(base, os.fsdecode(raw))
            return os.path.join(
                os.path.realpath(os.path.dirname(joined)),
                os.path.basename(joined))
        except (OSError, NotImplementedError):
            return None

    def _track_os_open(self, path, flags, mode=0o777, **kwargs):
        if isinstance(path, os.PathLike):
            path = os.fspath(path)
        flags = operator.index(flags)
        mode = operator.index(mode)
        dir_fd = kwargs.get("dir_fd")
        if dir_fd is not None:
            dir_fd = operator.index(dir_fd)
            kwargs["dir_fd"] = dir_fd
        fd = self._os_open(path, flags, mode, **kwargs)
        if dir_fd is None:
            matched = self._key(path) == self.candidate
        else:
            key = self._os_key(path, dir_fd)
            if key is None:
                matched = self._key(path) == self.candidate
            else:
                matched = key == self.candidate_real
        if matched:
            self._track_fd(fd)
        else:
            self._untrack_fd(fd)
        return fd

    def _track_os_close(self, fd, *args, **kwargs):
        fd = operator.index(fd)
        result = self._os_close(fd, *args, **kwargs)
        self._untrack_fd(fd)
        return result

    def _track_os_read(self, fd, n):
        fd = operator.index(fd)
        if fd in self.fds:
            self.count += 1
        if self.base_watch is not None:
            return self.base_watch(fd, n)
        return self._os_read(fd, n)

    def _wrap(self, raw, owns_fd=True, fin_box=None, counting=True):
        owns_fd = bool(owns_fd)
        if fin_box is None:
            fin_box = [None]
        tracker = self

        class Proxy:
            def __init__(self, raw):
                self._raw = raw
                self._owns_fd = owns_fd
                self._fin_box = fin_box
                self._counting = counting
                self._it = None

            def _tick(self):
                if self._counting:
                    tracker.count += 1

            def read(self, *args, **kwargs):
                self._tick()
                return self._raw.read(*args, **kwargs)

            def readline(self, *args, **kwargs):
                self._tick()
                return self._raw.readline(*args, **kwargs)

            def readlines(self, *args, **kwargs):
                self._tick()
                return self._raw.readlines(*args, **kwargs)

            def read1(self, *args, **kwargs):
                self._tick()
                return self._raw.read1(*args, **kwargs)

            def readinto(self, *args, **kwargs):
                self._tick()
                return self._raw.readinto(*args, **kwargs)

            def readinto1(self, *args, **kwargs):
                self._tick()
                return self._raw.readinto1(*args, **kwargs)

            def peek(self, *args, **kwargs):
                self._tick()
                return self._raw.peek(*args, **kwargs)

            def readall(self, *args, **kwargs):
                self._tick()
                return self._raw.readall(*args, **kwargs)

            def __iter__(self):
                self._it = iter(self._raw)
                return self

            def __next__(self):
                self._tick()
                if self._it is None:
                    self._it = iter(self._raw)
                return next(self._it)

            def close(self):
                if self._owns_fd:
                    try:
                        tracker._untrack_fd(self._raw.fileno())
                    except (OSError, ValueError):
                        pass
                return self._raw.close()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                if self._owns_fd:
                    try:
                        tracker._untrack_fd(self._raw.fileno())
                    except (OSError, ValueError):
                        pass
                return self._raw.__exit__(*args)

            def detach(self):
                child_raw = self._raw.detach()
                child = tracker._wrap(child_raw, owns_fd=self._owns_fd,
                                      fin_box=self._fin_box,
                                      counting=self._counting)
                fin = self._fin_box[0]
                if fin is not None:
                    fin.detach()
                    self._fin_box[0] = None
                    try:
                        child_fd = child_raw.fileno()
                    except (OSError, ValueError):
                        child_fd = None
                    if child_fd is not None:
                        self._fin_box[0] = tracker._register_finalizer(
                            child_raw, child_fd)
                try:
                    own_fd = child_raw.fileno()
                except (OSError, ValueError):
                    own_fd = None
                if own_fd is not None:
                    for entry in tracker._pending.get(own_fd, []):
                        if entry[1] is self._fin_box:
                            entry[0] = weakref.ref(child_raw)
                return child

            def __getattr__(self, name):
                attr = getattr(self._raw, name)
                if name in ("raw", "buffer"):
                    return tracker._wrap(attr, owns_fd=self._owns_fd,
                                          fin_box=self._fin_box,
                                         counting=self._counting)
                return attr

        return Proxy(raw)

    def _select(self, file):
        if isinstance(file, (str, bytes)):
            return file, False
        if isinstance(file, os.PathLike) and not hasattr(type(file), "__index__"):
            return os.fspath(file), False
        return file, True

    def _open_wrapped(self, opener, file, args, kwargs):
        args = list(args)
        if len(args) > 5:
            owns = bool(args[5])
            args[5] = owns
        elif "closefd" in kwargs:
            owns = bool(kwargs["closefd"])
            kwargs["closefd"] = owns
        else:
            owns = True
        selected, is_descriptor = self._select(file)
        try:
            raw = opener(selected, *args, **kwargs)
        except Exception:
            if owns:
                for known in list(self.fds):
                    try:
                        os.fstat(known)
                    except OSError as exc:
                        if exc.errno == errno.EBADF:
                            self._untrack_fd(known)
            raise
        try:
            fd = raw.fileno()
        except (OSError, ValueError):
            return raw
        if is_descriptor:
            if fd in self.fds:
                counting = True
            elif not owns:
                return raw
            else:
                counting = False
        elif self._key(selected) == self.candidate:
            self._track_fd(fd)
            counting = True
        else:
            counting = False
        proxy = self._wrap(raw, owns_fd=owns, counting=counting)
        if owns:
            proxy._fin_box[0] = self._register_finalizer(raw, fd)
            if fd not in self._fd_tokens:
                self._pending.setdefault(fd, []).append(
                    [weakref.ref(raw), proxy._fin_box])
        return proxy

    def _track_open(self, file, *args, **kwargs):
        return self._open_wrapped(self._open, file, args, kwargs)

    def _track_io_open(self, file, *args, **kwargs):
        return self._open_wrapped(self._io_open, file, args, kwargs)

def spec_of_byte_size(size: int, *, multibyte: bool = True) -> str:
    """Valid SPEC JSON serialized to exactly size UTF-8 bytes (multibyte pad)."""
    base = {"checks": [{"id": "c1", "kind": "compiles", "expr": "1"}], "pad": ""}
    overhead = len(json.dumps(base, ensure_ascii=False).encode("utf-8"))
    pad_bytes = size - overhead
    # two-byte characters distinguish byte length from character length
    pad = ("\u00e9" * (pad_bytes // 2) + ("x" if pad_bytes % 2 else "")) if multibyte else "x" * pad_bytes
    base["pad"] = pad
    text = json.dumps(base, ensure_ascii=False)
    assert len(text.encode("utf-8")) == size
    return text


SPEC = {"checks": [{"id": "c1", "kind": "compiles", "expr": "1"}]}
TASK = {"tasks": [{"id": "R1", "source": {"file": "Tasks.xlsx", "sheet": "Tasks", "cells": ["A1"]}}]}


class SpecInputGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        open(os.path.join(self.root, "Fixture.pbip"), "w", encoding="utf-8").close()
        self.ws = Workspace(self.root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        self.reads = []
        real_read = os.read

        def watch(fd, n):
            self.reads.append(fd)
            return real_read(fd, n)

        self.watch = watch

    def _file(self, path, body):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)

    def _refused(self, path):
        self.reads.clear()
        with _HandleTracker(path, self.watch) as tracker:
            with self.assertRaises(PbzError) as caught:
                control.load_spec(path, root=self.ws.root)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "refusing to read a protected specification")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(self.reads, [])
        self.assertEqual(tracker.count, 0)

    def _import_refused(self, path):
        called = []

        def protect(dest, data):
            called.append(dest)

        self.reads.clear()
        with _HandleTracker(path, self.watch) as tracker, patch("pbz.dpapi.write_protected", protect):
            with self.assertRaises(PbzError) as caught:
                requirements.import_spec(self.ws, self.project, path)
        self.assertIn(caught.exception.code, ("REFUSED", "BAD_REQUEST"))
        self.assertNotIn(b"CANARY", str(caught.exception).encode())
        self.assertEqual(called, [])
        self.assertEqual(self.reads, [])
        self.assertEqual(tracker.count, 0)
        self.assertFalse(os.path.isdir(os.path.join(self.ws.private, "requirements")))

    def test_a_control_1_loads_spec_after_short_reads(self):
        path = os.path.join(self.tmp.name, "spec.json")
        spec = {"checks": []}
        self._file(path, json.dumps(spec).encode("utf-8"))
        real_read = os.read

        def short_read(fd, n):
            return real_read(fd, min(n, 3))

        with patch("pbz.control.os.read", short_read):
            loaded = control.load_spec(path, root=self.ws.root)
        self.assertEqual(loaded, spec)

    def test_a_control_1_refuses_spec_over_cap_across_reads(self):
        path = os.path.join(self.tmp.name, "spec.json")
        self._file(path, b'{"checks": []}')
        requested_sizes = []

        def read_chunks(_fd, n):
            requested_sizes.append(n)
            if len(requested_sizes) == 1:
                return b"x" * control.SPEC_CAP
            return b"yy"[:n]

        with self.assertRaises(PbzError) as caught:
            with patch("pbz.control.os.read", read_chunks):
                control._read_spec(path, self.ws.root)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertGreaterEqual(len(requested_sizes), 2)
        self.assertEqual(requested_sizes[1], 1)

    def test_a_control_1_loads_spec_with_unpatched_read(self):
        path = os.path.join(self.tmp.name, "spec.json")
        spec = {"checks": []}
        self._file(path, json.dumps(spec).encode("utf-8"))
        self.assertEqual(control.load_spec(path, root=self.ws.root), spec)

    def test_malformed_json_is_invalid_not_local_state(self):
        path = os.path.join(self.tmp.name, "bad.json")
        self._file(path, b"{not-json CANARY-SPEC-SECRET")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "check", "--validate-only", path])
        text = buf.getvalue()
        body = json.loads(text)
        self.assertEqual(rc, 2)
        self.assertEqual(body["error"], "BAD_REQUEST")
        self.assertEqual(body["detail"], "invalid specification")
        self.assertEqual(body["outcome"]["status"], "INVALID")
        self.assertEqual(body["outcome"]["exit_code"], 2)
        self.assertNotIn("LOCAL_STATE_UNAVAILABLE", text)
        self.assertNotIn("CANARY", text)
        self.assertNotIn(path, text)

    def test_symlink_to_private_json_is_refused_unread(self):
        secret = os.path.join(self.ws.private, "hidden.json")
        self._file(secret, b'{"checks":[]} ' + CANARY)
        link = os.path.join(self.tmp.name, "via.json")
        try:
            os.symlink(secret, link)
        except OSError:
            self.skipTest("symlink unavailable")
        self._refused(link)
        self._import_refused(link)
        self.assertEqual(open(secret, "rb").read(), b'{"checks":[]} ' + CANARY)

    def test_semantic_model_and_pbz_paths_are_refused(self):
        model = os.path.join(self.project.model_dir, "spec.json")
        pbz = os.path.join(self.ws.pbz_dir, "spec.json")
        self._file(model, b'{"ok":true,"note":"CANARY-SPEC-SECRET"}')
        self._file(pbz, b'{"ok":true,"note":"CANARY-SPEC-SECRET"}')
        self._refused(model)
        self._refused(pbz)
        self._import_refused(model)
        self._import_refused(pbz)

    def test_short_path_alias_under_semantic_model_is_refused(self):
        import subprocess
        model = os.path.join(self.project.model_dir, "definition", "spec.json")
        self._file(model, b'{"ok":true,"note":"CANARY-SPEC-SECRET"}')
        script = (
            "$fso = New-Object -ComObject Scripting.FileSystemObject; "
            f"$fso.GetFile('{model.replace(chr(39), chr(39)+chr(39))}').ShortPath"
        )
        try:
            short = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", script],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            ).strip()
        except subprocess.TimeoutExpired:
            self.fail("PowerShell short-path probe timed out after 60 seconds")
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("Windows short paths are unavailable")
        if not short or "~" not in short:
            self.skipTest("Windows short paths are unavailable")
        self.assertTrue(os.path.isfile(short))
        self.assertTrue(os.path.samefile(short, model))
        self._refused(short)
        self._import_refused(short)
        self.assertEqual(open(model, "rb").read(), b'{"ok":true,"note":"CANARY-SPEC-SECRET"}')

    def test_ancestor_junction_refuses_before_read(self):
        outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(outside)
        secret = os.path.join(outside, "spec.json")
        self._file(secret, b'{"checks":[],"note":"CANARY-SPEC-SECRET"}')
        link = os.path.join(self.root, "alias")
        make_junction(self, link, outside)
        self._refused(os.path.join(link, "spec.json"))
        self._import_refused(os.path.join(link, "spec.json"))
        self.assertIn(b"CANARY-SPEC-SECRET", open(secret, "rb").read())

    def test_hardlink_refuses_before_read(self):
        plain = os.path.join(self.tmp.name, "plain.json")
        self._file(plain, b'{"checks":[]}')
        hard = os.path.join(self.tmp.name, "hard.json")
        try:
            os.link(plain, hard)
        except OSError:
            self.skipTest("hard links unavailable")
        self.assertGreater(os.lstat(plain).st_nlink, 1)
        self._refused(hard)
        self._import_refused(hard)

    def test_deep_ancestor_walk_fails_closed(self):
        outside = os.path.join(self.tmp.name, "deep-outside")
        cur = outside
        for i in range(70):
            cur = os.path.join(cur, f"d{i:02d}")
        os.makedirs(cur)
        secret = os.path.join(cur, "spec.json")
        body = (
            b'{"tasks":[{"id":"R1","source":{"file":"Tasks.xlsx","sheet":"Tasks","cells":["A1"]}}],'
            b'"note":"CANARY-SPEC-SECRET"}'
        )
        self._file(secret, body)
        alias = os.path.join(self.tmp.name, "deep-alias")
        make_junction(self, alias, outside)
        path = os.path.join(alias, * [f"d{i:02d}" for i in range(70)], "spec.json")
        self.assertTrue(os.path.isfile(path))
        before = open(secret, "rb").read()
        self.reads.clear()
        with _HandleTracker(path, self.watch) as tracker:
            with self.assertRaises(PbzError) as caught:
                control.load_spec(path, root=self.ws.root)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "refusing to read a protected specification")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(self.reads, [])
        self.assertEqual(tracker.count, 0)
        self._import_refused(path)
        self.assertEqual(open(secret, "rb").read(), before)
        self.assertEqual(list(Path(self.tmp.name).rglob("*.pbz-tmp")), [])
        ok = os.path.join(self.root, "ok-spec.json")
        self._file(ok, json.dumps(SPEC).encode())
        self.assertEqual(control.load_spec(ok, root=self.ws.root)["checks"][0]["id"], "c1")

    def test_oversize_is_bad_request(self):
        path = os.path.join(self.tmp.name, "big.json")
        self._file(path, b"{" + b" " * (control.SPEC_CAP + 1))
        with self.assertRaises(PbzError) as caught:
            control.load_spec(path, root=self.ws.root)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "invalid specification")
        self.assertNotIn(path, str(caught.exception))

    def test_valid_spec_at_exact_cap_boundaries(self):
        for size, ok in ((control.SPEC_CAP - 1, True), (control.SPEC_CAP, True),
                         (control.SPEC_CAP + 1, False)):
            text = spec_of_byte_size(size)
            with self.subTest(size=size, route="inline"):
                if ok:
                    self.assertEqual(control.load_spec(text, root=self.ws.root)["checks"][0]["id"], "c1")
                else:
                    with self.assertRaises(PbzError) as caught:
                        control.load_spec(text, root=self.ws.root)
                    self.assertEqual(caught.exception.code, "BAD_REQUEST")
                    self.assertEqual(caught.exception.detail, "invalid specification")
            path = os.path.join(self.tmp.name, f"cap-{size}.json")
            self._file(path, text.encode("utf-8"))
            with self.subTest(size=size, route="file"):
                if ok:
                    self.assertEqual(control.load_spec(path, root=self.ws.root)["checks"][0]["id"], "c1")
                else:
                    with self.assertRaises(PbzError) as caught:
                        control.load_spec(path, root=self.ws.root)
                    self.assertEqual(caught.exception.code, "BAD_REQUEST")
                    self.assertEqual(caught.exception.detail, "invalid specification")
                    self.assertNotIn(path, str(caught.exception))


    def test_deep_nesting_and_surrogate_are_invalid_spec(self):
        depth = 5000
        path = os.path.join(self.tmp.name, "deep.json")
        self._file(path, (('{"a":' * depth) + "1" + ("}" * depth)).encode())
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "check", "--validate-only", path])
        text = buf.getvalue()
        body = json.loads(text)
        self.assertEqual(rc, 2)
        self.assertEqual(body["error"], "BAD_REQUEST")
        self.assertEqual(body["detail"], "invalid specification")
        self.assertEqual(body["outcome"]["status"], "INVALID")
        self.assertEqual(body["outcome"]["exit_code"], 2)
        self.assertNotIn("CANARY", text)
        self.assertNotIn(path, text)
        self.assertFalse(os.path.exists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))
        called = []
        with patch("pbz.dpapi.write_protected", lambda dest, data: called.append(dest)):
            with self.assertRaises(PbzError) as caught:
                requirements.import_spec(self.ws, self.project, path)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "invalid specification")
        self.assertEqual(called, [])
        self.assertFalse(os.path.isdir(os.path.join(self.ws.private, "requirements")))
        with self.assertRaises(PbzError) as caught:
            control.load_spec('{"k":"' + "\ud800" + '"}', root=self.ws.root)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "invalid specification")
        self.assertNotIn("CANARY", str(caught.exception))

    def test_sibling_inline_specs_use_shared_gate(self):
        depth = 5000
        deep = ('{"a":' * depth) + "1" + ("}" * depth)
        oversize = spec_of_byte_size(control.SPEC_CAP + 1, multibyte=False)
        surrogate = '{"k":"' + "\ud800" + '"}'
        ran = {"n": 0}

        def boom(*_a, **_k):
            ran["n"] += 1
            raise AssertionError("downstream must not run")

        for bad in (deep, oversize, surrogate):
            with self.assertRaises(PbzError) as caught:
                recipes.load(bad, root=self.ws.root)
            self.assertEqual(caught.exception.code, "BAD_REQUEST")
            self.assertEqual(caught.exception.detail, "invalid specification")
            self.assertNotIn("CANARY", str(caught.exception))
            with self.assertRaises(PbzError) as caught:
                synthtest._object_spec(bad, self.ws.root, missing="missing")
            self.assertEqual(caught.exception.code, "BAD_REQUEST")
            self.assertEqual(caught.exception.detail, "invalid specification")
            self.assertNotIn("CANARY", str(caught.exception))
            with patch("pbz.synthtest._dax_ok", boom), patch("pbz.recipes._subst", boom):
                with self.assertRaises(PbzError):
                    synthtest._spec_queries(bad, self.ws.root)
                with self.assertRaises(PbzError):
                    recipes.load(bad, root=self.ws.root)
            self.assertEqual(ran["n"], 0)
        ok_recipe = json.dumps({"recipe": "synthetic", "steps": [{"verb": "diff", "args": []}]})
        self.assertEqual(recipes.load(ok_recipe, root=self.ws.root)["steps"][0]["verb"], "diff")
        ok_queries = json.dumps({"queries": [{"id": "q1", "dax": "EVALUATE ROW(\"v\", 1)"}]})
        self.assertEqual(synthtest._spec_queries(ok_queries, self.ws.root)[0]["id"], "q1")

    def test_inline_dict_and_workspace_file_still_work(self):
        self.assertEqual(control.load_spec(dict(SPEC), root=self.ws.root), SPEC)
        inline = json.dumps(SPEC)
        self.assertEqual(control.load_spec(inline, root=self.ws.root)["checks"][0]["id"], "c1")
        path = os.path.join(self.root, "checks.json")
        self._file(path, json.dumps(SPEC).encode())
        self.assertEqual(control.load_spec(path, root=self.ws.root)["checks"][0]["kind"], "compiles")
        recipe = {"recipe": "synthetic", "steps": [{"verb": "diff", "args": []}]}
        rpath = os.path.join(self.root, "recipe.json")
        self._file(rpath, json.dumps(recipe).encode())
        self.assertEqual(recipes.load(rpath, root=self.ws.root)["steps"][0]["verb"], "diff")
        queries = {"queries": [{"id": "q1", "dax": "EVALUATE ROW(\"v\", 1)"}]}
        qpath = os.path.join(self.root, "queries.json")
        self._file(qpath, json.dumps(queries).encode())
        self.assertEqual(synthtest._spec_queries(qpath, self.ws.root)[0]["id"], "q1")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "check", "--validate-only", path])
        body = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertTrue(body["spec_valid"])
        self.assertFalse(os.path.exists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))
        self.assertNotIn("CANARY", buf.getvalue())

    def test_swapped_handle_is_not_read(self):
        path = os.path.join(self.tmp.name, "ok.json")
        self._file(path, json.dumps(SPEC).encode())
        secret = os.path.join(self.tmp.name, "secret.json")
        self._file(secret, CANARY)
        real_open = os.open
        real_read = os.read
        reads = []

        def swap(target, flags, mode=0o777):
            if os.path.abspath(target) == os.path.abspath(path):
                return real_open(secret, flags)
            return real_open(target, flags, mode)

        def watch(fd, n):
            reads.append(fd)
            return real_read(fd, n)

        with patch("os.open", swap), patch("os.read", watch):
            with _HandleTracker(path) as tracker:
                with self.assertRaises(PbzError) as caught:
                    control.load_spec(path, root=self.ws.root)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(reads, [])
        self.assertEqual(tracker.count, 0)
        self.assertEqual(open(secret, "rb").read(), CANARY)


    def test_handle_tracker_observes_each_route(self):
        path = os.path.join(self.tmp.name, "ok.json")
        self._file(path, json.dumps(SPEC).encode())
        with _HandleTracker(path, self.watch) as tracker:
            loaded = control.load_spec(path, root=self.ws.root)
        self.assertEqual(loaded["checks"][0]["id"], "c1")
        self.assertGreaterEqual(tracker.count, 1)

        secret = os.path.join(self.tmp.name, "secret.json")
        self._file(secret, CANARY)
        real_open = os.open

        def swap(target, flags, mode=0o777):
            if os.path.abspath(target) == os.path.abspath(path):
                return real_open(secret, flags)
            return real_open(target, flags, mode)

        with patch("os.open", swap):
            with _HandleTracker(path) as tracker:
                fd = os.open(path, os.O_RDONLY)
                with io.open(fd, "rb") as handle:
                    data = handle.read()
        self.assertEqual(data, CANARY)
        self.assertGreaterEqual(tracker.count, 1)

        other = os.path.join(self.tmp.name, "other.json")
        self._file(other, b"{}")
        with _HandleTracker(path) as tracker:
            with open(other, "rb") as handle:
                handle.read()
        self.assertEqual(tracker.count, 0)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                buf = bytearray(8)
                n = handle.readinto(buf)
                chunk = handle.read1()
        self.assertGreater(n, 0)
        self.assertGreater(len(chunk), 0)
        self.assertGreaterEqual(tracker.count, 2)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                peeked = handle.peek(4)
        self.assertIsInstance(peeked, bytes)
        self.assertGreater(len(peeked), 0)
        self.assertGreaterEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with open(os.fsencode(path), "rb") as handle:
                handle.read()
        self.assertGreaterEqual(tracker.count, 1)

        lines_path = os.path.join(self.tmp.name, "lines.json")
        self._file(lines_path, b"first\nsecond\n")
        with _HandleTracker(lines_path) as tracker:
            handle = open(lines_path, "rb")
            first = next(handle)
            handle.close()
        self.assertEqual(first, b"first\n")
        self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            fd = os.open(path, os.O_RDONLY)
            os.close(fd)
            self.assertNotIn(fd, tracker.fds)
        self.assertEqual(tracker.count, 0)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                data = os.read(handle.fileno(), 4096)
        self.assertEqual(data, json.dumps(SPEC).encode())
        self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with io.open(path, "rb") as handle:
                data = os.read(handle.fileno(), 4096)
        self.assertEqual(data, json.dumps(SPEC).encode())
        self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            handle = open(path, "rb")
            owned_fd = handle.fileno()
            self.assertIn(owned_fd, tracker.fds)
            handle.close()
            self.assertNotIn(owned_fd, tracker.fds)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                owned_fd = handle.fileno()
                self.assertIn(owned_fd, tracker.fds)
            self.assertNotIn(owned_fd, tracker.fds)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = io.open(raw_fd, "rb", closefd=False)
            borrowed.close()
            self.assertIn(raw_fd, tracker.fds)
            os.close(raw_fd)
            self.assertNotIn(raw_fd, tracker.fds)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = open(raw_fd, "rb", -1, None, None, None, False)
            borrowed.close()
            self.assertIn(raw_fd, tracker.fds)
            os.read(raw_fd, 1)
            self.assertEqual(tracker.count, 1)
            os.close(raw_fd)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = io.open(raw_fd, "rb", -1, None, None, None, False)
            borrowed.close()
            self.assertIn(raw_fd, tracker.fds)
            os.read(raw_fd, 1)
            self.assertEqual(tracker.count, 1)
            os.close(raw_fd)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = io.open(raw_fd, "rb", closefd=False)
            borrowed.raw.close()
            self.assertIn(raw_fd, tracker.fds)
            os.read(raw_fd, 1)
            self.assertEqual(tracker.count, 1)
            os.close(raw_fd)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = io.open(raw_fd, "r", encoding="utf-8", closefd=False)
            borrowed.buffer.close()
            self.assertIn(raw_fd, tracker.fds)
            os.read(raw_fd, 1)
            self.assertEqual(tracker.count, 1)
            os.close(raw_fd)

        with _HandleTracker(path) as tracker:
            with open(file=path, mode="rb") as handle:
                handle.read()
            self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with io.open(file=path, mode="rb") as handle:
                handle.read()
            self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            kw_fd = os.open(path=path, flags=os.O_RDONLY)
            os.read(kw_fd, 1)
            os.close(kw_fd)
            self.assertEqual(tracker.count, 1)

        with _HandleTracker(path):
            with self.assertRaises(TypeError):
                open(None, file=path)
            with self.assertRaises(TypeError):
                io.open(None, file=path)
            with self.assertRaises(TypeError):
                os.open(None, os.O_RDONLY, path=path)

        dir_fd = None
        if os.open in os.supports_dir_fd:
            try:
                dir_fd = os.open(self.tmp.name, os.O_RDONLY)
                os.readlink("/proc/self/fd/%d" % dir_fd)
            except (OSError, NotImplementedError):
                if dir_fd is not None:
                    os.close(dir_fd)
                dir_fd = None
        if dir_fd is not None:
            try:
                with _HandleTracker(path) as tracker:
                    rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=dir_fd)
                    os.read(rel_fd, 1)
                    os.close(rel_fd)
                self.assertEqual(tracker.count, 1)

                alias = os.path.join(self.tmp.name, "alias")
                try:
                    os.symlink(self.tmp.name, alias)
                except (OSError, NotImplementedError):
                    alias = None
                if alias is not None:
                    alias_fd = os.open(alias, os.O_RDONLY)
                    try:
                        alias_path = os.path.join(alias, "ok.json")
                        with _HandleTracker(alias_path) as tracker:
                            rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=alias_fd)
                            data = os.read(rel_fd, 4096)
                            os.close(rel_fd)
                        self.assertEqual(data, json.dumps(SPEC).encode())
                        self.assertEqual(tracker.count, 1)

                        with _HandleTracker(alias_path) as tracker:
                            abs_fd = os.open(alias_path, os.O_RDONLY, dir_fd=alias_fd)
                            os.read(abs_fd, 1)
                            os.close(abs_fd)
                        self.assertEqual(tracker.count, 1)
                    finally:
                        os.close(alias_fd)

                with patch("os.readlink", side_effect=NotImplementedError):
                    with _HandleTracker(path) as tracker:
                        rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=dir_fd)
                        data = os.read(rel_fd, 4096)
                        os.close(rel_fd)
                    self.assertEqual(data, json.dumps(SPEC).encode())
                    self.assertEqual(tracker.count, 0)

                tmp_real = os.path.realpath(self.tmp.name)
                with patch("os.path.realpath", side_effect=NotImplementedError):
                    cwd = os.getcwd()
                    os.chdir(tmp_real)
                    try:
                        with _HandleTracker(path) as tracker:
                            rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=dir_fd)
                            data = os.read(rel_fd, 4096)
                            os.close(rel_fd)
                        self.assertEqual(data, json.dumps(SPEC).encode())
                        self.assertEqual(tracker.count, 1)
                    finally:
                        os.chdir(cwd)
                    foreign = os.path.join(self.tmp.name, "foreign")
                    os.mkdir(foreign)
                    os.chdir(foreign)
                    try:
                        with _HandleTracker(path) as tracker:
                            rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=dir_fd)
                            data = os.read(rel_fd, 4096)
                            os.close(rel_fd)
                        self.assertEqual(data, json.dumps(SPEC).encode())
                        self.assertEqual(tracker.count, 0)
                    finally:
                        os.chdir(cwd)

                cwd = os.getcwd()
                os.chdir(os.path.realpath(self.tmp.name))
                try:
                    cwd_path = os.path.join(os.getcwd(), "ok.json")
                    with patch("os.readlink", side_effect=NotImplementedError):
                        with _HandleTracker(cwd_path) as tracker:
                            rel_fd = os.open("ok.json", os.O_RDONLY, dir_fd=dir_fd)
                            data = os.read(rel_fd, 4096)
                            os.close(rel_fd)
                        self.assertEqual(data, json.dumps(SPEC).encode())
                        self.assertEqual(tracker.count, 1)
                finally:
                    os.chdir(cwd)
            finally:
                os.close(dir_fd)

        class FsStr(str):
            def __fspath__(self):
                return str.__getitem__(self, slice(None))

        class FsBytes(bytes):
            def __fspath__(self):
                return bytes.__getitem__(self, slice(None))

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                handle = opener(FsStr(path), "rb")
                self.assertEqual(handle.read(), json.dumps(SPEC).encode())
                self.assertEqual(tracker.count, 1)
                handle.close()
                handle = opener(FsBytes(os.fsencode(path)), "rb")
                self.assertEqual(handle.read(), json.dumps(SPEC).encode())
                self.assertEqual(tracker.count, 2)
                handle.close()

        with _HandleTracker(path) as tracker:
            plain_fd = os.open(other, os.O_RDONLY)
            handle = io.open(plain_fd, "rb", buffering=0, closefd=False)
            self.assertIsInstance(handle, io.FileIO)
            self.assertEqual(handle.read(), b"{}")
            self.assertEqual(tracker.count, 0)
            handle.close()
            os.close(plain_fd)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                handle = opener(Path(path), "rb")
                self.assertEqual(handle.name, path)
                self.assertIsInstance(handle.name, str)
                handle.close()

        alias2 = os.path.join(self.tmp.name, "alias2")
        try:
            os.symlink(self.tmp.name, alias2)
        except (OSError, NotImplementedError):
            alias2 = None
        if alias2 is not None:
            with patch("os.readlink", side_effect=NotImplementedError):
                with _HandleTracker(os.path.join(alias2, "ok.json")) as tracker:
                    abs_fd = os.open(os.path.join(alias2, "ok.json"), os.O_RDONLY)
                    os.read(abs_fd, 1)
                    os.close(abs_fd)
                self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                data = handle.raw.read()
        self.assertEqual(data, json.dumps(SPEC).encode())
        self.assertGreaterEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with open(path, "r", encoding="utf-8") as handle:
                data = handle.buffer.read()
        self.assertEqual(data, json.dumps(SPEC).encode())
        self.assertGreaterEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            with open(path, "rb") as handle:
                data = handle.raw.readall()
            self.assertEqual(data, json.dumps(SPEC).encode())
            self.assertEqual(tracker.count, 1)

        with _HandleTracker(path) as tracker:
            handle = open(path, "rb")
            fin_fd = handle.fileno()
            self.assertIn(fin_fd, tracker.fds)
            del handle
            gc.collect()
            self.assertNotIn(fin_fd, tracker.fds)
            pipe_r, pipe_w = os.pipe()
            try:
                os.write(pipe_w, b"x")
                os.read(pipe_r, 1)
                self.assertEqual(tracker.count, 0)
            finally:
                os.close(pipe_r)
                os.close(pipe_w)

        with _HandleTracker(path) as tracker:
            raw_fd = os.open(path, os.O_RDONLY)
            borrowed = io.open(raw_fd, "rb", closefd=False)
            del borrowed
            gc.collect()
            self.assertIn(raw_fd, tracker.fds)
            os.close(raw_fd)

        with _HandleTracker(path) as tracker:
            handle = open(path, "rb")
            reuse_fd = handle.fileno()
            handle.close()
            handle = open(path, "rb")
            self.assertEqual(handle.fileno(), reuse_fd)
            self.assertIn(reuse_fd, tracker.fds)
            os.read(reuse_fd, 1)
            self.assertEqual(tracker.count, 1)
            handle.close()

        with _HandleTracker(path) as tracker:
            handle = open(path, "rb")
            child = handle.detach()
            child_fd = child.fileno()
            del handle
            gc.collect()
            self.assertIn(child_fd, tracker.fds)
            os.read(child_fd, 1)
            self.assertEqual(tracker.count, 1)
            child.close()
            self.assertNotIn(child_fd, tracker.fds)

        with _HandleTracker(path) as tracker:
            close_fd = os.open(path, os.O_RDONLY)
            with self.assertRaises(TypeError):
                os.close(close_fd, None)
            os.read(close_fd, 1)
            self.assertEqual(tracker.count, 1)
            os.close(close_fd)

        link = os.path.join(os.path.dirname(path), "candidate-link")
        os.link(path, link)
        link_fd = os.open(link, os.O_RDONLY)
        try:
            for which in ("builtins", "io"):
                os.lseek(link_fd, 0, os.SEEK_SET)
                with _HandleTracker(path) as tracker:
                    opener = open if which == "builtins" else io.open
                    handle = opener(link_fd, "rb", closefd=False)
                    self.assertEqual(handle.read(),
                                     json.dumps(SPEC).encode())
                    self.assertEqual(tracker.count, 0)
                    handle.close()
        finally:
            os.close(link_fd)

        with _HandleTracker(path) as tracker:
            handle = open(path, "r")
            child = handle.buffer.detach()
            child_fd = child.fileno()
            del handle
            gc.collect()
            self.assertIn(child_fd, tracker.fds)
            os.read(child_fd, 1)
            self.assertEqual(tracker.count, 1)
            child.close()
            self.assertNotIn(child_fd, tracker.fds)

        class IndexRef:
            def __init__(self, fd):
                self._fd = fd
                self.calls = 0

            def __index__(self):
                self.calls += 1
                return self._fd

        with _HandleTracker(path) as tracker:
            idx_fd = os.open(path, os.O_RDONLY)
            read_ref = IndexRef(idx_fd)
            self.assertEqual(os.read(read_ref, 1),
                             json.dumps(SPEC).encode()[:1])
            self.assertEqual(read_ref.calls, 1)
            self.assertEqual(tracker.count, 1)
            close_ref = IndexRef(idx_fd)
            os.close(close_ref)
            self.assertEqual(close_ref.calls, 1)
            self.assertNotIn(idx_fd, tracker.fds)

        with _HandleTracker(path) as tracker:
            rec_fd = os.open(path, os.O_RDONLY)
            spare_fd = os.open(other, os.O_RDONLY)
            try:
                with patch("os.listdir",
                           side_effect=OSError("no proc")):
                    seen = []
                    for which in ("builtins", "io"):
                        opener = (open if which == "builtins"
                                  else io.open)
                        os.lseek(rec_fd, 0, os.SEEK_SET)
                        handle = opener(rec_fd, "rb", closefd=False)
                        self.assertEqual(handle.read(),
                                         json.dumps(SPEC).encode())
                        handle.close()
                        seen.append(tracker.count)
                        os.lseek(spare_fd, 0, os.SEEK_SET)
                        spare = opener(spare_fd, "rb", closefd=False)
                        self.assertEqual(spare.read(), b"{}")
                        self.assertEqual(tracker.count, seen[-1])
                        spare.close()
                    self.assertEqual(seen, [1, 2])
            finally:
                os.close(rec_fd)
                os.close(spare_fd)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                sub_fd = os.open(other, os.O_RDONLY)
                handle = opener(path, "rb",
                                opener=lambda target, flags: sub_fd)
                self.assertEqual(handle.read(), b"{}")
                self.assertEqual(tracker.count, 1)
                handle.close()
                self.assertNotIn(sub_fd, tracker.fds)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                recorded = os.open(path, os.O_RDONLY)
                self.assertIn(recorded, tracker.fds)
                handle = opener(other, "rb",
                                opener=lambda target, flags: recorded)
                self.assertIn(recorded, tracker.fds)
                self.assertEqual(handle.read(), json.dumps(SPEC).encode())
                self.assertEqual(tracker.count, 0)
                handle.close()
                self.assertNotIn(recorded, tracker.fds)
                pipe_r, pipe_w = os.pipe()
                try:
                    os.write(pipe_w, b"x")
                    self.assertEqual(os.read(pipe_r, 1), b"x")
                    self.assertEqual(tracker.count, 0)
                finally:
                    os.close(pipe_r)
                    os.close(pipe_w)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                original = opener(other, "rb", buffering=0)
                shared_fd = original.fileno()
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                original.close()
                self.assertNotIn(shared_fd, tracker.fds)
                pipe_r, pipe_w = os.pipe()
                try:
                    os.write(pipe_w, b"x")
                    self.assertEqual(os.read(pipe_r, 1), b"x")
                    self.assertEqual(tracker.count, 0)
                finally:
                    os.close(pipe_r)
                    os.close(pipe_w)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                with opener(other, "rb", buffering=0) as original:
                    shared_fd = original.fileno()
                    counted = opener(path, "rb", buffering=0,
                                     opener=lambda target, flags: shared_fd)
                    self.assertIn(shared_fd, tracker.fds)
                self.assertNotIn(shared_fd, tracker.fds)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                original = opener(other, "rb", buffering=0)
                shared_fd = original.fileno()
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del original
                gc.collect()
                self.assertNotIn(shared_fd, tracker.fds)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                original = opener(path, "rb", buffering=0)
                shared_fd = original.fileno()
                second = opener(path, "rb", buffering=0,
                                opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del original
                gc.collect()
                self.assertNotIn(shared_fd, tracker.fds)
                pipe_r, pipe_w = os.pipe()
                try:
                    os.write(pipe_w, b"x")
                    self.assertEqual(os.read(pipe_r, 1), b"x")
                    self.assertEqual(tracker.count, 0)
                finally:
                    os.close(pipe_r)
                    os.close(pipe_w)
                try:
                    second.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                original = opener(other, "rb")
                child = original.detach()
                shared_fd = child.fileno()
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del original
                gc.collect()
                self.assertIn(shared_fd, tracker.fds)
                before = tracker.count
                self.assertEqual(os.read(shared_fd, 1),
                                 json.dumps(SPEC).encode()[:1])
                self.assertEqual(tracker.count, before + 1)
                child.close()
                self.assertNotIn(shared_fd, tracker.fds)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                original = opener(other, "rb")
                shared_fd = original.fileno()
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                child = original.detach()
                self.assertEqual(child.fileno(), shared_fd)
                del original
                gc.collect()
                self.assertIn(shared_fd, tracker.fds)
                before = tracker.count
                self.assertEqual(os.read(shared_fd, 1),
                                 json.dumps(SPEC).encode()[:1])
                self.assertEqual(tracker.count, before + 1)
                child.close()
                self.assertNotIn(shared_fd, tracker.fds)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                first = opener(other, "rb", buffering=0)
                shared_fd = first.fileno()
                second = opener(shared_fd, "rb", buffering=0)
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del first
                gc.collect()
                self.assertNotIn(shared_fd, tracker.fds)
                pipe_r, pipe_w = os.pipe()
                try:
                    os.write(pipe_w, b"x")
                    self.assertEqual(os.read(pipe_r, 1), b"x")
                    self.assertEqual(tracker.count, 0)
                finally:
                    os.close(pipe_r)
                    os.close(pipe_w)
                for handle in (second, counted):
                    try:
                        handle.close()
                    except OSError:
                        pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                first = opener(other, "rb", buffering=0)
                shared_fd = first.fileno()
                second = opener(shared_fd, "rb", buffering=0)
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del second
                gc.collect()
                self.assertNotIn(shared_fd, tracker.fds)
                for handle in (first, counted):
                    try:
                        handle.close()
                    except OSError:
                        pass

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                stale = opener(other, "rb", buffering=0)
                shared_fd = stale.fileno()
                stale.close()
                counted = opener(path, "rb", buffering=0)
                self.assertEqual(counted.fileno(), shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del stale
                gc.collect()
                self.assertIn(shared_fd, tracker.fds)
                before = tracker.count
                self.assertEqual(os.read(shared_fd, 1),
                                 json.dumps(SPEC).encode()[:1])
                self.assertEqual(tracker.count, before + 1)
                counted.close()
                self.assertNotIn(shared_fd, tracker.fds)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                with opener(other, "rb", buffering=0) as stale:
                    shared_fd = stale.fileno()
                counted = opener(path, "rb", buffering=0)
                self.assertEqual(counted.fileno(), shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del stale
                gc.collect()
                self.assertIn(shared_fd, tracker.fds)
                before = tracker.count
                self.assertEqual(os.read(shared_fd, 1),
                                 json.dumps(SPEC).encode()[:1])
                self.assertEqual(tracker.count, before + 1)
                counted.close()
                self.assertNotIn(shared_fd, tracker.fds)

        for which in ("builtins", "io"):
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                stale = opener(other, "rb", buffering=0)
                shared_fd = stale.fileno()
                stale.close()
                original = opener(other, "rb", buffering=0)
                self.assertEqual(original.fileno(), shared_fd)
                del stale
                gc.collect()
                counted = opener(path, "rb", buffering=0,
                                 opener=lambda target, flags: shared_fd)
                self.assertIn(shared_fd, tracker.fds)
                del original
                gc.collect()
                self.assertNotIn(shared_fd, tracker.fds)
                try:
                    counted.close()
                except OSError:
                    pass

        for which in ("builtins", "io"):
            native = open if which == "builtins" else io.open
            base_fd = os.open(path, os.O_RDONLY)
            base_ref = IndexRef(base_fd)
            with self.assertRaises(LookupError):
                native(base_ref, "r", encoding="no-such-codec")
            baseline = base_ref.calls
            self.assertGreaterEqual(baseline, 1)
            with _HandleTracker(path) as tracker:
                opener = open if which == "builtins" else io.open
                fail_fd = os.open(path, os.O_RDONLY)
                with self.assertRaises(LookupError):
                    opener(fail_fd, "r", encoding="no-such-codec")
                self.assertNotIn(fail_fd, tracker.fds)
                keep_fd = os.open(path, os.O_RDONLY)
                with self.assertRaises(LookupError):
                    opener(keep_fd, "r", closefd=False,
                           encoding="no-such-codec")
                self.assertIn(keep_fd, tracker.fds)
                os.close(keep_fd)
                open_fd = os.open(path, os.O_RDONLY)
                with self.assertRaises(ValueError):
                    opener(open_fd, "rb", encoding="utf-8")
                self.assertIn(open_fd, tracker.fds)
                before = tracker.count
                self.assertEqual(os.read(open_fd, 1),
                                 json.dumps(SPEC).encode()[:1])
                self.assertEqual(tracker.count, before + 1)
                os.close(open_fd)
                idx_fd = os.open(path, os.O_RDONLY)
                idx_ref = IndexRef(idx_fd)
                with self.assertRaises(LookupError):
                    opener(idx_ref, "r", encoding="no-such-codec")
                self.assertEqual(idx_ref.calls, baseline)
                self.assertNotIn(idx_fd, tracker.fds)
            base2_fd = os.open(path, os.O_RDONLY)
            base2_ref = IndexRef(base2_fd)
            with self.assertRaises(LookupError):
                native(base2_ref, "r", encoding="no-such-codec")
            self.assertEqual(base2_ref.calls, baseline)


class T310T3711WitnessTests(unittest.TestCase):
    def test_short_path_probe_has_timeout(self):
        import ast
        import inspect
        from textwrap import dedent

        target = SpecInputGateTests.test_short_path_alias_under_semantic_model_is_refused
        tree = ast.parse(dedent(inspect.getsource(target)))
        probes = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.check_output"
        ]
        self.assertTrue(probes, "Expected a subprocess.check_output call")
        for call in probes:
            self.assertIn("timeout", {keyword.arg for keyword in call.keywords})


if __name__ == "__main__":
    unittest.main()
