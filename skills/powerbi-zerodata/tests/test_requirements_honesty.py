"""Requirement proofs stay bound to the mirror and the saved real bytes.

Run: python tests/test_requirements_honesty.py
"""
from __future__ import annotations

import builtins
from contextlib import contextmanager
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pbz import mirror, requirements  # noqa: E402
from pbz.common import PbzError, Workspace  # noqa: E402

SRC = {"file": "Tasks.xlsx", "sheet": "Tasks", "cells": ["A1"]}
CHECK = {"id": "c1", "kind": "compiles", "expr": "1"}
CANARY = b"CANARY-LEDGER-SECRET"


def _identity(info):
    return info.st_dev, info.st_ino


def _write_flags(flags):
    mask = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    tmpfile = getattr(os, "O_TMPFILE", 0)
    return bool(flags & mask or (tmpfile and flags & tmpfile == tmpfile))


class _Handle:
    _reads = {"read", "readline", "readlines", "readinto", "readinto1", "read1", "peek"}

    def __init__(self, handle, observe, retire, closefd):
        self._handle = handle
        self._observe = observe
        self._retire = retire
        self._closefd = closefd
        self._fd = handle.fileno()

    def __getattr__(self, name):
        method = getattr(self._handle, name)
        if name not in self._reads:
            return method

        def read(*args, **kwargs):
            self._observe(name)
            return method(*args, **kwargs)

        return read

    def __iter__(self):
        return self

    def __next__(self):
        self._observe("next")
        return next(self._handle)

    def __enter__(self):
        self._handle.__enter__()
        return self

    def __exit__(self, *exc):
        try:
            return self._handle.__exit__(*exc)
        finally:
            self._retire_closed()

    def close(self):
        try:
            self._handle.close()
        finally:
            self._retire_closed()

    def _retire_closed(self):
        if self._closefd and self._handle.closed:
            self._retire(self._fd)


@contextmanager
def _ledger_read_detector(path, reads, secret=None, *, hits=None):
    requested = Path(os.fsdecode(path)).absolute()
    identities = {_identity(os.stat(candidate)) for candidate in (path, secret) if candidate is not None}
    descriptors = {}

    def retire(fd):
        descriptors.pop(fd, None)

    def observe(method, fd):
        try:
            identity = _identity(os.fstat(fd))
        except OSError:
            retire(fd)
            return
        known = descriptors.get(fd)
        if known is not None and known[0] != identity:
            retire(fd)
            known = None
        if identity in identities or (known is not None and known[1] == requested):
            reads.append(method)

    def substitute(file, location, writing):
        if secret is not None and location == requested and not writing:
            return os.path.abspath(secret)
        return file

    def remember(fd, location, replaced):
        if location is not None:
            descriptors[fd] = (_identity(os.fstat(fd)), location)
        if replaced and hits is not None:
            hits.append(requested)

    def wrap_open(real, close_index):
        def open_file(file, mode="r", *args, **kwargs):
            location = None if isinstance(file, int) else Path(os.fsdecode(file)).absolute()
            target = substitute(file, location, any(flag in mode for flag in "wax+"))
            handle = real(target, mode, *args, **kwargs)
            fd = handle.fileno()
            remember(fd, location, target is not file)
            closefd = kwargs.get("closefd", args[close_index] if len(args) > close_index else True)
            return _Handle(handle, lambda method: observe(method, fd), retire, closefd)

        return open_file

    real_open, real_read, real_close = os.open, os.read, os.close

    def open_fd(path, flags, mode=0o777, *, dir_fd=None):
        location = Path(os.fsdecode(path))
        if location.is_absolute() or dir_fd is None:
            location = location.absolute()
        else:
            directory = descriptors.get(dir_fd)
            if directory is not None and directory[0] == _identity(os.fstat(dir_fd)):
                location = directory[1].resolve() / location
            else:
                location = None
        target = substitute(path, location, _write_flags(flags))
        fd = real_open(target, flags, mode, dir_fd=dir_fd)
        remember(fd, location, target is not path)
        return fd

    def read_fd(fd, count):
        observe("os.read", fd)
        return real_read(fd, count)

    def close_fd(fd):
        real_close(fd)
        retire(fd)

    with (
        patch.object(builtins, "open", wrap_open(builtins.open, 4)),
        patch.object(io, "open", wrap_open(io.open, 4)),
        patch.object(io, "FileIO", wrap_open(io.FileIO, 0)),
        patch.object(os, "open", open_fd),
        patch.object(os, "read", read_fd),
        patch.object(os, "close", close_fd),
    ):
        yield


def _substituting_open(path, secret, reads, hits):
    return _ledger_read_detector(path, reads, secret, hits=hits)


def _substitution_problems(reads, hits, expected):
    problems = []
    if reads:
        problems.append("ledger or substitute was read")
    if hits != [expected]:
        problems.append("expected exactly one substitution hit for this invocation")
    return problems


class LedgerDetectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.space = Path(temp.name)
        self.root = self.space / "workspace"
        self.root.mkdir()
        self.ledger = self.root / "ledger"
        self.data = b"synthetic\nsecond\n"
        self.ledger.write_bytes(self.data)
        self.external = self.space / "outside"
        self.external.write_bytes(b"synthetic outside")

    def observe(self, method, *args):
        reads = []
        with _ledger_read_detector(self.ledger, reads):
            with open(self.ledger, "rb") as stream:
                getattr(stream, method)(*args)
        self.assertEqual(reads, [method.removeprefix("__").removesuffix("__")], method)

    def test_ledger_detector_observes_builtins_read_control(self):
        self.observe("read")

    def test_ledger_detector_observes_io_open_read(self):
        reads = []
        with _ledger_read_detector(self.ledger, reads):
            with io.open(self.ledger, "rb") as stream:
                self.assertEqual(stream.read(), self.data)
        self.assertEqual(reads, ["read"], "io.open read")

    def test_ledger_detector_observes_readline(self):
        self.observe("readline")

    def test_ledger_detector_observes_iteration(self):
        reads = []
        with _ledger_read_detector(self.ledger, reads):
            with open(self.ledger, "rb") as stream:
                for line in stream:
                    self.assertEqual(line, b"synthetic\n")
                    break
        self.assertEqual(reads, ["next"], "iteration")

    def test_ledger_detector_observes_os_open_read(self):
        reads = []
        with _ledger_read_detector(self.ledger, reads):
            fd = os.open(self.ledger, os.O_RDONLY)
            try:
                self.assertEqual(os.read(fd, len(self.data)), self.data)
            finally:
                os.close(fd)
        self.assertEqual(reads, ["os.read"], "os.open/os.read")

    def test_ledger_detector_observes_fileio_read(self):
        reads = []
        with _ledger_read_detector(self.ledger, reads):
            with io.FileIO(self.ledger, "rb") as stream:
                self.assertEqual(stream.read(), self.data)
        self.assertEqual(reads, ["read"], "io.FileIO read")

    def test_ledger_detector_observes_buffered_read_methods(self):
        for method, args in (
            ("readlines", ()), ("readinto", (bytearray(4),)), ("read1", (4,)),
            ("peek", (1,)), ("__next__", ()),
        ):
            with self.subTest(method=method):
                self.observe(method, *args)

    def test_ledger_detector_tracks_fd_close_and_reuse(self):
        # Bypass open tracking on replacement so a stale mapping would produce a false read.
        outside_open = os.open
        for close in ("os.close", "fdopen.close", "fdopen.context"):
            with self.subTest(close=close):
                reads = []
                with _ledger_read_detector(self.ledger, reads):
                    fd = os.open(self.ledger, os.O_RDONLY)
                    self.assertEqual(os.read(fd, 1), self.data[:1])
                    if close == "os.close":
                        os.close(fd)
                    elif close == "fdopen.close":
                        os.fdopen(fd, "rb").close()
                    else:
                        with os.fdopen(fd, "rb"):
                            pass
                    other = outside_open(self.external, os.O_RDONLY)
                    try:
                        if other != fd:
                            os.dup2(other, fd)
                        self.assertEqual(os.read(fd, 1), b"s")
                    finally:
                        if other != fd:
                            os.close(fd)
                        os.close(other)
                self.assertEqual(reads, ["os.read"], close)

    def test_substitution_problems_require_hit_each_invocation(self):
        ws = SimpleNamespace(mirror=str(self.root))
        project = SimpleNamespace(name="Synthetic")
        calls = (
            ("status", lambda: requirements.status(ws, project)),
            ("verify", lambda: requirements.verify(ws, project, "R1")),
            ("accept", lambda: requirements.accept(ws, project, "R1", human=True)),
        )
        with (
            patch("pbz.requirements._path", return_value=str(self.ledger)),
            patch("pbz.requirements.anchor_mirror"),
            patch("pbz.requirements._human_terminal", return_value=True),
        ):
            for invocation, call in calls:
                with self.subTest(invocation=invocation):
                    reads, hits = [], []
                    with _substituting_open(self.ledger, self.external, reads, hits):
                        with self.assertRaises(PbzError) as caught:
                            call()
                    self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                    self.assertEqual(_substitution_problems(reads, hits, self.ledger), [])
                    for case, case_reads, case_hits in (
                        ("no hit", reads, []),
                        ("duplicate hit", reads, hits * 2),
                        ("read", ["read"], hits),
                    ):
                        with self.subTest(case=case):
                            self.assertTrue(_substitution_problems(case_reads, case_hits, self.ledger), case)


class RequirementsHonestyTests(unittest.TestCase):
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
        self.rel = "Fixture.Report/note.txt"
        self.body = b"synthetic-note"
        for base in (self.ws.root, self.ws.mirror):
            path = os.path.join(base, *self.rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(self.body)
        digest = hashlib.sha256(self.body).hexdigest()
        mirror.save_manifest(self.ws, self.project, {"version": 1, "files": {
            self.rel: {"real": digest, "mirror": digest}}})
        self.store = {}

        def protect(path, data):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(data)
            self.store[os.path.abspath(path)] = data

        def reveal(path):
            return self.store.get(os.path.abspath(path))

        self.protect = protect
        self.patches = [
            patch("pbz.dpapi.write_protected", protect),
            patch("pbz.dpapi.read_protected", reveal),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def _task(self, ident="R1", checks=None, deps=None):
        task = {"id": ident, "description": "CANARY-PRIVATE-TEXT", "source": dict(SRC)}
        if checks is not None:
            task["checks"] = checks
        if deps is not None:
            task["depends_on"] = deps
        return task

    def _import(self, tasks):
        return requirements.import_spec(self.ws, self.project, {"tasks": tasks})

    def _ledger_text(self):
        return Path(requirements._path(self.ws, self.project)).read_text(encoding="utf-8")

    def _pass(self, ident="c1"):
        def run(_ws, _project, spec):
            self.ran.append(spec)
            return {"results": [{"id": ident, "status": "PASS", "note": "CANARY-CHECK-NOTE"}]}
        return run

    def test_malformed_ledger_task_is_refused(self):
        self._import([self._task()])
        path = Path(requirements._path(self.ws, self.project))
        valid = self._ledger_text()
        for case, field, value in (
            ("non-dict-task", None, "R1"),
            ("string-depends-on", "depends_on", "R2"),
            ("missing-depends-on", "depends_on", None),
            ("string-cells", "cells", "A1"),
            ("non-dict-verification", "verification", True),
        ):
            with self.subTest(case=case):
                ledger = json.loads(valid)
                if field is None:
                    ledger["tasks"]["R1"] = value
                elif case == "missing-depends-on":
                    del ledger["tasks"]["R1"][field]
                else:
                    ledger["tasks"]["R1"][field] = value
                path.write_text(json.dumps(ledger), encoding="utf-8")
                with self.assertRaises(PbzError) as caught:
                    requirements.status(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "requirement ledger is malformed")

    def test_invalid_excel_cell_ranges_are_bad_request(self):
        for cell in ("B2:A1", "B1:A2", "XFE1", "A1048577", "ZZZ1"):
            with self.subTest(cell=cell):
                task = self._task()
                task["source"]["cells"] = [cell]
                with self.assertRaises(PbzError) as caught:
                    self._import([task])
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(caught.exception.detail, "source cells must be Excel locators")

    def test_valid_excel_cell_ranges_import(self):
        cells = ["A1", "B2:B2", "A1:XFD1048576"]
        task = self._task()
        task["source"]["cells"] = cells
        self.assertEqual(self._import([task]), {
            "verb": "requirements import", "result": "IMPORTED", "tasks": ["R1"],
            "note": "Descriptions and source captions remain private. Source workbook cells were not read.",
        })
        self.assertEqual(requirements.status(self.ws, self.project)["tasks"][0]["cells"], cells)

    def test_non_list_checks_container_is_bad_request(self):
        import io
        from contextlib import redirect_stdout
        from pbz import cli
        before = dict(self.store)
        samples = (("int", 1), ("bool", True), ("none", None), ("str", "checks"), ("dict", {"id": "c1"}))
        for label, bad in samples:
          with self.subTest(container=label):
            with self.assertRaises(PbzError) as caught:
                requirements.import_spec(self.ws, self.project, {
                    "tasks": [{"id": "R1", "description": "CANARY-PRIVATE-TEXT", "source": dict(SRC),
                               "checks": bad}]})
            self.assertEqual(caught.exception.code, "BAD_REQUEST")
            self.assertEqual(caught.exception.detail, "invalid registered acceptance checks")
            self.assertNotIn("CANARY", str(caught.exception))
            self.assertEqual(self.store, before)
        self.assertEqual(self.store, before)
        path = os.path.join(self.tmp.name, "bad-checks.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"tasks": [{"id": "R1", "source": dict(SRC), "checks": 1}]}, handle)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "requirements", "import", path])
        text = buf.getvalue()
        body = json.loads(text)
        self.assertEqual(rc, 2)
        self.assertEqual(body["error"], "BAD_REQUEST")
        self.assertNotIn("CANARY", text)
        self.assertEqual(self.store, before)
        self.assertFalse(os.path.exists(requirements._path(self.ws, self.project)))

    def test_duplicate_check_id_never_imports(self):
        before = dict(self.store)
        with self.assertRaises(PbzError) as caught:
            self._import([self._task(checks=[CHECK, dict(CHECK)])])
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "duplicate registered check id")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(self.store, before)

    def test_duplicate_pass_rows_are_never_verified(self):
        self._import([self._task(checks=[CHECK, {"id": "c2", "kind": "compiles", "expr": "2"}])])
        before = self._ledger_text()

        def dup(_ws, _project, _spec):
            return {"results": [{"id": "c1", "status": "PASS"}, {"id": "c1", "status": "PASS"}]}

        with patch("pbz.checks.run_checks", dup):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "requirement check evidence is unusable")
        self.assertNotIn("CANARY", str(caught.exception))
        self.assertEqual(self._ledger_text(), before)
        self.assertEqual(requirements.status(self.ws, self.project)["tasks"][0]["status"], "OPEN")

    def test_missing_extra_unknown_and_malformed_never_pass(self):
        self._import([self._task(checks=[CHECK])])
        before = self._ledger_text()
        samples = [
            ("empty", {"results": []}),
            ("extra", {"results": [{"id": "c1", "status": "PASS"}, {"id": "extra", "status": "PASS"}]}),
            ("bad-status", {"results": [{"id": "c1", "status": "MAYBE"}]}),
            ("missing-status", {"results": [{"id": "c1"}]}),
            ("list-id", {"results": [{"id": ["c1"], "status": "PASS"}]}),
            ("dict-status", {"results": [{"id": "c1", "status": {"ok": True}}]}),
            ("row-not-dict", {"results": ["not-a-row"]}),
            ("not-a-dict", "not-a-dict"),
        ]
        for label, sample in samples:
          with self.subTest(sample=label):
            def run(_ws, _project, _spec, sample=sample):
                return sample
            with patch("pbz.checks.run_checks", run):
                with self.assertRaises(PbzError) as caught:
                    requirements.verify(self.ws, self.project, "R1")
            self.assertEqual(caught.exception.code, "BAD_REQUEST")
            self.assertNotIn("CANARY", str(caught.exception))
            self.assertEqual(self._ledger_text(), before)
        self.assertEqual(self._ledger_text(), before)

    def test_missing_sync_blocks_before_checks(self):
        mirror.save_manifest(self.ws, self.project, {})
        self._import([self._task(checks=[CHECK])])
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "STALE_EVIDENCE")
        self.assertEqual(caught.exception.detail, "sync evidence is unusable")
        self.assertEqual(self.ran, [])

    def test_change_during_verify_does_not_stamp_a_later_revision(self):
        self._import([self._task(checks=[CHECK])])
        before = self._ledger_text()
        real = os.path.join(self.ws.root, *self.rel.split("/"))

        def run(_ws, _project, _spec):
            with open(real, "wb") as f:
                f.write(b"changed-real")
            return {"results": [{"id": "c1", "status": "PASS"}]}

        with patch("pbz.checks.run_checks", run):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertIn(caught.exception.code, ("CONFLICT", "STALE_EVIDENCE", "PENDING_PUSH"))
        self.assertEqual(self._ledger_text(), before)
        self.assertNotIn("changed-real", before)

    def test_real_change_after_verify_blocks_accept_and_status(self):
        self._import([self._task("R1", checks=None), self._task("R2", checks=[CHECK], deps=["R1"])])
        with patch("pbz.requirements._human_terminal", return_value=True):
            requirements.accept(self.ws, self.project, "R1", human=True)
        with patch("pbz.checks.run_checks", self._pass()):
            self.ran = []
            out = requirements.verify(self.ws, self.project, "R2")
        self.assertEqual(out["result"], "VERIFIED")
        with patch("pbz.requirements._human_terminal", return_value=True):
            requirements.accept(self.ws, self.project, "R2", human=True)
        self.assertEqual({t["id"]: t["status"] for t in requirements.status(self.ws, self.project)["tasks"]},
                         {"R1": "ACCEPTED", "R2": "ACCEPTED"})
        real = os.path.join(self.ws.root, *self.rel.split("/"))
        with open(real, "wb") as f:
            f.write(b"later-real")
        states = {t["id"]: t["status"] for t in requirements.status(self.ws, self.project)["tasks"]}
        self.assertEqual(states, {"R1": "STALE", "R2": "STALE"})
        with patch("pbz.requirements._human_terminal", return_value=True):
            with self.assertRaises(PbzError) as blocked:
                requirements.accept(self.ws, self.project, "R2", human=True)
        self.assertEqual(blocked.exception.code, "CONFLICT")
        digest = hashlib.sha256(b"later-real").hexdigest()
        man = mirror.load_manifest(self.ws, self.project)
        man["files"][self.rel]["real"] = digest
        mirror.save_manifest(self.ws, self.project, man)
        with patch("pbz.checks.run_checks", self._pass()):
            self.ran = []
            again = requirements.verify(self.ws, self.project, "R2")
        self.assertEqual(again["result"], "VERIFIED")
        with patch("pbz.requirements._human_terminal", return_value=True):
            with self.assertRaises(PbzError) as caught:
                requirements.accept(self.ws, self.project, "R2", human=True)
        self.assertEqual(caught.exception.code, "DEPENDENCY_PENDING")
        self.assertEqual(requirements.status(self.ws, self.project)["tasks"][0]["status"], "STALE")

    def test_legacy_binding_is_not_current(self):
        self._import([self._task(checks=[CHECK])])
        path = requirements._path(self.ws, self.project)
        ledger = json.loads(Path(path).read_text(encoding="utf-8"))
        ledger["tasks"]["R1"]["verification"] = {"revision": "mold", "passed": True,
                                                 "checks": [{"id": "c1", "status": "PASS"}]}
        ledger["tasks"]["R1"]["accepted_revision"] = "mold"
        Path(path).write_text(json.dumps(ledger), encoding="utf-8")
        row = requirements.status(self.ws, self.project)["tasks"][0]
        self.assertEqual(row["status"], "STALE")
        self.assertNotEqual(row["status"], "VERIFIED")
        self.assertNotEqual(row["status"], "ACCEPTED")

    def test_hardlinked_ledger_is_not_read(self):
        self._import([self._task(checks=[CHECK])])
        path = Path(requirements._path(self.ws, self.project))
        extra = path.with_suffix(".json.link")
        try:
            os.link(path, extra)
        except OSError as exc:
            self.skipTest(f"hardlink unavailable: {exc}")
        identity = _identity(path.stat())
        self.assertEqual(_identity(extra.stat()), identity)
        self.assertGreater(path.stat().st_nlink, 1)
        secret = Path(self.tmp.name) / "secret.txt"
        secret.write_bytes(CANARY)
        before = path.read_bytes()
        self.ran = []
        with (
            patch("pbz.checks.run_checks", self._pass()),
            patch("pbz.requirements._human_terminal", return_value=True),
        ):
            for invocation, call in (
                ("status", lambda: requirements.status(self.ws, self.project)),
                ("verify", lambda: requirements.verify(self.ws, self.project, "R1")),
                ("accept", lambda: requirements.accept(self.ws, self.project, "R1", human=True)),
            ):
                with self.subTest(invocation=invocation):
                    reads = []
                    with _ledger_read_detector(path, reads), self.assertRaises(PbzError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                    self.assertNotIn("CANARY", str(caught.exception))
                    self.assertEqual(reads, [])
        self.assertEqual(self.ran, [])
        self.assertEqual(_identity(path.stat()), identity)
        self.assertEqual(_identity(extra.stat()), identity)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(secret.read_bytes(), CANARY)

    def test_substituted_ledger_handle_is_not_read(self):
        self._import([self._task(checks=[CHECK])])
        path = Path(requirements._path(self.ws, self.project))
        secret = Path(self.tmp.name) / "other-ledger.json"
        secret.write_bytes(CANARY)
        identity = _identity(path.stat())
        secret_identity = _identity(secret.stat())
        self.assertNotEqual(identity, secret_identity)
        before = path.read_bytes()
        self.ran = []
        with (
            patch("pbz.checks.run_checks", self._pass()),
            patch("pbz.requirements._human_terminal", return_value=True),
        ):
            for invocation, call in (
                ("status", lambda: requirements.status(self.ws, self.project)),
                ("verify", lambda: requirements.verify(self.ws, self.project, "R1")),
                ("accept", lambda: requirements.accept(self.ws, self.project, "R1", human=True)),
            ):
                with self.subTest(invocation=invocation):
                    reads, hits = [], []
                    with _substituting_open(path, secret, reads, hits), self.assertRaises(PbzError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                    self.assertNotIn("CANARY", str(caught.exception))
                    self.assertEqual(_substitution_problems(reads, hits, path), [])
        self.assertEqual(self.ran, [])
        self.assertEqual(_identity(path.stat()), identity)
        self.assertEqual(_identity(secret.stat()), secret_identity)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(secret.read_bytes(), CANARY)

    def test_refused_import_writes_no_private_config_and_failed_save_keeps_ledger(self):
        secret = os.path.join(self.ws.pbz_dir, "spec.json")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(secret, "wb") as f:
            f.write(b'{"tasks":[{"id":"R9","source":' + json.dumps(SRC).encode() + b'}]}CANARY')
        before = dict(self.store)
        with self.assertRaises(PbzError):
            requirements.import_spec(self.ws, self.project, secret)
        self.assertEqual(self.store, before)
        self._import([self._task()])
        kept = self._ledger_text()
        real_write = requirements.control.save

        def boom(path, value, *, root=None):
            if os.path.abspath(path) == os.path.abspath(requirements._path(self.ws, self.project)):
                raise OSError("save")
            return real_write(path, value, root=root)

        with patch("pbz.control.save", boom):
            with self.assertRaises(OSError):
                self._import([self._task("R2")])
        self.assertEqual(self._ledger_text(), kept)
        self.assertEqual(list(Path(self.ws.mirror).rglob("*.pbz-tmp")), [])

    def test_human_only_accept_unchanged(self):
        self._import([self._task()])
        with self.assertRaises(PbzError) as caught:
            requirements.accept(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        with patch("pbz.requirements._human_terminal", return_value=False):
            with self.assertRaises(PbzError) as caught:
                requirements.accept(self.ws, self.project, "R1", human=True)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")

    def test_real_addition_blocks_verify_and_stales_accept(self):
        self._import([self._task("R1", checks=None), self._task("R2", checks=[CHECK], deps=["R1"])])
        added = os.path.join(self.project.report_dir, "definition", "extra.json")
        before = self._ledger_text()

        def add_during(_ws, _project, _spec):
            os.makedirs(os.path.dirname(added), exist_ok=True)
            with open(added, "w", encoding="utf-8") as handle:
                handle.write('{"name":"CANARY-ADD"}\n')
            return {"results": [{"id": "c1", "status": "PASS"}]}

        with patch("pbz.checks.run_checks", add_during):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R2")
        self.assertEqual(caught.exception.code, "CONFLICT")
        self.assertEqual(self._ledger_text(), before)
        if os.path.exists(added):
            os.remove(added)
        with patch("pbz.requirements._human_terminal", return_value=True):
            requirements.accept(self.ws, self.project, "R1", human=True)
        with patch("pbz.checks.run_checks", self._pass()):
            self.ran = []
            requirements.verify(self.ws, self.project, "R2")
        with patch("pbz.requirements._human_terminal", return_value=True):
            requirements.accept(self.ws, self.project, "R2", human=True)
        os.makedirs(os.path.dirname(added), exist_ok=True)
        with open(added, "w", encoding="utf-8") as handle:
            handle.write('{"name":"CANARY-ADD"}\n')
        states = {t["id"]: t["status"] for t in requirements.status(self.ws, self.project)["tasks"]}
        self.assertEqual(states, {"R1": "STALE", "R2": "STALE"})
        with patch("pbz.requirements._human_terminal", return_value=True):
            with self.assertRaises(PbzError) as blocked:
                requirements.accept(self.ws, self.project, "R2", human=True)
        self.assertEqual(blocked.exception.code, "CONFLICT")
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R2")
        self.assertEqual(caught.exception.code, "CONFLICT")

    # A-requirements-3: reported acceptance is transitive. A task is ACCEPTED only when its own
    # acceptance is bound to the live revision and every declared dependency exists and is itself
    # effectively accepted (least fixed point: cycles and unknown ids never bootstrap acceptance).

    def _accept(self, ident):
        with patch("pbz.requirements._human_terminal", return_value=True):
            return requirements.accept(self.ws, self.project, ident, human=True)

    def _verify(self, ident):
        with patch("pbz.checks.run_checks", self._pass()):
            self.ran = []
            return requirements.verify(self.ws, self.project, ident)

    def _rows(self):
        return {t["id"]: (t["status"], t["human_review"]) for t in requirements.status(self.ws, self.project)["tasks"]}

    def test_reverified_dependency_demotes_dependent(self):
        self._import([self._task("R1", checks=[CHECK]), self._task("R2", checks=[CHECK], deps=["R1"])])
        self.assertEqual(self._verify("R1")["result"], "VERIFIED")
        self._accept("R1")
        self.assertEqual(self._verify("R2")["result"], "VERIFIED")
        self._accept("R2")
        self.assertEqual(self._rows(), {"R1": ("ACCEPTED", "ACCEPTED"), "R2": ("ACCEPTED", "ACCEPTED")})
        self.assertEqual(self._verify("R1")["result"], "VERIFIED")
        # R2 keeps its own bound acceptance record but falls back to its verification-derived state.
        self.assertEqual(self._rows(), {"R1": ("VERIFIED", "PENDING"), "R2": ("VERIFIED", "PENDING")})

    def test_malformed_ledger_dependencies_never_bootstrap_acceptance(self):
        idents = ["S", "X", "Y", "Z", "U", "K"]
        self._import([self._task(i) for i in idents])
        for ident in idents:
            self._accept(ident)
        self.assertEqual(set(self._rows().values()), {("ACCEPTED", "ACCEPTED")})
        edits = {"S": ["S"],          # self-cycle
                 "X": ["Y"], "Y": ["X"],  # two-task cycle
                 "Z": ["X"],          # depends on a cycle
                 "U": ["Ghost"]}      # unknown dependency
        path = requirements._path(self.ws, self.project)
        ledger = json.loads(Path(path).read_text(encoding="utf-8"))
        for ident, deps in edits.items():
            ledger["tasks"][ident]["depends_on"] = deps
        Path(path).write_text(json.dumps(ledger), encoding="utf-8")
        (secret,) = [p for p in self.store if p.endswith(".bin")]
        private = json.loads(self.store[secret].decode())
        for ident, deps in edits.items():
            private[ident]["depends_on"] = deps
        self.protect(secret, json.dumps(private).encode())
        before = Path(path).read_bytes()
        rows = self._rows()
        self.assertEqual(Path(path).read_bytes(), before)
        self.assertEqual(rows, {**{i: ("OPEN", "PENDING") for i in edits}, "K": ("ACCEPTED", "ACCEPTED")})

    def test_class_transitive_chain_demotes_and_restores(self):
        """Class-level: a reported status claims no more than was evaluated, through a three-deep chain."""
        self._import([self._task("R1", checks=[CHECK]), self._task("R2", deps=["R1"]),
                      self._task("R3", deps=["R2"]), self._task("R4", deps=["R2"])])
        self._verify("R1")
        for ident in ("R1", "R2", "R3"):
            self._accept(ident)
        self.assertEqual({k: v for k, v in self._rows().items() if k != "R4"},
                         {i: ("ACCEPTED", "ACCEPTED") for i in ("R1", "R2", "R3")})
        self._verify("R1")
        rows = self._rows()
        self.assertEqual(rows["R1"], ("VERIFIED", "PENDING"))
        self.assertEqual(rows["R2"], ("OPEN", "PENDING"))
        self.assertEqual(rows["R3"], ("OPEN", "PENDING"))
        # accept() still reads R2's raw bound acceptance, so accepting R4 succeeds; status demotes it.
        self.assertEqual(self._accept("R4")["result"], "ACCEPTED")
        self.assertEqual(self._rows()["R4"], ("OPEN", "PENDING"))
        # Re-accepting R1 at the same revision restores every dependent bound to that revision.
        self._accept("R1")
        self.assertEqual(self._rows(), {i: ("ACCEPTED", "ACCEPTED") for i in ("R1", "R2", "R3", "R4")})

    # --- A-requirements-2: public/private writes recoverable as one operation ---

    def _ledger(self):
        return json.loads(self._ledger_text())

    def _write_ledger(self, ledger):
        Path(requirements._path(self.ws, self.project)).write_text(
            json.dumps(ledger), encoding="utf-8")

    def _private_path(self):
        return os.path.join(self.ws.private, "requirements", self._ledger()["config"] + ".bin")

    def _private(self):
        return json.loads(self.store[os.path.abspath(self._private_path())].decode())

    def _write_private_payload(self, private):
        data = json.dumps(private).encode()
        path = self._private_path()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
        self.store[os.path.abspath(path)] = data

    def _live(self):
        return requirements._binding(self.ws, self.project, strict=True, need_sync=True)

    def _save_boom(self):
        real_save = requirements.control.save

        def boom(path, value, *, root=None):
            if os.path.abspath(path) == os.path.abspath(requirements._path(self.ws, self.project)):
                raise OSError("save")
            return real_save(path, value, root=root)

        return boom

    def test_generation_advances_each_operation(self):
        self._import([self._task(checks=[CHECK])])
        self.assertEqual(self._ledger()["generation"], 1)
        self.assertEqual(self._private()["_generation"], 1)
        self._verify("R1")
        self.assertEqual(self._ledger()["generation"], 2)
        self.assertEqual(self._private()["_generation"], 2)
        self._accept("R1")
        self.assertEqual(self._ledger()["generation"], 3)
        self.assertEqual(self._private()["_generation"], 3)

    def test_failed_public_save_rolls_back_private(self):
        self._import([self._task(checks=[CHECK])])
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()), patch("pbz.control.save", self._save_boom()):
            with self.assertRaises(OSError):
                requirements.verify(self.ws, self.project, "R1")
        self.assertIsNone(self._private()["R1"]["verification"])
        self.assertIsNone(self._ledger()["tasks"]["R1"]["verification"])
        self.assertEqual(self._private()["_generation"], self._ledger()["generation"])

    def test_interrupted_accept_rolls_forward_on_status(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        private = self._private()
        private["R1"]["accepted_revision"] = self._live()
        private["_generation"] += 1
        self._write_private_payload(private)
        before = self._live()
        out = requirements.status(self.ws, self.project)
        self.assertEqual(out["tasks"][0]["status"], "ACCEPTED")
        self.assertEqual(self._ledger()["generation"], private["_generation"])
        self.assertEqual(self._ledger()["tasks"]["R1"]["accepted_revision"], private["R1"]["accepted_revision"])
        after = self._live()
        self.assertIsNotNone(after)
        self.assertEqual(before, after)

    def test_interrupted_reverify_clears_acceptance_on_status(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        self._accept("R1")
        self.assertEqual(self._rows()["R1"][0], "ACCEPTED")
        private = self._private()
        private["R1"]["verification"] = {"revision": self._live(), "passed": False,
                                         "checks": [{"id": "c1", "status": "FAIL"}]}
        private["R1"]["accepted_revision"] = None
        private["_generation"] += 1
        self._write_private_payload(private)
        out = requirements.status(self.ws, self.project)
        self.assertEqual(out["tasks"][0]["status"], "INCOMPLETE")
        self.assertIsNone(self._ledger()["tasks"]["R1"]["accepted_revision"])

    def test_failed_rollback_still_rolls_forward(self):
        self._import([self._task(checks=[CHECK])])
        self.ran = []
        calls = []
        real_write = self.protect

        def flaky_write(path, data):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("restore")
            return real_write(path, data)

        with patch("pbz.checks.run_checks", self._pass()), \
                patch("pbz.control.save", self._save_boom()), \
                patch("pbz.dpapi.write_protected", flaky_write):
            with self.assertRaises(OSError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(str(caught.exception), "save")
        out = requirements.status(self.ws, self.project)
        self.assertEqual(out["tasks"][0]["status"], "VERIFIED")
        self.assertEqual(self._ledger()["generation"], self._private()["_generation"])

    def test_reconciliation_save_failure_retries(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        private = self._private()
        private["R1"]["accepted_revision"] = self._live()
        private["_generation"] += 1
        self._write_private_payload(private)
        with patch("pbz.control.save", self._save_boom()):
            out = requirements.status(self.ws, self.project)
        self.assertEqual(out["tasks"][0]["status"], "ACCEPTED")
        self.assertNotEqual(self._ledger().get("generation"), private["_generation"])
        requirements.status(self.ws, self.project)
        self.assertEqual(self._ledger()["generation"], private["_generation"])

    def test_public_ahead_refuses_verify_and_accept(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        ledger = self._ledger()
        ledger["generation"] += 1
        self._write_ledger(ledger)
        before = self._ledger_text()
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "REFUSED")
        with patch("pbz.requirements._human_terminal", return_value=True):
            with self.assertRaises(PbzError) as caught:
                requirements.accept(self.ws, self.project, "R1", human=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._ledger_text(), before)

    def test_legacy_store_without_generation(self):
        self._import([self._task(checks=[CHECK])])
        ledger = self._ledger()
        del ledger["generation"]
        self._write_ledger(ledger)
        private = self._private()
        del private["_generation"]
        del private["R1"]["verification"]
        del private["R1"]["accepted_revision"]
        self._write_private_payload(private)
        self.assertEqual(self._rows()["R1"][0], "OPEN")
        self._verify("R1")
        self.assertEqual(self._ledger()["generation"], 1)
        self.assertEqual(self._private()["_generation"], 1)

    def test_malformed_generations(self):
        self._import([self._task(checks=[CHECK])])
        private = self._private()
        private["_generation"] = "x"
        self._write_private_payload(private)
        self.assertEqual(self._rows()["R1"][0], "OPEN")
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "REFUSED")
        ledger = self._ledger()
        ledger["generation"] = True
        self._write_ledger(ledger)
        with self.assertRaises(PbzError) as caught:
            requirements.status(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_incomplete_snapshot_does_not_reconcile(self):
        self._import([self._task("R1", checks=[CHECK]), self._task("R2")])
        self._verify("R1")
        private = self._private()
        private["R1"]["accepted_revision"] = self._live()
        private["_generation"] += 1
        del private["R2"]
        self._write_private_payload(private)
        out = requirements.status(self.ws, self.project)
        self.assertNotEqual(self._ledger()["generation"], private["_generation"])
        self.assertEqual({t["id"]: t["status"] for t in out["tasks"]}["R1"], "VERIFIED")
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_transient_private_read_failure_refuses_mutation(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        private = self._private()
        private["R1"]["accepted_revision"] = self._live()
        private["_generation"] += 1
        self._write_private_payload(private)
        before_ledger = self._ledger_text()
        before_private = dict(self.store)
        calls = []
        real_read = lambda path: self.store.get(os.path.abspath(path))

        def flaky_read(path):
            calls.append(path)
            if len(calls) == 1:
                raise OSError("transient")
            return real_read(path)

        self.ran = []
        with patch("pbz.dpapi.read_protected", flaky_read), \
                patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._ledger_text(), before_ledger)
        self.assertEqual(self.store, before_private)

    def test_status_works_without_private_or_config(self):
        self._import([self._task(checks=[CHECK])])
        self.store.pop(os.path.abspath(self._private_path()), None)
        Path(self._private_path()).unlink(missing_ok=True)
        self.assertEqual(self._rows()["R1"][0], "OPEN")
        ledger = self._ledger()
        ledger["config"] = "not-a-config"
        self._write_ledger(ledger)
        self.assertEqual(self._rows()["R1"][0], "OPEN")

    def test_forged_public_evidence_cleared_by_projection(self):
        self._import([self._task("R1", checks=[CHECK]), self._task("R2")])
        ledger = self._ledger()
        del ledger["generation"]
        ledger["tasks"]["R2"]["accepted_revision"] = self._live()
        self._write_ledger(ledger)
        private = self._private()
        del private["_generation"]
        for spec in private.values():
            if isinstance(spec, dict):
                spec.pop("verification", None)
                spec.pop("accepted_revision", None)
        self._write_private_payload(private)
        self._verify("R1")
        self.assertIsNone(self._ledger()["tasks"]["R2"]["accepted_revision"])
        self.assertNotEqual(self._rows()["R2"][0], "ACCEPTED")
        self.assertEqual(self._ledger()["generation"], self._private()["_generation"])

    def test_other_task_missing_spec_refuses_before_write(self):
        self._import([self._task("R1", checks=[CHECK]), self._task("R2")])
        private = self._private()
        del private["R2"]
        self._write_private_payload(private)
        before_ledger = self._ledger_text()
        before_private = dict(self.store)
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()):
            with self.assertRaises(PbzError) as caught:
                requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._ledger_text(), before_ledger)
        self.assertEqual(self.store, before_private)

    def test_legacy_interrupted_first_verify_rolls_forward(self):
        self._import([self._task("R1", checks=[CHECK]), self._task("R2")])
        ledger = self._ledger()
        del ledger["generation"]
        self._write_ledger(ledger)
        private = self._private()
        private["_generation"] = 1
        for spec in private.values():
            if isinstance(spec, dict):
                spec.setdefault("verification", None)
                spec.setdefault("accepted_revision", None)
        private["R1"]["verification"] = {"revision": self._live(), "passed": True,
                                         "checks": [{"id": "c1", "status": "PASS"}]}
        private["R1"]["accepted_revision"] = None
        self._write_private_payload(private)
        out = requirements.status(self.ws, self.project)
        self.assertEqual({t["id"]: t["status"] for t in out["tasks"]}["R1"], "VERIFIED")
        self.assertEqual(self._ledger()["generation"], 1)


    def test_accept_distrusts_forged_public_evidence_on_legacy_store(self):
        self._import([self._task(checks=[CHECK])])
        ledger = self._ledger()
        del ledger["generation"]
        ledger["tasks"]["R1"]["verification"] = {"revision": self._live(), "passed": True,
                                                 "checks": [{"id": "c1", "status": "PASS"}]}
        ledger["tasks"]["R1"]["accepted_revision"] = self._live()
        self._write_ledger(ledger)
        private = self._private()
        del private["_generation"]
        private["R1"].pop("verification", None)
        private["R1"].pop("accepted_revision", None)
        self._write_private_payload(private)
        before_ledger = self._ledger_text()
        before_private = dict(self.store)
        with patch("pbz.requirements._human_terminal", return_value=True):
            with self.assertRaises(PbzError) as caught:
                requirements.accept(self.ws, self.project, "R1", human=True)
        self.assertEqual(caught.exception.code, "STALE_EVIDENCE")
        self.assertEqual(self._ledger_text(), before_ledger)
        self.assertEqual(self.store, before_private)


    def test_reconcile_and_publish_save_failures_still_recover(self):
        self._import([self._task(checks=[CHECK])])
        self._verify("R1")
        private = self._private()
        private["R1"]["accepted_revision"] = self._live()
        private["_generation"] += 1
        self._write_private_payload(private)
        persisted_generation = self._ledger()["generation"]
        self.ran = []
        with patch("pbz.checks.run_checks", self._pass()), patch("pbz.control.save", self._save_boom()):
            with self.assertRaises(OSError):
                requirements.verify(self.ws, self.project, "R1")
        # Private restored to the pre-operation ahead snapshot; persisted
        # public ledger unchanged, so the pair is still recoverable.
        self.assertEqual(self._private()["_generation"], private["_generation"])
        self.assertEqual(self._ledger()["generation"], persisted_generation)
        out = requirements.status(self.ws, self.project)
        self.assertEqual(out["tasks"][0]["status"], "ACCEPTED")
        self.assertEqual(self._ledger()["generation"], private["_generation"])


if __name__ == "__main__":
    unittest.main()
