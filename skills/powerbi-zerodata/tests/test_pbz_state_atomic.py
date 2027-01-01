"""Round 16: .pbz state paths use the workspace root, checked reads, and the shipped writer.

Run: python tests/test_pbz_state_atomic.py
"""
from __future__ import annotations

import errno
import json
import multiprocessing
import time
import os
import stat
import sys
import tempfile
import unittest
from contextlib import suppress
from pathlib import Path
from unittest.mock import Mock, patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pbz.common import PbzError, Workspace, append_checked, read_checked  # noqa: E402
from pbz import audit, checks, common, docs, governance, handoff, memory, mirror, tokens  # noqa: E402


CANARY = b"CANARY-STATE-LINE\n"


def allocation_pull(root, private, name, barrier=None, kill=False):
    os.environ["PBZ_PRIVATE_ROOT"] = private
    ws = Workspace(root)
    original = tokens.TokenMap.__init__

    locked = False
    real_lock = getattr(tokens, "WorkspaceLock", None)

    def rendezvous():
        if barrier is not None:
            barrier.wait(timeout=20)

    class ObservedLock:
        def __init__(self, directory):
            self.directory = directory
            self.inner = real_lock(directory)

        def __enter__(self):
            nonlocal locked
            # Both workers hold an actual pre-lock map before either can save.
            snapshot = tokens.TokenMap.__new__(tokens.TokenMap)
            original(snapshot, self.directory)
            rendezvous()
            self.inner.__enter__()
            locked = True
            return self

        def __exit__(self, *exc):
            nonlocal locked
            locked = False
            return self.inner.__exit__(*exc)

    def slow_load(self, directory):
        original(self, directory)
        if not locked:
            # The old implementation loads without a lock. Rendezvous after that
            # load makes its lost update deterministic, rather than sleep-based.
            rendezvous()

    def crash_before_publication(*args, **kwargs):
        os._exit(77)

    def crash_while_locked(*args):
        os._exit(78 if locked else 79)

    with patch.object(tokens, "WorkspaceLock", ObservedLock, create=True), \
            patch.object(tokens.TokenMap, "__init__", slow_load):
        if kill == "locked":
            with patch.object(tokens.TokenMap, "save", crash_while_locked):
                mirror.pull(ws, ws.project(name))
        elif kill:
            with patch("pbz.mirror.write_text", crash_before_publication):
                mirror.pull(ws, ws.project(name))
        else:
            mirror.pull(ws, ws.project(name))


def lock_worker(private, ready, completed, output, hold):
    if not hold:
        ready.set()
    with tokens.WorkspaceLock(private):
        if hold:
            ready.set()
            time.sleep(60)
        else:
            output.put("acquired-after-holder")
            completed.set()


def _synthetic_token_protection():
    from contextlib import ExitStack

    stack = ExitStack()
    if os.name != "nt":
        # Spawned workers use real persistence and locks with synthetic data.
        stack.enter_context(patch.object(tokens.dpapi, "protect", side_effect=lambda data: data))
        stack.enter_context(patch.object(tokens.dpapi, "unprotect", side_effect=lambda data: data))
    return stack


def _synthetic_allocation_pull(root, private, name):
    with _synthetic_token_protection():
        allocation_pull(root, private, name)


def _paused_waiver_save(root, payload, ready, resume):
    ws = Workspace(root)
    path = Path(ws.pbz_dir, "audit", "waivers.json")
    real = os.replace

    def hold(source, destination):
        if Path(destination) == path:
            if json.loads(Path(source).read_bytes()) != payload:
                raise AssertionError("replacement source is not the complete new payload")
            ready.set()
            if not resume.wait(15):
                raise TimeoutError("replacement was not released")
        return real(source, destination)

    with patch("os.replace", hold):
        audit._save_json(ws, ("audit", "waivers.json"), payload)


def _read_waiver_after_death(root, expected):
    actual = audit._load_json(Workspace(root), ("audit", "waivers.json"), None)
    if actual != expected:
        raise AssertionError(f"expected {expected!r}, got {actual!r}")


class StateAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Workspace(self.tmp.name)
        open(os.path.join(self.tmp.name, "Canary.pbip"), "w", encoding="utf-8").close()
        self.project = self.ws.project()

    def _assert_case_failure_is_isolated(self, method, expected_values, case_count):
        test = StateAtomicTests(method)
        assert_equal = test.assertEqual
        cases_seen = 0

        def fail_first_case(actual, expected, *args, **kwargs):
            nonlocal cases_seen
            if expected in expected_values:
                cases_seen += 1
                if cases_seen == 1:
                    test.fail("injected first-case failure")
            assert_equal(actual, expected, *args, **kwargs)

        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": self.tmp.name}), \
                patch.object(test, "assertEqual", side_effect=fail_first_case):
            result = test.run()

        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.failures), 1)
        failed_case, traceback = result.failures[0]
        self.assertIn("injected first-case failure", traceback)
        self.assertEqual(
            (failed_case.id().startswith(test.id() + " ("), cases_seen),
            (True, case_count),
            "expected a case label in the failure and every case to run",
        )

    def test_windows_allocator_retry_cases_report_failure_and_continue(self):
        self._assert_case_failure_is_isolated(
            "test_windows_allocator_retry_classification_and_deadline", (1, 2), 4
        )

    def test_append_path_swap_cases_report_failure_and_continue(self):
        self._assert_case_failure_is_isolated(
            "test_append_checked_refuses_same_inode_path_swap", ("UNSAFE_PATH",), 3
        )

    def test_malformed_audit_cases_report_failure_and_continue(self):
        self._assert_case_failure_is_isolated(
            "test_structurally_malformed_audit_state_is_refused", ("REFUSED",), 8
        )

    def test_save_state_refuses_swapped_private_directory(self):
        private = Path(self.tmp.name, "private")
        self.ws.private = str(private)
        private.mkdir()
        state = checks._load_state(self.ws)
        target = private.with_name("other")
        private.rename(target)
        try:
            private.symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("directory symlink is unavailable")
        with self.assertRaises(PbzError) as caught:
            checks._save_state(self.ws, state)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(list(target.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "rename directory containing an open file")
    def test_save_state_rechecks_private_after_sync(self):
        private = Path(self.tmp.name, "private")
        self.ws.private = str(private)
        moved = private.with_name("moved")
        sync = os.fsync

        def swap(fd):
            sync(fd)
            private.rename(moved)
            private.symlink_to(moved, target_is_directory=True)

        with patch.object(os, "fsync", side_effect=swap), self.assertRaises(PbzError) as caught:
            checks._save_state(self.ws, {"probes": 1})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertFalse((moved / "state.json").exists())

    def test_save_state_refuses_leaf_swapped_after_sync(self):
        self.ws.private = os.path.join(self.tmp.name, "private")
        path = Path(checks._state_path(self.ws))
        target = Path(self.tmp.name, "other")
        target.write_bytes(b"original")
        sync = os.fsync

        def swap(fd):
            sync(fd)
            try:
                path.symlink_to(target)
            except OSError:
                self.skipTest("file symlink is unavailable")

        with patch.object(os, "fsync", side_effect=swap), self.assertRaises(PbzError) as caught:
            checks._save_state(self.ws, {"probes": 1})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), b"original")

    @unittest.skipUnless(os.name == "posix", "POSIX directory sync")
    def test_spend_survives_post_replace_directory_sync_failure(self):
        self.ws.private = os.path.join(self.tmp.name, "private")
        path = Path(checks._state_path(self.ws))
        sync = os.fsync
        attempts = []

        def fail_directory_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode) and path.exists():
                self.assertTrue(os.path.samestat(os.fstat(fd), path.parent.stat()))
                attempts.append(json.loads(path.read_bytes())["probes"])
                raise OSError(errno.EIO, "directory sync failed")
            return sync(fd)

        with patch.object(os, "fsync", side_effect=fail_directory_sync):
            self.assertTrue(checks.spend(self.ws, "probes"))
        self.assertEqual(checks._load_state(self.ws)["probes"], 1)
        self.assertEqual(attempts, [1])

    def _allocation_projects(self):
        private = os.path.join(self.tmp.name, "private")
        root = os.path.join(self.tmp.name, "workspace")
        os.makedirs(root)
        for name in ("A", "B"):
            open(os.path.join(root, name + ".pbip"), "w").close()
            definition = os.path.join(root, name + ".SemanticModel", "definition")
            os.makedirs(os.path.join(definition, "tables"))
            for rel, text in {
                "model.tmdl": "model Model\n\tref table T\n",
                "tables/T.tmdl": 'table T\n\tmeasure M = "' + name + '@example.invalid"\n',
            }.items():
                Path(definition, rel).write_bytes(text.encode("utf-8"))
        return root, private

    def _start_process(self, process):
        process.start()
        self.addCleanup(self._cleanup_process, process)
        return process

    def _cleanup_process(self, process):
        try:
            if getattr(process, "pid", None) is None:
                return
        except Exception:
            return
        with suppress(Exception):
            if process.is_alive():
                process.terminate()
        with suppress(Exception):
            process.join(5)
        with suppress(Exception):
            if not process.is_alive():
                return
        with suppress(Exception):
            process.kill()
        with suppress(Exception):
            process.join(5)
        with suppress(Exception):
            if not process.is_alive():
                return
        raise AssertionError(f"child process {process.pid} survived terminate and kill")

    def _cleanup_children_and_output(self, children, output):
        first_error = None
        for child in children:
            try:
                self._cleanup_process(child)
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        try:
            output.close()
        except BaseException as exc:
            if first_error is None:
                first_error = exc
        if first_error is not None:
            raise first_error

    def _join_process(self, process, expected=0):
        process.join(30)
        if process.is_alive():
            self._cleanup_process(process)
            self.fail("allocator process deadlocked")
        self.assertEqual(process.exitcode, expected)

    def test_extended_prefix_on_a_new_lock_stays_inside_private(self):
        private = os.path.join(self.tmp.name, "private")
        os.makedirs(private)
        lock = os.path.join(private, "transactions", "A", ".commit-lock")
        os.makedirs(os.path.dirname(lock))
        real_realpath = os.path.realpath

        def mixed(path):
            resolved = real_realpath(path)
            if os.path.normcase(resolved) == os.path.normcase(real_realpath(private)):
                return resolved
            if not resolved.startswith("\\\\?\\"):
                return "\\\\?\\" + resolved
            return resolved

        with patch("pbz.common.os.path.realpath", side_effect=mixed):
            from pbz import common
            common._contained(lock, private)

        def escaped(path):
            resolved = real_realpath(path)
            if os.path.normcase(resolved) == os.path.normcase(real_realpath(private)):
                return resolved
            return "\\\\?\\D:\\outside"

        with patch("pbz.common.os.path.realpath", side_effect=escaped):
            from pbz import common
            with self.assertRaises(PbzError) as caught:
                common._contained(lock, private)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_parallel_workspace_allocations_roundtrip_after_restart(self):
        root, private = self._allocation_projects()
        ctx = multiprocessing.get_context("spawn")
        barrier = ctx.Barrier(2)
        processes = [ctx.Process(target=allocation_pull, args=(root, private, name, barrier))
                     for name in ("A", "B")]
        for process in processes:
            self._start_process(process)
        for process in processes:
            self._join_process(process)
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            ws = Workspace(root)  # Fresh map and workspace after both workers exit.
            tm = tokens.TokenMap(ws.private)
            allocated = []
            for name in ("A", "B"):
                project = ws.project(name)
                for rel, real in mirror.project_files(project):
                    with open(os.path.join(ws.mirror, *rel.split("/")), encoding="utf-8") as handle:
                        text = handle.read()
                    back, unknown = mirror._detokenize(rel, text, tm)
                    self.assertFalse(unknown)
                    self.assertEqual(back.encode(), Path(real).read_bytes())
                    if rel.endswith("tables/T.tmdl"):
                        allocated.append(tokens.TOKEN_RE.findall(text)[0])
            self.assertNotEqual(*allocated)
            self.assertEqual(allocated[0].rsplit("#", 1)[0], allocated[1].rsplit("#", 1)[0])
            project = ws.project("A")
            rel = "A.SemanticModel/definition/tables/T.tmdl"
            real = mirror._real_path(ws, rel)
            original = Path(real).read_bytes()
            man = mirror.load_manifest(ws, project)
            man["files"][rel]["mirror"] = "0" * 64  # Force a rewrite of the unchanged candidate.
            mirror.save_manifest(ws, project, man)
            with patch("pbz.mirror.validate.run_stage", return_value=[]), \
                    patch("pbz.mirror.desktop.find_instance", return_value=None), \
                    patch("pbz.mirror.write_text", wraps=mirror.write_text) as writes:
                out = mirror.push(ws, project)
            self.assertEqual(out["result"], "PUSHED")
            self.assertTrue(any(call.args[0] == real for call in writes.call_args_list))
            self.assertEqual(Path(real).read_bytes(), original)

    def test_checks_reload_allocator_after_engine_and_concurrent_pull(self):
        root, private = self._allocation_projects()
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            ws = Workspace(root)
            mirror.pull(ws, ws.project("A"))

            def engine(*args, **kwargs):
                # Pull must complete while the engine call is still outstanding.
                ctx = multiprocessing.get_context("spawn")
                process = ctx.Process(target=allocation_pull, args=(root, private, "B"))
                self._start_process(process)
                self._join_process(process)
                return {"ok": True, "checks": [{"id": "c", "status": "PASS",
                        "groups": [{"T[C]": {"hmac": "digest"}}]}]}

            with patch("pbz.checks.desktop.require_port", return_value=1), \
                    patch("pbz.checks.engine_call", engine):
                out = checks.run_checks(ws, ws.project("A"),
                        {"checks": [{"id": "c", "kind": "executes", "expr": "[M]"}]})
            self.assertEqual(out["results"][0]["status"], "PASS")
            tm = tokens.TokenMap(ws.private)
            self.assertTrue(any(rec.get("hmac") == "digest" for rec in tm.data["tokens"].values()))
            rel = "B.SemanticModel/definition/tables/T.tmdl"
            text = Path(os.path.join(ws.mirror, *rel.split("/"))).read_text(encoding="utf-8")
            back, unknown = mirror._detokenize(rel, text, tm)
            self.assertFalse(unknown)
            self.assertEqual(back.encode(), Path(mirror._real_path(ws, rel)).read_bytes())

    def test_allocator_lock_released_on_process_death(self):
        root, private = self._allocation_projects()
        ctx = multiprocessing.get_context("spawn")
        ready, attempted, completed = ctx.Event(), ctx.Event(), ctx.Event()
        output = ctx.Queue()
        holder = ctx.Process(target=lock_worker, args=(private, ready, None, None, True))
        waiter = ctx.Process(target=lock_worker, args=(private, attempted, completed, output, False))
        try:
            self._start_process(holder)
            self.assertTrue(ready.wait(10), "holder did not acquire lock")
            self._start_process(waiter)
            self.assertTrue(attempted.wait(10), "waiter did not attempt lock")
            self.assertFalse(completed.wait(0.3), "waiter bypassed live holder")
            self.assertTrue(waiter.is_alive())
            holder.kill()
            holder.join(5)
            self._join_process(waiter)
            self.assertTrue(completed.is_set())
            self.assertEqual(output.get(timeout=5), "acquired-after-holder")
        finally:
            self._cleanup_children_and_output((holder, waiter), output)

    def test_kill_after_map_save_before_publication(self):
        root, private = self._allocation_projects()
        ctx = multiprocessing.get_context("spawn")
        process = ctx.Process(target=allocation_pull, args=(root, private, "A", None, True))
        self._start_process(process)
        self._join_process(process, 77)
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            ws = Workspace(root)
            saved = tokens.TokenMap(ws.private).data["tokens"]
            self.assertTrue(saved)
            self.assertFalse(os.path.exists(os.path.join(ws.mirror, "A.SemanticModel")))
            # Recover the existing project commit lock; the allocator lock released on death.
            mirror.recover(ws, ws.project("A"))
            self.assertEqual(mirror.pull(ws, ws.project("B"))["result"], "PULLED")
            self.assertEqual(mirror.pull(ws, ws.project("A"))["result"], "PULLED")
            tm = tokens.TokenMap(ws.private)
            for token, record in saved.items():
                self.assertEqual(tm.get(token), record)
            rel = "A.SemanticModel/definition/tables/T.tmdl"
            text = Path(os.path.join(ws.mirror, *rel.split("/"))).read_text(encoding="utf-8")
            self.assertEqual(mirror._detokenize(rel, text, tm)[0].encode(),
                             Path(mirror._real_path(ws, rel)).read_bytes())

    def test_allocation_recovers_after_crash_while_locked(self):
        root, private = self._allocation_projects()
        ctx = multiprocessing.get_context("spawn")
        crashed = self._start_process(ctx.Process(
            target=allocation_pull, args=(root, private, "A", None, "locked"),
        ))
        self._join_process(crashed, 78)
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            ws = Workspace(root)
            self.assertFalse(Path(ws.mirror, "A.SemanticModel").exists())
            with patch.object(mirror.desktop, "find_instance", return_value=None):
                recovered = mirror.recover(ws, ws.project("A"))
            self.assertEqual(recovered["result"], "RECOVERED")
            for name in ("B", "A"):
                child = self._start_process(ctx.Process(
                    target=_synthetic_allocation_pull, args=(root, private, name),
                ))
                self._join_process(child)
            with _synthetic_token_protection():
                tm = tokens.TokenMap(ws.private)
            for name in ("A", "B"):
                rel = f"{name}.SemanticModel/definition/tables/T.tmdl"
                text = Path(ws.mirror, rel).read_text(encoding="utf-8")
                self.assertTrue(tokens.TOKEN_RE.search(text))
                detokenized, unknown = mirror._detokenize(rel, text, tm)
                self.assertFalse(unknown)
                self.assertEqual(detokenized.encode(), Path(mirror._real_path(ws, rel)).read_bytes())

    def test_checked_read_during_atomic_waiver_replacements(self):
        from concurrent.futures import Future
        from threading import Event, Thread

        parts = ("audit", "waivers.json")
        path = Path(self.ws.pbz_dir, *parts)
        payloads = ({"a": {"reason": "old" * 4096}, "shared": {"reason": "one"}},
                    {"b": {"reason": "new" * 8192}, "shared": {"reason": "two"}})
        audit._save_json(self.ws, parts, payloads[0])
        phases = [(Event(), Event(), Event()) for _ in range(8)]
        real = os.replace
        current = 0

        def hold(source, destination):
            if Path(destination) == path:
                ready, resume, _done = phases[current]
                ready.set()
                if not resume.wait(5):
                    raise TimeoutError("reader did not release replacement")
            return real(source, destination)

        def publish():
            nonlocal current
            for current, (_ready, _resume, done) in enumerate(phases):
                audit._save_json(self.ws, parts, payloads[(current + 1) % 2])
                done.set()

        finished = Future()

        def writer():
            try:
                publish()
            except BaseException as exc:
                finished.set_exception(exc)
            else:
                finished.set_result(None)

        observed = 0
        worker = Thread(target=writer, daemon=True)
        with patch("os.replace", hold):
            worker.start()
            try:
                for index, (ready, resume, done) in enumerate(phases):
                    self.assertTrue(ready.wait(5), "writer did not prepare replacement")
                    self.assertEqual(audit._load_json(self.ws, parts, None), payloads[index % 2])

                    def publish_during_read(_path):
                        # Land between the checked stat and open, before a reader can
                        # hold a Windows handle that prevents replacement.
                        resume.set()
                        self.assertTrue(done.wait(5), "writer did not publish replacement")

                    with patch.object(common, "_read_checked_hook", publish_during_read):
                        try:
                            result = read_checked(path, root=self.ws.root)
                        except PbzError as exc:
                            # The checked reader can refuse an observed identity change.
                            self.assertEqual(exc.code, "UNSAFE_PATH")
                        else:
                            self.assertIn(json.loads(result), payloads)
                    self.assertTrue(done.is_set())
                    self.assertEqual(audit._load_json(self.ws, parts, None), payloads[(index + 1) % 2])
                    observed += 1
            finally:
                for _ready, resume, _done in phases:
                    resume.set()
                worker.join(10)
                self.assertFalse(worker.is_alive(), "waiver writer did not exit")
        finished.result(timeout=0)
        self.assertEqual(observed, len(phases))

    def test_kill_after_waiver_temp_preparation(self):
        ctx = multiprocessing.get_context("spawn")
        parts = ("audit", "waivers.json")
        path = Path(self.ws.pbz_dir, *parts)
        old = {"old": {"reason": "committed"}}
        new = {"new": {"reason": "prepared"}}
        for expected in (None, old):
            with self.subTest(existing=expected is not None):
                if expected is not None:
                    audit._save_json(self.ws, parts, old)
                before = path.read_bytes() if expected is not None else None
                ready, resume = ctx.Event(), ctx.Event()
                child = self._start_process(ctx.Process(
                    target=_paused_waiver_save, args=(self.ws.root, new, ready, resume),
                ))
                try:
                    self.assertTrue(ready.wait(10), "writer did not prepare temporary payload")
                    child.kill()
                    child.join(5)
                    self.assertFalse(child.is_alive())
                    self.assertNotEqual(child.exitcode, 0)
                    reader = self._start_process(ctx.Process(
                        target=_read_waiver_after_death, args=(self.ws.root, expected),
                    ))
                    self._join_process(reader)
                    if before is None:
                        self.assertFalse(path.exists())
                    else:
                        self.assertEqual(path.read_bytes(), before)
                finally:
                    self._cleanup_process(child)

    def test_governance_allocator_lock_wraps_load_allocate_save(self):
        active = []

        class Lock:
            def __init__(self, directory):
                self.directory = directory

            def __enter__(inner):
                self.assertEqual(inner.directory, self.ws.private)
                active.append(True)

            def __exit__(inner, *exc):
                active.pop()

        tm = Mock()
        tm.raw.side_effect = lambda *a: self.assertTrue(active) or "«pii#1»"
        tm.save.side_effect = lambda: self.assertTrue(active)

        def load(directory):
            self.assertTrue(active)
            return tm

        with patch.object(tokens, "WorkspaceLock", Lock), patch.object(governance, "TokenMap", load):
            self.assertEqual(governance._member_token(self.ws, "member@example.invalid"), "«pii#1»")
        tm.save.assert_called_once_with()
        self.assertFalse(active)

    def test_allocator_hardlink_refused(self):
        os.makedirs(self.ws.private, exist_ok=True)
        source = Path(self.ws.private, "source")
        source.write_bytes(b"canary")
        os.link(source, Path(self.ws.private, "tokens.lock"))
        with self.assertRaises(PbzError) as caught:
            with tokens.WorkspaceLock(self.ws.private):
                self.fail("hardlink accepted")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(source.read_bytes(), b"canary")

    @unittest.skipIf(os.name == "nt", "cannot rename an open lock on Windows")
    def test_allocator_replaced_path_refused(self):
        original_open = os.open

        def swap(path, *args, **kwargs):
            fd = original_open(path, *args, **kwargs)
            if str(path).endswith("tokens.lock"):
                try:
                    os.rename(path, str(path) + ".old")
                except PermissionError:
                    os.close(fd)
                    self.skipTest("cannot rename an open lock")
                Path(path).write_bytes(b"replacement")
            return fd

        with patch("os.open", swap), self.assertRaises(PbzError) as caught:
            with tokens.WorkspaceLock(self.ws.private):
                self.fail("replaced path accepted")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_allocator_stat_identity_mismatch_refused(self):
        real_stat = os.stat
        path = os.path.join(self.ws.private, "tokens.lock")

        def changed(target, *args, **kwargs):
            result = real_stat(target, *args, **kwargs)
            if str(target) == path:
                values = list(result)
                values[1] += 1
                return os.stat_result(values)
            return result

        with patch.object(tokens.os, "stat", changed), self.assertRaises(PbzError) as caught:
            with tokens.WorkspaceLock(self.ws.private):
                self.fail("mismatched identity accepted")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    @unittest.skipIf(os.name == "nt", "POSIX flock only")
    def test_allocator_path_swapped_during_acquisition_refused(self):
        import fcntl
        real_flock = fcntl.flock
        path = os.path.join(self.ws.private, "tokens.lock")
        calls = []

        def swapped(fd, operation):
            if not calls:
                os.rename(path, path + ".old")
                with open(path, "wb") as handle:
                    handle.write(b"replacement")
            calls.append(operation)
            return real_flock(fd, operation)

        lock = tokens.WorkspaceLock(self.ws.private)
        with patch.object(fcntl, "flock", swapped), self.assertRaises(PbzError) as caught:
            with lock:
                self.fail("post-acquisition swap accepted")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(lock.fd, -1)
        self.assertEqual(len(calls), 1)

    @unittest.skipIf(os.name == "nt", "POSIX flock only")
    def test_allocator_posix_deadline(self):
        import fcntl
        with tokens.WorkspaceLock(self.ws.private):
            # The old blocking implementation must fail promptly too, rather than hang the suite.
            real_flock = fcntl.flock

            def nonblocking(fd, operation):
                self.assertTrue(operation & fcntl.LOCK_NB)
                return real_flock(fd, operation)

            with patch.object(fcntl, "flock", nonblocking), \
                    patch.object(tokens.time, "monotonic", side_effect=[0, 120]), \
                    patch.object(tokens.time, "sleep") as sleep:
                with self.assertRaises(PbzError) as caught:
                    with tokens.WorkspaceLock(self.ws.private):
                        self.fail("busy lock accepted")
            self.assertEqual(caught.exception.code, "COMMIT_BUSY")
            sleep.assert_not_called()

    def test_windows_allocator_retry_classification_and_deadline(self):
        for case, errors, clock, expected in (
            ("eacces-retry", [OSError(errno.EACCES, "busy"), None], [0, 1], None),
            ("eagain-retry", [OSError(errno.EAGAIN, "busy"), None], [0, 1], None),
            ("eio", [OSError(errno.EIO, "broken")], [0], OSError),
            ("deadline", [OSError(errno.EACCES, "busy")], [0, 120], PbzError),
        ):
            with self.subTest(case=case):
                msvcrt = Mock(LK_NBLCK=1)
                msvcrt.locking.side_effect = errors
                with patch.dict(sys.modules, {"msvcrt": msvcrt}), \
                        patch.object(tokens.os, "name", "nt"), \
                        patch.object(tokens.time, "monotonic", side_effect=clock), \
                        patch.object(tokens.time, "sleep"):
                    if expected:
                        with self.assertRaises(expected) as caught:
                            with tokens.WorkspaceLock(self.ws.private):
                                self.fail("lock should fail")
                        if expected is PbzError:
                            self.assertEqual(caught.exception.code, "COMMIT_BUSY")
                    else:
                        with tokens.WorkspaceLock(self.ws.private):
                            pass
                    self.assertEqual(msvcrt.locking.call_count, len(errors))

    def test_allocator_competing_initializer_retries_under_lock(self):
        real_write = os.write
        writes = []

        def write(fd, data):
            writes.append(data)
            if len(writes) == 1:
                raise OSError(errno.EACCES, "initializer busy")
            return real_write(fd, data)

        with patch.object(tokens.os, "write", write):
            with tokens.WorkspaceLock(self.ws.private) as lock:
                self.assertEqual(os.fstat(lock.fd).st_size, 1)
        self.assertEqual(writes, [b"\0", b"\0"])

    def test_windows_token_save_directory_flush_and_refusal(self):
        import ctypes
        kernel = Mock()
        kernel.CreateFileW.return_value = 123
        kernel.FlushFileBuffers.return_value = 1
        tm = tokens.TokenMap(self.ws.private)
        tm.raw("pii", "secret", "tmdl")
        with patch.object(tokens.os, "name", "nt"), \
                patch.object(ctypes, "windll", Mock(kernel32=kernel), create=True):
            tm.save()
        self.assertEqual(kernel.CreateFileW.call_args.args[5], 0x02000000)
        kernel.FlushFileBuffers.assert_called_once_with(123)
        kernel.CloseHandle.assert_called_once_with(123)
        self.assertFalse(tm.dirty)
        for opened, flushed in ((123, 0), (ctypes.c_void_p(-1).value, 1)):
            kernel.reset_mock()
            kernel.CreateFileW.return_value = opened
            kernel.FlushFileBuffers.return_value = flushed
            tm.raw("pii", str(opened), "tmdl")
            tm.dirty = True
            with patch.object(tokens.os, "name", "nt"), \
                    patch.object(ctypes, "windll", Mock(kernel32=kernel), create=True):
                with self.assertRaises(PbzError) as caught:
                    tm.save()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertTrue(tm.dirty)
            self.assertEqual(kernel.CloseHandle.call_count, int(opened == 123))

    def _assert_token_marker_matches(self, tm):
        with open(os.path.join(self.ws.private, "tokens.durable"), "rb") as marker, open(tm.path, "rb") as payload:
            self.assertEqual(marker.read(), tokens.sha(payload.read()).encode("ascii"))

    def test_token_durability_failure_retried_by_fresh_map(self):
        tm = tokens.TokenMap(self.ws.private)
        tm.raw("pii", "first", "tmdl")
        # Exercise the Windows-style flush hook portably, as the existing save tests do.
        with patch.object(tokens.os, "name", "nt"), \
                patch.object(tokens, "_flush_windows_directory") as flush:
            tm.save()
            self._assert_token_marker_matches(tm)
            tm.raw("pii", "second", "tmdl")
            flush.side_effect = PbzError("REFUSED", "directory flush failed")
            with self.assertRaises(PbzError) as caught:
                tm.save()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertTrue(tm.dirty)
            self.assertTrue(tm._unconfirmed)
            fresh = tokens.TokenMap(self.ws.private)
            self.assertFalse(fresh.dirty)
            with self.assertRaises(PbzError) as caught:
                fresh.save()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertTrue(fresh._unconfirmed)
            flush.side_effect = None
            fresh.save()
            self.assertFalse(fresh._unconfirmed)
            flush.reset_mock()
            tokens.TokenMap(self.ws.private).save()
            flush.assert_not_called()
            self._assert_token_marker_matches(tm)

    def test_deleted_durability_marker_retries_clean_save(self):
        tm = tokens.TokenMap(self.ws.private)
        tm.raw("pii", "first", "tmdl")
        with patch.object(tokens.os, "name", "nt"), \
                patch.object(tokens, "_flush_windows_directory") as flush:
            tm.save()
            marker = os.path.join(self.ws.private, "tokens.durable")
            os.remove(marker)
            fresh = tokens.TokenMap(self.ws.private)
            self.assertFalse(fresh.dirty)
            flush.reset_mock()
            fresh.save()
            flush.assert_called_once()
            self._assert_token_marker_matches(tm)

    def _junction(self, link: str, target: str) -> None:
        from _junction import make_junction
        make_junction(self, link, target)

    def _outside(self) -> str:
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        return external.name

    def _project_map(self) -> dict:
        out = {}
        for cur, dirs, files in os.walk(self.tmp.name):
            dirs[:] = [d for d in dirs if d != ".pbz"]
            for name in files:
                path = os.path.join(cur, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    out[path] = Path(path).read_bytes()
        return out

    def test_junctioned_pbz_refuses_before_mutation(self):
        outside = self._outside()
        for name, body in (
            ("memory.json", CANARY),
            ("handoff.json", CANARY),
            ("push-log.jsonl", CANARY),
        ):
            with open(os.path.join(outside, name), "wb") as handle:
                handle.write(body)
        os.makedirs(os.path.join(outside, "audit"))
        with open(os.path.join(outside, "audit", "waivers.json"), "wb") as handle:
            handle.write(CANARY)
        self._junction(self.ws.pbz_dir, outside)
        before = self._project_map()
        spends = {"n": 0}
        engines = {"n": 0}

        def spend(*_a, **_k):
            spends["n"] += 1
            return True

        def engine(*_a, **_k):
            engines["n"] += 1
            return {"ok": True}

        with patch("pbz.checks.spend", spend), patch("pbz.memory.engine_call", engine), \
                patch("pbz.memory.desktop.require_port", return_value=1):
            with self.assertRaises(PbzError) as caught:
                memory.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(spends["n"], 0)
        self.assertEqual(engines["n"], 0)
        with self.assertRaises(PbzError) as caught:
            handoff.build(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        with self.assertRaises(PbzError) as caught:
            audit._load_json(self.ws, ("audit", "waivers.json"), {})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        with self.assertRaises(PbzError) as caught:
            docs._changelog(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn(b"CANARY-STATE-LINE", str(caught.exception).encode())
        with self.assertRaises(PbzError) as caught:
            mirror.push(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(Path(os.path.join(outside, "memory.json")).read_bytes(), CANARY)
        self.assertEqual(Path(os.path.join(outside, "handoff.json")).read_bytes(), CANARY)
        self.assertEqual(Path(os.path.join(outside, "push-log.jsonl")).read_bytes(), CANARY)
        self.assertEqual(Path(os.path.join(outside, "audit", "waivers.json")).read_bytes(), CANARY)
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])
        self.assertEqual(list(Path(outside).rglob("*.tmp")), [])
        self.assertEqual(self._project_map(), before)

    def test_memory_leaf_symlink_is_refused_before_budget(self):
        outside = self._outside()
        secret = os.path.join(outside, "memory.json")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        os.makedirs(self.ws.pbz_dir)
        try:
            os.symlink(secret, os.path.join(self.ws.pbz_dir, "memory.json"))
        except OSError:
            self.skipTest("file symlink is unavailable")
        spends = {"n": 0}
        with patch("pbz.checks.spend", lambda *_a, **_k: spends.__setitem__("n", spends["n"] + 1) or True), \
                patch("pbz.memory.engine_call", lambda *_a, **_k: {"ok": True}), \
                patch("pbz.memory.desktop.require_port", return_value=1):
            with self.assertRaises(PbzError) as caught:
                memory.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(spends["n"], 0)
        self.assertEqual(Path(secret).read_bytes(), CANARY)

    def test_hardlinked_state_is_not_read(self):
        outside = self._outside()
        secret = os.path.join(outside, "secret.json")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        os.makedirs(os.path.join(self.ws.pbz_dir, "audit"))
        linked = os.path.join(self.ws.pbz_dir, "audit", "waivers.json")
        log = os.path.join(self.ws.pbz_dir, "push-log.jsonl")
        try:
            os.link(secret, linked)
            os.link(secret, log)
        except OSError:
            self.skipTest("hard links are unavailable")
        reads = {"n": 0}
        real_open = open

        def counting(path, *args, **kwargs):
            reads["n"] += 1
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", counting):
            with self.assertRaises(PbzError) as caught:
                audit._load_json(self.ws, ("audit", "waivers.json"), {})
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            with self.assertRaises(PbzError) as caught:
                docs._changelog(self.ws, self.project)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            with self.assertRaises(PbzError) as caught:
                mirror._log_push(self.ws, self.project, "s", ["+ measure X"])
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(reads["n"], 0)
        self.assertNotIn(b"CANARY", str(caught.exception).encode())
        self.assertEqual(Path(secret).read_bytes(), CANARY)

    def test_substituted_handle_is_not_read(self):
        os.makedirs(self.ws.pbz_dir)
        path = os.path.join(self.ws.pbz_dir, "push-log.jsonl")
        with open(path, "wb") as handle:
            handle.write(b"safe\n")
        outside = self._outside()
        other = os.path.join(outside, "other.jsonl")
        with open(other, "wb") as handle:
            handle.write(CANARY)
        reads = {"n": 0}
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

        def swapped(target, *args, **kwargs):
            chosen = other if os.path.normcase(str(target)) == os.path.normcase(path) else target
            return Guard(real_open(chosen, *args, **kwargs))

        with patch("builtins.open", swapped):
            with self.assertRaises(PbzError) as caught:
                read_checked(path, root=self.ws.root)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(reads["n"], 0)
        self.assertEqual(Path(other).read_bytes(), CANARY)

    def test_append_checked_refuses_same_inode_path_swap(self):
        import pbz.common as common_mod
        os.makedirs(self.ws.pbz_dir)
        path = os.path.join(self.ws.pbz_dir, "push-log.jsonl")
        outside = self._outside()
        canary = os.path.join(outside, "canary.jsonl")
        real_open = os.open
        real_write = os.write
        real_close = os.close
        real_lstat = os.lstat
        real_reparse = common_mod._reparse_link
        real_contained = common_mod._contained

        def count_write(fd, data):
            writes["n"] += 1
            return real_write(fd, data)

        def count_close(fd):
            closed["n"] += 1
            return real_close(fd)

        def mark_open(target, flags, mode=0o777):
            fd = real_open(target, flags, mode)
            if os.path.normcase(str(target)) == os.path.normcase(path):
                opened["n"] += 1
            return fd

        def lstat_identity_break(target):
            st = real_lstat(target)
            if opened["n"] and os.path.normcase(str(target)) == os.path.normcase(path):
                # Same handle identity survived open; the live path entry no longer matches.
                return real_lstat(canary)
            return st

        def reparse_after(target):
            if opened["n"] and os.path.normcase(str(target)) == os.path.normcase(path):
                return True
            return real_reparse(target)

        def contained_after(target, root):
            if opened["n"] and os.path.normcase(str(target)) == os.path.normcase(path):
                raise PbzError("UNSAFE_PATH", "refusing to write through a link")
            return real_contained(target, root)

        for case, injector in (
            ("os.lstat", lstat_identity_break),
            ("pbz.common._reparse_link", reparse_after),
            ("pbz.common._contained", contained_after),
        ):
            with self.subTest(injector=case):
                Path(path).write_bytes(b"safe\n")
                Path(canary).write_bytes(CANARY)
                before = Path(path).read_bytes()
                external = Path(canary).read_bytes()
                writes = {"n": 0}
                closed = {"n": 0}
                opened = {"n": 0}
                patches = [patch("os.open", mark_open), patch("os.write", count_write),
                           patch("os.close", count_close), patch(case, injector)]
                from contextlib import ExitStack
                with ExitStack() as stack:
                    for item in patches:
                        stack.enter_context(item)
                    with self.assertRaises(PbzError) as caught:
                        append_checked(path, "line\n", root=self.ws.root)
                self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                self.assertEqual(writes["n"], 0)
                self.assertGreaterEqual(closed["n"], 1)
                self.assertEqual(Path(path).read_bytes(), before)
                self.assertEqual(Path(canary).read_bytes(), external)
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])

    def test_default_state_lock_file_persists_after_exit(self):
        # A-checks-1: the default lock is never unlinked, so a waiter and a
        # later contender always lock the same inode, like every named lock.
        self.ws.private = os.path.join(self.tmp.name, "private")
        lock_path = os.path.join(self.ws.private, "state.json.lock")
        with checks._StateLock(self.ws):
            first = os.stat(lock_path)
        self.assertTrue(os.path.exists(lock_path),
                        "default state lock file must persist after exit")
        with checks._StateLock(self.ws):
            second = os.stat(lock_path)
        self.assertEqual((second.st_dev, second.st_ino), (first.st_dev, first.st_ino))
        self.assertTrue(os.path.exists(lock_path))

    def _concurrent_create(self, path, create):
        """One-shot wrapper on the absence observation in append_checked.

        The first lexists(path) is preflight_regular's; the second is the
        absence check in append_checked itself, the seam both versions
        exercise. It returns the observed absence while `create` lands the
        competing file before control returns to append_checked.
        """
        real_lexists = os.path.lexists
        state = {"seen": 0, "fired": 0}

        def lexists(target):
            if str(target) == path:
                state["seen"] += 1
                if state["seen"] == 2:
                    observed = real_lexists(target)
                    create()
                    state["fired"] += 1
                    return observed
            return real_lexists(target)

        return lexists, state

    def test_uncapped_append_appends_to_concurrently_created_file(self):
        # A-core-2: a file created between the absence check and the write
        # is appended to, never replaced.
        path = os.path.join(self.tmp.name, "append.log")
        sentinel = b"sentinel\n"

        def create():
            with open(path, "wb") as handle:
                handle.write(sentinel)

        lexists, state = self._concurrent_create(path, create)
        with patch("os.path.lexists", lexists):
            append_checked(path, "payload\n", root=self.tmp.name)
        self.assertEqual(state["fired"], 1, "competing creation must have fired")
        self.assertEqual(Path(path).read_bytes(), sentinel + b"payload\n")

    def test_append_flags_always_binary(self):
        sentinel = 1 << 40
        with patch.object(os, "O_BINARY", sentinel, create=True):
            for cap in (None, 1024):
                for create in (False, True):
                    with self.subTest(cap=cap, create=create):
                        self.assertEqual(common._append_flags(cap, create=create) & sentinel, sentinel)

    def test_uncapped_append_refuses_concurrently_created_symlink(self):
        # A-core-2 control: a concurrently created symlink is refused and
        # its target is untouched.
        outside = self._outside()
        canary = os.path.join(outside, "canary.log")
        Path(canary).write_bytes(CANARY)
        path = os.path.join(self.tmp.name, "append-link.log")

        def create():
            try:
                os.symlink(canary, path)
            except OSError:
                raise unittest.SkipTest("file symlink is unavailable")

        lexists, state = self._concurrent_create(path, create)
        with patch("os.path.lexists", lexists):
            with self.assertRaises(PbzError) as caught:
                append_checked(path, "payload\n", root=self.tmp.name)
        self.assertEqual(state["fired"], 1, "competing creation must have fired")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(Path(canary).read_bytes(), CANARY)
        self.assertTrue(os.path.islink(path))

    def test_uncapped_append_absent_and_existing_exact_bytes(self):
        for label, payload in (("lf", "a\nb\n"), ("crlf", "a\r\nb\r\n")):
            with self.subTest(case=label, path_kind="absent"):
                path = os.path.join(self.tmp.name, f"absent-{label}.log")
                append_checked(path, payload, root=self.tmp.name)
                self.assertEqual(Path(path).read_bytes(), payload.encode("utf-8"))
                if os.name != "nt":
                    self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with self.subTest(case=label, path_kind="existing"):
                path = os.path.join(self.tmp.name, f"existing-{label}.log")
                Path(path).write_bytes(b"seed\n")
                append_checked(path, payload, root=self.tmp.name)
                self.assertEqual(Path(path).read_bytes(), b"seed\n" + payload.encode("utf-8"))

    def test_uncapped_append_partial_write_failure_leaves_partial_destination(self):
        # A-core-2 approved failure state: the error propagates, the
        # destination remains with exactly the bytes written before the
        # failure, and no temp file remains.
        path = os.path.join(self.tmp.name, "partial.log")
        real_write = os.write
        calls = {"n": 0}

        def partial_then_fail(fd, data):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(fd, bytes(data[:3]))
            raise OSError("injected write failure")

        with patch("os.write", partial_then_fail):
            with self.assertRaises(OSError):
                append_checked(path, "payload\n", root=self.tmp.name)
        self.assertEqual(Path(path).read_bytes(), b"pay")
        self.assertEqual(list(Path(self.tmp.name).rglob("*.pbz-tmp")), [])

    def test_failed_waiver_replace_keeps_old_bytes(self):
        audit._save_json(self.ws, ("audit", "waivers.json"), {"keep": {"reason": "old"}})
        before = Path(os.path.join(self.ws.pbz_dir, "audit", "waivers.json")).read_bytes()
        real = os.replace

        def boom(src, dst):
            if str(src).endswith(".pbz-tmp"):
                raise OSError("replace")
            return real(src, dst)

        with patch("os.replace", boom):
            with self.assertRaises(OSError):
                audit._save_json(self.ws, ("audit", "waivers.json"), {"keep": {"reason": "new"}})
        self.assertEqual(Path(os.path.join(self.ws.pbz_dir, "audit", "waivers.json")).read_bytes(), before)
        self.assertEqual(list(Path(self.ws.pbz_dir).rglob("*.pbz-tmp")), [])

    def test_invalid_fail_on_writes_nothing(self):
        before = self._project_map()
        with self.assertRaises(PbzError) as caught:
            audit.run(self.ws, self.project, fail_on="nope", save_baseline="should-not")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        with self.assertRaises(PbzError) as caught:
            audit.run(self.ws, self.project, fail_on="new", save_baseline="should-not")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(self._project_map(), before)
        self.assertFalse(os.path.exists(self.ws.pbz_dir))

    def test_malformed_waiver_is_refused(self):
        os.makedirs(os.path.join(self.ws.pbz_dir, "audit"))
        path = os.path.join(self.ws.pbz_dir, "audit", "waivers.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{")
        with self.assertRaises(PbzError) as caught:
            audit._load_json(self.ws, ("audit", "waivers.json"), {})
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "audit state is malformed")
        self.assertNotIn(path, str(caught.exception))

    def _seed_tiny_project(self):
        model = os.path.join(self.tmp.name, "Canary.SemanticModel", "definition")
        os.makedirs(os.path.join(model, "tables"))
        with open(os.path.join(self.tmp.name, "Canary.SemanticModel", "definition.pbism"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        with open(os.path.join(model, "database.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("database\n\tcompatibilityLevel: 1600\n")
        with open(os.path.join(model, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("model Model\n\tculture: en-US\n\nref table T\n")
        with open(os.path.join(model, "tables", "T.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table T\n\tmeasure M = 1\n\t\tlineageTag: 10000000-0000-0000-0000-000000000001\n")
        report = os.path.join(self.tmp.name, "Canary.Report", "definition")
        os.makedirs(report)
        with open(os.path.join(self.tmp.name, "Canary.Report", "definition.pbir"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        with open(os.path.join(report, "report.json"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        mirror.pull(self.ws, self.project)

    def test_structurally_malformed_audit_state_is_refused(self):
        self._seed_tiny_project()
        before = self._project_map()
        waiver = os.path.join(self.ws.pbz_dir, "audit", "waivers.json")
        os.makedirs(os.path.dirname(waiver), exist_ok=True)
        for case, sample in (
            ("null-entry", {"bad": None}),
            ("list-entry", {"bad": []}),
            ("list-expiration", {"ok": {"reason": "x", "expires": ["not-a-date"]}}),
        ):
            with self.subTest(state="waiver", case=case):
                with open(waiver, "w", encoding="utf-8") as handle:
                    json.dump(sample, handle)
                with self.assertRaises(PbzError) as caught:
                    audit.run(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "audit state is malformed")
                self.assertNotIn("CANARY", str(caught.exception))
                self.assertNotIn(waiver, str(caught.exception))
        os.remove(waiver)
        base_dir = os.path.join(self.ws.pbz_dir, "audit", "baselines")
        os.makedirs(base_dir, exist_ok=True)
        base = os.path.join(base_dir, "b1.json")
        for case, sample in (
            ("empty-object", {}),
            ("saved-only", {"saved": "x"}),
            ("null-findings", {"findings": None}),
            ("missing-finding-id", {"findings": [{}]}),
            ("numeric-finding-id", {"findings": [{"id": 1}]}),
        ):
            with self.subTest(state="baseline", case=case):
                with open(base, "w", encoding="utf-8") as handle:
                    json.dump(sample, handle)
                before_base = Path(base).read_bytes()
                with self.assertRaises(PbzError) as caught:
                    audit.run(self.ws, self.project, since="b1", save_baseline="should-not")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "audit state is malformed")
                self.assertNotIn("CANARY", str(caught.exception))
                self.assertEqual(Path(base).read_bytes(), before_base)
                self.assertFalse(os.path.exists(os.path.join(base_dir, "should-not.json")))
        with open(base, "w", encoding="utf-8") as handle:
            json.dump({"findings": []}, handle)
        empty = audit.run(self.ws, self.project, since="b1")
        self.assertEqual(empty.get("baseline", {}).get("name"), "b1")
        self.assertEqual(self._project_map(), before)
        self.assertFalse(os.path.exists(os.path.join(base_dir, "should-not.json")))
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])

    def test_audit_decoder_depth_is_refused(self):
        self._seed_tiny_project()
        before = self._project_map()
        depth = 5000
        body = (('{"a":' * depth) + "1" + ("}" * depth)).encode()
        waiver = os.path.join(self.ws.pbz_dir, "audit", "waivers.json")
        os.makedirs(os.path.dirname(waiver), exist_ok=True)
        with open(waiver, "wb") as handle:
            handle.write(body)
        waiver_before = Path(waiver).read_bytes()
        with self.assertRaises(PbzError) as caught:
            audit.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "audit state is malformed")
        self.assertNotIn(waiver, str(caught.exception))
        self.assertEqual(Path(waiver).read_bytes(), waiver_before)
        os.remove(waiver)
        base_dir = os.path.join(self.ws.pbz_dir, "audit", "baselines")
        os.makedirs(base_dir, exist_ok=True)
        base = os.path.join(base_dir, "deep.json")
        with open(base, "wb") as handle:
            handle.write(body)
        base_before = Path(base).read_bytes()
        with self.assertRaises(PbzError) as caught:
            audit.run(self.ws, self.project, since="deep", save_baseline="should-not")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "audit state is malformed")
        self.assertEqual(Path(base).read_bytes(), base_before)
        self.assertFalse(os.path.exists(os.path.join(base_dir, "should-not.json")))
        self.assertEqual(self._project_map(), before)
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])

    def test_workspace_via_junction_still_writes_state(self):
        real = os.path.join(self.tmp.name, "real-ws")
        os.makedirs(real)
        link = os.path.join(self.tmp.name, "linked-ws")
        self._junction(link, real)
        ws = Workspace(link)
        open(os.path.join(link, "Canary.pbip"), "w", encoding="utf-8").close()
        audit._save_json(ws, ("audit", "waivers.json"), {})
        body = json.loads(Path(os.path.join(real, ".pbz", "audit", "waivers.json")).read_bytes().decode("utf-8"))
        self.assertEqual(body, {})

    def test_late_push_log_failure_is_a_warning(self):
        model = os.path.join(self.tmp.name, "Canary.SemanticModel", "definition")
        os.makedirs(os.path.join(model, "tables"))
        with open(os.path.join(self.tmp.name, "Canary.SemanticModel", "definition.pbism"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        with open(os.path.join(model, "database.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("database\n\tcompatibilityLevel: 1600\n")
        with open(os.path.join(model, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("model Model\n\tculture: en-US\n\nref table T\n")
        with open(os.path.join(model, "tables", "T.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table T\n\tmeasure M = 1\n\t\tlineageTag: 10000000-0000-0000-0000-000000000001\n")
        report = os.path.join(self.tmp.name, "Canary.Report")
        os.makedirs(os.path.join(report, "definition"))
        with open(os.path.join(report, "definition.pbir"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        with open(os.path.join(report, "definition", "report.json"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        pulled = mirror.pull(self.ws, self.project)
        self.assertEqual(pulled["result"], "PULLED")
        measure = os.path.join(self.ws.mirror, "Canary.SemanticModel", "definition", "tables", "T.tmdl")
        text = Path(measure).read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        text = text.replace("measure M = 1", "measure M = 2")
        with open(measure, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        real_measure = Path(model, "tables", "T.tmdl")
        before_real = real_measure.read_bytes()

        with patch("pbz.mirror.validate.run_stage", return_value=[]), \
                patch("pbz.mirror.desktop.find_instance", return_value=None), \
                patch("pbz.mirror.append_checked",
                      side_effect=PbzError("UNSAFE_PATH", "refusing to write through a link")):
            result = mirror.push(self.ws, self.project)
        self.assertEqual(result.get("result"), "PUSHED")
        self.assertIn({"code": "POST_COMMIT_HISTORY", "message": "commit succeeded; follow-up work is incomplete"},
                      result.get("warnings") or [])
        after_real = real_measure.read_bytes()
        self.assertIn(b"measure M = 2", after_real)
        self.assertNotEqual(before_real, after_real)
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])

    def test_audit_swallows_unsafe_memory_but_direct_load_refuses(self):
        outside = self._outside()
        secret = os.path.join(outside, "memory.json")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        os.makedirs(self.ws.pbz_dir)
        alias = os.path.join(self.ws.pbz_dir, "memory.json")
        try:
            os.link(secret, alias)
        except OSError:
            self.skipTest("hard links are unavailable")
        # T15-1: guard BOTH pathnames (external secret and workspace hardlink
        # alias) and count content reads, not opens: the open-then-fstat
        # refusal may open either name, but must never read the canary bytes
        # through either one.
        reads = {"n": 0}
        real_open = open
        guarded = {os.path.normcase(secret), os.path.normcase(alias)}

        class Guard:
            def __init__(self, raw):
                self.raw = raw

            def _counted(self, name):
                def call(*args, **kwargs):
                    reads["n"] += 1
                    return getattr(self.raw, name)(*args, **kwargs)
                return call

            def read(self, *args, **kwargs):
                return self._counted("read")(*args, **kwargs)

            def read1(self, *args, **kwargs):
                return self._counted("read1")(*args, **kwargs)

            def readline(self, *args, **kwargs):
                return self._counted("readline")(*args, **kwargs)

            def readlines(self, *args, **kwargs):
                return self._counted("readlines")(*args, **kwargs)

            def __iter__(self):
                reads["n"] += 1
                return iter(self.raw)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return self.raw.__exit__(*args)

            def __getattr__(self, name):
                return getattr(self.raw, name)

        def counting(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            if os.path.normcase(str(path)) in guarded:
                return Guard(handle)
            return handle

        with patch("builtins.open", counting):
            self.assertIs(audit._memory(self.ws, self.project), audit._MEMORY_INCOMPLETE)
            with self.assertRaises(PbzError) as caught:
                memory.load(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(reads["n"], 0)

    def _assert_memory_run_refuses_before_desktop(self, dest_setup):
        outside = self._outside()
        secret = os.path.join(outside, "memory.json")
        with open(secret, "wb") as handle:
            handle.write(CANARY)
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        dest = os.path.join(self.ws.pbz_dir, "memory.json")
        dest_setup(dest, secret)
        desktop = {"n": 0}
        budget = {"n": 0}
        engine = {"n": 0}
        before = Path(secret).read_bytes()
        before_map = sorted(p.relative_to(outside).as_posix() for p in Path(outside).rglob("*") if p.is_file())

        def require_port(*_a, **_k):
            desktop["n"] += 1
            return 1234

        def spend(*_a, **_k):
            budget["n"] += 1
            return True

        def engine_call(*_a, **_k):
            engine["n"] += 1
            return {"ok": True}

        with patch("pbz.memory.desktop.require_port", require_port), \
                patch("pbz.memory.checks.spend", spend), \
                patch("pbz.memory.engine_call", engine_call):
            with self.assertRaises(PbzError) as caught:
                memory.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual((desktop["n"], budget["n"], engine["n"]), (0, 0, 0))
        self.assertEqual(Path(secret).read_bytes(), before)
        after_map = sorted(p.relative_to(outside).as_posix() for p in Path(outside).rglob("*") if p.is_file())
        self.assertEqual(after_map, before_map)
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])

    def test_memory_run_refuses_hardlinked_dest_before_desktop(self):
        def setup(dest, secret):
            try:
                os.link(secret, dest)
            except OSError:
                self.skipTest("hard links are unavailable")

        self._assert_memory_run_refuses_before_desktop(setup)

    def test_memory_run_refuses_directory_dest_before_desktop(self):
        def setup(dest, _secret):
            os.makedirs(dest)

        self._assert_memory_run_refuses_before_desktop(setup)


class FakeProcess:
    def __init__(self, *, ignore_terminate=False, ignore_kill=False, terminate_raises=False):
        self.pid = id(self)
        self.exitcode = None
        self.alive = False
        self.calls = []
        self.ignore_terminate = ignore_terminate
        self.ignore_kill = ignore_kill
        self.terminate_raises = terminate_raises

    def start(self):
        self.calls.append("start")
        self.alive = True

    def join(self, timeout=None):
        self.calls.append("join")

    def terminate(self):
        self.calls.append("terminate")
        if self.terminate_raises:
            raise RuntimeError("injected terminate failure")
        if not self.ignore_terminate:
            self.alive = False
            self.exitcode = -15

    def kill(self):
        self.calls.append("kill")
        if not self.ignore_kill:
            self.alive = False
            self.exitcode = -9

    def is_alive(self):
        return self.alive


class ChildCleanupWitnessTests(unittest.TestCase):
    def test_start_helper_registers_cleanup_immediately_and_joins_second_after_first_failure(self):
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        first = FakeProcess()
        second = FakeProcess()
        self.assertIs(inner._start_process(first), first)
        self.assertIs(inner._start_process(second), second)
        self.assertTrue(second.is_alive())
        first.exitcode = 3
        first.alive = False

        with self.assertRaises(AssertionError):
            inner._join_process(first)

        self.assertTrue(inner.doCleanups())
        self.assertFalse(second.is_alive())
        self.assertIn("join", second.calls[second.calls.index("terminate") + 1:])

    def test_join_process_escalates_terminate_to_kill_and_verifies_death(self):
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        for ignore_kill in (False, True):
            with self.subTest(ignore_kill=ignore_kill):
                child = FakeProcess(ignore_terminate=True, ignore_kill=ignore_kill)
                child.start()
                with self.assertRaises(AssertionError):
                    inner._join_process(child)

                self.assertIn("kill", child.calls)
                if not ignore_kill:
                    terminate = child.calls.index("terminate")
                    kill = child.calls.index("kill")
                    self.assertIn("join", child.calls[terminate + 1:kill])
                    self.assertIn("join", child.calls[kill + 1:])
                self.assertEqual(child.is_alive(), ignore_kill)

    def test_cleanup_reports_surviving_child_and_cleans_others(self):
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        survivor = FakeProcess(ignore_terminate=True, ignore_kill=True)
        other = FakeProcess()
        inner._start_process(other)
        inner._start_process(survivor)
        self.assertFalse(inner.doCleanups())
        self.assertFalse(other.is_alive())

    def test_cleanup_children_and_output_survivor_still_cleans_rest(self):
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        survivor = FakeProcess(ignore_terminate=True, ignore_kill=True)
        other = FakeProcess()
        survivor.start()
        other.start()
        closed = []

        class Output:
            def close(self):
                closed.append(True)

        with self.assertRaises(AssertionError):
            inner._cleanup_children_and_output((survivor, other), Output())
        self.assertFalse(other.is_alive())
        self.assertEqual(closed, [True])

    def test_cleanup_joins_every_child_even_if_first_terminate_raises(self):
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        first = FakeProcess(terminate_raises=True)
        second = FakeProcess()
        # TestCase runs cleanups in reverse registration order.
        inner._start_process(second)
        inner._start_process(first)

        self.assertTrue(inner.doCleanups())
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertIn("join", first.calls[first.calls.index("kill") + 1:])
        self.assertIn("join", second.calls[second.calls.index("terminate") + 1:])

    def test_class_level_env_tmp_stub_and_child_restored_after_injected_failure(self):
        key = "PBZ_T212_CLASS"
        inner = StateAtomicTests("test_parallel_workspace_allocations_roundtrip_after_restart")
        original_token_map = tokens.TokenMap
        stub = object()
        child = FakeProcess()
        with patch.dict(os.environ, {key: "sentinel"}):
            try:
                with self.assertRaisesRegex(RuntimeError, "^injected failure$"):
                    inner.enterContext(patch.dict(os.environ, {key: "inner"}))
                    directory = Path(inner.enterContext(tempfile.TemporaryDirectory()))
                    marker = directory / "marker"
                    marker.write_text("inside", encoding="utf-8")
                    inner.enterContext(patch.object(tokens, "TokenMap", stub))
                    inner._start_process(child)
                    self.assertEqual(os.environ[key], "inner")
                    self.assertEqual(marker.read_text(encoding="utf-8"), "inside")
                    self.assertIs(tokens.TokenMap, stub)
                    self.assertTrue(child.is_alive())
                    raise RuntimeError("injected failure")
            finally:
                cleaned = inner.doCleanups()

            self.assertTrue(cleaned)
            self.assertEqual(os.environ[key], "sentinel")
            self.assertFalse(directory.exists())
            self.assertIs(tokens.TokenMap, original_token_map)
            self.assertFalse(child.is_alive())
            self.assertIn("join", child.calls[child.calls.index("terminate") + 1:])

    def test_all_process_starts_use_cleanup_helper(self):
        import ast
        import inspect

        state_atomic = ast.parse(inspect.getsource(StateAtomicTests)).body[0]
        methods = {node.name: node for node in state_atomic.body if isinstance(node, ast.FunctionDef)}
        for name in (
            "test_parallel_workspace_allocations_roundtrip_after_restart",
            "test_checks_reload_allocator_after_engine_and_concurrent_pull",
            "test_allocator_lock_released_on_process_death",
            "test_kill_after_map_save_before_publication",
        ):
            with self.subTest(method=name):
                calls = [
                    node.func.attr
                    for node in ast.walk(methods[name])
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                ]
                self.assertIn("_start_process", calls)
                self.assertNotIn("start", calls)


class T310T159WitnessTests(unittest.TestCase):
    def test_no_bare_open_read_calls(self):
        import ast

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        bare_reads = [
            node.lineno for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "read"
            and isinstance(node.func.value, ast.Call)
            and isinstance(node.func.value.func, ast.Name) and node.func.value.func.id == "open"
        ]
        self.assertEqual(len(bare_reads), 0, f"Bare open(...).read() lines {bare_reads}")



class T157WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_pbz_state_atomic.py": {
                "test_allocation_recovers_after_crash_while_locked": (
                    'allocation_pull',
                    'locked',
                    '78',
                    'mirror.recover',
                    'mirror._detokenize',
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


class T158WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_pbz_state_atomic.py": {
                "test_checked_read_during_atomic_waiver_replacements": (
                    'audit._save_json',
                    'audit._load_json',
                    'read_checked',
                    'observed',
                ),
                "test_kill_after_waiver_temp_preparation": (
                    '_paused_waiver_save',
                    '_read_waiver_after_death',
                    '.kill',
                    'ready.wait',
                ),
                "_paused_waiver_save": (
                    'audit._save_json',
                    'os.replace',
                    'read_bytes',
                ),
                "_read_waiver_after_death": (
                    'audit._load_json',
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

if __name__ == "__main__":
    unittest.main()
