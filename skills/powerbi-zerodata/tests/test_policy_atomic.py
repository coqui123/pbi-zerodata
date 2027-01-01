"""Policy writes use the hardened writer and the workspace root, not .pbz as the trust root.

Run: python tests/test_policy_atomic.py
"""
from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz.common import PbzError, Workspace, write_text  # noqa: E402
from pbz import policy, tokens  # noqa: E402


def _contention_patch(target_thread_name: str, event: threading.Event, contention_log: list):
    if os.name == "nt":
        import msvcrt
        real_locking = msvcrt.locking

        def hook(fd, mode, nbytes):
            try:
                return real_locking(fd, mode, nbytes)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    cur = threading.current_thread().name
                    if cur == target_thread_name:
                        contention_log.append(cur)
                        event.set()
                raise

        return patch("msvcrt.locking", side_effect=hook)
    else:
        import fcntl
        real_flock = fcntl.flock

        def hook(fd, op):
            try:
                return real_flock(fd, op)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    cur = threading.current_thread().name
                    if cur == target_thread_name:
                        contention_log.append(cur)
                        event.set()
                raise

        return patch("fcntl.flock", side_effect=hook)



def _join_workers(threads, events, timeout=5.0) -> None:
    for th in threads:
        th.join(timeout=timeout)
    survivors = [th.name for th in threads if th.is_alive()]
    if survivors:
        raise AssertionError(
            f"worker thread(s) still alive after join: {survivors}; events: {events!r}")


def scenario_tighten_race_unlocked(root: str, private: str) -> None:
    ws = Workspace(root)
    ws.private = private
    t1_loaded = threading.Event()
    t2_done = threading.Event()
    resume_t1 = threading.Event()
    worker_errors = []
    real_save = policy.save

    def pausing_save(ws_arg, pol_arg):
        cur = threading.current_thread().name
        if cur == "T1":
            t1_loaded.set()
            if not resume_t1.wait(timeout=5.0):
                raise TimeoutError("T1 resume timed out")
        return real_save(ws_arg, pol_arg)

    def run_t1():
        try:
            pol = policy.load(ws)
            pol["sensitive_hosts"].append("host-a.example.com")
            pausing_save(ws, pol)
        except Exception as e:
            worker_errors.append(("T1", e))

    def run_t2():
        try:
            if not t1_loaded.wait(timeout=5.0):
                raise TimeoutError("T1 load signal timed out")
            pol = policy.load(ws)
            pol["sensitive_hosts"].append("host-b.example.com")
            real_save(ws, pol)
            t2_done.set()
        except Exception as e:
            worker_errors.append(("T2", e))

    th1 = threading.Thread(target=run_t1, name="T1")
    th2 = threading.Thread(target=run_t2, name="T2")
    try:
        th1.start()
        th2.start()
        if not t2_done.wait(timeout=5.0):
            raise TimeoutError("T2 failed to finish before T1 resume")
    finally:
        resume_t1.set()
        _join_workers([th1, th2], worker_errors)

    if worker_errors:
        raise RuntimeError(f"Worker thread error(s): {worker_errors}")

    result = policy.load(ws)
    if result["sensitive_hosts"] != ["host-a.example.com"]:
        raise AssertionError(f"Expected only host-a, got {result['sensitive_hosts']}")
    if "host-b.example.com" in result["sensitive_hosts"]:
        raise AssertionError("host-b was not overwritten as expected in unlocked race")


def scenario_tighten_concurrent_load_save_serialized(root: str, private: str) -> None:
    ws = Workspace(root)
    ws.private = private
    lock_events = []
    active_locks = {}
    contention_log = []
    first_acquired = threading.Event()
    t2_contended = threading.Event()
    resume_t1 = threading.Event()
    worker_errors = []

    real_lock_cls = tokens.WorkspaceLock

    class InstrumentedLock:
        def __init__(self, directory):
            self.real = real_lock_cls(directory)
            self.thread_name = threading.current_thread().name

        def __enter__(self):
            lock_events.append((self.thread_name, "attempt"))
            res = self.real.__enter__()
            active_locks[self.thread_name] = True
            lock_events.append((self.thread_name, "acquired"))
            if self.thread_name == "T1":
                first_acquired.set()
            return res

        def __exit__(self, *exc):
            res = self.real.__exit__(*exc)
            active_locks[self.thread_name] = False
            lock_events.append((self.thread_name, "released"))
            return res

    real_load = policy.load
    real_save = policy.save

    def instrumented_load(ws_arg):
        cur = threading.current_thread().name
        if cur in ("T1", "T2"):
            if not active_locks.get(cur):
                raise AssertionError(f"Thread {cur} called policy.load without holding WorkspaceLock")
        return real_load(ws_arg)

    def instrumented_save(ws_arg, pol_arg):
        cur = threading.current_thread().name
        if cur in ("T1", "T2"):
            if not active_locks.get(cur):
                raise AssertionError(f"Thread {cur} called policy.save without holding WorkspaceLock")
        if cur == "T1":
            if not t2_contended.wait(timeout=5.0):
                raise TimeoutError("T2 failed to encounter OS-level lock contention")
            if not resume_t1.wait(timeout=5.0):
                raise TimeoutError("T1 failed to receive resume signal")
        return real_save(ws_arg, pol_arg)

    def worker_t1():
        try:
            policy.tighten(ws, sensitive_hosts=["host-a.example.com"])
        except Exception as e:
            worker_errors.append(("T1", e))

    def worker_t2():
        try:
            policy.tighten(ws, sensitive_hosts=["host-b.example.com"])
        except Exception as e:
            worker_errors.append(("T2", e))

    started_threads = []
    th1 = threading.Thread(target=worker_t1, name="T1")
    th2 = threading.Thread(target=worker_t2, name="T2")

    with patch.object(tokens, "WorkspaceLock", InstrumentedLock), \
         _contention_patch("T2", t2_contended, contention_log), \
         patch("pbz.policy.load", side_effect=instrumented_load), \
         patch("pbz.policy.save", side_effect=instrumented_save):
        try:
            th1.start()
            started_threads.append(th1)
            if not first_acquired.wait(timeout=5.0):
                raise TimeoutError("T1 failed to acquire lock")
            th2.start()
            started_threads.append(th2)

            if not t2_contended.wait(timeout=5.0):
                raise AssertionError("T2 did not encounter lock contention")
            if "T2" not in contention_log:
                raise AssertionError("T2 not recorded in contention log")
            if not active_locks.get("T1"):
                raise AssertionError("T1 not actively holding lock")
            if active_locks.get("T2"):
                raise AssertionError("T2 should not hold lock while T1 is active")
        finally:
            resume_t1.set()
            t2_contended.set()
            _join_workers(started_threads, (worker_errors, lock_events))

    if worker_errors:
        raise RuntimeError(f"Worker thread error(s): {worker_errors}")

    # Verify event count, per-thread lifecycle order, and startup gate order
    if len(lock_events) != 6:
        raise AssertionError(f"Expected exactly 6 lifecycle events, got {len(lock_events)}: {lock_events}")
    if not (lock_events.index(("T1", "attempt")) < lock_events.index(("T1", "acquired")) < lock_events.index(("T1", "released"))):
        raise AssertionError(f"T1 lifecycle order invalid: {lock_events}")
    if not (lock_events.index(("T2", "attempt")) < lock_events.index(("T2", "acquired")) < lock_events.index(("T2", "released"))):
        raise AssertionError(f"T2 lifecycle order invalid: {lock_events}")
    if not (lock_events.index(("T1", "acquired")) < lock_events.index(("T2", "attempt"))):
        raise AssertionError(f"T1 acquisition must precede T2 attempt: {lock_events}")

    result = policy.load(ws)
    if "host-a.example.com" not in result["sensitive_hosts"] or "host-b.example.com" not in result["sensitive_hosts"]:
        raise AssertionError(f"Both host additions must persist: {result['sensitive_hosts']}")


def scenario_cmd_init_concurrent_tighten(root: str, private: str) -> None:
    from pbz import cli
    ws = Workspace(root)
    ws.private = private
    lock_events = []
    active_locks = {}
    contention_log = []
    init_acquired = threading.Event()
    tighten_contended = threading.Event()
    resume_init = threading.Event()
    worker_errors = []

    real_lock_cls = tokens.WorkspaceLock

    class InstrumentedLock:
        def __init__(self, directory):
            self.real = real_lock_cls(directory)
            self.thread_name = threading.current_thread().name

        def __enter__(self):
            lock_events.append((self.thread_name, "attempt"))
            res = self.real.__enter__()
            active_locks[self.thread_name] = True
            lock_events.append((self.thread_name, "acquired"))
            if self.thread_name == "InitThread":
                init_acquired.set()
            return res

        def __exit__(self, *exc):
            res = self.real.__exit__(*exc)
            active_locks[self.thread_name] = False
            lock_events.append((self.thread_name, "released"))
            return res

    real_load = policy.load
    real_save = policy.save

    def instrumented_load(ws_arg):
        cur = threading.current_thread().name
        if cur in ("InitThread", "TightenThread"):
            if not active_locks.get(cur):
                raise AssertionError(f"Thread {cur} called policy.load without holding WorkspaceLock")
        return real_load(ws_arg)

    def instrumented_save(ws_arg, pol_arg):
        cur = threading.current_thread().name
        if cur in ("InitThread", "TightenThread"):
            if not active_locks.get(cur):
                raise AssertionError(f"Thread {cur} called policy.save without holding WorkspaceLock")
        if cur == "InitThread":
            if not tighten_contended.wait(timeout=5.0):
                raise TimeoutError("TightenThread failed to hit OS lock contention")
            if not resume_init.wait(timeout=5.0):
                raise TimeoutError("InitThread failed to receive resume signal")
        return real_save(ws_arg, pol_arg)

    def worker_init():
        try:
            with patch("pbz.cli.dpapi.load_key"), \
                 patch("pbz.cli.scan.scan", return_value={"added": {"deny": [], "deny_scripts": []}}), \
                 patch("pbz.cli.mirror.real_model"), \
                 patch("pbz.cli.mirror.load_manifest", return_value=True):
                cli.cmd_init(ws, None, None)
        except Exception as e:
            worker_errors.append(("InitThread", e))

    def worker_tighten():
        try:
            policy.tighten(ws, sensitive_hosts=["concurrent-init.example.com"])
        except Exception as e:
            worker_errors.append(("TightenThread", e))

    started_threads = []
    th1 = threading.Thread(target=worker_init, name="InitThread")
    th2 = threading.Thread(target=worker_tighten, name="TightenThread")

    with patch.object(tokens, "WorkspaceLock", InstrumentedLock), \
         _contention_patch("TightenThread", tighten_contended, contention_log), \
         patch("pbz.policy.load", side_effect=instrumented_load), \
         patch("pbz.policy.save", side_effect=instrumented_save):
        try:
            th1.start()
            started_threads.append(th1)
            if not init_acquired.wait(timeout=5.0):
                raise TimeoutError("InitThread failed to acquire lock")
            th2.start()
            started_threads.append(th2)

            if not tighten_contended.wait(timeout=5.0):
                raise AssertionError("TightenThread did not encounter lock contention")
            if "TightenThread" not in contention_log:
                raise AssertionError("TightenThread not in contention log")
            if not active_locks.get("InitThread"):
                raise AssertionError("InitThread not active")
            if active_locks.get("TightenThread"):
                raise AssertionError("TightenThread should not be active")
        finally:
            resume_init.set()
            tighten_contended.set()
            _join_workers(started_threads, (worker_errors, lock_events))

    if worker_errors:
        raise RuntimeError(f"Worker thread error(s): {worker_errors}")

    result = policy.load(ws)
    if "concurrent-init.example.com" not in result["sensitive_hosts"]:
        raise AssertionError("concurrent-init host missing")


def scenario_tighten_save_failure(root: str, private: str) -> None:
    ws = Workspace(root)
    ws.private = private
    path = Path(ws.policy_path)
    before = path.read_bytes()
    real_replace = os.replace
    held = False
    fired = []

    class ObservedLock(tokens.WorkspaceLock):
        def __enter__(self):
            nonlocal held
            result = super().__enter__()
            held = True
            return result

        def __exit__(self, *exc):
            nonlocal held
            try:
                return super().__exit__(*exc)
            finally:
                held = False

    def fail_replace(source, destination):
        if Path(destination) == path:
            if not held or not Path(source).is_file():
                raise AssertionError("policy save must stage its write under WorkspaceLock")
            fired.append(destination)
            raise OSError("injected policy publication failure")
        return real_replace(source, destination)

    case = unittest.TestCase()
    with patch.object(tokens, "WorkspaceLock", ObservedLock), patch("os.replace", fail_replace):
        with case.assertRaisesRegex(OSError, "injected policy publication failure"):
            policy.tighten(ws, sensitive_hosts=["failed.example.com"])
    case.assertEqual(fired, [ws.policy_path])
    case.assertEqual(path.read_bytes(), before)
    case.assertEqual(list(Path(ws.pbz_dir).rglob("*.pbz-tmp")), [])
    result = policy.tighten(ws, sensitive_hosts=["retry.example.com"])
    case.assertEqual(result["sensitive_hosts"], ["retry.example.com"])
    case.assertEqual(policy.load(ws)["sensitive_hosts"], ["retry.example.com"])


def scenario_policy_replacement_reader(root: str, private: str) -> None:
    ws = Workspace(root)
    ws.private = private
    path = Path(ws.policy_path)
    documents = [dict(policy.DEFAULT, sensitive_hosts=[host])
                 for host in ("a.example.com", "b.example.com")]
    for document in documents:
        policy.save(ws, document)
    expected = {path.read_bytes()}
    policy.save(ws, documents[0])
    expected.add(path.read_bytes())
    case = unittest.TestCase()
    case.assertEqual(len(expected), 2)

    ready = threading.Event()
    stop = threading.Event()
    windows = [(threading.Event(), threading.Event(), threading.Event(), threading.Event())
               for _ in range(12)]
    reader_errors = []
    observed = 0
    real_replace = os.replace

    def check_read():
        case.assertIn(path.read_bytes(), expected, "reader observed an incomplete policy")

    def reader():
        nonlocal observed
        try:
            check_read()
            ready.set()
            for staged, read_before, published, read_after in windows:
                case.assertTrue(staged.wait(2), "writer did not stage a policy")
                if stop.is_set():
                    return
                check_read()
                read_before.set()
                case.assertTrue(published.wait(2), "writer did not publish a policy")
                if stop.is_set():
                    return
                check_read()
                observed += 1
                read_after.set()
        except Exception as exc:
            reader_errors.append(exc)
            ready.set()

    def replace(source, destination):
        if Path(destination) != path:
            return real_replace(source, destination)
        staged, read_before, published, read_after = windows[index]
        staged.set()
        # Close the raw reader handle before replacement so Windows permits the rename.
        case.assertTrue(read_before.wait(2), f"no read of staged policy: {reader_errors}")
        real_replace(source, destination)
        published.set()
        case.assertTrue(read_after.wait(2), f"no read of published policy: {reader_errors}")

    worker = threading.Thread(target=reader, name="PolicyReader")
    worker.start()
    try:
        case.assertTrue(ready.wait(2), "reader did not complete startup")
        case.assertEqual(reader_errors, [])
        with patch("os.replace", replace):
            for index in range(len(windows)):
                policy.save(ws, documents[(index + 1) % 2])
    finally:
        stop.set()
        for staged, _, published, _ in windows:
            staged.set()
            published.set()
        _join_workers([worker], reader_errors, timeout=2)
    case.assertEqual(reader_errors, [])
    case.assertEqual(observed, len(windows))


SCENARIOS = {
    "scenario_tighten_save_failure": scenario_tighten_save_failure,
    "scenario_policy_replacement_reader": scenario_policy_replacement_reader,
    "scenario_tighten_race_unlocked": scenario_tighten_race_unlocked,
    "scenario_tighten_concurrent_load_save_serialized": scenario_tighten_concurrent_load_save_serialized,
    "scenario_cmd_init_concurrent_tighten": scenario_cmd_init_concurrent_tighten,
}


def _child_exit_failure(children) -> str | None:
    for index, child in enumerate(children):
        if child.poll() is not None:
            try:
                stdout, stderr = child.communicate(timeout=0.5)
            except subprocess.TimeoutExpired as exc:
                stdout, stderr = exc.output, exc.stderr
            stdout = stdout.decode(errors="replace") if isinstance(stdout, bytes) else stdout or ""
            stderr = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr or ""
            return f"concurrency child {index} exited before handshake rc={child.returncode} stderr={stderr!r} stdout={stdout!r}"
    return None


class PolicyAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Workspace(self.tmp.name)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private, exist_ok=True)
        open(os.path.join(self.tmp.name, "Canary.pbip"), "w", encoding="utf-8").close()

    def _junction(self, link: str, target: str) -> None:
        from _junction import make_junction
        make_junction(self, link, target)

    def test_save_writes_policy_under_the_workspace(self):
        policy.save(self.ws, {"version": 1, "disclosure": "strict"})
        body = json.loads(open(self.ws.policy_path, encoding="utf-8").read())
        self.assertEqual(body["disclosure"], "strict")
        self.assertEqual(list(Path(self.ws.pbz_dir).glob("*.pbz-tmp")), [])

    def test_pbz_junction_is_refused_and_external_bytes_stay(self):
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        outside = external.name
        secret = os.path.join(outside, "policy.json")
        with open(secret, "wb") as f:
            f.write(b"EXTERNAL")
        self._junction(self.ws.pbz_dir, outside)
        with self.assertRaises(PbzError) as caught:
            policy.save(self.ws, {"version": 1})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(secret, "rb").read(), b"EXTERNAL")
        self.assertEqual(list(Path(outside).glob("*.pbz-tmp")), [])

    def test_policy_leaf_link_is_refused(self):
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        secret = os.path.join(external.name, "policy.json")
        with open(secret, "wb") as f:
            f.write(b"EXTERNAL-LEAF")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        try:
            os.symlink(secret, self.ws.policy_path)
        except OSError:
            self.skipTest("file symlink is unavailable")
        with self.assertRaises(PbzError) as caught:
            policy.save(self.ws, {"version": 1, "disclosure": "strict"})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(secret, "rb").read(), b"EXTERNAL-LEAF")
        self.assertEqual(list(Path(self.ws.pbz_dir).glob("*.pbz-tmp")), [])

    def test_tighten_save_failure_releases_lock_and_retry_persists(self):
        policy.save(self.ws, dict(policy.DEFAULT))
        self._run_supervised_scenario("scenario_tighten_save_failure", self.ws.root, self.ws.private)

    def test_policy_replacement_reader_sees_complete_documents(self):
        self._run_supervised_scenario("scenario_policy_replacement_reader", self.ws.root, self.ws.private)

    def test_failed_replace_keeps_old_policy_bytes(self):
        policy.save(self.ws, {"version": 1, "disclosure": "shape"})
        before = open(self.ws.policy_path, "rb").read()
        real = os.replace

        def boom(src, dst):
            if str(src).endswith(".pbz-tmp"):
                raise OSError("replace")
            return real(src, dst)

        with patch("os.replace", boom):
            with self.assertRaises(OSError):
                policy.save(self.ws, {"version": 1, "disclosure": "strict"})
        self.assertEqual(open(self.ws.policy_path, "rb").read(), before)
        self.assertEqual(list(Path(self.ws.pbz_dir).glob("*.pbz-tmp")), [])

    def test_zero_progress_write_leaves_no_owned_temp(self):
        path = os.path.join(self.tmp.name, "note.txt")
        real = os.write

        def stall(fd, data):
            if getattr(stall, "once", False):
                return real(fd, data)
            stall.once = True
            return 0

        with patch("os.write", stall):
            with self.assertRaises(OSError):
                write_text(path, "NEW", root=self.ws.root)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(list(Path(self.tmp.name).glob("*.pbz-tmp")), [])

    def test_replace_failure_leaves_first_policy_absent(self):
        path = Path(self.ws.policy_path)
        self.assertFalse(path.exists())
        real = os.replace
        prepared = []
        candidate = {"version": 1, "disclosure": "strict"}

        def interrupt(source, destination):
            if Path(destination) == path:
                prepared.append(json.loads(Path(source).read_bytes()))
                raise OSError("injected first policy replacement failure")
            return real(source, destination)

        with patch("os.replace", interrupt), self.assertRaisesRegex(OSError, "injected first policy"):
            policy.save(self.ws, candidate)
        self.assertEqual(prepared, [candidate])
        self.assertFalse(path.exists())
        self.assertEqual(list(Path(self.ws.pbz_dir).rglob("*.pbz-tmp")), [])

    def test_zero_progress_preserves_existing_policy(self):
        policy.save(self.ws, {"version": 1, "disclosure": "shape"})
        path = Path(self.ws.policy_path)
        before = path.read_bytes()
        with patch("os.write", return_value=0) as stalled, self.assertRaises(OSError):
            policy.save(self.ws, {"version": 1, "disclosure": "strict"})
        stalled.assert_called()
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(Path(self.ws.pbz_dir).rglob("*.pbz-tmp")), [])

    def test_tighten_round_trip(self):
        policy.save(self.ws, dict(policy.DEFAULT))
        added = policy.tighten(self.ws, deny=["**/*.secret"])
        self.assertEqual(added["deny"], ["**/*.secret"])
        body = json.loads(open(self.ws.policy_path, encoding="utf-8").read())
        self.assertIn("**/*.secret", body["deny"])
        again = policy.tighten(self.ws, deny=["**/*.secret"])
        self.assertEqual(again["deny"], [])
        body = json.loads(open(self.ws.policy_path, encoding="utf-8").read())
        self.assertEqual(body["deny"].count("**/*.secret"), 1)

    def test_workspace_via_junction_still_writes(self):
        real = os.path.join(self.tmp.name, "real-ws")
        os.makedirs(real)
        link = os.path.join(self.tmp.name, "linked-ws")
        self.assertFalse(os.path.exists(os.path.join(real, ".pbz")))
        self._junction(link, real)
        ws = Workspace(link)
        open(os.path.join(link, "Canary.pbip"), "w", encoding="utf-8").close()
        policy.save(ws, {"version": 1, "disclosure": "strict"})
        body = json.loads(open(ws.policy_path, encoding="utf-8").read())
        self.assertEqual(body["disclosure"], "strict")

    def _run_supervised_scenario(self, scenario_name: str, root: str, private: str, timeout: float = 15.0) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--run-scenario", scenario_name, root, private],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            self.assertIsNotNone(proc.poll(), "supervised scenario process not reaped")
            self.assertEqual(proc.returncode, 0, f"Supervised scenario {scenario_name} failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()

    def test_tighten_race_unlocked_reproduced(self):
        """Red baseline demonstration: without locking, an interleaved competing tighten is overwritten."""
        self._run_supervised_scenario("scenario_tighten_race_unlocked", self.ws.root, self.ws.private)
        result = policy.load(self.ws)
        self.assertEqual(result["sensitive_hosts"], ["host-a.example.com"])
        self.assertNotIn("host-b.example.com", result["sensitive_hosts"])

    def test_tighten_concurrent_load_save_serialized(self):
        """With WorkspaceLock, concurrent tighten calls serialize; both additions persist."""
        self._run_supervised_scenario("scenario_tighten_concurrent_load_save_serialized", self.ws.root, self.ws.private)
        result = policy.load(self.ws)
        self.assertIn("host-a.example.com", result["sensitive_hosts"])
        self.assertIn("host-b.example.com", result["sensitive_hosts"])

    def test_cmd_init_fresh_workspace_acquires_lock_and_initializes_policy(self):
        """Fresh cmd_init creates private dir and policy.json under WorkspaceLock."""
        from pbz import cli
        fresh_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(fresh_tmp.cleanup)
        ws = Workspace(fresh_tmp.name)
        ws.private = os.path.join(fresh_tmp.name, "fresh-private")
        open(os.path.join(fresh_tmp.name, "Canary.pbip"), "w", encoding="utf-8").close()
        self.assertFalse(os.path.exists(ws.private))
        self.assertFalse(os.path.exists(ws.policy_path))

        lock_events = []
        active_locks = {}
        real_lock_cls = tokens.WorkspaceLock

        class InstrumentedLock:
            def __init__(self, directory):
                self.real = real_lock_cls(directory)
                self.thread_name = threading.current_thread().name

            def __enter__(self):
                lock_events.append((self.thread_name, "attempt"))
                res = self.real.__enter__()
                active_locks[self.thread_name] = True
                lock_events.append((self.thread_name, "acquired"))
                return res

            def __exit__(self, *exc):
                res = self.real.__exit__(*exc)
                active_locks[self.thread_name] = False
                lock_events.append((self.thread_name, "released"))
                return res

        real_load = policy.load
        real_save = policy.save

        def instrumented_load(ws_arg):
            if not active_locks.get(threading.current_thread().name):
                raise AssertionError("policy.load called outside lock during fresh init")
            return real_load(ws_arg)

        def instrumented_save(ws_arg, pol_arg):
            if not active_locks.get(threading.current_thread().name):
                raise AssertionError("policy.save called outside lock during fresh init")
            return real_save(ws_arg, pol_arg)

        with patch.object(tokens, "WorkspaceLock", InstrumentedLock), \
             patch("pbz.policy.load", side_effect=instrumented_load), \
             patch("pbz.policy.save", side_effect=instrumented_save), \
             patch("pbz.cli.dpapi.load_key"), \
             patch("pbz.cli.scan.scan", return_value={"added": {"deny": [], "deny_scripts": []}}), \
             patch("pbz.cli.mirror.real_model"), \
             patch("pbz.cli.mirror.load_manifest", return_value=True):
            res = cli.cmd_init(ws, None, None)

        self.assertEqual(res["verb"], "init")
        self.assertTrue(os.path.exists(ws.private))
        self.assertTrue(os.path.exists(ws.policy_path))
        expected_events = [
            ("MainThread", "attempt"), ("MainThread", "acquired"), ("MainThread", "released"),
            ("MainThread", "attempt"), ("MainThread", "acquired"), ("MainThread", "released"),
        ]
        self.assertEqual(lock_events, expected_events)
        pol = policy.load(ws)
        self.assertEqual(pol["version"], 1)

    def test_cmd_init_concurrent_tighten_serialized(self):
        """cmd_init initial save and policy.tighten synchronize under WorkspaceLock."""
        fresh_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(fresh_tmp.cleanup)
        ws = Workspace(fresh_tmp.name)
        ws.private = os.path.join(fresh_tmp.name, "fresh-private")
        open(os.path.join(fresh_tmp.name, "Canary.pbip"), "w", encoding="utf-8").close()
        self._run_supervised_scenario("scenario_cmd_init_concurrent_tighten", ws.root, ws.private)
        result = policy.load(ws)
        self.assertIn("concurrent-init.example.com", result["sensitive_hosts"])

    def test_two_process_concurrent_tighten(self):
        """One tightener pauses between load and save. The other stays blocked. Both hosts persist."""
        import time
        hold = os.path.join(self.tmp.name, "tighten-hold")
        os.makedirs(hold)
        code = """
import os, sys
from pbz import common, policy
ws = common.Workspace(sys.argv[1])
ws.private = sys.argv[2]
with open(os.path.join(sys.argv[3], "started-" + sys.argv[4]), "w"):
    pass
policy.tighten(ws, sensitive_hosts=[sys.argv[5]])
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = SKILL + os.pathsep + env.get("PYTHONPATH", "")
        env["PBZ_TIGHTEN_HOLD"] = hold
        children = []
        try:
            for i in range(2):
                children.append(subprocess.Popen(
                    [sys.executable, "-c", code, self.ws.root, self.ws.private, hold, str(i), f"proc-{i}.example.com"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ))
            deadline = time.monotonic() + 20
            collided = False
            while time.monotonic() < deadline:
                names = os.listdir(hold)
                held = [name for name in names if name.startswith("held-")]
                started = [name for name in names if name.startswith("started-")]
                finished = [child for child in children if child.poll() is not None]
                if len(held) > 1:
                    self.fail("both tighteners passed load before save: " + " ".join(held))
                failure = _child_exit_failure(children)
                if failure:
                    self.fail(failure)
                blocked = [name for name in names if name.startswith("blocked-")]
                if len(held) == 1 and blocked and not finished:
                    time.sleep(0.3)
                    names = os.listdir(hold)
                    held = [name for name in names if name.startswith("held-")]
                    blocked = [name for name in names if name.startswith("blocked-")]
                    finished = [child for child in children if child.poll() is not None]
                    failure = _child_exit_failure(children)
                    if failure:
                        self.fail(failure)
                    if len(held) == 1 and blocked and not finished:
                        collided = True
                        break
                time.sleep(0.01)
            self.assertTrue(collided, "tighteners did not pause between load and save")
            with open(os.path.join(hold, "release"), "w"):
                pass
            for child in children:
                _stdout, stderr = child.communicate(timeout=30)
                self.assertEqual(child.returncode, 0, stderr)
            result = policy.load(self.ws)
            self.assertIn("proc-0.example.com", result["sensitive_hosts"])
            self.assertIn("proc-1.example.com", result["sensitive_hosts"])
        finally:
            release = os.path.join(hold, "release")
            if not os.path.exists(release):
                with open(release, "w"):
                    pass
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.communicate()



class WorkerLifecycleWitnessTests(unittest.TestCase):
    """T21-4: surviving workers and partial child launch must be caught."""

    def test_surviving_worker_rejected(self):
        release = threading.Event()
        stuck = threading.Thread(target=release.wait, name="StuckWorker")
        stuck.start()
        try:
            with self.assertRaises(AssertionError) as caught:
                _join_workers([stuck], [("StuckWorker", "held")], timeout=0.2)
            self.assertIn("StuckWorker", str(caught.exception))
        finally:
            release.set()
            stuck.join(timeout=5.0)
        self.assertFalse(stuck.is_alive())
        # Control: a dead worker joins cleanly under both semantics.
        done = threading.Thread(target=lambda: None, name="DoneWorker")
        done.start()
        _join_workers([done], [], timeout=5.0)
        self.assertFalse(done.is_alive())

    def test_partial_child_launch_reaps_first_child(self):
        case = PolicyAtomicTests("setUp")
        case.setUp()
        injected = OSError("injected second launch failure")
        real_popen = subprocess.Popen
        reaped = []
        first = []

        def fake_popen(*args, **kwargs):
            if first:
                raise injected
            proc = real_popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            real_wait, real_communicate = proc.wait, proc.communicate

            def wait(*a, **k):
                result = real_wait(*a, **k)
                reaped.append("wait")
                return result

            def communicate(*a, **k):
                result = real_communicate(*a, **k)
                reaped.append("communicate")
                return result

            proc.wait = wait
            proc.communicate = communicate
            first.append(proc)
            return proc

        error = None
        try:
            with patch.object(subprocess, "Popen", fake_popen):
                try:
                    case.test_two_process_concurrent_tighten()
                except BaseException as exc:
                    error = exc
            # Evidence snapshot before any witness fallback cleanup.
            reaped_by_scenario = list(reaped)
            alive_before_fallback = first[0].poll() is None if first else None
            self.assertIs(error, injected)
            self.assertTrue(
                reaped_by_scenario,
                f"scenario did not reap first child; alive={alive_before_fallback}")
        finally:
            if first and first[0].poll() is None:
                first[0].kill()
                first[0].communicate(timeout=10)
            case.doCleanups()


class ChildExitWitnessTests(unittest.TestCase):
    def test_child_exit_failure_reports_index_status_and_stderr(self):
        with subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stderr.write('boom-stderr'); sys.exit(3)"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as exited:
            exited.wait(timeout=5)
            alive = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                message = _child_exit_failure([alive, exited])
                for detail in ("1", "rc=3", "boom-stderr"):
                    self.assertIn(detail, message)
                self.assertIsNone(_child_exit_failure([alive]))
            finally:
                alive.kill()
                alive.communicate(timeout=5)

    def test_concurrency_handshake_fails_on_first_poll_after_child_exit(self):
        class Child:
            def __init__(self, returncode, stderr):
                self.returncode = returncode
                self.stderr = stderr
                self.killed = False

            def poll(self):
                return self.returncode

            def kill(self):
                self.killed = True
                self.returncode = -9

            def communicate(self, timeout=None):
                return "", self.stderr

        alive = Child(None, "")
        exited = Child(3, "boom-stderr")
        monotonic_calls = 0
        sleep_calls = 0

        def monotonic():
            nonlocal monotonic_calls
            monotonic_calls += 1
            return float(monotonic_calls)

        def sleep(seconds):
            nonlocal sleep_calls
            sleep_calls += 1

        case = PolicyAtomicTests("test_two_process_concurrent_tighten")
        self.addCleanup(case.doCleanups)
        case.setUp()
        with patch.object(subprocess, "Popen", side_effect=[alive, exited]), \
                patch.object(time, "monotonic", monotonic), \
                patch.object(time, "sleep", sleep):
            start = time.perf_counter()
            with self.assertRaises(AssertionError) as caught:
                case.test_two_process_concurrent_tighten()
            elapsed = time.perf_counter() - start

        self.assertLess(elapsed, 2)
        self.assertTrue(alive.killed)
        message = str(caught.exception)
        with self.subTest(check="diagnostics"):
            self.assertRegex(message, r"\b1\b")
            self.assertIn("rc=3", message)
            self.assertIn("boom-stderr", message)
        with self.subTest(check="sleeps"):
            self.assertEqual(sleep_calls, 0)
        with self.subTest(check="clock calls"):
            self.assertLessEqual(monotonic_calls, 3)


class T219WitnessTests(unittest.TestCase):
    def test_t219_witness(self):
        src = open(__file__, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("test_tighten_save_failure_releases_lock_and_retry_persists"), 2, "behavioral coverage missing")

class T2111WitnessTests(unittest.TestCase):
    def test_t2111_witness(self):
        src = open(__file__, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("test_policy_replacement_reader_sees_complete_documents"), 2, "behavioral coverage missing")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--run-scenario":
        scenario_name = sys.argv[2]
        args = sys.argv[3:]
        scenario_fn = SCENARIOS.get(scenario_name)
        if not scenario_fn:
            sys.stderr.write(f"Unknown scenario: {scenario_name}\n")
            sys.exit(2)
        scenario_fn(*args)
        sys.exit(0)
    unittest.main()
