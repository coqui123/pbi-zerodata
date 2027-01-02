"""Snapshot store namespace layout, migration, idempotency, shape verification, and fallback tests."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pbz import checks, evidence, guard, identity, tokens
from pbz.common import PbzError
from mirror_helpers import make_project, make_workspace
from test_mirror_writers_root import _tiny

CLI = os.path.join(SKILL, "pbz", "cli.py")
VALID_SPEC = '{"queries":[{"id":"q1","dax":"EVALUATE {1}"}]}'
LEGACY_RESULT = {"queries": {"q1": {"rows": ["abc123def456"]}}, "refreshed": "2026-01-01T00:00:00"}


def _tree(root: Path) -> tuple:
    """Relative path, entry type, and file byte hash for the whole snapshot directory."""
    if not root.exists():
        return (("ABSENT", "absent", ""),)
    rows = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for name in dirnames:
            path = Path(dirpath) / name
            rows.append((path.relative_to(root).as_posix(), "dir", ""))
        for name in filenames:
            path = Path(dirpath) / name
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(65536), b""):
                    digest.update(chunk)
            rows.append((path.relative_to(root).as_posix(), "file", digest.hexdigest()))
    return tuple(sorted(rows))


def _tree_with_pending_lock(before, name):
    lock = (f"pending/{name}.lock", "file", hashlib.sha256(b"").hexdigest())
    return tuple(sorted((*before, ("pending", "dir", ""), lock)))


def _tree_after_first_use(before, name):
    return tuple(sorted((*_tree_with_pending_lock(before, name),
                         ("results", "dir", ""), ("specs", "dir", ""))))


def _public_cli(workspace: str, private_root: str, args: list):
    env = os.environ.copy()
    env["PBZ_PRIVATE_ROOT"] = private_root
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PBZ_SKIP_OUTPUT", None)
    return subprocess.run(
        [sys.executable, "-I", CLI, *args],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )


def _public_snapshot(workspace: str, private_root: str, action: str, name: str, spec: str):
    return _public_cli(workspace, private_root, ["snapshot", action, name, "--spec", spec])


def _public_budget(private_root: str, workspace: str) -> int:
    wid = hashlib.sha256(guard.norm(os.path.abspath(workspace)).encode()).hexdigest()[:16]
    path = Path(private_root) / wid / "state.json"
    if not path.is_file():
        return 0
    doc = json.loads(path.read_text(encoding="utf-8"))
    return int(doc.get("snapshot_queries") or 0)


# POSIX child helpers: children run with start_new_session=True and binary pipes,
# so the leader pid is the process group id. Signaling goes through os.killpg only.
def _spawn_state(proc) -> dict:
    return {"pgid": proc.pid, "signaling_disabled": False, "done": False,
            "output": b"", "stderr": b"", "errors": [], "limitations": []}


def _proc_stat_fields(pid: int):
    """Fields after the command name in /proc/<pid>/stat: state, ppid, pgrp, ..."""
    with open(f"/proc/{pid}/stat", "rb") as handle:
        stat = handle.read()
    return stat[stat.rfind(b")") + 2:].split()


def _live_group_members(pgid: int):
    """Pids in the group that are not zombies, or None when /proc is unavailable."""
    if not os.path.isdir("/proc/self"):
        return None
    live = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            fields = _proc_stat_fields(int(name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[2]) == pgid and fields[0] not in (b"Z", b"X"):
            live.append(int(name))
    return live


def _scan_group(pgid: int, timeout: float):
    deadline = time.monotonic() + timeout
    while True:
        members = _live_group_members(pgid)
        if not members or time.monotonic() >= deadline:
            return members
        time.sleep(0.02)


def _drain_pipes(proc, state, timeout):
    """Read stdout and stderr to EOF or the deadline; never reaps."""
    import select

    deadline = time.monotonic() + timeout
    open_fds = {}
    for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
        if stream is not None and not stream.closed:
            open_fds[stream.fileno()] = name
    data = {"stdout": b"", "stderr": b""}
    while open_fds:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        ready, _, _ = select.select(list(open_fds), [], [], remaining)
        for fd in ready:
            chunk = os.read(fd, 65536)
            if chunk:
                data[open_fds[fd]] += chunk
            else:
                del open_fds[fd]
    state["output"] += data["stdout"]
    state["stderr"] += data["stderr"]
    return data["stdout"], data["stderr"], not open_fds


def _anchor_lost(state, message):
    state["signaling_disabled"] = True
    state["errors"].append(message)


def _reap(proc, state):
    """Kill the child's process group, prove termination, and reap the leader once."""
    if state["done"]:
        return state
    errors = state["errors"]
    pgid = state["pgid"]
    if proc.returncode is not None and not state["signaling_disabled"]:
        _anchor_lost(state, f"anchor lost: leader {proc.pid} was reaped (returncode {proc.returncode})"
                            f" before group cleanup, so pgid {pgid} no longer names it")
    cleared = False
    # eof keeps the last drain result, so a final unsuccessful drain is reported
    # in the finally block even when a later scan raises or killpg finds no group.
    eof = None
    try:
        if not state["signaling_disabled"]:
            members = None
            for round_no in (1, 2):
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError as exc:
                    _anchor_lost(state, f"identity failure: killpg round {round_no} found no group {pgid}: {exc!r}")
                    break
                eof = _drain_pipes(proc, state, 5)[2]
                members = _scan_group(pgid, 2)
                if members is None and "member scan unavailable" not in state["limitations"]:
                    state["limitations"].append("member scan unavailable")
                if eof and not members:
                    cleared = True
                    break
            else:
                if members:
                    errors.append(f"cleanup incomplete: live members {members} of group {pgid} after two SIGKILL rounds")
    except Exception as exc:
        cleared = False
        errors.append(f"cleanup step failed for group {pgid}: {exc!r}")
    finally:
        if eof is False:
            errors.append(f"cleanup incomplete: drain timeout, pipes of group {pgid} not at EOF")
        state["signaling_disabled"] = True
        for name in ("stdin", "stdout", "stderr"):
            stream = getattr(proc, name)
            if stream is not None:
                try:
                    stream.close()
                except OSError as exc:
                    errors.append(f"closing {name} of leader {proc.pid} failed: {exc!r}")
        try:
            proc.wait(timeout=5)
            waited = True
        except Exception as exc:
            waited = False
            errors.append(f"cleanup incomplete: leader {proc.pid} not reaped within 5s: {exc!r}")
    state["done"] = cleared and waited
    return state


def _readline_deadline(proc, state, timeout) -> str:
    """One stdout line including its newline, or an AssertionError after cleanup."""
    import select

    deadline = time.monotonic() + timeout
    fd = proc.stdout.fileno()
    line = b""
    reason = None
    while not line.endswith(b"\n"):
        if len(line) >= 4096:
            reason = "line cap of 4096 bytes"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            reason = "timeout"
            break
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            continue
        chunk = os.read(fd, 1)
        if not chunk:
            reason = "EOF"
            break
        line += chunk
    state["output"] += line
    if reason is None:
        return line.decode("utf-8", "replace")
    try:
        _reap(proc, state)
    except Exception as exc:
        state["errors"].append(f"cleanup raised: {exc!r}")
    raise AssertionError(
        f"readline {reason} after {timeout}s: partial stdout {line!r}; "
        f"stderr tail {state['stderr'][-2048:]!r}; cleanup errors {state['errors']!r}"
    )


def _observe_leader_exit(proc, state, timeout):
    """Wait for the leader to exit without reaping it, so its pgid stays reserved."""
    deadline = time.monotonic() + timeout
    waitid = getattr(os, "waitid", None)
    if waitid is None and not os.path.isdir("/proc/self"):
        raise AssertionError(f"cannot observe leader {proc.pid} exit: neither os.waitid nor /proc is available")
    while True:
        if waitid is not None:
            try:
                info = waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError as exc:
                _anchor_lost(state, f"identity failure: waitid lost leader {proc.pid}: {exc!r}")
                raise AssertionError(f"leader {proc.pid} anchor lost: {state['errors']!r}") from exc
            if info is not None and info.si_pid == proc.pid:
                return
        else:
            try:
                if _proc_stat_fields(proc.pid)[0] == b"Z":
                    return
            except (FileNotFoundError, ProcessLookupError) as exc:
                _anchor_lost(state, f"identity failure: /proc entry of leader {proc.pid} gone before reap: {exc!r}")
                raise AssertionError(f"leader {proc.pid} anchor lost: {state['errors']!r}") from exc
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"leader {proc.pid} did not exit within {timeout}s; stdout {state['output']!r}; "
                f"stderr tail {state['stderr'][-2048:]!r}"
            )
        time.sleep(0.01)


def _finish_child(proc, state, failure):
    """Reap in a finally block: cleanup errors fail the test, keeping any original failure."""
    _reap(proc, state)
    if state["errors"]:
        if failure is None:
            raise AssertionError(f"child cleanup failed: {state['errors']!r}")
        raise AssertionError(f"{failure}\nchild cleanup failed: {state['errors']!r}") from failure


class SnapshotStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        self.project = make_project(self.ws)
        self.project_id = identity.resolve(self.ws, self.project, apply=True).project_id
        self.flat_snaps = Path(self.ws.private) / "snapshots"
        self.snaps = self.flat_snaps / "projects" / self.project_id
        self.snaps.mkdir(parents=True, exist_ok=True)

    def _stamped_result(self, raw):
        doc = json.loads(raw)
        doc["project_id"] = self.project_id
        return json.dumps(doc).encode()

    def _stamped_spec(self, spec):
        return {**spec, "project_id": self.project_id}

    def _ping(self):
        return {"ok": True, "snapshot_layout": "project-v1"}

    def _echo(self, payload, response):
        if isinstance(response, dict) and response.get("ok"):
            return {**response, "project_id": payload.get("project_id"),
                    "snapshot_layout": "project-v1"}
        return response

    def test_old_layout_fixture_migration_and_sha256_identity(self):
        res_data = {"queries": {"q1": {"rows": ["abc123def456"]}}, "refreshed": "2026-01-01T00:00:00"}
        spec_data = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}

        res_bytes = json.dumps(res_data, indent=2).encode("utf-8")
        spec_bytes = json.dumps(spec_data, indent=2).encode("utf-8")

        res_file = self.flat_snaps / "monthly.json"
        spec_file = self.flat_snaps / "monthly.spec.json"

        res_file.write_bytes(res_bytes)
        spec_file.write_bytes(spec_bytes)

        res_sha = hashlib.sha256(res_bytes).hexdigest()
        spec_sha = hashlib.sha256(spec_bytes).hexdigest()

        res = checks.migrate_snapshot_layout(self.ws)
        self.assertTrue(res["migrated"])
        self.assertEqual(res["results"], ["monthly"])
        self.assertEqual(res["specs"], ["monthly"])

        self.assertFalse(res_file.exists())
        self.assertFalse(spec_file.exists())

        new_res = self.flat_snaps / "results" / "monthly.json"
        new_spec = self.flat_snaps / "specs" / "monthly.json"
        self.assertTrue(new_res.is_file())
        self.assertTrue(new_spec.is_file())

        self.assertEqual(hashlib.sha256(new_res.read_bytes()).hexdigest(), res_sha)
        self.assertEqual(hashlib.sha256(new_spec.read_bytes()).hexdigest(), spec_sha)

    def test_migration_results_shaped_monthly_spec_file(self):
        # A legacy file named monthly.spec.json that holds results (from baseline named monthly.spec)
        res_data = {"queries": {"q1": {"rows": ["111222"]}}, "refreshed": "2026-02-01T00:00:00"}
        legacy_file = self.flat_snaps / "monthly.spec.json"
        legacy_file.write_text(json.dumps(res_data), encoding="utf-8")

        res = checks.migrate_snapshot_layout(self.ws)
        self.assertTrue(res["migrated"])
        self.assertEqual(res["results"], ["monthly.spec"])
        self.assertEqual(res["specs"], [])

        self.assertFalse(legacy_file.exists())
        migrated = self.flat_snaps / "results" / "monthly.spec.json"
        self.assertTrue(migrated.is_file())
        loaded = json.loads(migrated.read_text("utf-8"))
        self.assertEqual(loaded["refreshed"], "2026-02-01T00:00:00")

    def test_migration_corrupt_legacy_file_fail_closed(self):
        # Corrupt / unrecognized shape legacy file
        corrupt_file = self.flat_snaps / "bad.json"
        corrupt_file.write_text('{"random_key": 123}', encoding="utf-8")

        with self.assertRaises(PbzError) as ctx:
            checks.migrate_snapshot_layout(self.ws)
        self.assertEqual(ctx.exception.code, "CORRUPT_STATE")

        # Pass 1 aborted: corrupt file was not removed
        self.assertTrue(corrupt_file.exists())

    def test_migration_two_pass_late_conflict_prevents_partial_migration(self):
        # Setup: candidate a is valid, candidate b conflicts with existing results/b.json
        (self.flat_snaps / "results").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "results" / "b.json").write_text('{"queries": {}, "refreshed": "new"}', encoding="utf-8")

        a_data = {"queries": {"q1": {}}, "refreshed": "a"}
        b_data = {"queries": {"q1": {}}, "refreshed": "old_conflicting"}
        (self.flat_snaps / "a.json").write_text(json.dumps(a_data), encoding="utf-8")
        (self.flat_snaps / "b.json").write_text(json.dumps(b_data), encoding="utf-8")

        with self.assertRaises(PbzError) as ctx:
            checks.migrate_snapshot_layout(self.ws)
        self.assertEqual(ctx.exception.code, "CONFLICT")

        # Zero partial mutation: a.json must NOT have been migrated or removed!
        self.assertTrue((self.flat_snaps / "a.json").is_file())
        self.assertFalse((self.flat_snaps / "results" / "a.json").exists())

    def test_migration_crash_recovery_identical_both_exist(self):
        # Both results/c.json and snapshots/c.json exist with identical content
        c_data = {"queries": {"q1": {}}, "refreshed": "identical"}
        c_text = json.dumps(c_data)
        (self.flat_snaps / "results").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "results" / "c.json").write_text(c_text, encoding="utf-8")
        (self.flat_snaps / "c.json").write_text(c_text, encoding="utf-8")

        res = checks.migrate_snapshot_layout(self.ws)
        self.assertTrue(res["migrated"])
        self.assertEqual(res["results"], ["c"])
        self.assertFalse((self.flat_snaps / "c.json").exists())
        self.assertTrue((self.flat_snaps / "results" / "c.json").is_file())

    def test_migration_idempotency(self):
        (self.flat_snaps / "results").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "specs").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "results" / "foo.json").write_text('{"queries": {}, "refreshed": "1"}', encoding="utf-8")
        (self.flat_snaps / "specs" / "foo.json").write_text('{"queries": []}', encoding="utf-8")

        res = checks.migrate_snapshot_layout(self.ws)
        self.assertFalse(res["migrated"])
        self.assertEqual(res["results"], [])
        self.assertEqual(res["specs"], [])

        self.assertTrue((self.flat_snaps / "results" / "foo.json").is_file())
        self.assertTrue((self.flat_snaps / "specs" / "foo.json").is_file())

    def test_migration_under_workspace_lock(self):
        lock_acquired = []

        orig_enter = tokens.WorkspaceLock.__enter__
        def instrumented_enter(lock_self):
            lock_acquired.append(lock_self.directory)
            return orig_enter(lock_self)

        with patch.object(tokens.WorkspaceLock, "__enter__", side_effect=instrumented_enter, autospec=True):
            checks.migrate_snapshot_layout(self.ws)

        self.assertEqual(lock_acquired, [self.ws.private])

    def test_migration_refuses_unsafe_link_paths_before_makedirs(self):
        # A reparse point on snapshots/results or snapshots/specs fails closed with
        # UNSAFE_PATH before any makedirs or tree change, for empty and seeded plans alike.
        cases = (
            ("empty-plan unsafe results", False, "results"),
            ("seeded unsafe results", True, "results"),
            ("seeded unsafe specs", True, "specs"),
        )
        for label, seeded, dest in cases:
            with self.subTest(case=label):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                ws = make_workspace(tmp.name)
                flat_snaps = Path(ws.private) / "snapshots"
                flat_snaps.mkdir(parents=True)
                if seeded:
                    (flat_snaps / "legacy.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
                    (flat_snaps / "legacy.spec.json").write_text(VALID_SPEC, encoding="utf-8")
                dest_dir = flat_snaps / dest
                dest_dir.mkdir()
                other_dir = flat_snaps / ("specs" if dest == "results" else "results")
                before = _tree(flat_snaps)
                norm = lambda p: os.path.normcase(os.path.abspath(str(p)))
                real_reparse = checks._reparse_link
                hits = []

                def fake_reparse(p):
                    if norm(p) == norm(dest_dir):
                        hits.append(str(p))
                        return True
                    return real_reparse(p)

                real_makedirs = os.makedirs
                makedirs_calls = []

                def recording_makedirs(path, *args, **kwargs):
                    makedirs_calls.append(str(path))
                    return real_makedirs(path, *args, **kwargs)

                with patch("pbz.checks._reparse_link", side_effect=fake_reparse), \
                     patch("os.makedirs", side_effect=recording_makedirs):
                    with self.assertRaises(PbzError) as ctx:
                        checks.migrate_snapshot_layout(ws)
                self.assertEqual(ctx.exception.code, "UNSAFE_PATH")
                self.assertTrue(hits, "exact-match _reparse_link mock never matched destination")
                self.assertEqual(_tree(flat_snaps), before)
                for call in makedirs_calls:
                    self.assertFalse(norm(call) == norm(flat_snaps) or
                                     norm(call).startswith(norm(flat_snaps) + os.sep),
                                     f"unexpected makedirs call: {call}")
                self.assertFalse(other_dir.exists())

    def test_snapshot_validates_arguments_before_migration(self):
        # Invalid action or invalid name fails before migration runs
        with patch("pbz.checks.migrate_snapshot_layout") as mock_mig:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "bad_action", "monthly", None)
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")

            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "../escape", None)
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")

            mock_mig.assert_not_called()

    def test_namespace_non_collision_between_monthly_and_monthly_spec(self):
        spec_monthly = checks._snapshot_spec_path(self.ws, "monthly")
        spec_monthly_spec = checks._snapshot_spec_path(self.ws, "monthly.spec")

        self.assertNotEqual(spec_monthly, spec_monthly_spec)
        self.assertTrue(spec_monthly.endswith(os.path.join("snapshots", "specs", "monthly.json")))
        self.assertTrue(spec_monthly_spec.endswith(os.path.join("snapshots", "specs", "monthly.spec.json")))

    def test_saved_spec_legacy_read_only_fallback(self):
        legacy_path = self.flat_snaps / "old.spec.json"
        legacy_data = {"queries": [{"id": "q1", "dax": "EVALUATE {10}"}]}
        legacy_path.write_text(json.dumps(legacy_data), encoding="utf-8")

        spec = checks.saved_spec(self.ws, "old")
        self.assertEqual(spec, legacy_data)

        (self.flat_snaps / "specs").mkdir(parents=True, exist_ok=True)
        new_data = {"queries": [{"id": "q1", "dax": "EVALUATE {20}"}]}
        (self.flat_snaps / "specs" / "old.json").write_text(json.dumps(new_data), encoding="utf-8")

        spec = checks.saved_spec(self.ws, "old")
        self.assertEqual(spec, new_data)

    def test_saved_spec_legacy_fallback_refuses_result_shaped_file(self):
        # A legacy result-shaped file at monthly.spec.json must not be misread as a spec for monthly
        legacy_path = self.flat_snaps / "monthly.spec.json"
        res_data = {"queries": {"q1": {"rows": []}}, "refreshed": "2026-01-01T00:00:00"}
        legacy_path.write_text(json.dumps(res_data), encoding="utf-8")

        spec = checks.saved_spec(self.ws, "monthly")
        self.assertIsNone(spec)

    def test_saved_spec_primary_precedence_invalid_primary_does_not_fall_back(self):
        # When primary specs/foo.json exists but is invalid (queries not a list), do NOT fall back to legacy!
        (self.flat_snaps / "specs").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "specs" / "foo.json").write_text('{"queries": {}}', encoding="utf-8")
        legacy_path = self.flat_snaps / "foo.spec.json"
        legacy_path.write_text('{"queries": [{"id": "q1"}]}', encoding="utf-8")

        spec = checks.saved_spec(self.ws, "foo")
        self.assertIsNone(spec)

    def test_migration_dot_spec_result_baseline(self):
        # A legacy result baseline named .spec (file name .spec.json)
        res_data = {"queries": {"q1": {}}, "refreshed": "2026-01-01T00:00:00"}
        legacy_file = self.flat_snaps / ".spec.json"
        legacy_file.write_text(json.dumps(res_data), encoding="utf-8")

        res = checks.migrate_snapshot_layout(self.ws)
        self.assertTrue(res["migrated"])
        self.assertEqual(res["results"], [".spec"])
        self.assertTrue((self.flat_snaps / "results" / ".spec.json").is_file())
        self.assertFalse(legacy_file.exists())

    def test_migration_invalid_refreshed_type_fails_closed(self):
        # A legacy result file with numeric refreshed (e.g. 123 instead of string/null)
        bad_file = self.flat_snaps / "bad_refresh.json"
        bad_file.write_text('{"queries": {}, "refreshed": 123}', encoding="utf-8")

        with self.assertRaises(PbzError) as ctx:
            checks.migrate_snapshot_layout(self.ws)
        self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
        self.assertTrue(bad_file.exists())
        # Destination directories must not have been created on Pass 1 failure
        self.assertFalse((self.flat_snaps / "results").exists())
        self.assertFalse((self.flat_snaps / "specs").exists())

    def test_migration_anomalous_spec_file_fails_closed(self):
        # A spec-shaped file without .spec.json suffix is refused as CORRUPT_STATE
        anomalous = self.flat_snaps / "anomalous.json"
        anomalous.write_text(json.dumps({"queries": [{"id": "q1"}]}), encoding="utf-8")

        with self.assertRaises(PbzError) as ctx:
            checks.migrate_snapshot_layout(self.ws)
        self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
        self.assertTrue(anomalous.exists())
        self.assertFalse((self.flat_snaps / "results").exists())
        self.assertFalse((self.flat_snaps / "specs").exists())

    def test_evidence_state_names_refuses_intermediate_reparse_link(self):
        # If snapshots itself is flagged as a reparse link, looking up snapshots/results must fail closed
        with patch("pbz.evidence._reparse_link", side_effect=lambda p: os.path.normpath(str(p)).endswith("snapshots")):
            with self.assertRaises(PbzError) as ctx:
                evidence._state_names(self.ws, os.path.join("snapshots", "results"), base_dir=self.ws.private)
            self.assertEqual(ctx.exception.code, "UNSAFE_PATH")

    def test_evidence_suggested_tests_includes_results_monthly_spec_and_unions_legacy(self):
        # In ws.private/snapshots/results/: q1.json
        (self.flat_snaps / "results").mkdir(parents=True, exist_ok=True)
        (self.flat_snaps / "results" / "q1.json").write_text("{}", encoding="utf-8")

        # In legacy ws.private/snapshots/:
        # 1. monthly.spec.json (result-shaped) -> should be suggested as monthly.spec
        (self.flat_snaps / "monthly.spec.json").write_text('{"queries": {}, "refreshed": "2026-01-01"}', encoding="utf-8")
        # 2. legacy.json (result-shaped) -> should be suggested as legacy
        (self.flat_snaps / "legacy.json").write_text('{"queries": {}, "refreshed": "2026-01-01"}', encoding="utf-8")
        # 3. pure_spec.spec.json (spec-shaped) -> should be omitted
        (self.flat_snaps / "pure_spec.spec.json").write_text('{"queries": [{"id": "q1"}]}', encoding="utf-8")

        suggested = evidence._suggested_tests(self.ws, None, [])
        # Re-pointed under S1: with no project selected there are no
        # per-project compare suggestions at all; flat names are reported
        # only in the legacy-labeled form naming the adopt-legacy remedy.
        self.assertFalse(any("snapshot compare" in line for line in suggested))
        self.assertTrue(any(line.startswith("legacy snapshot q1 ") and "adopt-legacy" in line for line in suggested))
        self.assertTrue(any(line.startswith("legacy snapshot monthly.spec ") and "adopt-legacy" in line for line in suggested))
        self.assertTrue(any(line.startswith("legacy snapshot legacy ") and "adopt-legacy" in line for line in suggested))
        # pure_spec.spec was a spec file in the legacy directory: omitted everywhere
        self.assertFalse(any("pure_spec" in line for line in suggested))

    def test_evidence_suggested_tests_pbz_state_b_dir_none(self):
        # Under .pbz/snapshots/ (b_dir=None path):
        pbz_snaps = Path(self.ws.mirror).parent / ".pbz" / "snapshots"
        pbz_snaps.mkdir(parents=True, exist_ok=True)
        (pbz_snaps / "shared_res.spec.json").write_text('{"queries": {}, "refreshed": "2026-01-01"}', encoding="utf-8")
        suggested = evidence._suggested_tests(self.ws, None, [])
        self.assertFalse(any("snapshot compare" in line for line in suggested))
        self.assertTrue(any(line.startswith("legacy snapshot shared_res.spec ") and "adopt-legacy" in line for line in suggested))

    def test_evidence_suggested_tests_omits_invalid_refreshed_type(self):
        # Ambiguous legacy file with non-string/non-null refreshed is omitted from suggestions
        (self.flat_snaps / "bad_num_ref.spec.json").write_text('{"queries": {}, "refreshed": 123}', encoding="utf-8")
        suggested = evidence._suggested_tests(self.ws, None, [])
        self.assertFalse(any("bad_num_ref" in line for line in suggested))

    def test_evidence_state_names_refuses_dot_dot_traversal(self):
        with self.assertRaises(PbzError) as ctx:
            evidence._state_names(self.ws, "../escape", base_dir=self.ws.private)
        self.assertEqual(ctx.exception.code, "UNSAFE_PATH")

    def test_first_save_creates_specs_directory_on_fresh_workspace(self):
        # Cold start: an unbound project in a workspace whose private store
        # has no snapshots directory at all. The first save must create the
        # whole chain (identity, namespace, specs directory) itself.
        ws = make_workspace(tempfile.mkdtemp(prefix="pbz-snap-cold-"))
        self.addCleanup(shutil.rmtree, ws.root, True)
        project = make_project(ws)
        snaps_root = Path(ws.private) / "snapshots"
        self.assertFalse(snaps_root.exists())

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return {"ok": True, "snapshot_layout": "project-v1"}
            results = (Path(payload["private_dir"]) / "snapshots" / "projects"
                       / payload["project_id"] / "results")
            results.mkdir(parents=True, exist_ok=True)
            doc = {**LEGACY_RESULT, "project_id": payload["project_id"]}
            (results / (payload["name"] + ".json")).write_text(json.dumps(doc), encoding="utf-8")
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAVED"}]}

        with patch("pbz.desktop.require_port", return_value=1234), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.spend", return_value=True):
            res = checks.snapshot(ws, project, "save", "fresh_snap", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
        self.assertTrue(res.get("ok"))
        registry = identity.load_registry(ws)
        self.assertEqual(len(registry), 1)
        project_id = next(iter(registry))
        self.assertTrue(
            (snaps_root / "projects" / project_id / "specs" / "fresh_snap.json").is_file())

    def test_snapshot_refuses_empty_queries_in_checks(self):
        # Save rejects empty queries; both actions reject missing or malformed lists.
        # and must not spend budget or invoke engine or write files
        with patch("pbz.desktop.require_port", return_value=1234), \
             patch("pbz.checks.spend") as mock_spend, \
             patch("pbz.checks.engine_call") as mock_engine:
            for action in ("save", "compare"):
                refusal_specs = ({"queries": []}, {}, None) if action == "save" else ({}, None)
                for empty_spec in (*refusal_specs, {"queries": None}, {"queries": "q1"}):
                    with self.subTest(action=action, empty_spec=empty_spec):
                        with self.assertRaises(PbzError) as ctx:
                            checks.snapshot(self.ws, None, action, "empty_snap", empty_spec)
                        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
                        message = ("--spec required" if action == "compare" and empty_spec is None
                                   else "queries must not be empty")
                        self.assertIn(message, str(ctx.exception))
            mock_spend.assert_not_called()
            mock_engine.assert_not_called()
            self.assertFalse((self.snaps / "specs" / "empty_snap.json").exists())
            self.assertFalse((self.snaps / "results" / "empty_snap.json").exists())

    def _seed_public_tree(self):
        import pbz.common as _common

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "ws"
        root.mkdir()
        _tiny(str(root))
        private = Path(tmp.name) / "private"
        private.mkdir()
        wid = hashlib.sha256(guard.norm(os.path.abspath(root)).encode()).hexdigest()[:16]
        snaps = private / wid / "snapshots"
        snaps.mkdir(parents=True)
        (snaps / "earlier.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        (snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": str(private)}):
            pub_ws = _common.Workspace(str(root))
            pub_ws.private = str(snaps.parent)
            project = pub_ws.project(None)
            self.public_project_id = identity.resolve(pub_ws, project, apply=True).project_id
            checks._ensure_project_namespace(pub_ws, self.public_project_id)
        return str(root), str(private), snaps

    def test_public_cli_empty_query_leaves_snapshot_tree(self):
        # Public launcher. Save rejects empty queries before any port probe;
        # compare accepts them and reaches the Desktop-down contract.
        for action in ("compare", "save"):
            with self.subTest(action=action):
                workspace, private, snaps = self._seed_public_tree()
                before = _tree(snaps)
                proc = _public_snapshot(workspace, private, action, "different", '{"queries":[]}')
                payload = json.loads(proc.stdout)
                if action == "save":
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertEqual(payload.get("error"), "BAD_REQUEST")
                    self.assertEqual(payload["outcome"]["status"], "INVALID")
                    self.assertEqual(payload["outcome"]["exit_code"], 2)
                    self.assertEqual(_tree(snaps), before)
                else:
                    self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
                    self.assertEqual(payload.get("error"), "ENGINE_UNAVAILABLE")
                    self.assertEqual(payload["outcome"]["status"], "UNAVAILABLE")
                    self.assertEqual(payload["outcome"]["exit_code"], 4)
                    lock_row = (f"projects/{self.public_project_id}/pending/different.lock",
                                "file", hashlib.sha256(b"").hexdigest())
                    self.assertIn(_tree(snaps), (before, tuple(sorted((*before, lock_row)))))

    def test_public_cli_valid_query_desktop_down_leaves_snapshot_tree(self):
        for action in ("compare", "save"):
            with self.subTest(action=action):
                workspace, private, snaps = self._seed_public_tree()
                before = _tree(snaps)
                proc = _public_snapshot(workspace, private, action, "different", VALID_SPEC)
                self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload.get("error"), "ENGINE_UNAVAILABLE")
                self.assertEqual(payload["outcome"]["status"], "UNAVAILABLE")
                self.assertEqual(payload["outcome"]["exit_code"], 4)
                # The namespace structure is pre-created by the fixture. On a
                # host whose engine answers the capability ping, the pair lock
                # is also created before the Desktop port probe fails; on a
                # host without a runnable engine the ping itself fails first.
                lock_row = (f"projects/{self.public_project_id}/pending/different.lock",
                            "file", hashlib.sha256(b"").hexdigest())
                self.assertIn(_tree(snaps), (before, tuple(sorted((*before, lock_row)))))

    def test_public_cli_cold_snapshot_dir_stays_absent(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "ws"
        root.mkdir()
        _tiny(str(root))
        private = Path(tmp.name) / "private"
        private.mkdir()
        wid = hashlib.sha256(guard.norm(os.path.abspath(root)).encode()).hexdigest()[:16]
        snaps = private / wid / "snapshots"
        self.assertFalse(snaps.exists())
        proc = _public_snapshot(str(root), str(private), "save", "different", '{"queries":[]}')
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertFalse(snaps.exists())

    def test_empty_queries_do_not_probe_port_or_spend(self):
        with patch("pbz.desktop.require_port") as port, \
             patch("pbz.checks.spend") as spend, \
             patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "different", {"queries": []})
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")
            port.assert_not_called()
            spend.assert_not_called()
            engine.assert_not_called()

        self._seed_good_pair()

        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._echo(payload, self._ping())
            return self._echo(payload, {"ok": True, "queries": [{"id": "q1", "result": "MISSING"}]})

        with patch("pbz.desktop.require_port", return_value=1234) as port, \
             patch("pbz.checks.spend", return_value=True) as spend, \
             patch("pbz.checks.engine_call", side_effect=fake_engine) as engine:
            res = checks.snapshot(self.ws, None, "compare", "different", {"queries": []})
            self.assertTrue(res.get("ok"))
            port.assert_called()
            spend.assert_called_once_with(self.ws, "snapshot_queries", 0)
            requests = [call.args[1] for call in engine.call_args_list
                        if call.args[0] == "snapshot-compare"]
            self.assertEqual(len(requests), 1)
            self.assertEqual(requests[0]["queries"], [])

    def test_compare_explicit_empty_queries_forwards_to_engine(self):
        spec_path, spec_bytes = self._seed_good_pair()
        saved_ids = list(json.loads((self.snaps / "results" / "different.json").read_bytes())["queries"])
        missing = [{"id": qid, "result": "MISSING"} for qid in saved_ids]

        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._echo(payload, self._ping())
            self.assertEqual(verb, "snapshot-compare")
            self.assertEqual(payload["queries"], [])
            return self._echo(payload, {"ok": True, "queries": missing})

        with patch("pbz.desktop.require_port", return_value=1234), \
             patch("pbz.checks.spend", return_value=True) as spend, \
             patch("pbz.checks.engine_call", side_effect=fake_engine) as engine:
            res = checks.snapshot(self.ws, None, "compare", "different", {"queries": []})
        self.assertTrue(res.get("ok"))
        self.assertEqual(res["queries"], missing)
        self.assertEqual(sum(call.args[0] == "snapshot-compare" for call in engine.call_args_list), 1)
        spend.assert_called_once_with(self.ws, "snapshot_queries", 0)
        self.assertEqual(spec_path.read_bytes(), spec_bytes)

    def test_snapshot_name_with_space_refused_before_engine(self):
        with patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "my snap", json.loads(VALID_SPEC))
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")
            engine.assert_not_called()

    def test_snapshot_name_over_64_chars_refused_before_engine(self):
        with patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "a" * 65, json.loads(VALID_SPEC))
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")
            engine.assert_not_called()

    def test_snapshot_dotted_name_reaches_engine(self):
        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._echo(payload, self._ping())
            self.assertEqual(verb, "snapshot-save")
            self.assertEqual(payload["name"], "monthly.spec")
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent",
                                        "queries": [{"id": "q1", "result": "ERROR", "class": "OTHER"}]})

        with patch("pbz.desktop.require_port", return_value=1234), \
             patch("pbz.checks.spend", return_value=True), \
             patch("pbz.checks.engine_call", side_effect=fake_engine) as engine:
            res = checks.snapshot(self.ws, None, "save", "monthly.spec", json.loads(VALID_SPEC))
        self.assertTrue(res.get("ok"))
        self.assertEqual(sum(call.args[0] == "snapshot-save" for call in engine.call_args_list), 1)

    def test_unrelated_malformed_legacy_does_not_reject_another_name(self):
        (self.flat_snaps / "bad.json").write_text("{not-json", encoding="utf-8")
        (self.flat_snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        files = [self.flat_snaps / name for name in ("bad.json", "notes.txt")]
        before = [path.read_bytes() for path in files]
        before_flat = [row for row in _tree(self.flat_snaps) if not row[0].startswith("projects/")]

        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._ping()
            result = self.snaps / "results" / "different.json"
            result.write_bytes(self._stamped_result(json.dumps(LEGACY_RESULT).encode()))
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent",
                                       "queries": [{"id": "q1", "result": "SAVED"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine):
            res = checks.snapshot(self.ws, None, "save", "different", json.loads(VALID_SPEC))
        self.assertTrue(res.get("ok"))
        self.assertEqual([path.read_bytes() for path in files], before)
        # The flat store gains nothing, and the namespace holds exactly the
        # published pair and its lock: no journal or staged file remains.
        self.assertEqual(
            [row for row in _tree(self.flat_snaps) if not row[0].startswith("projects/")],
            before_flat)
        self.assertEqual(
            {(row[0], row[1]) for row in _tree(self.snaps)},
            {("results", "dir"), ("specs", "dir"), ("pending", "dir"),
             ("results/different.json", "file"), ("specs/different.json", "file"),
             ("pending/different.lock", "file")})

    def test_malformed_requested_baseline_fails_before_port(self):
        (self.flat_snaps / "different.json").write_text("{not-json", encoding="utf-8")
        (self.flat_snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        before = _tree(self.flat_snaps)
        with patch("pbz.desktop.require_port") as port, \
             patch("pbz.checks.engine_call") as engine, \
             patch("pbz.checks.spend") as spend:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "compare", "different", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()
            spend.assert_not_called()
        self.assertEqual(_tree(self.flat_snaps), before)
        self.assertFalse((self.snaps / "pending" / "different.lock").exists())

    def test_flat_candidate_json_null_is_corrupt_before_engine(self):
        candidates = (
            Path(self.ws.private, "snapshots", "results", "nullcase.json"),
            Path(self.ws.private, "snapshots", "nullcase.json"),
            Path(self.ws.private, "snapshots", "specs", "nullcase.json"),
            Path(self.ws.private, "snapshots", "nullcase.spec.json"),
        )
        for path in candidates:
            with self.subTest(candidate=str(path)):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("null", encoding="utf-8")
                try:
                    with patch("pbz.desktop.require_port") as port, \
                         patch("pbz.checks.engine_call") as engine, \
                         patch("pbz.checks.spend") as spend:
                        with self.assertRaises(PbzError) as raised:
                            checks.snapshot(self.ws, None, "compare", "nullcase", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
                        self.assertEqual(raised.exception.code, "CORRUPT_STATE")
                        port.assert_not_called()
                        engine.assert_not_called()
                        spend.assert_not_called()
                finally:
                    path.unlink()
                self.assertFalse((self.snaps / "results" / "nullcase.json").exists())

    def test_malformed_namespaced_result_does_not_fall_back_to_legacy(self):
        (self.snaps / "results").mkdir()
        (self.snaps / "results" / "different.json").write_text("{not-json", encoding="utf-8")
        (self.flat_snaps / "different.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        before_flat = _tree(self.flat_snaps)
        before_ns = _tree(self.snaps)
        with patch("pbz.desktop.require_port") as port, \
             patch("pbz.checks.engine_call") as engine, \
             patch("pbz.checks.spend") as spend:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "compare", "different", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
                )
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()
            spend.assert_not_called()
        self.assertEqual(_tree(self.snaps), before_ns)
        self.assertEqual(_tree(self.flat_snaps), before_flat)
        self.assertFalse((self.snaps / "pending" / "different.lock").exists())

    def test_namespaced_result_wins_and_legacy_bytes_stay(self):
        (self.snaps / "results").mkdir()
        namespaced = {"queries": {"q1": {"rows": ["aa"]}}, "refreshed": "2026-02-01T00:00:00"}
        namespaced["project_id"] = self.project_id
        legacy = {"queries": {"q1": {"rows": ["bb"]}}, "refreshed": "2026-01-01T00:00:00"}
        (self.snaps / "results" / "different.json").write_text(json.dumps(namespaced), encoding="utf-8")
        (self.flat_snaps / "different.json").write_text(json.dumps(legacy), encoding="utf-8")
        (self.flat_snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        legacy_bytes = (self.flat_snaps / "different.json").read_bytes()
        notes_bytes = (self.flat_snaps / "notes.txt").read_bytes()
        constant = copy.deepcopy(namespaced)
        expected_doc = constant
        # Narrow claim: this proves adapter-boundary selection only. The stand-in
        # resolves the baseline from the payload it was handed; real-engine
        # baseline selection needs Desktop/live and is Not run here.
        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._ping()
            self.assertEqual(verb, "snapshot-compare")
            self.assertEqual(set(payload), {"private_dir", "port", "name", "queries", "project_id"})
            self.assertEqual(payload["name"], "different")
            self.assertIsInstance(payload["private_dir"], str)
            self.assertEqual(payload["private_dir"], self.ws.private)
            self.assertEqual(payload["port"], 1)
            self.assertEqual(payload["project_id"], self.project_id)
            self.assertEqual(payload["queries"], [{"id": "q1", "dax": "EVALUATE {1}", "keys": []}])
            baseline = (Path(payload["private_dir"]) / "snapshots" / "projects" / payload["project_id"]
                        / "results" / (payload["name"] + ".json"))
            doc = json.loads(baseline.read_bytes())
            self.assertEqual(doc["project_id"], payload["project_id"])
            self.assertEqual(doc, expected_doc)
            verdict = "SAME" if doc == constant else "DIFF"
            return self._echo(payload, {"ok": True, "queries": [{"id": "q1", "result": verdict}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine) as engine, \
             patch("pbz.checks.spend", return_value=True):
            res = checks.snapshot(self.ws, None, "compare", "different", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
            self.assertTrue(res.get("ok"))
            self.assertEqual(res["verb"], "snapshot-compare")
            self.assertEqual(res["queries"], [{"id": "q1", "result": "SAME"}])
            self.assertEqual(engine.call_count, 2)
            self.assertEqual(engine.call_args_list[0].args, ("ping", {}))
            self.assertEqual((self.flat_snaps / "different.json").read_bytes(), legacy_bytes)
            self.assertEqual((self.flat_snaps / "notes.txt").read_bytes(), notes_bytes)
            self.assertEqual(json.loads((self.snaps / "results" / "different.json").read_text("utf-8")), constant)

            rewritten = copy.deepcopy(constant)
            rewritten["queries"]["q1"]["rows"] = ["bb"]
            (self.snaps / "results" / "different.json").write_text(json.dumps(rewritten), encoding="utf-8")
            rewritten_bytes = (self.snaps / "results" / "different.json").read_bytes()
            expected_doc = rewritten
            res = checks.snapshot(self.ws, None, "compare", "different", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
            self.assertTrue(res.get("ok"))
            self.assertEqual(res["verb"], "snapshot-compare")
            self.assertEqual(res["queries"], [{"id": "q1", "result": "DIFF"}])
            self.assertEqual(engine.call_count, 4)
            self.assertEqual((self.flat_snaps / "different.json").read_bytes(), legacy_bytes)
            self.assertEqual((self.flat_snaps / "notes.txt").read_bytes(), notes_bytes)
            self.assertEqual((self.snaps / "results" / "different.json").read_bytes(), rewritten_bytes)

    def test_adapter_save_writes_only_the_named_snapshot(self):
        # Adapter, not a live engine run. The stand-in writes only the namespaced result.
        (self.flat_snaps / "earlier.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        (self.flat_snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        earlier_bytes = (self.flat_snaps / "earlier.json").read_bytes()
        notes_bytes = (self.flat_snaps / "notes.txt").read_bytes()

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            self.assertEqual(verb, "snapshot-save")
            self.assertEqual(payload["name"], "different")
            results = self.snaps / "results"
            results.mkdir(parents=True, exist_ok=True)
            (results / "different.json").write_text(
                json.dumps({"project_id": payload["project_id"], "queries": {"q1": {}}, "refreshed": "2026-03-01T00:00:00"}),
                encoding="utf-8",
            )
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "queries": [{"id": "q1", "result": "SAVED"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.spend", return_value=True):
            res = checks.snapshot(
                self.ws, None, "save", "different", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
            )
        self.assertTrue(res.get("ok"))
        self.assertEqual((self.flat_snaps / "earlier.json").read_bytes(), earlier_bytes)
        self.assertEqual((self.flat_snaps / "notes.txt").read_bytes(), notes_bytes)
        self.assertTrue((self.snaps / "results" / "different.json").is_file())
        self.assertTrue((self.snaps / "specs" / "different.json").is_file())
        self.assertFalse((self.snaps / "results" / "earlier.json").exists())

    def test_adapter_compare_reads_legacy_result_in_place(self):
        # Re-pointed under S1: the flat pair is unadopted legacy state. The
        # compare refuses while it is unadopted and leaves the flat bytes
        # untouched; after adopt-legacy the same compare succeeds against
        # the project's namespace, with the flat originals removed by the
        # adoption itself and the adopted copies carrying the stamp.
        (self.flat_snaps / "earlier.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        spec = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
        (self.flat_snaps / "earlier.spec.json").write_text(json.dumps(spec), encoding="utf-8")
        (self.flat_snaps / "notes.txt").write_text("keep\n", encoding="utf-8")
        before = _tree(self.flat_snaps)
        project_id = identity.read_anchor(self.ws, self.project)

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return {"ok": True, "snapshot_layout": "project-v1"}
            self.assertEqual(verb, "snapshot-compare")
            self.assertEqual(payload["project_id"], project_id)
            return {"ok": True, "project_id": project_id, "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAME"}]}

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.spend", return_value=True):
            with self.assertRaises(PbzError) as raised:
                checks.snapshot(self.ws, None, "compare", "earlier", spec)
            self.assertEqual(raised.exception.code, "LEGACY_BASELINE_UNADOPTED")
            self.assertEqual(_tree(self.flat_snaps), before)
            report = checks.adopt_legacy(self.ws, self.project, confirm_fn=lambda plan: True)
            self.assertTrue(report["ok"])
            self.assertIn("earlier", report["adopted"])
            res = checks.snapshot(self.ws, None, "compare", "earlier", spec)
        self.assertTrue(res.get("ok"))
        self.assertFalse((self.flat_snaps / "earlier.json").exists())
        self.assertFalse((self.flat_snaps / "earlier.spec.json").exists())
        self.assertTrue((self.flat_snaps / "notes.txt").exists())
        adopted_result = json.loads((self.snaps / "results" / "earlier.json").read_text(encoding="utf-8"))
        self.assertEqual(adopted_result["project_id"], project_id)
        adopted_spec = json.loads((self.snaps / "specs" / "earlier.json").read_text(encoding="utf-8"))
        self.assertEqual(adopted_spec["project_id"], project_id)

    def test_adapter_monthly_names_do_not_share_files(self):
        # Adapter, not a live engine run. monthly and monthly.spec stay distinct.
        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            results = self.snaps / "results"
            results.mkdir(parents=True, exist_ok=True)
            (results / (payload["name"] + ".json")).write_text(
                json.dumps({"project_id": payload["project_id"], "queries": {"q1": {"name": payload["name"]}}, "refreshed": "2026-01-01T00:00:00"}),
                encoding="utf-8",
            )
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "queries": [{"id": "q1", "result": "SAVED"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.spend", return_value=True):
            checks.snapshot(self.ws, None, "save", "monthly", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]})
            first_result = (self.snaps / "results" / "monthly.json").read_bytes()
            first_spec = (self.snaps / "specs" / "monthly.json").read_bytes()
            checks.snapshot(self.ws, None, "save", "monthly.spec", {"queries": [{"id": "q1", "dax": "EVALUATE {2}"}]})
        self.assertEqual((self.snaps / "results" / "monthly.json").read_bytes(), first_result)
        self.assertEqual((self.snaps / "specs" / "monthly.json").read_bytes(), first_spec)
        self.assertTrue((self.snaps / "results" / "monthly.spec.json").is_file())
        self.assertTrue((self.snaps / "specs" / "monthly.spec.json").is_file())
        self.assertNotEqual(
            (self.snaps / "results" / "monthly.json").read_bytes(),
            (self.snaps / "results" / "monthly.spec.json").read_bytes(),
        )

    def test_spec_shaped_legacy_file_stays_put(self):
        # Adapter. A spec-shaped legacy file is not deleted or moved. The live engine
        # case that reports NEW for this file is unchanged and is not run here.
        doc = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
        (self.flat_snaps / "unmigrated.spec.json").write_text(json.dumps(doc), encoding="utf-8")
        before = [row for row in _tree(self.flat_snaps) if not row[0].startswith("projects/")]
        def fake_engine(verb, payload, **kwargs):
            if verb == "ping":
                return self._ping()
            return self._echo(payload, {"ok": True, "queries": [{"id": "q1", "result": "NEW"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.spend", return_value=True):
            res = checks.snapshot(
                self.ws, None, "compare", "unmigrated.spec", {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
            )
        self.assertTrue(res.get("ok"))
        flat_rows = [row for row in _tree(self.flat_snaps) if not row[0].startswith("projects/")]
        self.assertEqual(flat_rows, before)
        # The compare touches nothing in the namespace beyond the first-use
        # directories and the pair lock: no result, spec or journal appears.
        expected_ns = tuple(sorted((
            ("pending", "dir", ""), ("results", "dir", ""), ("specs", "dir", ""),
            ("pending/unmigrated.spec.lock", "file", hashlib.sha256(b"").hexdigest()),
        )))
        self.assertEqual(_tree(self.snaps), expected_ns)

    def _state_bytes(self):
        path = checks._state_path(self.ws)
        if not os.path.lexists(path):
            return None
        return Path(path).read_bytes()

    def _refuse_before_port(self, spec, message):
        before = _tree(self.snaps)
        state = self._state_bytes()
        with patch("pbz.desktop.require_port") as port, \
             patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "different", spec)
            self.assertEqual(ctx.exception.code, "BAD_REQUEST")
            self.assertIn(message, str(ctx.exception))
            port.assert_not_called()
            engine.assert_not_called()
        self.assertEqual(_tree(self.snaps), before)
        self.assertEqual(self._state_bytes(), state)

    def _reaches_port(self, spec):
        self.assertFalse(
            (self.snaps / "pending" / "different.lock").exists(),
            "accepted specs must start without pending/different.lock",
        )
        expected = _tree_after_first_use(_tree(self.snaps), "different")
        state = self._state_bytes()
        with patch("pbz.desktop.require_port", side_effect=PbzError("ENGINE_UNAVAILABLE", "desktop down")) as port, \
             patch("pbz.checks.engine_call", return_value=self._ping()) as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(self.ws, None, "save", "different", spec)
            self.assertEqual(ctx.exception.code, "ENGINE_UNAVAILABLE")
            port.assert_called_once()
            engine.assert_called_once_with("ping", {})
        self.assertEqual(_tree(self.snaps), expected)
        self.assertEqual(self._state_bytes(), state)

    def test_query_shape_is_rejected_before_port_or_spend(self):
        bad_id = [
            {"queries": [{"dax": "EVALUATE {1}"}]},
            {"queries": [{"id": "", "dax": "EVALUATE {1}"}]},
            {"queries": [{"id": "a" * 129, "dax": "EVALUATE {1}"}]},
            {"queries": [{"id": "q1!", "dax": "EVALUATE {1}"}]},
            {"queries": [{"id": 1, "dax": "EVALUATE {1}"}]},
        ]
        for spec in bad_id:
            with self.subTest(spec=spec):
                self._refuse_before_port(spec, "query id is invalid")
        self._refuse_before_port(
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}, {"id": "q1", "dax": "EVALUATE {2}"}]},
            "duplicate query id",
        )
        for spec in (
            {"queries": [{"id": "q1"}]},
            {"queries": [{"id": "q1", "dax": ""}]},
            {"queries": [{"id": "q1", "dax": "   "}]},
            {"queries": [{"id": "q1", "dax": 1}]},
        ):
            with self.subTest(spec=spec):
                self._refuse_before_port(spec, "dax is required")
        for spec in (
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": False}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": ["ok", 1]}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": {"a": "b"}}]},
        ):
            with self.subTest(spec=spec):
                self._refuse_before_port(spec, "keys must be a list of strings")

    def test_query_id_at_max_length_reaches_port(self):
        self._reaches_port({"queries": [{"id": "a" * 128, "dax": "EVALUATE {1}"}]})

    def test_accepted_query_shapes_reach_port(self):
        accepted = [
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": None}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": "Person"}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": ["Person"]}]},
            {"queries": [{"id": "q1", "dax": "EVALUATE {1}", "keys": []}]},
            {"queries": [{"id": "A", "dax": "EVALUATE {1}"}, {"id": "a", "dax": "EVALUATE {2}"}]},
        ]
        for spec in accepted:
            with self.subTest(spec=spec):
                self.setUp()
                self._reaches_port(spec)

    def test_specs_file_does_not_spend_or_call_engine(self):
        (self.snaps / "results").mkdir()
        result = self.snaps / "results" / "different.json"
        original = b'{"queries":{"q1":{"rows":["kept"]}},"refreshed":"2026-01-01T00:00:00"}'
        original = self._stamped_result(original)
        result.write_bytes(original)
        (self.snaps / "specs").write_bytes(b"not-a-directory")
        (self.flat_snaps / "earlier.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        before = _tree(self.snaps)
        before_flat = _tree(self.flat_snaps)
        state = self._state_bytes()

        def overwrite(verb, payload, timeout=1800, **kwargs):
            result.write_bytes(b"changed-by-engine")
            return {"ok": True, "payload_state": "may_have_been_sent"}

        with patch("pbz.desktop.require_port", return_value=1) as port, \
             patch("pbz.checks.engine_call", side_effect=overwrite) as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()
        self.assertEqual(result.read_bytes(), original)
        self.assertTrue((self.snaps / "specs").is_file())
        self.assertEqual(_tree(self.snaps), before)
        self.assertEqual(_tree(self.flat_snaps), before_flat)
        self.assertEqual(self._state_bytes(), state)

    def test_result_directory_file_and_result_path_directory_are_corrupt(self):
        (self.snaps / "results").write_bytes(b"not-a-directory")
        before = _tree(self.snaps)
        with patch("pbz.desktop.require_port") as port, patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()
        self.assertEqual(_tree(self.snaps), before)
        (self.snaps / "results").unlink()
        (self.snaps / "results").mkdir()
        (self.snaps / "results" / "different.json").mkdir()
        with patch("pbz.desktop.require_port") as port, patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()

    def test_private_root_file_is_corrupt_before_port(self):
        parent = Path(self.ws.private).parent
        name = Path(self.ws.private).name
        if self.snaps.exists():
            import shutil
            shutil.rmtree(self.ws.private)
        (parent / name).write_bytes(b"not-a-directory")
        self.ws.private = str(parent / name)
        with patch("pbz.desktop.require_port") as port, patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
            self.assertEqual(ctx.exception.code, "CORRUPT_STATE")
            port.assert_not_called()
            engine.assert_not_called()
        self.assertEqual((parent / name).read_bytes(), b"not-a-directory")

    def test_snapshot_link_is_unsafe_before_port(self):
        from _junction import make_junction
        external = self.snaps.parent / "outside-snapshots"
        external.mkdir()
        make_junction(self, str(self.snaps / "specs"), str(external))
        before = _tree(self.snaps)
        with patch("pbz.desktop.require_port") as port, patch("pbz.checks.engine_call") as engine:
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
            self.assertEqual(ctx.exception.code, "UNSAFE_PATH")
            port.assert_not_called()
            engine.assert_not_called()
        self.assertEqual(_tree(self.snaps), before)

    def test_spec_write_failure_does_not_refund_or_restore(self):
        # Recovery is required. The engine write is not rolled back and the query stays spent.
        written = b'{"queries":{"q1":{"rows":["engine"]}},"refreshed":"2026-01-01T00:00:00"}'

        written = self._stamped_result(written)

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            dest = (Path(payload["private_dir"]) / "snapshots" / "projects"
                    / payload["project_id"] / "results" / (payload["name"] + ".json"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(written)
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "class": "OK", "queries": [{"id": "q1", "result": "SAVED"}]})

        real_replace = os.replace

        def fail_spec(src, dst):
            parent = os.path.basename(os.path.dirname(dst))
            if parent == "specs":
                raise OSError("disk")
            return real_replace(src, dst)

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine), \
             patch("pbz.checks.os.replace", side_effect=fail_spec):
            with self.assertRaises(PbzError) as ctx:
                checks.snapshot(
                    self.ws, None, "save", "different",
                    {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]},
                )
        self.assertEqual(ctx.exception.code, "RECOVERY_REQUIRED")
        result = self.snaps / "results" / "different.json"
        self.assertEqual(result.read_bytes(), written)
        self.assertFalse((self.snaps / "specs" / "different.json").exists())
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)

    def test_public_cli_specs_file_leaves_tree_and_budget(self):
        workspace, private, snaps = self._seed_public_tree()
        ns = snaps / "projects" / self.public_project_id
        (ns / "results").mkdir(parents=True, exist_ok=True)
        result = json.loads(b'{"queries":{"q1":{"rows":["kept"]}},"refreshed":"2026-01-01T00:00:00"}')
        result["project_id"] = self.public_project_id
        (ns / "results" / "different.json").write_bytes(json.dumps(result).encode())
        (ns / "specs").rmdir()
        (ns / "specs").write_bytes(b"not-a-directory")
        before = _tree(ns)
        before_flat = _tree(snaps)
        self.assertEqual(_public_budget(private, workspace), 0)
        proc = _public_snapshot(workspace, private, "save", "different", VALID_SPEC)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload.get("error"), "CORRUPT_STATE")
        self.assertEqual(payload["outcome"]["status"], "FAILED")
        self.assertEqual(payload["outcome"]["exit_code"], 2)
        self.assertEqual(_tree(ns), before)
        self.assertEqual(_tree(snaps), before_flat)
        self.assertEqual(_public_budget(private, workspace), 0)

    def test_public_cli_explicit_empty_spec_does_not_use_saved_spec(self):
        workspace, private, snaps = self._seed_public_tree()
        ns = snaps / "projects" / self.public_project_id
        (ns / "specs").mkdir(parents=True, exist_ok=True)
        (ns / "specs" / "different.json").write_text(
            json.dumps({**json.loads(VALID_SPEC), "project_id": self.public_project_id}), encoding="utf-8"
        )
        before = _tree(ns)
        before_flat = _tree(snaps)
        for spec in ("{}", "null"):
            with self.subTest(spec=spec):
                proc = _public_snapshot(workspace, private, "compare", "different", spec)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload.get("error"), "BAD_REQUEST")
                self.assertEqual(payload["outcome"]["status"], "INVALID")
                self.assertEqual(_tree(ns), before)
                self.assertEqual(_tree(snaps), before_flat)
                self.assertEqual(_public_budget(private, workspace), 0)
        proc = _public_snapshot(workspace, private, "compare", "different", '{"queries":[]}')
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload.get("error"), "ENGINE_UNAVAILABLE")
        self.assertEqual(payload["outcome"]["status"], "UNAVAILABLE")
        ns_lock_row = ("pending/different.lock", "file", hashlib.sha256(b"").hexdigest())
        self.assertIn(_tree(ns), (before, tuple(sorted((*before, ns_lock_row)))))
        lock_row = (f"projects/{self.public_project_id}/pending/different.lock",
                    "file", hashlib.sha256(b"").hexdigest())
        self.assertIn(_tree(snaps), (before_flat, tuple(sorted((*before_flat, lock_row)))))
        self.assertEqual(_public_budget(private, workspace), 0)
        omitted = _public_cli(workspace, private, ["snapshot", "compare", "different"])
        self.assertEqual(omitted.returncode, 4, omitted.stdout + omitted.stderr)
        payload = json.loads(omitted.stdout)
        self.assertEqual(payload.get("error"), "ENGINE_UNAVAILABLE")
        self.assertEqual(payload["outcome"]["status"], "UNAVAILABLE")
        # On a host whose engine answers the capability ping, the pair lock is
        # created before the Desktop port probe fails; without a runnable
        # engine the ping itself fails first and the tree is unchanged.
        ns_lock_row = ("pending/different.lock", "file", hashlib.sha256(b"").hexdigest())
        self.assertIn(_tree(ns), (before, tuple(sorted((*before, ns_lock_row)))))
        lock_row = (f"projects/{self.public_project_id}/pending/different.lock",
                    "file", hashlib.sha256(b"").hexdigest())
        self.assertIn(_tree(snaps), (before_flat, tuple(sorted((*before_flat, lock_row)))))
        self.assertEqual(_public_budget(private, workspace), 0)

    # PR A red tests: a save where no query succeeds must not publish.
    # The adapter half is proven here with a response-only fake engine (it
    # returns the engine verdicts and writes nothing itself, like the other
    # adapter tests in this file). The result-file half is proven against the
    # real engine in tests/test_engine.py, because a fake that writes the
    # result file cannot be turned green by any adapter change.

    _GOOD_RESULT = b'{"queries":{"q1":{"rows":["good"]}},"refreshed":"2026-01-01T00:00:00"}'
    _OLD_SPEC = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
    _NEW_SPEC = {"queries": [{"id": "q1", "dax": "EVALUATE {2}"}]}

    def _seed_good_pair(self):
        (self.snaps / "results").mkdir(exist_ok=True)
        (self.snaps / "specs").mkdir(exist_ok=True)
        (self.snaps / "results" / "different.json").write_bytes(self._stamped_result(self._GOOD_RESULT))
        spec_path = self.snaps / "specs" / "different.json"
        spec_path.write_text(json.dumps(self._stamped_spec(self._OLD_SPEC)), encoding="utf-8")
        return spec_path, spec_path.read_bytes()

    def test_all_failed_save_preserves_spec_and_charge(self):
        spec_path, spec_bytes = self._seed_good_pair()

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "verb": "snapshot-save", "name": "different",
                    "queries": [{"id": "q1", "result": "ERROR", "class": "OTHER"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine):
            res = checks.snapshot(self.ws, None, "save", "different", self._NEW_SPEC)
        self.assertTrue(res.get("ok"))
        self.assertEqual(res["queries"][0]["result"], "ERROR")
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)
        self.assertEqual(spec_path.read_bytes(), spec_bytes)

    def test_all_failed_save_preserves_spec_for_several_queries(self):
        spec_path, spec_bytes = self._seed_good_pair()
        spec = {"queries": [{"id": f"q{i}", "dax": f"EVALUATE {{{i}}}"} for i in (1, 2, 3)]}

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "verb": "snapshot-save", "name": "different",
                    "queries": [{"id": q["id"], "result": "ERROR", "class": "OTHER"}
                                for q in payload["queries"]]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine):
            res = checks.snapshot(self.ws, None, "save", "different", spec)
        self.assertEqual([q["result"] for q in res["queries"]], ["ERROR"] * 3)
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 3)
        self.assertEqual(spec_path.read_bytes(), spec_bytes)

    def test_first_all_failed_save_creates_no_spec_and_no_temp(self):
        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "verb": "snapshot-save", "name": "different",
                    "queries": [{"id": "q1", "result": "ERROR", "class": "OTHER"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine):
            res = checks.snapshot(self.ws, None, "save", "different", self._NEW_SPEC)
        self.assertEqual(res["queries"][0]["result"], "ERROR")
        self.assertFalse((self.snaps / "specs" / "different.json").exists())
        leftovers = [p for p in self.snaps.rglob("*") if "snapshot-spec." in p.name]
        self.assertEqual(leftovers, [])

    def test_save_with_no_success_signal_does_not_write_spec(self):
        for response in ({"ok": True, "verb": "snapshot-save", "name": "different", "queries": []},
                         {"ok": True, "verb": "snapshot-save", "name": "different"}):
            with self.subTest(response=response):
                # Reseed inside the subtest so each response demonstrates its
                # own failure, independent of what the previous case wrote.
                spec_path, spec_bytes = self._seed_good_pair()

                def fake_engine(verb, payload, **kwargs):
                    if verb == "ping":
                        return self._ping()
                    return self._echo(payload, dict(response, payload_state="may_have_been_sent"))

                with patch("pbz.desktop.require_port", return_value=1), \
                     patch("pbz.checks.engine_call", side_effect=fake_engine):
                    checks.snapshot(self.ws, None, "save", "different", self._NEW_SPEC)
                self.assertEqual(spec_path.read_bytes(), spec_bytes)

    def test_zero_row_success_still_publishes(self):
        # Response-only control: the fake reports SAVED for a query whose
        # result set is empty, and the adapter must still publish the spec.
        # Result-file publication for a zero-row success is asserted against
        # the real engine in tests/test_engine.py.
        spec_path, _spec_bytes = self._seed_good_pair()

        def fake_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return self._ping()
            return self._echo(payload, {"ok": True, "payload_state": "may_have_been_sent", "verb": "snapshot-save", "name": "different",
                    "queries": [{"id": "q1", "result": "SAVED"}]})

        with patch("pbz.desktop.require_port", return_value=1), \
             patch("pbz.checks.engine_call", side_effect=fake_engine):
            res = checks.snapshot(self.ws, None, "save", "different", self._NEW_SPEC)
        self.assertEqual(res["queries"][0]["result"], "SAVED")
        self.assertEqual(json.loads(spec_path.read_text(encoding="utf-8")), self._stamped_spec(self._NEW_SPEC))

    def test_engine_refuses_empty_queries_in_save(self):
        res = checks.engine_call("snapshot-save", {
            "private_dir": self.ws.private,
            "project_id": str(uuid.uuid4()),
            "port": 9999,
            "name": "empty_queries",
            "queries": [],
        })
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("class"), "BAD_REQUEST")

    def test_engine_compare_empty_queries_reaches_connection(self):
        res = checks.engine_call("snapshot-compare", {
            "private_dir": self.ws.private,
            "project_id": str(uuid.uuid4()),
            "port": 9999,
            "name": "empty_queries",
            "queries": [],
        })
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("class"), "ENGINE_UNAVAILABLE")


class SnapshotPairPublicationTests(unittest.TestCase):
    _OLD_SPEC = SnapshotStoreTests._OLD_SPEC
    _NEW_SPEC = SnapshotStoreTests._NEW_SPEC
    _OLD_RESULT = SnapshotStoreTests._GOOD_RESULT
    _NEW_RESULT = _OLD_RESULT.replace(b'"good"', b'"new"')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _tiny(self.ws.root)
        self.private_root = Path(self.ws.private)
        wid = hashlib.sha256(guard.norm(os.path.abspath(self.ws.root)).encode()).hexdigest()[:16]
        self.ws.private = str(self.private_root / wid)
        Path(self.ws.private).mkdir()
        self.project = self.ws.project(None)
        self.project_id = identity.resolve(self.ws, self.project, apply=True).project_id
        self.flat_snaps = Path(self.ws.private) / "snapshots"
        self.snaps = self.flat_snaps / "projects" / self.project_id
        self.result = self.snaps / "results" / "different.json"
        self.spec = self.snaps / "specs" / "different.json"
        self.pending = self.snaps / "pending"
        self.journal = self.pending / "different.journal.json"
        self.staged = self.pending / "different.spec.next"
        self.old_result_bytes = json.dumps({**json.loads(self._OLD_RESULT), "project_id": self.project_id}).encode()
        self.new_result_bytes = json.dumps({**json.loads(self._NEW_RESULT), "project_id": self.project_id}).encode()
        self.old_spec_bytes = json.dumps({**self._OLD_SPEC, "project_id": self.project_id}).encode()
        self.new_spec_bytes = json.dumps({**self._NEW_SPEC, "project_id": self.project_id}).encode()
        self.port = self.enterContext(patch("pbz.desktop.require_port", return_value=1))
        self.engine = self.enterContext(patch("pbz.checks.engine_call", side_effect=self._engine))

    def _seed_pair(self):
        for path, data in ((self.result, self.old_result_bytes), (self.spec, self.old_spec_bytes)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def _engine(self, verb, payload, timeout=1800, **kwargs):
        if verb == "ping":
            return {"ok": True, "snapshot_layout": "project-v1"}
        if verb == "snapshot-save":
            self.result.parent.mkdir(parents=True, exist_ok=True)
            self.result.write_bytes(self.new_result_bytes)
            verdict = "SAVED"
        else:
            dax = payload["queries"][0]["dax"]
            expected = "EVALUATE {2}" if self.result.read_bytes() == self.new_result_bytes else "EVALUATE {1}"
            verdict = "MATCH" if dax == expected else "DRIFT"
        response = {"ok": True, "class": "OK", "queries": [{"id": "q1", "result": verdict}]}
        if verb == "snapshot-save":
            response["payload_state"] = "may_have_been_sent"
        return self._dispatch(response)(verb, payload)

    def _dispatch(self, response):
        def fake(verb, payload, timeout=1800, **kwargs):
            if verb == "ping":
                return {"ok": True, "snapshot_layout": "project-v1"}
            if isinstance(response, dict) and response.get("ok"):
                return {**response, "project_id": payload.get("project_id"),
                        "snapshot_layout": "project-v1"}
            return response
        return fake

    def _save(self):
        return checks.snapshot(self.ws, None, "save", "different", self._NEW_SPEC)

    def _compare(self):
        return checks.snapshot(self.ws, None, "compare", "different", self._OLD_SPEC)

    def _public_child(self, action, interruption=None, **options):
        command, env = self._public_child_command(action, interruption, **options)
        return subprocess.run(
            command, cwd=self.ws.root, env=env, capture_output=True, text=True, timeout=20,
        )

    def _public_child_command(self, action, interruption=None, *, explicit=False,
                              engine_failure=None, spec=None, result=None, name="different"):
        script = """
import json
import os
from contextlib import ExitStack
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from test_snapshot_store import SnapshotPairPublicationTests as Suite
from pbz import checks
from pbz import cli

action, interruption, explicit, engine_failure, valid_spec, result, name = sys.argv[2:]
replace = os.replace
real_unlink = os.unlink
real_isfile = os.path.isfile
real_open_lock = checks._snapshot_open_lock
_lock_path = Path(os.environ["PBZ_TEST_PAIR_LOCK"])
_journal_name = _lock_path.name[:-len(".lock")] + ".journal.json" if _lock_path.name.endswith(".lock") else _lock_path.name
JOURNAL_NORM = os.path.normcase(os.path.abspath(str(_lock_path.with_name(_journal_name))))

def interrupted_replace(src, dst):
    destination = Path(dst)
    if interruption == "before-spec" and destination.parent.name == "specs":
        os._exit(71)
    if interruption == "before-stage" and destination.name.endswith(".spec.next"):
        os._exit(71)
    replace(src, dst)
    if interruption == "after-stage" and destination.name.endswith(".spec.next"):
        os._exit(71)

unlink_state = {"fired": False}

def blocking_unlink(path, *args, **kwargs):
    if (not unlink_state["fired"]
            and os.path.normcase(os.path.abspath(os.fspath(path))) == JOURNAL_NORM):
        unlink_state["fired"] = True
        print("at-journal-unlink", file=sys.stderr, flush=True)
        if not sys.stdin.readline():
            os._exit(72)
    return real_unlink(path, *args, **kwargs)

isfile_state = {"fired": False}

def watching_isfile(path):
    if (not isfile_state["fired"]
            and os.path.normcase(os.path.abspath(os.fspath(path))) == JOURNAL_NORM):
        isfile_state["fired"] = True
        print("journal-observed", file=sys.stderr, flush=True)
        if not sys.stdin.readline():
            os._exit(72)
    return real_isfile(path)

def announcing_open_lock(path, readonly=False, **kwargs):
    print("at-lock-wait", file=sys.stderr, flush=True)
    return real_open_lock(path, readonly, **kwargs)

def fake_engine(verb, payload, timeout=1800, **kwargs):
    if verb == "ping":
        return {"ok": True, "snapshot_layout": "project-v1"}

    def stamped(raw):
        doc = json.loads(raw)
        doc["project_id"] = payload["project_id"]
        return json.dumps(doc).encode() + raw[len(raw.rstrip()):]

    if interruption == "hold-at-engine":
        print("ready", file=sys.stderr, flush=True)
        if not sys.stdin.readline():
            os._exit(72)
    if interruption == "watch-lock":
        print("dispatched", file=sys.stderr, flush=True)
    baseline = (Path(payload["private_dir"]) / "snapshots" / "projects"
                / payload["project_id"] / "results" / (payload["name"] + ".json"))
    if engine_failure:
        return {"ok": False, "class": engine_failure, "payload_state": "may_have_been_sent"}
    if verb == "snapshot-save":
        if interruption == "before-engine-write":
            os._exit(71)
        baseline.parent.mkdir(parents=True, exist_ok=True)
        baseline.write_bytes(stamped(result.encode() if result else Suite._NEW_RESULT))
        if interruption == "inside-engine":
            os._exit(71)
        verdict = "SAVED"
    else:
        if not baseline.is_file():
            baseline = baseline.parent.parent / baseline.name
        expected = "EVALUATE {2}" if baseline.read_bytes() == stamped(Suite._NEW_RESULT) else "EVALUATE {1}"
        verdict = "MATCH" if payload["queries"][0]["dax"] == expected else "DRIFT"
    return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
            "project_id": payload["project_id"], "snapshot_layout": "project-v1",
            "queries": [{"id": "q1", "result": verdict}]}

args = ["snapshot", action, name]
if action == "save" or explicit:
    args += ["--spec", valid_spec]
with ExitStack() as stack:
    stack.enter_context(patch("pbz.desktop.require_port", return_value=1))
    stack.enter_context(patch("pbz.evidence.record"))
    stack.enter_context(patch("pbz.checks.engine_call", side_effect=fake_engine))
    stack.enter_context(patch("pbz.checks.os.replace", side_effect=interrupted_replace))
    if interruption == "hold-at-journal-unlink":
        stack.enter_context(patch("os.unlink", side_effect=blocking_unlink))
    if interruption == "watch-journal-type":
        stack.enter_context(patch("os.path.isfile", side_effect=watching_isfile))
        stack.enter_context(patch("pbz.checks._snapshot_open_lock", side_effect=announcing_open_lock))
    if interruption == "watch-lock":
        import fcntl
        lock = Path(os.environ["PBZ_TEST_PAIR_LOCK"])
        flock = fcntl.flock

        def observe_contention(fd, operation):
            if lock.exists() and os.path.samestat(os.fstat(fd), lock.stat()) and operation & fcntl.LOCK_EX:
                try:
                    return flock(fd, operation | fcntl.LOCK_NB)
                except BlockingIOError:
                    print("contended", file=sys.stderr, flush=True)
                    if operation & fcntl.LOCK_NB:
                        raise
            return flock(fd, operation)

        stack.enter_context(patch("fcntl.flock", side_effect=observe_contention))
    sys.exit(cli.main(args))
"""
        env = os.environ.copy()
        env["PBZ_PRIVATE_ROOT"] = str(self.private_root)
        env["PBZ_TEST_PAIR_LOCK"] = str(self.pending / "different.lock")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.pop("PBZ_SKIP_OUTPUT", None)
        command = [
            sys.executable, "-I", "-c", script, str(Path(__file__).resolve().parent), action,
            interruption or "", str(int(explicit)) if explicit else "", engine_failure or "",
            json.dumps(spec or self._NEW_SPEC), result.decode() if result else "", name,
        ]
        return command, env

    def _assert_public_compare(self, verdict):
        proc = self._public_child("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["queries"][0]["result"], verdict)

    def _assert_public_block(self):
        proc = self._public_child("compare")
        self.assertEqual(json.loads(proc.stdout).get("error"), "RECOVERY_REQUIRED", proc.stdout + proc.stderr)

    def _assert_class(self, code, operation):
        with self.assertRaises(PbzError) as ctx:
            operation()
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception

    def _assert_completed(self):
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertTrue(self.spec.is_file(), "recovery did not publish a spec")
        self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

    def _write_journal(self, state="RESULT_PUBLISHED", **fields):
        self.pending.mkdir(parents=True, exist_ok=True)
        (self.pending / "different.lock").touch()
        self.staged.write_bytes(self.new_spec_bytes)
        doc = {
            "version": 2,
            "state": state,
            "before_result": hashlib.sha256(self.old_result_bytes).hexdigest(),
            "before_spec": hashlib.sha256(self.old_spec_bytes).hexdigest(),
            "before_coherent": True,
            "staged_spec": hashlib.sha256(self.new_spec_bytes).hexdigest(),
            "new_result": hashlib.sha256(self.new_result_bytes).hexdigest()
            if state == "RESULT_PUBLISHED" else None,
            "project_id": self.project_id,
            "name": "different",
        }
        doc.update(fields)
        data = json.dumps(doc).encode()
        self.journal.write_bytes(data)
        return data

    def _interrupt_spec_replace(self, error):
        replace = os.replace

        def fault(src, dst):
            if Path(dst) == self.spec:
                raise error
            return replace(src, dst)

        with patch("pbz.checks.os.replace", side_effect=fault):
            try:
                self._save()
            except (OSError, PbzError, KeyboardInterrupt) as exc:
                return exc
        self.fail("save did not reach the spec replacement")

    def test_case_01_spec_replace_failure_recovers_pair(self):
        self._seed_pair()
        error = self._interrupt_spec_replace(OSError("disk"))
        was_published = self.journal.is_file() and json.loads(self.journal.read_bytes())["state"] == "RESULT_PUBLISHED"
        self._assert_public_compare("MATCH")
        self._assert_completed()
        self.assertTrue(was_published)
        self.assertEqual(error.code, "RECOVERY_REQUIRED")

    def test_case_02_fresh_public_compare_recovers_interrupted_save(self):
        self._seed_pair()
        child = self._public_child("save", "before-spec")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    def test_case_03_exit_inside_engine_blocks_then_save_supersedes(self):
        self._seed_pair()
        child = self._public_child("save", "inside-engine")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        pair = (self.result.read_bytes(), self.spec.read_bytes())
        self._assert_public_block()
        self.assertEqual((self.result.read_bytes(), self.spec.read_bytes()), pair)
        self._save()
        self._assert_completed()

    def test_case_04_all_failed_supersede_preserves_prepared(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal("PREPARED")
        pair = (self.result.read_bytes(), self.spec.read_bytes())
        with patch("pbz.checks.engine_call", side_effect=self._dispatch({
            "ok": True, "class": "OK", "payload_state": "may_have_been_sent",
            "queries": [{"id": "q1", "result": "ERROR", "class": "OTHER"}],
        })):
            response = self._save()
        self.assertEqual(response["queries"][0]["result"], "ERROR")
        self._assert_public_block()
        self.assertEqual((self.result.read_bytes(), self.spec.read_bytes()), pair)
        self.assertEqual(self.journal.read_bytes(), journal)
        self._save()
        self._assert_completed()

    def test_case_04_interrupted_supersede_keeps_original_journal(self):
        for state, interruption in (
            ("PREPARED", "before-engine-write"),
            ("PREPARED", "inside-engine"),
            ("RESULT_PUBLISHED", "inside-engine"),
        ):
            with self.subTest(state=state, interruption=interruption):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                original = self._write_journal(state)
                self.staged.unlink()
                newest = self.new_result_bytes + b" "
                proc = self._public_child("save", interruption, result=newest)
                self.assertEqual(proc.returncode, 71, proc.stdout + proc.stderr)
                self._assert_public_block()
                expected = self.new_result_bytes if interruption == "before-engine-write" else newest
                self.assertEqual(self.result.read_bytes(), expected)
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                if state == "RESULT_PUBLISHED":
                    record = json.loads(self.journal.read_bytes())
                    self.assertTrue(record.pop("superseding"))
                    self.assertEqual(record, json.loads(original))
                else:
                    self.assertEqual(self.journal.read_bytes(), original)
                self._save()
                self._assert_completed()

    def test_case_04_interrupted_restage_checks_both_files(self):
        for staging, publication in (("different", "same"), ("same", "same"), ("same", "different")):
            with self.subTest(staging=staging, publication=publication):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                # Keep the original journal blocking until the supersede stages.
                original = self._write_journal()
                self.staged.unlink()
                next_spec = self._NEW_SPEC if staging == "same" else {
                    "queries": [{"id": "q1", "dax": "EVALUATE {3}"}],
                }
                next_result = self.new_result_bytes if publication == "same" else self.new_result_bytes + b" "
                proc = self._public_child("save", "after-stage", spec=next_spec, result=next_result)
                # The base completes and changes the live spec because it never stages.
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                self.assertEqual(proc.returncode, 71, proc.stdout + proc.stderr)
                if staging == publication == "same":
                    self._assert_public_compare("MATCH")
                    self._assert_completed()
                else:
                    self._assert_public_block()
                    self.assertEqual(self.result.read_bytes(), next_result)
                    self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                    record = json.loads(self.journal.read_bytes())
                    self.assertEqual(record.pop("superseding", False), publication == "different")
                    self.assertEqual(record, json.loads(original))

    def test_case_05_engine_and_port_refusals_preserve_pair(self):
        self._seed_pair()
        before = _tree(self.snaps)
        self.engine.side_effect = self._dispatch(
            {"ok": False, "class": "ENGINE_UNAVAILABLE", "payload_state": "not_sent"}
        )
        self._assert_class("ENGINE_UNAVAILABLE", self._save)
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

        self.engine.reset_mock()
        self.port.side_effect = PbzError("ENGINE_UNAVAILABLE")
        self._assert_class("ENGINE_UNAVAILABLE", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)
        self.assertEqual(tuple(row for row in _tree(self.snaps) if not row[0].startswith("pending")), before)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

    @unittest.skipUnless(os.name == "nt", "Windows Job Object setup")
    def test_case_05_job_creation_failure_precedes_budget_charge(self):
        self._seed_pair()
        self.pending.mkdir()
        with patch("pbz.checks.create_kill_on_close_job", side_effect=PbzError("ENGINE_UNAVAILABLE")):
            self._assert_class("ENGINE_UNAVAILABLE", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 0)
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

    def test_case_06_second_recovery_is_idempotent(self):
        self._seed_pair()
        self._interrupt_spec_replace(OSError("disk"))
        self._assert_public_compare("MATCH")
        self._assert_completed()
        before = _tree(self.snaps)
        self._assert_public_compare("MATCH")
        self.assertEqual(_tree(self.snaps), before)

    # T03-10: Recovering a published pair adds no snapshot query charge.
    def test_recovery_compare_spends_only_for_queries(self):
        charges = {}
        for phase in ("first recovery", "second recovery", "clean compare"):
            with self.subTest(phase=phase):
                if phase != "clean compare":
                    self._seed_pair()
                    self._interrupt_spec_replace(OSError("disk"))
                    self.assertTrue(self.journal.is_file())
                    self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                else:
                    self.assertFalse(self.journal.exists())

                before = checks._load_state(self.ws)["snapshot_queries"]
                with patch.object(checks, "spend", wraps=checks.spend) as spend:
                    result = checks.snapshot(self.ws, None, "compare", "different", None)
                after = checks._load_state(self.ws)["snapshot_queries"]

                self.assertEqual(result["queries"][0]["result"], "MATCH")
                self._assert_completed()
                spend.assert_called_once()
                workspace, kind, count = spend.call_args.args
                self.assertIs(workspace, self.ws)
                self.assertEqual(kind, "snapshot_queries")
                self.assertGreater(count, 0)
                self.assertEqual(after - before, count)
                charges[phase] = (kind, count)

        if len(charges) == 3:
            self.assertEqual(charges["first recovery"], charges["clean compare"])
            self.assertEqual(charges["second recovery"], charges["clean compare"])

    def test_case_07_first_save_recovers_missing_spec(self):
        child = self._public_child("save", "before-spec")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertFalse(self.spec.exists())
        self._assert_public_compare("MATCH")
        self._assert_completed()

    def test_case_08_external_edits_and_invalid_staged_bytes(self):
        for edited in (self.spec, self.result, self.staged):
            with self.subTest(path=edited.name, directory=edited.parent.name):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                self._write_journal()
                data = self.new_spec_bytes + b" " if edited != self.result else self.new_result_bytes + b" "
                edited.write_bytes(data)
                before = _tree(self.snaps)
                self._assert_class("RECOVERY_REQUIRED", self._compare)
                if edited != self.staged:
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertEqual(_tree(self.snaps), before)

    def test_case_08_spec_edited_inside_successful_dispatch(self):
        self._seed_pair()
        foreign = self.old_spec_bytes + b" "

        def engine(*args, **kwargs):
            if args[0] == "ping":
                return self._engine(*args, **kwargs)
            response = self._engine(*args, **kwargs)
            self.spec.write_bytes(foreign)
            return response

        self.engine.side_effect = engine
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.assertEqual(self.spec.read_bytes(), foreign)
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "RESULT_PUBLISHED")

    def test_case_08_readback_records_foreign_result_as_generation(self):
        self._seed_pair()
        foreign = self.new_result_bytes + b" "

        def engine(*args, **kwargs):
            if args[0] == "ping":
                return self._engine(*args, **kwargs)
            response = self._engine(*args, **kwargs)
            self.result.write_bytes(foreign)
            return response

        self.engine.side_effect = engine
        self._interrupt_spec_replace(OSError("record journal before installing spec"))
        self.assertTrue(self.journal.is_file())
        record = json.loads(self.journal.read_bytes())
        self.assertEqual(record["state"], "RESULT_PUBLISHED")
        self.assertEqual(record["new_result"], hashlib.sha256(foreign).hexdigest())
        self.assertEqual(record["staged_spec"], hashlib.sha256(self.new_spec_bytes).hexdigest())
        self._compare()
        self.assertEqual(self.result.read_bytes(), foreign)
        self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
        self.assertFalse(self.journal.exists())

    def test_case_08_result_edited_immediately_after_spec_replace(self):
        self._seed_pair()
        replace = os.replace
        foreign = self.new_result_bytes + b" "

        def edit_after_replace(src, dst):
            replace(src, dst)
            if Path(dst) == self.spec:
                self.result.write_bytes(foreign)

        with patch("os.replace", side_effect=edit_after_replace):
            self._assert_class("RECOVERY_REQUIRED", self._save)
        self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
        self.assertEqual(self.result.read_bytes(), foreign)
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "RESULT_PUBLISHED")
        self._assert_public_block()

    def test_case_08_pair_moved_during_failed_dispatch(self):
        for path, original in ((self.result, self.old_result_bytes), (self.spec, self.old_spec_bytes)):
            with self.subTest(path=path.parent.name):
                self.journal.unlink(missing_ok=True)
                self.staged.unlink(missing_ok=True)
                self._seed_pair()
                foreign = original + b" "

                def engine(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    path.write_bytes(foreign)
                    return {"ok": False, "class": "ENGINE_UNAVAILABLE", "payload_state": "may_have_been_sent"}

                self.engine.side_effect = engine
                error = self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertEqual(error.__cause__.code, "ENGINE_UNAVAILABLE")
                self.assertEqual(path.read_bytes(), foreign)
                self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")
                self._assert_class("RECOVERY_REQUIRED", self._compare)

    def test_case_09_incoherent_before_pair_cannot_be_used(self):
        self._seed_pair()
        journal = self._write_journal(before_coherent=False)
        before = (self.result.read_bytes(), self.spec.read_bytes())
        self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual((self.result.read_bytes(), self.spec.read_bytes()), before)
        self.assertEqual(self.journal.read_bytes(), journal)

    def test_case_12_public_compare_without_a_saved_or_explicit_spec(self):
        proc = self._public_child("compare")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        response = json.loads(proc.stdout)
        self.assertEqual(response["error"], "BAD_REQUEST")
        self.assertEqual(response["detail"], "--spec required")

    def test_case_12_public_compare_with_explicit_spec_and_no_saved_spec(self):
        self.result.parent.mkdir(parents=True)
        self.result.write_bytes(self.new_result_bytes)
        proc = self._public_child("compare", explicit=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["queries"][0]["result"], "MATCH")
        self.assertFalse(self.spec.exists())

    def test_case_12_public_compare_with_only_legacy_result(self):
        # Re-pointed under S1: a result held only in the flat store is
        # unadopted legacy state. The public compare refuses and leaves the
        # flat bytes untouched; after adopt-legacy the same compare
        # succeeds against the project's namespace.
        self.flat_snaps.mkdir(parents=True, exist_ok=True)
        flat_result = self.flat_snaps / self.result.name
        flat_result.write_bytes(self._NEW_RESULT)
        proc = self._public_child("compare", explicit=True)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("LEGACY_BASELINE_UNADOPTED", proc.stdout + proc.stderr)
        self.assertEqual(flat_result.read_bytes(), self._NEW_RESULT)
        self.assertFalse(self.result.exists())
        report = checks.adopt_legacy(self.ws, self.project, confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        self.assertIn("different", report["adopted"])
        self.assertFalse(flat_result.exists())
        self.assertTrue(self.result.exists())
        adopted = json.loads(self.result.read_text(encoding="utf-8"))
        self.assertEqual(adopted["project_id"], self.project_id)
        proc = self._public_child("compare", explicit=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["queries"][0]["result"], "MATCH")

    def test_case_12_public_save_does_not_expose_payload_state(self):
        for failure in (None, "TIMEOUT"):
            with self.subTest(failure=failure):
                proc = self._public_child("save", engine_failure=failure)
                response = json.loads(proc.stdout)
                if failure:
                    self.assertEqual(response.get("error"), failure)
                else:
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertNotIn("payload_state", response)

    def test_case_14_supersede_revalidates_pair_after_port(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal("PREPARED")
        foreign = self.old_spec_bytes + b" "

        def edit_at_port(project):
            self.spec.write_bytes(foreign)
            return 1

        with patch("pbz.desktop.require_port", side_effect=edit_at_port):
            self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 0)
        self.assertEqual(self.spec.read_bytes(), foreign)
        self.assertEqual(self.journal.read_bytes(), journal)

    def test_case_14_superseding_refusals_preserve_original_journal(self):
        for state in ("PREPARED", "RESULT_PUBLISHED"):
            for refusal in ("port", "budget", "engine"):
                with self.subTest(state=state, refusal=refusal):
                    self._seed_pair()
                    self.result.write_bytes(self.new_result_bytes)
                    journal = self._write_journal(state)
                    self.staged.unlink()
                    before = _tree(self.snaps)
                    if refusal == "budget":
                        with patch("pbz.checks.spend", return_value=False):
                            self.assertEqual(self._save()["status"], "BUDGET")
                    elif refusal == "port":
                        with patch("pbz.desktop.require_port", side_effect=PbzError("ENGINE_UNAVAILABLE")):
                            self._assert_class("ENGINE_UNAVAILABLE", self._save)
                    else:
                        with patch("pbz.checks.engine_call", side_effect=self._dispatch({
                            "ok": False, "class": "ENGINE_UNAVAILABLE", "payload_state": "not_sent",
                        })):
                            self._assert_class("ENGINE_UNAVAILABLE", self._save)
                    self._assert_public_block()
                    self.assertEqual(_tree(self.snaps), before)
                    self.assertEqual(self.journal.read_bytes(), journal)

    def test_case_15_malformed_journal_refuses_save_and_compare(self):
        self._seed_pair()
        for journal in (b"{", b'{"version":2}'):
            for operation in (self._save, self._compare):
                with self.subTest(journal=journal, action=operation.__name__):
                    self._seed_pair()
                    self.pending.mkdir(exist_ok=True)
                    (self.pending / "different.lock").touch()
                    self.journal.write_bytes(journal)
                    self.engine.reset_mock()
                    before = _tree(self.snaps)
                    self._assert_class("CORRUPT_STATE", operation)
                    self.assertEqual(_tree(self.snaps), before)
                    self.engine.assert_not_called()

    def test_case_15_prepared_with_unknown_spec_refuses_save(self):
        self._seed_pair()
        self._write_journal("PREPARED")
        self.spec.write_bytes(self.old_spec_bytes + b" ")
        before = _tree(self.snaps)
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.assertEqual(_tree(self.snaps), before)
        self.engine.assert_called_once_with("ping", {})

    def test_case_16_absent_pair_directories_allow_cleanup(self):
        with patch("pbz.checks.spend", return_value=False):
            self.assertEqual(self._save()["status"], "BUDGET")
        self.engine.assert_called_once_with("ping", {})
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

        self.result.parent.rmdir()
        self.spec.parent.rmdir()
        interrupted = self._start_snapshot_script(
            '    stack.enter_context(patch("pbz.checks.spend", side_effect=lambda *args: os._exit(71)))'
        )
        _, stderr = interrupted.communicate(timeout=10)
        self.assertEqual(interrupted.returncode, 71, stderr)
        self.assertTrue(self.journal.exists())
        # Remove the empty directories again to exercise recovery of an absent pair.
        self.result.parent.rmdir()
        self.spec.parent.rmdir()
        completed = self._public_child("compare")
        self.assertEqual(json.loads(completed.stdout)["error"], "BAD_REQUEST")
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())
        self.assertEqual(_tree(self.result.parent), ())
        self.assertEqual(_tree(self.spec.parent), ())

    def test_case_18_supersede_prepared_foreign_result(self):
        self._seed_pair()
        child = self._public_child("save", "inside-engine")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self.result.write_bytes(self.old_result_bytes + b" ")
        proc = self._public_child("compare")
        with self.subTest("governing journal"):
            self.assertTrue(self.journal.is_file())
        with self.subTest("omitted-spec compare"):
            self.assertEqual(json.loads(proc.stdout).get("error"), "RECOVERY_REQUIRED")
        self._save()
        self._assert_completed()

    def _overwrite_during_dispatch(self, expected_state):
        def engine(*args, **kwargs):
            if args[0] == "ping":
                return self._engine(*args, **kwargs)
            self.assertTrue(self.journal.is_file(), "no journal at engine dispatch")
            journal = json.loads(self.journal.read_bytes())
            self.assertEqual(journal["state"], expected_state)
            if expected_state == "RESULT_PUBLISHED":
                self.assertTrue(journal.get("superseding"))
            self.result.write_bytes(self.old_result_bytes + b" ")
            return self._engine(*args, **kwargs)

        self.engine.side_effect = engine
        self._save()
        self._assert_completed()

    def test_case_19_fresh_save_overwrites_edit_inside_dispatch(self):
        self._seed_pair()
        self._overwrite_during_dispatch("PREPARED")

    def test_case_20_supersede_overwrites_edit_inside_dispatch(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self._write_journal()
        self.staged.unlink()
        self._overwrite_during_dispatch("RESULT_PUBLISHED")

    def test_case_21_compare_preflight_rejects_malformed_specs(self):
        self.result.parent.mkdir(parents=True)
        self.result.write_bytes(self.old_result_bytes)
        self.spec.parent.write_bytes(b"not a directory")
        before = _tree(self.snaps)
        self._assert_class("CORRUPT_STATE", lambda: checks.snapshot(
            self.ws, None, "compare", "different", self._OLD_SPEC,
        ))
        self.assertEqual(_tree(self.snaps), before)
        self.port.assert_not_called()
        self.engine.assert_not_called()

    def _assert_pending_refused(self, code, *, detail=None):
        before = _tree(self.snaps)
        for operation in (self._save, self._compare):
            with self.subTest(action=operation.__name__):
                self.engine.reset_mock()
                exc = self._assert_class(code, operation)
                if detail is not None:
                    self.assertEqual(exc.detail, detail)
                self.engine.assert_not_called()
                self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 0)
                self.assertEqual(_tree(self.snaps), before)

    def test_case_23_pending_directory_is_a_file(self):
        self._seed_pair()
        self.pending.write_bytes(b"not a directory")
        self._assert_pending_refused("CORRUPT_STATE")

    def test_case_23_pending_journal_is_a_directory(self):
        self._seed_pair()
        self.journal.mkdir(parents=True)
        self._assert_pending_refused("CORRUPT_STATE",
                                     detail="snapshot path is not a file")

    def test_case_23_pending_directory_link(self):
        from _junction import make_junction
        self._seed_pair()
        outside = self.snaps.parent / "outside-pending"
        outside.mkdir()
        if os.name == "nt":
            make_junction(self, str(self.pending), str(outside))
        else:
            self.pending.symlink_to(outside, target_is_directory=True)
        self._assert_pending_refused("UNSAFE_PATH")
        self.assertEqual(list(outside.iterdir()), [])

    def test_case_23_pending_journal_link(self):
        self._seed_pair()
        self.pending.mkdir()
        outside = self.snaps.parent / "outside-journal"
        outside.write_bytes(b"target survives")
        try:
            self.journal.symlink_to(outside)
        except OSError as exc:
            if os.name != "nt":
                raise
            self.skipTest(f"creating a file symlink is unavailable: {exc}")
        self._assert_pending_refused("UNSAFE_PATH",
                                     detail="refusing to write through a link")
        self.assertEqual(outside.read_bytes(), b"target survives")

    def test_case_29_interrupt_at_port_preserves_annotations(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes + b" ")
        journal = self._write_journal(superseding=True)
        with patch("pbz.desktop.require_port", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self._save()
        self.assertEqual(self.journal.read_bytes(), journal)
        self._assert_public_block()

    def test_case_29_interrupt_during_completion_leaves_journal(self):
        self._seed_pair()
        error = self._interrupt_spec_replace(KeyboardInterrupt())
        self.assertIsInstance(error, KeyboardInterrupt)
        self.assertTrue(self.journal.is_file())
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "RESULT_PUBLISHED")
        self._assert_public_compare("MATCH")
        self._assert_completed()

    def test_case_30_compare_racing_journal_cleanup(self):
        self._seed_pair()
        saver = self._start_public_child("save", "hold-at-journal-unlink")
        try:
            self.assertEqual(self._child_signal(saver), "at-journal-unlink")
            compare = self._start_public_child("compare", "watch-journal-type")
            try:
                signal = self._child_signal(compare)
                self.assertIn(
                    signal, ("journal-observed", "at-lock-wait"),
                    "unexpected compare schedule signal: %r" % (signal,),
                )
                print("schedule-signal: " + signal, file=sys.stderr, flush=True)
                out, err = saver.communicate("\n", timeout=10)
                self.assertEqual(saver.returncode, 0, out + err)
                if signal == "journal-observed":
                    out_c, err_c = compare.communicate("\n", timeout=10)
                else:
                    out_c, err_c = compare.communicate(timeout=10)
                self.assertEqual(self.result.read_bytes(), self.new_result_bytes,
                                 "schedule-signal: " + signal)
                self.assertEqual(
                    hashlib.sha256(self.result.read_bytes()).hexdigest(),
                    hashlib.sha256(self.new_result_bytes).hexdigest(),
                    "schedule-signal: " + signal)
                self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes,
                                 "schedule-signal: " + signal)
                self.assertFalse(self.journal.exists(), "schedule-signal: " + signal)
                self.assertFalse(self.staged.exists(), "schedule-signal: " + signal)
                self.assertEqual(compare.returncode, 0,
                                 "schedule-signal: %s\n%s%s" % (signal, out_c, err_c))
                self.assertEqual(json.loads(out_c)["queries"][0]["result"], "MATCH",
                                 "schedule-signal: " + signal)
            finally:
                self._stop_child(compare)
        finally:
            self._stop_child(saver)
        self._assert_public_compare("MATCH")

    @unittest.skipUnless(os.name == "posix" and os.geteuid() != 0,
                         "needs a non-root POSIX process so journal read permission is enforced")
    def test_journal_without_read_permission_is_unreadable(self):
        self._seed_pair()
        self._write_journal("PREPARED")
        self.journal.chmod(0)
        try:
            exc = self._assert_class("CORRUPT_STATE", self._compare)
            self.assertEqual(exc.detail, "unreadable snapshot journal")
        finally:
            self.journal.chmod(0o644)


    @unittest.skipUnless(os.name == "posix", "POSIX flock observer")
    def test_case_10_same_name_saves_wait_compare_first(self):
        self._assert_same_name_save_waits("compare")

    @unittest.skipUnless(os.name == "posix", "POSIX flock observer")
    def test_case_10_same_name_saves_wait_save_first(self):
        self._assert_same_name_save_waits("save")

    def _assert_same_name_save_waits(self, first):
        self._seed_pair()
        self.assertEqual(
            (_public_budget(str(self.private_root), self.ws.root),
             (self.pending / "different.lock").exists()),
            (0, False),
            "expected zero snapshot queries and no pending lock at scenario start",
        )
        first_process = self._start_public_child(first, "hold-at-engine")
        try:
            self.assertEqual(self._child_signal(first_process), "ready")
            newest = self.new_result_bytes + b" "
            second = self._start_public_child("save", "watch-lock", result=newest)
            try:
                signal = self._child_signal(second)
                self.assertEqual(signal, "contended")
                self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                out, err = first_process.communicate("\n", timeout=10)
                self.assertEqual(first_process.returncode, 0, out + err)
                out, err = second.communicate(timeout=10)
                self.assertEqual(second.returncode, 0, out + err)
                self.assertEqual(self.result.read_bytes(), newest)
                self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
                self.assertFalse(self.journal.exists())
            finally:
                self._stop_child(second)
        finally:
            self._stop_child(first_process)

    def test_different_name_completes_during_held_dispatch(self):
        self._seed_pair()
        first = self._start_public_child("save", "hold-at-engine")
        self.assertEqual(self._child_signal(first), "ready")
        other_result = self.result.with_name("other.json")
        other_spec = self.spec.with_name("other.json")
        self.assertFalse(other_result.exists())
        self.assertFalse(other_spec.exists())

        spec = {**self._OLD_SPEC, "queries": [
            {**self._OLD_SPEC["queries"][0], "dax": "EVALUATE {3}"},
        ]}
        result = self._OLD_RESULT.replace(b'"good"', b'"other"')
        second = self._start_public_child("save", None, name="other", spec=spec, result=result)
        out, err = second.communicate(timeout=10)
        self.assertEqual(second.returncode, 0, out + err)
        self.assertIsNone(first.poll())
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        other_pair = (other_result.read_bytes(), other_spec.read_bytes())
        self.assertEqual(json.loads(other_pair[0]), {**json.loads(result), "project_id": self.project_id})
        self.assertEqual(json.loads(other_pair[1]), {**spec, "project_id": self.project_id})

        out, err = first.communicate("\n", timeout=10)
        self.assertEqual(first.returncode, 0, out + err)
        self.assertEqual(json.loads(self.result.read_bytes()), json.loads(self.new_result_bytes))
        self.assertEqual(json.loads(self.spec.read_bytes()), json.loads(self.new_spec_bytes))
        self.assertEqual((other_result.read_bytes(), other_spec.read_bytes()), other_pair)

    def _start_public_child(self, action, interruption, **options):
        command, env = self._public_child_command(action, interruption, **options)
        child = subprocess.Popen(
            command, cwd=self.ws.root, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop_child, child)
        return child

    def test_start_public_child_registers_cleanup(self):
        with patch.object(subprocess, "Popen") as popen:
            child = popen.return_value
            child.poll.return_value = 0
            self._start_public_child("save", "hold-at-engine")

        self.assertTrue(
            any(cleanup == (self._stop_child, (child,), {}) for cleanup in self._cleanups),
            "_start_public_child returned without registering _stop_child for the spawned child",
        )

    def _child_signal(self, child):
        from queue import Empty, Queue
        from threading import Thread

        lines = Queue()
        Thread(target=lambda: lines.put(child.stderr.readline()), daemon=True).start()
        try:
            return lines.get(timeout=10).strip()
        except Empty:
            self.fail("child did not report lock or engine progress")

    @staticmethod
    def _stop_child(child):
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=10)

    @unittest.skipUnless(os.name == "posix", "POSIX lock open")
    def test_case_10_denied_lock_open_refuses_reader(self):
        import builtins
        import errno

        self._seed_pair()
        lock = self.pending / "different.lock"
        open_file = builtins.open
        open_fd = os.open

        def deny(opener, path, *args, **kwargs):
            if not isinstance(path, int) and os.path.normcase(os.fspath(path)) == os.path.normcase(str(lock)):
                raise PermissionError(errno.EACCES, "denied lock open", path)
            return opener(path, *args, **kwargs)

        for pending, expected in ((False, "LOCAL_STATE_UNAVAILABLE"), (True, "RECOVERY_REQUIRED")):
            with self.subTest(pending=pending):
                if pending:
                    self._write_journal("PREPARED")
                self.engine.reset_mock()
                with patch("builtins.open", side_effect=lambda *a, **kw: deny(open_file, *a, **kw)), \
                     patch("os.open", side_effect=lambda *a, **kw: deny(open_fd, *a, **kw)):
                    self._assert_class(expected, self._compare)
                self.engine.assert_called_once_with("ping", {})

    @unittest.skipUnless(os.name == "posix", "POSIX flock failure")
    def test_case_10_flock_enolck_falls_through_both_open_modes(self):
        import errno
        import fcntl

        self._seed_pair()
        self._write_journal("PREPARED")
        lock_info = (self.pending / "different.lock").stat()
        real_flock = fcntl.flock
        attempts = []

        def fail_lock(fd, operation):
            if os.path.samestat(os.fstat(fd), lock_info):
                attempts.append(operation)
                raise OSError(errno.ENOLCK, "flock unavailable")
            return real_flock(fd, operation)

        with patch("fcntl.flock", side_effect=fail_lock):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(len(attempts), 2)
        self.engine.assert_called_once_with("ping", {})

    @unittest.skipUnless(os.name == "posix", "POSIX file descriptor inheritance")
    def test_case_11_posix_timed_out_child_is_reaped(self):
        from pbz import engine

        with tempfile.TemporaryFile() as inherited:
            self._assert_timed_out_child_reaped(engine, pass_fds=(inherited.fileno(),))

    @unittest.skipUnless(os.name == "nt", "Windows handle inheritance")
    def test_case_11_windows_timed_out_child_is_reaped(self):
        from pbz import engine

        import msvcrt

        with tempfile.TemporaryFile() as inherited:
            handle = msvcrt.get_osfhandle(inherited.fileno())
            self._assert_timed_out_child_reaped(engine, inherit_handles=(handle,))

    def _assert_timed_out_child_reaped(self, engine, **call_options):
        popen = subprocess.Popen
        children = []

        def stub(*args, **kwargs):
            child = popen([sys.executable, "-c", "import threading; threading.Event().wait()"], **kwargs)
            children.append(child)

            def reap():
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

            self.addCleanup(reap)
            return child

        request = {"private_dir": self.ws.private, "port": 1, "name": "different",
                   "queries": [{"id": "q1", "dax": "EVALUATE {2}", "keys": []}]}
        with patch("pbz.engine.ENGINE_EXE", sys.executable), \
             patch("pbz.engine.subprocess.Popen", side_effect=stub):
            response = engine.call("snapshot-save", request, timeout=0.1, **call_options)
        self.assertEqual(response["class"], "TIMEOUT")
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())

    @unittest.skipUnless(os.name == "posix", "POSIX directory fsync")
    def test_case_13_failed_specs_sync_retains_journal(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal()
        sync = os.fsync
        specs_stat = self.spec.parent.stat()

        def fail_specs(fd):
            if os.path.samestat(os.fstat(fd), specs_stat):
                raise OSError("specs directory sync failed")
            return sync(fd)

        with patch("os.fsync", side_effect=fail_specs):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
            self.assertEqual(self.journal.read_bytes(), journal)
            self._assert_class("RECOVERY_REQUIRED", self._compare)
            self.assertEqual(self.journal.read_bytes(), journal)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX journal durability")
    def test_case_13_staged_unlink_failure_leaves_ignored_orphan(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self._write_journal()
        unlink = os.unlink
        replace = os.replace
        unlinks = []
        spec_replaces = []

        def fail_stage_unlink(path, *args, **kwargs):
            if Path(path) in (self.journal, self.staged):
                unlinks.append(Path(path))
            if Path(path) == self.staged:
                raise PermissionError("staged unlink denied")
            return unlink(path, *args, **kwargs)

        def record_replace(src, dst):
            if Path(dst) == self.spec:
                spec_replaces.append(Path(dst))
            return replace(src, dst)

        with patch("os.unlink", side_effect=fail_stage_unlink), \
             patch("os.replace", side_effect=record_replace):
            self._compare()
            self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
            self.assertEqual(unlinks, [self.journal, self.staged])
            self.assertEqual(self.staged.read_bytes(), self.new_spec_bytes)
            self.assertFalse(self.journal.exists())
            self._compare()
        self.assertEqual(spec_replaces, [self.spec])
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.staged.read_bytes(), self.new_spec_bytes)

    def test_case_10_denied_journal_unlink_does_not_republish_spec(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal()
        unlink = os.unlink
        replace = os.replace
        spec_replaces = []

        def deny_unlink(path, *args, **kwargs):
            if Path(path) == self.journal:
                raise PermissionError("journal unlink denied")
            return unlink(path, *args, **kwargs)

        def record_replace(src, dst):
            if Path(dst) == self.spec:
                spec_replaces.append(Path(dst))
            return replace(src, dst)

        with patch("os.replace", side_effect=record_replace):
            with patch("os.unlink", side_effect=deny_unlink):
                self._assert_class("RECOVERY_REQUIRED", self._compare)
            self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
            self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
            self.assertEqual(self.journal.read_bytes(), journal)
            self._compare()
        self._assert_completed()
        self.assertEqual(spec_replaces, [self.spec])

    @unittest.skipUnless(os.name == "posix", "POSIX directory fsync")
    def test_case_17_result_directory_entry_synced_before_advancing_journal(self):
        self.spec.parent.mkdir(parents=True)
        self.spec.write_bytes(self.old_spec_bytes)
        snapshots_stat = self.snaps.stat()
        real_sync = os.fsync
        engine_returned = False
        post_publication_syncs = []

        def engine(*args, **kwargs):
            if args[0] == "ping":
                return self._engine(*args, **kwargs)
            nonlocal engine_returned
            response = self._engine(*args, **kwargs)
            engine_returned = True
            return response

        def fail_parent(fd):
            if engine_returned and os.path.samestat(os.fstat(fd), snapshots_stat):
                post_publication_syncs.append(fd)
                raise OSError("snapshot directory sync failed")
            return real_sync(fd)

        self.engine.side_effect = engine
        with patch("os.fsync", side_effect=fail_parent):
            self._assert_class("RECOVERY_REQUIRED", self._save)
        self.assertTrue(post_publication_syncs)
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")

    def test_case_22_pre_and_post_spend_revalidation_preserve_edits(self):
        for after_spend in (False, True):
            for changed in (self.result, self.spec):
                with self.subTest(after_spend=after_spend, changed=changed.parent.name):
                    self._seed_pair()
                    self.journal.unlink(missing_ok=True)
                    self.staged.unlink(missing_ok=True)
                    self.engine.reset_mock()
                    before = changed.read_bytes()
                    foreign = before + b" "
                    spend = checks.spend
                    replace = os.replace
                    spent = checks._load_state(self.ws)["snapshot_queries"]

                    def edit_after_spend(*args):
                        allowed = spend(*args)
                        if after_spend:
                            changed.write_bytes(foreign)
                        return allowed

                    def edit_after_prepare(src, dst):
                        replace(src, dst)
                        if not after_spend and Path(dst) == self.journal:
                            if json.loads(self.journal.read_bytes())["state"] == "PREPARED":
                                changed.write_bytes(foreign)

                    with patch("pbz.checks.spend", side_effect=edit_after_spend), \
                         patch("os.replace", side_effect=edit_after_prepare):
                        self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.engine.assert_called_once_with("ping", {})
                    self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], spent + int(after_spend))
                    self.assertEqual(changed.read_bytes(), foreign)
                    journal = json.loads(self.journal.read_bytes())
                    self.assertEqual(journal["state"], "PREPARED")
                    self.assertEqual(bool(journal.get("result_foreign")), changed == self.result)
                    self._assert_public_block()
                    if changed == self.result:
                        self._assert_class("RECOVERY_REQUIRED", self._save)
                        self.assertEqual(changed.read_bytes(), foreign)
                    changed.write_bytes(before)
                    self._assert_public_compare("MATCH")
                    self.assertFalse(self.journal.exists())

    def test_case_24_known_result_clears_flag_even_with_unknown_spec(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        cleared = self._write_journal()
        self._write_journal(superseding=True)
        self.spec.write_bytes(self.old_spec_bytes + b" ")
        self._assert_public_block()
        self.assertEqual(self.journal.read_bytes(), cleared)
        self.spec.write_bytes(self.old_spec_bytes)
        self.result.write_bytes(self.new_result_bytes + b" ")
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})

    def test_case_25_moved_result_refuses_two_superseding_saves(self):
        for state, flagged, after_spend in (
            ("PREPARED", False, False),
            ("RESULT_PUBLISHED", False, False),
            ("RESULT_PUBLISHED", False, True),
            ("RESULT_PUBLISHED", True, False),
            ("RESULT_PUBLISHED", True, True),
        ):
            with self.subTest(state=state, flagged=flagged, after_spend=after_spend):
                self._seed_pair()
                initial = self.new_result_bytes + b" " if flagged else self.new_result_bytes
                self.result.write_bytes(initial)
                annotations = {"superseding": True} if flagged else {}
                original = json.loads(self._write_journal(state, **annotations))
                self.staged.unlink()
                foreign = self.new_result_bytes + b"  "
                self.engine.reset_mock()
                spend = checks.spend

                def edit_at_port(project):
                    if not after_spend:
                        self.result.write_bytes(foreign)
                    return 1

                def edit_after_spend(*args):
                    allowed = spend(*args)
                    if after_spend:
                        self.result.write_bytes(foreign)
                    return allowed

                with patch("pbz.desktop.require_port", side_effect=edit_at_port), \
                     patch("pbz.checks.spend", side_effect=edit_after_spend):
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                journal = self.journal.read_bytes()
                marked = json.loads(journal)
                self.assertTrue(marked.pop("result_foreign"))
                self.assertEqual(marked, original)
                self.engine.reset_mock()
                self._assert_class("RECOVERY_REQUIRED", self._save)
                self.engine.assert_called_once_with("ping", {})
                self.assertEqual(self.result.read_bytes(), foreign)
                self.assertEqual(self.journal.read_bytes(), journal)

    def test_case_26_flag_exit_distinguishes_payload_delivery(self):
        for delivery in ("not_sent", "may_have_been_sent"):
            with self.subTest(delivery=delivery):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                journal = self._write_journal()
                self.staged.unlink()
                foreign = self.new_result_bytes + b" "

                def fail_engine(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    self.result.write_bytes(foreign)
                    return {"ok": False, "class": "ENGINE_UNAVAILABLE" if delivery == "not_sent" else "TIMEOUT",
                            "payload_state": delivery}

                self.engine.side_effect = fail_engine
                if delivery == "not_sent":
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.assertEqual(self.journal.read_bytes(), journal)
                    self.engine.reset_mock()
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.engine.assert_called_once_with("ping", {})
                else:
                    self._assert_class("TIMEOUT", self._save)
                    self.assertTrue(json.loads(self.journal.read_bytes()).get("superseding"))
                self.assertEqual(self.result.read_bytes(), foreign)
                self._assert_public_block()

    def test_case_27_restored_result_clears_marker_before_supersede(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal()
        self._write_journal(result_foreign=True)
        self.staged.unlink()
        self._assert_public_block()
        self.assertEqual(self.journal.read_bytes(), journal)
        child = self._public_child("save", "inside-engine", result=self.new_result_bytes + b" ")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self._assert_public_block()
        self._save()
        self._assert_completed()

    def test_case_28_port_and_budget_refusal_after_external_result_edit(self):
        for refusal in ("port", "budget"):
            with self.subTest(refusal=refusal):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                self._write_journal("PREPARED")
                foreign = self.new_result_bytes + b" "

                def edit_and_refuse(*args):
                    self.result.write_bytes(foreign)
                    if refusal == "port":
                        raise PbzError("ENGINE_UNAVAILABLE")
                    return False

                target = "pbz.desktop.require_port" if refusal == "port" else "pbz.checks.spend"
                with patch(target, side_effect=edit_and_refuse):
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertTrue(json.loads(self.journal.read_bytes()).get("result_foreign"))
                self.engine.reset_mock()
                self._assert_class("RECOVERY_REQUIRED", self._save)
                self.engine.assert_called_once_with("ping", {})
                self.assertEqual(self.result.read_bytes(), foreign)

    def test_case_31_payload_state_on_engine_return_paths(self):
        from pbz import common, engine
        from unittest.mock import Mock

        options = {"pass_fds": (1,)}
        verb = "snapshot-save"
        child = Mock()
        child.returncode = 0
        with patch.object(engine, "ENGINE_EXE", sys.executable), \
             patch.object(engine.subprocess, "Popen", return_value=child) as start:
            for queries in ([{"id": "q1", "result": "SAVED"}], []):
                raw = {"ok": True, "verb": verb, "name": "different", "queries": queries,
                       "project_id": "12345678-1234-4234-9234-123456789012",
                       "snapshot_layout": "project-v1",
                       "payload_state": "spoofed"}
                child.communicate.return_value = json.dumps(raw).encode(), None
                response = engine.call(verb, {}, **options)
                self.assertTrue(response["ok"])
                self.assertEqual(response["queries"], queries)
                self.assertEqual(response["payload_state"], "may_have_been_sent")
            child.communicate.side_effect = subprocess.TimeoutExpired(verb, 1)
            response = engine.call(verb, {}, **options)
            self.assertEqual((response["class"], response["payload_state"]),
                             ("TIMEOUT", "may_have_been_sent"))

            start.side_effect = OSError("spawn failure")
            response = engine.call(verb, {}, **options)
            self.assertEqual((response["class"], response["payload_state"]),
                             ("ENGINE_UNAVAILABLE", "not_sent"))
            start.reset_mock()
            response = engine.call(verb, {"bad": object()}, **options)
            self.assertEqual((response["class"], response["payload_state"]), ("BAD_REQUEST", "not_sent"))
            start.assert_not_called()

        with patch.object(engine, "ENGINE_EXE", sys.executable), \
             patch.object(engine.ctypes, "WinDLL", create=True, side_effect=OSError("setup failure")), \
             patch.object(engine.subprocess, "Popen") as start:
            response = engine.call(verb, {}, inherit_handles=(1,))
        self.assertEqual((response["class"], response["payload_state"]), ("OTHER", "not_sent"))
        start.assert_not_called()

        missing = Path(self.ws.root) / "missing-engine"
        with patch.object(engine, "ENGINE_EXE", missing):
            response = engine.call(verb, {}, **options)
        self.assertEqual((response["class"], response["payload_state"]), ("ENGINE_UNAVAILABLE", "not_sent"))

        real_import = __import__

        def fail_engine_import(name, globals=None, locals=None, fromlist=(), level=0):
            if level == 1 and "engine" in fromlist:
                raise ImportError("injected engine import failure")
            return real_import(name, globals, locals, fromlist, level)

        with patch("builtins.__import__", side_effect=fail_engine_import):
            response = common.engine_call(verb, {}, **options)
        self.assertEqual((response["class"], response["payload_state"]), ("ENGINE_UNAVAILABLE", "not_sent"))

    def test_case_32_fresh_stage_hard_link_is_safe_across_interruption(self):
        for interruption in ("before-stage", "after-stage"):
            with self.subTest(interruption=interruption):
                self._seed_pair()
                self.pending.mkdir(exist_ok=True)
                self.staged.unlink(missing_ok=True)
                os.link(self.spec, self.staged)
                proc = self._public_child("save", interruption)
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                self.assertEqual(proc.returncode, 71, proc.stdout + proc.stderr)
                self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
                self.assertFalse(self.journal.exists())
                if interruption == "after-stage":
                    self.assertFalse(os.path.samefile(self.spec, self.staged))

    def test_case_32_supersede_stage_replaces_hard_link_without_rewriting_spec(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal("PREPARED")
        self.staged.unlink()
        os.link(self.spec, self.staged)
        newest = self.new_result_bytes + b" "
        proc = self._public_child("save", "after-stage", result=newest)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self.assertEqual(proc.returncode, 71, proc.stdout + proc.stderr)
        self.assertEqual(self.result.read_bytes(), newest)
        self.assertFalse(os.path.samefile(self.spec, self.staged))
        self.assertEqual(self.journal.read_bytes(), journal)

    def test_case_33_recovery_of_a_preserves_a_journal_files(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self._write_journal(name="a")
        for path in (self.result, self.spec, self.journal, self.staged, self.pending / "different.lock"):
            path.rename(path.with_name(path.name.replace("different", "a", 1)))
        other = self.pending / "a.journal.journal.json"
        other.write_bytes(b"{")
        other_staged = self.pending / "a.journal.spec.next"
        other_staged.write_bytes(b"blocking name")
        other_lock = self.pending / "a.journal.lock"
        other_lock.touch()
        leftover = self.pending / "a.journal.leftover"
        leftover.write_bytes(b"ignored")
        before = {path: path.read_bytes() for path in (other, other_staged, other_lock, leftover)}
        with patch("pbz.checks.engine_call", side_effect=self._dispatch({"ok": True, "class": "OK", "queries": []})):
            checks.snapshot(self.ws, None, "compare", "a", self._NEW_SPEC)
        self.assertEqual((self.spec.parent / "a.json").read_bytes(), self.new_spec_bytes)
        self.assertFalse((self.pending / "a.journal.json").exists())
        self.assertEqual({path: path.read_bytes() for path in before}, before)

    @unittest.skipUnless(os.name == "posix", "POSIX shell drain probe")
    def test_case_33_posix_drain_probe_excludes_contender(self):
        import shutil

        if not shutil.which("flock"):
            self.skipTest("the documented drain probe requires flock")
        self._seed_pair()
        child = self._public_child("save", "inside-engine")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        lock = self.pending / "different.lock"
        # Keep the documented descriptor open in the shell until stdin closes.
        probe = 'exec 9<"$1" && flock -n 9'
        holder = subprocess.Popen(
            ["sh", "-c", probe + ' && { printf "held\n"; read release; }', "drain", str(lock)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        state = _spawn_state(holder)
        failure = None
        try:
            self.assertEqual(_readline_deadline(holder, state, 5), "held\n")
            contender = subprocess.run(
                ["sh", "-c", probe, "drain", str(lock)], capture_output=True, timeout=5,
            )
            self.assertNotEqual(contender.returncode, 0)
            try:
                holder.stdin.write(b"\n")
                holder.stdin.flush()
                holder.stdin.close()
            except OSError as exc:
                raise AssertionError(
                    f"graceful release of drain holder failed: {exc!r}; stdout {state['output']!r}"
                ) from exc
            holder.stdin = None
            _observe_leader_exit(holder, state, 5)
            _, _, eof = _drain_pipes(holder, state, 5)
            self.assertTrue(eof, f"drain holder pipes still open 5s after release: stdout {state['output']!r}, "
                                 f"stderr {state['stderr']!r}")
            contender = subprocess.run(
                ["sh", "-c", probe, "drain", str(lock)], capture_output=True, timeout=5,
            )
            self.assertEqual(contender.returncode, 0, contender.stderr)
        except BaseException as exc:
            failure = exc
            raise
        finally:
            _finish_child(holder, state, failure)

    @unittest.skipUnless(os.name == "posix", "POSIX readiness helper")
    def test_case_33_posix_readline_deadline_bounds_stall_eof_and_cleanup(self):
        module = __name__
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        tmp = Path(tmp_dir.name)

        def spawn(script, *args):
            proc = subprocess.Popen(
                ["sh", "-c", script, "child", *args],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            return proc, _spawn_state(proc)

        def assert_clean(proc, state, original):
            # Record 14 item 4: any cleanup assertion keeps the original readiness diagnostic.
            try:
                self.assertIsNotNone(proc.returncode)
                self.assertTrue(state["done"], state["errors"])
                self.assertTrue(state["signaling_disabled"])
                self.assertEqual(state["errors"], [])
                snapshot = copy.deepcopy(state)
                with patch("os.killpg") as killpg:
                    _reap(proc, state)
                killpg.assert_not_called()
                self.assertEqual(state, snapshot)
            except AssertionError as exc:
                raise AssertionError(f"{exc}\noriginal readiness diagnostic: {original}") from exc

        def expect_failure(proc, state, reason):
            started = time.monotonic()
            with self.assertRaises(AssertionError) as caught:
                _readline_deadline(proc, state, 0.5)
            self.assertLess(time.monotonic() - started, 10)
            self.assertIn(f"readline {reason}", str(caught.exception))
            return str(caught.exception)

        def gone(pid):
            # No signaling here; without /proc the fallback branch does not use pid disappearance.
            if not os.path.isdir("/proc/self"):
                return False
            try:
                return _proc_stat_fields(pid)[0] in (b"Z", b"X")
            except (FileNotFoundError, ProcessLookupError):
                return True

        with self.subTest("A stalled child times out"):
            proc, state = spawn("sleep 120")
            failure = None
            try:
                message = expect_failure(proc, state, "timeout")
                assert_clean(proc, state, message)
            except BaseException as exc:
                failure = exc
                raise
            finally:
                _finish_child(proc, state, failure)

        with self.subTest("B EOF child reports stderr tail"):
            proc, state = spawn('printf "boom\\n" >&2; exit 3')
            failure = None
            try:
                message = expect_failure(proc, state, "EOF")
                self.assertIn("boom", message)
                self.assertEqual(proc.returncode, 3)
                assert_clean(proc, state, message)
            except BaseException as exc:
                failure = exc
                raise
            finally:
                _finish_child(proc, state, failure)

        with self.subTest("C descendant holding the pipes is killed with the group"):
            pidfile = tmp / "descendant.pid"
            proc, state = spawn('sleep 120 & echo $! > "$1"; exit 0', str(pidfile))
            failure = None
            try:
                setup_deadline = time.monotonic() + 5
                _observe_leader_exit(proc, state, 5)
                descendant = int(pidfile.read_text(encoding="ascii"))
                self.assertFalse(gone(descendant))
                self.assertLess(time.monotonic(), setup_deadline)
                message = expect_failure(proc, state, "timeout")
                if "member scan unavailable" in state["limitations"]:
                    # Record 14 item 3: without /proc the guarantee is EOF on both pipes
                    # plus a reaped leader, not the disappearance of the descendant pid.
                    self.assertTrue(state["done"], f"{state['errors']!r}; original readiness diagnostic: {message}")
                else:
                    deadline = time.monotonic() + 5
                    while not gone(descendant) and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(gone(descendant), f"descendant {descendant} survived group cleanup; "
                                                      f"original readiness diagnostic: {message}")
                assert_clean(proc, state, message)
            except BaseException as exc:
                failure = exc
                raise
            finally:
                _finish_child(proc, state, failure)

        class FakeLeader:
            pid = 2 ** 30

            def __init__(self, log, state_box, returncode=None):
                self.log, self.state_box, self.returncode = log, state_box, returncode
                self.stdin = self.stdout = self.stderr = None

            def wait(self, timeout=None):
                self.log.append(("wait", timeout, self.state_box[0]["signaling_disabled"]))
                self.returncode = -9
                return self.returncode

        def fake(returncode=None):
            log, box = [], []
            proc = FakeLeader(log, box, returncode)
            state = _spawn_state(proc)
            box.append(state)
            return proc, state, log

        def signals(log):
            return [entry for entry in log if entry[0] == "killpg"]

        def recording_killpg(log, error=None):
            def killpg(pgid, sig):
                log.append(("killpg", pgid, sig))
                if error is not None:
                    raise error
            return killpg

        eof = (b"", b"", True)
        with self.subTest("D1 persistent live member"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=eof), \
                    patch(module + "._live_group_members", return_value=[4242]):
                _reap(proc, state)
                self.assertEqual([entry[0] for entry in log], ["killpg", "killpg", "wait"])
                self.assertEqual(signals(log), [("killpg", proc.pid, signal.SIGKILL)] * 2)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertTrue(any("live members [4242]" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 2)

        with self.subTest("D2 member scan raises"):
            proc, state, log = fake()
            started = time.monotonic()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=eof), \
                    patch(module + "._live_group_members", side_effect=OSError("scan broke")):
                _reap(proc, state)
                self.assertLess(time.monotonic() - started, 10)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertIn(("wait", 5, True), log)
                self.assertTrue(any("scan broke" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 1)

        with self.subTest("D3 anchor lost before reap"):
            proc, state, log = fake(returncode=0)
            with patch("os.killpg", side_effect=recording_killpg(log)):
                _reap(proc, state)
            self.assertEqual(signals(log), [])
            self.assertTrue(state["signaling_disabled"])
            self.assertFalse(state["done"])
            self.assertTrue(any("anchor lost" in error for error in state["errors"]), state["errors"])

        with self.subTest("D3 anchor lost while observing leader exit"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch("os.waitid", side_effect=ChildProcessError("no child"), create=True):
                with self.assertRaises(AssertionError):
                    _observe_leader_exit(proc, state, 1)
                self.assertTrue(state["signaling_disabled"])
                self.assertTrue(any("waitid lost leader" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
            self.assertEqual(signals(log), [])
            self.assertFalse(state["done"])

        with self.subTest("D4 round one finds no group"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log, ProcessLookupError(3, "No such process"))), \
                    patch(module + "._drain_pipes", return_value=eof) as drain, \
                    patch(module + "._live_group_members", return_value=[]):
                _reap(proc, state)
            self.assertEqual(len(signals(log)), 1)
            drain.assert_not_called()
            self.assertTrue(state["signaling_disabled"])
            self.assertFalse(state["done"])
            self.assertIn(("wait", 5, True), log)
            self.assertTrue(any("identity failure" in error for error in state["errors"]), state["errors"])

        with self.subTest("D5 drains time out with no live member"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=(b"", b"", False)), \
                    patch(module + "._live_group_members", return_value=[]):
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 2)
                self.assertIn(("wait", 5, True), log)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertTrue(any("drain timeout" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 2)

        with self.subTest("D6 drain times out then member scan raises"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=(b"", b"", False)), \
                    patch(module + "._live_group_members", side_effect=OSError("scan broke")):
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 1)
                self.assertIn(("wait", 5, True), log)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertEqual(sum("drain timeout" in error for error in state["errors"]), 1, state["errors"])
                self.assertTrue(any("scan broke" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 1)

        with self.subTest("D7 drain times out then round two finds no group"):
            proc, state, log = fake()
            outcomes = [None, ProcessLookupError(3, "No such process")]

            def killpg_then_esrch(pgid, sig):
                log.append(("killpg", pgid, sig))
                outcome = outcomes.pop(0)
                if outcome is not None:
                    raise outcome

            with patch("os.killpg", side_effect=killpg_then_esrch), \
                    patch(module + "._drain_pipes", return_value=(b"", b"", False)), \
                    patch(module + "._live_group_members", return_value=[4242]):
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 2)
                self.assertIn(("wait", 5, True), log)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertEqual(sum("drain timeout" in error for error in state["errors"]), 1, state["errors"])
                self.assertTrue(any("identity failure" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 2)

        with self.subTest("D8 real scanner propagates a non-race OSError"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=eof), \
                    patch("os.path.isdir", side_effect=lambda path: path == "/proc/self"), \
                    patch("os.listdir", return_value=["4242"]), \
                    patch(module + "._proc_stat_fields", side_effect=PermissionError(13, "Permission denied")):
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 1)
                self.assertIn(("wait", 5, True), log)
                self.assertFalse(state["done"])
                self.assertTrue(state["signaling_disabled"])
                self.assertTrue(any("PermissionError" in error for error in state["errors"]), state["errors"])
                _reap(proc, state)
                self.assertEqual(len(signals(log)), 1)

        with self.subTest("E no /proc falls back to EOF plus reaped leader"):
            proc, state, log = fake()
            with patch("os.killpg", side_effect=recording_killpg(log)), \
                    patch(module + "._drain_pipes", return_value=eof), \
                    patch(module + "._live_group_members", return_value=None) as scan:
                _reap(proc, state)
            scan.assert_called()
            self.assertEqual([entry[0] for entry in log], ["killpg", "wait"])
            self.assertEqual(log[-1], ("wait", 5, True))
            self.assertTrue(state["done"])
            self.assertEqual(state["errors"], [])
            self.assertEqual(state["limitations"], ["member scan unavailable"])
            # Fallback acceptance: done without any member list, so no pid disappearance is claimed.
            self.assertFalse(any("cleanup incomplete" in error for error in state["errors"]))

    def test_case_34_superseding_save_cannot_stage_after_result_publication(self):
        import errno

        mkstemp = tempfile.mkstemp
        replace = os.replace
        for state, fault, identical in (
            ("PREPARED", "mkstemp", False),
            ("RESULT_PUBLISHED", "mkstemp", False),
            ("RESULT_PUBLISHED", "mkstemp", True),
            ("PREPARED", "replace", False),
            ("RESULT_PUBLISHED", "replace", False),
        ):
            with self.subTest(state=state, fault=fault, identical=identical):
                self._seed_pair()
                self.result.write_bytes(self.new_result_bytes)
                journal = self._write_journal(state)
                self.staged.unlink()
                newest = self.new_result_bytes if identical else self.new_result_bytes + b" "

                def engine(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    response = self._engine(*args, **kwargs)
                    self.result.write_bytes(newest)
                    return response

                def fail_stage(*args, **kwargs):
                    if fault == "mkstemp" and kwargs.get("prefix", "").startswith("different.spec."):
                        raise OSError(errno.ENOSPC, "staging full")
                    return mkstemp(*args, **kwargs)

                def fail_replace(src, dst):
                    if fault == "replace" and Path(dst) == self.staged:
                        raise OSError(errno.ENOSPC, "cannot replace staged spec")
                    return replace(src, dst)

                self.engine.side_effect = engine
                spent = checks._load_state(self.ws)["snapshot_queries"]
                with patch("tempfile.mkstemp", side_effect=fail_stage), \
                     patch("os.replace", side_effect=fail_replace):
                    error = self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertIsInstance(error.__cause__, OSError)
                self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], spent + 1)
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                self.assertEqual(self.result.read_bytes(), newest)
                self.assertEqual(list(self.pending.glob("different.spec.*")), [])
                if state == "PREPARED" or identical:
                    self.assertEqual(self.journal.read_bytes(), journal)
                else:
                    flagged = json.loads(self.journal.read_bytes())
                    self.assertTrue(flagged.pop("superseding"))
                    self.assertEqual(flagged, json.loads(journal))
                self._assert_public_block()


    def _blocked_publication(self, state="RESULT_PUBLISHED", **annotations):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal(state, **annotations)
        self.staged.unlink()
        return journal

    def _assert_annotations(self, original, **annotations):
        document = json.loads(original)
        document.update(annotations)
        self.assertEqual(json.loads(self.journal.read_bytes()), document)

    def test_case_04_superseding_timeout_with_moved_file(self):
        for state, moved in (("PREPARED", self.result), ("RESULT_PUBLISHED", self.result),
                             ("RESULT_PUBLISHED", self.spec)):
            with self.subTest(state=state, moved=moved.name, directory=moved.parent.name):
                journal = self._blocked_publication(state)
                foreign = moved.read_bytes() + b" "
                other = self.spec if moved == self.result else self.result
                other_bytes = other.read_bytes()

                def timeout(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    moved.write_bytes(foreign)
                    return {"ok": False, "class": "TIMEOUT", "payload_state": "may_have_been_sent"}

                self.engine.side_effect = timeout
                if moved == self.spec:
                    error = self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.assertEqual(error.__cause__.code, "TIMEOUT")
                else:
                    self._assert_class("TIMEOUT", self._save)
                if state == "PREPARED":
                    self.assertEqual(self.journal.read_bytes(), journal)
                else:
                    self._assert_annotations(journal, superseding=True)
                self._assert_public_block()
                self.assertEqual(moved.read_bytes(), foreign)
                self.assertEqual(other.read_bytes(), other_bytes)

    def test_case_06_recovery_retry_after_subprocess_death(self):
        self._seed_pair()
        child = self._public_child("save", "before-spec")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self._assert_public_compare("MATCH")
        self._assert_completed()
        before = {path: path.read_bytes() for path in self.snaps.rglob("*") if path.is_file()}
        self._assert_public_compare("MATCH")
        self.assertEqual({path: path.read_bytes() for path in self.snaps.rglob("*")
                          if path.is_file()}, before)

    def test_case_08_edit_after_recovery_reads_staged_spec(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal()
        foreign = self.old_spec_bytes + b" "
        read_bytes = Path.read_bytes
        reads = []

        def edit_after_read(path):
            data = read_bytes(path)
            if path == self.staged and not reads:
                reads.append(path)
                self._external_snapshot_edit(self.spec, foreign)
            return data

        with patch.object(Path, "read_bytes", edit_after_read):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(reads, [self.staged])
        self.assertEqual(self.spec.read_bytes(), foreign)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.engine.assert_called_once_with("ping", {})

    @staticmethod
    def _external_snapshot_edit(path, data):
        subprocess.run(
            [sys.executable, "-c",
             "from pathlib import Path; import sys; Path(sys.argv[1]).write_bytes(bytes.fromhex(sys.argv[2]))",
             str(path), data.hex()],
            check=True, timeout=10,
        )

    def _record_snapshot_syncs(self, sync_path, callback):
        real_sync = os.fsync
        inode = sync_path.stat()

        def sync(fd):
            if os.path.samestat(os.fstat(fd), inode):
                callback()
            return real_sync(fd)

        return patch("os.fsync", side_effect=sync)

    @staticmethod
    def _fail_snapshot_sync():
        raise OSError("injected snapshot fsync failure")

    @unittest.skipUnless(os.name == "posix", "POSIX directory fsync")
    def test_case_13_save_specs_sync_failure_retains_journal(self):
        self._seed_pair()
        with self._record_snapshot_syncs(self.spec.parent, self._fail_snapshot_sync):
            self._assert_class("RECOVERY_REQUIRED", self._save)
            self.assertEqual(json.loads(self.journal.read_bytes())["state"], "RESULT_PUBLISHED")
            retained = self.journal.read_bytes()
            self._assert_class("RECOVERY_REQUIRED", self._compare)
            self.assertEqual(self.journal.read_bytes(), retained)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX recovery fsync")
    def test_case_13_live_sync_failure_blocks_cleanup(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self.spec.write_bytes(self.new_spec_bytes)
        journal = self._write_journal()
        with self._record_snapshot_syncs(self.result, self._fail_snapshot_sync):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX recovery fsync")
    def test_case_13_cleanup_rechecks_live_spec_after_sync(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self.spec.write_bytes(self.new_spec_bytes)
        journal = self._write_journal()
        foreign = self.new_spec_bytes + b" "
        with self._record_snapshot_syncs(self.spec.parent, lambda: self._external_snapshot_edit(self.spec, foreign)):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.spec.read_bytes(), foreign)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.engine.assert_called_once_with("ping", {})

    @unittest.skipUnless(os.name == "posix", "POSIX recovery fsync")
    def test_case_13_clear_requires_successful_result_sync(self):
        journal = self._blocked_publication(superseding=True, result_foreign=True)
        with self._record_snapshot_syncs(self.result, self._fail_snapshot_sync):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)

    def test_case_14_budget_refusal_then_edit_and_operator_restoration(self):
        journal = self._blocked_publication()
        replace = os.replace
        journal_writes = []

        def record_replace(src, dst):
            if Path(dst) == self.journal:
                journal_writes.append(Path(dst))
            return replace(src, dst)

        with patch("pbz.checks.spend", return_value=False), patch("os.replace", side_effect=record_replace):
            self.assertEqual(self._save()["status"], "BUDGET")
        self.assertEqual(journal_writes, [])
        self.assertEqual(self.journal.read_bytes(), journal)
        self._assert_public_block()
        foreign = self.new_result_bytes + b" "
        self.result.write_bytes(foreign)
        self.engine.reset_mock()
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(self.result.read_bytes(), foreign)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.result.write_bytes(self.new_result_bytes)
        self.staged.write_bytes(self.new_spec_bytes)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    def test_case_24_process_death_leaves_flag_for_recovery_to_clear(self):
        journal = self._blocked_publication()
        script = f"""
    import json
    journal = Path({str(self.journal)!r})
    pending = journal.parent
    def crash_if_flagged():
        if json.loads(journal.read_bytes()).get("superseding"):
            os._exit(73)
    if os.name == "nt":
        replace_flag = os.replace
        def crash_after_replace(src, dst):
            replace_flag(src, dst)
            if Path(dst) == journal:
                crash_if_flagged()
        stack.enter_context(patch("os.replace", side_effect=crash_after_replace))
    else:
        sync = os.fsync
        def crash_after_sync(fd):
            sync(fd)
            if os.path.samestat(os.fstat(fd), pending.stat()):
                crash_if_flagged()
        stack.enter_context(patch("os.fsync", side_effect=crash_after_sync))
"""
        child = self._start_snapshot_script(script, interruption="before-engine-write")
        out, err = child.communicate(timeout=10)
        self.assertEqual(child.returncode, 73, out + err)
        self._assert_annotations(journal, superseding=True)
        self._assert_public_block()
        self.assertEqual(self.journal.read_bytes(), journal)
        foreign = self.new_result_bytes + b" "
        self.result.write_bytes(foreign)
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(self.result.read_bytes(), foreign)

    def test_case_24_clearing_replace_failure_retains_annotations(self):
        journal = self._blocked_publication(superseding=True, result_foreign=True)
        replace = os.replace

        def deny_journal_replace(src, dst):
            if Path(dst) == self.journal:
                raise OSError("cannot install cleared journal")
            return replace(src, dst)

        with patch("os.replace", side_effect=deny_journal_replace):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.engine.assert_called_once_with("ping", {})

    @unittest.skipUnless(os.name == "posix", "POSIX journal directory fsync")
    def test_case_24_clearing_post_replace_sync_failure_uses_installed_bytes(self):
        cleared = self._blocked_publication()
        self._blocked_publication(superseding=True, result_foreign=True)

        def fail_cleared_sync():
            if self.journal.read_bytes() == cleared:
                self._fail_snapshot_sync()

        with self._record_snapshot_syncs(self.pending, fail_cleared_sync):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.journal.read_bytes(), cleared)
        foreign = self.new_result_bytes + b" "
        self.result.write_bytes(foreign)
        self._assert_class("RECOVERY_REQUIRED", self._save)
        # S1: each operation pings once at the capability gate; neither
        # operation reaches a snapshot dispatch.
        self.assertEqual([c.args for c in self.engine.call_args_list],
                         [("ping", {}), ("ping", {})])
        self.assertEqual(self.result.read_bytes(), foreign)

    @unittest.skipUnless(os.name == "posix", "POSIX annotation prerequisite fsync")
    def test_case_24_clearing_rechecks_result_after_sync(self):
        journal = self._blocked_publication(superseding=True, result_foreign=True)
        foreign = self.new_result_bytes + b" "
        with self._record_snapshot_syncs(self.result, lambda: self._external_snapshot_edit(self.result, foreign)):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.assertEqual(self.result.read_bytes(), foreign)
        self.engine.assert_called_once_with("ping", {})

    def test_case_32_published_original_survives_superseding_stage_replace(self):
        journal = self._blocked_publication()
        os.link(self.spec, self.staged)
        newest = self.new_result_bytes + b" "
        child = self._public_child("save", "after-stage", result=newest)
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self.assertEqual(self.result.read_bytes(), newest)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self.assertEqual(self.staged.read_bytes(), self.new_spec_bytes)
        self.assertFalse(os.path.samefile(self.spec, self.staged))
        self._assert_annotations(journal, superseding=True)

    def test_case_33_equals_before_cleanup_isolates_dotted_name(self):
        self._seed_pair()
        self._write_journal("PREPARED", name="a")
        for path in (self.result, self.spec, self.journal, self.staged, self.pending / "different.lock"):
            path.rename(path.with_name(path.name.replace("different", "a", 1)))
        other_journal = self.pending / "a.journal.journal.json"
        other_journal.write_bytes(b"{")
        other_stage = self.pending / "a.journal.spec.next"
        other_stage.write_bytes(b"blocking name")
        other_lock = self.pending / "a.journal.lock"
        other_lock.touch()
        orphan = self.pending / "a.journal.leftover"
        orphan.write_bytes(b"ignored")
        before = {path: path.read_bytes() for path in (other_journal, other_stage, other_lock, orphan)}
        self.engine.side_effect = self._dispatch({"ok": True, "class": "OK", "queries": []})
        checks.snapshot(self.ws, None, "compare", "a", self._OLD_SPEC)
        self.assertFalse((self.pending / "a.journal.json").exists())
        self.assertFalse((self.pending / "a.spec.next").exists())
        self.assertEqual((self.result.parent / "a.json").read_bytes(), self.old_result_bytes)
        self.assertEqual((self.spec.parent / "a.json").read_bytes(), self.old_spec_bytes)
        self.assertEqual({path: path.read_bytes() for path in before}, before)


    def test_case_27_prepared_marker_clears_with_before_result_and_staged_live_spec(self):
        self._seed_pair()
        self.spec.write_bytes(self.new_spec_bytes)
        journal = self._write_journal("PREPARED")
        self._write_journal("PREPARED", result_foreign=True)
        self._assert_public_block()
        self.assertEqual(self.journal.read_bytes(), journal)
        child = self._public_child("save", "inside-engine")
        self.assertEqual(child.returncode, 71, child.stdout + child.stderr)
        self._assert_public_block()
        self._save()
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX clearing prerequisite fsync")
    def test_case_27_absent_before_result_syncs_snapshots_parent(self):
        self._assert_case_27_results_directory(replaced=False)

    @unittest.skipUnless(os.name == "posix", "POSIX clearing prerequisite fsync")
    def test_case_27_replaced_results_directory_requires_parent_sync(self):
        self._assert_case_27_results_directory(replaced=True)

    def _assert_case_27_results_directory(self, *, replaced):
        self.result.parent.mkdir(parents=True)
        self.result.write_bytes(self.new_result_bytes)
        fields = {"before_result": None, "before_spec": None}
        journal = self._write_journal("PREPARED", result_foreign=True, **fields)
        if replaced:
            self.spec.parent.mkdir()
            aside = self.snaps / "results-aside"
            self.result.parent.rename(aside)
            self.result.parent.mkdir()
        else:
            self.result.unlink()
            self.result.parent.rmdir()

        def fail_if_marked():
            if self.journal.exists() and json.loads(self.journal.read_bytes()).get("result_foreign"):
                self._fail_snapshot_sync()

        if replaced:
            with self._record_snapshot_syncs(self.snaps, fail_if_marked):
                self._assert_class("RECOVERY_REQUIRED", self._save)
            self.assertEqual(self.journal.read_bytes(), journal)
            self.engine.assert_called_once_with("ping", {})
            self.assertEqual((aside / self.result.name).read_bytes(), self.new_result_bytes)

        syncs = []
        clears = []
        replace = os.replace

        def record_if_marked():
            if self.journal.exists() and json.loads(self.journal.read_bytes()).get("result_foreign"):
                syncs.append(self.snaps)

        def record_clear(src, dst):
            if Path(dst) == self.journal and self.journal.exists():
                before = json.loads(self.journal.read_bytes())
                if before.pop("result_foreign", False):
                    clears.append((list(syncs), Path(src).read_bytes(), json.dumps(before).encode()))
            return replace(src, dst)

        with (
            self._record_snapshot_syncs(self.snaps, record_if_marked),
            patch("os.replace", side_effect=record_clear),
        ):
            self._save()
        self.assertEqual(len(clears), 1, "recovery must clear the existing marker")
        syncs_before_clear, rewritten, expected = clears[0]
        self.assertIn(self.snaps, syncs_before_clear)
        self.assertEqual(rewritten, expected)
        self._assert_completed()

    def test_case_28_spec_moved_during_superseding_refusal(self):
        for refusal in ("ENGINE_UNAVAILABLE", "BUDGET"):
            with self.subTest(refusal=refusal):
                journal = self._blocked_publication("PREPARED")
                foreign = self.old_spec_bytes + b" "

                def edit_and_refuse(*args):
                    self.spec.write_bytes(foreign)
                    if refusal == "ENGINE_UNAVAILABLE":
                        raise PbzError(refusal)
                    return False

                target = "pbz.desktop.require_port" if refusal == "ENGINE_UNAVAILABLE" else "pbz.checks.spend"
                with patch(target, side_effect=edit_and_refuse):
                    error = self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertIn(refusal.lower(), str(error).lower() + str(error.__cause__).lower())
                self.assertEqual(self.journal.read_bytes(), journal)
                self._assert_public_block()
                self.engine.reset_mock()
                self._assert_class("RECOVERY_REQUIRED", self._save)
                self.engine.assert_called_once_with("ping", {})
                self.assertEqual(self.spec.read_bytes(), foreign)

    def test_case_28_journal_known_spec_edit_blocks_only_current_attempt(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        journal = self._write_journal("PREPARED")

        def edit_and_refuse(*args):
            self.spec.write_bytes(self.new_spec_bytes)
            raise PbzError("ENGINE_UNAVAILABLE")

        with patch("pbz.desktop.require_port", side_effect=edit_and_refuse):
            self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(self.spec.read_bytes(), self.new_spec_bytes)
        self.assertEqual(self.journal.read_bytes(), journal)
        self._save()
        self._assert_completed()

    def test_case_28_inherited_flag_marker_failure_preserves_supersede_permission(self):
        self._blocked_publication(superseding=True)
        self.result.write_bytes(self.new_result_bytes + b" ")
        original = self.journal.read_bytes()
        foreign = self.new_result_bytes + b"  "
        replace = os.replace
        denied = []

        def edit_and_refuse(*args):
            self.result.write_bytes(foreign)
            return False

        def deny_marker(src, dst):
            if Path(dst) == self.journal and json.loads(Path(src).read_bytes()).get("result_foreign"):
                denied.append(Path(dst))
                raise OSError("cannot install marker")
            return replace(src, dst)

        with (
            patch("pbz.checks.spend", side_effect=edit_and_refuse),
            patch("os.replace", side_effect=deny_marker),
        ):
            self._assert_class("RECOVERY_REQUIRED", self._save)
        self.assertEqual(denied, [self.journal])
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(self.journal.read_bytes(), original)
        self.assertEqual(self.result.read_bytes(), foreign)
        self._save()
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX directory fsync")
    def test_case_17_snapshots_sync_precedes_journal_unlink_after_engine_creates_results(self):
        self.spec.parent.mkdir(parents=True)
        self.spec.write_bytes(self.old_spec_bytes)
        events = []
        unlink = os.unlink
        replace = os.replace

        def engine(*args, **kwargs):
            if args[0] == "ping":
                return self._engine(*args, **kwargs)
            response = self._engine(*args, **kwargs)
            events.append("engine-published")
            return response

        def record_unlink(path, *args, **kwargs):
            if Path(path) == self.journal:
                events.append("journal-unlink")
            return unlink(path, *args, **kwargs)

        def record_spec_replace(src, dst):
            result = replace(src, dst)
            if Path(dst) == self.spec:
                events.append("spec-published")
            return result

        self.engine.side_effect = engine
        with (
            self._record_snapshot_syncs(self.snaps, lambda: events.append("snapshots-sync")),
            patch("os.unlink", side_effect=record_unlink),
            patch("os.replace", side_effect=record_spec_replace),
        ):
            self._save()
        self.assertIn("journal-unlink", events)
        self.assertLess(events.index("engine-published"), events.index("spec-published"))
        self.assertIn("snapshots-sync", events[events.index("spec-published"):events.index("journal-unlink")])
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX directory fsync")
    def test_case_17_superseding_sync_failure_preserves_governing_journal(self):
        for state in ("PREPARED", "RESULT_PUBLISHED"):
            with self.subTest(state=state):
                journal = self._blocked_publication(state)
                newest = self.new_result_bytes + b" "
                events = []
                replace = os.replace

                def engine(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    response = self._engine(*args, **kwargs)
                    self.result.write_bytes(newest)
                    events.append("engine-published")
                    return response

                def fail_after_publication():
                    if "engine-published" in events:
                        events.append("snapshots-sync")
                        self._fail_snapshot_sync()

                def record_replace(src, dst):
                    if Path(dst) == self.journal and "engine-published" in events:
                        events.append("journal-replace")
                    return replace(src, dst)

                self.engine.side_effect = engine
                with (
                    self._record_snapshot_syncs(self.snaps, fail_after_publication),
                    patch("os.replace", side_effect=record_replace),
                ):
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertEqual(events, ["engine-published", "snapshots-sync"])
                if state == "PREPARED":
                    self.assertEqual(self.journal.read_bytes(), journal)
                else:
                    self._assert_annotations(journal, superseding=True)
                self.assertEqual(self.result.read_bytes(), newest)
                self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)


    def test_case_26_all_failed_save_marks_moved_result_or_clears_self_set_flag(self):
        for state in (None, "PREPARED", "RESULT_PUBLISHED", "inherited"):
            with self.subTest(state=state):
                self.journal.unlink(missing_ok=True)
                self.staged.unlink(missing_ok=True)
                self._seed_pair()
                if state == "inherited":
                    original = self._blocked_publication(superseding=True)
                    self.result.write_bytes(self.new_result_bytes + b" ")
                elif state:
                    original = self._blocked_publication(state)
                foreign = self.new_result_bytes + b"  "

                def fail_all(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    self.result.write_bytes(foreign)
                    return self._dispatch({"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                            "queries": [{"id": "q1", "result": "FAILED"}]})(*args, **kwargs)

                self.engine.side_effect = fail_all
                self.engine.reset_mock()
                self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertEqual(self.engine.call_count, 2)
                self.assertEqual(self.engine.call_args_list[0].args, ("ping", {}))
                self.assertEqual(self.engine.call_args.args[0], "snapshot-save")
                if state == "RESULT_PUBLISHED":
                    self.assertEqual(self.journal.read_bytes(), original)
                elif state is None:
                    document = json.loads(self.journal.read_bytes())
                    self.assertEqual(document["state"], "PREPARED")
                    self.assertIs(document.get("result_foreign"), True)
                else:
                    self._assert_annotations(original, result_foreign=True)
                self.engine.reset_mock()
                self._assert_class("RECOVERY_REQUIRED", self._save)
                self.engine.assert_called_once_with("ping", {})
                self.assertEqual(self.result.read_bytes(), foreign)

    def test_case_26_clear_failure_falls_back_to_marker_or_retains_flag(self):
        if os.name != "posix":
            self.skipTest("POSIX annotation directory fsync")
        for fault in ("clear", "both", "after-marker-replace"):
            with self.subTest(fault=fault):
                original = self._blocked_publication()
                foreign = self.new_result_bytes + b" "
                replace = os.replace
                writes = []

                def fail_dispatch(*args, **kwargs):
                    if args[0] == "ping":
                        return self._engine(*args, **kwargs)
                    self.result.write_bytes(foreign)
                    return {"ok": False, "class": "ENGINE_UNAVAILABLE", "payload_state": "not_sent"}

                def annotate(src, dst):
                    if Path(dst) == self.journal:
                        document = json.loads(Path(src).read_bytes())
                        if document.get("result_foreign"):
                            writes.append("mark")
                            if fault == "both":
                                raise OSError("cannot install marker")
                        elif not document.get("superseding"):
                            writes.append("clear")
                            raise OSError("cannot clear flag")
                    return replace(src, dst)

                def fail_after_marker():
                    if self.journal.exists() and json.loads(self.journal.read_bytes()).get("result_foreign"):
                        self._fail_snapshot_sync()

                self.engine.side_effect = fail_dispatch
                from contextlib import ExitStack
                with ExitStack() as stack:
                    stack.enter_context(patch("os.replace", side_effect=annotate))
                    if fault == "after-marker-replace":
                        stack.enter_context(self._record_snapshot_syncs(self.pending, fail_after_marker))
                    error = self._assert_class("RECOVERY_REQUIRED", self._save)
                self.assertEqual(error.__cause__.code, "ENGINE_UNAVAILABLE")
                self.assertEqual(writes, ["clear", "mark"])
                self.assertEqual(self.result.read_bytes(), foreign)
                if fault == "both":
                    self._assert_annotations(original, superseding=True)
                    self.engine.side_effect = self._engine
                    self._save()
                    self._assert_completed()
                else:
                    self._assert_annotations(original, superseding=True, result_foreign=True)
                    self.engine.reset_mock()
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.engine.assert_called_once_with("ping", {})
                    self.assertEqual(self.result.read_bytes(), foreign)

    def _native_engine_patch(self, popen, responses):
        from contextlib import ExitStack
        from pbz import common, engine

        def observe(verb, payload, **kwargs):
            if verb == "ping":
                return self._engine(verb, payload, **kwargs)
            response = common.engine_call(verb, payload, **kwargs)
            responses.append(response)
            return self._dispatch(response)(verb, payload)

        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(engine, "ENGINE_EXE", sys.executable))
        stack.enter_context(patch.object(engine.subprocess, "Popen", side_effect=popen))
        stack.enter_context(patch("pbz.checks.engine_call", side_effect=observe))
        return stack

    @staticmethod
    def _reap_snapshot_engine(child):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()

    @unittest.skipUnless(os.name == "posix", "POSIX spawn and timeout")
    def test_case_26_native_spawn_failure_and_timeout_distinguish_payload_state(self):
        popen = subprocess.Popen
        for spawn_failure in (True, False):
            with self.subTest(spawn_failure=spawn_failure):
                original = self._blocked_publication()
                foreign = self.new_result_bytes + b" "
                responses = []
                children = []

                def start(*args, **kwargs):
                    self.result.write_bytes(foreign)
                    if spawn_failure:
                        return popen([str(self.pending / "nonexistent-engine")], **kwargs)
                    child = popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
                    children.append(child)
                    communicate = child.communicate
                    child.communicate = lambda input=None, timeout=None: communicate(input, timeout=0.2)
                    self.addCleanup(self._reap_snapshot_engine, child)
                    return child

                with self._native_engine_patch(start, responses):
                    error = self._assert_class("RECOVERY_REQUIRED" if spawn_failure else "TIMEOUT",
                                               self._save)
                self.assertEqual(responses[0].get("payload_state"),
                                 "not_sent" if spawn_failure else "may_have_been_sent")
                if spawn_failure:
                    self.assertEqual(error.__cause__.code, "ENGINE_UNAVAILABLE")
                    self.assertEqual(self.journal.read_bytes(), original)
                    self._assert_class("RECOVERY_REQUIRED", self._save)
                    self.engine.assert_called_once_with("ping", {})
                else:
                    self.assertEqual(len(children), 1)
                    self.assertIsNotNone(children[0].returncode, "timeout must reap the child")
                    self._assert_annotations(original, superseding=True)
                    self._assert_public_block()
                self.assertEqual(self.result.read_bytes(), foreign)

    @unittest.skipUnless(os.name == "posix", "POSIX native communicate faults")
    def test_case_26_native_communicate_exceptions(self):
        for fault in (RuntimeError, OSError, KeyboardInterrupt):
            with self.subTest(fault=fault.__name__):
                self._assert_native_communicate_exception(fault, moved=True)

    @unittest.skipUnless(os.name == "posix", "POSIX native communicate fault")
    def test_case_30_unmoved_supersede_runtime_error_leaves_flag(self):
        self._assert_native_communicate_exception(RuntimeError, moved=False)

    def _assert_native_communicate_exception(self, fault, *, moved):
        original = self._blocked_publication()
        foreign = self.new_result_bytes + b" " if moved else self.new_result_bytes
        responses = []
        children = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            child = popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
            children.append(child)
            self.addCleanup(self._reap_snapshot_engine, child)
            communicate = child.communicate

            def fail_once(*args, **kwargs):
                child.communicate = communicate
                self.result.write_bytes(foreign)
                raise fault("injected communicate failure")

            child.communicate = fail_once
            return child

        with self._native_engine_patch(start, responses):
            if fault is KeyboardInterrupt:
                with self.assertRaises(KeyboardInterrupt):
                    self._save()
            else:
                error = self._assert_class("RECOVERY_REQUIRED" if fault is RuntimeError
                                           else "ENGINE_UNAVAILABLE", self._save)
                if fault is RuntimeError:
                    self.assertEqual(error.__cause__.code, "OTHER")
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)
        if fault is RuntimeError:
            self.assertEqual(responses[0]["class"], "OTHER")
            self.assertNotIn("payload_state", responses[0])
        elif fault is OSError:
            self.assertEqual(responses[0].get("payload_state"), "may_have_been_sent")
        else:
            self.assertEqual(responses, [])
        self._assert_annotations(original, superseding=True)
        self.assertEqual(self.result.read_bytes(), foreign)
        if moved:
            self._assert_public_block()

    @unittest.skipUnless(os.name == "posix", "POSIX native cleanup faults")
    def test_case_30_timeout_retries_child_kill_before_confirming_exit(self):
        """Cover case 30 timeout retries, including case 30 unconfirmed timeout."""
        for superseding, fail_twice in ((False, True), (False, False), (True, True)):
            with self.subTest(superseding=superseding, fail_twice=fail_twice):
                self._assert_native_timeout_kill_retry(superseding, fail_twice)

    def _assert_native_timeout_kill_retry(self, superseding, fail_twice):
        self.journal.unlink(missing_ok=True)
        self.staged.unlink(missing_ok=True)
        self._seed_pair()
        if superseding:
            original = self._blocked_publication()
        original_result = self.result.read_bytes()
        release = Path(self.ws.root) / "release-engine"
        release.unlink(missing_ok=True)
        popen = subprocess.Popen
        responses = []
        children = []
        kills = []
        script = """
import sys, time
from pathlib import Path
release, result = map(Path, sys.argv[1:])
while not release.exists():
    time.sleep(0.01)
result.write_bytes(bytes.fromhex(release.read_text()))
"""

        def start(*args, **kwargs):
            child = popen([sys.executable, "-c", script, str(release), str(self.result)], **kwargs)
            children.append(child)
            kill, wait, communicate = child.kill, child.wait, child.communicate

            def cleanup():
                child.kill = kill
                child.wait = wait
                self._reap_snapshot_engine(child)

            self.addCleanup(cleanup)

            def kill_with_fault():
                kills.append(child.pid)
                if len(kills) == 1 or fail_twice:
                    raise OSError("injected child kill failure")
                return kill()

            child.kill = kill_with_fault
            # The base's subprocess.run context manager otherwise waits forever
            # when its single kill attempt raises before terminating this stub.
            child.wait = lambda timeout=None: wait(timeout=1 if timeout is None else timeout)
            child.communicate = lambda input=None, timeout=None: communicate(input, timeout=0.2)
            return child

        spent = checks._load_state(self.ws)["snapshot_queries"]
        with self._native_engine_patch(start, responses):
            error = self._assert_class("RECOVERY_REQUIRED" if fail_twice else "TIMEOUT", self._save)
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], spent + 1)
        self.assertEqual(self.result.read_bytes(), original_result)
        child, = children
        self.assertEqual(kills, [child.pid, child.pid])
        if not fail_twice:
            self.assertIsNotNone(child.returncode)
            self.assertEqual(responses[0]["payload_state"], "may_have_been_sent")
            self.assertFalse(self.journal.exists())
            self.assertFalse(self.staged.exists())
            return
        self.assertIsNone(child.poll())
        self.assertEqual(responses[0]["payload_state"], "unconfirmed")
        self.assertEqual(error.__cause__.code, "TIMEOUT")
        if superseding:
            self._assert_annotations(original, superseding=True)
        else:
            self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")
        release_tmp = release.with_suffix(".tmp")
        release_tmp.write_text((self.new_result_bytes + b" ").hex(), encoding="ascii")
        os.replace(release_tmp, release)
        self.assertEqual(child.wait(timeout=10), 0)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes + b" ")
        self._assert_public_block()


    @staticmethod
    def _inject_child_script(text, script):
        marker = "    sys.exit(cli.main(args))"
        count = text.count(marker)
        if count != 1:
            raise AssertionError(
                f"child script marker count is {count}, expected exactly 1")
        return text.replace(marker, script + "\n" + marker)

    def _start_snapshot_script(self, script, action="save", interruption=None, *, bootstrap="", **options):
        command, env = self._public_child_command(action, interruption, **options)
        command[3] = self._inject_child_script(command[3], script)
        command[3] = bootstrap + "\n" + command[3]
        child = subprocess.Popen(command, cwd=self.ws.root, env=env, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self._stop_child, child)
        return child

    def test_child_script_marker_count_is_asserted_before_spawn(self):
        marker = "    sys.exit(cli.main(args))"
        injected = self._inject_child_script("before\n" + marker + "\n", "INJECTED")
        self.assertEqual(injected.count("INJECTED"), 1)
        self.assertEqual(injected, "before\nINJECTED\n" + marker + "\n")
        for label, text, count in (("markerless", "before\n", 0),
                                   ("double-marker", marker + "\n" + marker + "\n", 2)):
            with self.subTest(label=label):
                command = [sys.executable, "-c", "pass", text]
                with patch.object(self, "_public_child_command", return_value=(command, {})), \
                        patch.object(subprocess, "Popen") as popen:
                    with self.assertRaises(AssertionError) as caught:
                        self._start_snapshot_script("INJECTED")
                self.assertIn(f"count is {count}", str(caught.exception))
                popen.assert_not_called()

    def _posix_read_only_lock_open(self):
        import errno

        real_open = os.open
        lock = self.pending / "different.lock"
        attempts = []

        def deny_write(path, flags, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)) and Path(path) == lock:
                if flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR):
                    attempts.append("write-denied")
                    raise PermissionError(errno.EACCES, "read-only workspace", path)
                attempts.append("read-open")
            return real_open(path, flags, *args, **kwargs)

        return patch("os.open", side_effect=deny_write), attempts

    def _start_writer_for_denied_reader(self, *, pending):
        if pending:
            return self._start_public_child("save", "hold-at-engine")
        return self._start_snapshot_script("""
    def hold_at_port(project):
        print("ready", file=sys.stderr, flush=True)
        if not sys.stdin.readline():
            os._exit(72)
        return 1
    stack.enter_context(patch("pbz.desktop.require_port", side_effect=hold_at_port))
""")

    @unittest.skipUnless(os.name == "posix", "POSIX lock open")
    def test_case_10_denied_reader_refuses_while_live_writer_holds_name(self):
        import builtins
        import errno
        from contextlib import ExitStack

        self._seed_pair()
        lock = self.pending / "different.lock"
        openers = ((builtins, "open"), (os, "open"))

        def deny_lock(real_open):
            def open_file(path, *args, **kwargs):
                if isinstance(path, (str, os.PathLike)) and Path(path) == lock:
                    raise PermissionError(errno.EACCES, "injected lock open denial", path)
                return real_open(path, *args, **kwargs)
            return open_file

        for pending in (False, True):
            with self.subTest(pending=pending):
                self._seed_pair()
                self.engine.reset_mock()
                child = self._start_writer_for_denied_reader(pending=pending)
                try:
                    self.assertEqual(self._child_signal(child), "ready")
                    before = _tree(self.snaps)
                    with ExitStack() as stack:
                        for owner, name in openers:
                            stack.enter_context(patch.object(owner, name, side_effect=deny_lock(getattr(owner, name))))
                        self._assert_class("RECOVERY_REQUIRED" if pending else "LOCAL_STATE_UNAVAILABLE",
                                           self._compare)
                    self.engine.assert_called_once_with("ping", {})
                    self.assertEqual(_tree(self.snaps), before)
                    self.assertEqual(self.journal.exists(), pending)
                finally:
                    out, err = child.communicate("\n", timeout=10)
                self.assertEqual(child.returncode, 0, out + err)

    @unittest.skipUnless(os.name == "posix", "POSIX read-only flock")
    def test_case_10_step_two_reader_waits_for_writer(self):
        import fcntl
        from queue import Queue
        from threading import Thread

        self._seed_pair()
        child = self._start_public_child("save", "hold-at-engine")
        self.assertEqual(self._child_signal(child), "ready")
        lock = self.pending / "different.lock"
        open_patch, attempts = self._posix_read_only_lock_open()
        progress = Queue()
        real_flock = fcntl.flock

        def observe(fd, operation):
            if lock.exists() and os.path.samestat(os.fstat(fd), lock.stat()) and operation & fcntl.LOCK_EX:
                try:
                    return real_flock(fd, operation | fcntl.LOCK_NB)
                except BlockingIOError:
                    progress.put("contended")
            return real_flock(fd, operation)

        def compare():
            try:
                self._compare()
            except Exception as error:
                progress.put(error)
            else:
                progress.put("compared")

        with open_patch, patch("fcntl.flock", side_effect=observe):
            reader = Thread(target=compare, daemon=True)
            reader.start()
            try:
                self.assertEqual(progress.get(timeout=10), "contended")
                self.assertEqual(attempts, ["write-denied", "read-open"])
                self.engine.assert_called_once_with("ping", {})
            finally:
                out, err = child.communicate("\n", timeout=10)
                reader.join(timeout=10)
        self.assertEqual(child.returncode, 0, out + err)
        self.assertFalse(reader.is_alive())
        self.assertEqual(progress.get(timeout=10), "compared")
        self.assertEqual(self.engine.call_count, 2)
        self.assertEqual(self.engine.call_args.args[0], "snapshot-compare")

    @unittest.skipUnless(os.name == "posix", "POSIX read-only flock")
    def test_case_10_read_only_recovery_write_failure_preserves_tree(self):
        import errno

        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        self._write_journal()
        open_patch, attempts = self._posix_read_only_lock_open()
        before = _tree(self.snaps)
        mkstemp = tempfile.mkstemp
        denied = []

        def deny_recovery_write(*args, **kwargs):
            if kwargs.get("dir") and Path(kwargs["dir"]) in (self.pending, self.spec.parent):
                denied.append(Path(kwargs["dir"]))
                raise OSError(errno.EROFS, "injected read-only recovery write")
            return mkstemp(*args, **kwargs)

        with open_patch, patch("tempfile.mkstemp", side_effect=deny_recovery_write):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(attempts, ["write-denied", "read-open"])
        self.assertTrue(denied)
        self.assertEqual(_tree(self.snaps), before)
        self.engine.assert_called_once_with("ping", {})

    def test_case_10_flag_clear_survives_later_spec_replace_denial(self):
        self._seed_pair()
        self.result.write_bytes(self.new_result_bytes)
        cleared = self._write_journal()
        self._write_journal(superseding=True)
        replace = os.replace
        denied = []

        def deny_spec_replace(src, dst):
            if Path(dst) == self.spec:
                denied.append(self.journal.read_bytes())
                raise PermissionError("cannot install spec")
            return replace(src, dst)

        with patch("os.replace", side_effect=deny_spec_replace):
            self._assert_class("RECOVERY_REQUIRED", self._compare)
        self.assertEqual(denied, [cleared])
        self.assertEqual(self.journal.read_bytes(), cleared)
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self._assert_public_compare("MATCH")
        self._assert_completed()

    @unittest.skipUnless(os.name == "posix", "POSIX creation-race directory fsync")
    def test_case_17_other_name_syncs_directory_chain_before_dispatch(self):
        import shutil

        for directory in (self.pending, self.snaps):
            with self.subTest(directory=directory.name):
                shutil.rmtree(self.snaps, ignore_errors=True)
                if directory == self.pending:
                    self.snaps.mkdir(parents=True)
                script = f"""
    mkdir = os.mkdir
    target = Path({str(directory)!r})
    def pause_after_mkdir(path, *args, **kwargs):
        mkdir(path, *args, **kwargs)
        if not isinstance(path, int) and Path(path) == target:
            print("created", file=sys.stderr, flush=True)
            if not sys.stdin.readline():
                os._exit(72)
    stack.enter_context(patch("os.mkdir", side_effect=pause_after_mkdir))
"""
                child = self._start_snapshot_script(script, interruption="watch-lock")
                try:
                    self.assertEqual(self._child_signal(child), "created")
                    self.assertTrue(directory.is_dir())
                    # S1: the child paused inside the identity lock (namespace
                    # creation is step 5). Release it and wait until it is
                    # inside its own dispatch, holding only the pair lock for
                    # "different", before running the parent save for "other".
                    child.stdin.write("\n")
                    child.stdin.flush()
                    self.assertEqual(self._child_signal(child), "dispatched")
                    recorded = []
                    parent = directory.parent
                    parent_synced_at_dispatch = False

                    def dispatch(verb, payload, **kwargs):
                        if verb == "ping":
                            return self._engine(verb, payload, **kwargs)
                        nonlocal parent_synced_at_dispatch
                        parent_synced_at_dispatch = parent in recorded
                        other = self.result.with_name("other.json")
                        other.parent.mkdir(exist_ok=True)
                        other.write_bytes(self.new_result_bytes)
                        return self._dispatch({
                            "ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                            "queries": [{"id": "q1", "result": "SAVED"}],
                        })(verb, payload)

                    self.engine.reset_mock()
                    self.engine.side_effect = dispatch
                    with self._record_snapshot_syncs(parent, lambda: recorded.append(parent)):
                        result = checks.snapshot(self.ws, None, "save", "other", self._NEW_SPEC)
                    self.assertEqual(self.engine.call_count, 2)
                    self.assertEqual(self.engine.call_args_list[0].args, ("ping", {}))
                    self.assertEqual(self.engine.call_args.args[1]["name"], "other")
                    self.assertTrue(parent_synced_at_dispatch, "observing an existing directory still requires syncing its parent")
                    self.assertEqual(result["queries"], [{"id": "q1", "result": "SAVED"}])
                finally:
                    self._stop_child(child)


    @unittest.skipUnless(os.name == "posix", "POSIX inherited flock")
    def test_case_11_engine_child_keeps_lock_after_holder_death(self):
        self._assert_inherited_lock_lifetime("kill")

    @unittest.skipUnless(os.name == "posix", "POSIX inherited flock")
    def test_case_11_double_interrupt_closes_holder_but_preserves_child_lock(self):
        self._assert_inherited_lock_lifetime("double-interrupt")

    def _start_lifetime_holder(self, mode, *, bootstrap=""):
        ready = Path(self.ws.root) / "engine-ready"
        done = Path(self.ws.root) / "engine-done"
        release = Path(self.ws.root) / "engine-release"
        script = """
import json, os, sys, time
from pathlib import Path
ready, done, release, result = map(Path, sys.argv[1:5])
mode = sys.argv[5]
ready.write_text(str(os.getpid()))
try:
    request = sys.stdin.buffer.read()
    if request:
        doc = json.loads(request)
        done.with_name("engine-received").touch()
        while not release.exists():
            time.sleep(0.01)
        if mode != "default-path":
            result.write_bytes(json.dumps({"queries": {"q1": {"rows": ["engine-child"]}},
                                           "project_id": doc["project_id"]}).encode())
finally:
    done.touch()
"""
        holder = f"""
    import subprocess, time
    from pbz import checks, common, engine
    mode = {mode!r}
    real_popen = subprocess.Popen
    ready = Path({str(ready)!r})
    def start(argv, **kwargs):
        forwarded = kwargs.get("creationflags", 0)
        if forwarded:
            kwargs["creationflags"] = forwarded & ~getattr(subprocess, "CREATE_SUSPENDED", 4)
        child = real_popen([sys.executable, "-c", {script!r}, {str(ready)!r}, {str(done)!r},
                            {str(release)!r}, {str(self.result)!r}, mode], **kwargs)
        deadline = time.monotonic() + 10
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        if not ready.exists():
            raise RuntimeError("engine never reached stdin")
        print("spawned", file=sys.stderr, flush=True)
        if mode == "spawn-window":
            os._exit(71)
        if mode == "double-interrupt":
            def interrupt(input=None, timeout=None):
                child.stdin.write(input)
                child.stdin.close()
                raise KeyboardInterrupt("communicate interrupted")
            def interrupt_kill():
                print("kill-interrupted", file=sys.stderr, flush=True)
                raise KeyboardInterrupt("kill interrupted")
            child.communicate = interrupt
            child.kill = interrupt_kill
        return child
    stack.enter_context(patch.object(engine, "ENGINE_EXE", sys.executable))
    stack.enter_context(patch.object(engine.subprocess, "Popen", side_effect=start))
    def dispatch(verb, payload, **kwargs):
        if verb == "ping":
            return {{"ok": True, "snapshot_layout": "project-v1"}}
        response = common.engine_call(verb, payload, **kwargs)
        if response.get("ok"):
            return {{**response, "project_id": payload["project_id"], "snapshot_layout": "project-v1"}}
        return response
    stack.enter_context(patch.object(checks, "engine_call", side_effect=dispatch))
    if mode == "default-path":
        def launch_default(project):
            engine.call("snapshot-compare", {{}})
            return 1
        stack.enter_context(patch("pbz.desktop.require_port", side_effect=launch_default))
"""
        child = self._start_snapshot_script(holder, bootstrap=bootstrap)
        self.addCleanup(release.touch)
        return child, ready, done, release

    @staticmethod
    def _wait_for_snapshot_path(path):
        import time

        deadline = time.monotonic() + 10
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        return path.exists()

    def _assert_inherited_lock_lifetime(self, mode):
        self._seed_pair()
        holder, _, done, release = self._start_lifetime_holder(mode)
        self.assertEqual(self._child_signal(holder), "spawned")
        if mode == "kill":
            # The new Popen path writes the request only after returning from spawn.
            # Observe delivery in a file before killing the holder.
            received = done.with_name("engine-received")
            self.assertTrue(self._wait_for_snapshot_path(received), "engine never received a complete request")
            holder.kill()
        else:
            self.assertEqual(self._child_signal(holder), "kill-interrupted")
        self.assertNotEqual(holder.wait(timeout=10), 0)
        contender = self._start_public_child("compare", "watch-lock")
        self.assertEqual(self._child_signal(contender), "contended")
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")
        release.touch()
        out, err = contender.communicate(timeout=10)
        self.assertEqual(json.loads(out).get("error"), "RECOVERY_REQUIRED", out + err)
        self.assertTrue(self._wait_for_snapshot_path(done))
        self.assertNotEqual(self.result.read_bytes(), self.old_result_bytes)

    @unittest.skipUnless(os.name == "posix", "POSIX timeout cleanup")
    def test_case_11_timeout_names_class_after_kill_and_wait(self):
        from pbz import engine

        children = []
        operations = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            child = popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
            children.append(child)
            kill, wait = child.kill, child.wait
            self.addCleanup(self._reap_snapshot_engine, child)

            def record_kill():
                operations.append("kill")
                return kill()

            def record_wait(*args, **kwargs):
                status = wait(*args, **kwargs)
                operations.append("wait")
                return status

            child.kill, child.wait = record_kill, record_wait
            return child

        with tempfile.TemporaryFile() as inherited, \
             patch.object(engine, "ENGINE_EXE", sys.executable), \
             patch("pbz.engine.subprocess.Popen", side_effect=start):
            response = engine.call("snapshot-save", {}, timeout=0.2, pass_fds=(inherited.fileno(),))
        self.assertEqual(response["class"], "TIMEOUT")
        self.assertEqual(response["payload_state"], "may_have_been_sent")
        self.assertEqual(operations[:2], ["kill", "wait"])
        self.assertIsNotNone(children[0].returncode)


    _WINDOWS_DRAIN = '''
import ctypes, sys
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = ctypes.c_void_p
invalid = ctypes.c_void_p(-1).value
h = k.CreateFileW(sys.argv[1], 0x80000000, 0, None, 3, 0x80, None)
if not h or h == invalid:
    raise SystemExit("lock not acquired (error %d)" % ctypes.get_last_error())
input("lock held; press Enter to release")
k.CloseHandle(ctypes.c_void_p(h))
'''

    def _windows_probe_command(self):
        return [sys.executable, "-c", self._WINDOWS_DRAIN, str(self.pending / "different.lock")]

    def _windows_probe(self):
        return subprocess.run(self._windows_probe_command(), input="\n", text=True,
                              capture_output=True, timeout=10)

    @staticmethod
    def _windows_kernel_filter(hooks):
        # Interpose before imports bind the functions, preserving their ctypes signatures.
        return """
import ctypes
from unittest.mock import patch

original_getitem = ctypes.WinDLL.__getitem__
class HookedFunction:
    def __init__(self, function, hook):
        object.__setattr__(self, "function", function)
        object.__setattr__(self, "hook", hook)
    def __getattr__(self, name):
        return getattr(self.function, name)
    def __setattr__(self, name, value):
        setattr(self.function, name, value)
    def __call__(self, *args):
        return self.hook(self.function, *args)

def bind(dll, name):
    function = original_getitem(dll, name)
    if str(dll._name).lower().removesuffix(".dll") == "kernel32" and name in hooks:
        return HookedFunction(function, hooks[name])
    return function

""" + hooks + "\npatch.object(ctypes.WinDLL, '__getitem__', bind).start()\n"

    @unittest.skipUnless(os.name == "nt", "Windows inherited exclusive-share handle")
    def test_case_11_windows_inherited_handle_outlives_killed_holder(self):
        self._assert_windows_job_lifetime(kill_on_close=False)

    @unittest.skipUnless(os.name == "nt", "Windows kill-on-close Job Object")
    def test_case_11_windows_job_kills_child_when_holder_dies(self):
        self._assert_windows_job_lifetime(kill_on_close=True)

    def _assert_windows_job_lifetime(self, *, kill_on_close):
        self._seed_pair()
        bootstrap = "" if kill_on_close else self._windows_kernel_filter(
            'hooks = {"SetInformationJobObject": lambda fn, *args: 1}'
        )
        holder, ready, done, release = self._start_lifetime_holder("kill", bootstrap=bootstrap)
        self.assertEqual(self._child_signal(holder), "spawned")
        self.assertTrue(self._wait_for_snapshot_path(done.with_name("engine-received")))
        pid = int(ready.read_text())
        self.assertIn("error 32", self._windows_probe().stderr)
        holder.kill()
        holder.wait(timeout=10)
        if kill_on_close:
            self._assert_windows_process_exited(pid)
            self._assert_public_compare("MATCH")
            self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
            self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
            self.assertFalse(self.journal.exists())
        else:
            self.assertIn("error 32", self._windows_probe().stderr)
            contender = self._start_windows_lock_reader(step_two=False)
            self.assertEqual(self._child_signal(contender), "share-retry")
            release.touch()
            out, err = contender.communicate(timeout=10)
            self.assertEqual(json.loads(out).get("error"), "RECOVERY_REQUIRED", out + err)
            self._assert_windows_process_exited(pid)
            self.assertNotEqual(self.result.read_bytes(), self.old_result_bytes)
            self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")

    def _assert_windows_process_exited(self, pid):
        import ctypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x100000, False, pid)
        if handle:
            try:
                self.assertEqual(kernel.WaitForSingleObject(ctypes.c_void_p(handle), 10000), 0)
            finally:
                kernel.CloseHandle(ctypes.c_void_p(handle))
        else:
            self.assertEqual(ctypes.get_last_error(), 87)

    @unittest.skipUnless(os.name == "nt", "Windows spawn-before-assignment boundary")
    def test_case_11_windows_spawn_window_delivers_no_payload(self):
        self._seed_pair()
        holder, ready, done, _ = self._start_lifetime_holder("spawn-window")
        self.assertEqual(self._child_signal(holder), "spawned")
        self.assertEqual(holder.wait(timeout=10), 71)
        self.assertTrue(self._wait_for_snapshot_path(done), "child must see stdin EOF")
        self._assert_windows_process_exited(int(ready.read_text()))
        self.assertFalse(done.with_name("engine-received").exists())
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertEqual(json.loads(self.journal.read_bytes())["state"], "PREPARED")
        self._assert_public_compare("MATCH")
        self.assertFalse(self.journal.exists())

    @unittest.skipUnless(os.name == "nt", "Windows default-path handle inheritability")
    def test_case_11_windows_default_path_child_does_not_keep_save_lock(self):
        self._seed_pair()
        holder, ready, done, release = self._start_lifetime_holder("default-path")
        self.assertEqual(self._child_signal(holder), "spawned")
        self.assertTrue(self._wait_for_snapshot_path(done.with_name("engine-received")))
        self.assertIn("error 32", self._windows_probe().stderr)
        holder.kill()
        holder.wait(timeout=10)
        probe = self._windows_probe()
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertFalse(done.exists(), "unrelated child must still be alive")
        release.touch()
        self._assert_windows_process_exited(int(ready.read_text()))

    def _start_windows_lock_reader(self, *, step_two=False, deny_all=False):
        hooks = f"""
import os, sys
from pathlib import Path
lock = Path({str(self.pending / "different.lock")!r})
printed = False
def create_file(fn, path, access, share, security, disposition, *rest):
    global printed
    is_lock = isinstance(path, (str, os.PathLike)) and Path(path) == lock
    if is_lock and ({deny_all!r} or ({step_two!r} and disposition == 4)):
        print("write-denied", file=sys.stderr, flush=True)
        ctypes.set_last_error(5)
        return ctypes.c_void_p(-1).value
    result = fn(path, access, share, security, disposition, *rest)
    if is_lock and not printed and ctypes.get_last_error() == 32 and result == ctypes.c_void_p(-1).value:
        printed = True
        print("share-retry", file=sys.stderr, flush=True)
    return result
hooks = {{"CreateFileW": create_file}}
"""
        return self._start_snapshot_script("", action="compare", bootstrap=self._windows_kernel_filter(hooks))

    @unittest.skipUnless(os.name == "nt", "Windows share-mode lock acquisition")
    def test_case_10_windows_preflight_and_read_only_open_retry_sharing_violation(self):
        """Cases 10 and 33 cover sharing retries in both open steps."""
        for step_two in (False, True):
            with self.subTest(step_two=step_two):
                self._assert_windows_sharing_retry(step_two=step_two)

    @unittest.skipUnless(os.name == "nt", "Windows access-denied lock opens")
    def test_case_10_windows_denied_reader_refuses_while_writer_holds_name(self):
        for pending in (False, True):
            with self.subTest(pending=pending):
                self._seed_pair()
                holder = self._start_writer_for_denied_reader(pending=pending)
                try:
                    self.assertEqual(self._child_signal(holder), "ready")
                    reader = self._start_windows_lock_reader(deny_all=True)
                    out, err = reader.communicate(timeout=10)
                    self.assertEqual(err.count("write-denied"), 2, err)
                    self.assertEqual(json.loads(out).get("error"),
                                     "RECOVERY_REQUIRED" if pending else "LOCAL_STATE_UNAVAILABLE", out + err)
                    self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
                    self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
                finally:
                    out, err = holder.communicate("\n", timeout=10)
                self.assertEqual(holder.returncode, 0, out + err)

    def _assert_windows_sharing_retry(self, *, step_two):
        self._seed_pair()
        holder = self._start_public_child("save", "hold-at-engine")
        self.assertEqual(self._child_signal(holder), "ready")
        contender = self._start_windows_lock_reader(step_two=step_two)
        if step_two:
            self.assertEqual(self._child_signal(contender), "write-denied")
        self.assertEqual(self._child_signal(contender), "share-retry")
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        out, err = holder.communicate("\n", timeout=10)
        self.assertEqual(holder.returncode, 0, out + err)
        out, err = contender.communicate(timeout=10)
        self.assertEqual(contender.returncode, 0, out + err)
        self.assertEqual(json.loads(out)["queries"][0]["result"], "MATCH")
        self._assert_completed()

    @unittest.skipUnless(os.name == "nt", "Windows literal drain probe")
    def test_case_33_windows_drain_probe_excludes_contenders(self):
        from queue import Empty, Queue
        from threading import Thread

        self._seed_pair()
        absent = self._windows_probe()
        self.assertNotEqual(absent.returncode, 0)
        self.assertNotIn("press Enter", absent.stdout)
        bootstrap = self._windows_kernel_filter('hooks = {"SetInformationJobObject": lambda fn, *args: 1}')
        holder, ready, done, release = self._start_lifetime_holder("kill", bootstrap=bootstrap)
        self.assertEqual(self._child_signal(holder), "spawned")
        self.assertTrue(self._wait_for_snapshot_path(done.with_name("engine-received")))
        holder.kill()
        holder.wait(timeout=10)
        blocked = self._windows_probe()
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("error 32", blocked.stderr)
        self.assertNotIn("press Enter", blocked.stdout)
        release.touch()
        self._assert_windows_process_exited(int(ready.read_text()))
        probe = subprocess.Popen(self._windows_probe_command(), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self._stop_child, probe)
        prompt = "lock held; press Enter to release"
        output = Queue()
        reader = Thread(target=lambda: output.put(probe.stdout.read(len(prompt))), daemon=True)
        reader.start()
        try:
            self.assertEqual(output.get(timeout=10), prompt)
        except Empty:
            probe.kill()
            reader.join(timeout=10)
            self.fail("drain probe did not report holding the lock")
        contender = self._windows_probe()
        self.assertNotEqual(contender.returncode, 0)
        self.assertIn("error 32", contender.stderr)
        out, err = probe.communicate("\n", timeout=10)
        self.assertEqual(probe.returncode, 0, out + err)
        self.assertEqual(self._windows_probe().returncode, 0)


    def _start_windows_engine_fault(self, mode, *, moved=False):
        ready = Path(self.ws.root) / "fault-child"
        eof = Path(self.ws.root) / "fault-eof"
        release = Path(self.ws.root) / "fault-release"
        clear_release = Path(self.ws.root) / "clear-release"
        child_script = """
import json, os, sys, time
from pathlib import Path
ready, eof, release, result = map(Path, sys.argv[1:])
ready.write_text(str(os.getpid()))
payload = sys.stdin.buffer.read()
if payload:
    json.loads(payload)
else:
    eof.touch()
while not release.exists():
    time.sleep(0.01)
if payload:
    result.write_text("unexpected engine write")
"""
        hooks = f"""
import sys, time
from pathlib import Path
mode = {mode!r}
toggles = []
assignments = []
def toggle(fn, handle, mask, flags):
    inheritable = bool(flags)
    toggles.append(inheritable)
    if mode == "toggle-before" and inheritable:
        Path({str(self.result)!r}).write_bytes({self.new_result_bytes + b" "!r})
        ctypes.set_last_error(5)
        return 0
    if not inheritable and mode.startswith("toggle-clear"):
        clear_count = toggles.count(False)
        if clear_count == 1:
            print("clear-paused", file=sys.stderr, flush=True)
            release = Path({str(clear_release)!r})
            deadline = time.monotonic() + 10
            while not release.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            if not release.exists():
                raise RuntimeError("test did not release inherit-flag clear")
        if clear_count == 1 or mode == "toggle-clear-twice":
            ctypes.set_last_error(5)
            return 0
    return fn(handle, mask, flags)
def assign(fn, *args):
    assignments.append("attempt")
    if mode.startswith("assignment"):
        if {moved!r}:
            Path({str(self.result)!r}).write_bytes({self.new_result_bytes + b" "!r})
        ctypes.set_last_error(5)
        return 0
    return fn(*args)
hooks = {{"SetHandleInformation": toggle, "AssignProcessToJobObject": assign}}
"""
        script = f"""
    import json, subprocess
    from pbz import checks, common, engine
    from pbz.common import PbzError, find_workspace
    request_workspace = find_workspace()
    real_popen = subprocess.Popen
    children, kills, communicated, responses = [], [], [], []
    def start(argv, **kwargs):
        forwarded = kwargs.get("creationflags", 0)
        if forwarded:
            kwargs["creationflags"] = forwarded & ~getattr(subprocess, "CREATE_SUSPENDED", 4)
        child = real_popen([sys.executable, "-c", {child_script!r}, {str(ready)!r},
                            {str(eof)!r}, {str(release)!r}, {str(self.result)!r}], **kwargs)
        children.append(child)
        kill, communicate = child.kill, child.communicate
        def kill_child():
            kills.append(child.pid)
            if mode.endswith("unconfirmed"):
                raise OSError("injected termination fault")
            return kill()
        def send(input=None, timeout=None):
            communicated.append(True)
            return communicate(input, timeout=0.2)
        child.kill = child.terminate = kill_child
        child.communicate = send
        return child
    def observe(verb, payload, **kwargs):
        if verb == "ping":
            return {{"ok": True, "snapshot_layout": "project-v1"}}
        response = common.engine_call(verb, payload, **kwargs)
        responses.append(response)
        if response.get("ok"):
            return {{**response, "project_id": payload["project_id"], "snapshot_layout": "project-v1"}}
        return response
    stack.enter_context(patch.object(engine, "ENGINE_EXE", sys.executable))
    stack.enter_context(patch.object(engine.subprocess, "Popen", side_effect=start))
    stack.enter_context(patch.object(checks, "engine_call", side_effect=observe))
    try:
        checks.snapshot(request_workspace, None, "save", "different", Suite._NEW_SPEC)
    except PbzError as error:
        outcome = [error.code, getattr(error.__cause__, "code", None)]
    else:
        outcome = ["OK", None]
    print(json.dumps({{"outcome": outcome, "responses": responses, "toggles": toggles,
                      "assignments": assignments, "kills": kills, "sent": communicated,
                      "children": [c.pid for c in children],
                      "returncodes": [c.returncode for c in children]}}), file=sys.stderr, flush=True)
    sys.stdin.readline()
    sys.exit(0)
"""
        child = self._start_snapshot_script(script, bootstrap=self._windows_kernel_filter(hooks))
        self.addCleanup(release.touch)
        self.addCleanup(clear_release.touch)
        return child, eof, release

    @unittest.skipUnless(os.name == "nt", "Windows native job assignment failure")
    def test_case_05_windows_assignment_failure_preserves_pair_and_cleans_journal(self):
        self._seed_pair()
        holder, _, _ = self._start_windows_engine_fault("assignment-confirmed")
        report = json.loads(self._child_signal(holder))
        self.assertEqual(report["outcome"][0], "ENGINE_UNAVAILABLE")
        self.assertEqual(report["responses"][0]["payload_state"], "not_sent")
        self.assertEqual(report["sent"], [])
        self.assertEqual(len(report["assignments"]), 1)
        self.assertIsNotNone(report["returncodes"][0])
        self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)
        self.assertEqual(self.result.read_bytes(), self.old_result_bytes)
        self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.staged.exists())

    @unittest.skipUnless(os.name == "nt", "Windows not-sent job assignment failure")
    def test_case_26_windows_assignment_failure_clears_flag_for_moved_result(self):
        original = self._blocked_publication()
        holder, _, _ = self._start_windows_engine_fault("assignment-confirmed", moved=True)
        report = json.loads(self._child_signal(holder))
        self.assertEqual(report["outcome"], ["RECOVERY_REQUIRED", "ENGINE_UNAVAILABLE"])
        self.assertEqual(report["responses"][0]["payload_state"], "not_sent")
        self.assertEqual(report["sent"], [])
        self.assertIsNotNone(report["returncodes"][0])
        self.assertEqual(self.journal.read_bytes(), original)
        holder.communicate("\n", timeout=10)
        self._assert_class("RECOVERY_REQUIRED", self._save)
        self.engine.assert_called_once_with("ping", {})
        self.assertEqual(self.result.read_bytes(), self.new_result_bytes + b" ")

    @unittest.skipUnless(os.name == "nt", "Windows SetHandleInformation faults")
    def test_case_26_windows_inherit_toggle_failures(self):
        for mode in ("toggle-before", "toggle-clear-once", "toggle-clear-twice"):
            with self.subTest(mode=mode):
                self._assert_windows_toggle_failure(mode)

    def _assert_windows_toggle_failure(self, mode):
        for name in ("fault-child", "fault-eof", "fault-release", "clear-release"):
            (Path(self.ws.root) / name).unlink(missing_ok=True)
        original = self._blocked_publication()
        holder, _, _ = self._start_windows_engine_fault(mode)
        clear_release = Path(self.ws.root) / "clear-release"
        try:
            if mode != "toggle-before":
                self.assertEqual(self._child_signal(holder), "clear-paused")
                reader = self._start_windows_lock_reader()
                self.assertEqual(self._child_signal(reader), "share-retry")
                clear_release.touch()
            report = json.loads(self._child_signal(holder))
            self.assertEqual(report["responses"][0]["class"], "OTHER")
            self.assertEqual(report["responses"][0]["payload_state"], "not_sent")
            self.assertEqual(report["sent"], [])
            self.assertEqual(report["assignments"], [])
            self.assertEqual(self.journal.read_bytes(), original)
            if mode == "toggle-before":
                self.assertEqual(report["outcome"], ["RECOVERY_REQUIRED", "OTHER"])
                self.assertEqual(report["children"], [])
                self.assertEqual(self.result.read_bytes(), self.new_result_bytes + b" ")
            else:
                self.assertEqual(report["outcome"][0], "OTHER")
                # S1: the save inherits two handles (pair lock and project
                # guard), so each inheritability pass toggles both. The
                # clear-once fault fails the first clear and clear-twice
                # fails every clear. Both the initial restore and its retry
                # attempt both handles in either mode.
                expected_toggles = [True, True, False, False, False, False]
                self.assertEqual(report["toggles"], expected_toggles)
                self.assertEqual(len(report["children"]), 1)
                self.assertIsNotNone(report["returncodes"][0])
                self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
                out, err = reader.communicate(timeout=10)
                self.assertEqual(json.loads(out).get("error"), "RECOVERY_REQUIRED", out + err)
        finally:
            clear_release.touch()
            holder.communicate("\n", timeout=10)
        if mode == "toggle-before":
            self._assert_class("RECOVERY_REQUIRED", self._save)
            self.engine.assert_called_once_with("ping", {})
            self.assertEqual(self.result.read_bytes(), self.new_result_bytes + b" ")
        else:
            self.assertEqual(self._windows_probe().returncode, 0)

    @unittest.skipUnless(os.name == "nt", "Windows cleanup after successful job assignment")
    def test_case_30_windows_unconfirmed_assigned_child_dies_on_job_close(self):
        self._assert_windows_assignment_cleanup(assigned=True)

    @unittest.skipUnless(os.name == "nt", "Windows cleanup before successful job assignment")
    def test_case_30_windows_unconfirmed_unassigned_child_gets_eof_while_holder_lives(self):
        self._assert_windows_assignment_cleanup(assigned=False)

    def _assert_windows_assignment_cleanup(self, *, assigned):
        original = self._blocked_publication()
        holder, eof, release = self._start_windows_engine_fault(
            "assigned-unconfirmed" if assigned else "assignment-unconfirmed"
        )
        try:
            report = json.loads(self._child_signal(holder))
            self.assertEqual(report["outcome"], ["RECOVERY_REQUIRED",
                                                "TIMEOUT" if assigned else "ENGINE_UNAVAILABLE"])
            self.assertEqual(report["responses"][0]["payload_state"], "unconfirmed")
            self.assertEqual(len(report["kills"]), 2)
            self.assertEqual(report["sent"], [True] if assigned else [])
            self._assert_annotations(original, superseding=True)
            retained = self.journal.read_bytes()
            self.assertEqual(checks._load_state(self.ws)["snapshot_queries"], 1)
            pid, = report["children"]
            if assigned:
                self._assert_windows_process_exited(pid)
            else:
                self.assertTrue(self._wait_for_snapshot_path(eof), "unassigned child must see explicit stdin EOF")
                self.assertIn("error 32", self._windows_probe().stderr)
                reader = self._start_windows_lock_reader()
                self.assertEqual(self._child_signal(reader), "share-retry")
                self.assertEqual(self.journal.read_bytes(), retained)
                release.touch()
                self._assert_windows_process_exited(pid)
                self.assertIsNone(holder.poll(), "parent must remain alive holding the Popen object")
                out, err = reader.communicate(timeout=10)
                self.assertEqual(json.loads(out).get("error"), "RECOVERY_REQUIRED", out + err)
            self.assertEqual(self.journal.read_bytes(), retained if assigned else original)
            self.assertEqual(self.result.read_bytes(), self.new_result_bytes)
            self.assertEqual(self.spec.read_bytes(), self.old_spec_bytes)
            self.assertEqual(self._windows_probe().returncode, 0)
        finally:
            release.touch()
            holder.communicate("\n", timeout=10)



def _named_project(root, name):
    model = os.path.join(root, f"{name}.SemanticModel", "definition")
    os.makedirs(os.path.join(model, "tables"))
    open(os.path.join(root, f"{name}.pbip"), "w", encoding="utf-8").close()
    with open(os.path.join(root, f"{name}.SemanticModel", "definition.pbism"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    with open(os.path.join(model, "database.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("database\n\tcompatibilityLevel: 1600\n")
    with open(os.path.join(model, "model.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("model Model\n\tculture: en-US\n\nref table T\n")
    with open(os.path.join(model, "tables", "T.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("table T\n\tmeasure M = 1\n")
    report = os.path.join(root, f"{name}.Report", "definition")
    os.makedirs(report)
    with open(os.path.join(report, "definition.pbir"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    with open(os.path.join(report, "report.json"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")


class SnapshotProjectIdentityTests(unittest.TestCase):
    """S1 acceptance: snapshot baselines are bound to the selected project, not the name."""

    SPEC_A = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
    SPEC_B = {"queries": [{"id": "q1", "dax": "EVALUATE {2}"}]}
    PORTS = {"Alpha": 41001, "Beta": 41002}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _named_project(self.ws.root, "Alpha")
        _named_project(self.ws.root, "Beta")
        self.alpha = self.ws.project("Alpha")
        self.beta = self.ws.project("Beta")
        self.calls = []
        self.enterContext(patch(
            "pbz.desktop.require_port",
            side_effect=lambda project: self.PORTS[project.name]))
        self.enterContext(patch("pbz.checks.engine_call", side_effect=self._engine))

    @staticmethod
    def _fingerprint(dax):
        return hashlib.sha256(dax.encode("utf-8")).hexdigest()[:12]

    def _engine(self, verb, payload, timeout=1800, **kwargs):
        # A faithful double of the S1 engine: one namespaced store per project_id.
        self.calls.append((verb, dict(payload)))
        if verb == "ping":
            return {"ok": True, "snapshot_layout": "project-v1"}
        snaps = (Path(payload["private_dir"]) / "snapshots" / "projects"
                 / payload["project_id"])
        if verb == "snapshot-save":
            dax = payload["queries"][0]["dax"]
            doc = {"version": 1, "name": payload["name"],
                   "project_id": payload["project_id"],
                   "refreshed": "2026-01-01T00:00:00",
                   "queries": {"q1": {"rows": [self._fingerprint(dax)]}}}
            result = snaps / "results" / (payload["name"] + ".json")
            result.parent.mkdir(parents=True, exist_ok=True)
            result.write_bytes(json.dumps(doc).encode("utf-8"))
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAVED"}]}
        if verb == "snapshot-compare":
            result = snaps / "results" / (payload["name"] + ".json")
            doc = json.loads(result.read_text(encoding="utf-8"))
            saved = doc["queries"]["q1"]["rows"][0]
            want = self._fingerprint(payload["queries"][0]["dax"])
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAME" if saved == want else "DIFF"}]}
        raise AssertionError(f"unexpected verb {verb}")

    def _compare_calls(self):
        return [p for verb, p in self.calls if verb == "snapshot-compare"]

    def test_compare_in_second_project_does_not_consume_first_projects_baseline(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC_A)
        with self.assertRaises(PbzError) as ctx:
            checks.snapshot(self.ws, self.beta, "compare", "monthly", None)
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(self._compare_calls(), [])

    def test_same_name_pairs_are_isolated_per_project(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC_A)
        checks.snapshot(self.ws, self.beta, "save", "monthly", self.SPEC_B)

        res_a = checks.snapshot(self.ws, self.alpha, "compare", "monthly", None)
        res_b = checks.snapshot(self.ws, self.beta, "compare", "monthly", None)
        self.assertEqual(res_a["queries"][0]["result"], "SAME")
        self.assertEqual(res_b["queries"][0]["result"], "SAME")

        calls = self._compare_calls()
        self.assertEqual(len(calls), 2)
        by_port = {c["port"]: c for c in calls}
        self.assertEqual(by_port[self.PORTS["Alpha"]]["queries"][0]["dax"], "EVALUATE {1}")
        self.assertEqual(by_port[self.PORTS["Beta"]]["queries"][0]["dax"], "EVALUATE {2}")

        registry = json.loads(
            (Path(self.ws.root) / ".pbz" / "project-identity.json").read_text(encoding="utf-8"))
        ids = {}
        for project in (self.alpha, self.beta):
            anchor = json.loads(
                (Path(project.model_dir) / "pbz-project-id.json").read_text(encoding="utf-8"))
            ids[project.name] = anchor["id"]
            self.assertIn(anchor["id"], registry)
            pair = (Path(self.ws.private) / "snapshots" / "projects" / anchor["id"]
                    / "results" / "monthly.json")
            self.assertTrue(pair.is_file(), f"no namespaced pair for {project.name}")
        self.assertNotEqual(ids["Alpha"], ids["Beta"])
        bytes_a = (Path(self.ws.private) / "snapshots" / "projects" / ids["Alpha"]
                   / "results" / "monthly.json").read_bytes()
        bytes_b = (Path(self.ws.private) / "snapshots" / "projects" / ids["Beta"]
                   / "results" / "monthly.json").read_bytes()
        self.assertNotEqual(bytes_a, bytes_b)

    def test_anchor_survives_mirror_round_trip_and_tmdl_parse(self):
        from pbz import mirror
        anchor = Path(self.alpha.model_dir) / "pbz-project-id.json"
        anchor_bytes = b'{"id": "3f6d2f52-1c8b-4f3a-9c2d-7a1b5e0d84f6", "version": 1}\n'
        anchor.write_bytes(anchor_bytes)
        with patch("pbz.desktop.processes", return_value=[]):
            mirror.pull(self.ws, self.alpha)
            self.assertEqual(anchor.read_bytes(), anchor_bytes)
            table = next(Path(self.ws.mirror).rglob("T.tmdl"))
            table.write_text(
                table.read_text(encoding="utf-8").replace("measure M = 1", "measure M = 2"),
                encoding="utf-8")
            try:
                mirror.push(self.ws, self.alpha)
            except PbzError:
                # The engine-backed staged validation cannot run in every
                # environment; the witness is that neither a completed push
                # nor a refused one ever touches the anchor.
                pass
            self.assertEqual(anchor.read_bytes(), anchor_bytes)
        self.assertIsNotNone(mirror.real_model(self.alpha))


class SnapshotIdentityStateTests(unittest.TestCase):
    """S1 C5: identity state table witnesses (repair commands, registry
    loss, duplicates, rename refresh, malformed anchors)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _named_project(self.ws.root, "Alpha")
        _named_project(self.ws.root, "Beta")
        self.alpha = self.ws.project("Alpha")
        self.beta = self.ws.project("Beta")

    def _mint(self, project):
        return identity.resolve(self.ws, project, apply=True).project_id

    def test_registry_loss_refuses_then_rebind_restores(self):
        pid = self._mint(self.alpha)
        os.remove(identity.registry_path(self.ws))
        with self.assertRaises(PbzError) as raised:
            identity.resolve(self.ws, self.alpha, apply=False)
        self.assertEqual(raised.exception.code, "REGISTRY_MISSING")
        report = identity.rebind_registry(self.ws, confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        registry = identity.load_registry(self.ws)
        self.assertEqual(registry[pid]["name"], "Alpha")
        self.assertEqual(registry[pid]["status"], "bound")
        self.assertEqual(identity.resolve(self.ws, self.alpha, apply=False).project_id, pid)

    def test_anchor_loss_and_bind_restores_the_same_identity(self):
        pid = self._mint(self.alpha)
        os.remove(identity.anchor_path(self.alpha))
        report = identity.bind_project(self.ws, self.alpha, pid, confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        self.assertEqual(identity.read_anchor(self.ws, self.alpha), pid)
        self.assertEqual(identity.resolve(self.ws, self.alpha, apply=False).project_id, pid)

    def test_same_name_replacement_refused_then_mint_fresh(self):
        pid = self._mint(self.alpha)
        # The project is replaced under the same name: anchor gone, the old
        # record orphaned, a genuinely new project directory in place.
        os.remove(identity.anchor_path(self.alpha))
        registry = identity.load_registry(self.ws)
        registry[pid]["status"] = "orphan"
        identity.write_registry(self.ws, registry)
        with self.assertRaises(PbzError) as raised:
            identity.resolve(self.ws, self.alpha, apply=True)
        self.assertEqual(raised.exception.code, "PROJECT_IDENTITY_UNBOUND")
        report = identity.mint_fresh(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        self.assertNotEqual(report["identity"], pid)
        registry = identity.load_registry(self.ws)
        self.assertEqual(registry[pid]["status"], "orphan")
        self.assertEqual(registry[report["identity"]]["status"], "bound")
        self.assertEqual(identity.resolve(self.ws, self.alpha, apply=False).project_id, report["identity"])

    def test_malformed_anchor_is_refused_and_never_minted_over(self):
        path = identity.anchor_path(self.alpha)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(b"not json at all")
        before = open(path, "rb").read()
        with self.assertRaises(PbzError) as raised:
            identity.resolve(self.ws, self.alpha, apply=True)
        self.assertEqual(raised.exception.code, "CORRUPT_STATE")
        self.assertEqual(open(path, "rb").read(), before)
        self.assertFalse(os.path.exists(identity.registry_path(self.ws)))

    def test_duplicate_anchor_keeper_selection(self):
        pid = self._mint(self.alpha)
        identity.write_anchor(self.ws, self.beta, pid)
        # Beta is not the recorded holder: it reidentifies freely.
        report = identity.reidentify(self.ws, self.beta, confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        self.assertNotEqual(report["identity"], pid)
        registry = identity.load_registry(self.ws)
        self.assertEqual(registry[pid]["name"], "Alpha")

    def test_duplicate_anchor_recorded_holder_needs_keeper(self):
        pid = self._mint(self.alpha)
        identity.write_anchor(self.ws, self.beta, pid)
        # Alpha is the holder the record names: a keeper is required, and
        # the same write repoints the record to the keeper.
        with self.assertRaises(PbzError) as raised:
            identity.reidentify(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertEqual(raised.exception.code, "BAD_REQUEST")
        report = identity.reidentify(self.ws, self.alpha, keeper="Beta", confirm_fn=lambda plan: True)
        self.assertTrue(report["ok"])
        registry = identity.load_registry(self.ws)
        self.assertEqual(registry[pid]["name"], "Beta")
        self.assertEqual(registry[report["identity"]]["name"], "Alpha")

    def test_rename_refresh_reports_and_marks_displaced_orphan(self):
        alpha_id = self._mint(self.alpha)
        beta_id = self._mint(self.beta)
        # Alpha's project files disappear entirely: its record stays
        # bound under the name Alpha, anchored nowhere.
        shutil.rmtree(os.path.join(self.ws.root, "Alpha.SemanticModel"))
        os.remove(os.path.join(self.ws.root, "Alpha.pbip"))
        shutil.rmtree(os.path.join(self.ws.root, "Alpha.Report"))
        # Beta is renamed to Alpha on disk: directory, pbip and report
        # move, and Beta's anchor now answers to the name Alpha.
        for old, new in (("Beta.pbip", "Alpha.pbip"),
                         ("Beta.SemanticModel", "Alpha.SemanticModel"),
                         ("Beta.Report", "Alpha.Report")):
            os.rename(os.path.join(self.ws.root, old), os.path.join(self.ws.root, new))
        renamed = self.ws.project("Alpha")
        resolution = identity.resolve(self.ws, renamed, apply=True)
        # One resolution, one registry write: the rename is refreshed
        # and reported, and the displaced anchorless record is marked
        # orphan in the same write.
        self.assertEqual(resolution.project_id, beta_id)
        self.assertEqual(resolution.action, "refresh")
        self.assertEqual(resolution.renamed_from, "Beta")
        self.assertEqual(resolution.orphan_marked, (alpha_id, "Alpha"))
        registry = identity.load_registry(self.ws)
        self.assertEqual(registry[beta_id]["name"], "Alpha")
        self.assertEqual(registry[beta_id]["status"], "bound")
        self.assertIn("Beta", registry[beta_id]["previous_names"])
        self.assertEqual(registry[alpha_id]["status"], "orphan")

    def test_concurrent_first_use_under_different_private_roots(self):
        import threading
        from pbz.common import Workspace
        other_private = os.path.join(self.ws.root, "other-private")
        os.makedirs(other_private, exist_ok=True)
        ws_b = Workspace(self.ws.root)
        ws_b.private = other_private
        errors = []

        def mint(ws, project):
            try:
                identity.resolve(ws, project, apply=True)
            except Exception as error:  # noqa: BLE001 - collected and asserted below
                errors.append(error)

        # Force the lost-update interleaving at the contested boundary:
        # each worker's first registry load captures its value BEFORE
        # waiting at a barrier, so without the identity lock both
        # workers necessarily proceed from the same empty registry and
        # one record is lost. With the lock, the second worker's first
        # load happens only after the first worker finished, so it
        # captures the first record and adds its own.
        barrier = threading.Barrier(2)
        seen = set()
        seen_lock = threading.Lock()
        real_load = identity.load_registry

        def gated_load(ws):
            ident = threading.get_ident()
            with seen_lock:
                first = ident not in seen
                seen.add(ident)
            if not first:
                return real_load(ws)
            captured = real_load(ws)
            try:
                barrier.wait(timeout=5)
            except threading.BrokenBarrierError:
                pass
            return captured

        threads = [threading.Thread(target=mint, args=(self.ws, self.alpha)),
                   threading.Thread(target=mint, args=(ws_b, ws_b.project("Beta")))]
        with patch.object(identity, "load_registry", gated_load):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads),
                         "a first-use worker did not terminate")
        self.assertEqual(errors, [])
        registry = identity.load_registry(self.ws)
        self.assertEqual(len(registry), 2)
        self.assertEqual({record["name"] for record in registry.values()}, {"Alpha", "Beta"})
        self.assertTrue(all(record["status"] == "bound" for record in registry.values()))


class SnapshotSkewTransplantTests(unittest.TestCase):
    """S1 C5: mixed-version skew refusals, journal transplant refusals,
    and the project guard excluding a first-use save during a repair."""

    SPEC = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
    PORTS = {"Alpha": 41001, "Beta": 41002}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _named_project(self.ws.root, "Alpha")
        _named_project(self.ws.root, "Beta")
        self.alpha = self.ws.project("Alpha")
        self.beta = self.ws.project("Beta")
        self.alpha_id = identity.resolve(self.ws, self.alpha, apply=True).project_id
        self.beta_id = identity.resolve(self.ws, self.beta, apply=True).project_id
        self.mode = "good"
        self.ping_override = None
        self.enterContext(patch(
            "pbz.desktop.require_port",
            side_effect=lambda project: self.PORTS[project.name]))
        self.enterContext(patch("pbz.checks.engine_call", side_effect=self._engine))
        self.enterContext(patch("pbz.checks.spend", return_value=True))

    def _namespace(self, project_id):
        return Path(self.ws.private) / "snapshots" / "projects" / project_id

    def _engine(self, verb, payload, timeout=1800, **kwargs):
        if verb == "ping":
            if self.ping_override is not None:
                return dict(self.ping_override)
            if self.mode == "ping-wrong-layout":
                return {"ok": True, "snapshot_layout": "flat-v0"}
            return {"ok": True, "snapshot_layout": "project-v1"}
        snaps = Path(payload["private_dir"]) / "snapshots" / "projects" / payload["project_id"]
        if verb == "snapshot-save":
            doc = {"version": 1, "name": payload["name"], "project_id": payload["project_id"],
                   "refreshed": "2026-01-01T00:00:00",
                   "queries": {"q1": {"rows": ["x"]}}}
            result = snaps / "results" / (payload["name"] + ".json")
            result.parent.mkdir(parents=True, exist_ok=True)
            result.write_bytes(json.dumps(doc).encode("utf-8"))
            echo = str(uuid.uuid4()) if self.mode == "save-wrong-echo" else payload["project_id"]
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": echo, "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAVED"}]}
        if verb == "snapshot-compare":
            echo = str(uuid.uuid4()) if self.mode == "compare-wrong-echo" else payload["project_id"]
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": echo, "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAME"}]}
        raise AssertionError(f"unexpected verb {verb}")

    def _pair(self, project_id, name):
        return checks._SnapshotPair(self.ws, name, project_id=project_id)

    def _prepared_journal(self, pair, spec_bytes):
        before = pair.hashes()
        pair.stage(spec_bytes)
        pair.write_journal({
            "state": "PREPARED", "before_result": before[0], "before_spec": before[1],
            "before_coherent": True,
            "staged_spec": hashlib.sha256(spec_bytes).hexdigest(), "new_result": None,
        })

    def test_ping_with_wrong_layout_is_engine_version(self):
        self.mode = "ping-wrong-layout"
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertEqual(raised.exception.code, "ENGINE_VERSION")
        self.assertFalse((self._namespace(self.alpha_id) / "results" / "monthly.json").exists())

    ENGINE_VERSION_DETAIL = (
        "the pbz engine does not support project-scoped snapshots; "
        "project-scoped snapshots require snapshot layout project-v1 "
        "(bundled engine contract version 1); the engine reported snapshot "
        "layout {layout} and contract version {version}; upgrade the engine")

    def _result_file(self):
        return self._namespace(self.alpha_id) / "results" / "monthly.json"

    def _assert_engine_version_detail(self, ping, layout, version, action="save"):
        self.ping_override = ping
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, action, "monthly", self.SPEC)
        self.assertEqual(raised.exception.code, "ENGINE_VERSION")
        self.assertEqual(
            raised.exception.detail,
            self.ENGINE_VERSION_DETAIL.format(layout=layout, version=version))
        self.assertFalse(self._result_file().exists())
        return raised.exception.detail

    def test_engine_version_detail_wrong_layout_with_version(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "1", "snapshot_layout": "flat-v0"},
            "unrecognized", "1")

    def test_engine_version_detail_existing_fixture_shape(self):
        self._assert_engine_version_detail(
            {"ok": True, "snapshot_layout": "flat-v0"},
            "unrecognized", "missing")

    def test_engine_version_detail_missing_layout(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "1"}, "missing", "1")

    def test_engine_version_detail_both_absent(self):
        self._assert_engine_version_detail({"ok": True}, "missing", "missing")

    def test_engine_version_detail_both_none(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": None, "snapshot_layout": None},
            "missing", "missing")

    def test_engine_version_detail_shape_valid_canaries(self):
        detail = self._assert_engine_version_detail(
            {"ok": True, "version": "CANARY-N09", "snapshot_layout": "CANARY-N09"},
            "unrecognized", "unrecognized")
        self.assertNotIn("CANARY-N09", detail)

    def test_engine_version_detail_unsafe_values(self):
        detail = self._assert_engine_version_detail(
            {"ok": True, "version": {"canary": "CANARY-N09"},
             "snapshot_layout": "flat v0 CANARY-N09"},
            "unrecognized", "unrecognized")
        self.assertNotIn("CANARY-N09", detail)

    def test_engine_version_detail_empty_strings(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "", "snapshot_layout": ""},
            "unrecognized", "unrecognized")

    def test_engine_version_detail_overlong_values(self):
        detail = self._assert_engine_version_detail(
            {"ok": True, "version": "v" * 64, "snapshot_layout": "l" * 64},
            "unrecognized", "unrecognized")
        self.assertNotIn("v" * 64, detail)
        self.assertNotIn("l" * 64, detail)

    def test_engine_version_detail_trailing_newline(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "1\n", "snapshot_layout": "flat-v0\n"},
            "unrecognized", "unrecognized")

    def test_engine_version_detail_non_string_layout(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "1", "snapshot_layout": ["flat-v0"]},
            "unrecognized", "1")

    def test_engine_version_detail_int_version(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": 1, "snapshot_layout": "flat-v0"},
            "unrecognized", "unrecognized")

    def test_engine_version_detail_bool_version(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": True, "snapshot_layout": "flat-v0"},
            "unrecognized", "unrecognized")

    def test_engine_version_detail_compare_action(self):
        self._assert_engine_version_detail(
            {"ok": True, "version": "1", "snapshot_layout": "flat-v0"},
            "unrecognized", "1", action="compare")

    def test_failed_ping_is_engine_unavailable_not_engine_version(self):
        self.ping_override = {"ok": False}
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertEqual(raised.exception.code, "ENGINE_UNAVAILABLE")
        self.assertFalse(self._result_file().exists())

    def test_supported_ping_version_1_save_publishes(self):
        self.ping_override = {"ok": True, "version": "1", "snapshot_layout": "project-v1"}
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertTrue(self._result_file().exists())

    def test_supported_ping_version_2_save_publishes(self):
        self.ping_override = {"ok": True, "version": "2", "snapshot_layout": "project-v1"}
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertTrue(self._result_file().exists())

    def test_supported_ping_no_version_save_publishes(self):
        self.ping_override = {"ok": True, "snapshot_layout": "project-v1"}
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertTrue(self._result_file().exists())

    def test_save_with_wrong_project_echo_over_existing_pair_is_engine_unavailable(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.mode = "save-wrong-echo"
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertEqual(raised.exception.code, "ENGINE_UNAVAILABLE")
        self.assertIn("does not match", raised.exception.detail)

    def test_save_with_wrong_project_echo_on_first_save_needs_recovery(self):
        # The engine already published a result, so the refusal cannot
        # un-publish it: finish_refusal leaves the pair to recovery.
        self.mode = "save-wrong-echo"
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.assertEqual(raised.exception.code, "RECOVERY_REQUIRED")
        journal = self._namespace(self.alpha_id) / "pending" / "monthly.journal.json"
        self.assertTrue(journal.is_file())
        self.assertEqual(json.loads(journal.read_text(encoding="utf-8"))["state"], "PREPARED")

    def test_compare_with_wrong_project_echo_is_engine_unavailable(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        self.mode = "compare-wrong-echo"
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "compare", "monthly", None)
        self.assertEqual(raised.exception.code, "ENGINE_UNAVAILABLE")
        self.assertIn("does not match", raised.exception.detail)

    def test_v1_journal_transplant_refused_without_mutation(self):
        checks.snapshot(self.ws, self.beta, "save", "monthly", self.SPEC)
        pair = self._pair(self.beta_id, "monthly")
        spec_bytes = Path(pair.spec).read_bytes()
        pair.stage(spec_bytes)
        before_hashes = pair.hashes()
        v1 = {"version": 1, "state": "PREPARED", "before_result": before_hashes[0],
              "before_spec": before_hashes[1], "before_coherent": True,
              "staged_spec": hashlib.sha256(spec_bytes).hexdigest(), "new_result": None}
        Path(pair.journal).write_text(json.dumps(v1), encoding="utf-8")
        before = _tree(self._namespace(self.beta_id))
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.beta, "compare", "monthly", None)
        self.assertEqual(raised.exception.code, "CORRUPT_STATE")
        self.assertEqual(_tree(self._namespace(self.beta_id)), before)

    def test_v2_journal_transplant_from_other_project_refused(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        checks.snapshot(self.ws, self.beta, "save", "monthly", self.SPEC)
        alpha_pair = self._pair(self.alpha_id, "monthly")
        self._prepared_journal(alpha_pair, Path(alpha_pair.spec).read_bytes())
        beta_pair = self._pair(self.beta_id, "monthly")
        Path(beta_pair.journal).write_bytes(Path(alpha_pair.journal).read_bytes())
        before = _tree(self._namespace(self.beta_id))
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.beta, "compare", "monthly", None)
        self.assertEqual(raised.exception.code, "CORRUPT_STATE")
        self.assertEqual(_tree(self._namespace(self.beta_id)), before)

    def test_v2_journal_transplant_to_other_name_refused(self):
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        checks.snapshot(self.ws, self.alpha, "save", "other", self.SPEC)
        pair = self._pair(self.alpha_id, "monthly")
        self._prepared_journal(pair, Path(pair.spec).read_bytes())
        other_journal = self._namespace(self.alpha_id) / "pending" / "other.journal.json"
        other_journal.write_bytes(Path(pair.journal).read_bytes())
        before = _tree(self._namespace(self.alpha_id))
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "compare", "other", None)
        self.assertEqual(raised.exception.code, "CORRUPT_STATE")
        self.assertEqual(_tree(self._namespace(self.alpha_id)), before)

    def test_project_guard_excludes_save_during_repair(self):
        import threading
        checks.snapshot(self.ws, self.beta, "save", "existing", self.SPEC)
        attempted = threading.Event()
        reached_engine = threading.Event()
        done = threading.Event()
        errors = []
        real_acquire = checks._acquire_project_guard
        real_engine = self._engine

        def spying_acquire(ws, project_id, mode="shared"):
            if project_id == self.beta_id and mode == "shared":
                attempted.set()
            return real_acquire(ws, project_id, mode)

        def spying_engine(verb, payload, timeout=1800, **kwargs):
            if verb == "snapshot-save":
                reached_engine.set()
            return real_engine(verb, payload, timeout=timeout, **kwargs)

        def save():
            try:
                checks.snapshot(self.ws, self.beta, "save", "brand-new", self.SPEC)
            except Exception as error:  # noqa: BLE001 - collected and asserted below
                errors.append(error)
            finally:
                done.set()

        with patch.object(checks, "_acquire_project_guard", spying_acquire), \
                patch.object(checks, "engine_call", spying_engine):
            with identity._exclusive_guards(self.ws, [self.beta_id]):
                worker = threading.Thread(target=save)
                worker.start()
                # The worker is proven to be at the guard-acquisition
                # boundary while the repair holds the guard exclusively.
                self.assertTrue(attempted.wait(timeout=30), "save never reached the project guard")
                # Dispatch happens only after the guard is acquired, and
                # every step between acquisition and dispatch is local:
                # an excluded worker can never set this while held.
                self.assertFalse(reached_engine.wait(timeout=3.0),
                                 "save dispatched while a repair held the project guard")
                self.assertFalse(done.is_set(), "save completed while a repair held the project guard")
                self.assertFalse((self._namespace(self.beta_id) / "results" / "brand-new.json").exists())
            worker.join(timeout=30)
        self.assertTrue(done.is_set())
        self.assertEqual(errors, [])
        self.assertTrue((self._namespace(self.beta_id) / "results" / "brand-new.json").exists())


class SnapshotAdoptionWitnessTests(unittest.TestCase):
    """S1 C5: adoption crash idempotency, competing targets, conflicts,
    blocked recovery, normalization-first adoption, and claim rules."""

    SPEC = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _named_project(self.ws.root, "Alpha")
        _named_project(self.ws.root, "Beta")
        self.alpha = self.ws.project("Alpha")
        self.beta = self.ws.project("Beta")
        self.alpha_id = identity.resolve(self.ws, self.alpha, apply=True).project_id
        self.beta_id = identity.resolve(self.ws, self.beta, apply=True).project_id
        self.flat = Path(self.ws.private) / "snapshots"
        self.enterContext(patch("pbz.desktop.require_port", return_value=1))
        self.enterContext(patch("pbz.checks.engine_call", side_effect=self._engine))
        self.enterContext(patch("pbz.checks.spend", return_value=True))

    def _engine(self, verb, payload, timeout=1800, **kwargs):
        if verb == "ping":
            return {"ok": True, "snapshot_layout": "project-v1"}
        snaps = Path(payload["private_dir"]) / "snapshots" / "projects" / payload["project_id"]
        if verb == "snapshot-save":
            doc = {"version": 1, "name": payload["name"], "project_id": payload["project_id"],
                   "refreshed": "2026-01-01T00:00:00", "queries": {"q1": {"rows": ["saved"]}}}
            result = snaps / "results" / (payload["name"] + ".json")
            result.parent.mkdir(parents=True, exist_ok=True)
            result.write_bytes(json.dumps(doc).encode("utf-8"))
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAVED"}]}
        return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                "queries": [{"id": "q1", "result": "SAME"}]}

    def _flat_pair(self, name, result_doc=None, spec_doc=None):
        (self.flat / "results").mkdir(parents=True, exist_ok=True)
        (self.flat / "specs").mkdir(parents=True, exist_ok=True)
        (self.flat / "pending").mkdir(parents=True, exist_ok=True)
        result_doc = LEGACY_RESULT if result_doc is None else result_doc
        spec_doc = self.SPEC if spec_doc is None else spec_doc
        (self.flat / "results" / f"{name}.json").write_text(json.dumps(result_doc), encoding="utf-8")
        (self.flat / "specs" / f"{name}.json").write_text(json.dumps(spec_doc), encoding="utf-8")
        return (json.dumps(result_doc).encode(), json.dumps(spec_doc).encode())

    def _namespace(self, project_id):
        return Path(self.ws.private) / "snapshots" / "projects" / project_id

    def test_adoption_crash_between_names_resumes_to_same_end_state(self):
        self._flat_pair("one")
        self._flat_pair("two")
        original = checks._adopt_one_name
        calls = []

        def crashing(ws, target_id, adoption_id, entry):
            calls.append(entry["name"])
            if len(calls) > 1:
                raise RuntimeError("simulated crash")
            return original(ws, target_id, adoption_id, entry)

        with patch.object(checks, "_adopt_one_name", crashing):
            with self.assertRaises(RuntimeError):
                checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        status, _claim = checks._read_adopt_claim(self.ws)
        self.assertEqual(status, "ok")
        report = checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertTrue(report["claim_released"])
        # "one" completed during the crashed run; the resume adopts "two".
        self.assertEqual(report["adopted"], ["two"])
        for name in ("one", "two"):
            adopted = json.loads((self._namespace(self.alpha_id) / "results" / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual(adopted["project_id"], self.alpha_id)
            self.assertFalse((self.flat / "results" / f"{name}.json").exists())
        self.assertEqual(checks._list_adopt_journals(self.ws, self.alpha_id), [])

    def test_competing_adoption_target_refused_by_surviving_claim(self):
        self._flat_pair("monthly")

        def crashing(ws, target_id, adoption_id, entry):
            raise RuntimeError("simulated crash")

        with patch.object(checks, "_adopt_one_name", crashing):
            with self.assertRaises(RuntimeError):
                checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        before = _tree(Path(self.ws.private))
        with self.assertRaises(PbzError) as raised:
            checks.adopt_legacy(self.ws, self.beta, confirm_fn=lambda plan: True)
        self.assertEqual(raised.exception.code, "ADOPTION_CLAIMED")
        self.assertEqual(_tree(Path(self.ws.private)), before)

    def test_adoption_destination_conflict_skips_only_that_name(self):
        self._flat_pair("monthly")
        self._flat_pair("other")
        ns_results = self._namespace(self.alpha_id) / "results"
        ns_results.mkdir(parents=True, exist_ok=True)
        foreign = {**LEGACY_RESULT, "project_id": self.alpha_id, "queries": {"q1": {"rows": ["different"]}}}
        (ns_results / "monthly.json").write_bytes(json.dumps(foreign).encode())
        flat_before = (self.flat / "results" / "monthly.json").read_bytes()
        report = checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertEqual(report["conflicts"], ["monthly"])
        self.assertEqual(report["adopted"], ["other"])
        self.assertEqual((self.flat / "results" / "monthly.json").read_bytes(), flat_before)
        self.assertEqual((ns_results / "monthly.json").read_bytes(), json.dumps(foreign).encode())

    def test_adoption_changed_destination_during_recovery_blocks(self):
        self._flat_pair("crashy")
        pid = self.alpha_id
        checks._ensure_project_namespace(self.ws, pid)
        dest = self._namespace(pid) / "results" / "crashy.json"
        stamped = json.dumps({**LEGACY_RESULT, "project_id": pid}).encode()
        dest.write_bytes(stamped)
        journal = {"version": 1, "name": "crashy", "adoption_id": "witness-1", "target_id": pid,
                   "state": "COPIES_WRITTEN", "unit": ["result", "spec"],
                   "source_hashes": {"result": checks._hash_bytes(json.dumps(LEGACY_RESULT).encode()),
                                     "spec": checks._hash_bytes(json.dumps(self.SPEC).encode())},
                   "expected_hashes": {"result": checks._hash_bytes(stamped),
                                       "spec": checks._hash_bytes(json.dumps({**self.SPEC, "project_id": pid}).encode())},
                   "dest_pre": {"result": "absent", "spec": "absent"},
                   "dest_pre_satisfied": {"result": True, "spec": False}}
        spec_dest = self._namespace(pid) / "specs" / "crashy.json"
        spec_dest.write_bytes(json.dumps({**self.SPEC, "project_id": pid}).encode())
        checks._write_adopt_journal(self.ws, pid, journal)
        checks._write_adopt_claim(self.ws, {"version": 1, "target_name": self.alpha.name,
                                            "target_id": pid, "adoption_id": "witness-1"})
        dest.write_bytes(b"{}")  # the published copy no longer verifies
        report = checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertTrue(any(entry["name"] == "crashy" for entry in report["blocked"]))
        self.assertTrue((self.flat / "results" / "crashy.json").exists())
        self.assertIsNotNone(checks._read_adopt_journal(self.ws, pid, "crashy"))

    def test_recover_legacy_blocked_state_reports_and_leaves_bytes(self):
        self._flat_pair("monthly")
        pair = checks._SnapshotPair(self.ws, "monthly")
        before = pair.hashes()
        pair.stage(json.dumps(self.SPEC).encode())
        pair.write_journal({"version": 1, "state": "PREPARED", "before_result": before[0],
                            "before_spec": before[1], "before_coherent": True,
                            "staged_spec": hashlib.sha256(json.dumps(self.SPEC).encode()).hexdigest(),
                            "new_result": None})
        # The result is replaced after the journal was prepared: compare
        # recovery cannot resolve this state.
        (self.flat / "results" / "monthly.json").write_bytes(b"{}")
        pair_files = ("results/monthly.json", "specs/monthly.json", "pending/monthly.journal.json")
        snapshot = {rel: (self.flat / rel).read_bytes() for rel in pair_files}
        with self.assertRaises(PbzError) as raised:
            checks.recover_legacy(self.ws, "monthly")
        self.assertEqual(raised.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual({rel: (self.flat / rel).read_bytes() for rel in pair_files}, snapshot)

    def test_pre_layout_files_adopted_through_normalization(self):
        self.flat.mkdir(parents=True, exist_ok=True)
        (self.flat / "monthly.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")
        (self.flat / "monthly.spec.json").write_text(json.dumps(self.SPEC), encoding="utf-8")
        report = checks.adopt_legacy(self.ws, self.alpha, confirm_fn=lambda plan: True)
        self.assertEqual(report["adopted"], ["monthly"])
        adopted = json.loads((self._namespace(self.alpha_id) / "results" / "monthly.json").read_text(encoding="utf-8"))
        self.assertEqual(adopted["project_id"], self.alpha_id)
        self.assertFalse((self.flat / "monthly.json").exists())
        self.assertFalse((self.flat / "monthly.spec.json").exists())

    def test_save_landing_in_target_between_plan_and_move_conflicts(self):
        self._flat_pair("monthly")
        plan, _layout = checks._plan_adoption(self.ws, self.alpha, self.alpha_id, frozenset())
        entry = next(item for item in plan["names"] if item["name"] == "monthly")
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC)
        outcome = checks._adopt_one_name(self.ws, self.alpha_id, "witness-2", entry)
        self.assertEqual(outcome, "conflict")
        self.assertTrue((self.flat / "results" / "monthly.json").exists())

    def test_cancel_claim_refused_while_journal_unresolved(self):
        self._flat_pair("monthly")
        pid = self.alpha_id
        checks._ensure_project_namespace(self.ws, pid)
        journal = {"version": 1, "name": "monthly", "adoption_id": "witness-3", "target_id": pid,
                   "state": "PLANNED", "unit": ["result"],
                   "source_hashes": {"result": checks._hash_bytes(b"{}")},
                   "expected_hashes": {"result": checks._hash_bytes(b"{}")},
                   "dest_pre": {"result": "absent"}, "dest_pre_satisfied": {"result": False}}
        checks._write_adopt_journal(self.ws, pid, journal)
        checks._write_adopt_claim(self.ws, {"version": 1, "target_name": self.alpha.name,
                                            "target_id": pid, "adoption_id": "witness-3"})
        with self.assertRaises(PbzError) as raised:
            checks.cancel_adoption_claim(self.ws)
        self.assertEqual(raised.exception.code, "ADOPTION_CLAIMED")
        status, _claim = checks._read_adopt_claim(self.ws)
        self.assertEqual(status, "ok")


class SnapshotInterruptionWindowTests(unittest.TestCase):
    """S1 C5 and the brief acceptance: interrupt project Alpha in each
    publication window; project Beta's pair bytes and pending state are
    asserted unchanged in every window."""

    SPEC_A = {"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}
    SPEC_A2 = {"queries": [{"id": "q1", "dax": "EVALUATE {2}"}]}
    SPEC_B = {"queries": [{"id": "q1", "dax": "EVALUATE {7}"}]}
    PORTS = {"Alpha": 41001, "Beta": 41002}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _named_project(self.ws.root, "Alpha")
        _named_project(self.ws.root, "Beta")
        self.alpha = self.ws.project("Alpha")
        self.beta = self.ws.project("Beta")
        self.enterContext(patch(
            "pbz.desktop.require_port",
            side_effect=lambda project: self.PORTS[project.name]))
        self.enterContext(patch("pbz.checks.engine_call", side_effect=self._engine))
        self.enterContext(patch("pbz.checks.spend", return_value=True))
        checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC_A)
        checks.snapshot(self.ws, self.beta, "save", "monthly", self.SPEC_B)
        self.alpha_id = identity.resolve(self.ws, self.alpha, apply=False).project_id
        self.beta_id = identity.resolve(self.ws, self.beta, apply=False).project_id

    def _fingerprint(self, dax):
        return {"EVALUATE {1}": "a", "EVALUATE {2}": "a2", "EVALUATE {7}": "b"}[dax]

    def _engine(self, verb, payload, timeout=1800, **kwargs):
        if verb == "ping":
            return {"ok": True, "snapshot_layout": "project-v1"}
        snaps = (Path(payload["private_dir"]) / "snapshots" / "projects"
                 / payload["project_id"])
        if verb == "snapshot-save":
            dax = payload["queries"][0]["dax"]
            doc = {"version": 1, "name": payload["name"],
                   "project_id": payload["project_id"],
                   "refreshed": "2026-01-01T00:00:00",
                   "queries": {"q1": {"rows": [self._fingerprint(dax)]}}}
            result = snaps / "results" / (payload["name"] + ".json")
            result.parent.mkdir(parents=True, exist_ok=True)
            result.write_bytes(json.dumps(doc).encode("utf-8"))
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAVED"}]}
        if verb == "snapshot-compare":
            result = snaps / "results" / (payload["name"] + ".json")
            doc = json.loads(result.read_text(encoding="utf-8"))
            saved = doc["queries"]["q1"]["rows"][0]
            want = self._fingerprint(payload["queries"][0]["dax"])
            return {"ok": True, "class": "OK", "payload_state": "may_have_been_sent",
                    "project_id": payload["project_id"], "snapshot_layout": "project-v1",
                    "queries": [{"id": "q1", "result": "SAME" if saved == want else "DIFF"}]}
        raise AssertionError(f"unexpected verb {verb}")

    def _pair(self, project_id, name="monthly"):
        return checks._SnapshotPair(self.ws, name, project_id=project_id)

    def _beta_tree(self):
        return _tree(Path(self.ws.private) / "snapshots" / "projects" / self.beta_id)

    def _prepare_journal(self, pair, spec_bytes, *, state="PREPARED", new_result=None):
        before = pair.hashes()
        pair.stage(spec_bytes)
        pair.write_journal({
            "state": state, "before_result": before[0], "before_spec": before[1],
            "before_coherent": True,
            "staged_spec": hashlib.sha256(spec_bytes).hexdigest(),
            "new_result": new_result,
        })
        return before

    def test_window_prepared_over_coherent_pair_clears_on_next_operation(self):
        pair = self._pair(self.alpha_id)
        self._prepare_journal(pair, Path(pair.spec).read_bytes())
        beta_before = self._beta_tree()
        out = checks.snapshot(self.ws, self.alpha, "compare", "monthly", None)
        self.assertTrue(out["ok"])
        self.assertIsNone(pair.read_journal())
        self.assertEqual(self._beta_tree(), beta_before)

    def test_window_prepared_with_result_written_blocks_then_save_supersedes(self):
        pair = self._pair(self.alpha_id)
        self._prepare_journal(pair, Path(pair.spec).read_bytes())
        new_result = {"version": 1, "name": "monthly", "project_id": self.alpha_id,
                      "refreshed": "2026-01-02T00:00:00", "queries": {"q1": {"rows": ["a2"]}}}
        Path(pair.result).write_bytes(json.dumps(new_result).encode())
        result_bytes = Path(pair.result).read_bytes()
        spec_bytes = Path(pair.spec).read_bytes()
        staged_bytes = Path(pair.staged).read_bytes()
        beta_before = self._beta_tree()
        with self.assertRaises(PbzError) as raised:
            checks.snapshot(self.ws, self.alpha, "compare", "monthly", None)
        self.assertEqual(raised.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(Path(pair.result).read_bytes(), result_bytes)
        self.assertEqual(Path(pair.spec).read_bytes(), spec_bytes)
        self.assertEqual(Path(pair.staged).read_bytes(), staged_bytes)
        self.assertEqual(self._beta_tree(), beta_before)
        with self.assertRaises(PbzError) as raised:
            checks.recover_pair(self.ws, self.alpha, "monthly")
        self.assertEqual(raised.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(Path(pair.result).read_bytes(), result_bytes)
        self.assertEqual(Path(pair.spec).read_bytes(), spec_bytes)
        self.assertEqual(Path(pair.staged).read_bytes(), staged_bytes)
        self.assertEqual(self._beta_tree(), beta_before)
        out = checks.snapshot(self.ws, self.alpha, "save", "monthly", self.SPEC_A2)
        self.assertTrue(out["ok"])
        self.assertEqual(self._beta_tree(), beta_before)

    def test_window_result_published_recovers_from_staged_spec(self):
        pair = self._pair(self.alpha_id)
        staged_spec = json.dumps({**self.SPEC_A2, "project_id": self.alpha_id}).encode()
        new_result = {"version": 1, "name": "monthly", "project_id": self.alpha_id,
                      "refreshed": "2026-01-02T00:00:00", "queries": {"q1": {"rows": ["a2"]}}}
        new_bytes = json.dumps(new_result).encode()
        self._prepare_journal(pair, staged_spec, state="RESULT_PUBLISHED",
                              new_result=hashlib.sha256(new_bytes).hexdigest())
        Path(pair.result).write_bytes(new_bytes)
        beta_before = self._beta_tree()
        out = checks.snapshot(self.ws, self.alpha, "compare", "monthly", None)
        self.assertTrue(out["ok"])
        self.assertIsNone(pair.read_journal())
        self.assertEqual(Path(pair.spec).read_bytes(), staged_spec)
        self.assertEqual(self._beta_tree(), beta_before)


class SnapshotBoundEvidenceTests(unittest.TestCase):
    """S1 C5: with a bound project, evidence suggestions name that
    project's namespace compares; legacy names stay legacy-labeled."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = make_workspace(tmp.name)
        _tiny(self.ws.root)
        self.project = self.ws.project(None)
        self.project_id = identity.resolve(self.ws, self.project, apply=True).project_id
        self.namespace = Path(self.ws.private) / "snapshots" / "projects" / self.project_id
        (self.namespace / "results").mkdir(parents=True, exist_ok=True)
        stamped = {"version": 1, "name": "monthly", "project_id": self.project_id,
                   "refreshed": "2026-01-01T00:00:00", "queries": {"q1": {"rows": []}}}
        (self.namespace / "results" / "monthly.json").write_text(json.dumps(stamped), encoding="utf-8")
        flat = Path(self.ws.private) / "snapshots" / "results"
        flat.mkdir(parents=True, exist_ok=True)
        (flat / "legacy.json").write_text(json.dumps(LEGACY_RESULT), encoding="utf-8")

    def test_bound_project_suggestions(self):
        from pbz import evidence
        bound = "\n".join(evidence._suggested_tests(self.ws, self.project, []))
        self.assertIn('pbz --project "Canary" snapshot compare monthly', bound)
        self.assertIn("adopt-legacy", bound)
        self.assertIn("legacy", bound)
        unbound = "\n".join(evidence._suggested_tests(self.ws, None, []))
        self.assertNotIn("snapshot compare monthly", unbound)
        self.assertIn("adopt-legacy", unbound)


class InheritingHandleRestoreTests(unittest.TestCase):
    """S01-4: restore each handle's original inherit bit after spawn setup."""

    def setUp(self):
        import ctypes
        from unittest import mock
        from pbz import engine

        self.engine = engine
        self.initial = {111: 0b11, 222: 0b10, 333: 1}
        self.flags = self.initial.copy()
        self.handles = tuple(self.initial)
        self.events = []
        self.record_failure = None
        self.enable_failure = None
        self.restore_failure = None
        self.spawn_error = None
        self.child = mock.Mock(returncode=0, stdin=mock.Mock())
        self.child.communicate.return_value = (b"canned", None)
        self.child.wait.return_value = 0
        self.kernel32 = mock.Mock()
        self.kernel32.GetHandleInformation.side_effect = self._get_handle_information
        self.kernel32.SetHandleInformation.side_effect = self._set_handle_information
        self.popen = self.enterContext(patch.object(
            subprocess, "Popen", side_effect=self._spawn))
        self.enterContext(patch.object(subprocess, "STARTUPINFO", create=True))
        self.win_dll = self.enterContext(patch.object(
            ctypes, "WinDLL", return_value=self.kernel32, create=True))
        self.enterContext(patch.object(ctypes, "WinError", side_effect=OSError, create=True))
        self.enterContext(patch.object(ctypes, "get_last_error", return_value=5, create=True))

    def _get_handle_information(self, handle, byref_flags):
        self.events.append(("get", handle))
        if handle == self.record_failure:
            return 0
        byref_flags._obj.value = self.flags[handle]
        return 1

    def _set_handle_information(self, handle, mask, flags):
        self.events.append(("set", handle, mask, flags))
        if self.popen.called:
            if handle == self.restore_failure:
                return 0
        elif handle == self.enable_failure and flags == 1:
            return 0
        self.flags[handle] = (self.flags[handle] & ~mask) | (flags & mask)
        return 1

    def _spawn(self, argv, **kwargs):
        self.events.append(("spawn",))
        if self.spawn_error is not None:
            raise self.spawn_error
        return self.child

    def _run_inheriting(self, *, handles=None):
        return self.engine._run_inheriting(
            ["fake-engine", "snapshot"], b"{}", 1, {}, (),
            self.handles if handles is None else handles, None)

    def _assert_restore_pass(self, events):
        expected = [("set", handle, 1, flags & 1)
                    for handle, flags in self.initial.items()]
        self.assertCountEqual(events[:len(expected)], expected)

    def test_success_records_all_flags_before_setting_and_spawning(self):
        result = self._run_inheriting()

        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        records = [("get", handle) for handle in self.handles]
        enables = [("set", handle, 1, 1) for handle in self.handles]
        spawn = self.events.index(("spawn",))
        self.assertCountEqual(self.events[:len(records)], records)
        self.assertCountEqual(self.events[len(records):spawn], enables)
        self._assert_restore_pass(self.events[spawn + 1:])
        self.assertEqual(self.flags, self.initial)

    def test_second_record_failure_prevents_mutation_and_spawn(self):
        self.record_failure = 222

        result = self._run_inheriting()

        self.kernel32.SetHandleInformation.assert_not_called()
        self.popen.assert_not_called()
        self.assertEqual(result, (None, "OTHER", "not_sent"))
        self.assertEqual(self.flags, self.initial)

    def test_second_enable_failure_restores_every_handle_without_spawning(self):
        self.enable_failure = 222

        self._run_inheriting()

        self.popen.assert_not_called()
        failed_enable = self.events.index(("set", 222, 1, 1))
        self._assert_restore_pass(self.events[failed_enable + 1:])
        self.assertEqual(self.flags, self.initial)

    def test_restore_failure_does_not_interrupt_first_restore_pass(self):
        self.restore_failure = 111

        result = self._run_inheriting()

        spawn = self.events.index(("spawn",))
        self._assert_restore_pass(self.events[spawn + 1:])
        self.assertEqual(result, (None, "OTHER", "not_sent"))
        self.assertEqual(self.flags, self.initial)

    def test_spawn_failure_restores_every_handle(self):
        self.spawn_error = OSError("spawn failed")

        result = self._run_inheriting()

        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "not_sent"))
        spawn = self.events.index(("spawn",))
        self._assert_restore_pass(self.events[spawn + 1:])
        self.assertEqual(self.flags, self.initial)

    def test_guard_no_handles_or_job_succeeds_without_loading_dll(self):
        result = self._run_inheriting(handles=())

        self.win_dll.assert_not_called()
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))



class SnapshotStoreT317WitnessTests(unittest.TestCase):
    def test_tree_reads_large_files_in_bounded_chunks(self):
        from contextlib import contextmanager
        from unittest.mock import Mock

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nested").mkdir()
            payload = b"synthetic snapshot bytes\n" * 4096
            self.assertGreater(len(payload), 65536)
            (root / "nested" / "large.bin").write_bytes(payload)
            expected = (
                ("nested", "dir", ""),
                ("nested/large.bin", "file", hashlib.sha256(payload).hexdigest()),
            )
            original_open = Path.open
            original_read_bytes = Path.read_bytes
            read_sizes = []

            @contextmanager
            def track_open(path, *args, **kwargs):
                with original_open(path, *args, **kwargs) as stream:
                    def read(size=-1):
                        read_sizes.append(size)
                        return stream.read(size)

                    yield Mock(wraps=stream, read=read)

            with (
                patch.object(Path, "open", track_open),
                patch.object(Path, "read_bytes", autospec=True,
                             side_effect=original_read_bytes) as read_bytes,
            ):
                actual = _tree(root)

        self.assertEqual(actual, expected)
        with self.subTest(operation="read_bytes"):
            self.assertEqual(read_bytes.call_count, 0)
        with self.subTest(operation="stream.read"):
            self.assertTrue(read_sizes)
            largest_request = max(len(payload) if size < 0 else size for size in read_sizes)
            self.assertLessEqual(largest_request, 65536)



class T310T0311WitnessTests(unittest.TestCase):
    def test_redundant_snapshot_cases_are_removed(self):
        import ast

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        methods = {
            method.name
            for suite in tree.body if isinstance(suite, ast.ClassDef)
            for method in suite.body if isinstance(method, ast.FunctionDef)
        }
        removed = {
            "test_case_33_windows_step_two_retries_sharing_violation",
            "test_case_30_unconfirmed_timeout_retains_prepared_journal",
        }
        survivors = {
            "test_case_10_windows_preflight_and_read_only_open_retry_sharing_violation",
            "test_case_30_timeout_retries_child_kill_before_confirming_exit",
        }
        self.assertEqual(removed & methods, set())
        self.assertEqual(survivors - methods, set())



class T0313WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_snapshot_store.py": {
                "test_different_name_completes_during_held_dispatch": (
                    'self._start_public_child',
                    'hold-at-engine',
                    'other',
                    'communicate',
                    'read_bytes',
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
