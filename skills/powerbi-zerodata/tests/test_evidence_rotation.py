"""Evidence log rotation, HMAC chain, and the 30-day segment prune.

Run: python tests/test_evidence_rotation.py
"""
from __future__ import annotations

import datetime as dt
import json
import multiprocessing as mp
from contextlib import contextmanager
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz.common import PbzError, Project, Workspace  # noqa: E402
from pbz.checks import LEDGER_DAYS  # noqa: E402
from pbz import evidence  # noqa: E402


REFERENCE_DAY = dt.date(2026, 2, 1)


class _FixedDate(dt.date):
    @classmethod
    def today(cls):
        return REFERENCE_DAY


class _FixedDatetime(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls.combine(REFERENCE_DAY, dt.time(), tzinfo=tz)


def _entry(ts: str, n: int) -> dict:
    return {"ts": ts, "project": "Canary", "verb": "validate", "mirror_rev": "m" + "a" * 12,
            "real_rev": "r" + "b" * 12, "stage": "PARSED", "scope": "validate",
            "summary": {"errors": 0, "warnings": n, "outcome": "PASS"}}


def _tree_bytes(root: str) -> dict:
    out = {}
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            with open(path, "rb") as handle:
                out[os.path.relpath(path, root)] = handle.read()
    return out


@patch.object(evidence.dt, "date", _FixedDate)
def _race_writer(root, private, kind, entered, release, ready, acknowledgements, archived):
    ws = Workspace(root)
    ws.private = private
    project = Project(ws, "Canary")
    evidence.LOG_CAP = 700
    original_lock = evidence._workspace_lock
    original_remove = evidence.os.remove
    @contextmanager
    def at_lock(ws):
        ready.set()  # Signal at the lock attempt, while the rotating writer holds it.
        with original_lock(ws):
            yield
    def archive_remove(path):
        if str(path).endswith(".jsonl") and os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                archived.put(handle.read())
        return original_remove(path)
    evidence._workspace_lock = at_lock
    evidence.os.remove = archive_remove
    if kind != "prune":
        evidence._prune = lambda ws: {}  # Only the concurrent pruner may delete segments.
    original_append = evidence._append_lines
    written = []
    def record_append(ws, entries):
        original_append(ws, entries)
        written.extend(json.loads(json.dumps(entries)))
    evidence._append_lines = record_append
    try:
        if kind == "rotate":
            original = evidence._rotate
            def rotate(ws):
                entered.set()
                if not release.wait(20):
                    raise RuntimeError("release timeout")
                return original(ws)
            with patch.object(evidence, "_rotate", rotate):
                evidence._append_lines(ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:01", 101)])
            acknowledgements.put(("write", written))
        elif kind == "accept":
            with patch.object(evidence.dt, "datetime", _FixedDatetime), \
                    patch("pbz.cli._is_human", return_value=True), \
                    patch("pbz.evidence.mirror_rev", return_value="m" + "a" * 12), \
                    patch("pbz.evidence.real_rev", return_value="r" + "b" * 12), \
                    patch("pbz.changes.run", return_value={"result": "UNCHANGED"}), \
                    patch("pbz.evidence._suggested_tests", return_value=[]), \
                    patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
                    patch("pbz.handoff.write_packet", return_value={}), \
                    patch("pbz.handoff.accept_generated"):
                out = evidence.review(ws, project, accept=True)
                if out["coverage"]["human_visual_review"] != "CURRENT":
                    raise RuntimeError("acceptance lost")
            acknowledgements.put(("accept", written))
        else:
            result = evidence.prune(ws)
            acknowledgements.put(("prune", result["pruned_segments"]))
    except Exception as err:
        acknowledgements.put(("error", type(err).__name__, str(err)))
        raise


@patch.object(evidence.dt, "date", _FixedDate)
def _hold(root, private, phase, entered, release):
    ws = Workspace(root)
    ws.private = private
    def stop(*args, **kwargs):
        entered.set()
        release.wait(30)
    if phase == "lock":
        with evidence._workspace_lock(ws):
            stop()
    else:
        original_remove = evidence.os.remove
        def delete_then_stop(path):
            original_remove(path)
            stop()
        with patch.object(evidence.os, "remove", delete_then_stop):
            evidence.prune(ws)


@patch.object(evidence.dt, "date", _FixedDate)
def _waiting_writer(root, private, ready, completed):
    ws = Workspace(root)
    ws.private = private
    ready.set()
    evidence._append_lines(ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:01", 1)])
    completed.set()


def _install_private_root(test_case, tmp_name):
    key = "PBZ_PRIVATE_ROOT"
    previous = os.environ.get(key)
    private_root = os.path.join(tmp_name, "private")
    os.environ[key] = private_root
    if previous is None:
        test_case.addCleanup(os.environ.pop, key, None)
    else:
        test_case.addCleanup(os.environ.__setitem__, key, previous)
    return private_root


class PrivateRootInstallTests(unittest.TestCase):
    def test_private_root_install_restores_preset_value(self):
        sentinel = "synthetic-private-root-sentinel"
        with tempfile.TemporaryDirectory() as tmp_name, patch.dict(
            os.environ, {"PBZ_PRIVATE_ROOT": sentinel}
        ):
            child = unittest.TestCase()
            _install_private_root(child, tmp_name)
            child.doCleanups()
            self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), sentinel)

    def test_private_root_install_unset_control(self):
        with tempfile.TemporaryDirectory() as tmp_name, patch.dict(os.environ):
            os.environ.pop("PBZ_PRIVATE_ROOT", None)
            child = unittest.TestCase()
            _install_private_root(child, tmp_name)
            child.doCleanups()
            self.assertNotIn("PBZ_PRIVATE_ROOT", os.environ)


class EvidenceRotationTests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(evidence.dt, "date", _FixedDate)
        clock.start()
        self.addCleanup(clock.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _install_private_root(self, self.tmp.name)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        open(os.path.join(self.root, "Canary.pbip"), "w", encoding="utf-8").close()
        self.ws = Workspace(self.root)
        self.project = Project(self.ws, "Canary")

    def _cap(self, n):
        return patch.object(evidence, "LOG_CAP", n)

    def test_rotation_keeps_the_chain_and_legacy_lines(self):
        with self._cap(700):
            day = (REFERENCE_DAY - dt.timedelta(days=1)).isoformat()
            evidence._append_lines(self.ws, [_entry(day + "T00:00:01", 1)])
            path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
            with open(path, "a", encoding="utf-8") as handle:
                handle.write('{"legacy": true}\n')
            evidence._append_lines(self.ws, [_entry(day + "T00:00:02", 2)])
            # Fill until the next record cannot fit, which rotates.
            while os.path.getsize(path) + 400 <= evidence.LOG_CAP:
                evidence._append_lines(self.ws, [_entry(day + "T00:00:03", 3)])
            evidence._append_lines(self.ws, [_entry(day + "T00:00:04", 4)])
            self.assertLessEqual(len(os.listdir(os.path.join(self.ws.pbz_dir, "evidence.d"))), 4)
            segment = os.path.join(self.ws.pbz_dir, "evidence.d", "0001.jsonl")
            self.assertTrue(os.path.isfile(segment))
            self.assertLess(os.path.getsize(path), evidence.LOG_CAP)
            self.assertIn(b"legacy", open(segment, "rb").read())
            checked = evidence.verify_chain(self.ws)
            self.assertEqual(checked["chain"], "BROKEN")
            self.assertEqual(checked["reason"], "UNCHAINED")
            self.assertEqual(checked["records"], 1)

    def test_chain_rejects_a_valid_mac_for_the_wrong_predecessor(self):
        day = REFERENCE_DAY.isoformat()
        evidence._append_lines(self.ws, [_entry(day + "T00:00:01", 1),
                                         _entry(day + "T00:00:02", 2)])
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "OK")
        self.assertEqual(checked["records"], 2)

        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        with open(path, encoding="utf-8") as handle:
            first, second = handle.readlines()
        forged = json.loads(second)
        wrong_prev = evidence.GENESIS
        self.assertNotEqual(forged["chain_prev"], wrong_prev)
        forged["chain_prev"] = wrong_prev
        forged["chain_mac"] = evidence._mac(evidence._chain_key(self.ws), wrong_prev, forged)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(first + json.dumps(forged) + "\n")

        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "MISMATCH")
        self.assertEqual(checked["records"], 1)

    def test_over_cap_does_not_rotate(self):
        with self._cap(200):
            os.makedirs(self.ws.pbz_dir, exist_ok=True)
            path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
            with open(path, "wb") as handle:
                handle.write(b"x" * 201)
            before = open(path, "rb").read()
            with self.assertRaises(PbzError) as caught:
                evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:01", 1)])
            self.assertEqual(caught.exception.detail, evidence.OVER_CAP)
            self.assertEqual(open(path, "rb").read(), before)
            self.assertFalse(os.path.lexists(os.path.join(self.ws.pbz_dir, "evidence.d")))

    def _rotate_retention_fixture(self):
        old_day = REFERENCE_DAY - dt.timedelta(days=LEDGER_DAYS - 1)

        def near_cap(path):
            slack = evidence.LOG_CAP - os.path.getsize(path) - 30
            self.assertGreater(slack, 0)
            with open(path, "ab") as handle:
                handle.write(b"\n" * slack)

        with self._cap(4000):
            evidence._append_lines(self.ws, [_entry(old_day.isoformat() + "T00:00:01", 1)])
            path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
            near_cap(path)
            evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:03", 2)])
            old_segment = os.path.join(self.ws.pbz_dir, "evidence.d", "0001.jsonl")
            self.assertTrue(os.path.isfile(old_segment))
            near_cap(path)
            evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:04", 3)])
            keep_segment = os.path.join(self.ws.pbz_dir, "evidence.d", "0002.jsonl")
            self.assertTrue(os.path.isfile(keep_segment))
            with open(old_segment, encoding="utf-8") as handle:
                old_text = handle.read()

        self.assertIn(old_day.isoformat(), old_text)
        return path, old_segment, keep_segment, old_text

    def test_prune_drops_only_an_old_prefix_and_keeps_the_anchor(self):
        path, old_segment, keep_segment, old_text = self._rotate_retention_fixture()
        pruned = evidence.prune(self.ws, today=REFERENCE_DAY + dt.timedelta(days=2))
        self.assertGreaterEqual(pruned["pruned_segments"], 1)
        self.assertFalse(os.path.lexists(old_segment))
        self.assertTrue(os.path.isfile(keep_segment))
        self.assertEqual(evidence._segment_paths(self.ws), [keep_segment])
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(os.path.join(self.ws.pbz_dir, "evidence.chain.json"), encoding="utf-8") as handle:
            anchor = json.loads(handle.read())
        with open(keep_segment, encoding="utf-8") as handle:
            kept_text = handle.read()
        kept = next(json.loads(line) for line in kept_text.splitlines() if line.startswith("{"))
        self.assertEqual(kept["chain_prev"], anchor["anchor"])
        self.assertEqual(anchor["anchor"], evidence._last_mac(old_text))
        self.assertIn(REFERENCE_DAY.isoformat(), kept_text)

    def test_prune_old_prefix_at_retention_boundary(self):
        _, old_segment, keep_segment, _ = self._rotate_retention_fixture()
        boundary = REFERENCE_DAY + dt.timedelta(days=1)
        self.assertEqual(evidence.prune(self.ws, today=boundary)["pruned_segments"], 0)
        self.assertEqual(evidence._segment_paths(self.ws), [old_segment, keep_segment])
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_forced_process_rotation_prune_and_review_accept(self):
        ctx = mp.get_context("spawn")
        entered, release = ctx.Event(), ctx.Event()
        ack = ctx.Queue()
        archived = ctx.Queue()
        # A seeded old segment is the only record eligible for pruning.
        old_day = REFERENCE_DAY - dt.timedelta(days=LEDGER_DAYS + 2)
        seed = [_entry(old_day.isoformat() + "T00:00:01", 0)]
        with patch.object(evidence, "_prune", return_value={}), self._cap(700):
            evidence._append_lines(self.ws, seed)
        processes = []
        for kind in ("rotate", "accept", "prune"):
            ready = ctx.Event()
            proc = ctx.Process(target=_race_writer, args=(self.root, self.ws.private, kind,
                               entered, release, ready, ack, archived))
            proc.start()
            processes.append(proc)
            self.addCleanup(lambda p=proc: p.terminate() if p.is_alive() else None)
            self.assertTrue(ready.wait(15))
            if kind == "rotate":
                self.assertTrue(entered.wait(15))  # Writer holds the lock at the rotation boundary.
        release.set()  # Both other processes have reached their ledger operations.
        results = [ack.get(timeout=30) for _ in processes]
        for proc in processes:
            proc.join(15)
            self.assertEqual(proc.exitcode, 0, results)
        self.assertEqual({r[0] for r in results}, {"accept", "prune", "write"})
        self.assertEqual(dict(results)["prune"], 1)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        # Compare all acknowledged writes independently, not just the retained count.
        removed = archived.get(timeout=15)  # Capture the pruned seed, independently of retained records.
        records = [json.loads(line) for line in removed.splitlines() if line.strip()]
        records += [json.loads(line) for path in evidence._log_files(self.ws)
                   for line in evidence._read_log(self.ws, path).splitlines() if line.strip()]
        expected = seed + dict(results)["write"] + dict(results)["accept"]
        identity = lambda r: json.dumps(r, sort_keys=True)
        self.assertEqual(sorted(map(identity, records)), sorted(map(identity, expected)))
        entries, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(skipped, 0)
        self.assertTrue(any(e["stage"] == "HUMAN_ACCEPTED" for e in entries))

    def test_kill_during_prune_recovers_before_read_or_write(self):
        with patch.object(evidence, "_prune", return_value={}), self._cap(700):
            for age in (LEDGER_DAYS + 2, LEDGER_DAYS + 1):
                old_day = REFERENCE_DAY - dt.timedelta(days=age)
                evidence._append_lines(self.ws, [_entry(old_day.isoformat() + "T00:00:01", 0)])
            evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:01", 1)])
        self.assertEqual(len(evidence._segment_paths(self.ws)), 2)
        ctx = mp.get_context("spawn")
        entered, release = ctx.Event(), ctx.Event()
        proc = ctx.Process(target=_hold, args=(self.root, self.ws.private, "prune", entered, release))
        proc.start()
        self.addCleanup(lambda: proc.terminate() if proc.is_alive() else None)
        self.assertTrue(entered.wait(15))  # Journal committed; first deletion finished, second pending.
        self.assertEqual(len(evidence._segment_paths(self.ws)), 1)
        proc.terminate()
        proc.join(15)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertEqual(evidence.prune(self.ws)["pruned_segments"], 0)
        evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:02", 2)])
        self.assertEqual(evidence.verify_chain(self.ws)["records"], 2)

    def test_killed_lock_holder_releases_workspace_lock(self):
        ctx = mp.get_context("spawn")
        entered, release = ctx.Event(), ctx.Event()
        proc = ctx.Process(target=_hold, args=(self.root, self.ws.private, "lock", entered, release))
        proc.start()
        self.addCleanup(lambda: proc.terminate() if proc.is_alive() else None)
        self.assertTrue(entered.wait(15))
        writer_ready, completed = ctx.Event(), ctx.Event()
        writer = ctx.Process(target=_waiting_writer, args=(self.root, self.ws.private, writer_ready, completed))
        writer.start()
        self.addCleanup(lambda: writer.terminate() if writer.is_alive() else None)
        self.assertTrue(writer_ready.wait(15))
        self.assertFalse(completed.wait(0.5), "writer completed while lock was held")
        proc.terminate()
        proc.join(15)
        self.assertTrue(completed.wait(15))
        writer.join(15)
        self.assertEqual(writer.exitcode, 0)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_corrupt_tip_refuses_append_and_io_errors_are_closed(self):
        evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:01", 1)])
        path = evidence._log_path(self.ws)
        original = open(path, "rb").read()
        obj = json.loads(original)
        obj["chain_mac"] = "f" * 64
        with open(path, "w") as handle:
            handle.write(json.dumps(obj) + "\n")
        corrupt = open(path, "rb").read()
        tree = _tree_bytes(self.ws.pbz_dir)
        with self.assertRaises(PbzError):
            evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:02", 2)])
        self.assertEqual(open(path, "rb").read(), corrupt)
        self.assertEqual(_tree_bytes(self.ws.pbz_dir), tree)
        with open(path, "wb") as handle:
            handle.write(original)
        for target in ("_stamp", "_rotate"):
            tree = _tree_bytes(self.ws.pbz_dir)
            with self._cap(700), patch.object(evidence, target, side_effect=OSError("fixture")):
                with self.assertRaises(PbzError):
                    evidence._append_lines(self.ws, [_entry(REFERENCE_DAY.isoformat() + "T00:00:02", 2)])
            self.assertEqual(_tree_bytes(self.ws.pbz_dir), tree)
        records_before = evidence.verify_chain(self.ws)["records"]
        entry = _entry(REFERENCE_DAY.isoformat() + "T00:00:03", 3)
        with patch.object(evidence, "_prune", side_effect=OSError("fixture")):
            evidence._append_lines(self.ws, [entry])
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertEqual(evidence.verify_chain(self.ws)["records"], records_before + 1)
        tip = json.loads(open(path, "rb").read().decode("utf-8").strip().splitlines()[-1])
        self.assertEqual(tip["ts"], entry["ts"])
        self.assertEqual(tip["summary"]["warnings"], 3)

    def test_cr_is_normalized_before_the_mac(self):
        evidence._append_lines(self.ws, [{"k": "a\r\nb"}])
        body = open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), "rb").read()
        records = [json.loads(line) for line in body.splitlines() if line.strip()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["k"], "a\nb")
        self.assertNotIn(b"\r", body)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")


if __name__ == "__main__":
    unittest.main()
