"""Evidence log anchor, 1 MiB cap, and whole-record review honesty.

Run: python tests/test_evidence_honesty.py
"""
from __future__ import annotations

import copy
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz.common import PbzError, Project, Workspace, append_checked  # noqa: E402
from pbz import cli, evidence  # noqa: E402

M = "m" + "a" * 12
R = "r" + "b" * 12
TS = "2026-01-02T03:04:05"
SENTINEL = "SECRET-SENTINEL-VALUE"


def _line(verb, stage, scope, summary, project="Canary", ts=TS, extra=None):
    obj = {"ts": ts, "project": project, "verb": verb, "mirror_rev": M, "real_rev": R,
           "stage": stage, "summary": summary}
    if scope is not None:
        obj["scope"] = scope
    if extra:
        obj.update(extra)
    return json.dumps(obj, ensure_ascii=False)


def _check_outcome(statuses):
    if any(status in {"FAIL", "ERROR", "PROTOCOL_ERROR", "INVALID", "DIFF", "RELOAD_FAILED"}
           or status.startswith("ERROR:") for status in statuses):
        return "FAIL"
    if any(status in {"BUDGET", "ENGINE_UNAVAILABLE", "DESKTOP_DIRTY", "DESKTOP_STATE_UNKNOWN"}
           for status in statuses):
        return "BLOCKED"
    if not statuses or any(status not in {"PASS", "OK", "SAME", "RELOADED", "N/A"}
                           for status in statuses):
        return "INCOMPLETE"
    return "PASS"


def _check_batch_problems(active_text, results):
    expected = Counter()
    for row in results:
        raw = row.get("status", "UNKNOWN")
        status = evidence._verdict(raw)
        summary = dict(id=row.get("id"), status=status, outcome=_check_outcome([status]),
                       executed=raw not in ("BUDGET", "UNSUPPORTED"))
        scope = "check:" + str(row.get("id", "?"))
        expected["EXECUTED", "check", scope, json.dumps(summary, sort_keys=True)] += 1

    observed = Counter()
    problems = []
    lines = active_text.removesuffix("\n").split("\n") if active_text else []
    for number, line in enumerate(lines, 1):
        try:
            record = json.loads(line)
        except ValueError:
            problems.append(f"line {number}: malformed JSON")
            continue
        if not isinstance(record, dict):
            problems.append(f"line {number}: expected a record object")
            continue
        stage, verb, scope = (record.get(key) for key in ("stage", "verb", "scope"))
        summary = record.get("summary")
        if (not all(isinstance(value, str) for value in (stage, verb, scope))
                or not isinstance(summary, dict)
                or set(summary) != {"id", "status", "outcome", "executed"}):
            problems.append(f"line {number}: unexpected scoped record shape")
            continue
        observed[stage, verb, scope, json.dumps(summary, sort_keys=True)] += 1

    for label, difference in (("missing", expected - observed), ("unexpected", observed - expected)):
        problems.extend(f"{label} {count} × {key[2]} {key[3]}" for key, count in difference.items())
    return problems


def _check_aggregate_problems(record, results):
    if not isinstance(record, dict) or record.get("verb") != "check":
        return ["aggregate verb must be check"]
    if record.get("stage") != "EXECUTED" or record.get("scope", "check") != "check":
        return ["aggregate stage or scope mismatch"]
    summary = record.get("summary")
    if not isinstance(summary, dict) or set(summary) != {"checks", "ids", "outcome", "executed"}:
        return ["aggregate summary keys mismatch"]

    statuses = [evidence._verdict(row.get("status", "UNKNOWN")) for row in results]
    expected_ids = [row.get("id") for row in results[:50]]
    checks, ids = summary["checks"], summary["ids"]
    problems = []
    if (not isinstance(checks, dict) or checks != dict(Counter(statuses))
            or any(type(count) is not int for count in checks.values())):
        problems.append("aggregate checks mismatch")
    if (not isinstance(ids, list) or ids != expected_ids
            or any(type(actual) is not type(expected) for actual, expected in zip(ids, expected_ids))):
        problems.append("aggregate ids mismatch")
    if summary["outcome"] != _check_outcome(statuses):
        problems.append("aggregate outcome mismatch")
    if summary["executed"] is not bool(results):
        problems.append("aggregate executed mismatch")
    return problems


def _install_private_root(test_case, tmp_name):
    private_root = os.path.join(tmp_name, "private")
    key = "PBZ_PRIVATE_ROOT"
    previous = os.environ.get(key)
    os.environ[key] = private_root
    if previous is None:
        test_case.addCleanup(os.environ.pop, key, None)
    else:
        test_case.addCleanup(os.environ.__setitem__, key, previous)
    return private_root


class PrivateRootInstallTests(unittest.TestCase):
    def test_private_root_install_restores_preset_value(self):
        key = "PBZ_PRIVATE_ROOT"
        preset = "synthetic-preset-private-root"
        fixture = unittest.TestCase()
        with tempfile.TemporaryDirectory() as tmp_name, patch.dict(os.environ, {key: preset}):
            private_root = _install_private_root(fixture, tmp_name)
            fixture.doCleanups()
            self.assertEqual(private_root, os.path.join(tmp_name, "private"))
            self.assertEqual(os.environ.get(key), preset)

    def test_private_root_install_unset_control(self):
        key = "PBZ_PRIVATE_ROOT"
        fixture = unittest.TestCase()
        with tempfile.TemporaryDirectory() as tmp_name, patch.dict(os.environ):
            os.environ.pop(key, None)
            private_root = _install_private_root(fixture, tmp_name)
            self.assertEqual(os.environ.get(key), private_root)
            fixture.doCleanups()
            self.assertNotIn(key, os.environ)


class CheckBatchProblemsTests(unittest.TestCase):
    def setUp(self):
        self.results = [
            {"id": "a", "status": "PASS"},
            {"id": "b", "status": "PASS"},
            {"id": "c", "status": "FAIL"},
        ]
        self.lines = [self._scoped_line("a", "PASS"), self._scoped_line("b", "PASS"),
                      self._scoped_line("c", "FAIL")]

    def _scoped_line(self, check_id, status):
        return _line("check", "EXECUTED", f"check:{check_id}",
                     dict(id=check_id, status=status, outcome=status, executed=True))

    def _batch_problems(self, lines):
        return _check_batch_problems("\n".join(lines) + "\n", self.results)

    def _aggregate(self, checks, ids, outcome, executed=True):
        return json.loads(_line("check", "EXECUTED", "check",
                                dict(checks=checks, ids=ids, outcome=outcome, executed=executed)))

    def test_missing_c(self):
        self.assertTrue(self._batch_problems(self.lines[:2]), "missing scoped check c")

    def test_duplicate_scoped_record(self):
        self.assertTrue(self._batch_problems(self.lines + self.lines[:1]), "duplicate scoped record")

    def test_extra_scoped_record(self):
        lines = self.lines + [self._scoped_line("d", "PASS")]
        self.assertTrue(self._batch_problems(lines), "extra scoped record")

    def test_mismatched_scoped_summary(self):
        lines = self.lines[:2] + [self._scoped_line("c", "PASS")]
        self.assertTrue(self._batch_problems(lines), "mismatched scoped summary")

    def test_malformed_scoped_line(self):
        lines = [*self.lines[:2], self.lines[2][:-1]]
        self.assertTrue(self._batch_problems(lines), "malformed scoped line")

    def test_incomplete_scoped_summary(self):
        line = _line("check", "EXECUTED", "check:c", dict(id="c", status="FAIL", outcome="FAIL"))
        self.assertTrue(self._batch_problems(self.lines[:2] + [line]), "incomplete scoped summary")

    def test_incorrect_aggregate_pass(self):
        record = self._aggregate({"PASS": 2, "FAIL": 1}, ["a", "b", "c"], "PASS")
        self.assertTrue(_check_aggregate_problems(record, self.results),
                        "incorrect aggregate PASS with a failing result")

    def test_incorrect_aggregate_fail(self):
        record = self._aggregate({"PASS": 2}, ["a", "b"], "FAIL")
        self.assertTrue(_check_aggregate_problems(record, self.results[:2]),
                        "incorrect aggregate FAIL with PASS-only results")

    def test_complete_scoped_batch(self):
        self.assertEqual(self._batch_problems(self.lines), [], "complete scoped batch")

    def test_aggregate_pass_only(self):
        record = self._aggregate({"PASS": 2}, ["a", "b"], "PASS")
        self.assertEqual(_check_aggregate_problems(record, self.results[:2]), [],
                         "PASS-only aggregate should be PASS")

    def test_aggregate_fail_present(self):
        record = self._aggregate({"PASS": 2, "FAIL": 1}, ["a", "b", "c"], "FAIL")
        self.assertEqual(_check_aggregate_problems(record, self.results), [],
                         "aggregate with a failing result should be FAIL")

    def test_aggregate_budget(self):
        record = self._aggregate({"BUDGET": 1}, ["a"], "BLOCKED")
        self.assertEqual(_check_aggregate_problems(record, [{"id": "a", "status": "BUDGET"}]), [],
                         "BUDGET aggregate should be BLOCKED")

    def test_aggregate_unknown(self):
        record = self._aggregate({"UNKNOWN": 1}, ["a"], "INCOMPLETE")
        self.assertEqual(_check_aggregate_problems(record, [{"id": "a", "status": "UNKNOWN"}]), [],
                         "UNKNOWN aggregate should be INCOMPLETE")

    def test_aggregate_empty(self):
        record = self._aggregate({}, [], "INCOMPLETE", executed=False)
        self.assertEqual(_check_aggregate_problems(record, []), [],
                         "empty aggregate should be INCOMPLETE with executed False")


class EvidenceHonestyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _install_private_root(self, self.tmp.name)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        open(os.path.join(self.root, "Canary.pbip"), "w", encoding="utf-8").close()
        self.ws = Workspace(self.root)
        self.project = Project(self.ws, "Canary")
        os.makedirs(self.ws.mirror, exist_ok=True)
        self.outside = tempfile.TemporaryDirectory()
        self.addCleanup(self.outside.cleanup)
        self.packets = []
        self.accepts = []

    def _write_log(self, text: str) -> str:
        from pbz import dpapi
        trailing = text.endswith("\n")
        pieces = text[:-1].split("\n") if trailing else text.split("\n")
        if text == "":
            pieces = []
        dicts = {}
        for index, piece in enumerate(pieces):
            if not piece.strip():
                continue
            try:
                obj = json.loads(piece)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict):
                dicts[index] = obj
        if dicts:
            key = dpapi.load_key(self.ws.private)
            prev = evidence._anchor(self.ws)
            for index, obj in dicts.items():
                clean = evidence._nocr(obj)
                clean.pop("chain_mac", None)
                clean["chain_prev"] = prev
                clean["chain_mac"] = evidence._mac(key, prev, clean)
                prev = clean["chain_mac"]
                pieces[index] = json.dumps(clean, ensure_ascii=False)
            text = "\n".join(pieces) + ("\n" if trailing else "")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        with open(path, "wb") as handle:
            handle.write(text.encode("utf-8"))
        return path

    def _fill_log_near_cap(self, reserve: int = 80) -> str:
        """Grow a chained evidence.jsonl to just under the 1 MiB cap."""
        from pbz import dpapi

        key = dpapi.load_key(self.ws.private)
        prev = evidence._anchor(self.ws)
        lines: list[str] = []
        nbytes = 0
        recent = (dt.date.today() - dt.timedelta(days=1)).isoformat() + "T03:04:05"
        base = {"ts": recent, "project": "Canary", "verb": "validate", "mirror_rev": M, "real_rev": R,
                "stage": "PARSED", "scope": "validate", "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}
        while True:
            clean = evidence._nocr(dict(base))
            clean.pop("chain_mac", None)
            clean["chain_prev"] = prev
            clean["chain_mac"] = evidence._mac(key, prev, clean)
            prev = clean["chain_mac"]
            line = json.dumps(clean, ensure_ascii=False) + "\n"
            encoded = line.encode("utf-8")
            if nbytes + len(encoded) > evidence.LOG_CAP - reserve:
                break
            lines.append(line)
            nbytes += len(encoded)
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        with open(path, "wb") as handle:
            handle.write("".join(lines).encode("utf-8"))
        return path

    def _review(self, accept=False, changes=None, unsafe=False):
        def packet(ws, alias, text, folder):
            self.packets.append(text)
            return "pbz-workspace/REVIEW.md"

        def accepted(*args, **kwargs):
            self.accepts.append(args)
            return False

        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.changes.run", return_value=changes or {"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet", side_effect=packet), \
             patch("pbz.handoff.accept_generated", side_effect=accepted), \
             patch("pbz.cli._is_human", return_value=True):
            return evidence.review(self.ws, self.project, accept=accept, unsafe=unsafe)

    def _rendered(self, out) -> str:
        return json.dumps(out, ensure_ascii=False) + "\n".join(self.packets)

    def test_a_evidence_6_acceptance_reuses_append_traversal(self):
        row = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        path = Path(self._write_log((row + "\n") * 200))
        before = path.read_bytes()
        fixed = dt.datetime.fromisoformat(TS)
        with patch.object(evidence.dt, "datetime", wraps=dt.datetime) as clock, \
                patch.object(evidence, "_read_log", wraps=evidence._read_log) as read_log, \
                patch.object(evidence, "_chain_ok", wraps=evidence._chain_ok) as chain_ok, \
                patch.object(evidence, "_recover_prune", wraps=evidence._recover_prune) as recover:
            clock.now.return_value = fixed
            out = self._review(accept=True)
        self.assertEqual(out["coverage"]["human_visual_review"], "CURRENT")
        self.assertEqual(len(self.accepts), 1)
        self.assertEqual(len(self.packets), 1)
        self.assertTrue(path.read_bytes().startswith(before))
        self.assertEqual(evidence.verify_chain(self.ws)["records"], 201)
        with self.subTest(metric="ledger reads and recovery"):
            self.assertEqual((read_log.call_count, recover.call_count), (2, 2))
        with self.subTest(metric="chain validations"):
            self.assertLessEqual(chain_ok.call_count, 405)

    def test_a_evidence_6_acceptance_matches_post_append_reader(self):
        from contextlib import ExitStack
        from itertools import product

        class FixedDate(dt.date):
            @classmethod
            def today(cls):
                return cls(2026, 1, 3)

        class FixedDatetime(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 1, 3, 3, 4, 5, tzinfo=tz)

        row = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        old_row = _line("validate", "PARSED", "validate",
                        {"errors": 0, "warnings": 0, "outcome": "PASS"}, ts="2020-01-02T03:04:05")
        unsafe_row = _line("review --accept", "UNSAFE_ACCEPTED", "review:--accept", {"accepted": True})
        state = Path(self.ws.pbz_dir)
        real_append = evidence._append_lines
        verified_tip = evidence._verified_tip
        prune_lines = {"prune-junk": b"junk\n", "prune-unchained": b"{}\n"}
        prune_fixtures = ("prune", "pending-prune", *prune_lines)

        def ledger():
            paths = [state / name for name in (
                "evidence.jsonl", "evidence.chain.json", "evidence.legacy-migration.json",
            )]
            paths.extend((state / "evidence.d").glob("*.jsonl"))
            return {p.relative_to(state): p.read_bytes() for p in paths if p.is_file()}

        def restore(files):
            for path in ledger():
                (state / path).unlink()
            for path, data in files.items():
                destination = state / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)

        def run(reference, unsafe, foreign, expect_fallback=False):
            self.accepts.clear()
            self.packets.clear()
            check_name = "_chain_macs" if unsafe else "_accepted_macs"
            check = getattr(evidence, check_name)
            intervened = []

            def intervene(ws):
                intervened.append(foreign)
                if foreign == "none":
                    return
                record = json.loads(old_row if foreign == "prune" else row)
                record["project"] = "ForeignFixture"
                if foreign == "prune":
                    with patch.object(evidence, "_prune", return_value=None):
                        real_append(ws, [record])
                    self.assertEqual(evidence.prune(ws)["pruned_segments"], 1)
                elif foreign == "rotation":
                    real_append(ws, [record])
                    evidence._rotate(ws)
                else:
                    real_append(ws, [record])

            def post_append(ws, **kwargs):
                if reference and not intervened:
                    intervene(ws)
                return check(ws, **kwargs)

            def append(ws, entries):
                if foreign == "prune":
                    with patch.object(evidence, "_prune", return_value=None):
                        info = real_append(ws, entries)
                else:
                    info = real_append(ws, entries)
                if expect_fallback:
                    self.assertIsNone(info)
                if not reference:
                    intervene(ws)
                    return info
                # Force review through the original post-append reader on green too.
                return None

            with patch.object(evidence, "_append_lines", side_effect=append), \
                    patch.object(evidence, check_name, side_effect=post_append):
                try:
                    out = self._review(accept=True, unsafe=unsafe)
                except PbzError as exc:
                    out = (exc.code, exc.detail)
            return out, tuple(self.accepts), tuple(self.packets), ledger(), intervened

        cases = [
            (fixture, False, False, unsafe, "none")
            for fixture, unsafe in product(
                ("clean", "unsafe-history", "legacy", "active-junk", "active-array",
                 "active-unchained", "segment-junk", "segment-array", "segment-unchained",
                 "invalid-link", *prune_fixtures), (False, True))
        ]
        cases.extend(("clean", True, False, unsafe, "none") for unsafe in (False, True))
        cases.extend(("unterminated", migrated, rotate, unsafe, "none")
                     for migrated, rotate, unsafe in product((False, True), repeat=3))
        cases.extend((fixture, True, rotate, unsafe, "none")
                     for fixture, rotate in (("prune-anchor", False), ("blank-suffix", True))
                     for unsafe in (False, True))
        cases.extend(("clean", False, rotate, False, foreign)
                     for foreign, rotate in (("append", False), ("prune", False), ("rotation", False)))
        with patch.object(evidence.dt, "date", FixedDate), \
                patch.object(evidence.dt, "datetime", FixedDatetime):
            for fixture, migrated, rotate, unsafe, foreign in cases:
                with self.subTest(fixture=fixture, migrated=migrated, rotate=rotate,
                                  unsafe=unsafe, foreign=foreign):
                    restore({})
                    first = old_row if fixture in prune_fixtures or foreign == "prune" else row
                    path = Path(self._write_log(first + "\n"))
                    if migrated:
                        path.write_text(row + "\n", encoding="utf-8")
                        with patch("pbz.cli._is_human", return_value=True):
                            self.assertEqual(evidence.migrate_legacy(self.ws)["result"], "MIGRATED")
                        if fixture == "blank-suffix":
                            path.write_bytes(path.read_bytes() + b" " * 512 + b"\n")
                        else:
                            real_append(self.ws, [json.loads(row)])
                    if fixture == "prune-anchor":
                        segment = state / "evidence.d/0001.jsonl"
                        segment.parent.mkdir(exist_ok=True)
                        segment.write_bytes(b"\n")
                    if fixture == "unterminated":
                        path.write_bytes(path.read_bytes().removesuffix(b"\n"))
                    elif fixture == "unsafe-history":
                        real_append(self.ws, [json.loads(unsafe_row)])
                    elif fixture == "invalid-link":
                        path.write_bytes(path.read_bytes().replace(b'"warnings": 0', b'"warnings": 1'))
                    elif fixture == "legacy":
                        path.write_bytes(path.read_bytes() + row.encode() + b"\n")
                    elif fixture.startswith(("active-", "segment-")):
                        malformed = {"junk": b"junk", "array": b"[]", "unchained": b"{}"}
                        path.write_bytes(path.read_bytes() + malformed[fixture.split("-")[1]] + b"\n")
                        if fixture.startswith("segment-"):
                            evidence._rotate(self.ws)
                    elif fixture in prune_fixtures or foreign == "prune":
                        if fixture in prune_lines:
                            path.write_bytes(path.read_bytes() + prune_lines[fixture])
                        evidence._rotate(self.ws)
                        with patch.object(evidence, "_prune", return_value=None):
                            real_append(self.ws, [json.loads(row)])
                        if fixture == "pending-prune":
                            with patch.object(evidence.os, "remove", side_effect=OSError("fixture interruption")):
                                with self.assertRaises(PbzError):
                                    evidence.prune(self.ws)
                    initial = ledger()
                    with ExitStack() as stack:
                        if rotate:
                            stack.enter_context(patch.object(evidence, "LOG_CAP", path.stat().st_size + 10))
                        if fixture == "prune-anchor":
                            # Migration skips blank segments. Give this one a synthetic age
                            # so the real prune writes the retained genesis anchor.
                            stack.enter_context(patch.object(evidence, "_newest_day", return_value="2020-01-02"))
                        if fixture in prune_lines:
                            # Keep the defect visible to append and readers while
                            # allowing the real prune to remove the synthetic segment.
                            suffix = prune_lines[fixture].decode()
                            stack.enter_context(patch.object(
                                evidence, "_verified_tip",
                                side_effect=lambda key, prev, text: verified_tip(
                                    key, prev, text.removesuffix(suffix)),
                            ))
                        expect_fallback = fixture in ("prune-anchor", "blank-suffix", *prune_lines)
                        reference = run(True, unsafe, foreign, expect_fallback)
                        restore(initial)
                        actual = run(False, unsafe, foreign, expect_fallback)
                    self.assertEqual(actual, reference)
                    out, handoffs, packets, files, intervened = reference
                    if fixture in ("active-junk", "invalid-link"):
                        self.assertEqual(out[0], "REFUSED")
                        self.assertEqual((handoffs, packets, files, intervened), ((), (), initial, []))
                    else:
                        self.assertEqual(len(packets), 1)
                        self.assertEqual(intervened, [foreign])
                        if fixture in (*prune_fixtures, "prune-anchor") or foreign == "prune":
                            self.assertIn(Path("evidence.chain.json"), files)
                            self.assertNotIn(Path("evidence.d/0001.jsonl"), files)
                        if rotate or foreign == "rotation":
                            self.assertIn(Path("evidence.d/0001.jsonl"), files)
                        accepted = (fixture not in ("legacy", "active-array", "active-unchained",
                                                    "segment-junk", "segment-array", "segment-unchained",
                                                    "blank-suffix")
                                    and (fixture != "unterminated" or migrated or rotate))
                        self.assertEqual(len(handoffs), int(accepted and not unsafe))
                        stage = "UNSAFE_ACCEPTED" if unsafe else "HUMAN_ACCEPTED"
                        current = any(item["stage"] == stage and item["status"] == "CURRENT"
                                      for item in out["evidence"])
                        self.assertEqual(current, accepted)

    def test_returned_no_history_marks_edits_unknown(self):
        # A-evidence-3: a returned NO_HISTORY result is not a clean state.
        out = self._review(changes={"result": "NO_HISTORY"})
        self.assertTrue(out["edits_unknown"])
        self.assertFalse(out["pending_edits"])
        clean = self._review(changes={"result": "UNCHANGED", "model": [], "report": []})
        self.assertFalse(clean["edits_unknown"])
        self.assertFalse(clean["pending_edits"])

    def test_newest_event_follows_ledger_order_not_dict_position(self):
        # A-evidence-4: scope order A, B, A must display the last A as newest.
        health = {"health_errors": 0, "unprocessed_tables": 0,
                  "outcome": "PASS", "executed": True}
        check = {"checks": {"PASS": 1}, "ids": [], "outcome": "PASS",
                 "executed": True}
        lines = [
            _line("health", "EXECUTED", "health", health,
                  ts="2026-01-02T03:04:05"),
            _line("check", "EXECUTED", "check", check,
                  ts="2026-01-02T03:06:05"),
            _line("health", "EXECUTED", "health", health,
                  ts="2026-01-02T03:05:05"),
        ]
        self._write_log("\n".join(lines) + "\n")
        out = self._review()
        executed = next(e for e in out["evidence"] if e["stage"] == "EXECUTED")
        self.assertEqual(executed["verb"], "health")
        self.assertEqual(executed["when"], "2026-01-02T03:05:05")

    def test_missing_log_is_not_run_and_accept_creates_it(self):
        out = self._review()
        self.assertTrue(out["evidence"])
        self.assertTrue(all(item["status"] == "NOT_RUN" for item in out["evidence"]))
        self.assertFalse(os.path.lexists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))
        accepted = self._review(accept=True)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        self.assertTrue(os.path.isfile(path))
        body = open(path, encoding="utf-8").read()
        self.assertNotIn("\r", body)
        self.assertIn("HUMAN_ACCEPTED", body)
        human = [item for item in accepted["evidence"] if item["stage"] == "HUMAN_ACCEPTED"][0]
        self.assertEqual(human["items"][0]["scope"], "review:--accept")
        self.assertEqual(human["items"][0]["summary"], {"accepted": True})

    def test_no_pbz_directory_is_not_run(self):
        out = self._review()
        self.assertTrue(all(item["status"] == "NOT_RUN" for item in out["evidence"]))
        self.assertEqual(self.accepts, [])

    def _assert_surfaces(self, out, packet, shapes):
        expected = {(stage, scope): {"scope": scope, "status": "CURRENT", "verb": verb,
                                     "when": TS, "summary": summary}
                    for verb, stage, scope, summary in shapes}
        items = [(entry["stage"], item) for entry in out["evidence"] for item in entry["items"]]
        self.assertEqual(len(items), len(expected))
        self.assertEqual({(stage, item["scope"]): item for stage, item in items}, expected)

        stages, section = packet.split("### Evidence by scope", 1)
        # Unicode line separators can occur inside a scope. Only LF ends a row.
        rows = [line for line in section.split("## Coverage", 1)[0].split("\n")
                if line.startswith("| ") and not line.startswith("| Stage | Scope |")]
        want = {f"| {stage} | {scope} | CURRENT | {summary.get('outcome', 'UNKNOWN')} |"
                for verb, stage, scope, summary in shapes}
        self.assertEqual(set(rows), want)
        self.assertEqual(len(rows), len(want))
        for verb, stage, scope, summary in shapes:
            if sum(key[0] == stage for key in expected) == 1:
                cell = json.dumps(summary, ensure_ascii=False)
                self.assertIn(f"| {stage} | CURRENT | {verb} | {TS} | {cell} |", stages.split("\n"))

    def test_round_trip_shapes_are_record_exact_per_surface(self):
        # Distinct stage and scope keys only. Collisions are exercised below.
        shapes = [
            ("validate", "PARSED", "validate", {"errors": 0, "warnings": 1, "outcome": "PASS"}),
            ("push", "BOUND", "push", {"result": "PUSHED", "errors": 0, "tom": True,
                                       "validation": {"tom": "PASS", "report_schema": "PASS"}, "outcome": "PASS"}),
            ("push", "LOADED", "desktop:reload", {"action": "reload", "ready": True, "outcome": "PASS"}),
            ("desktop open", "LOADED", "desktop:open", {"action": "open", "ready": False, "outcome": "INCOMPLETE"}),
            ("health", "EXECUTED", "health", {"health_errors": 1, "unprocessed_tables": 0, "outcome": "FAIL", "executed": True}),
            ("check", "EXECUTED", "check", {"checks": {"ERROR:SYNTAX": 1, "PASS": 2}, "ids": [None, "c 1.2"],
                                            "outcome": "FAIL", "executed": True}),
            ("check", "EXECUTED", "check:c 1.2", {"id": "c 1.2", "status": "PASS", "outcome": "PASS", "executed": True}),
            ("check", "EXECUTED", "check:?", {"id": None, "status": "PASS", "outcome": "PASS", "executed": True}),
            ("snapshot compare", "EXECUTED", "snapshot:compare",
             {"snapshot": "base snap", "queries": {"SAME": 1}, "outcome": "PASS", "executed": True}),
            ("snapshot compare", "EXECUTED", "snapshot:snap name.v1:q 1.2",
             {"snapshot": "snap name.v1", "id": "q 1.2", "result": "SAME", "outcome": "PASS", "executed": True}),
            ("smoke", "EXECUTED", "smoke", {"smoke": {"PASS": 1}, "partial_filters": False, "outcome": "PASS", "executed": True}),
            ("smoke", "EXECUTED", "smoke:P& (1).x",
             {"page": "P& (1).x", "smoke": {"PASS": 1}, "partial_filters": False,
              "coverage": "QUERY_ONLY", "outcome": "PASS", "executed": True}),
            ("synth-test run", "SYNTHETIC", "synth-test:golden name",
             {"test": "golden name", "result": "NOT_COMPARABLE", "outcome": "INCOMPLETE"}),
            ("handoff", "HANDOFF", "handoff", {"file": "HANDOFF.md", "outcome": "GENERATED"}),
        ]
        lines = [_line(*shape) for shape in shapes]
        lines.append(_line("review --accept", "HUMAN_ACCEPTED", None, {"accepted": True}))
        self._write_log("\n".join(lines) + "\n")
        out = self._review()
        self.assertNotIn("result", out)
        rendered = self._rendered(out)
        for verb, stage, scope, summary in shapes:
            self.assertIn(json.dumps(summary, ensure_ascii=False), rendered)
        human = [item for item in out["evidence"] if item["stage"] == "HUMAN_ACCEPTED"][0]
        self.assertEqual(human["items"][0]["scope"], "review:--accept")
        self.assertEqual(human["items"][0]["summary"], {"accepted": True})

        shapes.append(("review --accept", "HUMAN_ACCEPTED", "review:--accept", {"accepted": True}))
        packet = self.packets[-1]
        self._assert_surfaces(out, packet, shapes)

        # T32-1: all three corruptions escape the combined substring check.
        swapped = copy.deepcopy(out)
        items = {i["scope"]: i for e in swapped["evidence"] for i in e["items"]}
        check, smoke = items["check"], items["smoke"]
        check["summary"], smoke["summary"] = smoke["summary"], check["summary"]
        missing = copy.deepcopy(out)
        parsed = next(e for e in missing["evidence"] if e["stage"] == "PARSED")
        del parsed["items"][0]["summary"]
        shortened = packet.replace("| EXECUTED | check | CURRENT | FAIL |", "")
        for mutant, body in ((swapped, packet), (out, shortened), (missing, packet)):
            combined = json.dumps(mutant, ensure_ascii=False) + body
            for _, _, _, summary in shapes:
                self.assertIn(json.dumps(summary, ensure_ascii=False), combined)
            with self.assertRaises(AssertionError):
                self._assert_surfaces(mutant, body, shapes)

    def test_blocked_health_shape_round_trips_alone(self):
        summary = {"outcome": "BLOCKED", "status": "BUDGET", "executed": False}
        self._write_log(_line("health", "EXECUTED", "health", summary) + "\n")
        out = self._review()
        self._assert_surfaces(out, self.packets[-1], [("health", "EXECUTED", "health", summary)])
        self.assertIn(json.dumps(summary, ensure_ascii=False), self._rendered(out))

    def test_blocked_snapshot_save_and_null_fallback_scopes(self):
        blocked = _line("snapshot save", "EXECUTED", "snapshot:save",
                        {"outcome": "BLOCKED", "status": "UNSUPPORTED", "executed": False})
        check_q = _line("check", "EXECUTED", "check:?",
                        {"id": None, "status": "PASS", "outcome": "PASS", "executed": True})
        check_none = _line("check", "EXECUTED", "check:None",
                           {"id": None, "status": "PASS", "outcome": "PASS", "executed": True})
        self._write_log("\n".join([blocked, check_q]) + "\n")
        out = self._review()
        scopes = {i["scope"] for stage in out["evidence"] for i in stage.get("items", [])}
        self.assertIn("snapshot:save", scopes)
        self.assertIn("check:?", scopes)
        self.packets.clear()
        self._write_log(check_none + "\n")
        out2 = self._review()
        scopes2 = {i["scope"] for stage in out2["evidence"] for i in stage.get("items", [])}
        self.assertIn("check:None", scopes2)

    def test_producer_record_round_trips_through_review(self):
        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R):
            evidence.record(self.ws, self.project, "validate", None,
                            {"errors": [], "warnings": [], "ok": True})
            evidence.record(self.ws, self.project, "snapshot", "save",
                            {"result": "UNSUPPORTED", "status": "UNSUPPORTED"})
            evidence.record(self.ws, self.project, "check", None,
                            {"ok": True, "results": [{"id": None, "status": "PASS"}]})
        out = self._review()
        self.assertNotIn("skipped", out)
        scopes = {i["scope"] for stage in out["evidence"] for i in stage.get("items", [])}
        self.assertIn("validate", scopes)
        self.assertIn("snapshot:save", scopes)
        self.assertIn("check:None", scopes)

    def test_explicit_health_failure_with_ok_false_summarizes(self):
        for status in ("ERROR", "FAIL"):
            self.assertEqual(
                evidence.summarize("health", None, {"ok": False, "status": status}),
                ("EXECUTED", {"outcome": "FAIL", "status": status, "executed": False}))

    def test_explicit_health_failure_record_round_trips_through_review(self):
        summary = {"outcome": "FAIL", "status": "ERROR", "executed": False}
        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R):
            evidence.record(self.ws, self.project, "health", None,
                            {"ok": False, "status": "ERROR"})
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(len(open(path, encoding="utf-8").read().splitlines()), 1)
        out = self._review()
        self.assertNotIn("skipped", out)
        health = [item for stage in out["evidence"] for item in stage.get("items", [])
                  if item["scope"] == "health"]
        self.assertEqual(len(health), 1)
        self.assertEqual(health[0]["summary"], summary)

    def test_health_summary_controls_unchanged(self):
        self.assertEqual(
            evidence.summarize("health", None, {"status": "ERROR"}),
            ("EXECUTED", {"outcome": "FAIL", "status": "ERROR", "executed": False}))
        self.assertEqual(
            evidence.summarize("health", None, {"ok": False, "status": "BUDGET"}),
            ("EXECUTED", {"outcome": "BLOCKED", "status": "BUDGET", "executed": False}))
        self.assertIsNone(evidence.summarize("health", None, {"ok": False}))
        self.assertIsNone(evidence.summarize(
            "health", None, {"ok": False, "errors": [{"object": "Sales"}]}))
        self.assertEqual(
            evidence.summarize("health", None, {"ok": True, "errors": [{"object": "Sales"}],
                                                "unprocessed_tables": []}),
            ("EXECUTED", {"health_errors": 1, "unprocessed_tables": 0,
                          "outcome": "FAIL", "executed": True}))
        self.assertIsNone(evidence.summarize(
            "check", None, {"ok": False, "results": [{"id": "a", "status": "PASS"}]}))
        self.assertIsNone(evidence.summarize(
            "smoke", None, {"ok": False, "summary": {"PASS": 1},
                            "visuals": [{"page": "P", "status": "PASS"}]}))

    def test_summary_rejects_malformed_row_collections_and_status_types(self):
        cases = [
            ("validate", {"ok": True, "findings": ["bad"]}),
            ("health", {"ok": True, "errors": {"bad": 1}, "unprocessed_tables": []}),
            ("health", {"ok": True, "errors": False, "unprocessed_tables": []}),
            ("health", {"ok": True, "errors": "", "unprocessed_tables": []}),
            ("health", {"ok": True, "errors": {}, "unprocessed_tables": []}),
            ("health", {"ok": True, "objects_in_error": False, "unprocessed_tables": []}),
            ("health", {"ok": True, "errors": [], "unprocessed_tables": False}),
            ("health", {"ok": True, "errors": [], "unprocessed_tables": ""}),
            ("health", {"ok": True, "errors": [], "unprocessed_tables": {}}),
            ("health", {"ok": True, "errors": [], "objects_in_error": False,
                        "unprocessed_tables": []}),
            ("check", {"ok": True, "results": ["bad"]}),
            ("smoke", {"ok": True, "summary": {"PASS": 1}, "visuals": ["bad"]}),
        ]
        for verb, out in cases:
            with self.subTest(verb=verb, out=out):
                try:
                    result = evidence.summarize(verb, None, out)
                except Exception as exc:
                    self.fail(f"malformed {verb} rows raised {type(exc).__name__}")
                self.assertIsNone(result)
        try:
            interactions = evidence.summarize(
                "interactions", None,
                {"ok": True, "stage": "STATIC_CONTRACT", "spec_digest": "s" + "a" * 12,
                 "results": [{"id": "synthetic", "status": []}]},
            )
        except Exception as exc:
            self.fail(f"malformed interaction status raised {type(exc).__name__}")
        self.assertEqual(interactions[1]["counts"], {"UNKNOWN": 1})
        try:
            scoped = evidence._scoped_summaries(
                "smoke", None,
                {"ok": True, "summary": {"PASS": 1}, "visuals": ["bad"]},
            )
        except Exception as exc:
            self.fail(f"malformed scoped smoke rows raised {type(exc).__name__}")
        self.assertEqual(scoped, [])
        self.assertEqual(
            evidence.summarize("health", None, {"ok": True, "errors": [],
                                                "objects_in_error": [{"object": "Sales"}],
                                                "unprocessed_tables": []}),
            ("EXECUTED", {"health_errors": 1, "unprocessed_tables": 0,
                          "outcome": "FAIL", "executed": True}))
        for verb, key, row in (("check", "results", {"id": "a", "status": "PASS"}),
                               ("snapshot", "queries", {"id": "a", "result": "SAME"})):
            self.assertEqual(
                evidence._scoped_summaries(verb, None, {"ok": True, key: [row, "bad"]}), [])
        self.assertEqual(
            evidence._scoped_summaries(
                "smoke", None,
                {"ok": True, "summary": {"PASS": 1},
                 "visuals": [{"page": "P", "status": "PASS"}, "bad"]}),
            [])

    def test_evidence_record_refuses_mixed_valid_invalid_batch_without_append(self):
        path = self._write_log(_line("validate", "PARSED", "validate",
                                     {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        with open(path, "rb") as handle:
            before = handle.read()
        events = [
            ("PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
            ("PARSED", "validate:bad", {"synthetic_unusable": True}),
        ]
        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.evidence._scoped_summaries", return_value=events), \
             patch("pbz.evidence._append_lines", wraps=evidence._append_lines) as append_lines:
            with self.assertRaises(PbzError) as caught:
                evidence.record(self.ws, self.project, "validate", None,
                                {"ok": True, "errors": [], "warnings": 0})
        append_lines.assert_not_called()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "UNUSABLE")
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_malformed_scope_revision_stage_sentinels_are_skipped(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        bad = [
            _line("validate", "PARSED", "wrong-scope", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
            _line("validate", "NOPE", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
            json.dumps({"ts": TS, "project": "Canary", "verb": "validate", "mirror_rev": "bad",
                        "real_rev": R, "stage": "PARSED", "scope": "validate",
                        "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}),
            json.dumps({"ts": TS, "project": "Canary", "verb": "validate", "mirror_rev": M,
                        "real_rev": "bad", "stage": "PARSED", "scope": "validate",
                        "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}),
            _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": SENTINEL}),
        ]
        self._write_log("\n".join([good] + bad) + "\n")
        out = self._review()
        self.assertEqual(out["result"], "INCOMPLETE")
        self.assertEqual(out["skipped"], len(bad))
        rendered = self._rendered(out)
        self.assertNotIn(SENTINEL, rendered)
        self.assertNotIn("wrong-scope", rendered)
        self.assertNotIn("NOPE", rendered)

    def test_unicode_line_separators_in_page_round_trip(self):
        for sep in ("\u2028", "\u2029"):
            self.packets.clear()
            page = f"Page{sep}One"
            scope = f"smoke:{page}"
            summary = {"page": page, "smoke": {"PASS": 1}, "partial_filters": False,
                       "coverage": "QUERY_ONLY", "outcome": "PASS", "executed": True}
            self._write_log(_line("smoke", "EXECUTED", scope, summary) + "\n")
            out = self._review()
            self.assertNotIn("result", out)
            self.assertNotIn("skipped", out)
            self._assert_surfaces(out, self.packets[-1], [("smoke", "EXECUTED", scope, summary)])
            rendered = self._rendered(out)
            self.assertIn(json.dumps(summary, ensure_ascii=False), rendered)
            smoke = [item for item in out["evidence"] if item["stage"] == "EXECUTED"][0]
            self.assertEqual(smoke["items"][0]["scope"], scope)
            self.assertEqual(smoke["items"][0]["summary"]["page"], page)

    def test_same_scope_keeps_latest_outcome_only(self):
        passed = {"errors": 0, "warnings": 0, "outcome": "PASS"}
        failed = {"errors": 1, "warnings": 0, "outcome": "FAIL"}
        first = _line("validate", "PARSED", "validate", passed)
        second = _line("validate", "PARSED", "validate", failed)
        for body, latest, keep, drop in (
            ("\n".join([first, second]) + "\n", failed, '"outcome": "FAIL"', '"outcome": "PASS"'),
            ("\n".join([second, first]) + "\n", passed, '"outcome": "PASS"', '"outcome": "FAIL"'),
        ):
            self.packets.clear()
            self._write_log(body)
            out = self._review()
            self._assert_surfaces(out, self.packets[-1], [("validate", "PARSED", "validate", latest)])
            rendered = self._rendered(out)
            self.assertIn(keep, rendered)
            self.assertNotIn(drop, rendered)
            parsed = [item for item in out["evidence"] if item["stage"] == "PARSED"][0]
            self.assertEqual(len(parsed["items"]), 1)

    def test_wrong_types_are_skipped_and_accept_still_works(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        bad = [
            json.dumps({"ts": TS, "project": "Canary", "verb": [], "mirror_rev": M, "real_rev": R,
                        "stage": "PARSED", "scope": "validate",
                        "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}),
            _line("push", "BOUND", "push", {"result": "PUSHED", "errors": 0, "tom": 1,
                                            "validation": {"tom": "PASS", "report_schema": "PASS"},
                                            "outcome": "PASS"}),
            _line("push", "BOUND", "push", {"result": "PUSHED", "errors": 0, "tom": True,
                                            "validation": {"tom": [], "report_schema": "PASS"},
                                            "outcome": "PASS"}),
            _line("desktop open", "LOADED", "desktop:open",
                  {"action": ["open"], "ready": True, "outcome": "PASS"}),
        ]
        self._write_log("\n".join([good] + bad) + "\n")
        out = self._review()
        self.assertEqual(out["result"], "INCOMPLETE")
        self.assertEqual(out["skipped"], len(bad))
        rendered = self._rendered(out)
        self.assertNotIn('"tom": 1', rendered)
        self.assertNotIn('"tom": []', rendered)
        accepted = self._review(accept=True)
        self.assertEqual(accepted["result"], "INCOMPLETE")
        self.assertEqual(accepted["skipped"], len(bad))
        self.assertTrue(self.accepts)

    def test_substituted_log_handle_is_not_read(self):
        path = self._write_log(_line("validate", "PARSED", "validate",
                                     {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        secret = os.path.join(self.outside.name, "other-evidence.jsonl")
        with open(secret, "wb") as handle:
            handle.write(b"CANARY-EVIDENCE")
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

            def close(self):
                self.raw.close()

        def swapped(target, *args, **kwargs):
            if os.path.normcase(str(target)) != os.path.normcase(path):
                return real_open(target, *args, **kwargs)
            return Guard(real_open(secret, *args, **kwargs))

        before_accepts = list(self.accepts)
        with patch("builtins.open", swapped):
            with self.assertRaises(PbzError) as caught:
                self._review(accept=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(reads["n"], 0)
        self.assertEqual(self.packets, [])
        self.assertEqual(self.accepts, before_accepts)
        self.assertEqual(open(secret, "rb").read(), b"CANARY-EVIDENCE")
        self.assertNotIn(b"HUMAN_ACCEPTED", open(path, "rb").read())

    def test_bad_lines_are_skipped_and_not_echoed(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        bad = [
            "[]",
            _line("check<script>", "EXECUTED", "check", {"checks": {}, "ids": [], "outcome": "PASS", "executed": False}),
            _line("snapshot purge", "EXECUTED", "snapshot:compare",
                  {"snapshot": "n", "queries": {}, "outcome": "PASS", "executed": False}),
            _line("push", "PARSED", "push", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
            _line("synth-test run", "SYNTHETIC", "synth-test:name",
                  {"test": "name", "result": SENTINEL, "outcome": "INCOMPLETE"}),
            _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}, ts=SENTINEL),
            json.dumps({"project": "Canary", "verb": "nope"}),
        ]
        other = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}, project="Other")
        self._write_log("\n".join([good, other] + bad) + "\n")
        out = self._review()
        self.assertEqual(out["result"], "INCOMPLETE")
        self.assertEqual(out["skipped"], len(bad))
        rendered = self._rendered(out)
        self.assertNotIn(SENTINEL, rendered)
        self.assertNotIn("check<script>", rendered)
        self.assertNotIn("snapshot purge", rendered)
        self.assertNotIn("Other", rendered)

    def test_other_project_alone_does_not_set_incomplete(self):
        other = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}, project="Other")
        self._write_log(other + "\n")
        out = self._review()
        self.assertNotIn("result", out)
        self.assertNotIn("skipped", out)

    def test_over_cap_refuses_before_packet_and_recovers_when_removed(self):
        path = self._write_log("x" * (evidence.LOG_CAP + 1))
        before = open(path, "rb").read()
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, evidence.OVER_CAP)
        self.assertNotIn(self.root, caught.exception.detail)
        self.assertEqual(open(path, "rb").read(), before)
        self.assertEqual(self.packets, [])
        self.assertEqual(self.accepts, [])
        os.remove(path)
        out = self._review()
        self.assertTrue(all(item["status"] == "NOT_RUN" for item in out["evidence"]))

    def test_exact_cap_appends_and_one_more_byte_refuses(self):
        payload = "a" * evidence.LOG_CAP
        append_checked(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), payload, root=self.ws.root, max_bytes=evidence.LOG_CAP)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        body = Path(path).read_bytes()
        self.assertEqual(len(body), evidence.LOG_CAP)
        self.assertNotIn(b"\r", body)
        with self.assertRaises(PbzError) as caught:
            append_checked(path, "b", root=self.ws.root, max_bytes=evidence.LOG_CAP)
        self.assertEqual(caught.exception.detail, "SIZE_CAP")
        self.assertEqual(os.path.getsize(path), evidence.LOG_CAP)

    # PKG-T4-03 T32-6
    def test_multibyte_encoded_cap_and_chained_review(self):
        cap = 1024 * 1024
        self.assertEqual(evidence.LOG_CAP, cap)

        def batch(padding):
            summary = {"errors": 0, "warnings": 0, "outcome": "PASS"}
            return [_line("validate", "PARSED", "validate", summary, project="Other" + padding),
                    _line("validate", "PARSED", "validate", summary)]

        path = Path(self._write_log("\n".join(batch("")) + "\n"))
        space = cap - path.stat().st_size
        padding = "é" * (space // 2) + "x" * (space % 2)
        path.unlink()
        # The whole stamped JSON record, including its LF, counts toward the cap.
        evidence._append_lines(self.ws, [json.loads(line) for line in batch(padding)])
        exact = path.read_bytes()
        self.assertEqual(len(exact), cap)
        self.assertIn("é".encode("utf-8"), exact)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        reviewed = self._review()
        self.assertNotEqual(reviewed.get("result"), "INCOMPLETE")
        self.assertTrue(any(item["status"] != "NOT_RUN" for item in reviewed["evidence"]))
        with self.assertRaises(PbzError) as caught:
            evidence._append_lines(self.ws, [json.loads(line) for line in batch(padding + "x")])
        self.assertEqual((caught.exception.code, caught.exception.detail), ("REFUSED", evidence.OVER_CAP))
        self.assertEqual(path.read_bytes(), exact)
        self.assertEqual(self._review()["evidence"], reviewed["evidence"])

        # Re-sign the over-cap record so only its byte size invalidates review.
        self._write_log("\n".join(batch(padding + "x")) + "\n")
        self.assertEqual(path.stat().st_size, cap + 1)
        packets = len(self.packets)
        with self.assertRaises(PbzError) as caught:
            self._review()
        self.assertEqual((caught.exception.code, caught.exception.detail), ("REFUSED", evidence.OVER_CAP))
        self.assertEqual(len(self.packets), packets)

    def test_growth_during_final_contained_refuses_cap(self):
        """Cap must use a fresh fstat after identity/containment, not a stale earlier size."""
        import pbz.common as common
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n"
        path = self._write_log(good)
        # Pad so one acceptance line would fit under cap unless growth is injected mid-check.
        pad = "x" * (evidence.LOG_CAP - os.path.getsize(path) - 40)
        with open(path, "ab") as handle:
            handle.write(pad.encode())
        before = open(path, "rb").read()
        real_contained = common._contained
        grown = {"n": 0}

        def grow(target, root):
            real_contained(target, root)
            if (os.path.normcase(str(target)) == os.path.normcase(path) and grown["n"] == 0):
                grown["n"] += 1
                with open(path, "ab") as handle:
                    handle.write(b"G" * 80)

        with patch("pbz.common._contained", side_effect=grow):
            with self.assertRaises(PbzError) as caught:
                self._review(accept=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, evidence.OVER_CAP)
        body = open(path, "rb").read()
        self.assertTrue(body.startswith(before))
        self.assertNotIn(b"HUMAN_ACCEPTED", body)
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])

    def test_accept_near_cap_rotates_and_keeps_segment_bytes(self):
        path = self._fill_log_near_cap(reserve=10)
        before = open(path, "rb").read()
        out = self._review(accept=True)
        segment = os.path.join(self.ws.pbz_dir, "evidence.d", "0001.jsonl")
        self.assertEqual(open(segment, "rb").read(), before)
        active = open(path, "rb").read()
        self.assertIn(b"HUMAN_ACCEPTED", active)
        self.assertLess(len(active), evidence.LOG_CAP)
        self.assertTrue(self.accepts)
        self.assertTrue(self.packets)
        self.assertEqual(out["coverage"]["human_visual_review"], "CURRENT")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_growth_past_cap_between_read_and_accept_appends_nothing(self):
        path = self._write_log(_line("validate", "PARSED", "validate",
                                    {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        before = Path(path).read_bytes()
        real = evidence._append_lines

        def grow(ws, entries):
            with open(path, "ab") as handle:
                handle.write(b"Q" * evidence.LOG_CAP)
            return real(ws, entries)

        with patch("pbz.evidence._append_lines", side_effect=grow):
            with self.assertRaises(PbzError) as caught:
                self._review(accept=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])
        body = Path(path).read_bytes()
        self.assertTrue(body.startswith(before))
        self.assertNotIn(b"HUMAN_ACCEPTED", body)

    def test_under_cap_growth_is_not_rendered(self):
        path = self._write_log(_line("validate", "PARSED", "validate",
                                    {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        real = evidence._append_lines

        def grow(ws, entries):
            with open(path, "ab") as handle:
                handle.write((json.dumps({"legacy": SENTINEL}) + "\n").encode())
            return real(ws, entries)

        with patch("pbz.evidence._append_lines", side_effect=grow):
            out = self._review(accept=True)
        self.assertIn(SENTINEL.encode(), open(path, "rb").read())
        self.assertNotIn(SENTINEL, self._rendered(out))
        self.assertIn("HUMAN_ACCEPTED", open(path, encoding="utf-8").read())

    def test_created_log_between_read_and_accept_is_preserved(self):
        real = evidence._append_lines
        injected = b'{"legacy": "injected-line"}\n'

        def create(ws, entries):
            os.makedirs(self.ws.pbz_dir, exist_ok=True)
            path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
            with open(path, "wb") as handle:
                handle.write(injected)
            return real(ws, entries)

        with patch("pbz.evidence._append_lines", side_effect=create):
            self._review(accept=True)
        body = open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), "rb").read()
        self.assertTrue(body.startswith(injected))
        self.assertIn(b"HUMAN_ACCEPTED", body)

    def test_junction_after_makedirs_creates_nothing_outside(self):
        from _junction import make_junction
        external = self.outside.name
        real_makedirs = os.makedirs

        def swap(path, exist_ok=False):
            real_makedirs(path, exist_ok=exist_ok)
            if os.path.basename(path) == ".pbz":
                os.rmdir(path)
                make_junction(self, path, external)

        with patch("os.makedirs", side_effect=swap):
            with self.assertRaises(PbzError) as caught:
                evidence._append_lines(self.ws, [{"ts": TS}])
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(list(Path(external).iterdir()), [])

    def test_junction_and_hardlink_refuse_before_packet(self):
        from _junction import make_junction
        external = os.path.join(self.outside.name, "store")
        os.makedirs(external)
        canary = os.path.join(external, "evidence.jsonl")
        with open(canary, "wb") as handle:
            handle.write(b"CANARY")
        make_junction(self, self.ws.pbz_dir, external)
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(canary, "rb").read(), b"CANARY")
        self.assertEqual(self.packets, [])
        os.remove(self.ws.pbz_dir) if os.path.islink(self.ws.pbz_dir) else None

    def test_hardlinked_log_refuses_and_check_is_not_recorded(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        outside = os.path.join(self.outside.name, "evidence.jsonl")
        with open(outside, "wb") as handle:
            handle.write(b"EXTERNAL\n")
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        try:
            os.link(outside, path)
        except OSError:
            self.skipTest("hardlink is unavailable")
        with self.assertRaises(PbzError) as caught:
            self._review()
        self.assertIn(caught.exception.code, ("UNSAFE_PATH", "REFUSED"))
        self.assertEqual(open(outside, "rb").read(), b"EXTERNAL\n")
        self.assertEqual(self.packets, [])
        primary = {"verb": "check", "ok": True, "results": [
            {"id": "a", "status": "PASS"}, {"id": "b", "status": "PASS"}, {"id": "c", "status": "FAIL"}]}
        spec = json.dumps({"checks": [{"id": "a"}]})
        with patch("pbz.checks.run_checks", return_value=primary), \
             patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                old = os.getcwd()
                os.chdir(self.root)
                try:
                    cli.main(["check", "--spec", spec])
                finally:
                    os.chdir(old)
        emitted = json.loads(buf.getvalue())
        self.assertEqual(emitted["results"], primary["results"])
        self.assertEqual(emitted.get("evidence_status"), "NOT_RECORDED")
        self.assertEqual(open(outside, "rb").read(), b"EXTERNAL\n")

    def test_near_cap_check_batch_rotates_and_records(self):
        path = self._fill_log_near_cap(reserve=80)
        before = open(path, "rb").read()
        self.assertLess(len(before), evidence.LOG_CAP)
        primary = {"verb": "check", "ok": True, "results": [
            {"id": "a", "status": "PASS"}, {"id": "b", "status": "PASS"}, {"id": "c", "status": "FAIL"}]}
        with patch("pbz.checks.run_checks", return_value=primary), \
             patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                old = os.getcwd()
                os.chdir(self.root)
                try:
                    cli.main(["check", "--spec", "{}"])
                finally:
                    os.chdir(old)
        emitted = json.loads(buf.getvalue())
        self.assertEqual(emitted["results"], primary["results"])
        self.assertNotEqual(emitted.get("evidence_status"), "NOT_RECORDED")
        segment = os.path.join(self.ws.pbz_dir, "evidence.d", "0001.jsonl")
        self.assertEqual(open(segment, "rb").read(), before)
        active = open(path, encoding="utf-8").read()
        self.assertIn('"verb": "check"', active)
        self.assertEqual(_check_batch_problems(active, primary["results"]), [])
        self.assertLess(len(active.encode("utf-8")), evidence.LOG_CAP)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

        stage, summary = evidence.summarize("check", None, primary)
        aggregate = {"stage": stage, "verb": "check", "scope": "check", "summary": summary}
        self.assertEqual(_check_aggregate_problems(aggregate, primary["results"]), [])

        executed = next(stage for stage in self._review()["evidence"] if stage["stage"] == "EXECUTED")
        self.assertCountEqual(
            [(item["scope"], item["verb"], item["status"], item["summary"]) for item in executed["items"]],
            [(f"check:{check_id}", "check", "CURRENT",
              dict(id=check_id, status=status, outcome=status, executed=True))
             for check_id, status in (("a", "PASS"), ("b", "PASS"), ("c", "FAIL"))],
        )
        self.assertEqual(executed["summary"],
                         {"scopes": 3, "current_scopes": 3, "outcomes": {"PASS": 2, "FAIL": 1}})

    def test_skipped_lines_still_accept(self):
        self._write_log("[]\n" + _line("validate", "PARSED", "validate",
                                       {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        out = self._review(accept=True)
        self.assertEqual(out["result"], "INCOMPLETE")
        self.assertEqual(out["skipped"], 2)
        self.assertEqual(self.accepts, [])
        self.assertIn("HUMAN_ACCEPTED", open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), encoding="utf-8").read())

    def test_suggested_junction_appends_nothing(self):
        from _junction import make_junction
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        external = os.path.join(self.outside.name, "snaps")
        os.makedirs(external)
        canary = os.path.join(external, "kept.txt")
        with open(canary, "wb") as handle:
            handle.write(b"SNAP")
        make_junction(self, os.path.join(self.ws.pbz_dir, "snapshots"), external)
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(canary, "rb").read(), b"SNAP")
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])
        self.assertFalse(os.path.lexists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))

    def test_suggested_synth_tests_junction_appends_nothing(self):
        from _junction import make_junction
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        external = os.path.join(self.outside.name, "goldens")
        os.makedirs(external)
        canary = os.path.join(external, "kept.txt")
        with open(canary, "wb") as handle:
            handle.write(b"SYN")
        make_junction(self, os.path.join(self.ws.pbz_dir, "synth-tests"), external)
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(canary, "rb").read(), b"SYN")
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])
        self.assertFalse(os.path.lexists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))

    def test_non_utf8_log_refuses_before_accept(self):
        path = self._write_log("")
        with open(path, "wb") as handle:
            handle.write(b"\xff\xfe{" + b"not-utf8")
        before = open(path, "rb").read()
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertIn(caught.exception.code, ("REFUSED", "UNSAFE_PATH"))
        self.assertEqual(open(path, "rb").read(), before)
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])

    def test_nested_array_line_refuses_accept(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        nested = "[" * 10000 + "0" + "]" * 10000
        self.assertLess(len(nested.encode()), evidence.LOG_CAP)
        path = self._write_log(nested + "\n" + good + "\n")
        before = Path(path).read_bytes()
        with self.assertRaises(PbzError) as caught:
            self._review(accept=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(Path(path).read_bytes(), before)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")
        self.assertEqual(self.accepts, [])
        self.assertEqual(self.packets, [])

    def test_hardlinked_synth_test_is_not_opened(self):
        os.makedirs(os.path.join(self.ws.pbz_dir, "synth-tests"), exist_ok=True)
        outside = os.path.join(self.outside.name, "golden.json")
        with open(outside, "wb") as handle:
            handle.write(b'{"secret":"OPENED"}')
        leaf = os.path.join(self.ws.pbz_dir, "synth-tests", "golden.json")
        try:
            os.link(outside, leaf)
        except OSError:
            self.skipTest("hardlink is unavailable")
        opened = []
        real = open

        def watch(path, *args, **kwargs):
            if os.path.normcase(str(path)) == os.path.normcase(leaf):
                opened.append(path)
            return real(path, *args, **kwargs)

        with patch("builtins.open", side_effect=watch):
            out = self._review(accept=True)
        self.assertEqual(opened, [])
        self.assertNotIn("golden", " ".join(out["suggested_tests"]))
        self.assertEqual(open(outside, "rb").read(), b'{"secret":"OPENED"}')
        self.assertTrue(self.accepts)

    def test_permission_error_is_refused(self):
        self._write_log("{}\n")
        real = open

        def boom(path, *args, **kwargs):
            if str(path).endswith("evidence.jsonl"):
                raise PermissionError("denied")
            return real(path, *args, **kwargs)

        with patch("builtins.open", side_effect=boom):
            with self.assertRaises(PbzError) as caught:
                self._review()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotEqual(caught.exception.code, "LOCAL_STATE_UNAVAILABLE")
        self.assertEqual(self.packets, [])

    def test_non_human_accept_writes_nothing(self):
        with patch("pbz.cli._is_human", return_value=False):
            with self.assertRaises(PbzError) as caught:
                evidence.review(self.ws, self.project, accept=True)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        self.assertFalse(os.path.lexists(os.path.join(self.ws.pbz_dir, "evidence.jsonl")))

    def test_crlf_batch_is_stored_as_lf(self):
        evidence._append_lines(self.ws, [{"k": "a\r\nb"}])
        with open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), "rb") as handle:
            body = handle.read()
        self.assertNotIn(b"\r", body)
        # LF record framing, asserted separately from the byte check: exactly
        # one LF-terminated line.
        self.assertTrue(body.endswith(b"\n"))
        self.assertEqual(body.count(b"\n"), 1)
        # Semantic normalization: JSON escaping alone would also hide the CR
        # byte, so decode the stored record and require the _nocr contract
        # value "a\nb" with no CR surviving in the decoded string.
        record = json.loads(body.decode("utf-8"))
        self.assertEqual(record["k"], "a\nb")
        self.assertNotIn("\r", record["k"])

    def test_verify_chain_breaks_on_object_without_chain_mac(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        path = self._write_log(good + "\n")
        unchained = json.dumps({"project": "Canary", "verb": "validate"}) + "\n"
        with open(path, "ab") as handle:
            handle.write(unchained.encode("utf-8"))
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "UNCHAINED")
        self.assertEqual(checked["records"], 1)

    def test_accepted_macs_stop_at_the_unchained_line(self):
        first = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        second = _line("health", "EXECUTED", "health",
                       {"health_errors": 0, "unprocessed_tables": 0, "outcome": "PASS", "executed": True})
        path = self._write_log(first + "\n" + second + "\n")
        lines = open(path, encoding="utf-8").read().splitlines()
        hole = json.dumps({"project": "Canary", "verb": "validate"})
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join([lines[0], hole, lines[1]]) + "\n")
        macs = evidence._accepted_macs(self.ws)
        self.assertIn(json.loads(lines[0])["chain_mac"], macs)
        self.assertNotIn(json.loads(lines[1])["chain_mac"], macs)
        loaded, _skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(len(loaded), 1)

    def test_verify_chain_skips_blank_lines_between_chained_records(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        second = _line("health", "EXECUTED", "health",
                       {"health_errors": 0, "unprocessed_tables": 0, "outcome": "PASS", "executed": True})
        self._write_log("\n".join([good, "", second]) + "\n")
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "OK")
        self.assertEqual(checked["records"], 2)

    @staticmethod
    def _changed(n: int) -> dict:
        model = [{"kind": "column", "table": "Sales", "name": f"C{i:03d}", "status": "changed",
                  "props": [{"prop": "description"}]} for i in range(n)]
        return {"result": "CHANGED", "model": model, "report": []}

    def test_changes_past_cap_disclose_total_and_truncation(self):
        out = self._review(changes=self._changed(305))
        self.assertEqual(len(out["changes"]), 300)
        self.assertEqual(out["changes_total"], 305)
        self.assertIs(out["changes_truncated"], True)

    def test_changes_at_cap_are_not_truncated(self):
        out = self._review(changes=self._changed(300))
        self.assertEqual(len(out["changes"]), 300)
        self.assertEqual(out["changes_total"], 300)
        self.assertIs(out["changes_truncated"], False)

    def test_skipped_entries_render_incomplete_section(self):
        good = _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"})
        bad = [_line("validate", "NOPE", "validate", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
               _line("validate", "PARSED", "wrong-scope", {"errors": 0, "warnings": 0, "outcome": "PASS"}),
               _line("validate", "PARSED", "validate", {"errors": 0, "warnings": 0, "outcome": SENTINEL})]
        self._write_log("\n".join([good] + bad) + "\n")
        out = self._review()
        self.assertEqual(out["result"], "INCOMPLETE")
        self.assertEqual(out["skipped"], 3)
        packet = self.packets[-1]
        self.assertIn("## Incomplete evidence", packet)
        section = packet.split("## Incomplete evidence", 1)[1].split("\n## ", 1)[0]
        self.assertRegex(section, r"\b3\b")
        self.assertIn("INCOMPLETE", section)
        self.assertNotIn(SENTINEL, packet)
        # Placement: directly after the revision header lines, before the Evidence section.
        self.assertLess(packet.index("Revision:"), packet.index("## Incomplete evidence"))
        self.assertLess(packet.index("## Incomplete evidence"), packet.index("## Evidence"))

    def test_incomplete_result_without_skips_renders_section(self):
        out = {"verb": "review", "project": "Canary", "revision": {"mirror": M, "real": R},
               "pending_edits": False, "edits_unknown": False, "classes": {}, "changes": [],
               "changes_total": 0, "changes_truncated": False,
               "next": [], "suggested_tests": [], "evidence": [],
               "coverage": {"external_consumers": "none registered", "human_visual_review": "NOT_RUN"},
               "result": "INCOMPLETE"}
        text = evidence._markdown(out, self.ws, self.project, [])
        self.assertIn("## Incomplete evidence", text)
        section = text.split("## Incomplete evidence", 1)[1].split("\n## ", 1)[0]
        self.assertIn("INCOMPLETE", section)
        # Placement: directly after the revision header lines.
        self.assertLess(text.index("Revision:"), text.index("## Incomplete evidence"))
        self.assertLess(text.index("## Incomplete evidence"), text.index("No pending edits"))

    # Byte-identical control (D10): a complete packet is exactly what the base code renders.
    COMPLETE_PACKET = '# Review packet: Canary\n\nRevision: mirror `maaaaaaaaaaaa`, real files `rbbbbbbbbbbbb`. Pending edits: no.\n\nNo pending edits since the last pull or push.\n\n## Evidence\n\n| Stage | Status | Verb | When | Summary |\n|---|---|---|---|---|\n| PARSED | CURRENT | validate | 2026-01-02T03:04:05 | {"errors": 0, "warnings": 0, "outcome": "PASS"} |\n| BOUND | NOT_RUN |  |  |  |\n| LOADED | NOT_RUN |  |  |  |\n| EXECUTED | NOT_RUN |  |  |  |\n| STATIC_CONTRACT | NOT_RUN |  |  |  |\n| SYNTHETIC | NOT_RUN |  |  |  |\n| HANDOFF | NOT_RUN |  |  |  |\n| HUMAN_ACCEPTED | NOT_RUN |  |  |  |\n\n### Evidence by scope\n\n| Stage | Scope | Freshness | Outcome |\n|---|---|---|---|\n| PARSED | validate | CURRENT | PASS |\n\n## Coverage\n\n- External consumers: none registered\n- Human visual review: NOT_RUN (`pbz review --accept` in a terminal)\n\nReal-data evidence above is verdicts only (counts and ids); values never enter this packet.\n'

    def test_complete_review_has_no_incomplete_section(self):
        self._write_log(_line("validate", "PARSED", "validate",
                              {"errors": 0, "warnings": 0, "outcome": "PASS"}) + "\n")
        out = self._review()
        self.assertNotIn("result", out)
        self.assertNotIn("## Incomplete evidence", self.packets[-1])
        self.assertEqual(self.packets[-1], self.COMPLETE_PACKET)

    # A-evidence-10: one anchor reader. _anchor must agree with _prune_index
    # (the reader verify_chain uses) on size cap, validation, and encoding.
    ANCHOR = "a" * 64

    def _index_file(self) -> str:
        return os.path.join(self.ws.pbz_dir, "evidence.chain.json")

    def _write_index(self, data) -> str:
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        if isinstance(data, (dict, list)):
            data = (json.dumps(data) + "\n").encode("utf-8")
        path = self._index_file()
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def _large_index(self) -> dict:
        # 300 pending names: 4316 bytes as written, over the old 4096-byte
        # _anchor read cap and under the shared 256 KiB cap.
        return {"anchor": self.ANCHOR,
                "pending": [f"{i:04d}.jsonl" for i in range(300)],
                "cutoff": "2021-01-01"}

    def _chained_record(self, prev: str, ts: str = TS) -> dict:
        from pbz import dpapi
        key = dpapi.load_key(self.ws.private)
        obj = {"ts": ts, "project": "Canary", "verb": "validate", "mirror_rev": M,
               "real_rev": R, "stage": "PARSED", "scope": "validate",
               "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}
        obj["chain_prev"] = prev
        obj["chain_mac"] = evidence._mac(key, prev, obj)
        return obj

    def _write_active_record(self, obj: dict) -> None:
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        path = os.path.join(self.ws.pbz_dir, "evidence.jsonl")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(obj) + "\n")

    def _write_segment(self, name: str, obj) -> str:
        directory = os.path.join(self.ws.pbz_dir, "evidence.d")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            if obj is not None:
                handle.write(json.dumps(obj) + "\n")
        return path

    def test_large_valid_index_anchor_agrees(self):
        path = self._write_index(self._large_index())
        self.assertEqual(os.path.getsize(path), 4316)
        self.assertEqual(evidence._anchor(self.ws), self.ANCHOR)
        self.assertEqual(evidence._anchor(self.ws),
                         evidence._prune_index(self.ws)["anchor"])

    def test_large_valid_index_readers_agree_end_to_end(self):
        # Pending segment 0000.jsonl present and empty: recovery returns
        # early without collapsing the index, so the disagreement persists.
        path = self._write_index(self._large_index())
        self._write_segment("0000.jsonl", None)
        record = self._chained_record(self.ANCHOR)
        self._write_active_record(record)
        loaded, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(skipped, 0)
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "OK")
        self.assertEqual(checked["records"], 1)
        self.assertEqual(evidence._accepted_macs(self.ws), {record["chain_mac"]})
        self.assertEqual(evidence._tip(self.ws), record["chain_mac"])
        self.assertEqual(os.path.getsize(path), 4316)

    def test_invalid_pending_anchor_falls_back_to_genesis(self):
        self._write_index({"anchor": self.ANCHOR, "pending": {}})
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_invalid_pending_genesis_fallback_loads(self):
        # Declared fallback: beside a rejected index the fallback readers
        # seed from GENESIS while verify_chain still reports BROKEN.
        self._write_index({"anchor": self.ANCHOR, "pending": {}})
        record = self._chained_record(evidence.GENESIS)
        self._write_active_record(record)
        loaded, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(evidence._accepted_macs(self.ws), {record["chain_mac"]})
        with self.assertRaises(PbzError) as caught:
            evidence._tip(self.ws)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_invalid_cutoff_anchor_falls_back_to_genesis(self):
        self._write_index({"anchor": self.ANCHOR, "pending": [],
                           "cutoff": "not-a-date"})
        with self.assertRaises(ValueError):
            evidence._prune_index(self.ws)
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_bom_index_anchor_honored(self):
        body = (json.dumps({"anchor": self.ANCHOR}) + "\n").encode("utf-8")
        self._write_index(b"\xef\xbb\xbf" + body)
        self.assertEqual(evidence._anchor(self.ws), self.ANCHOR)

    def test_prune_invalid_pending_genesis_segment(self):
        self._write_index({"anchor": self.ANCHOR, "pending": {}})
        record = self._chained_record(evidence.GENESIS, ts="2020-01-02T03:04:05")
        self._write_segment("0000.jsonl", record)
        out = evidence.prune(self.ws)
        self.assertEqual(out["pruned_segments"], 1)
        self.assertEqual(evidence._prune_index(self.ws)["anchor"],
                         record["chain_mac"])
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_prune_large_valid_index_segment(self):
        path = self._write_index(self._large_index())
        self.assertEqual(os.path.getsize(path), 4316)
        record = self._chained_record(self.ANCHOR, ts="2020-01-02T03:04:05")
        self._write_segment("0000.jsonl", record)
        out = evidence.prune(self.ws)
        self.assertEqual(out["pruned_segments"], 1)
        self.assertEqual(evidence._prune_index(self.ws)["anchor"],
                         record["chain_mac"])
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_anchor_rooted_log_beside_invalid_pending(self):
        self._write_index({"anchor": self.ANCHOR, "pending": {}})
        record = self._chained_record(self.ANCHOR)
        self._write_active_record(record)
        loaded, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(len(loaded), 0)
        self.assertEqual(skipped, 1)
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        with self.assertRaises(PbzError) as caught:
            evidence._tip(self.ws)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_prune_anchor_rooted_segment_beside_invalid_pending(self):
        path = self._write_index({"anchor": self.ANCHOR, "pending": {}})
        before = open(path, "rb").read()
        record = self._chained_record(self.ANCHOR, ts="2020-01-02T03:04:05")
        segment = self._write_segment("0000.jsonl", record)
        out = evidence.prune(self.ws)
        self.assertEqual(out["pruned_segments"], 0)
        self.assertTrue(os.path.lexists(segment))
        self.assertEqual(open(path, "rb").read(), before)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_anchor_catches_recursion_error_from_reader(self):
        # Existing malformed index: not the missing-index short circuit.
        # The patched reader must be reached exactly once and its
        # RecursionError caught, on every interpreter.
        self._write_index(b"{not json")
        calls = []

        def raising_reader(ws):
            calls.append(ws)
            raise RecursionError("nested index")

        with patch("pbz.evidence._prune_index", side_effect=raising_reader):
            self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        self.assertEqual(calls, [self.ws])

    def test_anchor_controls_small_missing_malformed_shapeless(self):
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        self._write_index({"anchor": self.ANCHOR, "pending": [],
                           "cutoff": "2021-01-01"})
        self.assertEqual(evidence._anchor(self.ws), self.ANCHOR)
        self._write_index(b"{not json")
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        for shape in ({}, {"pending": []}, {"anchor": None},
                      {"anchor": "not-a-chain-anchor"}, []):
            self._write_index(shape)
            self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)

    def test_anchor_control_oversize_index(self):
        self._write_index({"anchor": self.ANCHOR, "pad": "x" * (256 * 1024)})
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_anchor_control_deeply_nested_index_readers(self):
        path = self._write_index(b"[" * 100000 + b"]" * 100000)
        before = open(path, "rb").read()
        record = self._chained_record(evidence.GENESIS)
        self._write_active_record(record)
        self.assertEqual(evidence._anchor(self.ws), evidence.GENESIS)
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "MISMATCH")
        self.assertEqual(checked["records"], 0)
        loaded, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(evidence._accepted_macs(self.ws), {record["chain_mac"]})
        with self.assertRaises(PbzError) as caught:
            evidence._tip(self.ws)
        self.assertEqual(caught.exception.code, "REFUSED")
        evidence._recover_prune(self.ws)
        self.assertEqual(open(path, "rb").read(), before)
        self.assertEqual(evidence.prune(self.ws)["pruned_segments"], 0)


class LegacyMigrationTests(unittest.TestCase):
    """PKG-N-10: documented migration path for legacy unchained evidence."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ,
                         {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")})
        env.start()
        self.addCleanup(env.stop)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        open(os.path.join(self.root, "Canary.pbip"), "w", encoding="utf-8").close()
        self.ws = Workspace(self.root)
        self.project = Project(self.ws, "Canary")
        os.makedirs(self.ws.mirror, exist_ok=True)
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        self.packets = []

    # -- helpers ---------------------------------------------------------
    def _legacy(self, verb="validate", stage="PARSED", scope="validate",
                summary=None, project="Canary"):
        return _line(verb, stage, scope,
                     summary if summary is not None
                     else {"errors": 0, "warnings": 0, "outcome": "PASS"},
                     project=project)

    def _active(self) -> str:
        return os.path.join(self.ws.pbz_dir, "evidence.jsonl")

    def _manifest(self) -> str:
        return os.path.join(self.ws.pbz_dir, "evidence.legacy-migration.json")

    def _write_active(self, data: bytes) -> str:
        with open(self._active(), "wb") as handle:
            handle.write(data)
        return self._active()

    def _write_segment(self, name: str, data: bytes) -> str:
        directory = os.path.join(self.ws.pbz_dir, "evidence.d")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def _chained(self, prev=None, verb="validate", stage="PARSED", scope="validate",
                 summary=None, project="Canary"):
        from pbz import dpapi
        key = dpapi.load_key(self.ws.private)
        obj = json.loads(_line(verb, stage, scope,
                               summary if summary is not None
                               else {"errors": 0, "warnings": 0, "outcome": "PASS"},
                               project=project))
        obj["chain_prev"] = prev if prev is not None else evidence.GENESIS
        obj["chain_mac"] = evidence._mac(key, obj["chain_prev"], obj)
        return obj

    def _migrate(self):
        with patch("pbz.cli._is_human", return_value=True):
            return evidence.migrate_legacy(self.ws)

    def _review(self, accept=False):
        def packet(ws, alias, text, folder):
            self.packets.append(text)
            return "pbz-workspace/REVIEW.md"
        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet", side_effect=packet), \
             patch("pbz.handoff.accept_generated", return_value=False), \
             patch("pbz.cli._is_human", return_value=True):
            return evidence.review(self.ws, self.project, accept=accept)

    def _stage(self, out, stage):
        return [item for item in out["evidence"] if item["stage"] == stage][0]

    # -- core migration --------------------------------------------------
    def test_legacy_only_migrates_preserving_bytes(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        out = self._migrate()
        self.assertEqual(out["result"], "MIGRATED")
        self.assertEqual(out["legacy_records"], 1)
        self.assertEqual(out["files"], 1)
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertTrue(os.path.isfile(self._manifest()))
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "OK")
        self.assertEqual(checked["legacy_records"], 1)
        self.assertTrue(checked["legacy_migrated"])
        self.assertIn("files", checked)
        review = self._review()
        self.assertNotEqual(review.get("result"), "INCOMPLETE")
        parsed = self._stage(review, "PARSED")
        self.assertEqual(parsed["status"], "LEGACY_MIGRATED")
        self.assertEqual(parsed["items"][0]["status"], "LEGACY_MIGRATED")

    def test_repeat_migration_is_already_migrated_unchanged(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        before = open(self._manifest(), "rb").read()
        out = self._migrate()
        self.assertEqual(out["result"], "ALREADY_MIGRATED")
        self.assertEqual(open(self._manifest(), "rb").read(), before)

    def test_current_format_is_nothing_to_migrate(self):
        record = self._chained()
        body = (json.dumps(record) + "\n").encode()
        self._write_active(body)
        out = self._migrate()
        self.assertEqual(out["result"], "NOTHING_TO_MIGRATE")
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)

    def test_no_legacy_noop_despite_pending_malformed_index_broken_mac(self):
        record = self._chained()
        record["chain_mac"] = "f" * 64
        self._write_active((json.dumps(record) + "\n").encode())
        for index in ({"anchor": evidence.GENESIS, "pending": ["0001.jsonl"],
                       "cutoff": "2021-01-01"}, b"not json"):
            path = os.path.join(self.ws.pbz_dir, "evidence.chain.json")
            with open(path, "wb") as handle:
                handle.write(index if isinstance(index, bytes)
                             else (json.dumps(index) + "\n").encode())
            out = self._migrate()
            self.assertEqual(out["result"], "NOTHING_TO_MIGRATE")
            self.assertFalse(os.path.lexists(self._manifest()))

    def test_non_human_migration_refuses_and_writes_nothing(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        with patch("pbz.cli._is_human", return_value=False):
            with self.assertRaises(PbzError) as caught:
                evidence.migrate_legacy(self.ws)
        self.assertEqual(caught.exception.code, "HUMAN_ONLY")
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "key.bin")))

    def test_legacy_plus_chained_suffix_and_checkpoint(self):
        legacy = self._legacy()
        chained = self._chained()
        body = (legacy + "\n" + json.dumps(chained) + "\n").encode()
        self._write_active(body)
        out = self._migrate()
        self.assertEqual(out["result"], "MIGRATED")
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        # Truncating the migration-time chained suffix is detected.
        self._write_active((legacy + "\n").encode())
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")

    def test_tampered_legacy_byte_detected_after_migration(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        self._migrate()
        tampered = body.replace(b'"errors": 0', b'"errors": 1')
        self.assertNotEqual(tampered, body)
        self._write_active(tampered)
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        review = self._review()
        self.assertEqual(review["result"], "INCOMPLETE")
        entries, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(entries, [])
        self.assertGreaterEqual(skipped, 1)
        self.assertEqual(evidence._accepted_macs(self.ws), set())

    def test_deleted_legacy_beside_manifest_is_incomplete(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        os.remove(self._active())
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")
        self.assertEqual(self._review()["result"], "INCOMPLETE")
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_junk_partial_chain_and_post_chain_refuse(self):
        chained = self._chained()
        cases = [
            b"not json\n",
            (json.dumps({**json.loads(self._legacy()), "chain_mac": "a" * 64}) + "\n").encode(),
            (json.dumps({**json.loads(self._legacy()), "chain_prev": "zz",
                         "chain_mac": "a" * 64}) + "\n").encode(),
            (json.dumps(chained) + "\n" + self._legacy() + "\n").encode(),
            (self._legacy(project="   ") + "\n").encode(),
            (self._legacy(project="") + "\n").encode(),
        ]
        for body in cases:
            with self.subTest(body=body[:60]):
                self._write_active(body)
                with self.assertRaises(PbzError) as caught:
                    self._migrate()
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertFalse(os.path.lexists(self._manifest()))

    def test_non_genesis_anchor_with_candidates_refuses(self):
        self._write_active((self._legacy() + "\n").encode())
        index = {"anchor": "a" * 64, "pending": [], "cutoff": "2021-01-01"}
        with open(os.path.join(self.ws.pbz_dir, "evidence.chain.json"), "w") as handle:
            handle.write(json.dumps(index) + "\n")
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(self._manifest()))

    def test_pending_prune_with_candidates_refuses(self):
        self._write_active((self._legacy() + "\n").encode())
        index = {"anchor": evidence.GENESIS, "pending": ["0001.jsonl"],
                 "cutoff": "2021-01-01"}
        with open(os.path.join(self.ws.pbz_dir, "evidence.chain.json"), "w") as handle:
            handle.write(json.dumps(index) + "\n")
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(self._manifest()))

    def test_multi_file_prefix_and_intermediate_remainder(self):
        seg_body = (self._legacy() + "\n").encode()
        active_body = (self._legacy() + "\n").encode()
        seg = self._write_segment("0001.jsonl", seg_body)
        self._write_active(active_body)
        out = self._migrate()
        self.assertEqual(open(seg, "rb").read(), seg_body)
        self.assertEqual(open(self._active(), "rb").read(), active_body)
        self.assertEqual(out["legacy_records"], 2)
        self.assertEqual(out["files"], 2)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(seg, "ab") as handle:
            handle.write(b"\n")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")

    def test_missing_final_lf_append_separator(self):
        body = self._legacy().encode()
        self._write_active(body)
        self._migrate()
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        data = open(self._active(), "rb").read()
        self.assertTrue(data.startswith(body + b"\n"))
        suffix = [line for line in data[len(body) + 1:].split(b"\n") if line.strip()]
        self.assertEqual(len(suffix), 1)
        appended = json.loads(suffix[0])
        self.assertEqual(appended["verb"], "validate")
        self.assertIn("chain_prev", appended)
        self.assertIn("chain_mac", appended)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_separator_only_interruption_survives_rotation(self):
        body = self._legacy().encode()
        self.assertFalse(body.endswith(b"\n"))
        self._write_active(body)
        self._migrate()
        # Interrupted append: only the separator after the unterminated
        # bound prefix reached the active log.
        with open(self._active(), "ab") as handle:
            handle.write(b"\n")
        with open(self._active(), "rb") as handle:
            self.assertEqual(handle.read(), body + b"\n")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        segment = evidence._rotate(self.ws)
        with open(segment, "rb") as handle:
            self.assertEqual(handle.read(), body + b"\n")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(segment, "rb") as handle:
            self.assertEqual(handle.read(), body + b"\n")
        review = self._review()
        self.assertNotIn("result", review)
        self.assertEqual(review["legacy_evidence"]["records"], 1)
        self.assertEqual(review["legacy_evidence"]["items"][0]["status"],
                         "LEGACY_MIGRATED")
        self.assertEqual(self._migrate()["result"], "ALREADY_MIGRATED")
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(segment, "rb") as handle:
            self.assertEqual(handle.read(), body + b"\n")

    def test_blank_remainder_beyond_separator_invalid_after_rotation(self):
        # (terminated, remainder, chain after rotation). The single
        # separator after an unterminated prefix is the control: same
        # sequence, valid. Everything else stays invalid, including a
        # prefix already LF-terminated, which gets no separator allowance.
        cases = [(False, b"\n", "OK")]
        cases += [(False, remainder, "BROKEN") for remainder in
                  (b"\n\n", b" \n", b"\n ", b" ", b"\r\n")]
        cases.append((True, b"\n", "BROKEN"))
        for terminated, remainder, chain in cases:
            with self.subTest(remainder=remainder, terminated=terminated):
                self.setUp()
                body = self._legacy().encode()
                if terminated:
                    body += b"\n"
                self._write_active(body)
                self.assertEqual(self._migrate()["result"], "MIGRATED")
                self.assertEqual(evidence.verify_chain(self.ws)["chain"],
                                 "OK")
                with open(self._active(), "ab") as handle:
                    handle.write(remainder)
                evidence._rotate(self.ws)
                # An empty active log makes the rotated segment a non-last
                # file, the state the blank-remainder rule governs; the
                # control case proves the empty log alone stays valid.
                with open(self._active(), "wb") as handle:
                    handle.write(b"")
                checked = evidence.verify_chain(self.ws)
                self.assertEqual(checked["chain"], chain)
                if chain == "BROKEN":
                    self.assertEqual(checked["reason"],
                                     "LEGACY_MIGRATION_MISMATCH")

    def test_legacy_never_proof_and_redacted_display(self):
        canary = "CANARY-ID|pipe`tick<script>"
        legacy = self._legacy(
            verb="check", stage="EXECUTED", scope="check:" + canary,
            summary={"checks": {"PASS": 1}, "ids": [canary],
                     "outcome": "PASS", "executed": True})
        accept = self._legacy(verb="review", stage="HUMAN_ACCEPTED", scope=None,
                              summary={"accepted": True})
        self._write_active((legacy + "\n" + accept + "\n").encode())
        self._migrate()
        review = self._review()
        self.assertTrue(self.packets)
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        rendered = json.dumps(review) + "\n".join(self.packets)
        self.assertNotIn(canary, rendered)
        self.assertNotIn("CANARY-ID", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertEqual(self._stage(review, "EXECUTED")["status"], "LEGACY_MIGRATED")
        self.assertEqual(review["coverage"]["human_visual_review"], "LEGACY_MIGRATED")
        entries, _skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(entries, [])

    def test_append_after_migration_and_accept_recognized(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        review = self._review(accept=True)
        self.assertEqual(review["coverage"]["human_visual_review"], "CURRENT")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertTrue(evidence._accepted_macs(self.ws))

    def test_invalid_manifest_append_refuses_before_key_creation(self):
        self._write_active((self._legacy() + "\n").encode())
        with open(self._manifest(), "w") as handle:
            handle.write('{"version": 1}\n')
        with self.assertRaises(PbzError) as caught:
            evidence.record(self.ws, self.project, "validate", None,
                            {"findings": [], "ok": True})
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "key.bin")))

    def test_record_fingerprint_failure_cannot_bypass_invalid_manifest(self):
        self._write_active((self._legacy() + "\n").encode())
        with open(self._manifest(), "w") as handle:
            handle.write('{"version": 1}\n')
        before = open(self._active(), "rb").read()
        for error in (OSError("x"), ValueError("x"), PbzError("REFUSED", "x")):
            with self.subTest(error=type(error).__name__):
                with patch("pbz.evidence.mirror_rev", side_effect=error) as mirror:
                    with self.assertRaises(PbzError) as caught:
                        evidence.record(self.ws, self.project, "validate", None,
                                        {"findings": [], "ok": True})
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIsNot(caught.exception, error)
                mirror.assert_not_called()
                self.assertEqual(open(self._active(), "rb").read(), before)
                self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "key.bin")))

    def test_invalid_manifest_fails_closed_everywhere(self):
        chained = self._chained()
        self._write_active((self._legacy() + "\n" + json.dumps(chained) + "\n").encode())
        for manifest in (b"not json\n", b'{"version": 1}\n'):
            with open(self._manifest(), "wb") as handle:
                handle.write(manifest)
            self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")
            self.assertEqual(self._review()["result"], "INCOMPLETE")
            entries, skipped = evidence._load_entries(self.ws, self.project)
            self.assertEqual(entries, [])
            self.assertGreaterEqual(skipped, 1)
            self.assertEqual(evidence._accepted_macs(self.ws), set())
            with self.assertRaises(PbzError) as caught:
                self._migrate()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(open(self._manifest(), "rb").read(), manifest)
            ledger_before = open(self._active(), "rb").read()
            key_before = open(os.path.join(self.ws.private, "key.bin"), "rb").read()
            with self.assertRaises(PbzError) as caught:
                evidence.record(self.ws, self.project, "validate", None,
                                {"findings": [], "ok": True})
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(open(self._active(), "rb").read(), ledger_before)
            self.assertEqual(open(self._manifest(), "rb").read(), manifest)
            self.assertEqual(open(os.path.join(self.ws.private, "key.bin"), "rb").read(),
                             key_before)

    def test_tampered_manifest_mac_detected(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        original = json.loads(open(self._manifest(), "rb").read())
        mac = original["manifest_mac"]
        flipped = ("0" if mac[0] != "0" else "1") + mac[1:]
        modified = {**original, "manifest_mac": flipped}
        self.assertEqual({k: v for k, v in modified.items() if k != "manifest_mac"},
                         {k: v for k, v in original.items() if k != "manifest_mac"})
        with open(self._manifest(), "w") as handle:
            handle.write(json.dumps(modified) + "\n")
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "BROKEN")
        self.assertEqual(self._review()["result"], "INCOMPLETE")

    def test_semantics_preserving_whitespace_tamper_detected(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        self._migrate()
        tampered = body.replace(b'"errors": 0', b'"errors":\t0')
        self.assertNotEqual(tampered, body)
        self.assertEqual(len(tampered), len(body))
        self.assertEqual(json.loads(tampered), json.loads(body))
        self._write_active(tampered)
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")

    def test_no_manifest_legacy_behavior_unchanged(self):
        chained = self._chained()
        self._write_active((self._legacy() + "\n" + json.dumps(chained) + "\n").encode())
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "UNCHAINED")
        entries, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(entries, [])
        self.assertEqual(skipped, 2)
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        self.assertEqual(self._review()["result"], "INCOMPLETE")

    def test_bad_suffix_mac_or_prev_with_legacy_refuses(self):
        for mutate in ("mac", "prev"):
            chained = self._chained()
            if mutate == "mac":
                chained["chain_mac"] = "f" * 64
            else:
                chained["chain_prev"] = "e" * 64
                from pbz import dpapi
                key = dpapi.load_key(self.ws.private)
                chained["chain_mac"] = evidence._mac(key, chained["chain_prev"], chained)
            body = (self._legacy() + "\n" + json.dumps(chained) + "\n").encode()
            self._write_active(body)
            with self.assertRaises(PbzError) as caught:
                self._migrate()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertFalse(os.path.lexists(self._manifest()))
            self.assertEqual(open(self._active(), "rb").read(), body)

    def test_acceptance_revoked_by_manifest_or_prefix_tamper(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        self._migrate()
        self._review(accept=True)
        self.assertTrue(evidence._accepted_macs(self.ws))
        manifest = open(self._manifest(), "rb").read()
        with open(self._manifest(), "wb") as handle:
            handle.write(b'{"version": 1}\n')
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        with open(self._manifest(), "wb") as handle:
            handle.write(manifest)
        self.assertTrue(evidence._accepted_macs(self.ws))
        data = open(self._active(), "rb").read()
        self._write_active(data.replace(b'"errors": 0', b'"errors": 1', 1))
        self.assertEqual(evidence._accepted_macs(self.ws), set())

    def test_combined_legacy_spellings_migrate_and_never_accept(self):
        accept = self._legacy(verb="review", stage="HUMAN_ACCEPTED",
                              scope="review:historical note",
                              summary={"accepted": True})
        self._write_active((accept + "\n").encode())
        out = self._migrate()
        self.assertEqual(out["result"], "MIGRATED")
        review = self._review()
        self.assertEqual(review["coverage"]["human_visual_review"], "LEGACY_MIGRATED")
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        rendered = json.dumps(review) + "\n".join(self.packets)
        self.assertNotIn("historical note", rendered)

    def test_tip_no_manifest_key_error_propagates(self):
        self._write_active((self._legacy() + "\n").encode())
        with patch("pbz.evidence._chain_key", side_effect=OSError("unusable key")):
            with self.assertRaises(OSError):
                evidence._tip(self.ws)

    def test_duplicate_legacy_keys_refuse_before_writes(self):
        line = self._legacy()
        dup = line.replace('"verb": "validate"', '"verb": "validate", "verb": "validate"', 1)
        self.assertNotEqual(dup, line)
        body = (dup + "\n").encode()
        self._write_active(body)
        before = sorted(os.listdir(self.ws.pbz_dir))
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        # The evidence lock file is existing maintenance, not a migration write.
        self.assertEqual(sorted(set(os.listdir(self.ws.pbz_dir)) - {"evidence.lock"}),
                         sorted(set(before) - {"evidence.lock"}))
        with open(self._active(), "rb") as handle:
            self.assertEqual(handle.read(), body)
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertFalse(os.path.lexists(os.path.join(self.ws.private, "key.bin")))

    def test_blank_remainder_in_bound_segment_is_mismatch(self):
        seg = self._write_segment("0001.jsonl", (self._legacy() + "\n").encode())
        chained = self._chained()
        self._write_active((json.dumps(chained) + "\n").encode())
        self._migrate()
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(seg, "ab") as handle:
            handle.write(b"\n")
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")

    def test_manifest_whitespace_reformat_keeps_mac_valid(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        with open(self._manifest(), "rb") as handle:
            original = handle.read()
        doc = json.loads(original)
        reformatted = (json.dumps(doc, indent=4, sort_keys=True) + "\n").encode("utf-8")
        self.assertNotEqual(reformatted, original)
        self.assertEqual(json.loads(reformatted), doc)
        with open(self._manifest(), "wb") as handle:
            handle.write(reformatted)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_conflicting_scope_prefix_refuses_and_matched_suffix_migrates(self):
        summary = {"action": "open", "ready": True, "outcome": "PASS"}
        bad = self._legacy(verb="desktop open", stage="LOADED",
                           scope="desktop:reload:historical note", summary=summary)
        self._write_active((bad + "\n").encode())
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(self._manifest()))
        good = self._legacy(verb="desktop open", stage="LOADED",
                            scope="desktop:open:historical note", summary=summary)
        self._write_active((good + "\n").encode())
        self.assertEqual(self._migrate()["result"], "MIGRATED")
        review = self._review()
        self.assertEqual(review["legacy_evidence"]["records"], 1)
        rendered = json.dumps(review) + "\n".join(self.packets)
        self.assertNotIn("historical note", rendered)

    def test_legacy_history_lists_every_record_beside_chained(self):
        first = _line("validate", "PARSED", "validate",
                      {"errors": 0, "warnings": 0, "outcome": "PASS"},
                      ts="2026-01-05T03:04:05")
        second = _line("validate", "PARSED", "validate",
                       {"errors": 0, "warnings": 0, "outcome": "PASS"},
                       ts="2026-01-06T03:04:05")
        chained = self._chained()
        body = (first + "\n" + second + "\n" + json.dumps(chained) + "\n").encode()
        self._write_active(body)
        self._migrate()
        review = self._review()
        self.assertEqual(review["legacy_evidence"]["records"], 2)
        items = review["legacy_evidence"]["items"]
        self.assertEqual(sorted(i["when"] for i in items),
                         ["2026-01-05T03:04:05", "2026-01-06T03:04:05"])
        self.assertTrue(all(i["status"] == "LEGACY_MIGRATED" for i in items))
        parsed = self._stage(review, "PARSED")
        self.assertTrue(any(i["status"] == "CURRENT" for i in parsed["items"]))
        self.assertEqual(parsed["status"], "PARTIAL")
        packet = "\n".join(self.packets)
        self.assertRegex(packet, r"\b2 migrated legacy records\b")
        self.assertEqual(packet.count("2026-01-05T03:04:05"), 1)
        self.assertEqual(packet.count("2026-01-06T03:04:05"), 1)

    def test_no_manifest_transient_key_error_looks_up_once(self):
        self._write_active((self._legacy() + "\n").encode())
        self.assertFalse(os.path.lexists(self._manifest()))
        for reader, locked in ((evidence._tip, False),
                               (evidence._accepted_macs, True),
                               (evidence.verify_chain, True)):
            calls = []
            def flaky(ws, _calls=calls):
                _calls.append(1)
                if len(_calls) == 1:
                    raise OSError("unusable key")
                return b"k" * 32
            with patch("pbz.evidence._chain_key", side_effect=flaky):
                if locked:
                    # Locked readers convert the OSError to REFUSED, as on
                    # the parent.
                    with self.assertRaises(PbzError) as caught:
                        reader(self.ws)
                    self.assertEqual(caught.exception.code, "REFUSED", reader.__name__)
                else:
                    with self.assertRaises(OSError):
                        reader(self.ws)
            self.assertEqual(len(calls), 1, reader.__name__)

    def test_legacy_beside_stale_and_distinct_scope_freshness(self):
        from pbz import dpapi
        legacy = self._legacy()
        key = dpapi.load_key(self.ws.private)
        stale = {"ts": TS, "project": "Canary", "verb": "validate",
                 "mirror_rev": "m" + "b" * 12, "real_rev": R, "stage": "PARSED",
                 "scope": "validate",
                 "summary": {"errors": 0, "warnings": 0, "outcome": "PASS"}}
        stale["chain_prev"] = evidence.GENESIS
        stale["chain_mac"] = evidence._mac(key, stale["chain_prev"], stale)
        body = (legacy + "\n" + json.dumps(stale) + "\n").encode()
        self._write_active(body)
        self._migrate()
        review = self._review()
        parsed = self._stage(review, "PARSED")
        self.assertEqual(parsed["status"], "STALE")
        # Same scope: the chained item supersedes the legacy item in the
        # stage view; the migrated record is present in legacy history.
        self.assertEqual({i["status"] for i in parsed["items"]}, {"STALE"})
        self.assertEqual(review["legacy_evidence"]["records"], 1)
        self.assertEqual(review["legacy_evidence"]["items"][0]["status"],
                         "LEGACY_MIGRATED")
        # Distinct scope: legacy desktop:open beside current chained
        # desktop:reload at the same LOADED stage.
        legacy2 = self._legacy(verb="desktop open", stage="LOADED", scope="desktop:open",
                               summary={"action": "open", "ready": True, "outcome": "PASS"})
        chained = self._chained(verb="desktop reload", stage="LOADED", scope="desktop:reload",
                                summary={"action": "reload", "ready": True, "outcome": "PASS"})
        body = (legacy2 + "\n" + json.dumps(chained) + "\n").encode()
        self._write_active(body)
        os.remove(self._manifest())
        self._migrate()
        loaded = self._stage(self._review(), "LOADED")
        self.assertEqual(loaded["status"], "PARTIAL")
        self.assertEqual({(i["scope"], i["status"]) for i in loaded["items"]},
                         {("desktop:open", "LEGACY_MIGRATED"),
                          ("desktop:reload", "CURRENT")})

    def test_cli_flag_dispatches_migration_and_human_gate(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        argv = ["--workspace", self.root, "review", "--migrate-legacy-evidence"]
        # cli.main catches PbzError and returns a nonzero exit code.
        with patch("pbz.cli._is_human", return_value=False), \
             patch("pbz.evidence.review", return_value={"verb": "review"}) as review:
            rc = cli.main(argv)
        self.assertNotEqual(rc, 0)
        review.assert_not_called()
        self.assertFalse(os.path.lexists(self._manifest()))

        def review_after_migration(ws, project, accept=False,
                                   legacy_migration=None):
            self.assertTrue(os.path.lexists(self._manifest()))
            self.assertEqual(evidence.verify_chain(ws)["chain"], "OK")
            self.assertEqual(legacy_migration["result"], "MIGRATED")
            self.assertEqual(legacy_migration["scope"], "workspace")
            return {"verb": "review"}

        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.review", side_effect=review_after_migration) as review:
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)
        review.assert_called_once()

    # -- amendment 6: post-checkpoint corruption and section 7 fixtures --
    def _key_path(self) -> str:
        return os.path.join(self.ws.private, "key.bin")

    def _assert_invalid_everywhere(self, active_before, manifest_before, key_before):
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        review = self._review()
        self.assertEqual(review["result"], "INCOMPLETE")
        self.assertEqual(review["evidence_integrity"], evidence.LEGACY_INTEGRITY)
        self.assertTrue(all(not stage["items"] for stage in review["evidence"]))
        entries, skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(entries, [])
        self.assertGreaterEqual(skipped, 1)
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        for error in (OSError("x"), ValueError("x"), PbzError("REFUSED", "x")):
            with self.subTest(fingerprint=type(error).__name__):
                with patch("pbz.evidence.mirror_rev", side_effect=error) as mirror:
                    with self.assertRaises(PbzError) as caught:
                        evidence.record(self.ws, self.project, "validate", None,
                                        {"findings": [], "ok": True})
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIsNot(caught.exception, error)
                mirror.assert_not_called()
        self.assertEqual(open(self._active(), "rb").read(), active_before)
        if manifest_before is None:
            self.assertFalse(os.path.lexists(self._manifest()))
        else:
            self.assertEqual(open(self._manifest(), "rb").read(), manifest_before)
        if key_before is None:
            self.assertFalse(os.path.lexists(self._key_path()))
        else:
            self.assertEqual(open(self._key_path(), "rb").read(), key_before)

    def _corrupt_last_mac(self, data: bytes) -> bytes:
        lines = data.split(b"\n")
        index = max(i for i, line in enumerate(lines) if line.strip())
        obj = json.loads(lines[index])
        mac = obj["chain_mac"]
        obj["chain_mac"] = ("0" if mac[0] != "0" else "1") + mac[1:]
        lines[index] = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return b"\n".join(lines)

    def test_post_checkpoint_corruption_zero_checkpoint_fails_closed(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        self._review(accept=True)
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertTrue(evidence._accepted_macs(self.ws))
        good = open(self._active(), "rb").read()
        manifest = open(self._manifest(), "rb").read()
        key = open(self._key_path(), "rb").read()
        variants = {
            "corrupt_mac": self._corrupt_last_mac(good),
            "malformed_appended": good + b"not json\n",
            "unchained_appended": good + (self._legacy() + "\n").encode(),
        }
        for name, data in variants.items():
            with self.subTest(variant=name):
                self._write_active(data)
                self._assert_invalid_everywhere(data, manifest, key)
                self._write_active(good)
                self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_post_checkpoint_corruption_nonzero_checkpoint_fails_closed(self):
        chained = self._chained()
        body = (self._legacy() + "\n" + json.dumps(chained) + "\n").encode()
        self._write_active(body)
        self._migrate()
        self._review(accept=True)
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertTrue(evidence._accepted_macs(self.ws))
        good = open(self._active(), "rb").read()
        manifest = open(self._manifest(), "rb").read()
        key = open(self._key_path(), "rb").read()
        variants = {
            "corrupt_mac": self._corrupt_last_mac(good),
            "malformed_appended": good + b"not json\n",
            "unchained_appended": good + (self._legacy() + "\n").encode(),
        }
        for name, data in variants.items():
            with self.subTest(variant=name):
                self._write_active(data)
                self._assert_invalid_everywhere(data, manifest, key)
                self._write_active(good)
                self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_crlf_multibyte_trailing_blanks_bind_exact_bytes(self):
        import hashlib
        legacy = self._legacy(
            verb="check", stage="EXECUTED", scope="check",
            summary={"checks": {"PASS": 1}, "ids": ["café-☃|x"],
                     "outcome": "PASS", "executed": True})
        body = (legacy + "\r\n\r\n").encode("utf-8")
        self._write_active(body)
        self.assertEqual(self._migrate()["result"], "MIGRATED")
        doc = json.loads(open(self._manifest(), "rb").read())
        self.assertEqual(doc["files"][0]["prefix_bytes"], len(body))
        self.assertGreater(len(body), len(body.decode("utf-8")))
        self.assertEqual(doc["files"][0]["prefix_sha256"],
                         hashlib.sha256(body).hexdigest())
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        tampered = body.replace("é".encode("utf-8"), "è".encode("utf-8"))
        self.assertEqual(len(tampered), len(body))
        self.assertNotEqual(tampered, body)
        self._write_active(tampered)
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        self._write_active(body)
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        data = open(self._active(), "rb").read()
        self.assertTrue(data.startswith(body))
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        review = self._review()
        self.assertNotIn("café", json.dumps(review, ensure_ascii=False))
        self.assertNotIn("café", "\n".join(self.packets))

    def test_bom_legacy_refuses_without_writes(self):
        body = b"\xef\xbb\xbf" + (self._legacy() + "\n").encode()
        self._write_active(body)
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertFalse(os.path.lexists(self._key_path()))

    def test_leading_blank_segment_and_numbering_gap(self):
        self._write_segment("0002.jsonl", b"\n\n")
        seg = self._write_segment("0005.jsonl", (self._legacy() + "\n").encode())
        chained = self._chained()
        self._write_active((json.dumps(chained) + "\n").encode())
        out = self._migrate()
        self.assertEqual(out["result"], "MIGRATED")
        self.assertEqual(out["legacy_records"], 1)
        self.assertEqual(out["files"], 1)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        evidence._rotate(self.ws)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        self.assertEqual(open(seg, "rb").read(), (self._legacy() + "\n").encode())

    def test_rotation_repeated_rotation_and_prune_attempt_keep_prefix(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        self._migrate()
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        active_before = open(self._active(), "rb").read()
        self.assertTrue(active_before.startswith(body))
        self.assertGreater(len(active_before), len(body))
        with patch("os.replace", side_effect=OSError("injected")):
            with self.assertRaises(OSError):
                evidence._rotate(self.ws)
        self.assertEqual(open(self._active(), "rb").read(), active_before)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        first = evidence._rotate(self.ws)
        # Interrupted rotation: segment moved, no active log yet.
        self.assertFalse(os.path.lexists(self._active()))
        self.assertEqual(open(first, "rb").read(), active_before)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        second = evidence._rotate(self.ws)
        self.assertNotEqual(first, second)
        evidence.record(self.ws, self.project, "validate", None,
                        {"findings": [], "ok": True})
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        before = {path: open(path, "rb").read()
                  for path in evidence._log_files(self.ws)}
        from pbz.checks import LEDGER_DAYS
        legacy_day = dt.date.fromisoformat(TS[:10])
        today = legacy_day + dt.timedelta(days=LEDGER_DAYS + 1)
        # Cutoff is past every fixture record, so an old chained segment
        # would prune (control: test_prune_invalid_pending_genesis_segment);
        # the legacy-bearing segment must not.
        self.assertGreater((today - dt.timedelta(days=LEDGER_DAYS)).isoformat(),
                           TS[:10])
        pruned = evidence.prune(self.ws, today=today)
        self.assertEqual(pruned["pruned_segments"], 0)
        self.assertEqual({path: open(path, "rb").read()
                          for path in evidence._log_files(self.ws)}, before)
        self.assertTrue(open(first, "rb").read().startswith(body))
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_dangling_manifest_link_is_invalid_state(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        self._review(accept=True)
        good_active = open(self._active(), "rb").read()
        manifest = open(self._manifest(), "rb").read()
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        os.remove(self._manifest())
        try:
            os.symlink(os.path.join(self.ws.pbz_dir, "no-such-manifest.json"),
                       self._manifest())
        except OSError:
            self.skipTest("file symlink is unavailable")
        self.assertTrue(os.path.lexists(self._manifest()))
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        self.assertEqual(self._review()["result"], "INCOMPLETE")
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        with patch("pbz.evidence.mirror_rev") as mirror:
            with self.assertRaises(PbzError) as caught:
                evidence.record(self.ws, self.project, "validate", None,
                                {"findings": [], "ok": True})
        self.assertEqual(caught.exception.code, "REFUSED")
        mirror.assert_not_called()
        self.assertEqual(open(self._active(), "rb").read(), good_active)
        os.remove(self._manifest())
        with open(self._manifest(), "wb") as handle:
            handle.write(manifest)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")


    def test_missing_key_malformed_index_over_cap_beside_manifest(self):
        self._write_active((self._legacy() + "\n").encode())
        self._migrate()
        self._review(accept=True)
        good_active = open(self._active(), "rb").read()
        manifest = open(self._manifest(), "rb").read()
        key = open(self._key_path(), "rb").read()
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

        os.remove(self._key_path())
        self._assert_invalid_everywhere(good_active, manifest, None)
        with open(self._key_path(), "wb") as handle:
            handle.write(key)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

        index = os.path.join(self.ws.pbz_dir, "evidence.chain.json")
        for payload in (b"junk\n", b'{"anchor": "' + b"f" * 64 + b'"}\n'):
            with open(index, "wb") as handle:
                handle.write(payload)
            checked = evidence.verify_chain(self.ws)
            self.assertEqual(checked["chain"], "BROKEN")
            self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
            self.assertEqual(self._review()["result"], "INCOMPLETE")
            self.assertEqual(evidence._accepted_macs(self.ws), set())
            with patch("pbz.evidence.mirror_rev") as mirror:
                with self.assertRaises(PbzError) as caught:
                    evidence.record(self.ws, self.project, "validate", None,
                                    {"findings": [], "ok": True})
            self.assertEqual(caught.exception.code, "REFUSED")
            mirror.assert_not_called()
            os.remove(index)
            self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

        with open(self._manifest(), "wb") as handle:
            handle.write(b"x" * (evidence._MIGRATION_CAP + 1))
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        with open(self._manifest(), "wb") as handle:
            handle.write(manifest)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_exact_cap_manifest_validates_over_cap_refuses_before_key(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        self._migrate()
        size = len(open(self._manifest(), "rb").read())
        os.remove(self._manifest())
        os.remove(self._key_path())
        with patch.object(evidence, "_MIGRATION_CAP", size):
            self.assertEqual(self._migrate()["result"], "MIGRATED")
            self.assertEqual(len(open(self._manifest(), "rb").read()), size)
            self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
        os.remove(self._manifest())
        os.remove(self._key_path())
        with patch.object(evidence, "_MIGRATION_CAP", size - 1):
            with self.assertRaises(PbzError) as caught:
                self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertFalse(os.path.lexists(self._key_path()))
        self.assertEqual(open(self._active(), "rb").read(), body)

    def test_manifest_write_failure_after_key_creation_retries_same_key(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        with patch("pbz.evidence.write_text", side_effect=OSError("disk")):
            with self.assertRaises(PbzError) as caught:
                self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertTrue(os.path.lexists(self._key_path()))
        key = open(self._key_path(), "rb").read()
        self.assertEqual(self._migrate()["result"], "MIGRATED")
        self.assertEqual(open(self._key_path(), "rb").read(), key)
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_concurrent_migration_serializes(self):
        import threading
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        results, errors = [], []
        entered, release = threading.Event(), threading.Event()
        second_attempt = threading.Event()
        real_write = evidence.write_text
        from pbz import checks
        real_lock_fd = checks._lock_fd

        def slow_write(*args, **kwargs):
            entered.set()
            if not release.wait(30):
                raise AssertionError("publication release timed out")
            return real_write(*args, **kwargs)

        def signalling_lock_fd(fd):
            # Acquisition level: the second worker is inside _lock_fd,
            # about to block on the flock the first worker holds.
            if threading.current_thread().name == "second-migration":
                second_attempt.set()
            return real_lock_fd(fd)

        def run():
            try:
                results.append(evidence.migrate_legacy(self.ws)["result"])
            except Exception as err:  # noqa: BLE001 - asserted below
                errors.append(err)

        first = threading.Thread(target=run, name="first-migration")
        second = threading.Thread(target=run, name="second-migration")
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.write_text", side_effect=slow_write), \
             patch("pbz.checks._lock_fd", side_effect=signalling_lock_fd):
            try:
                first.start()
                self.assertTrue(entered.wait(30),
                                "first migration never reached publication")
                second.start()
                self.assertTrue(second_attempt.wait(30),
                                "second migration never reached lock acquisition")
                # Controlled probe: the evidence lock cannot be acquired
                # nonblocking while the first migration holds it inside
                # publication, so the second acquisition cannot complete.
                lock_path = evidence.pbz_state_path(self.ws, "evidence.lock")
                probe_fd = os.open(lock_path, os.O_RDWR)
                try:
                    os.lseek(probe_fd, 0, os.SEEK_SET)
                    if os.name == "nt":
                        import msvcrt
                        with self.assertRaises(OSError):
                            msvcrt.locking(probe_fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(probe_fd,
                                        fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(probe_fd)
                self.assertTrue(second.is_alive())
                self.assertEqual(results, [])
            finally:
                release.set()
                if first.ident is not None:
                    first.join(30)
                if second.ident is not None:
                    second.join(30)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), ["ALREADY_MIGRATED", "MIGRATED"])
        self.assertEqual(open(self._active(), "rb").read(), body)
        self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")

    def test_legacy_static_contract_never_static_proof(self):
        digest = "s" + "1" * 12
        legacy = self._legacy(
            verb="interactions", stage="STATIC_CONTRACT", scope="interactions",
            summary={"ids": ["CANARY-ID"], "counts": {"MATCH": 1},
                     "spec_digest": digest, "outcome": "INCOMPLETE",
                     "executed": False, "native_executed": False})
        self._write_active((legacy + "\n").encode())
        self._migrate()
        entries, _skipped, _state = evidence._review_entries(self.ws, self.project)
        self.assertEqual(len(entries), 1)
        self.assertFalse(evidence.static_proof_ok(
            entries, mirror_rev=M, spec_digest=digest))
        unmarked = [{k: v for k, v in entries[0].items()
                     if k != "_legacy_migrated"}]
        self.assertTrue(evidence.static_proof_ok(
            unmarked, mirror_rev=M, spec_digest=digest))
        review = self._review()
        self.assertEqual(self._stage(review, "STATIC_CONTRACT")["status"],
                         "LEGACY_MIGRATED")
        self.assertFalse(review["coverage"]["static_contract"])
        rendered = json.dumps(review) + "\n".join(self.packets)
        self.assertNotIn("CANARY-ID", rendered)

    def test_cli_accept_combination_and_spec_prevalidation(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        argv = ["--workspace", self.root, "review",
                "--migrate-legacy-evidence", "--accept"]
        out = io.StringIO()
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.review") as review, \
             patch("sys.stdout", out):
            rc = cli.main(argv)
        self.assertNotEqual(rc, 0)
        self.assertIn("BAD_REQUEST", out.getvalue())
        review.assert_not_called()
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)

        argv = ["--workspace", self.root, "review",
                "--migrate-legacy-evidence",
                "--interactions-spec", "no-such-spec.json"]
        out = io.StringIO()
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.migrate_legacy") as migrate, \
             patch("pbz.evidence.review") as review, \
             patch("sys.stdout", out):
            rc = cli.main(argv)
        self.assertNotEqual(rc, 0)
        self.assertIn("BAD_REQUEST", out.getvalue())
        migrate.assert_not_called()
        review.assert_not_called()
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)

        bad_spec = os.path.join(self.root, "bad-spec.json")
        with open(bad_spec, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        argv[-1] = bad_spec
        out = io.StringIO()
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.migrate_legacy") as migrate, \
             patch("pbz.evidence.review") as review, \
             patch("sys.stdout", out):
            rc = cli.main(argv)
        self.assertNotEqual(rc, 0)
        self.assertIn("BAD_REQUEST", out.getvalue())
        migrate.assert_not_called()
        review.assert_not_called()
        self.assertFalse(os.path.lexists(self._manifest()))
        self.assertEqual(open(self._active(), "rb").read(), body)

    def test_other_project_and_unknown_field_canaries_never_render(self):
        canary = "CANARY-OTHER|pipe`tick<script>"
        other = self._legacy(
            verb="check", stage="EXECUTED", scope="check:" + canary,
            summary={"checks": {"PASS": 1}, "ids": [canary],
                     "outcome": "PASS", "executed": True},
            project="OtherCanary")
        mine = self._legacy()
        self._write_active((other + "\n" + mine + "\n").encode())
        out = self._migrate()
        self.assertEqual(out["legacy_records"], 2)
        self.assertNotIn(canary, json.dumps(out))
        review = self._review()
        self.assertEqual(review["legacy_evidence"]["records"], 1)
        rendered = json.dumps(review) + "\n".join(self.packets)
        self.assertNotIn(canary, rendered)
        self.assertNotIn("CANARY-OTHER", rendered)
        self.assertNotIn("OtherCanary", rendered)
        self.assertNotIn("<script>", rendered)

        for bad in (
                self._legacy(summary={"errors": 0, "warnings": 0,
                                      "outcome": "PASS", "note": canary}),
                _line("validate", "PARSED", "validate",
                      {"errors": 0, "warnings": 0, "outcome": "PASS"},
                      extra={"note": canary}),
                self._legacy(summary={"errors": 0, "warnings": 0,
                                      "outcome": canary})):
            self._write_active((bad + "\n").encode())
            if os.path.lexists(self._manifest()):
                os.remove(self._manifest())
            with self.assertRaises(PbzError) as caught:
                self._migrate()
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertNotIn(canary, caught.exception.detail)
            self.assertFalse(os.path.lexists(self._manifest()))

    def test_redaction_helpers_fail_closed(self):
        # Every case in its own subTest: no parent failure can short-circuit
        # the remaining fixtures.
        with self.subTest(case="scope"):
            self.assertEqual(evidence._legacy_scope("CANARYPREFIX:secret"),
                             "[redacted]")
            self.assertEqual(evidence._legacy_scope("synth-test:golden name"),
                             "synth-test:[redacted]")
            self.assertEqual(evidence._legacy_scope("review:historical note"),
                             "review:[redacted]")
            self.assertEqual(evidence._legacy_scope("check:CANARY-ID"),
                             "check:[redacted]")
            self.assertEqual(evidence._legacy_scope("validate"), "validate")
        with self.subTest(case="summary_values_and_count_map"):
            summary = {"outcome": "CANARY|X", "result": "CANARY",
                       "status": "CANARY", "action": "CANARY",
                       "coverage": "CANARY", "file": "CANARY",
                       "validation": {"tom": "PASS", "report_schema": "FAIL",
                                      "CANARYKEY": "PASS"},
                       "checks": {"CANARY": 1},
                       "ids": ["CANARY-ID"]}
            rendered = json.dumps(evidence._redact_summary(summary))
            self.assertNotIn("CANARY", rendered)
        # Isolated so redacted-key collisions cannot mask a leak.
        for case, hostile in (
                ("nested_unknown_key", {"nested": {"CANARYKEY": "value"}}),
                ("unknown_top_level_key", {"CANARYKEY": "value"})):
            with self.subTest(case=case):
                redacted = evidence._redact_summary(hostile)
                self.assertNotIn("CANARY", json.dumps(redacted))
                self.assertIn("[redacted]", redacted)
        with self.subTest(case="closed_vocabulary_kept"):
            kept = evidence._redact_summary(
                {"outcome": "PASS", "action": "open", "coverage": "QUERY_ONLY",
                 "file": "HANDOFF.md",
                 "validation": {"tom": "PASS", "report_schema": "NOT_RUN"}})
            self.assertEqual(kept["outcome"], "PASS")
            self.assertEqual(kept["action"], "open")
            self.assertEqual(kept["coverage"], "QUERY_ONLY")
            self.assertEqual(kept["file"], "HANDOFF.md")
            self.assertEqual(kept["validation"],
                             {"tom": "PASS", "report_schema": "NOT_RUN"})

    def test_mixed_stage_legacy_summary_cell_escaped(self):
        canary = "CANARY-ID|pipe`tick<script>"
        legacy = self._legacy(
            verb="check", stage="EXECUTED", scope="check",
            summary={"checks": {"PASS": 1}, "ids": [canary],
                     "outcome": "PASS", "executed": True})
        chained = self._chained(
            verb="health", stage="EXECUTED", scope="health",
            summary={"health_errors": 0, "unprocessed_tables": 0,
                     "outcome": "PASS", "executed": True})
        self._write_active((legacy + "\n" + json.dumps(chained) + "\n").encode())
        self._migrate()
        review = self._review()
        executed = self._stage(review, "EXECUTED")
        self.assertEqual(executed["status"], "PARTIAL")
        packet = "\n".join(self.packets)
        self.assertNotIn(canary, packet)
        self.assertNotIn("CANARY-ID", packet)
        self.assertNotIn("<script>", packet)
        self.assertIn("| check | LEGACY_MIGRATED | PASS |", packet)
        out = {"revision": {"mirror": M, "real": R}, "pending_edits": False,
               "edits_unknown": False, "suggested_tests": [],
               "coverage": {"external_consumers": "none registered",
                            "human_visual_review": "LEGACY_MIGRATED"},
               "evidence": [{"stage": "EXECUTED", "status": "PARTIAL",
                             "verb": "check", "when": TS,
                             "summary": {"note": "a|b`c<d>"},
                             "items": [
                                 {"scope": "check", "status": "LEGACY_MIGRATED",
                                  "verb": "check", "when": TS,
                                  "summary": {"outcome": "PASS"}},
                                 {"scope": "health", "status": "CURRENT",
                                  "verb": "health", "when": TS,
                                  "summary": {"outcome": "PASS"}}]}]}
        rendered = evidence._markdown(out, self.ws, self.project, [])
        self.assertIn(r'{"note": "a\|b\`c&lt;d&gt;"}', rendered)
        self.assertNotIn('{"note": "a|b`c<d>"}', rendered)
        self.assertEqual(evidence._md("a\\b|c"), r"a\\b\|c")

    # -- amendment 8: Unicode blankness, segment position, section 7 gaps --
    def _evidence_snapshot(self):
        state = {}
        for base, _dirs, names in os.walk(self.ws.pbz_dir):
            for name in names:
                if name == "evidence.lock":
                    continue
                path = os.path.join(base, name)
                with open(path, "rb") as handle:
                    state[os.path.relpath(path, self.ws.pbz_dir)] = \
                        handle.read()
        state["key"] = (open(self._key_path(), "rb").read()
                        if os.path.lexists(self._key_path()) else None)
        state["active_exists"] = os.path.lexists(self._active())
        return state

    def _assert_rejected_everywhere(self, before):
        checked = evidence.verify_chain(self.ws)
        self.assertEqual(checked["chain"], "BROKEN")
        self.assertEqual(checked["reason"], "LEGACY_MIGRATION_MISMATCH")
        self.assertEqual(self._evidence_snapshot(), before)
        self.assertEqual(self._review()["result"], "INCOMPLETE")
        self.assertEqual(self._evidence_snapshot(), before)
        entries, _skipped = evidence._load_entries(self.ws, self.project)
        self.assertEqual(entries, [])
        self.assertEqual(self._evidence_snapshot(), before)
        self.assertEqual(evidence._accepted_macs(self.ws), set())
        self.assertEqual(self._evidence_snapshot(), before)
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._evidence_snapshot(), before)
        with self.assertRaises(PbzError) as caught:
            evidence.record(self.ws, self.project, "validate", None,
                            {"findings": [], "ok": True})
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._evidence_snapshot(), before)

    def test_unicode_blank_remainder_invalid_in_rotated_segment(self):
        remainders = ["\u00a0".encode("utf-8"), b"\x1c",
                      "\u2003".encode("utf-8")]
        for terminated in (True, False):
            for remainder in remainders:
                if not terminated:
                    remainder = b"\n" + remainder
                for active in ("empty", "missing", "later"):
                    with self.subTest(terminated=terminated,
                                      remainder=remainder, active=active):
                        self.setUp()
                        body = self._legacy().encode()
                        if terminated:
                            body += b"\n"
                        self._write_active(body)
                        self.assertEqual(self._migrate()["result"],
                                         "MIGRATED")
                        with open(self._active(), "ab") as handle:
                            handle.write(remainder)
                        segment = evidence._rotate(self.ws)
                        if active == "empty":
                            with open(self._active(), "wb") as handle:
                                handle.write(b"")
                        elif active == "later":
                            # Migrated segment is neither only nor last.
                            self._write_segment("0009.jsonl", b"\n")
                            with open(self._active(), "wb") as handle:
                                handle.write(b"")
                        else:
                            self.assertFalse(os.path.lexists(self._active()))
                        with open(segment, "rb") as handle:
                            self.assertEqual(handle.read(), body + remainder)
                        self._assert_rejected_everywhere(
                            self._evidence_snapshot())

    def test_blank_remainder_missing_active_and_separator_control(self):
        # Terminated prefix plus extra LF, rotated, no active log yet:
        # still invalid everywhere. Separator control: valid.
        for terminated, chain in ((True, "BROKEN"), (False, "OK")):
            with self.subTest(terminated=terminated):
                self.setUp()
                body = self._legacy().encode()
                if terminated:
                    body += b"\n"
                self._write_active(body)
                self.assertEqual(self._migrate()["result"], "MIGRATED")
                with open(self._active(), "ab") as handle:
                    handle.write(b"\n")
                evidence._rotate(self.ws)
                self.assertFalse(os.path.lexists(self._active()))
                if chain == "BROKEN":
                    self._assert_rejected_everywhere(
                        self._evidence_snapshot())
                else:
                    self.assertEqual(
                        evidence.verify_chain(self.ws)["chain"], "OK")

    def test_nothing_to_migrate_empty_and_rotated_current_format(self):
        self._write_active(b"")
        before = self._evidence_snapshot()
        self.assertEqual(self._migrate()["result"], "NOTHING_TO_MIGRATE")
        self.assertEqual(self._evidence_snapshot(), before)
        self.assertFalse(os.path.lexists(self._manifest()))

        self.setUp()
        first = self._chained()
        second = self._chained(prev=first["chain_mac"])
        self._write_segment("0001.jsonl",
                            (json.dumps(first) + "\n").encode())
        self._write_active((json.dumps(second) + "\n").encode())
        before = self._evidence_snapshot()
        self.assertEqual(self._migrate()["result"], "NOTHING_TO_MIGRATE")
        self.assertEqual(self._evidence_snapshot(), before)
        self.assertFalse(os.path.lexists(self._manifest()))

    def test_migration_commits_then_review_fails_retry_already(self):
        body = (self._legacy() + "\n").encode()
        self._write_active(body)
        argv = ["--workspace", self.root, "review",
                "--migrate-legacy-evidence"]
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.review",
                   side_effect=PbzError("REFUSED", "packet failed")) as rev:
            rc = cli.main(argv)
        self.assertNotEqual(rc, 0)
        rev.assert_called_once()
        self.assertTrue(os.path.lexists(self._manifest()))
        manifest_before = open(self._manifest(), "rb").read()
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry",
                   return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet",
                   side_effect=lambda ws, alias, text, folder:
                   self.packets.append(text) or "pbz-workspace/REVIEW.md"), \
             patch("pbz.handoff.accept_generated", return_value=False):
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        self.assertIn("Migration result: ALREADY_MIGRATED",
                      "\n".join(self.packets).splitlines())
        self.assertEqual(open(self._manifest(), "rb").read(),
                         manifest_before)
        self.assertEqual(open(self._active(), "rb").read(), body)

    def test_missing_key_chained_suffix_refuses_without_writes(self):
        chained = self._chained()
        body = (self._legacy() + "\n" + json.dumps(chained) + "\n").encode()
        self._write_active(body)
        os.remove(self._key_path())
        before = self._evidence_snapshot()
        with self.assertRaises(PbzError) as caught:
            self._migrate()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._evidence_snapshot(), before)
        self.assertFalse(os.path.lexists(self._manifest()))

    def test_cli_migration_metadata_reaches_packet(self):
        self._write_active((self._legacy() + "\n").encode())
        argv = ["--workspace", self.root, "review",
                "--migrate-legacy-evidence"]
        with patch("pbz.cli._is_human", return_value=True), \
             patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry",
                   return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet",
                   side_effect=lambda ws, alias, text, folder:
                   self.packets.append(text) or "pbz-workspace/REVIEW.md"), \
             patch("pbz.handoff.accept_generated", return_value=False):
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        lines = "\n".join(self.packets).splitlines()
        self.assertIn("Migration result: MIGRATED", lines)
        self.assertIn("Migration scope: workspace", lines)

    def test_cli_flag_registered(self):
        # parser_only returns the argument parser without dispatching.
        args = cli.main(parser_only=True).parse_args(
            ["review", "--migrate-legacy-evidence"])
        self.assertTrue(args.migrate_legacy_evidence)


class UnsafeEvidenceTests(unittest.TestCase):
    """PKG-N-18 chunk 2: UNSAFE_ACCEPTED evidence variant and BOUND unsafe_waivers."""

    SPEC_DIGEST = "s" + "a" * 12

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-unsafe-ev-")
        self.addCleanup(self.tmp.cleanup)
        env_updates = {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")}
        if os.name != "nt":
            env_updates["PBZ_FAKE_DPAPI"] = "1"
            env_updates["PBZ_TEST_HARNESS"] = "1"
        env_patch = patch.dict(os.environ, env_updates)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        had_unsafe = "PBZ_UNSAFE" in os.environ
        prev_unsafe = os.environ.pop("PBZ_UNSAFE", None)

        def _restore_unsafe():
            if had_unsafe:
                os.environ["PBZ_UNSAFE"] = prev_unsafe
            else:
                os.environ.pop("PBZ_UNSAFE", None)

        self.addCleanup(_restore_unsafe)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        with open(os.path.join(self.root, "Canary.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        self.ws = Workspace(self.root)
        self.project = Project(self.ws, "Canary")
        os.makedirs(self.ws.mirror, exist_ok=True)
        self.packets = []

    def _active_path(self) -> str:
        return os.path.join(self.ws.pbz_dir, "evidence.jsonl")

    def _read_records(self) -> list[dict]:
        path = self._active_path()
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def _write_chained(self, records: list[dict]) -> None:
        from pbz import dpapi
        key = dpapi.load_key(self.ws.private)
        prev = evidence._anchor(self.ws)
        lines = []
        for rec in records:
            clean = evidence._nocr(dict(rec))
            clean.pop("chain_mac", None)
            clean["chain_prev"] = prev
            clean["chain_mac"] = evidence._mac(key, prev, clean)
            prev = clean["chain_mac"]
            lines.append(json.dumps(clean, ensure_ascii=False))
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self._active_path(), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + ("\n" if lines else ""))

    def _seed_pending_handoff(self) -> str:
        import hashlib
        from pbz import handoff
        body = "# Visual review checklist: Canary\n\n- [ ] Overview: check\n"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:20]
        rel = f"pbz-workspace/handoffs/{digest}.md"
        hdir = os.path.join(self.ws.mirror, "handoffs")
        os.makedirs(hdir, exist_ok=True)
        with open(os.path.join(hdir, f"{digest}.md"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(body)
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        hstate = os.path.join(self.ws.pbz_dir, "handoff.json")
        state = {
            "version": 2,
            "projects": {
                "Canary": {
                    "generated": "20260102_030405_aaaaaaaa",
                    "packet": rel,
                    "revision": {"mirror": M, "real": R},
                }
            },
        }
        with open(hstate, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(state))
        return hstate

    def _review_via_api(self, *, accept=False, unsafe=None, pending=False,
                        edits_unknown=False, cur_m=M, cur_r=R):
        import inspect
        if unsafe is not None and "unsafe" not in inspect.signature(evidence.review).parameters:
            self.fail("evidence.review() does not accept unsafe parameter yet")
        ch = {"result": "CHANGED", "model": [], "report": []} if pending else {"result": "UNCHANGED", "model": [], "report": []}
        kwargs = {"accept": accept}
        if unsafe is not None:
            kwargs["unsafe"] = unsafe
        with patch("pbz.evidence.mirror_rev", return_value=cur_m), \
             patch("pbz.evidence.real_rev", return_value=cur_r), \
             patch("pbz.changes.run", side_effect=PbzError("NO_HISTORY", "x") if edits_unknown else (lambda *a, **k: ch)), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet",
                   side_effect=lambda ws, alias, text, folder:
                   self.packets.append(text) or "pbz-workspace/REVIEW.md"), \
             patch("pbz.consent._human_terminal", return_value=True):
            return evidence.review(self.ws, self.project, **kwargs)

    def _run_cli_review(self, argv):
        import contextlib
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with patch("pbz.evidence.mirror_rev", return_value=M), \
             patch("pbz.evidence.real_rev", return_value=R), \
             patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet",
                   side_effect=lambda ws, alias, text, folder:
                   self.packets.append(text) or "pbz-workspace/REVIEW.md"), \
             patch("pbz.consent._human_terminal", return_value=True), \
             contextlib.redirect_stdout(out_buf), \
             contextlib.redirect_stderr(err_buf):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                self.fail(f"cli.main({argv!r}) exited via SystemExit({exc.code}): stderr={err_buf.getvalue()!r}")
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()

    def test_review_output_omits_empty_unsafe_accepted_stage(self):
        rev = self._review_via_api(accept=False)
        stages = [e["stage"] for e in rev["evidence"]]
        self.assertNotIn("UNSAFE_ACCEPTED", stages)
        self.assertIn("HUMAN_ACCEPTED", stages)

    def test_cli_review_accept_under_unsafe_and_plain_review_records_nothing(self):
        with self.subTest(case="plain-review-safe"):
            rc, data, _ = self._run_cli_review(["--workspace", self.root, "review"])
            self.assertEqual(rc, 0)
            self.assertNotIn("unsafe", data)
            self.assertFalse(os.path.exists(self._active_path()))

        with self.subTest(case="plain-review-unsafe"):
            rc, data, err = self._run_cli_review(["--unsafe", "--workspace", self.root, "review"])
            self.assertEqual(rc, 0)
            self.assertIs(data.get("unsafe"), True)
            self.assertIn("UNSAFE", err)
            self.assertFalse(os.path.exists(self._active_path()))

        with self.subTest(case="review-accept-unsafe"):
            self.assertIn("UNSAFE_ACCEPTED", evidence.STAGES)
            rc, data, err = self._run_cli_review(["--unsafe", "--workspace", self.root, "review", "--accept"])
            self.assertEqual(rc, 0)
            self.assertIs(data.get("unsafe"), True)
            self.assertIn("UNSAFE", err)
            recs = self._read_records()
            self.assertEqual(len(recs), 1)
            rec = recs[0]
            self.assertEqual(rec["stage"], "UNSAFE_ACCEPTED")
            self.assertEqual(rec["verb"], "review --accept")
            self.assertEqual(rec["summary"], {"accepted": True})
            self.assertEqual(rec["scope"], "review:--accept")
            self.assertEqual(rec["mirror_rev"], M)
            self.assertEqual(rec["real_rev"], R)
            self.assertEqual(rec["project"], "Canary")
            self.assertEqual(evidence.verify_chain(self.ws)["chain"], "OK")
            self.assertEqual(data["coverage"]["human_visual_review"], "NOT_RUN")

        with self.subTest(case="safe-review-accept-control"):
            if os.path.exists(self._active_path()):
                os.remove(self._active_path())
            rc, data, err = self._run_cli_review(["--workspace", self.root, "review", "--accept"])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertNotIn("unsafe", data)
            recs = self._read_records()
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["stage"], "HUMAN_ACCEPTED")
            self.assertEqual(data["coverage"]["human_visual_review"], "CURRENT")

    def test_unsafe_accepted_exclusions_staleness_non_displacement_and_review_md(self):
        from pbz import handoff
        self.assertIn("UNSAFE_ACCEPTED", evidence.STAGES)
        hstate = self._seed_pending_handoff()
        with patch("pbz.handoff.accept_generated", wraps=handoff.accept_generated) as accept_spy:
            out = self._review_via_api(accept=True, unsafe=True)
        with self.subTest(case="handoff-cursor-not-advanced"):
            accept_spy.assert_not_called()
            with open(hstate, encoding="utf-8") as handle:
                saved_handoff = json.load(handle)
            self.assertNotIn("accepted", saved_handoff["projects"]["Canary"])
        with self.subTest(case="coverage-and-review-md-distinct"):
            self.assertEqual(out["coverage"]["human_visual_review"], "NOT_RUN")
            unsafe_stage = next(s for s in out["evidence"] if s["stage"] == "UNSAFE_ACCEPTED")
            self.assertEqual(unsafe_stage["status"], "CURRENT")
            human_stage = next(s for s in out["evidence"] if s["stage"] == "HUMAN_ACCEPTED")
            self.assertEqual(human_stage["status"], "NOT_RUN")
            md = self.packets[-1]
            self.assertIn("UNSAFE_ACCEPTED", md)
            self.assertIn("Human visual review: NOT_RUN", md)
            self.assertNotIn("Human visual review: CURRENT", md)

        unsafe_entry = _line("review --accept", "UNSAFE_ACCEPTED", "review:--accept", {"accepted": True})
        static_entry = json.loads(_line(
            "interactions", "STATIC_CONTRACT", "interactions",
            {"ids": ["i1"], "counts": {"MATCH": 1}, "spec_digest": self.SPEC_DIGEST,
             "outcome": "INCOMPLETE", "executed": False, "native_executed": False},
        ))
        unsafe_dict = json.loads(unsafe_entry)
        with self.subTest(case="static-proof-ok-exclusion"):
            self.assertFalse(evidence.static_proof_ok([unsafe_dict], mirror_rev=M, spec_digest=self.SPEC_DIGEST))
            self.assertTrue(evidence.static_proof_ok([static_entry, unsafe_dict],
                                                     mirror_rev=M, spec_digest=self.SPEC_DIGEST))
            consumed = evidence.consume_static([static_entry, unsafe_dict],
                                               mirror_rev=M, spec_digest=self.SPEC_DIGEST)
            self.assertFalse(consumed["human_accepted"])

        for label, kw, expected_stage, expected_item in (
            ("current", {}, "CURRENT", "CURRENT"),
            ("stale-mirror", {"cur_m": "m" + "f" * 12}, "STALE", "STALE"),
            ("stale-real", {"cur_r": "r" + "f" * 12}, "STALE", "STALE"),
            ("stale-pending", {"pending": True}, "STALE", "STALE (pending edits not pushed)"),
            ("stale-edits-unknown", {"edits_unknown": True}, "STALE", "STALE"),
        ):
            with self.subTest(staleness=label):
                rev = self._review_via_api(accept=False, **kw)
                st = next(s for s in rev["evidence"] if s["stage"] == "UNSAFE_ACCEPTED")
                self.assertEqual(st["status"], expected_stage)
                self.assertEqual(len(st["items"]), 1)
                self.assertEqual(st["items"][0]["status"], expected_item)

        for label, human_m, expected_human in (
            ("current-human-not-displaced", M, "CURRENT"),
            ("stale-human-not-displaced", "m" + "0" * 12, "STALE"),
        ):
            with self.subTest(non_displacement=label):
                human_rec = json.loads(_line(
                    "review --accept", "HUMAN_ACCEPTED", "review:--accept", {"accepted": True},
                ))
                human_rec["mirror_rev"] = human_m
                unsafe_rec = json.loads(unsafe_entry)
                self._write_chained([human_rec, unsafe_rec])
                rev = self._review_via_api(accept=False)
                self.assertEqual(rev["coverage"]["human_visual_review"], expected_human)
                u_stage = next(s for s in rev["evidence"] if s["stage"] == "UNSAFE_ACCEPTED")
                self.assertEqual(u_stage["status"], "CURRENT")

    def test_unsafe_accepted_closed_shapes_and_legacy_exclusion(self):
        self.assertIn("UNSAFE_ACCEPTED", evidence.STAGES)
        base = {"ts": TS, "project": "Canary", "verb": "review --accept",
                "mirror_rev": M, "real_rev": R, "stage": "UNSAFE_ACCEPTED",
                "scope": "review:--accept", "summary": {"accepted": True}}
        with self.subTest(case="valid-closed-shape"):
            self.assertEqual(evidence._summary_scope("review --accept", "UNSAFE_ACCEPTED",
                                                     "review:--accept", {"accepted": True}),
                             "review:--accept")
            self.assertEqual(evidence._summary_scope("review --accept", "UNSAFE_ACCEPTED",
                                                     None, {"accepted": True}),
                             "review:--accept")
            self.assertIsNotNone(evidence._validate_payload(dict(base), "Canary"))

        bad_cases = (
            ("accepted-false", {"summary": {"accepted": False}}),
            ("accepted-int", {"summary": {"accepted": 1}}),
            ("accepted-str", {"summary": {"accepted": "true"}}),
            ("empty-summary", {"summary": {}}),
            ("extra-summary-key", {"summary": {"accepted": True, "unsafe": True}}),
            ("extra-summary-note", {"summary": {"accepted": True, "note": "x"}}),
            ("wrong-verb", {"verb": "review"}),
            ("wrong-verb-unsafe", {"verb": "review --unsafe"}),
            ("wrong-scope", {"scope": "review:--unsafe"}),
            ("free-scope", {"scope": "review:notes"}),
            ("empty-scope", {"scope": ""}),
        )
        for label, overrides in bad_cases:
            with self.subTest(invalid=label):
                cand = {**base, **overrides}
                self.assertIsNone(evidence._summary_scope(cand["verb"], cand["stage"], cand["scope"], cand["summary"]))
                self.assertIsNone(evidence._validate_payload(cand, "Canary"))

        legacy_cases = (
            ("legacy-review-verb", {**base, "verb": "review", "scope": None}),
            ("legacy-review-prefix", {**base, "scope": "review:legacy"}),
            ("exact-unsafe-in-legacy", dict(base)),
        )
        for label, cand in legacy_cases:
            with self.subTest(legacy=label):
                self.assertIsNone(evidence._legacy_payload(cand))

        human_legacy = {**base, "stage": "HUMAN_ACCEPTED", "verb": "review", "scope": None}
        migrated = evidence._legacy_payload(human_legacy)
        self.assertIsNotNone(migrated)
        self.assertEqual(migrated["stage"], "HUMAN_ACCEPTED")

    def test_bound_unsafe_waivers_closed_shapes_summarize_and_review_rendering(self):
        base_summary = {
            "result": "PUSHED", "errors": 0, "tom": True,
            "validation": {"tom": "PASS", "report_schema": "PASS"}, "outcome": "PASS",
        }
        base_rec = {
            "ts": TS, "project": "Canary", "verb": "push", "mirror_rev": M, "real_rev": R,
            "stage": "BOUND", "scope": "push", "summary": base_summary,
        }
        for waivers in (["DESKTOP_OPEN"], ["scoped_extra_paths"], ["DESKTOP_OPEN", "scoped_extra_paths"]):
            with self.subTest(valid_waivers=waivers):
                s = {**base_summary, "unsafe_waivers": list(waivers)}
                self.assertEqual(evidence._summary_scope("push", "BOUND", "push", s), "push")
                self.assertIsNotNone(evidence._validate_payload({**base_rec, "summary": s}, "Canary"))

        bad_waivers = (
            ("empty-list", []),
            ("duplicates", ["DESKTOP_OPEN", "DESKTOP_OPEN"]),
            ("unsorted", ["scoped_extra_paths", "DESKTOP_OPEN"]),
            ("unknown-dirty", ["DESKTOP_DIRTY"]),
            ("unknown-pq", ["PENDING_PQ_CHANGES"]),
            ("unknown-str", ["other"]),
            ("non-list-str", "DESKTOP_OPEN"),
            ("non-list-dict", {"DESKTOP_OPEN": True}),
            ("non-list-int", 1),
            ("none", None),
            ("int-item", [1]),
        )
        for label, bad in bad_waivers:
            with self.subTest(invalid_waivers=label):
                s = {**base_summary, "unsafe_waivers": bad}
                self.assertIsNone(evidence._summary_scope("push", "BOUND", "push", s))
                self.assertIsNone(evidence._validate_payload({**base_rec, "summary": s}, "Canary"))

        with self.subTest(invalid="extra-key-with-waivers"):
            s = {**base_summary, "unsafe_waivers": ["DESKTOP_OPEN"], "extra": 1}
            self.assertIsNone(evidence._summary_scope("push", "BOUND", "push", s))
            self.assertIsNone(evidence._validate_payload({**base_rec, "summary": s}, "Canary"))

        with self.subTest(case="summarize-safe-vs-waived"):
            findings = [{"code": "TOM_PASSED", "severity": "info"}, {"code": "REPORT_SCHEMA_PASSED", "severity": "info"}]
            safe_stage, safe_sum = evidence.summarize("push", None, {"result": "PUSHED", "findings": findings})
            self.assertEqual(safe_stage, "BOUND")
            self.assertNotIn("unsafe_waivers", safe_sum)
            w_stage, w_sum = evidence.summarize("push", None, {
                "result": "PUSHED", "findings": findings, "unsafe_waivers": ["DESKTOP_OPEN"],
            })
            self.assertEqual(w_stage, "BOUND")
            self.assertEqual(w_sum.get("unsafe_waivers"), ["DESKTOP_OPEN"])

        with self.subTest(case="review-md-waived-and-not-clean-proof"):
            findings = [{"code": "TOM_PASSED", "severity": "info"}, {"code": "REPORT_SCHEMA_PASSED", "severity": "info"}]
            with patch("pbz.evidence.mirror_rev", return_value=M), \
                 patch("pbz.evidence.real_rev", return_value=R):
                evidence.record(self.ws, self.project, "push", None, {
                    "result": "PUSHED", "findings": findings, "unsafe_waivers": ["DESKTOP_OPEN"],
                })
            recs = self._read_records()
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["summary"].get("unsafe_waivers"), ["DESKTOP_OPEN"])
            rev = self._review_via_api(accept=False)
            bound_stage = next(s for s in rev["evidence"] if s["stage"] == "BOUND")
            self.assertEqual(bound_stage["status"], "CURRENT")
            md = self.packets[-1]
            self.assertIn("waived", md.lower())
            self.assertIn("DESKTOP_OPEN", md)
            self.assertFalse(evidence.static_proof_ok(recs, mirror_rev=M, spec_digest=self.SPEC_DIGEST))
            self.assertIs(rev["coverage"]["static_contract"], False)
            self.assertEqual(rev["coverage"]["human_visual_review"], "NOT_RUN")
            self.assertIs(rev["coverage"]["runtime_from_static"], False)
            self.assertIs(rev["coverage"]["human_from_static"], False)

        with self.subTest(case="clean-bound-control-not-labeled-waived"):
            os.remove(self._active_path())
            self.packets.clear()
            findings = [{"code": "TOM_PASSED", "severity": "info"}, {"code": "REPORT_SCHEMA_PASSED", "severity": "info"}]
            with patch("pbz.evidence.mirror_rev", return_value=M), \
                 patch("pbz.evidence.real_rev", return_value=R):
                evidence.record(self.ws, self.project, "push", None, {"result": "PUSHED", "findings": findings})
            self._review_via_api(accept=False)
            self.assertNotIn("waived", self.packets[-1].lower())


class BoundRefreshTests(unittest.TestCase):
    """PKG-N-11: refresh BOUND evidence after external rewrites."""

    PASS_FINDINGS = [{"severity": "info", "code": "TOM_PASSED"},
                     {"severity": "info", "code": "REPORT_SCHEMA_PASSED"}]

    def setUp(self):
        from test_mirror_writers_root import _tiny
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _install_private_root(self, self.tmp.name)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        _tiny(self.root)
        self.ws = Workspace(self.root)
        self.project = self.ws.project()
        self.packets = []

    # -- helpers ---------------------------------------------------------
    def _pull(self):
        from pbz import mirror
        return mirror.pull(self.ws, self.project)

    def _revs(self):
        return evidence.mirror_rev(self.ws, self.project), evidence.real_rev(self.ws, self.project)

    def _ledger_path(self):
        return os.path.join(self.ws.pbz_dir, "evidence.jsonl")

    def _ledger_bytes(self):
        path = self._ledger_path()
        return open(path, "rb").read() if os.path.exists(path) else b""

    def _entries(self):
        return [json.loads(line) for line in self._ledger_bytes().decode("utf-8").splitlines() if line.strip()]

    def _seed(self, entries):
        """Append chained entries (dicts without chain fields) via _append_lines."""
        evidence._append_lines(self.ws, [dict(e) for e in entries])

    def _bound(self, revs, outcome="PASS", result="PUSHED", verb="push", errors=0,
               tom="PASS", schema="PASS"):
        return {"ts": TS, "project": "Canary", "verb": verb, "stage": "BOUND", "scope": "push",
                "mirror_rev": revs[0], "real_rev": revs[1],
                "summary": {"result": result, "errors": errors,
                            "tom": True if tom == "PASS" else False if tom == "FAIL" else None,
                            "validation": {"tom": tom, "report_schema": schema},
                            "outcome": outcome}}

    def _accept(self, revs):
        return {"ts": TS, "project": "Canary", "stage": "HUMAN_ACCEPTED",
                "verb": "review --accept", "mirror_rev": revs[0], "real_rev": revs[1],
                "summary": {"accepted": True}}

    def _rewrite_and_pull(self):
        """Simulate a Desktop rewrite: change a real file, then pull."""
        path = os.path.join(self.root, "Canary.SemanticModel", "definition", "tables", "T.tmdl")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("table T\n\tmeasure M = 2\n")
        self._pull()
        return self._revs()

    def _preflight_stub(self, result="PREFLIGHT_OK", findings=None):
        return patch("pbz.mirror.preflight",
                     return_value={"verb": "preflight", "project": "Canary", "result": result,
                                   "findings": list(self.PASS_FINDINGS if findings is None else findings)})

    def _review_out(self, **kwargs):
        def packet(ws, alias, text, folder):
            self.packets.append(text)
            return "pbz-workspace/REVIEW.md"
        with patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet", side_effect=packet):
            return evidence.review(self.ws, self.project, **kwargs)

    def _packet_spy(self):
        return patch("pbz.handoff.write_packet",
                     side_effect=lambda ws, alias, text, folder:
                     self.packets.append(text) or "pbz-workspace/REVIEW.md")

    def _tree_bytes(self, base):
        out = {}
        for cur, _dirs, files in os.walk(base):
            for name in files:
                path = os.path.join(cur, name)
                out[os.path.relpath(path, base)] = open(path, "rb").read()
        return out

    def _state_snapshot(self):
        from pbz import mirror
        manifest = mirror.manifest_path(self.ws, self.project)
        # .pbz/evidence.lock is a coordination file any evidence read creates;
        # it is not project state and is excluded from the snapshot.
        real = {rel: data for rel, data in self._tree_bytes(self.root).items()
                if rel != os.path.join(".pbz", "evidence.lock")}
        return {
            "ledger": self._ledger_bytes(),
            "real": real,
            "mirror": self._tree_bytes(self.ws.mirror) if os.path.isdir(self.ws.mirror) else {},
            "manifest": open(manifest, "rb").read() if os.path.exists(manifest) else None,
            "packets": len(self.packets),
        }

    def _assert_state(self, snapshot):
        self.assertEqual(self._state_snapshot(), snapshot)

    def _stage_item(self, out, stage):
        return next(e for e in out["evidence"] if e["stage"] == stage)

    def _real_report_json(self):
        return os.path.join(self.root, "Canary.Report", "definition", "report.json")

    def _register_image_and_pull(self, item="pic123456.png"):
        data = {"resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources",
                                      "items": [{"name": item, "path": item, "type": "Image"}]}]}
        with open(self._real_report_json(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data) + "\n")
        self._pull()
        return item

    def _stage_pending_image(self, item):
        pending = os.path.join(self.ws.private, "pending-images", "Canary")
        os.makedirs(pending, exist_ok=True)
        with open(os.path.join(pending, item), "wb") as handle:
            handle.write(b"\x89PNG synthetic")

    def _register_visual_and_pull(self, guid="SyntheticVisual1"):
        data = {"resourcePackages": [{"name": guid, "type": "CustomVisual", "items": []}]}
        with open(self._real_report_json(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data) + "\n")
        self._pull()
        return guid

    def _stage_pending_visual(self, guid):
        pending = os.path.join(self.ws.private, "visual-packages", guid)
        os.makedirs(pending, exist_ok=True)
        with open(os.path.join(pending, "package.json"), "w", encoding="utf-8") as handle:
            handle.write("{}\n")

    # -- fixture 1 and 13 -------------------------------------------------
    def test_refresh_appends_bound_at_new_revision_acceptance_stays_stale(self):
        self._pull()
        revs_a = self._revs()
        self._seed([self._bound(revs_a), self._accept(revs_a)])
        revs_b = self._rewrite_and_pull()
        self.assertNotEqual(revs_a, revs_b)
        coverage_before = self._review_out()["coverage"]["human_visual_review"]
        before = self._ledger_bytes()
        with self._preflight_stub():
            meta = evidence.refresh_bound(self.ws, self.project)
        self.assertEqual(meta, {"result": "REFRESHED",
                                "previous": {"mirror": revs_a[0], "real": revs_a[1]},
                                "revision": {"mirror": revs_b[0], "real": revs_b[1]},
                                "errors": 0,
                                "validation": {"tom": "PASS", "report_schema": "PASS"},
                                "outcome": "PASS"})
        entries = self._entries()
        self.assertEqual(len(entries), 3)
        self.assertTrue(self._ledger_bytes().startswith(before))
        new = entries[-1]
        self.assertEqual((new["verb"], new["stage"], new["scope"]),
                         ("review --refresh-bound", "BOUND", "push"))
        self.assertEqual((new["mirror_rev"], new["real_rev"]), revs_b)
        self.assertEqual(new["summary"], {"result": "REFRESHED", "errors": 0, "tom": True,
                                          "validation": {"tom": "PASS", "report_schema": "PASS"},
                                          "outcome": "PASS"})
        out = self._review_out(bound_refresh=meta)
        self.assertEqual(out["bound_refresh"], meta)
        bound = self._stage_item(out, "BOUND")
        self.assertEqual(bound["status"], "CURRENT")
        self.assertEqual(bound["items"][0]["status"], "CURRENT")
        accepted = self._stage_item(out, "HUMAN_ACCEPTED")
        self.assertEqual(accepted["status"], "STALE")
        self.assertEqual(out["coverage"]["human_visual_review"], coverage_before)
        packet = "\n".join(self.packets)
        self.assertIn("Bound refresh: REFRESHED", packet)
        self.assertIn(revs_b[0], packet)
        self.assertIn(revs_b[1], packet)
        after_first = self._ledger_bytes()
        # Fixture 13: refresh again; exactly one acceptance, ledger grew by one line total.
        with self._preflight_stub() as stub:
            meta2 = evidence.refresh_bound(self.ws, self.project)
            stub.assert_not_called()
        self.assertEqual(meta2["result"], "UNCHANGED")
        self.assertEqual(meta2["outcome"], "PASS")
        self.assertEqual(meta2["errors"], 0)
        self.assertEqual(meta2["validation"], {"tom": "PASS", "report_schema": "PASS"})
        self.assertEqual(self._ledger_bytes(), after_first)
        out2 = self._review_out(bound_refresh=meta2)
        self.assertEqual(self._stage_item(out2, "BOUND")["status"], "CURRENT")
        self.assertEqual(self._stage_item(out2, "HUMAN_ACCEPTED")["status"], "STALE")
        entries = self._entries()
        self.assertEqual(len(entries), 3)
        accepts = [e for e in entries if e["stage"] == "HUMAN_ACCEPTED"]
        self.assertEqual(len(accepts), 1)
        self.assertEqual((accepts[0]["mirror_rev"], accepts[0]["real_rev"]), revs_a)

    # -- fixture 2 and 3 --------------------------------------------------
    def test_unchanged_pass_and_fail_echo_without_append(self):
        self._pull()
        revs = self._revs()
        for outcome, result, errors in (("PASS", "PUSHED", 0), ("FAIL", "INVALID", 2)):
            with self.subTest(outcome=outcome):
                path = self._ledger_path()
                if os.path.exists(path):
                    os.remove(path)
                self._seed([self._bound(revs, outcome=outcome, result=result, errors=errors)])
                before = self._ledger_bytes()
                with self._preflight_stub() as stub:
                    meta = evidence.refresh_bound(self.ws, self.project)
                    stub.assert_not_called()
                self.assertEqual(meta["result"], "UNCHANGED")
                self.assertEqual(meta["outcome"], outcome)
                self.assertEqual(meta["errors"], errors)
                self.assertEqual(meta["previous"], {"mirror": revs[0], "real": revs[1]})
                self.assertEqual(self._ledger_bytes(), before)

    def test_incomplete_reruns_and_appends_only_on_changed_summary(self):
        self._pull()
        revs = self._revs()
        self._seed([self._bound(revs, outcome="INCOMPLETE", tom="NOT_RUN", schema="PASS")])
        before = self._ledger_bytes()
        with self._preflight_stub(findings=[{"severity": "info", "code": "REPORT_SCHEMA_PASSED"}]) as stub:
            meta = evidence.refresh_bound(self.ws, self.project)
            stub.assert_called_once()
        self.assertEqual(meta["result"], "UNCHANGED")
        self.assertEqual(meta["outcome"], "INCOMPLETE")
        self.assertEqual(self._ledger_bytes(), before)
        with self._preflight_stub() as stub:
            meta = evidence.refresh_bound(self.ws, self.project)
            stub.assert_called_once()
        self.assertEqual(meta["result"], "REFRESHED")
        self.assertEqual(meta["outcome"], "PASS")
        self.assertEqual(len(self._entries()), 2)

    # -- fixture 4 --------------------------------------------------------
    def test_first_bound_and_latest_chained_governs(self):
        self._pull()
        revs = self._revs()
        with self._preflight_stub():
            meta = evidence.refresh_bound(self.ws, self.project)
        self.assertEqual(meta["result"], "REFRESHED")
        self.assertIsNone(meta["previous"])
        self.assertEqual(len(self._entries()), 1)
        # Historical entries: latest chained governs the UNCHANGED decision.
        path = self._ledger_path()
        os.remove(path)
        stale = ("m" + "c" * 12, "r" + "d" * 12)
        self._seed([self._bound(stale), self._bound(revs, outcome="FAIL", result="INVALID", errors=1)])
        with self._preflight_stub() as stub:
            meta = evidence.refresh_bound(self.ws, self.project)
            stub.assert_not_called()
        self.assertEqual((meta["result"], meta["outcome"]), ("UNCHANGED", "FAIL"))

    def test_migrated_legacy_bound_never_governs_and_aggregate_partial(self):
        self._pull()
        revs = self._revs()
        legacy = {"ts": TS, "project": "Canary", "verb": "push", "stage": "BOUND", "scope": "push",
                  "mirror_rev": revs[0], "real_rev": revs[1],
                  "summary": {"result": "PUSHED", "errors": 0, "tom": True,
                              "validation": {"tom": "PASS", "report_schema": "PASS"},
                              "outcome": "PASS"}}
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self._ledger_path(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(legacy) + "\n")
        with patch("pbz.cli._is_human", return_value=True):
            migration = evidence.migrate_legacy(self.ws)
        self.assertEqual(migration["result"], "MIGRATED")
        # Legacy PASS at the current revision must not produce UNCHANGED.
        with self._preflight_stub():
            meta = evidence.refresh_bound(self.ws, self.project)
        self.assertEqual(meta["result"], "REFRESHED")
        self.assertIsNone(meta["previous"])
        out = self._review_out(bound_refresh=meta)
        bound = self._stage_item(out, "BOUND")
        chained = [i for i in bound["items"] if i["status"] != "LEGACY_MIGRATED"]
        self.assertEqual([i["status"] for i in chained], ["CURRENT"])
        self.assertEqual(bound["status"], "PARTIAL")

    def test_migrated_plus_multiple_chained_latest_governs(self):
        self._pull()
        revs = self._revs()
        legacy = {"ts": TS, "project": "Canary", "verb": "push", "stage": "BOUND", "scope": "push",
                  "mirror_rev": revs[0], "real_rev": revs[1],
                  "summary": {"result": "PUSHED", "errors": 0, "tom": True,
                              "validation": {"tom": "PASS", "report_schema": "PASS"},
                              "outcome": "PASS"}}
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self._ledger_path(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(legacy) + "\n")
        with patch("pbz.cli._is_human", return_value=True):
            self.assertEqual(evidence.migrate_legacy(self.ws)["result"], "MIGRATED")
        stale = ("m" + "c" * 12, "r" + "d" * 12)
        self._seed([self._bound(stale),
                    self._bound(revs, outcome="FAIL", result="INVALID", errors=1)])
        before = self._ledger_bytes()
        with self._preflight_stub() as stub:
            meta = evidence.refresh_bound(self.ws, self.project)
            stub.assert_not_called()
        self.assertEqual((meta["result"], meta["outcome"]), ("UNCHANGED", "FAIL"))
        self.assertEqual(self._ledger_bytes(), before)
        out = self._review_out(bound_refresh=meta)
        bound = self._stage_item(out, "BOUND")
        chained = [i for i in bound["items"] if i["status"] != "LEGACY_MIGRATED"]
        self.assertEqual([i["status"] for i in chained], ["CURRENT"])
        self.assertEqual(bound["status"], "PARTIAL")

    # -- fixture 5 --------------------------------------------------------
    def test_invalid_recorded_fail_and_not_run_incomplete(self):
        self._pull()
        cases = [
            ("INVALID", [{"severity": "error", "code": "PBIR"},
                         {"severity": "info", "code": "TOM_PASSED"}], "INVALID", "FAIL", 1),
            ("INVALID", list(self.PASS_FINDINGS), "INVALID", "FAIL", 0),
            ("PREFLIGHT_OK", [{"severity": "info", "code": "REPORT_SCHEMA_PASSED"}],
             "REFRESHED", "INCOMPLETE", 0),
            ("PREFLIGHT_OK", [{"severity": "info", "code": "TOM_PASSED"}],
             "REFRESHED", "INCOMPLETE", 0),
        ]
        for result, findings, want_result, want_outcome, want_errors in cases:
            with self.subTest(result=result, outcome=want_outcome, errors=want_errors):
                path = self._ledger_path()
                if os.path.exists(path):
                    os.remove(path)
                with self._preflight_stub(result=result, findings=findings):
                    meta = evidence.refresh_bound(self.ws, self.project)
                self.assertEqual(meta["result"], want_result)
                self.assertEqual(meta["outcome"], want_outcome)
                self.assertEqual(meta["errors"], want_errors)
                entry = self._entries()[-1]
                self.assertEqual(entry["summary"]["result"], want_result)
                self.assertEqual(entry["summary"]["outcome"], want_outcome)

    # -- fixture 6 --------------------------------------------------------
    def test_preflight_refusals_append_nothing(self):
        self._pull()
        for result in ("REFUSED", "CONFLICT", "UNKNOWN_TOKEN", "RECOVERY_REQUIRED",
                       "UNSUPPORTED", "DESKTOP_BUSY", "SOMETHING_ELSE"):
            with self.subTest(result=result):
                before = self._ledger_bytes()
                packets_before = len(self.packets)
                with self._preflight_stub(result=result, findings=[]), self._packet_spy():
                    with self.assertRaises(PbzError) as caught:
                        evidence.refresh_bound(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(self._ledger_bytes(), before)
                self.assertEqual(len(self.packets), packets_before)
        for malformed in (None, {}, {"result": 123}, {"result": "PREFLIGHT_OK", "findings": "x"}):
            with self.subTest(malformed=repr(malformed)):
                snapshot = self._state_snapshot()
                with patch("pbz.mirror.preflight", return_value=malformed), self._packet_spy():
                    with self.assertRaises(PbzError) as caught:
                        evidence.refresh_bound(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self._assert_state(snapshot)

    # -- fixture 7 --------------------------------------------------------
    def test_preconditions_refuse(self):
        # Missing manifest.
        snapshot = self._state_snapshot()
        with self._preflight_stub() as stub, self._packet_spy():
            with self.assertRaises(PbzError) as caught:
                evidence.refresh_bound(self.ws, self.project)
            stub.assert_not_called()
        self.assertEqual(caught.exception.code, "NO_MIRROR")
        self._assert_state(snapshot)
        self._pull()
        mirror_file = os.path.join(self.ws.mirror, "Canary.SemanticModel", "definition",
                                   "tables", "T.tmdl")
        real_file = os.path.join(self.root, "Canary.SemanticModel", "definition",
                                 "tables", "T.tmdl")
        original_mirror = open(mirror_file, encoding="utf-8").read()
        original_real = open(real_file, encoding="utf-8").read()
        added = os.path.join(self.root, "Canary.SemanticModel", "definition", "tables", "U.tmdl")

        def arrange_pending_edit():
            with open(mirror_file, "w", encoding="utf-8") as handle:
                handle.write(original_mirror.replace("M = 1", "M = 9"))

        def restore_pending_edit():
            with open(mirror_file, "w", encoding="utf-8") as handle:
                handle.write(original_mirror)

        def arrange_drift_modify():
            with open(real_file, "w", encoding="utf-8") as handle:
                handle.write(original_real.replace("M = 1", "M = 3"))

        def restore_drift_modify():
            with open(real_file, "w", encoding="utf-8") as handle:
                handle.write(original_real)

        def arrange_drift_add():
            with open(added, "w", encoding="utf-8") as handle:
                handle.write("table U\n")

        def restore_drift_add():
            os.remove(added)

        def arrange_drift_delete():
            os.remove(real_file)

        def restore_drift_delete():
            with open(real_file, "w", encoding="utf-8") as handle:
                handle.write(original_real)

        cases = [
            ("pending mirror edit", arrange_pending_edit, restore_pending_edit),
            ("real drift modify", arrange_drift_modify, restore_drift_modify),
            ("real drift add", arrange_drift_add, restore_drift_add),
            ("real drift delete", arrange_drift_delete, restore_drift_delete),
        ]
        for name, arrange, restore in cases:
            with self.subTest(case=name):
                arrange()
                try:
                    snapshot = self._state_snapshot()
                    with self._preflight_stub() as stub, self._packet_spy():
                        with self.assertRaises(PbzError) as caught:
                            evidence.refresh_bound(self.ws, self.project)
                        stub.assert_not_called()
                    self.assertEqual(caught.exception.code, "REFUSED")
                    self._assert_state(snapshot)
                finally:
                    restore()
        self.assertEqual(self._ledger_bytes(), b"")

    def test_invalid_migration_state_refuses(self):
        self._pull()
        revs = self._revs()
        legacy = {"ts": TS, "project": "Canary", "verb": "push", "stage": "BOUND", "scope": "push",
                  "mirror_rev": revs[0], "real_rev": revs[1],
                  "summary": {"result": "PUSHED", "errors": 0, "tom": True,
                              "validation": {"tom": "PASS", "report_schema": "PASS"},
                              "outcome": "PASS"}}
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self._ledger_path(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(legacy) + "\n")
        with patch("pbz.cli._is_human", return_value=True):
            self.assertEqual(evidence.migrate_legacy(self.ws)["result"], "MIGRATED")
        # Tamper with the bound legacy prefix: migration state becomes invalid.
        tampered = json.dumps({**legacy, "ts": "2026-01-02T03:04:06"}) + "\n"
        with open(self._ledger_path(), "wb") as handle:
            handle.write(tampered.encode("utf-8"))
        real_before = self._tree_bytes(self.root)
        mirror_before = self._tree_bytes(self.ws.mirror)
        with self._preflight_stub() as stub, self._packet_spy():
            with self.assertRaises(PbzError) as caught:
                evidence.refresh_bound(self.ws, self.project)
            stub.assert_not_called()
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(self._ledger_bytes(), tampered.encode("utf-8"))
        self.assertEqual(self.packets, [])
        self.assertEqual(self._tree_bytes(self.root), real_before)
        self.assertEqual(self._tree_bytes(self.ws.mirror), mirror_before)

    def test_unchanged_fast_path_guards(self):
        import shutil
        self._pull()
        for outcome, result, errors in (("PASS", "PUSHED", 0), ("FAIL", "INVALID", 1)):
            for guard in ("visual", "image", "recovery", "excluded"):
                with self.subTest(outcome=outcome, guard=guard):
                    shutil.rmtree(os.path.join(self.ws.private, "visual-packages"),
                                  ignore_errors=True)
                    shutil.rmtree(os.path.join(self.ws.private, "pending-images"),
                                  ignore_errors=True)
                    patches = []
                    if guard == "visual":
                        guid = self._register_visual_and_pull()
                        self._stage_pending_visual(guid)
                    elif guard == "image":
                        item = self._register_image_and_pull()
                        self._stage_pending_image(item)
                    elif guard == "recovery":
                        patches.append(patch(
                            "pbz.mirror.pending_recovery",
                            return_value=[{"id": "x", "state": "PENDING"}]))
                    else:
                        patches.append(patch(
                            "pbz.mirror.excluded_mirror_additions",
                            return_value=["Canary.Report/.pbi/x.json"]))
                    revs = self._revs()
                    if os.path.exists(self._ledger_path()):
                        os.remove(self._ledger_path())
                    self._seed([self._bound(revs, outcome=outcome, result=result,
                                            errors=errors)])
                    before = self._ledger_bytes()
                    packets_before = len(self.packets)
                    for item in patches:
                        item.start()
                        self.addCleanup(item.stop)
                    with self._preflight_stub() as stub, self._packet_spy():
                        with self.assertRaises(PbzError) as caught:
                            evidence.refresh_bound(self.ws, self.project)
                        stub.assert_not_called()
                    self.assertEqual(caught.exception.code, "REFUSED")
                    self.assertEqual(self._ledger_bytes(), before)
                    self.assertEqual(len(self.packets), packets_before)
                    for item in patches:
                        item.stop()

    # -- fixture 8 --------------------------------------------------------
    def _unstubbed_refresh(self, **patches):
        stack = [patch("pbz.mirror.desktop.processes", return_value=[])]
        for target, kwargs in patches.items():
            stack.append(patch(target, **kwargs))
        for item in stack:
            item.start()
            self.addCleanup(item.stop)
        return evidence.refresh_bound(self.ws, self.project)

    def _copy_boundary_case(self, inject, restore):
        import shutil
        real_copytree = shutil.copytree
        state = {"fired": False}

        def wrapper(src, dst, *args, **kwargs):
            if not state["fired"] and isinstance(src, str) and src.endswith(".SemanticModel"):
                state["fired"] = True
                inject()
                try:
                    return real_copytree(src, dst, *args, **kwargs)
                finally:
                    restore()
            return real_copytree(src, dst, *args, **kwargs)

        snapshot = self._state_snapshot()
        from pbz import validate
        with patch("pbz.mirror.shutil.copytree", side_effect=wrapper), \
             patch("pbz.mirror.validate.run_stage", wraps=validate.run_stage) as run_stage, \
             self._packet_spy():
            with self.assertRaises(PbzError) as caught:
                self._unstubbed_refresh()
            run_stage.assert_not_called()
        self.assertTrue(state["fired"])
        self.assertEqual(caught.exception.code, "REFUSED")
        self._assert_state(snapshot)

    def test_transient_real_rewrite_at_copy_boundary_refuses(self):
        self._pull()
        real_file = os.path.join(self.root, "Canary.SemanticModel", "definition",
                                 "tables", "T.tmdl")
        original = open(real_file, "rb").read()
        self._copy_boundary_case(
            lambda: open(real_file, "wb").write(b"table T\n\tmeasure M = 99\n"),
            lambda: open(real_file, "wb").write(original))
        self.assertEqual(open(real_file, "rb").read(), original)

    def test_transient_real_addition_at_copy_boundary_refuses(self):
        self._pull()
        added = os.path.join(self.root, "Canary.SemanticModel", "definition", "tables", "U.tmdl")
        self._copy_boundary_case(
            lambda: open(added, "w", encoding="utf-8").write("table U\n"),
            lambda: os.remove(added))
        self.assertFalse(os.path.exists(added))

    def test_transient_real_deletion_at_copy_boundary_refuses(self):
        self._pull()
        real_file = os.path.join(self.root, "Canary.SemanticModel", "definition",
                                 "tables", "T.tmdl")
        original = open(real_file, "rb").read()
        self._copy_boundary_case(
            lambda: os.remove(real_file),
            lambda: open(real_file, "wb").write(original))
        self.assertEqual(open(real_file, "rb").read(), original)

    def test_post_validation_staged_mutation_refuses(self):
        from pbz import validate
        self._pull()
        real_run_stage = validate.run_stage
        for mode in ("modify", "add", "delete"):
            with self.subTest(mode=mode):
                state = {"fired": False}

                def mutating_run_stage(ws, project, stage, tm, mode=mode, state=state):
                    findings = real_run_stage(ws, project, stage, tm)
                    state["fired"] = True
                    target = os.path.join(stage, "Canary.SemanticModel", "definition",
                                          "tables", "T.tmdl")
                    if mode == "modify":
                        with open(target, "w", encoding="utf-8") as handle:
                            handle.write("table T\n\tmeasure M = 42\n")
                    elif mode == "add":
                        added = os.path.join(stage, "Canary.SemanticModel", "definition",
                                             "tables", "U.tmdl")
                        with open(added, "w", encoding="utf-8") as handle:
                            handle.write("table U\n")
                    else:
                        os.remove(target)
                    return findings

                snapshot = self._state_snapshot()
                revs = self._revs()
                with patch("pbz.mirror.validate.run_stage",
                           side_effect=mutating_run_stage), self._packet_spy():
                    with self.assertRaises(PbzError) as caught:
                        self._unstubbed_refresh()
                self.assertTrue(state["fired"])
                self.assertEqual(caught.exception.code, "REFUSED")
                self._assert_state(snapshot)
                self.assertEqual(self._revs(), revs)

    def test_pending_resources_refuse_before_validation_unstubbed(self):
        import hashlib
        import shutil
        from pbz import mirror
        # Pending binary image: refresh precondition and in-_push guard both refuse.
        item = self._register_image_and_pull()
        self._stage_pending_image(item)
        man = mirror.load_manifest(self.ws, self.project)
        expected = {rel: info["real"] for rel, info in man["files"].items()}
        snapshot = self._state_snapshot()
        with patch("pbz.mirror.desktop.processes", return_value=[]), \
             patch("pbz.mirror.validate.run_stage") as run_stage:
            out = mirror.preflight(self.ws, self.project, expected_inventory=expected)
            run_stage.assert_not_called()
        self.assertEqual(out["result"], "CONFLICT")
        self._assert_state(snapshot)
        with patch("pbz.mirror.validate.run_stage") as run_stage, self._packet_spy():
            with self.assertRaises(PbzError):
                self._unstubbed_refresh()
            run_stage.assert_not_called()
        self._assert_state(snapshot)
        # Pending custom visual: same pair of witnesses.
        shutil.rmtree(os.path.join(self.ws.private, "pending-images"), ignore_errors=True)
        guid = self._register_visual_and_pull()
        self._stage_pending_visual(guid)
        man = mirror.load_manifest(self.ws, self.project)
        expected = {rel: info["real"] for rel, info in man["files"].items()}
        snapshot = self._state_snapshot()
        with patch("pbz.mirror.desktop.processes", return_value=[]), \
             patch("pbz.mirror.validate.run_stage") as run_stage:
            out = mirror.preflight(self.ws, self.project, expected_inventory=expected)
            run_stage.assert_not_called()
        self.assertEqual(out["result"], "CONFLICT")
        self._assert_state(snapshot)
        with patch("pbz.mirror.validate.run_stage") as run_stage, self._packet_spy():
            with self.assertRaises(PbzError):
                self._unstubbed_refresh()
            run_stage.assert_not_called()
        self._assert_state(snapshot)
        # Pending image deletion via direct preflight: mirror edit unregisters
        # the image, so _push would delete it in stage. Expected inventory
        # reflects the staged report.json, isolating the deletion guard.
        shutil.rmtree(os.path.join(self.ws.private, "visual-packages"), ignore_errors=True)
        item = self._register_image_and_pull()
        man = mirror.load_manifest(self.ws, self.project)
        expected = {rel: info["real"] for rel, info in man["files"].items()}
        expected["Canary.Report/definition/report.json"] = hashlib.sha256(b"{}\n").hexdigest()
        mirror_rj = os.path.join(self.ws.mirror, "Canary.Report", "definition", "report.json")
        with open(mirror_rj, "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        snapshot = self._state_snapshot()
        with patch("pbz.mirror.desktop.processes", return_value=[]), \
             patch("pbz.mirror.validate.run_stage") as run_stage:
            out = mirror.preflight(self.ws, self.project, expected_inventory=expected)
            run_stage.assert_not_called()
        self.assertEqual(out["result"], "CONFLICT")
        self._assert_state(snapshot)

    def test_live_mutation_during_validation_refuses(self):
        from pbz import validate
        self._pull()
        real_run_stage = validate.run_stage
        real_file = os.path.join(self.root, "Canary.SemanticModel", "definition",
                                 "tables", "T.tmdl")
        mirror_file = os.path.join(self.ws.mirror, "Canary.SemanticModel", "definition",
                                   "tables", "T.tmdl")
        for target in (real_file, mirror_file):
            with self.subTest(target="real" if target == real_file else "mirror"):
                original = open(target, "rb").read()
                mutated = original.replace(b"M = 1", b"M = 7")
                snapshot = self._state_snapshot()
                revs_before = self._revs()
                state = {"fired": False}

                def mutating_run_stage(ws, project, stage, tm, target=target,
                                       mutated=mutated, state=state):
                    findings = real_run_stage(ws, project, stage, tm)
                    state["fired"] = True
                    with open(target, "wb") as handle:
                        handle.write(mutated)
                    return findings

                try:
                    with patch("pbz.mirror.validate.run_stage",
                               side_effect=mutating_run_stage), self._packet_spy():
                        with self.assertRaises(PbzError) as caught:
                            self._unstubbed_refresh()
                    self.assertTrue(state["fired"])
                    self.assertEqual(caught.exception.code, "REFUSED")
                    # Expected state: only the injected target mutation differs.
                    expected = self._state_snapshot()
                    rel = os.path.relpath(target, self.root)
                    self.assertEqual(expected["real"][rel], mutated)
                    expected["real"][rel] = snapshot["real"][rel]
                    if target == mirror_file:
                        mrel = os.path.relpath(target, self.ws.mirror)
                        self.assertEqual(expected["mirror"][mrel], mutated)
                        expected["mirror"][mrel] = snapshot["mirror"][mrel]
                    self.assertEqual(expected, snapshot)
                    revs_after = self._revs()
                    if target == real_file:
                        # Manifest-derived real revision is unchanged by live drift.
                        self.assertEqual(revs_after, revs_before)
                    else:
                        self.assertNotEqual(revs_after[0], revs_before[0])
                        self.assertEqual(revs_after[1], revs_before[1])
                finally:
                    with open(target, "wb") as handle:
                        handle.write(original)

    # -- fixture 9 and CLI -------------------------------------------------
    def test_cli_flag_combinations_and_agent_refresh(self):
        self._pull()
        revs = self._revs()
        self._seed([self._bound(revs), self._accept(revs)])
        revs_b = self._rewrite_and_pull()
        args = cli.main(parser_only=True).parse_args(["review", "--refresh-bound"])
        self.assertTrue(args.refresh_bound)
        for argv in (["--workspace", self.root, "review", "--refresh-bound", "--accept"],
                     ["--workspace", self.root, "review", "--refresh-bound",
                      "--migrate-legacy-evidence"]):
            with self.subTest(argv=argv):
                buf = io.StringIO()
                import contextlib
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(argv)
                self.assertNotEqual(rc, 0)
                self.assertIn("BAD_REQUEST", buf.getvalue())
        self.assertEqual(len(self._entries()), 2)
        # Agent (non-human) refresh is permitted through the CLI.
        import contextlib
        buf = io.StringIO()
        with self._preflight_stub(), \
             patch("pbz.cli._is_human", return_value=False), \
             patch("pbz.changes.run", return_value={"result": "UNCHANGED", "model": [], "report": []}), \
             patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
             patch("pbz.handoff.write_packet",
                   side_effect=lambda ws, alias, text, folder:
                   self.packets.append(text) or "pbz-workspace/REVIEW.md"), \
             contextlib.redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "review", "--refresh-bound"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["bound_refresh"]["result"], "REFRESHED")
        self.assertEqual(out["bound_refresh"]["revision"],
                         {"mirror": revs_b[0], "real": revs_b[1]})
        bound = self._stage_item(out, "BOUND")
        self.assertEqual(bound["status"], "CURRENT")
        accepted = self._stage_item(out, "HUMAN_ACCEPTED")
        self.assertEqual(accepted["status"], "STALE")
        self.assertIn("Bound refresh: REFRESHED", "\n".join(self.packets))
        # CLI refusal: pending mirror edit prevents review rendering and packet.
        mirror_file = os.path.join(self.ws.mirror, "Canary.SemanticModel", "definition",
                                   "tables", "T.tmdl")
        original_mirror = open(mirror_file, encoding="utf-8").read()
        with open(mirror_file, "w", encoding="utf-8") as handle:
            handle.write(original_mirror.replace("M = 2", "M = 9"))
        ledger_before = self._ledger_bytes()
        packets_before = len(self.packets)
        buf = io.StringIO()
        with self._packet_spy(), contextlib.redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "review", "--refresh-bound"])
        self.assertNotEqual(rc, 0)
        self.assertIn("REFUSED", buf.getvalue())
        self.assertEqual(len(self.packets), packets_before)
        self.assertEqual(self._ledger_bytes(), ledger_before)
        with open(mirror_file, "w", encoding="utf-8") as handle:
            handle.write(original_mirror)
        # Agent accept still HUMAN_ONLY.
        buf = io.StringIO()
        with patch("pbz.cli._is_human", return_value=False), contextlib.redirect_stdout(buf):
            rc = cli.main(["--workspace", self.root, "review", "--accept"])
        self.assertNotEqual(rc, 0)
        self.assertIn("HUMAN_ONLY", buf.getvalue())

    # -- fixture 10 --------------------------------------------------------
    def test_unflagged_review_has_no_bound_refresh(self):
        # Byte-identical pin against output captured on the approved parent.
        self._pull()
        revs = self._revs()
        self._seed([self._bound(revs)])
        before = self._ledger_bytes()
        out = self._review_out()
        self.assertNotIn("bound_refresh", out)
        # Revision fingerprints differ by platform line endings in the
        # synthetic fixture; normalize them, everything else is byte-exact.
        rendered = json.dumps(out, sort_keys=True).replace(
            revs[0], "m25cff153894b").replace(revs[1], "rd4171d314513")
        packet = self.packets[-1].replace(
            revs[0], "m25cff153894b").replace(revs[1], "rd4171d314513")
        self.assertEqual(rendered, '{"changes": [], "changes_total": 0, "changes_truncated": false, "classes": {}, "coverage": {"external_consumers": "none registered", "human_from_static": false, "human_visual_review": "NOT_RUN", "runtime_from_static": false, "static_contract": false}, "edits_unknown": false, "evidence": [{"items": [], "stage": "PARSED", "status": "NOT_RUN"}, {"items": [{"scope": "push", "status": "CURRENT", "summary": {"errors": 0, "outcome": "PASS", "result": "PUSHED", "tom": true, "validation": {"report_schema": "PASS", "tom": "PASS"}}, "verb": "push", "when": "2026-01-02T03:04:05"}], "stage": "BOUND", "status": "CURRENT", "summary": {"errors": 0, "outcome": "PASS", "result": "PUSHED", "tom": true, "validation": {"report_schema": "PASS", "tom": "PASS"}}, "verb": "push", "when": "2026-01-02T03:04:05"}, {"items": [], "stage": "LOADED", "status": "NOT_RUN"}, {"items": [], "stage": "EXECUTED", "status": "NOT_RUN"}, {"items": [], "stage": "STATIC_CONTRACT", "status": "NOT_RUN"}, {"items": [], "stage": "SYNTHETIC", "status": "NOT_RUN"}, {"items": [], "stage": "HANDOFF", "status": "NOT_RUN"}, {"items": [], "stage": "HUMAN_ACCEPTED", "status": "NOT_RUN"}], "file": "pbz-workspace/REVIEW.md", "next": [], "packet": "pbz-workspace/REVIEW.md", "pending_edits": false, "project": "Canary", "revision": {"mirror": "m25cff153894b", "real": "rd4171d314513"}, "suggested_tests": [], "verb": "review"}')
        self.assertEqual(packet, '# Review packet: Canary\n\nRevision: mirror `m25cff153894b`, real files `rd4171d314513`. Pending edits: no.\n\nNo pending edits since the last pull or push.\n\n## Evidence\n\n| Stage | Status | Verb | When | Summary |\n|---|---|---|---|---|\n| PARSED | NOT_RUN |  |  |  |\n| BOUND | CURRENT | push | 2026-01-02T03:04:05 | {"result": "PUSHED", "errors": 0, "tom": true, "validation": {"tom": "PASS", "report_schema": "PASS"}, "outcome": "PASS"} |\n| LOADED | NOT_RUN |  |  |  |\n| EXECUTED | NOT_RUN |  |  |  |\n| STATIC_CONTRACT | NOT_RUN |  |  |  |\n| SYNTHETIC | NOT_RUN |  |  |  |\n| HANDOFF | NOT_RUN |  |  |  |\n| HUMAN_ACCEPTED | NOT_RUN |  |  |  |\n\n### Evidence by scope\n\n| Stage | Scope | Freshness | Outcome |\n|---|---|---|---|\n| BOUND | push | CURRENT | PASS |\n\n## Coverage\n\n- External consumers: none registered\n- Human visual review: NOT_RUN (`pbz review --accept` in a terminal)\n\nReal-data evidence above is verdicts only (counts and ids); values never enter this packet.\n')
        self.assertEqual(self._ledger_bytes(), before)

    # -- fixture 11 --------------------------------------------------------
    def test_unstubbed_zero_change_validation_on_fixture_project(self):
        import shutil
        fixture = os.path.join(SKILL, "tests", "fixture")
        root = os.path.join(self.tmp.name, "fixture-ws")
        shutil.copytree(fixture, root)

        def write(rel, data):
            path = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data if isinstance(data, bytes) else data.encode("utf-8"))

        write("Canary.SemanticModel/.pbi/localSettings.json", "{}")
        write("Canary.SemanticModel/DAXQueries/q.dax", "EVALUATE 1")
        write("Canary.Report/TMDLScripts/s.tmdls", "x")
        write("Canary.Report/StaticResources/RegisteredResources/pic.png", b"\x89PNG")
        write("Canary.Report/definition/odd.json", "{}")
        ws = Workspace(root)
        project = ws.project()
        from pbz import mirror, validate
        mirror.pull(ws, project)
        self.assertEqual(mirror.mirror_changes(ws, project, mirror.load_manifest(ws, project)), {"changed": [], "added": [], "deleted": []})
        revs = (evidence.mirror_rev(ws, project), evidence.real_rev(ws, project))
        captured = {}
        real_run_stage = validate.run_stage

        def capturing_run_stage(ws_, project_, stage, tm):
            findings = real_run_stage(ws_, project_, stage, tm)
            captured["findings"] = findings
            return findings

        with patch("pbz.mirror.desktop.processes", return_value=[]), \
             patch("pbz.mirror.validate.run_stage", side_effect=capturing_run_stage):
            meta = evidence.refresh_bound(ws, project)
        self.assertIn("findings", captured)
        findings = captured["findings"]
        errors = sum(1 for f in findings if f.get("severity") == "error")
        codes = {str(f.get("code", "")) for f in findings}
        tom_failed = any(str(f.get("code", "")).startswith(("TOM_", "TMDL_"))
                         and f.get("severity") == "error" for f in findings)
        tom = "FAIL" if tom_failed else "PASS" if "TOM_PASSED" in codes else "NOT_RUN"
        schema = "PASS" if "REPORT_SCHEMA_PASSED" in codes else "FAIL" if any(
            f.get("code") == "PBIR" and f.get("severity") == "error" for f in findings) else "NOT_RUN"
        self.assertIn(tom, ("PASS", "FAIL"))
        want_result = "INVALID" if errors else "REFRESHED"
        want_outcome = ("FAIL" if errors else
                        "PASS" if tom == schema == "PASS" else "INCOMPLETE")
        self.assertEqual(meta["result"], want_result)
        self.assertEqual(meta["outcome"], want_outcome)
        self.assertEqual(meta["errors"], errors)
        self.assertEqual(meta["validation"], {"tom": tom, "report_schema": schema})
        self.assertEqual(meta["revision"], {"mirror": revs[0], "real": revs[1]})
        self.assertIsNone(meta["previous"])
        ledger = os.path.join(ws.pbz_dir, "evidence.jsonl")
        lines = [json.loads(line) for line in open(ledger, encoding="utf-8") if line.strip()]
        self.assertEqual(len(lines), 1)
        entry = lines[0]
        self.assertEqual((entry["verb"], entry["stage"], entry["scope"]),
                         ("review --refresh-bound", "BOUND", "push"))
        self.assertEqual((entry["mirror_rev"], entry["real_rev"]), revs)
        self.assertEqual(entry["summary"],
                         {"result": want_result, "errors": errors,
                          "tom": True if tom == "PASS" else False if tom == "FAIL" else None,
                          "validation": {"tom": tom, "report_schema": schema},
                          "outcome": want_outcome})

    # -- fixture 12 --------------------------------------------------------
    def test_forged_refresh_entries_skipped_and_canary_absent(self):
        self._pull()
        revs = self._revs()
        good_summary = {"result": "REFRESHED", "errors": 0, "tom": True,
                        "validation": {"tom": "PASS", "report_schema": "PASS"},
                        "outcome": "PASS"}
        forged = [
            # REFRESHED under verb push.
            {"ts": TS, "project": "Canary", "verb": "push", "stage": "BOUND", "scope": "push",
             "mirror_rev": revs[0], "real_rev": revs[1], "summary": dict(good_summary)},
            # Refresh verb with wrong scope.
            {"ts": TS, "project": "Canary", "verb": "review --refresh-bound", "stage": "BOUND",
             "scope": "other", "mirror_rev": revs[0], "real_rev": revs[1],
             "summary": dict(good_summary)},
            # Refresh verb with PUSHED result.
            {"ts": TS, "project": "Canary", "verb": "review --refresh-bound", "stage": "BOUND",
             "scope": "push", "mirror_rev": revs[0], "real_rev": revs[1],
             "summary": {**good_summary, "result": "PUSHED"}},
            # Malformed summary: missing outcome.
            {"ts": TS, "project": "Canary", "verb": "review --refresh-bound", "stage": "BOUND",
             "scope": "push", "mirror_rev": revs[0], "real_rev": revs[1],
             "summary": {k: v for k, v in good_summary.items() if k != "outcome"}},
            # Malformed validation shape.
            {"ts": TS, "project": "Canary", "verb": "review --refresh-bound", "stage": "BOUND",
             "scope": "push", "mirror_rev": revs[0], "real_rev": revs[1],
             "summary": {**good_summary, "validation": {"tom": "MAYBE",
                                                        "report_schema": "PASS"}}},
            # Malformed field type.
            {"ts": TS, "project": "Canary", "verb": "review --refresh-bound", "stage": "BOUND",
             "scope": "push", "mirror_rev": revs[0], "real_rev": revs[1],
             "summary": {**good_summary, "errors": "0"}},
        ]
        self._seed(forged)
        out = self._review_out()
        bound = self._stage_item(out, "BOUND")
        self.assertEqual(bound["status"], "NOT_RUN")
        # Canary findings text never enters ledger or packet.
        findings = [{"severity": "error", "code": "PBIR", "where": SENTINEL,
                     "message": SENTINEL},
                    {"severity": "info", "code": "TOM_PASSED"}]
        with self._preflight_stub(result="INVALID", findings=findings):
            meta = evidence.refresh_bound(self.ws, self.project)
        self.assertEqual(meta["result"], "INVALID")
        self.assertNotIn(SENTINEL, self._ledger_bytes().decode("utf-8"))
        out = self._review_out(bound_refresh=meta)
        self.assertNotIn(SENTINEL, json.dumps(out))
        self.assertNotIn(SENTINEL, "\n".join(self.packets))

    # -- fixture 14 --------------------------------------------------------
    def test_push_summaries_pinned(self):
        cases = [
            ({"result": "PUSHED", "findings": list(self.PASS_FINDINGS)},
             {"result": "PUSHED", "errors": 0, "tom": True,
              "validation": {"tom": "PASS", "report_schema": "PASS"}, "outcome": "PASS"}),
            ({"result": "INVALID", "findings": list(self.PASS_FINDINGS)},
             {"result": "INVALID", "errors": 0, "tom": True,
              "validation": {"tom": "PASS", "report_schema": "PASS"}, "outcome": "FAIL"}),
            ({"result": "DRY_RUN_OK",
              "findings": [{"severity": "info", "code": "REPORT_SCHEMA_PASSED"}]},
             {"result": "DRY_RUN_OK", "errors": 0, "tom": None,
              "validation": {"tom": "NOT_RUN", "report_schema": "PASS"},
              "outcome": "INCOMPLETE"}),
        ]
        for out, want in cases:
            with self.subTest(result=out["result"]):
                self.assertEqual(evidence.summarize("push", None, out), ("BOUND", want))
        self._pull()
        evidence.record(self.ws, self.project, "push", None,
                        {"result": "PUSHED", "findings": list(self.PASS_FINDINGS)})
        entry = self._entries()[-1]
        self.assertEqual((entry["stage"], entry["scope"], entry["verb"]),
                         ("BOUND", "push", "push"))
        self.assertEqual(entry["summary"], cases[0][1])


class T310T3211WitnessTests(unittest.TestCase):
    def test_write_log_has_one_json_loads_call_site(self):
        import ast
        import inspect
        from textwrap import dedent

        tree = ast.parse(dedent(inspect.getsource(EvidenceHonestyTests._write_log)))
        loads_calls = sum(
            isinstance(node, ast.Call) and ast.unparse(node.func) == "json.loads"
            for node in ast.walk(tree)
        )
        self.assertEqual(loads_calls, 1)


if __name__ == "__main__":
    unittest.main()
