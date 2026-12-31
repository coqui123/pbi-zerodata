"""Run the declared POSIX-only tests and validate their executed IDs and outcomes."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import sys
import tempfile
import time
import traceback
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from canary_scan import redact  # noqa: E402
from ci_manifest import validate_posix_doc  # noqa: E402


REQUIRED_IDS = (
    'test_mcp.GitHookTests.test_chain_bytes_args_stdin_and_status',
    'test_mcp.GitHookTests.test_non_executable_host_is_ignored',
    'test_mcp.GitHookTests.test_chain_reinstall_repairs_wrapper_exec_and_warns_disabled_host',
    'test_mcp.GitHookTests.test_preflight_mutation_aborts_without_changes_and_cleans_lock',
    'test_mcp.GitHookTests.test_preexisting_installer_lock_fails_closed_and_is_preserved',
    'test_mcp.InstallerTransactionTests.test_atomic_text_preserves_mode_and_symlink',
    'test_mcp.InstallerTransactionTests.test_posix_lock_timeout_is_named_conflict',
    'test_mcp.InstallerTransactionTests.test_absent_noop_holder_removes_parents_before_waiter_retries',
    'test_mcp.InstallerTransactionTests.test_absent_noop_lock_unlinks_before_unlocking',
    'test_mcp.InstallerTransactionTests.test_absent_noop_lock_waiter_retries_replaced_inode',
    'test_mirror_recovery_honesty.MirrorEditJournalTests.test_recovery_guard_excludes_concurrent_recovery',
    'test_mirror_recovery_honesty.RecoveryHonestyTests.test_open_editor_save_during_successful_quarantine_return_is_preserved',
    'test_pbz_state_atomic.StateAtomicTests.test_allocator_path_swapped_during_acquisition_refused',
    'test_pbz_state_atomic.StateAtomicTests.test_allocator_posix_deadline',
    'test_pbz_state_atomic.StateAtomicTests.test_allocator_replaced_path_refused',
    'test_pbz_state_atomic.StateAtomicTests.test_save_state_rechecks_private_after_sync',
    'test_pbz_state_atomic.StateAtomicTests.test_spend_survives_post_replace_directory_sync_failure',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_denied_lock_open_refuses_reader',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_denied_reader_refuses_while_live_writer_holds_name',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_flock_enolck_falls_through_both_open_modes',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_read_only_recovery_write_failure_preserves_tree',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_same_name_saves_wait_compare_first',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_same_name_saves_wait_save_first',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_10_step_two_reader_waits_for_writer',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_11_double_interrupt_closes_holder_but_preserves_child_lock',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_11_engine_child_keeps_lock_after_holder_death',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_11_posix_timed_out_child_is_reaped',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_11_timeout_names_class_after_kill_and_wait',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_cleanup_rechecks_live_spec_after_sync',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_clear_requires_successful_result_sync',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_failed_specs_sync_retains_journal',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_live_sync_failure_blocks_cleanup',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_save_specs_sync_failure_retains_journal',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_13_staged_unlink_failure_leaves_ignored_orphan',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_17_other_name_syncs_directory_chain_before_dispatch',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_17_result_directory_entry_synced_before_advancing_journal',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_17_snapshots_sync_precedes_journal_unlink_after_engine_creates_results',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_17_superseding_sync_failure_preserves_governing_journal',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_24_clearing_post_replace_sync_failure_uses_installed_bytes',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_24_clearing_rechecks_result_after_sync',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_26_clear_failure_falls_back_to_marker_or_retains_flag',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_26_native_communicate_exceptions',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_26_native_spawn_failure_and_timeout_distinguish_payload_state',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_27_absent_before_result_syncs_snapshots_parent',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_27_replaced_results_directory_requires_parent_sync',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_30_timeout_retries_child_kill_before_confirming_exit',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_30_unconfirmed_timeout_retains_prepared_journal',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_30_unmoved_supersede_runtime_error_leaves_flag',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_33_posix_drain_probe_excludes_contender',
    'test_snapshot_store.SnapshotPairPublicationTests.test_case_33_posix_readline_deadline_bounds_stall_eof_and_cleanup',
    'test_snapshot_store.SnapshotPairPublicationTests.test_journal_without_read_permission_is_unreadable',
    'test_doctor_ci.DoctorCiTests.test_doctor_ci_skip_unreadable_evidence_dir_is_not_a_match',
    'test_bookmarks_atomic.BookmarkResolutionTests.test_find_case_variant_ids',
    'test_guard_false_positives.GuardLogEscapeTests.test_log_returns_on_fifo_without_reader',
    'test_guard_false_positives.GuardLogEscapeTests.test_log_returns_without_opening_fifo',
    'test_ci_registration.OfflineShadowStepStructureTests.test_w02_8_aggregate_bash_report_reject_harness',
)


class RecordingResult(unittest.TestResult):
    """Record one outcome per invocation, including parent subtest failures."""

    def __init__(self):
        super().__init__()
        self.records = []
        self.details = []  # aligned with records: one detail (or None) per invocation
        self.outcome = None
        self.detail = None
        self.active = None

    def startTest(self, test):
        super().startTest(test)
        self.outcome = None
        self.detail = None
        self.active = test

    def stopTest(self, test):
        self.records.append((test.id(), self.outcome or "error"))
        self.details.append(self.detail)
        self.active = None
        super().stopTest(test)

    def _store(self, test, text):
        # Fixture pseudo-tests arrive outside any active invocation and are never attributed.
        if self.active is not None and (
                test is self.active or getattr(test, "test_case", None) is self.active):
            self.detail = text

    def addSuccess(self, test):
        super().addSuccess(test)
        if self.outcome is None:
            self.outcome = "passed"

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.outcome = "failure"
        self._store(test, "".join(traceback.format_exception(*err)))

    def addError(self, test, err):
        super().addError(test, err)
        self.outcome = "error"
        self._store(test, "".join(traceback.format_exception(*err)))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        if self.outcome is None:
            self.outcome = "skipped"
            self._store(test, reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.outcome = "error"
        self._store(test, "".join(traceback.format_exception(*err)))

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.outcome = "error"

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.outcome = "failure" if issubclass(err[0], test.failureException) else "error"
            self._store(test, "".join(traceback.format_exception(*err)))


def _publish_report(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        raw_fd = fd
        try:
            handle = os.fdopen(raw_fd, "w", encoding="utf-8")
            raw_fd = None
        finally:
            if raw_fd is not None:
                try:
                    os.close(raw_fd)
                except OSError:
                    pass
        with handle:
            handle.write(text)
        if path.exists():
            os.chmod(tmp, stat.S_IMODE(path.stat().st_mode))
        else:
            os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _bound(text):
    """Redact first, then keep the last 2000 characters (the exception line)."""
    return redact(text)[-2000:]


def execute_declared(expected, loader_factory=None):
    """Run declared IDs and return the schema-1 posix report dict.

    Every row carries execution_status in {recorded, load_error, not_run,
    execution_error}, partitioning the declared IDs: recorded means a
    completed invocation record exists (including one preserved from a run
    that later raised), load_error means the loader failed or raised and
    nothing ran, execution_error means suite.run raised with no completed
    record for that ID, and not_run means declared but never recorded.
    'recorded' is always present and lists only completed invocation
    records (duplicate and unexpected IDs included, synthesized rows
    excluded). A raising loader factory, loader, or suite.run sets the
    additive runner_error/runner_error_detail fields (both _bound-redacted),
    preserves records completed before the raise, fabricates no duplicate
    row, and execution continues with the next declared ID. A loader that
    reports errors without raising also sets runner_error/runner_error_detail
    with its diagnostic, so the failure (and passed=false) survives even when
    a completed record for that ID exists and the row stays recorded. Legacy
    error/error_detail keep their fixture, skip, and raising-run meanings.
    passed is true only when the recorded ID counter equals the declared
    counter exactly, every outcome is passed, every execution_status is
    recorded, and no runner or legacy error exists.
    """
    started = time.monotonic()
    expected = list(expected)
    if loader_factory is None:
        loader_factory = unittest.TestLoader
    records = []
    details = []  # aligned with records
    # Per declared ID, the synthesized-row status/detail to use when no
    # completed record for that ID exists.
    unrecorded = {}
    error = None
    error_detail = None
    runner_errors = []
    runner_details = []
    for test_id in expected:
        phase = "load"
        result = None
        try:
            # R01-1: loader construction is part of the protected load phase,
            # so a factory raise classifies as load_error, preserves records
            # completed for earlier IDs, and continues with the next ID,
            # exactly like a raising loadTestsFromName.
            loader = loader_factory()
            suite = loader.loadTestsFromName(test_id)
            if loader.errors:
                # Tracked as a runner error too, so a completed record for
                # this ID from an earlier suite cannot hide the failure.
                detail = "\n".join(str(e) for e in loader.errors)
                unrecorded[test_id] = ("load_error", detail)
                runner_errors.append(f"test load failed: {test_id}: {detail}")
                runner_details.append(detail)
                continue
            result = RecordingResult()
            phase = "run"
            suite.run(result)
        except Exception as exc:
            # Capture the traceback inside the except block, preserve any
            # records completed before the raise, and continue.
            detail = traceback.format_exc()
            if result is not None:
                records.extend(result.records)
                details.extend(result.details)
            unrecorded[test_id] = (
                "load_error" if phase == "load" else "execution_error", detail)
            runner_errors.append(str(exc))
            runner_details.append(detail)
            error = _bound(f"test execution failed: {exc}")
            error_detail = _bound(detail)
            continue
        records.extend(result.records)
        details.extend(result.details)
        # Class/module fixture failures may have no startTest/stopTest pair.
        if result.errors and not any(outcome == "error" for _, outcome in result.records):
            error = "test fixture error"
            error_detail = _bound(result.errors[0][1])
        if result.skipped:
            error = "test or fixture skipped"
            error_detail = _bound(result.skipped[0][1])

    outcomes = defaultdict(deque)
    for (test_id, outcome), detail in zip(records, details):
        outcomes[test_id].append((outcome, detail))
    rows = []
    for test_id in expected:
        if outcomes[test_id]:
            outcome, detail = outcomes[test_id].popleft()
            status = "recorded"
        else:
            outcome = "error"
            status, detail = unrecorded.get(test_id, ("not_run", None))
        row = {"id": test_id, "outcome": outcome, "execution_status": status}
        if outcome != "passed" and detail is not None:
            row["detail"] = _bound(detail)
        rows.append(row)
    passed = (bool(expected) and error is None and not runner_errors
              and Counter(i for i, _ in records) == Counter(expected)
              and all(outcome == "passed" for _, outcome in records)
              and all(row["outcome"] == "passed"
                      and row["execution_status"] == "recorded" for row in rows))
    report = {"schema": 1, "lane": "posix", "python": platform.python_version(),
              "os": platform.platform(), "seconds": time.monotonic() - started,
              "tests": rows, "passed": passed,
              "recorded": [{"id": i, "outcome": outcome} for i, outcome in records]}
    if runner_errors:
        report["runner_error"] = _bound("; ".join(runner_errors))
        report["runner_error_detail"] = _bound("\n".join(runner_details))
    if error is not None:
        report["error"] = error
        report["error_detail"] = error_detail
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", default="ci-results/posix.json")
    parser.add_argument("--tests", default=str(Path(__file__).with_name("posix_tests.json")))
    args = parser.parse_args(argv)
    started = time.monotonic()
    expected = []
    report = None
    error = None
    error_detail = None
    cleanup_error = None
    cleanup_detail = None
    shim = None
    saved_env = {key: os.environ.get(key)
                 for key in ("PBZ_FAKE_DPAPI", "PBZ_TEST_HARNESS", "PATH")}
    try:
        os.environ["PBZ_FAKE_DPAPI"] = "1"
        os.environ["PBZ_TEST_HARNESS"] = "1"
        shim = tempfile.mkdtemp(prefix="pbz-posix-pwsh-")
        pwsh = Path(shim, "pwsh")
        pwsh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        pwsh.chmod(0o755)
        os.environ["PATH"] = shim + os.pathsep + os.environ.get("PATH", "")
        try:
            import pbz.cli  # noqa: F401
        except Exception as exc:
            raise RuntimeError(f"pbz.cli import failed: {exc}") from exc
        # R07-5: the whole posix_tests.json document is shape-validated at
        # ingestion (exact keys, unique IDs, well-formed exceptions that
        # do not also appear in tests) before any test runs.
        declared = validate_posix_doc(
            json.loads(Path(args.tests).read_text(encoding="utf-8")))["tests"]
        if not declared:
            raise ValueError("tests must be a nonempty list of importable test IDs")
        expected = declared
        if Counter(expected) != Counter(REQUIRED_IDS):
            raise ValueError("tests must contain exactly the required POSIX test IDs declared in REQUIRED_IDS, once each")
        report = execute_declared(expected)
    except Exception as exc:
        error = str(exc)
        error_detail = _bound(traceback.format_exc())
    finally:
        if shim is not None:
            try:
                shutil.rmtree(shim)
            except OSError as exc:
                cleanup_error = f"shim cleanup failed: {exc}"
                cleanup_detail = _bound(traceback.format_exc())
        for key, value in saved_env.items():
            try:
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            except Exception as exc:
                message = f"environment restore failed for {key}: {exc}"
                cleanup_error = "; ".join(filter(None, (cleanup_error, message)))
                cleanup_detail = _bound((cleanup_detail or "") + traceback.format_exc())
    if report is None:
        report = {"schema": 1, "lane": "posix", "python": platform.python_version(),
                  "os": platform.platform(), "seconds": time.monotonic() - started,
                  "tests": [{"id": test_id, "outcome": "error",
                             "execution_status": "not_run"} for test_id in expected],
                  "passed": False, "recorded": []}
    if error is not None:
        report["error"] = error
        report["error_detail"] = error_detail
        report["passed"] = False
    if cleanup_error is not None:
        if "error" not in report:
            report["error"] = cleanup_error
        else:
            report["error"] = report["error"] + "; " + cleanup_error
        if report.get("error_detail") is None:
            report["error_detail"] = cleanup_detail
        report["passed"] = False
    passed = report["passed"]
    records = [(entry["id"], entry["outcome"]) for entry in report["recorded"]]
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    _publish_report(report_path, json.dumps(report, indent=2) + "\n")
    count = sum(outcome == "passed" for _, outcome in records)
    print(f"POSIX: {count}/{len(expected)} passed; validation {'passed' if passed else 'failed'}; report: {args.report}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())



