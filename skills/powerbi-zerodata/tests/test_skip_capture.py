"""Structured skip capture and approved Windows skip inventory regressions."""
import os
import sys

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, 'tests'))

import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import canary_scan
import run_offline
from ci_equivalence import compare, serial_inventory, inventory
from ci_manifest import MANIFEST, allocate


APPROVED_WINDOWS = {
    'doctor_ci': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.DoctorCiTests.test_doctor_ci_skip_unreadable_evidence_dir_is_not_a_match',
             'needs a non-root POSIX process so directory read permission is enforced'),
        ]
    ],
    'mcp': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.GitHookTests.test_chain_bytes_args_stdin_and_status',
             'direct shell hook execution is POSIX-only'),
            ('__main__.GitHookTests.test_non_executable_host_is_ignored',
             'executable mode semantics require POSIX'),
            ('__main__.InstallerTransactionTests.test_atomic_text_preserves_mode_and_symlink',
             'POSIX modes and symlink'),
            ('__main__.InstallerTransactionTests.test_posix_lock_timeout_is_named_conflict',
             'POSIX flock'),
            ('__main__.InstallerTransactionTests.test_absent_noop_holder_removes_parents_before_waiter_retries',
             'POSIX flock'),
            ('__main__.InstallerTransactionTests.test_absent_noop_lock_unlinks_before_unlocking',
             'POSIX flock and unlink of open file'),
            ('__main__.InstallerTransactionTests.test_absent_noop_lock_waiter_retries_replaced_inode',
             'POSIX flock and unlink of open file'),
        ]
    ],
    'improvement_core': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.TransactionTests.test_recovery_install_replacement_before_fstat_is_unowned',
             'Windows exclusive descriptors prevent pathname replacement'),
        ]
    ],
    'mirror_recovery_honesty': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.MirrorEditJournalTests.test_recovery_guard_excludes_concurrent_recovery',
             'fcntl recovery guard seam'),
            ('__main__.RecoveryHonestyTests.test_open_editor_save_during_successful_quarantine_return_is_preserved',
             'open editor handle follows renamed inode'),
        ]
    ],
    'pbz_state_atomic': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.StateAtomicTests.test_allocator_path_swapped_during_acquisition_refused',
             'POSIX flock only'),
            ('__main__.StateAtomicTests.test_allocator_posix_deadline',
             'POSIX flock only'),
            ('__main__.StateAtomicTests.test_allocator_replaced_path_refused',
             'cannot rename an open lock on Windows'),
            ('__main__.StateAtomicTests.test_save_state_rechecks_private_after_sync',
             'rename directory containing an open file'),
            ('__main__.StateAtomicTests.test_spend_survives_post_replace_directory_sync_failure',
             'POSIX directory sync'),
        ]
    ],
    'snapshot_store': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.SnapshotPairPublicationTests.test_case_10_denied_lock_open_refuses_reader',
             'POSIX lock open'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_denied_reader_refuses_while_live_writer_holds_name',
             'POSIX lock open'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_flock_enolck_falls_through_both_open_modes',
             'POSIX flock failure'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_read_only_recovery_write_failure_preserves_tree',
             'POSIX read-only flock'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_same_name_saves_wait_compare_first',
             'POSIX flock observer'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_same_name_saves_wait_save_first',
             'POSIX flock observer'),
            ('__main__.SnapshotPairPublicationTests.test_case_10_step_two_reader_waits_for_writer',
             'POSIX read-only flock'),
            ('__main__.SnapshotPairPublicationTests.test_case_11_double_interrupt_closes_holder_but_preserves_child_lock',
             'POSIX inherited flock'),
            ('__main__.SnapshotPairPublicationTests.test_case_11_engine_child_keeps_lock_after_holder_death',
             'POSIX inherited flock'),
            ('__main__.SnapshotPairPublicationTests.test_case_11_posix_timed_out_child_is_reaped',
             'POSIX file descriptor inheritance'),
            ('__main__.SnapshotPairPublicationTests.test_case_11_timeout_names_class_after_kill_and_wait',
             'POSIX timeout cleanup'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_cleanup_rechecks_live_spec_after_sync',
             'POSIX recovery fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_clear_requires_successful_result_sync',
             'POSIX recovery fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_failed_specs_sync_retains_journal',
             'POSIX directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_live_sync_failure_blocks_cleanup',
             'POSIX recovery fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_save_specs_sync_failure_retains_journal',
             'POSIX directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_13_staged_unlink_failure_leaves_ignored_orphan',
             'POSIX journal durability'),
            ('__main__.SnapshotPairPublicationTests.test_case_17_other_name_syncs_directory_chain_before_dispatch',
             'POSIX creation-race directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_17_result_directory_entry_synced_before_advancing_journal',
             'POSIX directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_17_snapshots_sync_precedes_journal_unlink_after_engine_creates_results',
             'POSIX directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_17_superseding_sync_failure_preserves_governing_journal',
             'POSIX directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_24_clearing_post_replace_sync_failure_uses_installed_bytes',
             'POSIX journal directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_24_clearing_rechecks_result_after_sync',
             'POSIX annotation prerequisite fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_26_clear_failure_falls_back_to_marker_or_retains_flag',
             'POSIX annotation directory fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_26_native_communicate_exceptions',
             'POSIX native communicate faults'),
            ('__main__.SnapshotPairPublicationTests.test_case_26_native_spawn_failure_and_timeout_distinguish_payload_state',
             'POSIX spawn and timeout'),
            ('__main__.SnapshotPairPublicationTests.test_case_27_absent_before_result_syncs_snapshots_parent',
             'POSIX clearing prerequisite fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_27_replaced_results_directory_requires_parent_sync',
             'POSIX clearing prerequisite fsync'),
            ('__main__.SnapshotPairPublicationTests.test_case_30_timeout_retries_child_kill_before_confirming_exit',
             'POSIX native cleanup faults'),
            ('__main__.SnapshotPairPublicationTests.test_case_30_unmoved_supersede_runtime_error_leaves_flag',
             'POSIX native communicate fault'),
            ('__main__.SnapshotPairPublicationTests.test_case_33_posix_drain_probe_excludes_contender',
             'POSIX shell drain probe'),
            ('__main__.SnapshotPairPublicationTests.test_case_33_posix_readline_deadline_bounds_stall_eof_and_cleanup',
             'POSIX readiness helper'),
            ('__main__.SnapshotPairPublicationTests.test_journal_without_read_permission_is_unreadable',
             'needs a non-root POSIX process so journal read permission is enforced'),
        ]
    ],
    'withheld_files': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.WithholdUnknownTests.test_mixed_case_tmdl_withheld_on_disk',
             'filesystem is case-insensitive: the mixed-case paths name the same directory'),
        ]
    ],
    'bookmarks_atomic': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.BookmarkResolutionTests.test_find_case_variant_ids',
             'filesystem cannot represent case-variant bookmark files'),
        ]
    ],
    'guard_false_positives': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.GuardLogEscapeTests.test_log_returns_on_fifo_without_reader',
             'FIFO creation unavailable'),
            ('__main__.GuardLogEscapeTests.test_log_returns_without_opening_fifo',
             'FIFO creation unavailable'),
        ]
    ],
    'ci_registration': [
        'PBZ_SKIP ' + json.dumps({'test': test, 'reason': reason})
        for test, reason in [
            ('__main__.OfflineShadowStepStructureTests.test_w02_8_aggregate_bash_report_reject_harness',
             'bash harness executes on POSIX hosted check'),
        ]
    ],
}


def _base_and_rows(skip_map):
    entries = json.loads(MANIFEST.read_text())
    rows = [dict(entry, exit_code=0,
                 skip_reasons=list(skip_map.get(entry['id'], [])), error=None)
            for entry in entries]
    base = {
        'sha': 'same',
        'identity': {k: 'fixed' for k in
                     ('python', 'os', 'image', 'dotnet', 'dependencies',
                      'nuget', 'source', 'project', 'payload')},
        'ok': True,
        'scan': {'completed': True, 'ok': True},
    }
    base['identity']['os'] = 'Windows-2025'
    return base, rows, entries


def _reports(skip_map):
    base, rows, entries = _base_and_rows(skip_map)
    row_by_id = {}
    for row in rows:
        row_by_id.setdefault(row['id'], row)
    return dict(copy.deepcopy(base), shard='serial', executed=copy.deepcopy(rows)), [
        dict(copy.deepcopy(base), shard=i, executed=copy.deepcopy([
            row_by_id[entry['id']] for entry in group
        ])) for i, group in enumerate(allocate(entries, 2))
    ]


def _serial_report(skip_map):
    base, rows, _ = _base_and_rows(skip_map)
    return dict(copy.deepcopy(base), shard='serial', executed=copy.deepcopy(rows))


class SkipCaptureTests(unittest.TestCase):
    def test_r05_13_default_file_scan_reuses_compiled_patterns(self):
        fresh = canary_scan.scan_patterns(True)
        signature = lambda patterns: [(p.pattern, p.flags) for p in patterns]
        self.assertEqual(len(fresh), 72)
        self.assertEqual(signature(getattr(canary_scan, 'FILE_PATTERNS', fresh)), signature(fresh))
        self.assertNotEqual(signature(fresh), signature(canary_scan.OUTPUT_PATTERNS))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(canary_scan.re, 'compile', wraps=canary_scan.re.compile) as compile_pattern:
                scans = [canary_scan.scan([root]) for _ in range(3)]
            clean = canary_scan.scan([root], patterns=fresh)
            self.assertEqual(scans, [clean] * 3)
            hit = root / 'synthetic.txt'
            hit.write_text(canary_scan.CAN['canary-strings'][0], encoding='utf-8')
            reference = canary_scan.scan([root], patterns=fresh)
            self.assertEqual(len(reference['failures']), 1)
            self.assertEqual(canary_scan.scan([root]), reference)
        self.assertEqual(compile_pattern.call_count, 0)

    def test_sidecar_records_skip_from_real_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import unittest\n"
                "class SkipFixtureTests(unittest.TestCase):\n"
                " def test_a_pass(self): pass\n"
                " def test_b_pass(self): pass\n"
                " def test_c_skip(self): self.skipTest('injected reason')\n"
                "unittest.main()\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        row = report['executed'][0]
        self.assertEqual(row['exit_code'], 0)
        self.assertIsNone(row['error'])
        self.assertEqual(len(row['skip_reasons']), 1)
        entry = row['skip_reasons'][0]
        self.assertTrue(entry.startswith('PBZ_SKIP '))
        self.assertEqual(json.loads(entry[len('PBZ_SKIP '):]), {
            'test': '__main__.SkipFixtureTests.test_c_skip',
            'reason': 'injected reason',
        })

    def test_missing_sidecar_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import os\n"
                "import unittest\n"
                "os.unlink(os.environ['PBZ_SKIP_SIDECAR'])\n"
                "class PassFixtureTests(unittest.TestCase):\n"
                " def test_pass(self): pass\n"
                "unittest.main()\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertEqual(report['executed'][0]['exit_code'], 0)
        self.assertEqual(report['executed'][0]['error'], 'skip sidecar missing')
        self.assertFalse(report['ok'])

    def test_malformed_sidecar_record_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import os\n"
                "import unittest\n"
                "with open(os.environ['PBZ_SKIP_SIDECAR'], 'a') as stream:\n"
                " stream.write('not json\\n')\n"
                "class PassFixtureTests(unittest.TestCase):\n"
                " def test_pass(self): pass\n"
                "unittest.main()\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertEqual(report['executed'][0]['exit_code'], 0)
        self.assertEqual(report['executed'][0]['error'], 'invalid skip sidecar record')
        self.assertFalse(report['ok'])

    def test_wrong_suite_sidecar_record_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import json\n"
                "import os\n"
                "import unittest\n"
                "with open(os.environ['PBZ_SKIP_SIDECAR'], 'a') as stream:\n"
                " stream.write(json.dumps({'suite': 'other', 'test': 'x', 'reason': 'y'}) + '\\n')\n"
                "class PassFixtureTests(unittest.TestCase):\n"
                " def test_pass(self): pass\n"
                "unittest.main()\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertEqual(report['executed'][0]['exit_code'], 0)
        self.assertEqual(report['executed'][0]['error'], 'invalid skip sidecar record')
        self.assertFalse(report['ok'])

    def test_compare_rejects_unapproved_skip(self):
        reference, shards = _reports({'mcp': APPROVED_WINDOWS['mcp'] + [
            'PBZ_SKIP ' + json.dumps({
                'test': '__main__.GitHookTests.test_unapproved',
                'reason': 'unapproved',
            })]})
        with self.assertRaisesRegex(ValueError, 'mcp: unexpected skip'):
            compare(reference, shards)

    def test_relative_output_sidecar_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import unittest\n"
                "class PassFixtureTests(unittest.TestCase):\n"
                " def test_pass(self): pass\n"
                "unittest.main()\n", encoding='utf-8')
            previous = os.getcwd()
            os.chdir(tmp)
            try:
                with patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
                    report = run_offline.execute(
                        [{'id': 'control', 'argv': [str(path)]}], output=Path('out'),
                        scanner=lambda roots: {'completed': True, 'ok': True})
            finally:
                os.chdir(previous)
            row = report['executed'][0]
            self.assertIsNone(row['error'])
            self.assertEqual(row['skip_reasons'], [])
            self.assertTrue(Path(tmp, 'out', 'control.skips.jsonl').exists())

    def test_compare_rejects_error_on_expected_failure(self):
        reference, shards = _reports({})
        for report in [reference, *shards]:
            for row in report['executed']:
                if row['id'] == 'guard':
                    row['exit_code'] = 7
                    row['failure_reason'] = 'planted guard marker'
                    row['error'] = 'skip sidecar missing'
                    report['ok'] = False
        with self.assertRaisesRegex(ValueError, 'guard: unexpected error'):
            compare(reference, shards, expected_failures={'guard': (7, 'planted guard marker')})

    def test_compare_rejects_error_on_expected_failure_one_side_only(self):
        # The expected guard failure is set up identically on both sides; only
        # the error field is planted, on the side under test. If compare ignored
        # that side's error, the two reports would compare equal and pass.
        for side in ('reference', 'shard'):
            with self.subTest(side=side):
                reference, shards = _reports({})
                guard_shard = next(s for s in shards
                                   if any(row['id'] == 'guard' for row in s['executed']))
                for report in [reference, *shards]:
                    for row in report['executed']:
                        if row['id'] == 'guard':
                            row['exit_code'] = 7
                            row['failure_reason'] = 'planted guard marker'
                            report['ok'] = False
                target = reference if side == 'reference' else guard_shard
                row = next(row for row in target['executed'] if row['id'] == 'guard')
                row['error'] = 'skip sidecar missing'
                if side == 'reference':
                    reason = 'guard: unexpected error'
                else:
                    reason = (r'guard: different error \(reference None, shard '
                              + str(shards.index(guard_shard)) + r" 'skip sidecar missing'\)")
                with self.assertRaisesRegex(ValueError, reason):
                    compare(reference, shards, expected_failures={'guard': (7, 'planted guard marker')})

    def test_missing_or_malformed_skip_reasons_fail_closed(self):
        for variant, value in [('missing', None), ('null', None), ('string', ''),
                               ('mapping', {}), ('non_string_entry', [None])]:
            for side in ('reference', 'shard', 'both'):
                with self.subTest(variant=variant, side=side):
                    reference, shards = _reports(APPROVED_WINDOWS)
                    guard_shard = next(s for s in shards
                                       if any(row['id'] == 'guard' for row in s['executed']))
                    targets = {'reference': [reference], 'shard': [guard_shard],
                               'both': [reference, guard_shard]}[side]
                    for report in targets:
                        row = next(row for row in report['executed'] if row['id'] == 'guard')
                        if variant == 'missing':
                            del row['skip_reasons']
                        else:
                            row['skip_reasons'] = value
                    message = 'missing' if variant == 'missing' else 'invalid'
                    shard_label = 'shard ' + str(shards.index(guard_shard))
                    with self.assertRaises(ValueError) as caught:
                        compare(reference, shards)
                    if side in ('reference', 'both'):
                        self.assertRegex(str(caught.exception),
                                         'guard: ' + message + r' skip_reasons \(reference\)')
                    if side in ('shard', 'both'):
                        self.assertRegex(str(caught.exception),
                                         'guard: ' + message + r' skip_reasons \(' + shard_label + r'\)')
            with self.subTest(variant=variant, gate='serial_inventory'):
                reference, _shards = _reports(APPROVED_WINDOWS)
                row = next(row for row in reference['executed'] if row['id'] == 'guard')
                if variant == 'missing':
                    del row['skip_reasons']
                else:
                    row['skip_reasons'] = value
                message = 'missing' if variant == 'missing' else 'invalid'
                with self.assertRaisesRegex(ValueError,
                                             'guard: ' + message + r' skip_reasons \(serial report\)'):
                    serial_inventory(reference)

    def test_compare_ignores_skip_order(self):
        ref_skips = {'mcp': APPROVED_WINDOWS['mcp']}
        shard_skips = {'mcp': list(reversed(APPROVED_WINDOWS['mcp']))}
        reference, _ = _reports(ref_skips)
        _, shards = _reports(shard_skips)
        self.assertTrue(compare(reference, shards))

    def test_serial_inventory_enforces_approved_skips(self):
        """T49-7: serial inventory copies only its own rows."""
        with patch.object(copy, 'deepcopy', wraps=copy.deepcopy) as deepcopy:
            report = _serial_report(APPROVED_WINDOWS)
        list_copies = sum(isinstance(args[0], list) for args, _ in deepcopy.call_args_list)
        reference, shards = _reports(APPROVED_WINDOWS)
        self.assertEqual(report, reference)
        self.assertEqual(_serial_report({}), _reports({})[0])
        shard = next(row for part in shards for row in part['executed'] if row['id'] == 'mcp')
        shard['skip_reasons'].clear()
        self.assertEqual(report, reference)
        self.assertTrue(serial_inventory(report))
        extra = copy.deepcopy(report)
        next(row for row in extra['executed'] if row['id'] == 'pbz_state_atomic')['skip_reasons'].append(
            'PBZ_SKIP ' + json.dumps({
                'test': '__main__.StateAtomicTests.test_unapproved_extra',
                'reason': 'unapproved reason',
            }))
        missing = copy.deepcopy(report)
        next(row for row in missing['executed'] if row['id'] == 'mcp')['skip_reasons'].pop()
        for variant, changed in [('extra', extra), ('missing', missing)]:
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                serial_inventory(changed)
        self.assertEqual(list_copies, 1)

    def test_declared_skips_match_approved_inventory(self):
        # R06-1: approvals are structured {test, reason} records. APPROVED_WINDOWS
        # stays in observed PBZ_SKIP string form for the report fixtures above.
        declared = json.loads((MANIFEST.parent / 'offline_skips.json').read_text())['windows']
        structured = {
            suite: sorted(
                (json.loads(line.removeprefix('PBZ_SKIP ')) for line in skips),
                key=lambda record: (record['test'], record['reason']))
            for suite, skips in APPROVED_WINDOWS.items()}
        self.assertEqual(
            {suite: sorted(records, key=lambda record: (
                record.get('test', ''), record.get('reason', ''))
                if isinstance(record, dict) else ('', str(record)))
             for suite, records in declared.items()},
            structured)
        for records in declared.values():
            for record in records:
                self.assertEqual(set(record), {'test', 'reason'})

    def test_bare_skip_line_still_captured(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text("print('SKIP creating a junction is unavailable')\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertIn('SKIP creating a junction is unavailable', report['executed'][0]['skip_reasons'])
        self.assertEqual(report['executed'][0]['exit_code'], 0)
        self.assertIsNone(report['executed'][0]['error'])
        self.assertIs(report['ok'], True)

    def test_stale_sidecar_does_not_leak(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            Path(tmp, 'control.skips.jsonl').write_text(
                json.dumps({'suite': 'control', 'test': 'x', 'reason': 'stale'}) + '\n',
                encoding='utf-8')
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import unittest\n"
                "class PassFixtureTests(unittest.TestCase):\n"
                " def test_pass(self): pass\n"
                "unittest.main()\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp,
                scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertEqual(report['executed'][0]['skip_reasons'], [])
        self.assertEqual(report['executed'][0]['exit_code'], 0)
        self.assertIsNone(report['executed'][0]['error'])
        self.assertIs(report['ok'], True)

    def _execute_injected(self, tmp, run, scanner=None):
        if scanner is None:
            scanner = lambda roots: {'completed': True, 'ok': True}
        with patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            return run_offline.execute(
                [{'id': 'control', 'argv': ['suite.py']}], output=tmp, run=run, scanner=scanner)

    def test_entry_exception_records_error_detail(self):
        def run(*args, **kwargs):
            raise OSError('disk gone')
        with tempfile.TemporaryDirectory() as tmp:
            report = self._execute_injected(tmp, run)
        row = report['executed'][0]
        self.assertEqual(row['error'], 'OSError')
        self.assertEqual(row.get('error_detail'), 'OSError: disk gone')
        self.assertFalse(report['ok'])

    def test_scanner_exception_records_error_detail(self):
        def scanner(roots):
            raise RuntimeError('boom')
        with tempfile.TemporaryDirectory() as tmp:
            report = self._execute_injected(
                tmp, lambda *args, **kwargs: subprocess.CompletedProcess(args, 0), scanner)
        self.assertEqual(report['scan'], {'ok': False, 'completed': False, 'error': 'RuntimeError'})
        self.assertEqual(report['error'], 'RuntimeError')
        self.assertEqual(report.get('error_detail'), 'RuntimeError: boom')

    def test_outer_then_scanner_failure_detail_describes_outer(self):
        def scanner(roots):
            raise RuntimeError('boom')
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', side_effect=ValueError('outer')), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            report = run_offline.execute(
                [{'id': 'control', 'argv': ['suite.py']}], output=tmp,
                run=lambda *args, **kwargs: subprocess.CompletedProcess(args, 0), scanner=scanner)
        self.assertEqual(report['error'], 'ValueError')
        self.assertEqual(report.get('error_detail'), 'ValueError: outer')

    def test_error_detail_is_redacted(self):
        canary = canary_scan.CAN['canary-strings'][0]
        def run(*args, **kwargs):
            raise OSError('leaked ' + canary)
        with tempfile.TemporaryDirectory() as tmp:
            report = self._execute_injected(tmp, run)
        row = report['executed'][0]
        self.assertIn('error_detail', row)
        self.assertIn('<<REDACTED>>', row['error_detail'])
        self.assertNotIn(canary, row['error_detail'])

    def test_error_detail_is_bounded(self):
        def run(*args, **kwargs):
            raise OSError('x' * 5000)
        with tempfile.TemporaryDirectory() as tmp:
            report = self._execute_injected(tmp, run)
        row = report['executed'][0]
        self.assertIn('error_detail', row)
        self.assertLessEqual(len(row['error_detail']), 600)

    def test_clean_run_has_no_error_detail(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._execute_injected(
                tmp, lambda *args, **kwargs: subprocess.CompletedProcess(args, 0))
        self.assertTrue(report['ok'])
        self.assertNotIn('error_detail', report['executed'][0])
        self.assertNotIn('error_detail', report)

    def test_nonzero_child_log_is_redacted_and_removed(self):
        canary = canary_scan.CAN['canary-strings'][0]
        def run(argv, **kwargs):
            kwargs['stdout'].write(('child failed ' + canary + '\n').encode('utf-8'))
            return subprocess.CompletedProcess(argv, 7)
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(stdout):
                report = run_offline.execute(
                    [{'id': 'control', 'argv': ['suite.py']}], output=tmp, run=run,
                    scanner=lambda roots: {'completed': True, 'ok': True})
            self.assertFalse(Path(tmp, 'control.log').exists())
        row = report['executed'][0]
        self.assertEqual(row['exit_code'], 7)
        self.assertIsNone(row['error'])
        self.assertIn('<<REDACTED>>', stdout.getvalue())
        self.assertNotIn(canary, stdout.getvalue())
        self.assertNotIn(canary, json.dumps(report))

    def test_simultaneous_causes_are_attributed_separately(self):
        def scanner(roots):
            raise RuntimeError('scanner exploded')
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'), contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp, 'suite.py')
            path.write_text(
                "import os\n"
                "import sys\n"
                "with open(os.environ['PBZ_SKIP_SIDECAR'], 'a') as stream:\n"
                " stream.write('not json\\n')\n"
                "sys.stderr.write('child stderr text\\n')\n"
                "sys.exit(7)\n", encoding='utf-8')
            report = run_offline.execute(
                [{'id': 'control', 'argv': [str(path)]}], output=tmp, scanner=scanner)
        row = report['executed'][0]
        self.assertEqual(row['exit_code'], 7)
        self.assertEqual(row['error'], 'invalid skip sidecar record')
        self.assertEqual(report['error'], 'RuntimeError')
        self.assertIn('error_detail', report)
        self.assertIn('scanner exploded', report['error_detail'])
        self.assertFalse(report['scan']['completed'])
        self.assertFalse(report['ok'])


class SkipSidecarHandleTests(unittest.TestCase):
    """R03-7: one retained sidecar append handle, flushed per record, with
    R03-3 telemetry failure semantics preserved. New-behavior cases are reds
    on the per-skip reopen implementation; preserved-behavior cases are
    parity pins."""

    TESTS_DIR = Path(__file__).resolve().parent

    def _run(self, tmp, source, sidecar):
        fixture = Path(tmp, 'handle_fixture.py')
        fixture.write_text(source, encoding='utf-8')
        env = {k: v for k, v in os.environ.items()
               if k in ('PATH', 'SystemRoot', 'SYSTEMROOT', 'TEMP', 'TMP')}
        env['PBZ_SKIP_SIDECAR'] = str(sidecar)
        env['PBZ_SKIP_SUITE'] = 'fixture'
        return subprocess.run(
            [sys.executable, str(self.TESTS_DIR / 'ci_suite.py'), str(fixture)],
            capture_output=True, text=True, env=env, cwd=str(self.TESTS_DIR.parent))

    @staticmethod
    def _skips(*names):
        lines = ['import unittest', 'result = unittest.TestResult()',
                 'class T(unittest.TestCase):',
                 '    def test_a(self): pass']
        lines += [f"result.addSkip(T('test_a'), '{name}')" for name in names]
        return '\n'.join(lines) + '\n'

    def test_clean_run_opens_sidecar_once(self):
        # Red on base: per-skip reopen counts one open per skip after startup.
        source = (
            'import atexit, builtins, os\n'
            'count = [0]\nreal = builtins.open\n'
            'def counting(file, *a, **k):\n'
            "    if str(file) == os.environ['PBZ_SKIP_SIDECAR']: count[0] += 1\n"
            '    return real(file, *a, **k)\n'
            'builtins.open = counting\n'
            "atexit.register(lambda: print('EXTRA_OPENS', count[0]))\n"
        ) + self._skips('r1', 'r2', 'r3')
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('EXTRA_OPENS 1', proc.stdout.splitlines())
            self.assertEqual(len(sidecar.read_text().splitlines()), 3)
            self.assertNotIn('PBZ_TELEMETRY_ERROR', proc.stderr)

    def test_zero_skips_open_sidecar_once_at_startup_only(self):
        source = (
            'import atexit, builtins, os\n'
            'count = [0]\nreal = builtins.open\n'
            'def counting(file, *a, **k):\n'
            "    if str(file) == os.environ['PBZ_SKIP_SIDECAR']: count[0] += 1\n"
            '    return real(file, *a, **k)\n'
            'builtins.open = counting\n'
            "atexit.register(lambda: print('EXTRA_OPENS', count[0]))\n"
            'pass\n')
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(tmp, source, Path(tmp, 'skips.jsonl'))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('EXTRA_OPENS 0', proc.stdout.splitlines())
            sidecar = Path(tmp, 'skips.jsonl')
            self.assertTrue(sidecar.is_file())
            self.assertEqual(sidecar.read_text(), '')

    def test_sidecar_replaced_after_first_skip_fails_closed(self):
        source = self._skips('r1') + (
            'import os\n'
            "path = os.environ['PBZ_SKIP_SIDECAR']\n"
            'os.unlink(path)\n'
            'os.mkdir(path)\n')
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            if os.name == 'nt':
                # Unlink of the retained handle may raise in the fixture;
                # either way the suite must not report clean telemetry.
                self.assertNotEqual(proc.returncode, 0, proc.stderr)
            else:
                self.assertEqual(proc.returncode, 70, proc.stderr)
                self.assertIn('SidecarReplaced', proc.stderr)

    def test_record_readable_after_flush_without_teardown(self):
        # Parity pin: record is on disk immediately after addSkip returns.
        source = self._skips('r1') + (
            'import os\n'
            "print('SIDECAR_NOW', open(os.environ['PBZ_SKIP_SIDECAR']).read().count('r1'))\n")
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(tmp, source, Path(tmp, 'skips.jsonl'))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('SIDECAR_NOW 1', proc.stdout)

    def test_startup_failure_recovers_and_mixed_retry_records_loss(self):
        # Parity pin for channels/exit; retained-handle recovery is new.
        source = ('import os, unittest\nresult = unittest.TestResult()\n'
                  'class T(unittest.TestCase):\n    def test_a(self): pass\n'
                  "result.addSkip(T('test_a'), 'lost')\n"
                  "os.makedirs(os.path.dirname(os.environ['PBZ_SKIP_SIDECAR']))\n"
                  "result.addSkip(T('test_a'), 'kept')\n")
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-startup', proc.stderr)
            self.assertIn('sidecar-append', proc.stderr)
            lines = sidecar.read_text().splitlines()
            self.assertIn('kept', lines[0])
            self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'), lines)

    def test_startup_only_failure_absent_vs_directory(self):
        # Parity pin: startup failure with no usable sidecar file is incomplete.
        with tempfile.TemporaryDirectory() as tmp:
            absent = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, 'pass\n', absent)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-startup', proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            present = Path(tmp, 'skips.jsonl')
            present.mkdir()  # exists but is not a file and cannot open for append
            proc = self._run(tmp, 'pass\n', present)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-startup', proc.stderr)

    def _wrapper_source(self, mode):
        # Startup open fails (missing dir); fixture installs a wrapping open,
        # creates the dir, then skips so the retained handle is the wrapper.
        return (
            'import builtins, os, unittest\n'
            'real = builtins.open\n'
            'class Wrap:\n'
            '    def __init__(self, handle): self.handle = handle; self.writes = 0\n'
            '    def fileno(self):\n'
            f"        if {mode!r} == 'identity': raise OSError('no fd')\n"
            f"        if {mode!r} == 'identity-none': return None\n"
            '        return self.handle.fileno()\n'
            '    def __enter__(self): return self\n'
            '    def __exit__(self, *exc): self.close(); return False\n'
            '    def write(self, data):\n'
            '        self.writes += 1\n'
            f"        if {mode!r} in ('partial', 'partial-close') and self.writes == 1:\n"
            '            self.handle.write(data[:10]); self.handle.flush()\n'
            "            raise OSError('partial write')\n"
            '        return self.handle.write(data)\n'
            '    def flush(self):\n'
            f"        if {mode!r} == 'flush': raise OSError('flush failed')\n"
            '        return self.handle.flush()\n'
            '    def close(self):\n'
            f"        if {mode!r} in ('close', 'partial-close'):\n"
            "            raise OSError('close failed')\n"
            '        return self.handle.close()\n'
            'wrapped = [False]\n'
            'def wrapping(file, *a, **k):\n'
            "    handle = real(file, *a, **k)\n"
            "    if str(file) == os.environ['PBZ_SKIP_SIDECAR'] and not wrapped[0]:\n"
            '        wrapped[0] = True; return Wrap(handle)\n'
            '    return handle\n'
            'builtins.open = wrapping\n'
            "os.makedirs(os.path.dirname(os.environ['PBZ_SKIP_SIDECAR']))\n"
            'result = unittest.TestResult()\n'
            'class T(unittest.TestCase):\n    def test_a(self): pass\n'
            "result.addSkip(T('test_a'), 'first')\n"
            "result.addSkip(T('test_a'), 'second')\n")

    def test_partial_write_then_reopen_keeps_next_record(self):
        # Red on base: no newline termination / retained-handle recovery.
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, self._wrapper_source('partial'), sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-append', proc.stderr)
            lines = sidecar.read_text().splitlines()
            records = []
            for line in lines:
                try:
                    records.append(json.loads(line))
                except ValueError:
                    pass
            self.assertEqual([r.get('reason') for r in records], ['second'])
            self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'), lines)

    def test_flush_failure_records_loss_and_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, self._wrapper_source('flush'), sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-append', proc.stderr)
            lines = sidecar.read_text().splitlines()
            records = []
            for line in lines:
                if not line.strip():
                    continue  # runner skips blank lines (run_offline.py)
                try:
                    records.append(json.loads(line))
                except ValueError:
                    pass
            self.assertEqual([r.get('reason') for r in records], ['first', 'second'])
            self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'))

    def test_final_close_failure_isolated(self):
        # Red on base: sidecar-close-final channel does not exist.
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            source = self._wrapper_source('close').replace(
                "result.addSkip(T('test_a'), 'second')\n", '')
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('sidecar-close-final', proc.stderr)
            error = [line for line in proc.stderr.splitlines()
                     if line.startswith('PBZ_TELEMETRY_ERROR')][0]
            channels = [f['channel'] for f in json.loads(error.split(' ', 1)[1])['failures']]
            self.assertNotIn('sidecar-append', channels)
            lines = sidecar.read_text().splitlines()
            self.assertIn('first', lines[0])
            self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'), lines)

    def test_recovery_close_failure_channel(self):
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, self._wrapper_source('partial-close'), sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            error = [line for line in proc.stderr.splitlines()
                     if line.startswith('PBZ_TELEMETRY_ERROR')][0]
            channels = [f['channel'] for f in json.loads(error.split(' ', 1)[1])['failures']]
            self.assertIn('sidecar-append', channels)
            self.assertIn('sidecar-close', channels)
            lines = sidecar.read_text().splitlines()
            records = []
            for line in lines:
                try:
                    records.append(json.loads(line))
                except ValueError:
                    pass
            self.assertEqual([r.get('reason') for r in records], ['second'])
            self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'), lines)

    def test_sidecar_deleted_after_first_skip_fails_closed(self):
        source = self._skips('r1') + (
            'import os\n'
            "os.unlink(os.environ['PBZ_SKIP_SIDECAR'])\n")
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            if os.name == 'nt':
                self.assertNotEqual(proc.returncode, 0, proc.stderr)
            else:
                self.assertEqual(proc.returncode, 70, proc.stderr)
                self.assertIn('SidecarMissing', proc.stderr)
                self.assertTrue(sidecar.read_text().splitlines()[-1]
                                .startswith('PBZ_TELEMETRY_ERROR'))

    def test_sidecar_replaced_by_file_after_first_skip_fails_closed(self):
        source = self._skips('r1') + (
            'import os\n'
            "path = os.environ['PBZ_SKIP_SIDECAR']\n"
            'os.unlink(path)\n'
            "open(path, 'w').write('replacement\\n')\n")
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            if os.name == 'nt':
                self.assertNotEqual(proc.returncode, 0, proc.stderr)
            else:
                self.assertEqual(proc.returncode, 70, proc.stderr)
                self.assertIn('SidecarReplaced', proc.stderr)
                lines = sidecar.read_text().splitlines()
                self.assertEqual(lines[0], 'replacement')
                self.assertTrue(lines[-1].startswith('PBZ_TELEMETRY_ERROR'), lines)

    def test_identity_unverified_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, self._wrapper_source('identity'), sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('SidecarIdentityUnverified', proc.stderr)
            self.assertTrue(sidecar.read_text().splitlines()[-1]
                            .startswith('PBZ_TELEMETRY_ERROR'))
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            source = self._wrapper_source('identity') + 'raise SystemExit(3)\n'
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertIn('SidecarIdentityUnverified', proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, self._wrapper_source('identity-none'), sidecar)
            self.assertEqual(proc.returncode, 70, proc.stderr)
            self.assertIn('SidecarIdentityUnverified', proc.stderr)
            self.assertTrue(sidecar.read_text().splitlines()[-1]
                            .startswith('PBZ_TELEMETRY_ERROR'))
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            source = self._wrapper_source('identity-none') + 'raise SystemExit(3)\n'
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertIn('SidecarIdentityUnverified', proc.stderr)

    def test_failing_suite_exit_preserved_with_telemetry_loss(self):
        # Parity pin: original nonzero exit wins over exit 70.
        source = self._skips('r1') + 'raise SystemExit(3)\n'
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, 'missing', 'skips.jsonl')
            proc = self._run(tmp, source, sidecar)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertIn('PBZ_TELEMETRY_ERROR', proc.stderr)


if __name__ == '__main__':
    unittest.main()
