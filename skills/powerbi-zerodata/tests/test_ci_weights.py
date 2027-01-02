"""Synthetic shard-context fixtures for measured whole-suite weights."""
import contextlib
import copy
import io
import json
import math
from pathlib import Path
from statistics import median
import sys
import tempfile
import unittest
from unittest.mock import patch

import ci_hosted_metrics
import ci_weights
from ci_manifest import allocate, load
from ci_weights import compute_weights, apply_weights, load_reports


def report(run, shard, **seconds):
    return dict(schema=1, run=dict(id=run, attempt='1'), shard=shard,
                sha='a' * 40,
                identity=dict(os='Linux-fixture', python='3.12', image='fixture'),
                executed=[dict(id=name, seconds=value, launched=True, exit_code=0)
                          for name, value in seconds.items()])


def entries():
    return [dict(id=name, argv=[f'tests/test_{name}.py'], windows=False, engine=False)
            for name in 'abcdef']


class CiWeightsTests(unittest.TestCase):
    def test_pools_both_shards_across_dispatches(self):
        reports = []
        for run, a, b in [('one', 1.21, 8), ('two', 9, 2),
                          ('three', 1.26, 4), ('four', 4, 6)]:
            reports.extend([report(run, '0', a=a), report(run, '1', b=b)])
        self.assertEqual(compute_weights(reports), {'a': 2.6, 'b': 5.0})

    def test_refuses_serial_reports(self):
        reports = [report(str(i), '0', a=1) for i in range(3)]
        reports.append(report('serial-run', 'serial', a=1))
        with self.assertRaisesRegex(ValueError, 'serial'):
            compute_weights(reports)
        with self.assertRaisesRegex(ValueError, 'invalid shard'):
            compute_weights([report(str(i), str(i % 2), a=1) for i in range(3)]
                            + [report('extra', '2', a=1)])

    def test_refuses_mixed_sha(self):
        reports = [report(str(i), str(i % 2), a=1) for i in range(3)]
        reports[-1]['sha'] = 'b' * 40
        with self.assertRaises(ValueError) as raised:
            compute_weights(reports)
        for sha in ('a' * 40, 'b' * 40):
            self.assertIn(sha, str(raised.exception))

    def test_refuses_mixed_identity(self):
        reports = [report(str(i), str(i % 2), a=1) for i in range(3)]
        reports[-1]['identity']['os'] = 'Windows-fixture'
        with self.assertRaises(ValueError) as raised:
            compute_weights(reports)
        for os in ('Linux-fixture', 'Windows-fixture'):
            self.assertIn(os, str(raised.exception))

    def test_filters_rows_without_discarding_eligible_peers(self):
        reports = [report(str(i), str(i % 2), a=value)
                   for i, value in enumerate((1, 2, 3))]
        for data in reports:
            for excluded in (dict(launched=False), dict(exit_code=1), dict(source=None)):
                for name in ('a', 'excluded_only'):
                    row = dict(id=name, seconds=500, launched=True, exit_code=0)
                    row.update(excluded)
                    data['executed'].append(row)
        self.assertEqual(compute_weights(reports), {'a': 2.0})

    def test_refuses_duplicate_report_and_duplicate_rows(self):
        reports = [report('one', '0', a=1), report('one', '1', b=2),
                   report('two', '0', a=3), report('three', '0', a=5)]
        with self.assertRaisesRegex(ValueError, 'duplicate report'):
            compute_weights(reports + [reports[0]])
        doubled = [report('one', '0', a=1), report('one', '1', a=2, b=2),
                   report('two', '0', a=3), report('three', '0', a=5)]
        with self.assertRaisesRegex(ValueError, 'duplicate eligible row'):
            compute_weights(doubled)

    def test_rows_missing_outcome_keys_contribute_nothing(self):
        reports = [report(str(i), str(i % 2), a=value)
                   for i, value in enumerate((1, 2, 3))]
        for data in reports:
            for incomplete in ({'launched': None}, {'exit_code': None}):
                row = dict(id='a', seconds=500, launched=True, exit_code=0)
                key = next(iter(incomplete))
                del row[key]
                data['executed'].append(row)
        self.assertEqual(compute_weights(reports), {'a': 2.0})

    def test_floor_and_rounding(self):
        reports = [report(str(i), str(i % 2), tiny=tiny, down=down, up=up)
                   for i, (tiny, down, up) in enumerate(
                       [(0.01, 1.21, 7.31), (0.02, 1.24, 7.36), (0.03, 1.29, 7.39)])]
        self.assertEqual(compute_weights(reports), {'tiny': 0.1, 'down': 1.2, 'up': 7.4})

    def test_sample_minimum_preserves_prior_weight(self):
        reports = [report('one', '0', sparse=20, enough=2),
                   report('two', '0', sparse=30, enough=3),
                   report('three', '0', enough=4)]
        weights = compute_weights(reports)
        self.assertEqual(weights, {'enough': 3.0})
        suites = [dict(id='sparse', weight=7.3), dict(id='enough', weight=1.0),
                  dict(id='absent', weight=9.1)]
        applied = apply_weights(suites, weights)
        self.assertEqual(applied, [suites[0], dict(id='enough', weight=3.0), suites[2]])

    def test_apply_weights_is_pure_and_preserves_entries_without_data(self):
        suites = entries()
        suites[0]['weight'] = 9.0
        suites[1]['weight'] = 7.3
        original = copy.deepcopy(suites)
        weights = {'a': 3.2}
        applied = apply_weights(suites, weights)
        self.assertIsNot(applied, suites)
        self.assertEqual(suites, original)
        self.assertEqual(weights, {'a': 3.2})
        self.assertEqual(applied[0], dict(original[0], weight=3.2))
        self.assertEqual(applied[1:], original[1:])
        for before, after in zip(suites, applied):
            self.assertIsNot(before, after)
            self.assertIsNot(before['argv'], after['argv'])
        applied[1]['argv'].append('--changed')
        self.assertEqual(suites, original)

    def test_shard_basis_balances_one_fixed_shard_context(self):
        shard_seconds = dict(a=50, b=40, c=30, d=20, e=10, f=10)
        suites = entries()
        serial_reports, shard_reports = [], []
        for run in ('one', 'two', 'three'):
            serial_reports.append(report(run, 'serial', **dict.fromkeys(shard_seconds, 10)))
            for shard, group in enumerate(allocate(suites, 2)):
                shard_reports.append(report(run, str(shard), **{
                    entry['id']: shard_seconds[entry['id']] for entry in group}))

        # Serial medians are a comparison oracle; the tool must refuse serial input.
        serial_weights = {
            name: max(0.1, round(median(row['seconds'] for data in serial_reports
                                      for row in data['executed'] if row['id'] == name), 1))
            for name in shard_seconds}
        shard_weights = compute_weights(shard_reports)
        self.assertEqual(serial_weights, dict.fromkeys(shard_seconds, 10.0))
        self.assertEqual(shard_weights, shard_seconds)
        serial_allocation = allocate(apply_weights(suites, serial_weights), 2)
        shard_allocation = allocate(apply_weights(suites, shard_weights), 2)
        serial_sums = [sum(shard_seconds[e['id']] for e in group)
                       for group in serial_allocation]
        shard_sums = [sum(shard_seconds[e['id']] for e in group)
                      for group in shard_allocation]
        self.assertEqual(serial_sums, [90, 70])
        self.assertEqual(shard_sums, [80, 80])
        self.assertGreater(max(serial_sums), min(serial_sums) * 1.05)
        self.assertLessEqual(max(shard_sums), min(shard_sums) * 1.05)

    # PKG-T2-07 R03-1: weights and shard counts fail closed.
    def test_r03_1_allocate_rejects_bad_weights_naming_suite(self):
        for bad in (True, False, math.nan, math.inf, -math.inf, '2', -1, 0, None):
            suites = entries()
            suites[0]['weight'] = bad
            with self.subTest(weight=repr(bad)):
                with self.assertRaises(ValueError) as caught:
                    allocate(suites, 2)
                self.assertIn("'a'", str(caught.exception))
                self.assertIn(repr(bad), str(caught.exception))
        suites = entries()
        suites[0]['weight'] = 2.5
        self.assertEqual(sum(len(group) for group in allocate(suites, 2)), len(suites))

    def test_r03_1_validate_rejects_bad_weights_naming_suite(self):
        for bad in (True, math.nan, math.inf, '2', -1):
            suites = load()
            suites[0]['weight'] = bad
            with self.subTest(weight=repr(bad)):
                from ci_manifest import validate
                with self.assertRaises(ValueError) as caught:
                    validate(suites)
                self.assertIn(suites[0]['id'], str(caught.exception))
                self.assertIn(repr(bad), str(caught.exception))

    def test_r03_1_allocate_rejects_bad_shard_counts(self):
        for bad in (True, False, 0, -1, 1.5, '2', None, math.nan, math.inf):
            with self.subTest(count=repr(bad)), self.assertRaises(ValueError):
                allocate(entries(), bad)
        self.assertEqual(len(allocate(entries(), 1)), 1)

    # PKG-T2-07 R04-1: suite seconds fail closed; zero is legitimate.
    def test_r04_1_seconds_matrix_rejected_naming_run_attempt_suite(self):
        for bad in (True, False, math.nan, math.inf, -math.inf, '1', -0.5, None):
            reports = [report(f'run-good-{i}', str(i % 2), a=value)
                       for i, value in enumerate((1, 2))]
            reports.append(report('run-bad', '0', a=bad))
            reports[-1]['run']['attempt'] = '7'
            with self.subTest(seconds=repr(bad)):
                with self.assertRaises(ValueError) as caught:
                    compute_weights(reports)
                message = str(caught.exception)
                for named in ('run-bad', '7', "'a'", 'seconds'):
                    self.assertIn(named, message)
        reports = [report(f'run-good-{i}', str(i % 2), a=value)
                   for i, value in enumerate((1, 2))]
        reports.append(report('run-missing', '0', a=3))
        del reports[-1]['executed'][0]['seconds']
        with self.assertRaises(ValueError) as caught:
            compute_weights(reports)
        for named in ('run-missing', "'a'", 'seconds'):
            self.assertIn(named, str(caught.exception))
        zero = [report(str(i), str(i % 2), a=0) for i in range(3)]
        self.assertEqual(compute_weights(zero), {'a': 0.1})

    # PKG-T2-07 R04-3: report loading and structure name their context.
    def test_r04_3_malformed_report_json_names_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'broken-report.json')
            path.write_text('{not json', encoding='utf-8')
            with self.assertRaises(ValueError) as caught:
                load_reports([path])
            self.assertIn(str(path), str(caught.exception))

    def test_r04_3_missing_report_fields_named_with_index(self):
        cases = []
        for field in ('shard', 'sha', 'identity', 'run', 'executed'):
            reports = [report('run-ctx', str(i % 2), a=1) for i in range(3)]
            del reports[1][field]
            cases.append((field, reports))
        reports = [report('run-ctx', str(i % 2), a=1) for i in range(3)]
        del reports[1]['run']['id']
        cases.append(('id', reports))
        reports = [report('run-ctx', str(i % 2), a=1) for i in range(3)]
        del reports[1]['executed'][0]['id']
        cases.append(('id', reports))
        for field, reports in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValueError) as caught:
                    compute_weights(reports)
                message = str(caught.exception)
                self.assertIn(field, message)
                self.assertIn('1', message)

    def test_r04_3_malformed_attempt_named_with_index(self):
        for bad in ([], {}):
            reports = [report('run-ctx', str(i % 2), a=1) for i in range(3)]
            reports[1]['run']['attempt'] = bad
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError) as caught:
                    compute_weights(reports)
                self.assertIn('attempt', str(caught.exception))
                self.assertIn('1', str(caught.exception))

    def test_r04_3_main_routes_errors_to_stderr_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'broken-report.json')
            path.write_text('{not json', encoding='utf-8')
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(sys, 'argv', ['ci_weights.py', str(path)]), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                    self.assertRaises(SystemExit) as caught:
                ci_weights.main()
            self.assertNotEqual(caught.exception.code, 0)
            self.assertEqual(stdout.getvalue(), '')
            self.assertIn(str(path), stderr.getvalue())

    # PKG-T2-07 R07-5: ci_weights main validates the suites document it reads.
    def _run_weights_main(self, tmp, suites_doc):
        root = Path(tmp)
        (root / 'offline_suites.json').write_text(json.dumps(suites_doc), encoding='utf-8')
        paths = []
        for i in range(3):
            path = root / f'report-{i}.json'
            path.write_text(json.dumps(report(f'run-{i}', str(i % 2), a=2)), encoding='utf-8')
            paths.append(str(path))
        stdout, stderr = io.StringIO(), io.StringIO()
        code = 0
        with patch.object(ci_weights, '__file__', str(root / 'ci_weights.py')), \
                patch.object(sys, 'argv', ['ci_weights.py', *paths]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                ci_weights.main()
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_r04_6_main_collects_samples_once(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp, \
                patch.object(ci_weights, '_samples', wraps=ci_weights._samples) as samples:
            code, stdout, stderr = self._run_weights_main(tmp, entries())
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)['weights'], {'a': 2.0})
        self.assertEqual(samples.call_count, 1)

    def test_r07_5_ci_weights_main_rejects_malformed_suites_doc(self):
        valid = [dict(id='a', argv=['tests/test_a.py'], windows=False, engine=False)]
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, stderr = self._run_weights_main(tmp, valid)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(json.loads(stdout)['weights'], {'a': 2.0})
        variants = [
            [dict(valid[0], surprise=1)],
            [valid[0], dict(valid[0])],
            [dict(valid[0], windows='yes')],
            [dict(valid[0], argv=[])],
            [dict(valid[0], argv=[1])],
            {'suites': valid},
        ]
        for doc in variants:
            with self.subTest(doc=repr(doc)[:60]), tempfile.TemporaryDirectory() as tmp:
                code, stdout, stderr = self._run_weights_main(tmp, doc)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, '')
                self.assertIn('offline_suites', stderr)


# PKG-T4-05 R04-4: row exclusions and manifest suite status.
class CiWeightsExclusionTests(unittest.TestCase):
    def test_minimum_samples(self):
        self.assertEqual(ci_weights.MIN_SAMPLES, 3)

    def test_exclusion_report_counts_rows_and_classifies_manifest_suites(self):
        reports = [
            report('one', '0', a=1, b=2), report('one', '1', e=3),
            report('two', '0', a=2, e=4), report('two', '1', b=3),
            report('three', '0', a=3), report('three', '1', e=5),
            report('four', '0', e=6),
        ]
        reports[0]['executed'].append(dict(id='c', seconds=9, launched=False))
        reports[1]['executed'].append(dict(id='c', seconds=9, launched=True, exit_code=1))
        reports[2]['executed'].append(
            dict(id='c', seconds=9, launched=True, exit_code=0, source=None))
        reports[3]['executed'].append(dict(id='z', seconds=9, launched=False))
        suite_ids = ['a', 'b', 'c', 'd', 'e']

        diagnostics = ci_weights.exclusion_report(reports, suite_ids)
        reasons = diagnostics['excluded_by_reason']
        statuses = diagnostics['suite_status']
        self.assertEqual(reasons, dict(unlaunched=2, unsuccessful=1, source_attributed=1))
        self.assertEqual(sum(reasons.values()), 4)  # 13 rows minus 9 eligible rows.
        none_excluded = dict(unlaunched=0, unsuccessful=0, source_attributed=0)
        self.assertEqual(statuses, {
            'a': dict(status='measured', eligible_samples=3, excluded=none_excluded),
            'b': dict(status='insufficient_eligible_samples', eligible_samples=2,
                      excluded=none_excluded),
            'c': dict(status='ineligible_observations', eligible_samples=0,
                      excluded=dict(unlaunched=1, unsuccessful=1, source_attributed=1)),
            'd': dict(status='no_observations', eligible_samples=0, excluded=none_excluded),
            'e': dict(status='measured', eligible_samples=4, excluded=none_excluded),
            'z': dict(status='ineligible_observations', eligible_samples=0,
                      excluded=dict(unlaunched=1, unsuccessful=0, source_attributed=0)),
        })
        measured = {name for name, details in statuses.items() if details['status'] == 'measured'}
        weighted = set(compute_weights(reports))
        self.assertEqual(measured, weighted)
        fallback = {name for name in suite_ids if statuses[name]['status'] in (
            'insufficient_eligible_samples', 'ineligible_observations', 'no_observations')}
        self.assertEqual(fallback, set(suite_ids) - weighted)

    def test_exclusion_reason_precedence(self):
        data = report('one', '0')
        data['executed'].extend([
            dict(id='a', seconds=9, launched=False, exit_code=1, source=None),
            dict(id='b', seconds=9, launched=True, source=None),
        ])
        diagnostics = ci_weights.exclusion_report([data], ['a', 'b'])
        unlaunched = dict(unlaunched=1, unsuccessful=0, source_attributed=0)
        unsuccessful = dict(unlaunched=0, unsuccessful=1, source_attributed=0)
        self.assertEqual(diagnostics['excluded_by_reason'],
                         dict(unlaunched=1, unsuccessful=1, source_attributed=0))
        self.assertEqual(diagnostics['suite_status'], {
            'a': dict(status='ineligible_observations', eligible_samples=0, excluded=unlaunched),
            'b': dict(status='ineligible_observations', eligible_samples=0, excluded=unsuccessful),
        })

    def test_aggregate_excluded_rows_formula(self):
        reports = [report('one', '0', a=1), report('two', '1', a=2)]
        reports[0]['executed'].extend([
            dict(id='b', seconds=9, launched=False),
            dict(id='c', seconds=9, launched=True, exit_code=1),
        ])
        reports[1]['executed'].extend([
            dict(id='c', seconds=9, launched=True, exit_code=0, source=None),
            dict(id='z', seconds=9, launched=False),
        ])
        total_rows = sum(len(data['executed']) for data in reports)
        counts = ci_weights.sample_counts(reports)
        self.assertEqual(counts, {'a': 2})
        self.assertEqual(total_rows - sum(counts.values()), 4)


# PKG-T4-05 R04-7: hosted metrics record and validate supplied billing evidence.
class CiHostedBillingEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.run_data = dict(
            status='completed', conclusion='success', id=42, run_attempt=2,
            head_sha='a' * 40, created_at='2027-01-02T11:50:00Z',
            run_started_at='2027-01-02T11:55:00Z',
        )
        self.jobs = [dict(
            status='completed', conclusion='success', id=7, run_id=42, run_attempt=2,
            head_sha='a' * 40, name='offline', started_at='2027-01-02T11:56:00Z',
            completed_at='2027-01-02T11:59:00Z',
        )]
        self.evidence = dict(
            minutes=3, source='billing-export-2027-01', observed_at='2027-01-02T12:00:00Z',
            run_id=42, attempt=2,
        )

    def test_legacy_billed_minutes(self):
        result = ci_hosted_metrics.metrics(self.run_data, self.jobs, 3)
        self.assertEqual(result['billed_minutes'], 3)
        self.assertEqual(result['billing_evidence'], dict(
            minutes=3, source=None, observed_at=None, run_id=None, attempt=None,
            verification='legacy_supplied_unverified',
        ))

    def test_structured_billing_evidence(self):
        expected = dict(self.evidence, verification='supplied_not_independently_verified')
        result = ci_hosted_metrics.metrics(
            self.run_data, self.jobs, 3, billing_evidence=self.evidence,
        )
        self.assertEqual(result['billing_evidence'], expected)

    def test_rejects_invalid_billing_evidence(self):
        cases = [
            ('wrong run_id', dict(self.evidence, run_id=43)),
            ('wrong attempt', dict(self.evidence, attempt=1)),
            ('mismatched minutes', dict(self.evidence, minutes=4)),
            ('boolean minutes', dict(self.evidence, minutes=True)),
            ('boolean run_id', dict(self.evidence, run_id=True)),
            ('blank source', dict(self.evidence, source='   ')),
            ('naive timestamp', dict(self.evidence, observed_at='2027-01-02T12:00:00')),
            ('extra key', dict(self.evidence, extra='unexpected')),
        ]
        missing_source = self.evidence.copy()
        del missing_source['source']
        cases.append(('missing source', missing_source))
        for case, evidence in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                ci_hosted_metrics.metrics(
                    self.run_data, self.jobs, 3, billing_evidence=evidence,
                )

    def test_cli_rejects_partial_billing_evidence(self):
        argv = ['ci_hosted_metrics.py', 'owner/repo', '42',
                '--observed-billed-minutes', '3', '--billing-source', 'x']
        with patch.object(sys, 'argv', argv), \
                patch.object(ci_hosted_metrics.subprocess, 'check_output') as check_output, \
                self.assertRaises(SystemExit) as caught:
            ci_hosted_metrics.main()
        self.assertEqual(caught.exception.code, 2)
        check_output.assert_not_called()


if __name__ == '__main__':
    unittest.main()
