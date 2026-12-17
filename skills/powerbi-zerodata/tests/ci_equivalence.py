"""Fail-closed comparison against the independent pre-migration inventory."""
import argparse
import os
import copy
import re
from collections import Counter
import json
from pathlib import Path
import statistics
from ci_manifest import (BASELINE, controls, allocate, MANIFEST,
                         validate_inventory_doc)

# Stage vocabulary of compare() and serial_inventory(). The ValueError collecting their violations carries the stages
# that completed as `checks` and those skipped behind a failed prerequisite as `checks_blocked`.
_COMPARE_CHECKS = ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence')
_INVENTORY_CHECKS = ('inventory',)
_SKIP_INVENTORIES = {}


def _skip_inventory():
    """The approved skip baseline beside BASELINE, read on first use (never at import) and cached by resolved path.

    The whole document is validated on first read (R06-1): platform mapping
    of suite to structured approval records, each suite's records strict.
    """
    path = (BASELINE.parent / 'offline_skips.json').resolve()
    if path not in _SKIP_INVENTORIES:
        doc = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(doc, dict):
            raise ValueError('offline_skips.json: document must be an object')
        for platform, suites in doc.items():
            if not isinstance(suites, dict):
                raise ValueError(
                    f'offline_skips.json: platform {platform!r} must map '
                    'suite IDs to approval records')
            for suite, records in suites.items():
                _skip_tuples(suite, records)
        _SKIP_INVENTORIES[path] = doc
    return _SKIP_INVENTORIES[path]


def _skip_tuples(name, records):
    """Approved skips for one suite as exact (suite, test, reason) tuples.

    R06-1: approvals are structured {"test": ..., "reason": ...} records
    with exactly those keys and non-empty string values; a record-supplied
    suite override, a duplicate approval, or a legacy serialized
    "PBZ_SKIP {...}" string is refused. Observed skips keep their
    PBZ_SKIP string form and go through _observed_skip_tuples instead.
    """
    if not isinstance(records, list):
        raise ValueError(
            f'offline_skips.json: approvals for suite {name!r} must be a list')
    result = Counter()
    for index, record in enumerate(records):
        if (not isinstance(record, dict)
                or set(record) != {'test', 'reason'}
                or not isinstance(record['test'], str)
                or not record['test'].strip()
                or not isinstance(record['reason'], str)
                or not record['reason'].strip()):
            raise ValueError(
                f'offline_skips.json: approval {index} for suite {name!r} '
                'must be an object with exactly non-empty string test '
                'and reason')
        key = (name, record['test'], record['reason'])
        if key in result:
            raise ValueError(
                f'offline_skips.json: duplicate approval for suite '
                f'{name!r} test {record["test"]!r}')
        result[key] += 1
    return result


def _observed_skip_tuples(name, reasons):
    """Observed skip_reasons in their unchanged PBZ_SKIP string form."""
    result = Counter()
    for entry in reasons:
        record = entry
        if isinstance(entry, str) and entry.startswith('PBZ_SKIP '):
            try:
                record = json.loads(entry[len('PBZ_SKIP '):])
            except ValueError:
                record = None
        if isinstance(record, dict):
            result[(record.get('suite', name), record.get('test', ''), record.get('reason', ''))] += 1
        else:
            result[(name, '', entry)] += 1
    return result


def _row_skips(name, row):
    if 'skip_reasons' not in row:
        raise ValueError(name + ': missing skip_reasons')
    value = row['skip_reasons']
    if not isinstance(value, list) or any(not isinstance(entry, str) for entry in value):
        raise ValueError(name + ': invalid skip_reasons')
    return _observed_skip_tuples(name, value)


def _inventory_files():
    # R07-5: both inventory documents are shape-validated at ingestion,
    # before any allocation or downstream comparison consumes them.
    additions = validate_inventory_doc(
        json.loads((BASELINE.parent / 'offline_additions.json').read_text(encoding='utf-8')),
        'offline_additions.json')['suites']
    frozen = validate_inventory_doc(
        json.loads(BASELINE.read_text(encoding='utf-8')),
        'offline_baseline.json')['suites']
    rows = frozen + additions
    if len({e['id'] for e in rows}) != len(rows):
        raise ValueError('duplicate baseline/addition suite')
    return frozen, additions


def inventory():
    frozen, additions = _inventory_files()
    return frozen + additions


class Snapshot:
    """One invocation's parse of the gate inputs, read through the BASELINE and MANIFEST globals when created.

    controls() results and allocations are cached per control configuration and shard count, so the comparisons of
    one invocation share one parse and never reuse another configuration's results; nothing is cached across calls.
    """

    def __init__(self):
        self.frozen, self.additions = _inventory_files()
        self.inventory = self.frozen + self.additions
        self.manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        self._declared, self._groups = {}, {}

    def declared(self, control_path):
        """The declared suites and configured expected failures under one control configuration."""
        key = repr(control_path)
        if key not in self._declared:
            self._declared[key] = controls(self.inventory, control_path, check_scripts=False)
        return self._declared[key]

    def groups(self, control_path, expected_shards):
        """The manifest's shard allocation under one control configuration."""
        key = repr(control_path), expected_shards
        if key not in self._groups:
            allocation, _ = controls(self.manifest, control_path, check_scripts=False)
            self._groups[key] = allocate(allocation, expected_shards)
        return self._groups[key]


# Collection reads report fields defensively: a malformed report yields violations, never KeyError or TypeError.
def _mapping(value):
    return value if isinstance(value, dict) else {}


def _rows(report, who, violations):
    rows = report.get('executed')
    if not isinstance(rows, list):
        violations.append(f'missing or malformed executed rows ({who}: expected a list)')
        return None
    return [_mapping(e) for e in rows]


def _suite_id(row):
    name = row.get('id')
    return name if isinstance(name, str) else f'<invalid suite id {name!r}>'


def _label(name, report):
    """A report's provenance: its role, plus the source file main() attached."""
    return f"{name} from {report['_source']}" if report.get('_source') else name


def _platform(report):
    """'windows' or 'posix' by identity.os, or None when the report carries no os string to decide by."""
    name = _mapping(report.get('identity')).get('os')
    return ('windows' if name.startswith('Windows') else 'posix') if isinstance(name, str) else None


def _difference(observed, wanted):
    """The missing and extra suite IDs of an executed set, with their counts."""
    return f'missing {dict(sorted((wanted - observed).items()))}, extra {dict(sorted((observed - wanted).items()))}'


def _versus(position, value):
    """A shard's detail names the reference value it was compared against; the reference's own needs none."""
    return f', expected {value!r} as in the reference' if position else ''


def _skips(name, who, row, violations):
    """The row's skip tuples, or None when there is no row or its skip_reasons is invalid (then recorded)."""
    if row is None:
        return None
    try:
        return _row_skips(name, row)
    except ValueError as error:
        violations.append(f'{error} ({who})')
        return None


def _collected(violations, checks, blocked):
    """One ValueError joining every violation, carrying the completed and the blocked stages."""
    error = ValueError('; '.join(violations))
    error.checks = [c for c in checks if c not in blocked]
    error.checks_blocked = [c for c in checks if c in blocked]
    return error


def run_id(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value).strip():
        raise ValueError('run binding: invalid run identity')
    value = str(value).strip()
    return str(int(value)) if value.isdigit() else value


def attempt(value):
    if isinstance(value, bool) or not re.fullmatch(r'[1-9][0-9]*', str(value)):
        raise ValueError('run binding: explicit attempt required')
    return str(value)


def bind_reports(reference, shards, serial_run, sharded_run, serial_attempt, sharded_attempt):
    for who, report, intended_run, intended_attempt in [('reference', reference, serial_run, serial_attempt),
            *((f'shard {i}', r, sharded_run, sharded_attempt) for i, r in enumerate(shards))]:
        binding = report.get('run', {})
        if not isinstance(binding, dict):
            raise ValueError(f'run binding: run is not a mapping ({_label(who, report)}: observed {binding!r})')
        try:
            mismatch = (run_id(binding.get('id')) != run_id(intended_run) or
                        attempt(binding.get('attempt')) != attempt(intended_attempt))
        except ValueError as error:
            raise ValueError(f'{error} ({_label(who, report)})') from error
        if mismatch:
            raise ValueError(f'run binding: report run/attempt mismatch ({_label(who, report)})')


def serial_inventory(report, snapshot=None):
    """Normal serial CI checks coverage without inventing a historical skip baseline.

    Membership, argv, verdict, suite-failure and skip violations are collected into one ValueError.
    """
    snapshot = Snapshot() if snapshot is None else snapshot
    approved = _skip_inventory()
    expected = {e['id']: e['argv'] for e in snapshot.inventory}
    report = _mapping(report)
    who = _label('serial report', report)
    violations, blocked = [], set()
    rows = _rows(report, who, violations)
    if rows is None:
        blocked.add('inventory')
    if rows is not None:
        observed, wanted = Counter(_suite_id(e) for e in rows), Counter(expected.keys())
        if observed != wanted:
            violations.append(f'serial executed membership/multiplicity ({who}: {_difference(observed, wanted)})')
    rows = rows or []
    for e in rows:
        name = _suite_id(e)
        if name in expected and e.get('argv') != expected[name]:
            violations.append(f"serial executed argv ({who}, suite {name}: observed {e.get('argv')!r}, expected {expected[name]!r})")
    scan = _mapping(report.get('scan'))
    if not report.get('ok') or not scan.get('completed') or not scan.get('ok'):
        violations.append(f"serial verdict or scan failed ({who}: ok {report.get('ok')!r}, "
                          f"scan.completed {scan.get('completed')!r}, scan.ok {scan.get('ok')!r})")
    for e in rows:
        if e.get('exit_code') != 0 or e.get('error'):
            violations.append(f"serial suite failed ({who}, suite {_suite_id(e)}: "
                              f"exit_code {e.get('exit_code')!r}, error {e.get('error')!r})")
    platform = _platform(report)
    if platform is None:
        blocked.add('inventory')
        violations.append(f"engine/environment identity: os ({who}: identity.os "
                          f"{_mapping(report.get('identity')).get('os')!r} names no platform, so no skip was checked against the approved list)")
    # Each row's skip_reasons is validated whatever the os; only the allowlist comparison needs the platform.
    for e in rows:
        name = _suite_id(e)
        skipped = _skips(name, who, e, violations)
        if skipped is None:
            blocked.add('inventory')
        elif platform is not None:
            allowed = _skip_tuples(name, approved.get(platform, {}).get(name, []))
            if skipped != allowed:
                violations.append(f'{name}: unexpected skip ({who}: unapproved {list((skipped - allowed).elements())}, '
                                  f'approved but absent {list((allowed - skipped).elements())} on {platform})')
    if violations:
        raise _collected(violations, _INVENTORY_CHECKS, blocked)
    return True


def compare(reference, shards, expected_shards=2, expected_failures=None, control_path=None, snapshot=None):
    """Compare a serial reference with its shards, collecting every violation into one ValueError.

    Stages, in order: shard shape; run-binding completeness and validity; allocation membership; each report's
    scan, SHA, identity (payload included) and final verdict; executed membership, source and argv on each side;
    per-suite fields, approved skips and expected failures. A failed prerequisite skips only the checks consuming
    its data, and only after its own violation is recorded, so a skip never returns success; the stages a skip
    touched are reported in the error's checks_blocked.
    """
    snapshot = Snapshot() if snapshot is None else snapshot
    approved = _skip_inventory()
    declared, configured_failures = snapshot.declared(control_path)
    failures = expected_failures or configured_failures or {}
    expected = {e['id']: e['argv'] for e in declared}
    sources = {e['id']: e.get('source') for e in declared}
    wanted = Counter(expected.keys())
    reference = _mapping(reference)
    reports = [(_label('reference', reference), reference),
               *((_label(f'shard {i}', s), s) for i, s in enumerate(map(_mapping, shards)))]
    violations, blocked = [], set()

    indices = [s.get('shard') for _, s in reports[1:]]
    shaped = len(shards) == expected_shards and Counter(map(str, indices)) == Counter(map(str, range(expected_shards)))
    if not shaped:
        blocked.add('allocation')
        violations.append(f'missing, duplicate or cancelled shards (expected {expected_shards!r} shards, '
                          f'observed {len(shards)} with indices {indices!r})')

    runs = [(who, r.get('run')) for who, r in reports]
    bound = [(who, run) for who, run in runs if run and isinstance(run, dict)]
    for position, (who, run) in enumerate(runs):
        if run and not isinstance(run, dict):
            violations.append(f'run binding: run is not a mapping ({who}: observed {run!r})')
        elif bound and not run:
            violations.append(f"run binding: missing {'shard' if position else 'reference'} binding "
                              f"({who} has none; bound: {', '.join(w for w, _ in bound)})")
    run_ids, attempts = {}, {}
    incomplete_shard_attempts = False
    for who, run in bound:
        for field, parse, parsed in (('id', run_id, run_ids), ('attempt', attempt, attempts)):
            try:
                parsed[who] = parse(run.get(field))
            except ValueError as error:
                violations.append(f'{error} ({who}: run.{field} {run.get(field)!r})')
                if field == 'attempt' and who != reports[0][0]:
                    incomplete_shard_attempts = True
    incomplete_run_ids = len(run_ids) != len(bound)
    reference_run = run_ids.pop(reports[0][0], None)
    attempts.pop(reports[0][0], None)
    if len(set(attempts.values())) > 1:
        violations.append(f'run binding: mixed shard attempts ({attempts})')
    if len(set(run_ids.values())) > 1:
        violations.append(f'run binding: reference and shards must be independent runs (shards on several runs: {run_ids})')
    if reference_run is not None and reference_run in run_ids.values():
        sharing = [reports[0][0], *(who for who, run in run_ids.items() if run == reference_run)]
        violations.append(f'run binding: reference and shards must be independent runs '
                          f"(reference run {reference_run!r} is also a shard run; shared by {', '.join(sharing)})")
    elif incomplete_run_ids:
        blocked.add('binding')
    if incomplete_shard_attempts:
        blocked.add('binding')

    # Every shard whose index names an expected allocation group is checked, even when the shape failed. A shaped set
    # proves range() takes the shard count; any other non-integer count names no group (its shape violation stands).
    positions = {str(i): i for i in range(expected_shards)} if shaped or isinstance(expected_shards, int) else {}
    report_rows = {who: _rows(r, who, violations) for who, r in reports}
    for who, shard in reports[1:]:
        rows = report_rows[who]
        if rows is None:
            blocked.add('allocation')
            continue
        index = shard.get('shard')
        if str(index) in positions:
            group = snapshot.groups(control_path, expected_shards)[positions[str(index)]]
            executed, assigned = Counter(_suite_id(e) for e in rows), Counter(e['id'] for e in group)
            if executed != assigned:
                violations.append(f"allocation: executed IDs differ from assigned shard ({who}, index {index!r}: "
                                  f'{_difference(executed, assigned)})')

    reference_identity = _mapping(reference.get('identity'))
    for position, (who, r) in enumerate(reports):
        scan = _mapping(r.get('scan'))
        if not scan.get('completed') or not scan.get('ok'):
            violations.append(f"incomplete or failed scan ({who}: scan.completed {scan.get('completed')!r}, "
                              f"scan.ok {scan.get('ok')!r})")
        if 'sha' not in r or r['sha'] != reference.get('sha'):
            violations.append(f"different SHAs ({who}: observed sha {r.get('sha')!r}{_versus(position, reference.get('sha'))})")
        identity = _mapping(r.get('identity'))
        for key in ('python', 'os', 'image', 'dotnet', 'dependencies', 'nuget', 'source', 'project'):
            value = identity.get(key)
            if (not value or value == 'unavailable' or value != reference_identity.get(key)
                    or key == 'os' and not isinstance(value, str)):
                violations.append(f'engine/environment identity: {key} ({who}: observed identity.{key} {value!r}'
                                  f'{_versus(position, reference_identity.get(key))})')
        payload = identity.get('payload')
        if not payload:
            violations.append(f'missing engine payload identity ({who}: identity.payload {payload!r}'
                              f"{_versus(position, reference_identity.get('payload'))})")
        elif payload == 'unavailable' or payload != reference_identity.get('payload'):
            violations.append(f'engine/environment identity: payload ({who}: observed identity.payload {payload!r}'
                              f"{_versus(position, reference_identity.get('payload'))})")
        rows = report_rows[who]
        if rows is None:
            blocked.add('verdict')
            continue
        verdict = all(e.get('exit_code') == 0 and not e.get('error') for e in rows)
        if r.get('ok') != verdict:
            violations.append(f"inconsistent final verdict ({who}: ok {r.get('ok')!r}, executed rows "
                              f"{'all passed' if verdict else 'include a failure'})")

    def side(name, labelled, reference_rows=None):
        complete = all(report_rows[who] is not None for who, _ in labelled)
        rows = [(who, e) for who, _ in labelled for e in (report_rows[who] or [])]
        observed = Counter(_suite_id(e) for _, e in rows)
        if complete and observed != wanted:
            violations.append(f'executed membership/multiplicity ({name}: {_difference(observed, wanted)})')
        for who, e in rows:
            suite = _suite_id(e)
            if suite in expected and e.get('source') != sources[suite]:
                violations.append(f"wrong executed source identity ({who}, suite {suite}: observed {e.get('source')!r}, "
                                  f'expected {sources[suite]!r})')
            if suite in expected and e.get('argv') != expected[suite]:
                violations.append(f"wrong executed argv ({who}, suite {suite}: observed {e.get('argv')!r}, "
                                  f'expected {expected[suite]!r})')
        if not complete or observed != wanted:
            for who, e in rows:
                suite = _suite_id(e)
                skipped = _skips(suite, who, e, violations)
                if reference_rows is not None and suite in expected and observed[suite] == 1:
                    reference_rows[suite] = who, e, skipped
            return None
        return {_suite_id(e): (who, e) for who, e in rows}
    reference_rows = {}
    left = side(reports[0][0], reports[:1], reference_rows)
    right = side('shards', reports[1:])
    platform = _platform(reference)
    if left is None or right is None or platform is None:
        blocked.add('equivalence')
    for name in expected:
        lwho, lrow = left[name] if left is not None else (None, None)
        rwho, rrow = right[name] if right is not None else (None, None)
        for key in ('exit_code', 'skip_reasons', 'error', 'failure_reason'):
            if key == 'skip_reasons':
                leftc, rightc = _skips(name, lwho, lrow, violations), _skips(name, rwho, rrow, violations)
                if leftc is None or rightc is None:
                    blocked.add('equivalence')
                elif leftc != rightc:
                    violations.append(f'{name}: different skip_reasons ({lwho} {leftc!r}, {rwho} {rightc!r})')
            elif lrow is not None and rrow is not None and lrow.get(key) != rrow.get(key):
                violations.append(f'{name}: different {key} ({lwho} {lrow.get(key)!r}, {rwho} {rrow.get(key)!r})')
        if lrow is None:
            if name not in reference_rows:
                continue
            lwho, lrow, leftc = reference_rows[name]
        if leftc is not None and platform is not None:
            unexpected = leftc - _skip_tuples(name, approved.get(platform, {}).get(name, []))
            if unexpected:
                violations.append(f'{name}: unexpected skip ({lwho}: {list(unexpected.elements())} not approved on {platform})')
        if name in failures:
            code, reason = failures[name]
            if lrow.get('exit_code') != code or lrow.get('failure_reason') != reason:
                violations.append(f"{name}: expected failure reason absent ({lwho}: exit_code {lrow.get('exit_code')!r}, "
                                  f"failure_reason {lrow.get('failure_reason')!r}; expected {code!r}, {reason!r})")
            if lrow.get('error') is not None:
                violations.append(f"{name}: unexpected error ({lwho}: error {lrow.get('error')!r})")
        elif lrow.get('exit_code') != 0 or lrow.get('error'):
            violations.append(f"{name}: unexpected suite failure ({lwho}: exit_code {lrow.get('exit_code')!r}, "
                              f"error {lrow.get('error')!r})")
    if violations:
        raise _collected(violations, _COMPARE_CHECKS, blocked)
    print('PBZ_INVENTORY ' + json.dumps({'frozen_count': len(snapshot.frozen), 'post_migration': snapshot.additions}))
    return True


def _rollout_number(value):
    """Render an exact threshold value as a decimal, even beyond the float range."""
    from decimal import Context, Decimal, MAX_EMAX, MIN_EMIN
    from sys import float_info

    # The denominator has only factors of 2 and 5. This precision fits the full terminating decimal.
    context = Context(prec=value.numerator.bit_length() + value.denominator.bit_length(),
                      Emax=MAX_EMAX, Emin=MIN_EMIN)
    decimal = context.divide(Decimal(value.numerator), Decimal(value.denominator))
    return format(decimal, 'E') if value > float_info.max else str(decimal)


def rollout(evidence, expected_shards=2, snapshot=None):
    """Validate completed hosted pairs, their aggregate thresholds, and the controls."""
    checks = (*_COMPARE_CHECKS, 'thresholds')
    blocked = set(checks)
    try:
        return _rollout(evidence, expected_shards, snapshot, checks, blocked)
    except BaseException as error:
        if not hasattr(error, 'checks'):
            error.checks = [check for check in checks if check not in blocked]
        if not hasattr(error, 'checks_blocked'):
            error.checks_blocked = [check for check in checks if check in blocked]
        raise


def _rollout(evidence, expected_shards, snapshot, checks, blocked):
    from fractions import Fraction
    from math import isfinite

    compare_checks = set(_COMPARE_CHECKS)
    unit_blocked = set()

    try:
        if not isinstance(evidence.get('cancelled_attempts'), list):
            raise ValueError('cancelled attempts must be reported separately (an empty list is valid)')
        cancelled = {run_id(r.get('run_id', r.get('id'))) if isinstance(r, dict) else run_id(r)
                     for r in evidence['cancelled_attempts']}
        pairs = evidence.get('pairs')
        if (not isinstance(pairs, list) or len(pairs) < 10 or
                any(not isinstance(pair, dict) or 'pair_id' not in pair or
                    isinstance(pair['pair_id'], (dict, list)) for pair in pairs) or
                len({pair['pair_id'] for pair in pairs}) != len(pairs)):
            raise ValueError('ten distinct completed pairs required')
        if not any(pair.get('cold_cache') for pair in pairs):
            raise ValueError('cold-cache pair required')
        if any(not all(key in pair for key in ('reference', 'shards', 'serial_metrics', 'sharded_metrics'))
               for pair in pairs):
            raise ValueError('executed reports and completed hosted metrics required')
        snapshot = Snapshot() if snapshot is None else snapshot
    except ValueError as error:
        raise _collected([str(error)], checks, checks) from error

    def compare_unit(reference, shards, control_path=None, *, canary=False):
        try:
            compare(reference, shards, expected_shards=expected_shards, control_path=control_path, snapshot=snapshot)
        except BaseException as error:
            unit_blocked.update(getattr(error, 'checks_blocked', ()))
            unit_blocked.update(compare_checks.difference(getattr(error, 'checks', ())))
            raise
        finally:
            # The canary is the last unit that covers the comparison checks.
            if canary:
                blocked.difference_update(compare_checks - unit_blocked)

    modes = ('serial', 'sharded')
    pair_errors = {pair['pair_id']: [] for pair in pairs}
    pair_runs = {pair['pair_id']: {} for pair in pairs}
    run_pairs = {}
    for pair in pairs:
        name = pair['pair_id']
        for mode in modes:
            field = mode + '_run'
            try:
                identity = run_id(pair.get(field))
            except ValueError as error:
                pair_errors[name].append(f'{error} ({field})')
                continue
            pair_runs[name][mode] = identity
            run_pairs.setdefault(identity, []).append(name)
            if identity in cancelled:
                pair_errors[name].append(f'run binding: counted run was cancelled ({identity})')
    for identity, names in run_pairs.items():
        if len(names) > 1:
            involved = ', '.join(map(str, names))
            for name in dict.fromkeys(names):
                pair_errors[name].append(f'hosted runs reused across pairs (run {identity}, pairs {involved})')

    measurements = []
    for pair in pairs:
        name = pair['pair_id']
        errors = pair_errors[name]
        identities = pair_runs[name]
        reference, shards = pair['reference'], pair['shards']
        if not isinstance(shards, list) or not isinstance(reference, dict) or any(
                not isinstance(shard, dict) for shard in shards):
            errors.append('executed reports and completed hosted metrics required')
        else:
            try:
                bind_reports(reference, shards, pair.get('serial_run'), pair.get('sharded_run'),
                             pair.get('serial_attempt'), pair.get('sharded_attempt'))
            except ValueError as error:
                errors.append(str(error))
            try:
                compare_unit(reference, shards)
            except ValueError as error:
                errors.append(str(error))
            if pair.get('cold_cache') and not all(report.get('cold_cache') for report in (reference, *shards)):
                errors.append('missing cold-cache execution evidence')
            if reference.get('sha') != pair.get('sha'):
                errors.append('pair SHA does not match executed evidence')

        values = {}
        matched_fields = []
        for mode in modes:
            block = mode + '_metrics'
            measured = _mapping(pair[block])
            for suffix, metric in (('seconds', 'elapsed_seconds'), ('billed_minutes', 'billed_minutes')):
                field, dotted = f'{mode}_{suffix}', f'{block}.{metric}'
                matched_fields.append((field, dotted))
                for location, value in ((field, pair.get(field)), (dotted, measured.get(metric))):
                    if (type(value) not in (int, float) or value <= 0 or
                            (isinstance(value, float) and not isfinite(value))):
                        errors.append(f'invalid hosted measurements ({location})')
                    else:
                        values[location] = Fraction(value)
            try:
                if ((mode in identities and run_id(measured.get('run_id')) != identities[mode]) or
                        attempt(measured.get('attempt')) != attempt(pair.get(mode + '_attempt')) or
                        measured.get('sha') != pair.get('sha') or measured.get('conclusion') != 'success'):
                    errors.append('hosted metric identity/verdict mismatch')
            except ValueError as error:
                errors.append(str(error))

        if len(values) == 2 * len(matched_fields):
            if any(values[field] != values[dotted] for field, dotted in matched_fields):
                errors.append('metric values differ from collected evidence')
            measurements.append(values)
        if not pair.get('equivalent') or pair.get('cancelled') or not pair.get('sha'):
            errors.append('cancelled or unproven pair')
        if not pair.get('serial_run') or not pair.get('sharded_run'):
            errors.append('hosted run identities required')

    violations = [f'{error} (pair {name})' for name, errors in pair_errors.items() for error in errors]
    if violations:
        # Every comparison stage also covers the controls and canary. Thresholds still need the aggregate.
        raise _collected(violations, checks, checks)

    serial = [pair['serial_seconds'] for pair in measurements]
    sharded = [pair['sharded_seconds'] for pair in measurements]
    limits = (
        ('median improvement below 30 percent', statistics.median(sharded),
         Fraction(7, 10) * statistics.median(serial)),
        ('maximum elapsed regressed', max(sharded), max(serial)),
        ('billed runner-minute ceiling exceeded', sum(pair['sharded_billed_minutes'] for pair in measurements),
         Fraction(3, 2) * sum(pair['serial_billed_minutes'] for pair in measurements)),
    )
    failed_limits = [(message, observed, limit) for message, observed, limit in limits if observed > limit]
    blocked.remove('thresholds')
    if failed_limits:
        message, observed, limit = failed_limits[0]
        raise _collected([f'{message} (observed {_rollout_number(observed)}, threshold {_rollout_number(limit)})'],
                         checks, compare_checks)

    run_ids = list(run_pairs)

    def bind_control(control):
        identities = [run_id(control.get(k)) for k in ('reference_run_id', 'run_id')]
        if any(r in cancelled for r in identities):
            raise ValueError('run binding: control run was cancelled')
        if len(set([*run_ids, *identities])) != len(run_ids) + len(identities):
            raise ValueError('run binding: control hosted run reused')
        bind_reports(control['reference'], control['shards'], identities[0], identities[1],
                     control.get('reference_attempt'), control.get('attempt'))
        run_ids.extend(identities)

    for name, purpose in (('historical_failure', 'historical'), ('injected_failure', 'injected')):
        try:
            control = evidence.get(name, {})
            if not control.get('run_id') or not control.get('controls') or not control.get('reference') or not control.get('shards'):
                raise ValueError('missing expected-failure control: ' + name)
            if not any(c['purpose'] == purpose for c in control['controls']):
                raise ValueError('wrong expected-failure control purpose: ' + name)
            if purpose == 'historical' and not re.fullmatch(r'[0-9a-f]{40}', control.get('historical_revision', '')):
                raise ValueError('historical revision identity required')
            if purpose == 'historical' and not all(
                    c.get('revision') == control['historical_revision']
                    for c in control['controls'] if c['purpose'] == 'historical'):
                raise ValueError('historical revision record mismatch or absent')
            bind_control(control)
            compare_unit(control['reference'], control['shards'], control_path=control['controls'])
        except ValueError as error:
            raise _collected([f'{error} ({name})'], checks, compare_checks) from error

    name = 'canary_without_engine'
    try:
        canary = evidence.get(name, {})
        if not canary.get('run_id') or canary.get('aggregate_verdict') != 'failure' or not canary.get('shards'):
            raise ValueError('missing canary aggregate failure evidence')
        bind_control(canary)
        if any(not r.get('scan', {}).get('completed') for r in canary['shards']):
            raise ValueError('incomplete canary scan')
        planted = [r for r in canary['shards'] if not r['scan'].get('ok')]
        if len(planted) != 1 or planted[0].get('ok') or any(e['id'] == 'engine-offline' for e in planted[0]['executed']):
            raise ValueError('canary must fail a shard without engine-offline')
        if not any(f['reason'] == 'canary' for f in planted[0]['scan'].get('failures', [])):
            raise ValueError('canary detection evidence absent')
        normalized = copy.deepcopy(canary['shards'])
        r = next(r for r in normalized if str(r['shard']) == str(planted[0]['shard']))
        r['scan']['failures'] = [f for f in r['scan'].get('failures', []) if f['reason'] != 'canary']
        r['scan']['ok'] = not r['scan']['failures']
        r['ok'] = r['scan']['ok'] and all(e['exit_code'] == 0 and not e.get('error') for e in r['executed'])
    except ValueError as error:
        raise _collected([f'{error} ({name})'], checks, compare_checks) from error
    try:
        compare_unit(canary['reference'], normalized, canary=True)
    except ValueError as error:
        raise _collected([f'{error} ({name})'], checks, blocked) from error
    return True


def _positive_shards(value):
    count = int(value)
    if count < 1:
        raise ValueError(value)
    return count


def _reject_constant(token):
    raise ValueError(f'non-standard constant: {token}')


def _resolved(path):
    path = Path(path)
    if path.exists():
        return path.resolve()
    for _ in range(40):
        try:
            target = os.readlink(path)
        except OSError:
            break
        target = Path(target)
        if not target.is_absolute():
            target = path.parent.resolve() / target
        path = target
    if os.name == 'nt':
        # os.readlink on Windows can return the extended-length form
        # (\\?\ or \\?\UNC\); Path.resolve() preserves that prefix when
        # the input already carries it, which would break equality with
        # a plainly spelled path to the same file. The strip mirrors
        # realpath's own conditions, so volume GUID paths keep theirs.
        text = str(path)
        if text.startswith('\\\\?\\UNC\\'):
            path = Path('\\\\' + text[8:])
        elif text.startswith('\\\\?\\') and text[5:7] == ':\\':
            path = Path(text[4:])
    return path.resolve()


def _result_destination(parser, args, directory, report_paths):
    destination = _resolved(args.result_json)
    if directory is not None and destination.is_relative_to(directory.resolve()):
        parser.error('--result-json must be outside the scanned directory')

    inputs = [BASELINE, MANIFEST, BASELINE.with_name('offline_additions.json'),
              BASELINE.with_name('offline_skips.json'), *report_paths]
    inputs.extend(Path(path) for path in (args.rollout, args.controls) if path is not None)
    for path in inputs:
        if destination == _resolved(path):
            parser.error(f'--result-json aliases input {path}')
        try:
            if destination.exists() and path.exists() and os.path.samefile(destination, path):
                parser.error(f'--result-json aliases input {path}')
        except FileNotFoundError:
            # A file disappeared between the existence and identity checks.
            pass
    return destination


def _write_result(path, record):
    from tempfile import NamedTemporaryFile

    payload = json.dumps(record, indent=2) + '\n'
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(payload)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _binding_presence(reports):
    if not reports or not all(isinstance(report, dict) for report in reports):
        return 'unknown'
    bound = [bool(_mapping(report.get('run'))) for report in reports]
    if all(bound):
        return 'bound'
    return 'partial' if any(bound) else 'unbound'


def _rollout_binding_presence(evidence):
    evidence = _mapping(evidence)
    pairs = evidence.get('pairs')
    if not isinstance(pairs, list) or not pairs:
        return 'unknown'
    reports = []
    for unit in [*pairs, evidence.get('historical_failure'), evidence.get('injected_failure'),
                 evidence.get('canary_without_engine')]:
        unit = _mapping(unit)
        shards = unit.get('shards')
        if not isinstance(shards, list):
            return 'unknown'
        reports.extend([unit.get('reference'), *shards])
    return _binding_presence(reports)


def _check_shard_bindings(shards):
    bindings = [shard.get('run') for shard in shards]
    normalized = []
    for index, binding in enumerate(bindings):
        if not binding:
            continue
        label = _label(f'shard {index}', shards[index])
        if not isinstance(binding, dict):
            raise ValueError(f'run binding: run is not a mapping ({label}: observed {binding!r})')
        try:
            normalized.append((run_id(binding.get('id')), attempt(binding.get('attempt'))))
        except ValueError as error:
            raise ValueError(f'{error} ({label})') from error
    if normalized and (len(normalized) != len(shards) or len(set(normalized)) != 1):
        labels = ', '.join(_label(f'shard {i}', shard) for i, shard in enumerate(shards))
        raise ValueError(f'run binding: shards must share one run and one attempt ({labels})')


def _without_binding(report):
    return {key: value for key, value in report.items() if key != 'run'}


def _serial_shards(reference, groups):
    rows = {}
    for row in reference['executed']:
        suite = row['id']
        if suite in rows:
            raise ValueError(f'duplicate executed suite ID {suite!r} ({_label("reference", reference)})')
        rows[suite] = row

    shards = []
    for index, group in enumerate(groups):
        executed = []
        for entry in group:
            suite = entry['id']
            if suite not in rows:
                raise ValueError(f'missing executed suite ID {suite!r} ({_label("reference", reference)})')
            executed.append(rows[suite])
        shard = dict(reference, shard=index, executed=executed,
                     ok=all(row['exit_code'] == 0 and not row.get('error') for row in executed))
        shard.pop('_source', None)
        shards.append(shard)
    return shards


def _validate_directory_reports(args, mode, reports, binding_flags):
    if mode == 'shard-aggregate':
        if not reports:
            raise ValueError('missing shard reports')
        _check_shard_bindings(reports)
        shards = [_without_binding(report) for report in reports]
        reference = dict(shards[0], shard='serial', executed=[row for shard in shards for row in shard['executed']],
                         ok=all(shard.get('ok') for shard in shards))
        reference.pop('_source', None)
        compare(reference, shards, expected_shards=args.expected_shards, control_path=args.controls,
                snapshot=Snapshot())
        return 'shard aggregate passed'

    refs = [report for report in reports if report.get('shard') == 'serial']
    if len(refs) != 1:
        raise ValueError('exactly one serial reference required')
    if mode in ('serial-only', 'inventory-only') and len(reports) != 1:
        raise ValueError('extra serial reports')
    reference = refs[0]
    if mode == 'inventory-only':
        serial_inventory(reference, snapshot=Snapshot())
        return 'inventory validation passed'

    if mode == 'serial-only':
        reference = _without_binding(reference)
        snapshot = Snapshot()
        shards = _serial_shards(reference, snapshot.groups(args.controls, args.expected_shards))
        message = 'serial validation passed (single-run, synthetic shard construction)'
    else:
        shards = [report for report in reports if report.get('shard') != 'serial']
        if binding_flags[0] is not None:
            bind_reports(reference, shards, *binding_flags)
        snapshot = Snapshot()
        message = 'equivalence gate passed'
    compare(reference, shards, expected_shards=args.expected_shards, control_path=args.controls, snapshot=snapshot)
    return message


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', nargs='?', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--rollout')
    modes.add_argument('--inventory-only', dest='mode', action='store_const', const='inventory-only')
    modes.add_argument('--serial-only', dest='mode', action='store_const', const='serial-only')
    modes.add_argument('--shards-only', dest='mode', action='store_const', const='shard-aggregate')
    parser.add_argument('--controls', default=os.environ.get('PBZ_CI_CONTROLS') or None)
    parser.add_argument('--expected-shards', type=_positive_shards, default=2)
    parser.add_argument('--serial-run')
    parser.add_argument('--sharded-run')
    parser.add_argument('--serial-attempt')
    parser.add_argument('--sharded-attempt')
    parser.add_argument('--result-json', type=Path)
    args = parser.parse_args()

    directory = args.directory
    is_rollout = args.rollout is not None
    if is_rollout and directory is not None:
        parser.error('directory cannot be combined with --rollout')
    if not is_rollout and directory is None:
        parser.error('directory is required unless --rollout is supplied')
    mode = 'rollout' if is_rollout else args.mode or 'equivalence'
    binding_flags = (args.serial_run, args.sharded_run, args.serial_attempt, args.sharded_attempt)
    supplied = [value is not None for value in binding_flags]
    if any(supplied):
        if not all(supplied):
            parser.error('all four run binding flags are required together')
        if mode != 'equivalence':
            parser.error('run binding flags cannot be combined with a mode flag')

    destination = None
    report_paths = None
    if args.result_json is not None:
        report_paths = list(directory.rglob('*.json')) if directory is not None else []
        destination = _result_destination(parser, args, directory, report_paths)

    checks = _COMPARE_CHECKS
    if mode == 'serial-only':
        checks = tuple(check for check in checks if check != 'binding')
    elif mode == 'inventory-only':
        checks = _INVENTORY_CHECKS
    elif is_rollout:
        checks = (*checks, 'thresholds')
    record = dict(mode=mode, synthetic=mode in ('serial-only', 'shard-aggregate'), bindings='unknown')
    try:
        if is_rollout:
            evidence = json.loads(Path(args.rollout).read_text(encoding='utf-8'), parse_constant=_reject_constant)
            record['bindings'] = _rollout_binding_presence(evidence)
            rollout(evidence, expected_shards=args.expected_shards, snapshot=Snapshot())
            message = 'equivalence gate passed'
        else:
            if not directory.is_dir():
                raise ValueError(f'not a directory: {directory}')
            if report_paths is None:
                report_paths = list(directory.rglob('*.json'))
            reports = []
            for path in report_paths:
                report = json.loads(path.read_text(encoding='utf-8'))
                report['_source'] = str(path)
                reports.append(report)
            if mode == 'inventory-only':
                if len(reports) == 1:
                    record['bindings'] = 'not-applicable'
            else:
                record['bindings'] = _binding_presence(reports)
            message = _validate_directory_reports(args, mode, reports, binding_flags)
    except Exception as error:
        completed = getattr(error, 'checks', ())
        blocked = getattr(error, 'checks_blocked', ())
        record.update(ok=False, message=str(error),
                      checks=[check for check in checks if check in completed and check not in blocked])
        record['checks_blocked'] = [check for check in checks if check not in record['checks']]
        raise
    else:
        record.update(ok=True, checks=list(checks), checks_blocked=[])
    finally:
        if destination is not None and 'ok' in record:
            try:
                _write_result(destination, record)
            except Exception:
                if record['ok']:
                    raise
                # Preserve the original validation or loading exception.
    print(message)


if __name__ == '__main__':
    main()
