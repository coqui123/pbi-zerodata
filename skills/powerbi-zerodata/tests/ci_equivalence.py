"""Fail-closed comparison against the independent pre-migration inventory."""
import argparse
import os
import copy
import re
from collections import Counter
import json
from pathlib import Path
import statistics
from ci_manifest import BASELINE, controls, allocate, MANIFEST

# Stage vocabulary of compare() and serial_inventory(). The ValueError collecting their violations carries the stages
# that completed as `checks` and those skipped behind a failed prerequisite as `checks_blocked`.
_COMPARE_CHECKS = ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence')
_INVENTORY_CHECKS = ('inventory',)
_SKIP_INVENTORIES = {}


def _skip_inventory():
    """The approved skip baseline beside BASELINE, read on first use (never at import) and cached by resolved path."""
    path = (BASELINE.parent / 'offline_skips.json').resolve()
    if path not in _SKIP_INVENTORIES:
        _SKIP_INVENTORIES[path] = json.loads(path.read_text(encoding='utf-8'))
    return _SKIP_INVENTORIES[path]


# The PBZ_SKIP prefix is retained only in the checked-in allowlist for compatibility
# with the source-inventory test; observed skips come from the JSONL sidecar, never from stdout.
def _skip_tuples(name, reasons):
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
    return _skip_tuples(name, value)


def _inventory_files():
    frozen = json.loads(BASELINE.read_text(encoding='utf-8'))['suites']
    additions = json.loads((BASELINE.parent / 'offline_additions.json').read_text(encoding='utf-8'))['suites']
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


def rollout(evidence):
    """Metrics are collected after completed hosted runs, including final aggregation.

    Each pair references completed run IDs/SHAs, GitHub timestamps and rounded
    billable minutes; cancelled attempts are retained separately and never count.
    """
    if not isinstance(evidence.get('cancelled_attempts'), list):
        raise ValueError('cancelled attempts must be reported separately (an empty list is valid)')
    pairs = evidence['pairs']
    if len(pairs) < 10 or len({p['pair_id'] for p in pairs}) != len(pairs):
        raise ValueError('ten distinct completed pairs required')
    run_ids = [run_id(p.get(k)) for p in pairs for k in ('serial_run', 'sharded_run')]
    cancelled = {run_id(r.get('run_id', r.get('id'))) if isinstance(r, dict) else run_id(r)
                 for r in evidence['cancelled_attempts']}
    if any(r in cancelled for r in run_ids):
        raise ValueError('run binding: counted run was cancelled')
    if len(set(run_ids)) != len(run_ids):
        raise ValueError('hosted runs reused across pairs')
    if not any(p.get('cold_cache') for p in pairs):
        raise ValueError('cold-cache pair required')
    for p in pairs:
        if not all(k in p for k in ('reference', 'shards', 'serial_metrics', 'sharded_metrics')):
            raise ValueError('executed reports and completed hosted metrics required')
        bind_reports(p['reference'], p['shards'], p['serial_run'], p['sharded_run'],
                     p.get('serial_attempt'), p.get('sharded_attempt'))
        compare(p['reference'], p['shards'])
        if p.get('cold_cache') and not all(r.get('cold_cache') for r in [p['reference'], *p['shards']]):
            raise ValueError('missing cold-cache execution evidence')
        if p['reference']['sha'] != p['sha']:
            raise ValueError('pair SHA does not match executed evidence')
        for mode in ('serial', 'sharded'):
            measured = p[mode + '_metrics']
            if (run_id(measured['run_id']) != run_id(p[mode + '_run']) or
                    attempt(measured.get('attempt')) != attempt(p.get(mode + '_attempt')) or measured['sha'] != p['sha'] or measured['conclusion'] != 'success'):
                raise ValueError('hosted metric identity/verdict mismatch')
            if measured['elapsed_seconds'] != p[mode + '_seconds'] or measured['billed_minutes'] != p[mode + '_billed_minutes']:
                raise ValueError('metric values differ from collected evidence')
        if not p.get('equivalent') or p.get('cancelled') or not p.get('sha'):
            raise ValueError('cancelled or unproven pair')
        if not p.get('serial_run') or not p.get('sharded_run'):
            raise ValueError('hosted run identities required')
        if any(p[k] <= 0 for k in ('serial_seconds', 'sharded_seconds', 'serial_billed_minutes', 'sharded_billed_minutes')):
            raise ValueError('invalid hosted measurements')
    serial = [p['serial_seconds'] for p in pairs]
    sharded = [p['sharded_seconds'] for p in pairs]
    if statistics.median(sharded) > .7 * statistics.median(serial):
        raise ValueError('median improvement below 30 percent')
    if max(sharded) > max(serial):
        raise ValueError('maximum elapsed regressed')
    if sum(p['sharded_billed_minutes'] for p in pairs) > 1.5 * sum(p['serial_billed_minutes'] for p in pairs):
        raise ValueError('billed runner-minute ceiling exceeded')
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
        compare(control['reference'], control['shards'], control_path=control['controls'])
    canary = evidence.get('canary_without_engine', {})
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
    compare(canary['reference'], normalized)
    return True


def main():
    p = argparse.ArgumentParser()
    p.add_argument('directory', nargs='?')
    p.add_argument('--rollout')
    p.add_argument('--inventory-only', action='store_true')
    p.add_argument('--serial-only', action='store_true')
    p.add_argument('--controls', default=os.environ.get('PBZ_CI_CONTROLS') or None)
    p.add_argument('--shards-only', action='store_true')
    args = p.parse_args()
    if args.rollout:
        rollout(json.loads(Path(args.rollout).read_text(encoding='utf-8')))
    else:
        reports = [json.loads(f.read_text(encoding='utf-8')) for f in Path(args.directory).rglob('*.json')]
        if args.shards_only:
            if not reports:
                raise ValueError('missing shard reports')
            reference = dict(reports[0], shard='serial', executed=[e for r in reports for e in r['executed']],
                             ok=all(r.get('ok') for r in reports))
            reference.pop('run', None)
            compare(reference, reports, control_path=args.controls)
            print('shard aggregate passed')
            return
        refs = [r for r in reports if r.get('shard') == 'serial']
        if len(refs) != 1:
            raise ValueError('exactly one serial reference required')
        if args.inventory_only:
            if len(reports) != 1:
                raise ValueError('extra serial reports')
            serial_inventory(refs[0])
        elif args.serial_only:
            if len(reports) != 1:
                raise ValueError('extra serial reports')
            inventory, _ = controls(json.loads(MANIFEST.read_text(encoding='utf-8')), args.controls, check_scripts=False)
            rows = {e['id']: e for e in refs[0]['executed']}
            shards = [dict(refs[0], shard=i, executed=[rows[e['id']] for e in group],
                           ok=all(rows[e['id']]['exit_code'] == 0 and not rows[e['id']].get('error') for e in group))
                      for i, group in enumerate(allocate(inventory, 2))]
            for shard in shards:
                shard.pop('run', None)
            compare(refs[0], shards, control_path=args.controls)
        else:
            compare(refs[0], [r for r in reports if r.get('shard') != 'serial'], control_path=args.controls)
    print('equivalence gate passed')


if __name__ == '__main__':
    main()
