"""Compute suite weights from hosted shard-context seconds as allocated.

Only sharded offline-shadow reports form the timing basis, never serial runs.
"""
import argparse
from collections import Counter, defaultdict
import copy
import json
from pathlib import Path
from statistics import median
import sys

from ci_manifest import finite_number, validate_suites_doc


MIN_SAMPLES = 3
_EXCLUSION_REASONS = ('source_attributed', 'unlaunched', 'unsuccessful')


def load_reports(paths):
    """Read the supplied report JSON files, naming the path on any failure."""
    reports = []
    for path in paths:
        try:
            reports.append(json.loads(Path(path).read_text(encoding='utf-8')))
        except (OSError, ValueError) as error:
            raise ValueError(f'invalid report JSON at {path}: {error}') from error
    return reports


def _validate_report(index, report):
    """Structural check naming the report index and field (R04-3)."""
    where = f'report {index}'
    if not isinstance(report, dict):
        raise ValueError(f'{where}: report must be an object')
    for field in ('shard', 'sha', 'identity', 'run', 'executed'):
        if field not in report:
            raise ValueError(f'{where}: missing field {field!r}')
    if not isinstance(report['sha'], str):
        raise ValueError(f"{where}: field 'sha' must be a string")
    run = report['run']
    if not isinstance(run, dict):
        raise ValueError(f"{where}: field 'run' must be an object")
    if 'id' not in run:
        raise ValueError(f"{where}: missing field 'id' in run")
    if isinstance(run['id'], bool) or not isinstance(run['id'], (str, int)):
        raise ValueError(f"{where}: field 'id' in run must be a string or int")
    if 'attempt' in run and (isinstance(run['attempt'], bool)
                             or not isinstance(run['attempt'], (str, int))):
        raise ValueError(
            f"{where}: field 'attempt' in run must be a string or int")
    if not isinstance(report['executed'], list):
        raise ValueError(f"{where}: field 'executed' must be a list")
    for row_index, entry in enumerate(report['executed']):
        if not isinstance(entry, dict):
            raise ValueError(
                f'{where}: executed[{row_index}] must be an object')
        if 'id' not in entry:
            raise ValueError(
                f"{where}: missing field 'id' in executed[{row_index}]")
        if not isinstance(entry['id'], str) or not entry['id']:
            raise ValueError(
                f"{where}: field 'id' in executed[{row_index}] must be a "
                'non-empty string')
    return report


def _samples(reports, excluded=None):
    reports = [_validate_report(index, report)
               for index, report in enumerate(reports)]
    for report in reports:
        if report['shard'] == 'serial':
            raise ValueError('serial report is not a shard-context timing source')
        if report['shard'] not in ('0', '1'):
            raise ValueError(f"invalid shard report: {report['shard']!r}")
    shas = sorted({report['sha'] for report in reports})
    if len(shas) > 1:
        raise ValueError(f'differing sha values: {shas}')
    identities = sorted({json.dumps(report['identity'], sort_keys=True, indent=2)
                         for report in reports})
    if len(identities) > 1:
        raise ValueError('differing identity values:\n' + '\n'.join(identities))
    seen_reports = set()
    for report in reports:
        key = (report['run']['id'], report['run'].get('attempt'), report['shard'])
        if key in seen_reports:
            raise ValueError(f'duplicate report in pool: run {key[0]} attempt {key[1]} shard {key[2]}')
        seen_reports.add(key)
    samples = defaultdict(list)
    observed = set()
    for report in reports:
        run_key = (report['run']['id'], report['run'].get('attempt'))
        for entry in report['executed']:
            if not entry.get('launched', False):
                reason = 'unlaunched'
            elif entry.get('exit_code') != 0:
                reason = 'unsuccessful'
            elif 'source' in entry:
                reason = 'source_attributed'
            else:
                reason = None
            if reason is not None:
                if excluded is not None:
                    excluded[entry['id']][reason] += 1
                continue
            # R04-1: seconds must be finite, non-bool and >= 0 (zero is
            # a legitimate fast suite; the 0.1 floor is only a floor).
            seconds = entry.get('seconds')
            if 'seconds' not in entry or not finite_number(seconds) \
                    or seconds < 0:
                raise ValueError(
                    f'invalid seconds for run {run_key[0]!r} attempt '
                    f'{run_key[1]!r} suite {entry["id"]!r}: '
                    f'{seconds!r} (seconds must be a finite number '
                    'greater than or equal to zero)')
            if (run_key, entry['id']) in observed:
                raise ValueError(f"duplicate eligible row for {entry['id']} in run {run_key[0]} attempt {run_key[1]}")
            observed.add((run_key, entry['id']))
            samples[entry['id']].append(seconds)
    return samples


def _weights(samples):
    return {name: round(max(0.1, median(values)), 1)
            for name, values in sorted(samples.items())
            if len(values) >= MIN_SAMPLES}


def _counts(samples):
    return {name: len(values) for name, values in sorted(samples.items())}


def compute_weights(reports):
    """Return median shard-context seconds for suites with at least 3 samples."""
    return _weights(_samples(reports))


def sample_counts(reports):
    """Return eligible sample counts with the same shard-context validation."""
    return _counts(_samples(reports))


def _exclusion_report(counts, excluded, suite_ids):
    totals = dict.fromkeys(_EXCLUSION_REASONS, 0)
    suite_status = {}
    for name in sorted(set(suite_ids) | counts.keys() | excluded.keys()):
        count = counts.get(name, 0)
        suite_exclusions = excluded.get(name, {})
        reasons = {reason: suite_exclusions.get(reason, 0)
                   for reason in _EXCLUSION_REASONS}
        for reason, value in reasons.items():
            totals[reason] += value
        if count >= MIN_SAMPLES:
            status = 'measured'
        elif count:
            status = 'insufficient_eligible_samples'
        elif suite_exclusions:
            status = 'ineligible_observations'
        else:
            status = 'no_observations'
        suite_status[name] = dict(status=status, eligible_samples=count, excluded=reasons)
    return dict(excluded_by_reason=totals, suite_status=suite_status)


def exclusion_report(reports, suite_ids):
    """Return exclusion counts and measurement status for each suite."""
    excluded = defaultdict(Counter)
    samples = _samples(reports, excluded)
    return _exclusion_report(_counts(samples), excluded, suite_ids)


def apply_weights(entries, weights):
    """Return deep copies with measured weights; other entries keep prior state."""
    result = copy.deepcopy(entries)
    for entry in result:
        if entry['id'] in weights:
            entry['weight'] = weights[entry['id']]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        reports = load_reports(args.reports)
        excluded = defaultdict(Counter)
        samples = _samples(reports, excluded)
        weights = _weights(samples)
        counts = _counts(samples)
        suites_path = Path(__file__).with_name('offline_suites.json')
        try:
            entries = json.loads(suites_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            raise ValueError(
                f'invalid offline_suites.json at {suites_path}: {error}'
            ) from error
        # R07-5: the suites document this tool reads is shape-validated.
        validate_suites_doc(entries)
        provenance = dict(
            runs=sorted({report['run']['id'] for report in reports}),
            sha=reports[0]['sha'], identity=reports[0]['identity'], sample_counts=counts,
            excluded_rows=sum(len(report['executed']) for report in reports) - sum(counts.values()),
            low_sample_suites=[name for name, count in counts.items() if 3 <= count < 5],
            fallback_suites=sorted(entry['id'] for entry in entries if entry['id'] not in weights),
            **_exclusion_report(counts, excluded, (entry['id'] for entry in entries)))
    except ValueError as error:
        # R04-3: failures go to stderr with a nonzero exit; stdout carries
        # success JSON only.
        print(f'ci_weights: {error}', file=sys.stderr)
        raise SystemExit(1) from error
    print(json.dumps(dict(weights=weights, provenance=provenance), indent=2))


if __name__ == '__main__':
    main()
