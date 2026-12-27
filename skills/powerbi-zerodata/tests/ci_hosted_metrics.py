"""Collect completed-run elapsed and runner cost; billing input must be observed.

Run after aggregate completion. Per-job rounding is reported as an estimate, never
substituted for actual billed minutes in the rollout gate.
"""
import argparse
from collections import Counter
from datetime import datetime
import json
import math
import subprocess
import sys

from ci_manifest import finite_number


def _stamp(value, field):
    """A timezone-aware timestamp; naive stamps are refused (R04-1)."""
    if not isinstance(value, str):
        raise ValueError(f'{field} timestamp must be a string, got {value!r}')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise ValueError(f'invalid {field} timestamp {value!r}: {error}') from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f'{field} timestamp must be timezone-aware: {value!r}')
    return parsed.timestamp()


def _positive_int(value, field):
    if type(value) is not int or value <= 0:
        raise ValueError(f'{field} must be a positive integer, got {value!r}')
    return value


def _nonempty_string(value, field):
    if not isinstance(value, str) or not value:
        raise ValueError(f'{field} must be a non-empty string, got {value!r}')
    return value


def _job_names(jobs, run_id, attempt, sha, label='jobs'):
    names = Counter()
    seen = {}
    for index, job in enumerate(jobs):
        where = f'{label}[{index}]'
        if not isinstance(job, dict):
            raise ValueError(f'{where} must be an object')
        job_id = _positive_int(job.get('id'), f'{where}.id')
        if job_id in seen:
            raise ValueError(
                f'duplicate {label} id {job_id} at indices {seen[job_id]} and {index}')
        seen[job_id] = index
        for field, expected, validate in (
                ('run_id', run_id, _positive_int),
                ('run_attempt', attempt, _positive_int),
                ('head_sha', sha, _nonempty_string)):
            if validate(job.get(field), f'{where}.{field}') != expected:
                raise ValueError(f'{where}.{field} must match {expected!r}')
        names[_nonempty_string(job.get('name'), f'{where}.name')] += 1
    return names


def metrics(run, jobs, billed_minutes, expected_job_names=None):
    # R04-1: billed minutes for a completed job must be finite and > 0.
    if not finite_number(billed_minutes) or billed_minutes <= 0:
        raise ValueError(
            f'observed billed minutes must be a finite number greater '
            f'than zero, got {billed_minutes!r}')
    if not isinstance(run, dict):
        raise ValueError('run must be an object')
    for field in ('status', 'conclusion', 'id', 'head_sha', 'created_at'):
        if field not in run:
            raise ValueError(f'run is missing field {field!r}')
    if run['status'] != 'completed' or not isinstance(run['conclusion'], str) or run['conclusion'] == 'cancelled':
        raise ValueError('cancelled or incomplete attempts are not evidence')
    run_id = _positive_int(run['id'], 'run.id')
    attempt = _positive_int(run.get('run_attempt'), 'run.run_attempt')
    sha = _nonempty_string(run['head_sha'], 'run.head_sha')
    if not isinstance(jobs, list) or not jobs or any(
            not isinstance(j, dict) or j.get('status') != 'completed'
            or not isinstance(j.get('conclusion'), str)
            or j.get('conclusion') == 'cancelled' for j in jobs):
        raise ValueError('incomplete job evidence')
    names = _job_names(jobs, run_id, attempt, sha)
    if expected_job_names is not None:
        expected = Counter(expected_job_names)
        if names != expected:
            raise ValueError(
                f'job names differ: missing {dict(expected - names)!r}, '
                f'extra {dict(names - expected)!r}')
    created = _stamp(run['created_at'], 'run.created_at')
    attempt_start = _stamp(run.get('run_started_at'), 'run.run_started_at')
    if attempt_start < created:
        raise ValueError('run.run_started_at precedes run.created_at')
    intervals = []
    completions = []
    for index, job in enumerate(jobs):
        if job.get('conclusion') == 'skipped':
            continue
        started = _stamp(job.get('started_at'), f'jobs[{index}].started_at')
        completed = _stamp(job.get('completed_at'),
                           f'jobs[{index}].completed_at')
        if completed < started:
            raise ValueError(
                f'jobs[{index}] completed_at precedes started_at')
        if attempt_start > started:
            raise ValueError(f'run.run_started_at is after jobs[{index}].started_at')
        intervals.append(completed - started)
        completions.append(completed)
    if not intervals:
        raise ValueError('observed billing and completed jobs required')
    last_completion = max(completions)
    return {'run_id': run_id, 'attempt': attempt, 'sha': sha, 'conclusion': run['conclusion'],
            'elapsed_seconds': last_completion - attempt_start,
            'run_origin_elapsed_seconds': last_completion - created,
            'elapsed_definition': 'attempt',
            'runner_minutes': sum(intervals) / 60,
            'rounded_job_minutes_estimate': sum(math.ceil(s / 60) for s in intervals),
            'billed_minutes': billed_minutes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository')
    parser.add_argument('run_id')
    parser.add_argument('--observed-billed-minutes', type=float, required=True)
    args = parser.parse_args()

    def api(path, page=None):
        # R04-3: failures name the endpoint, page and exit status.
        where = f'endpoint {path}' + (f' page={page}' if page is not None else '')
        try:
            output = subprocess.check_output(['gh', 'api', path], text=True)
        except subprocess.CalledProcessError as error:
            raise ValueError(
                f'gh api failed for {where}: exit {error.returncode}'
            ) from error
        except OSError as error:
            raise ValueError(f'gh api failed for {where}: {error}') from error
        try:
            payload = json.loads(output)
        except ValueError as error:
            raise ValueError(
                f'invalid JSON from {where}: {error}') from error
        if not isinstance(payload, dict):
            raise ValueError(f'{where}: response must be an object')
        return payload

    def fetch_jobs(endpoint):
        jobs, page = [], 1
        total_count = None
        while True:
            payload = api(endpoint + f'?per_page=100&page={page}', page=page)
            where = f'endpoint {endpoint} page={page}'
            batch = payload.get('jobs')
            if not isinstance(batch, list):
                raise ValueError(f"{where}: 'jobs' must be a list")
            count = _positive_int(payload.get('total_count'), f'{where}: total_count')
            if total_count is not None and count != total_count:
                raise ValueError(f'{where}: inconsistent total_count')
            total_count = count
            jobs.extend(batch)
            if len(batch) < 100 or len(jobs) >= total_count:
                if len(jobs) != total_count:
                    raise ValueError(
                        f'{where}: fetched {len(jobs)} jobs, expected total_count {total_count}')
                return jobs
            page += 1

    try:
        base = f'repos/{args.repository}/actions/runs/{args.run_id}'
        latest = api(base)
        attempt = _positive_int(latest.get('run_attempt'), f'endpoint {base}: run_attempt')
        attempt_path = f'{base}/attempts/{attempt}'
        run = api(attempt_path)
        run_id = _positive_int(run.get('id'), f'endpoint {attempt_path}: id')
        if str(run_id) != args.run_id:
            raise ValueError(f'endpoint {attempt_path}: id must match {args.run_id}')
        if _positive_int(run.get('run_attempt'), f'endpoint {attempt_path}: run_attempt') != attempt:
            raise ValueError(f'endpoint {attempt_path}: run_attempt must match {attempt}')
        sha = _nonempty_string(run.get('head_sha'), f'endpoint {attempt_path}: head_sha')
        jobs = fetch_jobs(attempt_path + '/jobs')
        if attempt == 1:
            expected = _job_names(jobs, run_id, attempt, sha)
        else:
            baseline = fetch_jobs(base + '/attempts/1/jobs')
            expected = _job_names(baseline, run_id, 1, sha, 'baseline jobs')
        result = metrics(run, jobs, args.observed_billed_minutes, expected_job_names=expected)
    except ValueError as error:
        # R04-3: failures go to stderr with a nonzero exit; stdout carries
        # success JSON only.
        print(f'ci_hosted_metrics: {error}', file=sys.stderr)
        raise SystemExit(1) from error
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
