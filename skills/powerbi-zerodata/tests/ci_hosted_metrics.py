"""Collect completed-run elapsed and runner cost; billing input must be observed.

Run after aggregate completion. Per-job rounding is reported as an estimate, never
substituted for actual billed minutes in the rollout gate.
"""
import argparse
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


def metrics(run, jobs, billed_minutes):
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
    if not isinstance(jobs, list) or not jobs or any(
            not isinstance(j, dict) or j.get('status') != 'completed'
            or not isinstance(j.get('conclusion'), str)
            or j.get('conclusion') == 'cancelled' for j in jobs):
        raise ValueError('incomplete job evidence')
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
        intervals.append(completed - started)
        completions.append(completed)
    if not intervals:
        raise ValueError('observed billing and completed jobs required')
    created = _stamp(run['created_at'], 'run.created_at')
    if created > max(completions):
        raise ValueError('run.created_at is after the last job completion')
    return {'run_id': run['id'], 'attempt': run.get('run_attempt'), 'sha': run['head_sha'], 'conclusion': run['conclusion'],
            'elapsed_seconds': max(completions) - created,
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

    try:
        base = f'repos/{args.repository}/actions/runs/{args.run_id}'
        run = api(base)
        jobs, page = [], 1
        while True:
            payload = api(base + f'/jobs?per_page=100&page={page}', page=page)
            batch = payload.get('jobs')
            if not isinstance(batch, list):
                raise ValueError(
                    f'endpoint {base}/jobs page={page}: '
                    f"'jobs' must be a list")
            jobs.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        result = metrics(run, jobs, args.observed_billed_minutes)
    except ValueError as error:
        # R04-3: failures go to stderr with a nonzero exit; stdout carries
        # success JSON only.
        print(f'ci_hosted_metrics: {error}', file=sys.stderr)
        raise SystemExit(1) from error
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
