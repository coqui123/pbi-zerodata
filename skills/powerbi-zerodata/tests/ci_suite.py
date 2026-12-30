"""Fresh-process suite bootstrap: preserve argv and record unittest skip reasons.

Skip bookkeeping is authoritative: the original unittest addSkip runs first, so
telemetry can never replace a skip outcome. Telemetry (the PBZ_SKIP stdout line
and the PBZ_SKIP_SIDECAR record) is best-effort but loud: a failure never
propagates; it is reported at exit as a PBZ_TELEMETRY_ERROR line on stderr and,
when a sidecar record was lost, as a trailer line appended to the sidecar.
Exit code 70 is reserved for a suite that passed while its skip telemetry is
incomplete; every other suite exit is preserved.
"""
import json
import os
from pathlib import Path
import runpy
import sys
import unittest


def main():
    sidecar = os.environ.get('PBZ_SKIP_SIDECAR')
    failures = []
    handle = None
    need_newline = False
    if sidecar:
        try:
            open(sidecar, 'a', encoding='utf-8').close()
        except Exception as exc:
            failures.append({'channel': 'sidecar-startup', 'error': type(exc).__name__})
    original = unittest.TestResult.addSkip

    def add_skip(result, test, reason):
        nonlocal handle, need_newline
        outcome = original(result, test, reason)
        try:
            print('PBZ_SKIP ' + json.dumps({'test': test.id(), 'reason': reason}), flush=True)
        except Exception as exc:
            failures.append({'channel': 'stdout', 'error': type(exc).__name__})
        if sidecar:
            try:
                if handle is None:
                    handle = open(sidecar, 'a', encoding='utf-8')
                if need_newline:
                    handle.write('\n')
                    need_newline = False
                handle.write(json.dumps({'suite': os.environ.get('PBZ_SKIP_SUITE', ''),
                                         'test': test.id(), 'reason': reason}) + '\n')
                handle.flush()
            except Exception as exc:
                failures.append({'channel': 'sidecar-append', 'error': type(exc).__name__})
                if handle is not None:
                    need_newline = True
                    try:
                        handle.close()
                    except Exception as close_exc:
                        failures.append({'channel': 'sidecar-close',
                                         'error': type(close_exc).__name__})
                    handle = None
        return outcome

    unittest.TestResult.addSkip = add_skip
    sys.argv = sys.argv[1:]
    sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent))
    code, system_exit = None, None
    try:
        runpy.run_path(sys.argv[0], run_name='__main__')
    except SystemExit as exc:
        code, system_exit = exc.code, exc
    finally:
        if handle is not None:
            try:
                handle_stat = os.fstat(handle.fileno())
            except (OSError, AttributeError, ValueError):
                handle_stat = None
                failures.append({'channel': 'sidecar-append',
                                 'error': 'SidecarIdentityUnverified'})
                need_newline = False
            if handle_stat is not None:
                try:
                    path_stat = os.stat(sidecar)
                except OSError:
                    failures.append({'channel': 'sidecar-append', 'error': 'SidecarMissing'})
                    need_newline = False
                else:
                    if (path_stat.st_ino, path_stat.st_dev) != (handle_stat.st_ino, handle_stat.st_dev):
                        failures.append({'channel': 'sidecar-append', 'error': 'SidecarReplaced'})
                        need_newline = False
            try:
                handle.close()
            except Exception as exc:
                failures.append({'channel': 'sidecar-close-final',
                                 'error': type(exc).__name__})
            handle = None
        channels = {failure['channel'] for failure in failures}
        if failures:
            line = 'PBZ_TELEMETRY_ERROR ' + json.dumps(
                {'suite': os.environ.get('PBZ_SKIP_SUITE', ''), 'failures': failures})
            try:
                print(line, file=sys.stderr, flush=True)
            except Exception:
                pass
            if channels & {'sidecar-append', 'sidecar-close-final'}:
                # A record was lost or final durability unproven; runner rejects this line.
                try:
                    with open(sidecar, 'a', encoding='utf-8') as trailer:
                        if need_newline:
                            trailer.write('\n')
                        trailer.write(line + '\n')
                except Exception:
                    pass
    # None, False and 0 mean passed (bool is an int); a non-integer payload is re-raised untouched.
    passed = code is None or (isinstance(code, int) and code == 0)
    incomplete = ('stdout' in channels or 'sidecar-append' in channels or
                  'sidecar-close-final' in channels or
                  ('sidecar-startup' in channels and not os.path.isfile(sidecar)))
    if passed and incomplete:
        raise SystemExit(70)
    if system_exit is not None:
        raise system_exit


if __name__ == '__main__':
    main()
