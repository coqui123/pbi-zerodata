"""Fast non-mutating hook checks against the index, including staged-only failures."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def _phase_failure(phase, command, exc):
    """One stderr line naming the phase and command/file; caller re-raises
    so the original exit code/exception is preserved."""
    code = getattr(exc, 'returncode', None)
    suffix = f' (exit {code})' if code is not None else ''
    print(f'pbz check_staged: {phase} phase failed: {command}{suffix}',
          file=sys.stderr)


def main():
    root = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
    with tempfile.TemporaryDirectory(prefix='pbz-index-') as temp:
        export = ['git', 'checkout-index', '--all', '--prefix=' + temp + os.sep]
        try:
            subprocess.run(export, cwd=root, check=True)
        except (subprocess.CalledProcessError, OSError) as exc:
            _phase_failure('export', ' '.join(export), exc)
            raise
        tree = Path(temp)
        for path in tree.rglob('*.py'):
            relative = str(path.relative_to(tree))
            try:
                compile(path.read_bytes(), relative, 'exec')
            except (SyntaxError, ValueError, OSError) as exc:
                _phase_failure('compile', relative, exc)
                raise
        skill = tree / 'skills/powerbi-zerodata'
        # Export uses the caller's index; checks must own their Git repositories.
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        for argv in (['tests/run_offline.py', '--check'], ['tests/test_ci_registration.py'], ['tests/test_plan_pure.py']):
            try:
                subprocess.run([sys.executable, *argv], cwd=skill, env=env, check=True)
            except (subprocess.CalledProcessError, OSError) as exc:
                _phase_failure('suite', 'running ' + ' '.join(argv), exc)
                raise
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
