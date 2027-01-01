"""Fast non-mutating hook checks against the index, including staged-only failures."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import warnings


def _phase_failure(phase, command, exc):
    """One stderr line naming the phase and command/file; caller re-raises
    so the original exit code/exception is preserved."""
    code = getattr(exc, 'returncode', None)
    suffix = f' (exit {code})' if code is not None else ''
    print(f'pbz check_staged: {phase} phase failed: {command}{suffix}',
          file=sys.stderr)


def _compile_cache():
    # User-writable success markers are trusted. Anyone who can write this
    # cache can suppress compilation for known content hashes.
    override = os.environ.get('PBZ_CHECK_STAGED_CACHE')
    # Keep native warning-as-error and process-wide suppression behavior.
    if override == '0' or any(f[0] in ('error', 'once') for f in warnings.filters):
        return None
    try:
        if override:
            root = Path(override).absolute()
        elif os.name == 'nt':
            local = os.environ.get('LOCALAPPDATA')
            if not local:
                return None
            root = Path(local) / 'pbz' / 'check-staged'
        else:
            xdg = os.environ.get('XDG_CACHE_HOME')
            root = (Path(xdg) if xdg else Path.home() / '.cache') / 'pbz' / 'check-staged'
        flags = sys.flags
        int_max_str_digits = getattr(sys, 'get_int_max_str_digits', lambda: 'unavailable')()
        # Legacy markers can represent compiles that emitted warnings.
        settings = ('v2', sys.implementation.name, *sys.version_info[:3], flags.optimize,
                    flags.bytes_warning, flags.dev_mode, flags.utf8_mode, int_max_str_digits)
        cache = root / '-'.join(map(str, settings))
        cache.mkdir(parents=True, exist_ok=True)
        return cache
    except (OSError, RuntimeError):
        return None


def _compile_source(source, filename, cache):
    marker = None
    if cache is not None:
        marker = cache / hashlib.sha256(source).hexdigest()
        try:
            marker.stat()
        except FileNotFoundError:
            pass
        except OSError:
            marker = None
        else:
            return
    if marker is None:
        compile(source, filename, 'exec')
        return
    captured = ()
    try:
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter('always')
            compile(source, filename, 'exec')
    finally:
        for warning in captured:
            warnings.warn_explicit(warning.message, warning.category,
                                   warning.filename, warning.lineno)
    if not captured:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=cache, delete=False) as handle:
                temporary = Path(handle.name)
            os.replace(temporary, marker)
        except OSError:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass


def _prune_cache(cache):
    try:
        markers = [path for path in cache.iterdir()
                   if len(path.name) == 64 and all(c in '0123456789abcdef' for c in path.name)]
        if len(markers) > 5000:
            oldest = sorted(markers, key=lambda path: path.stat().st_mtime_ns)
            for path in oldest[:-4000]:
                try:
                    path.unlink()
                except OSError:
                    pass
    except OSError:
        pass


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
        cache = _compile_cache()
        for path in tree.rglob('*.py'):
            relative = str(path.relative_to(tree))
            try:
                _compile_source(path.read_bytes(), relative, cache)
            except (SyntaxError, ValueError, OSError) as exc:
                _phase_failure('compile', relative, exc)
                raise
        if cache is not None:
            _prune_cache(cache)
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
