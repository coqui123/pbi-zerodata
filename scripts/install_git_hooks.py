"""Install verified PBZ hooks; --chain explicitly preserves and chains host hooks."""
from __future__ import annotations

import argparse
import hashlib
import os
import stat
import subprocess
from subprocess import TimeoutExpired
import sys
import tempfile
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "scripts", "git-hooks")
NAMES = ("pre-commit", "pre-push")
# Exact shipped content, not a marker, establishes ownership. Add reviewed old
# release digests here when the shipped hooks change.
KNOWN = {
    "260c6477be7f69e2ec8ef7ef641ac2166758193569e064fabd44bf5cf4891ae4",
    "5ae2b12c872881f0dc7e0eba43efb7f6afffb8ea189d4401faf6f0344baa057a",
    "8e473fe563a3328033763cdf5b5670a557746765aa8a21fae3eea62e1a790523",
    "942acbd400b0fad2be01ee84ee7a4b6c52eb7d2b16cde8703ab68b3ebaafa944",
    # R08-8/R09-4: base shipped hooks, then the phase-diagnostic hooks.
    "260c6477be7f69e2ec8ef7ef641ac2166758193569e064fabd44bf5cf4891ae4",
    "ee4de5dcf8d7fe076883ca2d255c45b5b033a1b4ca06d19b00275446042cf037",
    "c598635ac66b73a1fd5ecdac3a3d4dc7dcc1eda98323e63f7d643af15f0df795",
    "d2d2d7c95241d4cbfb46d24bf8cc689667bcb7f5a0677cd69cae8d35380671af",
    # Absorb of main into PKG-T2-04: main shipped pre-commit, then the merged
    # phase-diagnostic plus working-tree-label pre-commit.
    "526a1caba9a383ecda33ac147be527359c41b141f07574cb2ccb43c06bdb0906",
    "ba9bfb9d68725cd4eb262b2ca602b0626ab4d495c914eb0e8b8d40e3dfdefde1",
    # Hosted Windows checkouts materialize hooks with CRLF (text=auto), so
    # LF and CRLF digests of base and current shipped hooks are both known.
    "4d2042b3fc75a705e121a135876751e7cdec00540dda54a78c6c75274407af94",  # base pre-commit CRLF
    "d6245989a8964efcf6b1cc9e8eaf31ef0521ab506a55ac1781b00fa9db169410",  # base pre-push CRLF
    "01c3264afcc9baa5772ac26af556cc436588a963719580e09ad0d137dfd6e61b",  # current pre-commit CRLF
    "bc17b3c8c70228940ecfbc23dd5a5a3498b412b8dd135ec71ec9dd1ee0c0e2cd",  # current pre-push CRLF
    "d9ccc196037794288a15f0c5f770c2b55754b84f942437c12d308aa6e6f76bfb",  # R09-7 pre-push LF
    "6fb922a247ece63c97a18f640b9314567390ee356a2424c0761ef10d5410f6ae",  # R09-7 pre-push CRLF
}


def wrapper(name: str) -> bytes:
    if name == "pre-commit":
        return b"""#!/bin/sh
# PBZ owned chain v1
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
if [ -x "$here/pre-commit.pbz-host" ]; then
    "$here/pre-commit.pbz-host" "$@" || exit $?
fi
exec "$here/pre-commit.pbz" "$@"
"""
    return (f'''#!/bin/sh
# PBZ owned chain v1
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
input=$(mktemp) || exit 1
trap 'rm -f "$input"' EXIT HUP INT TERM
cat > "$input" || exit 1
if [ -x "$here/{name}.pbz-host" ]; then
    "$here/{name}.pbz-host" "$@" < "$input"
    status=$?
    [ "$status" -eq 0 ] || exit "$status"
fi
"$here/{name}.pbz" "$@" < "$input"
exit $?
''').encode("utf-8")


def _snapshot(paths) -> dict:
    """Capture (symlink flag, body or None if absent, mode or None) per path."""
    state = {}
    for path in paths:
        if path.is_symlink():
            # Never follow a link: its body is not hook content we may plan on.
            state[path] = (True, None, path.lstat().st_mode)
        elif path.exists():
            state[path] = (False, path.read_bytes(), path.stat().st_mode)
        else:
            state[path] = (False, None, None)
    return state


def _preflight(snapshot) -> None:
    """Revalidate the complete snapshot before any hook change is applied."""
    current = _snapshot(snapshot)
    if current != snapshot:
        changed = next(path for path in snapshot if current[path] != snapshot[path])
        raise ValueError(f"hook state changed during installation: {changed}; retry the installation")


def _git_env() -> dict[str, str]:
    # Repository-location variables from an ambient caller must not redirect
    # these lookups away from the explicit root; user git configuration
    # (for example GIT_CONFIG_GLOBAL) is intentionally still read.
    drop = {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX"}
    return {key: value for key, value in os.environ.items() if key not in drop}


def install(root: str, source: str, chain: bool = False) -> list[str]:
    try:
        shared = subprocess.run(["git", "config", "--get", "core.hooksPath"], cwd=root,
                                capture_output=True, text=True, timeout=180, env=_git_env())
    except (OSError, TimeoutExpired) as error:
        raise ValueError(f"core.hooksPath lookup could not run: {error}") from None
    # git config --get exits 1 when the key is unset; any other nonzero exit is a failed lookup.
    if shared.returncode not in (0, 1):
        detail = shared.stderr.strip()
        raise ValueError(f"core.hooksPath lookup failed with exit code {shared.returncode}"
                         + (f": {detail}" if detail else ""))
    if shared.returncode == 0:
        raise ValueError("core.hooksPath is set; PBZ hooks are not installed into a configured hooks directory "
                         "because they would run in every repository sharing it; unset core.hooksPath to install")
    try:
        git_path = subprocess.check_output(["git", "rev-parse", "--git-path", "hooks"], cwd=root, text=True, timeout=180, env=_git_env()).strip()
    except (subprocess.CalledProcessError, TimeoutExpired, OSError) as error:
        raise ValueError(f"could not resolve the git hooks directory: {error}") from None
    hooks = Path(git_path if os.path.isabs(git_path) else os.path.join(root, git_path))
    sources = {name: (Path(source) / name).read_bytes() for name in NAMES}
    known = KNOWN | {hashlib.sha256(body).hexdigest() for body in sources.values()}

    hooks.mkdir(parents=True, exist_ok=True)
    # Exclusive deterministic lock: a pre-existing lock fails closed and is
    # never auto-broken or deleted by us. The lock excludes cooperating
    # installers; residual TOCTOU against unrelated editors between the
    # preflight revalidation and the apply loop remains possible.
    lock = hooks / ".pbz-install.lock"
    try:
        lock_fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        raise ValueError(f"installer lock already exists: {lock}; refusing to install") from None
    try:
        return _install_locked(hooks, sources, known, chain)
    finally:
        os.close(lock_fd)
        try:
            lock.unlink()
        except FileNotFoundError:
            pass


def _install_locked(hooks, sources, known, chain) -> list[str]:
    paths = [hooks / (name + suffix) for name in NAMES for suffix in ("", ".pbz-host", ".pbz")]
    snapshot = _snapshot(paths)
    writes = []
    disabled_hosts = []

    def body(path):
        linked, content, _mode = snapshot[path]
        if linked:
            raise ValueError(f"refusing linked hook: {path}")
        return content

    def mode(path):
        return snapshot[path][2]

    # Plan both hooks and every sidecar from the snapshot before writing any
    # destination.
    for name in NAMES:
        dest = hooks / name
        current = body(dest)
        host, owned = hooks / (name + ".pbz-host"), hooks / (name + ".pbz")
        host_body, owned_body = body(host), body(owned)
        if current == wrapper(name):
            if host_body is None or owned_body is None or hashlib.sha256(owned_body).hexdigest() not in known:
                raise ValueError(f"unverified PBZ chain: {dest}")
            writes.append((dest, wrapper(name), mode(dest) | stat.S_IEXEC))
            writes.append((owned, sources[name], mode(owned) | stat.S_IEXEC))
            host_mode = mode(host)
        elif current is None or hashlib.sha256(current).hexdigest() in known:
            if host_body is not None or owned_body is not None:
                raise ValueError(f"foreign hook sidecar: {dest}")
            writes.append((dest, sources[name], (mode(dest) if current is not None else 0o644) | stat.S_IEXEC))
            host_mode = None
        elif not chain:
            raise ValueError(f"foreign hook: {dest}; use --chain to preserve it")
        else:
            if host_body is not None or owned_body is not None:
                raise ValueError(f"foreign hook sidecar: {dest}")
            writes.extend(((host, current, mode(dest)),
                           (owned, sources[name], 0o744), (dest, wrapper(name), 0o744)))
            host_mode = mode(dest)
        # The wrapper runs the preserved host hook only under [ -x ]; a host
        # sidecar without any exec bit is silently skipped, so warn on POSIX
        # without enabling it or changing its preserved mode.
        if (os.name == "posix" and host_mode is not None
                and not host_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
            disabled_hosts.append(host)

    _preflight(snapshot)

    def replace_file(dest, body, mode):
        fd, temp = tempfile.mkstemp(prefix=dest.name + ".", suffix=".tmp", dir=hooks)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
            os.chmod(temp, stat.S_IMODE(mode))
            os.replace(temp, dest)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    applied = []
    try:
        for dest, body, mode in writes:
            previous = (dest.read_bytes(), dest.stat().st_mode) if dest.exists() else None
            if previous is None or previous[0] != body or stat.S_IMODE(previous[1]) != stat.S_IMODE(mode):
                replace_file(dest, body, mode)
                applied.append((dest, previous))
    except OSError as error:
        unrestored: list[str] = []
        for dest, previous in reversed(applied):
            try:
                if previous is None:
                    dest.unlink()
                else:
                    replace_file(dest, *previous)
            except OSError:
                unrestored.append(str(dest))
        error.unrestored = unrestored
        if unrestored:
            print("warning: hook installation may be partially applied; "
                  f"could not restore: {', '.join(unrestored)}", file=sys.stderr)
        raise
    for host in disabled_hosts:
        print(f"warning: preserved host hook {host} is disabled (not executable); "
              "its mode is preserved and it will not run", file=sys.stderr)
    return [str(hooks / name) for name in NAMES]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", action="store_true",
                        help="preserve and chain foreign hooks in the repository hooks directory")
    parser.add_argument("--required-ci-verified", action="store_true",
                        help="attest that hosted offline is required on main; enable the fast staged pre-commit gate")
    args = parser.parse_args()
    try:
        for path in install(ROOT, SOURCE, args.chain):
            print(f"installed {path}")
    except ValueError as error:
        parser.exit(1, str(error) + "\n")
    if args.required_ci_verified:
        # Reported separately: a failed attestation leaves the installed hooks in place.
        try:
            result = subprocess.run(["git", "config", "--local", "pbz.requiredCI", "main-offline-required"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=180, env=_git_env())
            recorded, detail = result.returncode == 0, result.stderr.strip()
        except (OSError, TimeoutExpired) as error:
            recorded, detail = False, str(error)
        if not recorded:
            print("hooks installed, but recording the required-CI attestation failed"
                  + (f": {detail}" if detail else ""), file=sys.stderr)
            return 1
        print("recorded required-CI attestation pbz.requiredCI=main-offline-required (local)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
