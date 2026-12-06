"""Shared Windows junction helper for offline tests. Not a suite.

make_junction tells genuine unavailability apart from failure. Only a
non-Windows platform or a missing cmd counts as unavailable, and that is
reported as a skip. Anything else that stops the junction (an occupied link,
a target that is not an existing directory, any other launch error, a
nonzero mklink exit) is reported as a failure, so a broken test setup never
hides behind a skip.
"""
from __future__ import annotations

import os
import subprocess
from typing import NoReturn

_SKIP = "creating a junction is unavailable"


def make_junction(tc, link: str, target: str) -> bool:
    """Create a directory junction at `link` pointing at `target`. Return True on success.

    The checks run in this order and the first one that applies decides:
    1. `link` already exists (os.path.lexists, so a dangling link counts):
       failure, on every platform.
    2. os.name is not "nt": unavailable. Nothing is launched. (The target
       check comes after this one, so a target that only exists when an
       earlier junction was created reports unavailable here, not a setup
       failure.)
    3. `target` is not an existing directory: failure.
    4. Launching cmd raises FileNotFoundError: unavailable. Any other
       OSError: failure naming the exception type.
    5. mklink exits nonzero: failure naming the exit code, with the captured
       stdout and stderr decoded as UTF-8 (undecodable bytes replaced).

    Unavailable calls tc.skipTest when `tc` has it, else returns False so a
    script-style suite can print SKIP itself. Failure calls tc.fail when
    `tc` has it, else raises RuntimeError. `tc` is a unittest.TestCase or
    None. A product assertion must never call this to skip.
    """
    if os.path.lexists(link):
        _fail(tc, f"junction link already exists: {link}")
    if os.name != "nt":
        return _unavailable(tc)
    if not os.path.isdir(target):
        _fail(tc, f"junction target is not an existing directory: {target}")
    try:
        made = subprocess.run(["cmd", "/c", "mklink", "/J", link, target], capture_output=True)
    except FileNotFoundError:
        return _unavailable(tc)
    except OSError as exc:
        _fail(tc, f"junction creation failed: {type(exc).__name__}: {exc}")
    if made.returncode != 0:
        out = made.stdout.decode("utf-8", errors="replace")
        err = made.stderr.decode("utf-8", errors="replace")
        _fail(tc, f"junction creation failed unexpectedly: mklink exited {made.returncode}: {out} {err}")
    return True


def _unavailable(tc) -> bool:
    if tc is not None and hasattr(tc, "skipTest"):
        tc.skipTest(_SKIP)
    return False


def _fail(tc, message: str) -> NoReturn:
    # Raise even if tc.fail returned, so a failed junction never reads as a result.
    if tc is not None and hasattr(tc, "fail"):
        tc.fail(message)
    raise RuntimeError(message)
