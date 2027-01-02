"""Decision-table tests for pbz/guard.py, run through the real hook entry point.

Run: python tests/test_guard.py
"""
from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import io
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.join(os.path.dirname(HERE), "pbz", "guard.py")
_GUARD_WAVE = 8

# PKG-T1-13 accounting records (T14-3). Each evaluated check or skip appends one
# record; main() derives the summary line and the exit code from the records, and
# the assertions below check the records against the checks actually evaluated.
_RECORDS: list[tuple[str, str]] = []


def _record(name: str, status: str) -> None:
    _RECORDS.append((name, status))


def _collect(name: str, ok: bool) -> None:
    _record(name, "pass" if ok else "fail")
    if not ok:
        print(f"FAIL accounting: {name}")


def _tally_since(mark: int) -> tuple[int, int, int]:
    """(failures, checks, skips) among records added since mark; checks excludes skips."""
    new = _RECORDS[mark:]
    fails = sum(1 for _, s in new if s == "fail")
    skips = sum(1 for _, s in new if s == "skip")
    return fails, len(new) - skips, skips


def _block_assert(label: str, mark: int, counted: int, expected: int) -> None:
    """Collecting per-block assertion: the block produced `expected` condition records
    and its counted contribution is also `expected`."""
    new = _RECORDS[mark:]
    ok = len(new) == expected and counted == expected
    _collect(f"block accounting: {label}",
             ok)
    if not ok:
        print(f"FAIL accounting detail: {label}: {len(new)} records, {counted} counted, expected {expected}")


def _summary_line(records) -> str:
    total = len(records)
    passed = sum(1 for _, s in records if s == "pass")
    skips = sum(1 for _, s in records if s == "skip")
    return f"{passed}/{total} passed, {skips} skipped"


def _strict_skips(environ, platform) -> bool:
    return (environ.get("PBZ_GUARD_STRICT_SKIPS") == "1"
            or (platform == "win32" and environ.get("PBZ_GUARD_ALLOW_SKIPS") != "1"))


def _exit_code(records, strict=None) -> int:
    if strict is None:
        strict = _strict_skips(os.environ, sys.platform)
    return int(any(
        status == "fail" or (strict and status == "skip" and
                             any(term in name.lower() for term in ("junction", "link", "retarget")))
        for name, status in records
    ))


def _shape_ok(out) -> bool:
    """Whether a PreToolUse hook response has a valid shape. The only valid
    shapes are None (empty stdout, allow) and the exact deny envelope
    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
    "permissionDecision": "deny", "permissionDecisionReason": str}}. Every
    other parsed response (a JSON null, non-object JSON, {}, a missing, allow,
    or ask decision, a deny in the wrong envelope, a wrong hookEventName, a
    deny without a string reason) is an infrastructure failure, never a
    verdict; verdict() is only invoked on valid shapes."""
    if out is None:
        return True
    if not isinstance(out, dict) or set(out) != {"hookSpecificOutput"}:
        return False
    hso = out["hookSpecificOutput"]
    if not isinstance(hso, dict):
        return False
    return (set(hso) == {"hookEventName", "permissionDecision",
                         "permissionDecisionReason"}
            and hso["hookEventName"] == "PreToolUse"
            and hso["permissionDecision"] == "deny"
            and isinstance(hso["permissionDecisionReason"], str))


_INFRA_ERRORS = (subprocess.TimeoutExpired, AssertionError, UnicodeDecodeError,
                 json.JSONDecodeError, KeyError, TypeError, AttributeError, OSError)


def _case_outcome(name, event, expect, agent, *, env):
    """One decision-table evaluation, contained: subprocess errors, decode/parse
    errors, and malformed response shapes record an infrastructure failure for
    the case without interrupting subsequent evaluations."""
    try:
        out = run(event, agent, env=env)
        if not _shape_ok(out):
            status, diag, passed = "fail", f"FAIL [{agent}] {name}: infrastructure error malformed response", False
        else:
            got = verdict(out)
            passed = (got is None) if expect is None else (got is not None and expect.lower() in got.lower())
            status = "pass" if passed else "fail"
            diag = None if passed else f"FAIL [{agent}] {name}: expected {expect!r}, got {got!r}"
    except _INFRA_ERRORS as exc:
        status, diag, passed = "fail", f"FAIL [{agent}] {name}: infrastructure error {type(exc).__name__}", False
    return status, diag, passed


def _report_case(name, agent, outcome) -> bool:
    status, diag, passed = outcome
    _record(f"{name} [{agent}]", status)
    if diag is not None:
        print(diag)
    return passed


def _eval_case(name, event, expect, agent, *, env) -> bool:
    return _report_case(name, agent, _case_outcome(name, event, expect, agent, env=env))


def _gitbash_path(ws):
    return "/" + ws[0].lower() + ws[2:].replace("\\", "/")


def _case_jobs(cases, env, ws):
    home_prefix = env["HOME"] + os.sep
    gitbash_ws = _gitbash_path(ws)
    for case_index, (name, event, expect) in enumerate(cases):
        for agent in ("claude", "codex"):
            case_event = {**event, "session_id": f"guard-{case_index}-{agent}"}
            home = os.path.join(env["PBZ_PRIVATE_ROOT"], case_event["session_id"])
            # The hook's fallback logger derives its private store from HOME.
            private = os.path.join(home, ".pbz-private")
            os.makedirs(private, exist_ok=True)
            tool_input = event["tool_input"]
            path = tool_input.get("file_path")
            if isinstance(path, str) and path.startswith(home_prefix):
                case_event["tool_input"] = dict(tool_input, file_path=os.path.join(home, path[len(home_prefix):]))
            if event["cwd"] == ws:
                # Workspace denials log below the workspace, so isolate that tree too.
                case_ws = os.path.join(home, "ws")
                shutil.copytree(ws, case_ws)
                case_event["cwd"] = case_ws
                tool_input = case_event["tool_input"].copy()
                for key in ("file_path", "path", "command"):
                    value = tool_input.get(key)
                    if isinstance(value, str):
                        tool_input[key] = value.replace(ws, case_ws)
                path = tool_input.get("file_path")
                if isinstance(path, str) and path.startswith(gitbash_ws + "/"):
                    tool_input["file_path"] = _gitbash_path(case_ws) + path[len(gitbash_ws):]
                case_event["tool_input"] = tool_input
            case_env = dict(env, PBZ_PRIVATE_ROOT=private, HOME=home, USERPROFILE=home)
            for key in ("APPDATA", "LOCALAPPDATA"):
                if env.get(key, "").startswith(home_prefix):
                    case_env[key] = os.path.join(home, env[key][len(home_prefix):])
                    os.makedirs(case_env[key], exist_ok=True)
            yield name, case_event, expect, agent, case_env


def _case_waves(jobs):
    results = [None] * len(jobs)
    with ThreadPoolExecutor(max_workers=_GUARD_WAVE) as pool:
        for start in range(0, len(jobs), _GUARD_WAVE):
            futures = {}
            for index, (name, event, expect, agent, env) in enumerate(
                jobs[start:start + _GUARD_WAVE], start
            ):
                futures[index] = pool.submit(_case_outcome, name, event, expect, agent, env=env)
            for index, future in futures.items():
                results[index] = future.result()
    return results


def _eval_session_start(record_name, label, event, expect_context, *, env) -> bool:
    """One SessionStart evaluation, contained the same way. Verdict failures print
    the existing FAIL sessionstart lines; malformed shapes and subprocess errors
    record an infrastructure failure."""
    try:
        out = run(event, env=env)
        hso_present = isinstance(out, dict) and "hookSpecificOutput" in out
        hso = out["hookSpecificOutput"] if hso_present else None
        malformed = out is _JSON_NULL \
            or (out is not None and not isinstance(out, dict)) \
            or (hso_present and not isinstance(hso, dict)) \
            or (isinstance(hso, dict) and "additionalContext" in hso
                and not isinstance(hso["additionalContext"], str))
        if malformed:
            status, diag, passed = "fail", f"FAIL sessionstart {label}: infrastructure error malformed response", False
        else:
            if expect_context:
                passed = bool(out) and isinstance(hso, dict) \
                    and isinstance(hso.get("additionalContext"), str) \
                    and "ZERO-DATA" in hso["additionalContext"]
            else:
                passed = out is None
            status = "pass" if passed else "fail"
            diag = None if passed else f"FAIL sessionstart {label}"
    except _INFRA_ERRORS as exc:
        status, diag, passed = "fail", f"FAIL sessionstart {label}: infrastructure error {type(exc).__name__}", False
    _record(record_name, status)
    if diag is not None:
        print(diag)
    return passed



@contextlib.contextmanager
def _ensure_sys_path(path):
    if path in sys.path:
        yield
        return
    sys.path.insert(0, path)
    try:
        yield
    finally:
        sys.path.remove(path)


_MOUNT_POINT_TAG = 0xA0000003  # Windows IO_REPARSE_TAG_MOUNT_POINT


def _unlink_junctions(root):
    """Prune junctions even when fixture construction raised after creating one."""
    with os.scandir(root) as entries:
        for entry in entries:
            info = entry.stat(follow_symlinks=False)
            if getattr(info, "st_reparse_tag", None) == _MOUNT_POINT_TAG:
                os.rmdir(entry.path)
            elif stat.S_ISDIR(info.st_mode) and not entry.is_symlink():
                _unlink_junctions(entry.path)


def _mklink(link, target):
    """Junction helper. A missing mklink prints SKIP and returns a failed result; an unexpected creation failure propagates instead of returning."""
    with _ensure_sys_path(HERE):
        from _junction import make_junction
    class _Result:
        returncode = 0
    if not make_junction(None, link, target):
        _Result.returncode = 1
        print("SKIP creating a junction is unavailable")
    return _Result()

def write(path: str, text: str = "") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def build(tmp: str) -> dict:
    ws = os.path.join(tmp, "ws")
    syn = os.path.join(tmp, "syn")
    other = os.path.join(tmp, "other")
    write(os.path.join(ws, "Demo.pbip"), "{}")
    write(os.path.join(ws, "Demo.SemanticModel", "definition", "tables", "T.tmdl"), "table T")
    write(os.path.join(ws, "Demo.SemanticModel", "definition.pbism"), "{}")
    write(os.path.join(ws, "Demo.SemanticModel", ".pbi", "cache.abf"), "x")
    write(os.path.join(ws, "Demo.Report", "definition", "pages", "p1", "page.json"), "{}")
    write(os.path.join(ws, "pbz-workspace", "Demo.SemanticModel", "definition", "tables", "T.tmdl"), "table T")
    write(os.path.join(ws, "data.xlsx"), "x")
    write(os.path.join(ws, "notes.md"), "notes")
    write(os.path.join(ws, "shot.png"), "x")
    write(os.path.join(ws, "secret-report.md"), "x")
    write(os.path.join(ws, "_diag", "odata_pull.py"), "print('x')")
    write(os.path.join(ws, "scripts", "ok.py"), "print('hi')")
    write(os.path.join(ws, "scripts", "bad.py"), "import openpyxl\n")
    write(os.path.join(ws, "scripts", "defread.py"), "open('Demo.SemanticModel/definition/model.tmdl').read()\n")
    write(os.path.join(ws, ".pbz", "policy.json"), json.dumps({
        "deny": ["secret-report.md"], "deny_scripts": ["odata_pull.py"],
        "sensitive_hosts": ["acme.pvcloud.com"], "budgets": {"session_checks": 300}}))
    write(os.path.join(syn, ".pbz", "policy.json"), json.dumps({"synthetic": True}))
    write(os.path.join(syn, "tests", "fixture", "Canary.pbip"), "{}")
    write(os.path.join(syn, "tests", "fixture", "Canary.SemanticModel", "definition", "x.tmdl"), "table X")
    write(os.path.join(other, "readme.md"), "hi")
    write(os.path.join(ws, "audit.measurekiller"), "x")
    write(os.path.join(tmp, "mk", "m.measurekiller"), "x")
    return {"ws": ws, "syn": syn, "other": other}


_JSON_NULL = object()  # a parsed JSON null: malformed, distinct from empty stdout (no output)


def _reject_constant(value):
    raise json.JSONDecodeError(f"invalid JSON constant {value}", value, 0)


def run(event: dict, agent: str = "claude", *, env: dict[str, str]) -> dict | None:
    p = subprocess.run([sys.executable, "-I", "-S", GUARD, "--agent", agent],
                       input=json.dumps(event).encode(), capture_output=True, timeout=60, env=env)
    if p.returncode != 0:
        raise AssertionError(p.stderr.decode(errors="replace"))
    out = p.stdout.decode()
    if not out.strip(" \t\r\n"):
        return None
    try:
        parsed = json.loads(out, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        # Normalize decoder errors (including the integer digit limit, a plain
        # ValueError, and the recursion limit on deeply nested input) to
        # JSONDecodeError, which the evaluators contain.
        raise json.JSONDecodeError(str(exc), out, 0) from exc
    return _JSON_NULL if parsed is None else parsed


def verdict(out: dict | None) -> str | None:
    if not out:
        return None
    hso = out.get("hookSpecificOutput", {})
    if hso.get("permissionDecision") == "deny":
        reason = hso["permissionDecisionReason"]
        return reason
    return None


def pre(tool: str, tool_input: dict, cwd: str) -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": cwd,
            "session_id": "t", "transcript_path": None}


def _probe_summary_seams() -> bool:
    summary_line = globals().get("_summary_line")
    exit_code = globals().get("_exit_code")
    failing = [("a", "pass"), ("b", "pass"), ("c", "pass"), ("d", "fail")]
    skipping = [("a", "pass"), ("b", "pass"), ("c", "pass"), ("d", "skip"), ("e", "skip")]
    # Every literal expectation is evaluated in its own protected call: a missing
    # or raising seam fails only its own expectations and never suppresses the rest.
    def line(recs):
        if summary_line is None:
            raise LookupError("_summary_line missing")
        return summary_line(recs)

    def code(recs):
        if exit_code is None:
            raise LookupError("_exit_code missing")
        return exit_code(recs)

    expectations = [
        ("failing tally line", lambda: line(failing) == "3/4 passed, 0 skipped"),
        ("failing tally exit", lambda: code(failing) == 1),
        ("passes-plus-skips tally line", lambda: line(skipping) == "3/5 passed, 2 skipped"),
        ("passes-plus-skips tally exit", lambda: code(skipping) == 0),
    ]
    ok = True
    for label, thunk in expectations:
        try:
            holds = bool(thunk())
        except Exception as exc:
            print(f"FAIL accounting probe summary seams: {label}: {type(exc).__name__}")
            ok = False
            continue
        if not holds:
            print(f"FAIL accounting probe summary seams: {label}")
            ok = False
    # derived failures identity on synthetic records
    for recs in (failing, skipping):
        total = len(recs)
        passed = sum(1 for _, s in recs if s == "pass")
        skips = sum(1 for _, s in recs if s == "skip")
        derived_failures = total - passed - skips
        if passed + derived_failures + skips != total:
            print("FAIL accounting probe summary seams: derived failures identity")
            ok = False
    return ok


def _probe_log_junction_skip() -> bool:
    import _junction
    original = _junction.make_junction
    _junction.make_junction = lambda *a, **k: False
    try:
        mark = len(_RECORDS)
        res = _log_junction()
    finally:
        _junction.make_junction = original
    try:
        fails, checks, skips = res
        triple_ok = (fails, checks, skips) == (0, 0, 1)
    except (TypeError, ValueError):
        triple_ok = False
    new = _RECORDS[mark:]
    return triple_ok and len(new) == 1 and new[0][1] == "skip"


def _probe_containment() -> bool:
    module = sys.modules[__name__]
    eval_case = getattr(module, "_eval_case", None)
    eval_ss = getattr(module, "_eval_session_start", None)
    if eval_case is not None:
        eval_case = partial(eval_case, env={})
    if eval_ss is not None:
        eval_ss = partial(eval_ss, env={})
    import types
    real_run = subprocess.run

    def fake(out_bytes=b"", returncode=0, exc=None):
        def _run(*a, **k):
            if exc is not None:
                raise exc
            return types.SimpleNamespace(returncode=returncode, stdout=out_bytes, stderr=b"")
        return _run

    ok = True

    def scenario(label, helper, stub, call, want_record, want_status, want_ret,
                 want_diag=(), forbid_diag=()):
        """One isolated containment scenario: a missing helper fails this scenario
        alone (nothing is called), a raising call fails this scenario alone, and
        the scenario asserts the recorded identity, the status, the return value,
        and the printed diagnostic."""
        nonlocal ok
        if helper is None:
            print(f"FAIL accounting probe containment: {label}: missing seam")
            ok = False
            return
        subprocess.run = stub
        buf = io.StringIO()
        mark = len(_RECORDS)
        try:
            with contextlib.redirect_stdout(buf):
                ret = call()
        except Exception as exc:
            print(f"FAIL accounting probe containment: {label}: raised {type(exc).__name__}")
            ok = False
            return
        finally:
            subprocess.run = real_run
        new = _RECORDS[mark:]
        diag = buf.getvalue()
        good = (len(new) == 1 and new[0] == (want_record, want_status) and ret == want_ret
                and all(w in diag for w in want_diag)
                and all(w not in diag for w in forbid_diag))
        if not good:
            print(f"FAIL accounting probe containment: {label}: records={new} ret={ret} diag={diag!r}")
            ok = False

    event = {"hook_event_name": "PreToolUse", "tool_name": "Read",
             "tool_input": {"file_path": "x"}, "cwd": "ws", "session_id": "t", "transcript_path": None}
    scenario("timeout", eval_case, fake(exc=subprocess.TimeoutExpired("cmd", 60)),
             lambda: eval_case("probe timeout", event, None, "claude"),
             "probe timeout [claude]", "fail", False, want_diag=("infrastructure", "TimeoutExpired", "probe timeout", "[claude]"))
    scenario("nonzero exit", eval_case, fake(out_bytes=b"{}", returncode=1),
             lambda: eval_case("probe nonzero", event, None, "claude"),
             "probe nonzero [claude]", "fail", False, want_diag=("infrastructure", "AssertionError", "probe nonzero", "[claude]"))
    scenario("invalid utf-8", eval_case, fake(out_bytes=b"\xff\xfe"),
             lambda: eval_case("probe utf8", event, None, "claude"),
             "probe utf8 [claude]", "fail", False, want_diag=("infrastructure", "UnicodeDecodeError", "probe utf8", "[claude]"))
    scenario("malformed json", eval_case, fake(out_bytes=b"{not json"),
             lambda: eval_case("probe json", event, None, "claude"),
             "probe json [claude]", "fail", False, want_diag=("infrastructure", "JSONDecodeError", "probe json", "[claude]"))
    scenario("non-object json", eval_case, fake(out_bytes=b"[]"),
             lambda: eval_case("probe shape", event, None, "claude"),
             "probe shape [claude]", "fail", False, want_diag=("infrastructure", "malformed", "probe shape", "[claude]"))
    scenario("deny without reason", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"permissionDecision": "deny"}}'),
             lambda: eval_case("probe reason", event, None, "claude"),
             "probe reason [claude]", "fail", False, want_diag=("infrastructure", "malformed", "probe reason", "[claude]"))
    # T14-1 witnesses: only empty stdout (allow) and the exact PreToolUse deny
    # envelope are valid shapes; every other parsed response is malformed.
    scenario("empty object response", eval_case, fake(out_bytes=b"{}"),
             lambda: eval_case("probe empty object", event, None, "claude"),
             "probe empty object [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe empty object", "[claude]"))
    scenario("missing permission decision", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"hookEventName": "PreToolUse"}}'),
             lambda: eval_case("probe missing decision", event, None, "claude"),
             "probe missing decision [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe missing decision", "[claude]"))
    scenario("allow permission decision", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}'),
             lambda: eval_case("probe allow decision", event, None, "claude"),
             "probe allow decision [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe allow decision", "[claude]"))
    scenario("ask permission decision", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}}'),
             lambda: eval_case("probe ask decision", event, None, "claude"),
             "probe ask decision [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe ask decision", "[claude]"))
    scenario("deny in the wrong envelope", eval_case,
             fake(out_bytes=b'{"permissionDecision": "deny", "permissionDecisionReason": "Script blocked: probe"}'),
             lambda: eval_case("probe wrong envelope", event, None, "claude"),
             "probe wrong envelope [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe wrong envelope", "[claude]"))
    scenario("deny with wrong hook event name", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"hookEventName": "PostToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Script blocked: probe"}}'),
             lambda: eval_case("probe wrong hook event", event, None, "claude"),
             "probe wrong hook event [claude]", "fail", False,
             want_diag=("infrastructure", "malformed", "probe wrong hook event", "[claude]"))
    scenario("empty stdout is a valid allow", eval_case, fake(out_bytes=b""),
             lambda: eval_case("probe empty", event, None, "claude"),
             "probe empty [claude]", "pass", True, forbid_diag=("infrastructure",))
    scenario("well-formed denial", eval_case,
             fake(out_bytes=b'{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Script blocked: probe"}}'),
             lambda: eval_case("probe denial", event, "Script blocked", "claude"),
             "probe denial [claude]", "pass", True, forbid_diag=("infrastructure",))
    ss_event = {"hook_event_name": "SessionStart", "cwd": "ws", "source": "startup"}
    scenario("malformed sessionstart", eval_ss, fake(out_bytes=b"[]"),
             lambda: eval_ss("probe sessionstart ws", "ws", ss_event, True),
             "probe sessionstart ws", "fail", False, want_diag=("infrastructure", "malformed", "sessionstart ws"))
    return ok


def _tally_invariant(cases, helper_returns, helper_added, legacy_checks,
                     legacy_failures, legacy_total, loop_records,
                     printed_line_pass, printed_line_fail) -> bool:
    """End-of-main accounting assertions, computed over the records present BEFORE
    the "tally invariant" record itself is appended. Collecting: prints a FAIL line
    per failed sub-assertion and returns the aggregate."""
    ok = True

    def check(name, cond):
        nonlocal ok
        if not cond:
            ok = False
            print(f"FAIL accounting invariant: {name}")

    from collections import Counter

    # Standalone identity: the suite's claimed count of evaluated non-skip checks,
    # excluding the meta records, equals the decision table plus every component.
    standalone = [r for r in _RECORDS if r[0].startswith("standalone ")]
    phantom = 1 if any(n == "log junction unavailable" and s == "skip" for n, s in _RECORDS) else 0
    accounted_total = legacy_total - phantom
    expected_total = (len(cases) * 2 + len(standalone)
                      + legacy_checks["memo"] + legacy_checks["link"]
                      + legacy_checks["log"] - phantom + legacy_checks["link_shell"])
    check("standalone identity", accounted_total == expected_total)
    check("six standalone records by name",
          Counter(n for n, _ in standalone) == Counter({
              "standalone skill junctions": 1, "standalone hook canon": 1,
              "standalone sessionstart ws": 1, "standalone sessionstart other": 1,
              "standalone sessionstart synthetic": 1,
              "standalone empty stdin fails closed": 1}))
    check("self-check record present", any(n == "accounting self-checks" for n, _ in _RECORDS))

    # Fixed split-block multiplicities and the upstream-skip rule, in both
    # directions: either no designated early-return skip and two records from each
    # pair, or exactly one designated skip and no pair records at all.
    closure = [r for r in _RECORDS if r[0].startswith("memo closure:")]
    check("closure multiplicity", len(closure) == 3)
    pair1 = [r for r in _RECORDS if r[0].startswith("link pair 1:")]
    pair2 = [r for r in _RECORDS if r[0].startswith("link pair 2:")]
    designated = [r for r in _RECORDS if r == ("link dotdot unavailable", "skip")]
    check("link pair multiplicity or upstream skip",
          (not designated and len(pair1) == 2 and len(pair2) == 2)
          or (len(designated) == 1 and not pair1 and not pair2))

    # Exactly-once decision-table coverage: the whole multiset of records the loop
    # added, compared unfiltered against the expected case/agent identities.
    expected_ids = Counter(f"{name} [{agent}]" for name, _e, _x in cases for agent in ("claude", "codex"))
    actual_ids = Counter(n for n, _s in loop_records)
    check("decision-table exactly-once coverage", actual_ids == expected_ids)

    # Helper triples equal the records added during each helper call.
    for key in ("memo", "link", "log", "link_shell"):
        try:
            hf, hc, hs = helper_returns[key]
            triple = (hf, hc, hs)
        except (TypeError, ValueError):
            triple = None
        check(f"helper triple: {key}", triple is not None and triple == helper_added[key])

    # Summary: the line main will actually print (the pass-candidate line when every
    # other sub-assertion held, the fail-candidate line otherwise) equals an
    # independent rendering of the final tally, records plus this invariant's own
    # record, whose status counts satisfy the tally arithmetic identity.
    def _ind(final):
        passed = sum(1 for _, s in final if s == "pass")
        skips = sum(1 for _, s in final if s == "skip")
        return f"{passed}/{len(final)} passed, {skips} skipped"

    def _identity(final):
        counts = Counter(s for _, s in final)
        return (set(counts) <= {"pass", "fail", "skip"}
                and counts["pass"] + counts["fail"] + counts["skip"] == len(final))

    if ok:
        final = _RECORDS + [("tally invariant", "pass")]
        check("summary line matches independent tally",
              printed_line_pass == _ind(final) and _identity(final))
    else:
        final = _RECORDS + [("tally invariant", "fail")]
        check("summary line matches independent tally",
              printed_line_fail == _ind(final) and _identity(final))
    return ok


def _accounting_self_checks() -> bool:
    """Probes for the accounting seams, isolated from the suite tally and output.

    Runs against a snapshot of the records with stdout captured; the snapshot is
    restored and the captured output discarded, so only this function's aggregate
    outcome (recorded by main as "accounting self-checks") enters the tally.
    Every sub-check is individually wrapped: a raising sub-check records a failed
    sub-check and the rest still run.
    """
    snapshot = list(_RECORDS)
    buf = io.StringIO()
    results: dict[str, bool] = {}

    def sub(name, fn):
        try:
            results[name] = bool(fn())
        except Exception as exc:  # a probe must never abort the suite
            results[name] = False
            print(f"FAIL accounting probe {name}: {type(exc).__name__}")

    with contextlib.redirect_stdout(buf):
        sub("summary seams", _probe_summary_seams)
        sub("log junction skip", _probe_log_junction_skip)
        sub("containment and shapes", _probe_containment)
    _RECORDS[:] = snapshot
    return all(results.values()) and len(results) == 3


def _glob_regex_cache():
    from pbz.guard import glob_to_regex

    globs = ("__T3_16__\\*.CSV", "**/__t3_16__?.xlsx", "__t3_16__/**")
    expected = (r"^__t3_16__/[^/]*\.csv$", r"^(?:.*/)?__t3_16__[^/]\.xlsx$", r"^__t3_16__/.*$")
    clear = getattr(glob_to_regex, "cache_clear", None)
    info = getattr(glob_to_regex, "cache_info", None)
    if clear is not None:
        clear()
    try:
        patterns = [glob_to_regex(globs[i % 3]).pattern for i in range(3000)]
        stats = info() if info is not None else None
        _collect("A-guard-9: glob regex pattern parity", patterns == list(expected) * 1000)
        _collect(f"A-guard-9: expected 3 cache misses and 2997 hits, got {stats}",
                 stats is not None and (stats.misses, stats.hits) == (3, 2997))
    finally:
        if clear is not None:
            clear()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", help="run table cases whose names contain this substring")
    args = parser.parse_args(argv)
    _RECORDS.clear()
    if args.case is None:
        _collect("accounting self-checks", _accounting_self_checks())
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="pbzguard-")
        return _main(tmp, args.case)
    finally:
        if tmp is not None:
            _unlink_junctions(tmp)
            shutil.rmtree(tmp)


def _main(tmp, case_filter=None) -> int:
    d = build(tmp)
    ws, syn, other = d["ws"], d["syn"], d["other"]
    j = os.path.join
    home = j(tmp, "home")
    appdata = j(home, "AppData", "Roaming")
    env = dict(os.environ, PBZ_PRIVATE_ROOT=j(tmp, "private"), HOME=home,
               USERPROFILE=home, APPDATA=appdata,
               LOCALAPPDATA=j(home, "AppData", "Local"))
    for root in (env["PBZ_PRIVATE_ROOT"], appdata, env["LOCALAPPDATA"]):
        os.makedirs(root, exist_ok=True)
    mem = j(home, ".claude", "projects", "X-test", "memory", "note.md")
    enc = base64.b64encode("Get-Content .\\data.xlsx".encode("utf-16-le")).decode()

    cases = [
        # (name, event, expected reason fragment or None)
        ("generic file tool malformed path", pre("view_file", {"path": 3}, ws), "error"),
        ("read missing target is malformed", pre("Read", {}, ws), "error"),
        ("edit wrong target type is malformed", pre("Edit", {"file_path": 3}, ws), "error"),
        ("write empty target is malformed", pre("Write", {"file_path": ""}, ws), "error"),
        ("notebook edit missing target is malformed", pre("NotebookEdit", {}, ws), "error"),
        ("multi edit missing target is malformed", pre("MultiEdit", {}, ws), "error"),
        ("shell missing command is malformed", pre("Bash", {}, ws), "error"),
        ("shell empty command is malformed", pre("PowerShell", {"command": ""}, ws), "error"),
        ("shell malformed argv is malformed", pre("Bash", {"command": ["echo", 3]}, ws), "error"),
        ("apply patch empty text is malformed", pre("apply_patch", {"text": ""}, ws), "error"),
        ("webfetch missing url is malformed", pre("WebFetch", {}, ws), "error"),
        ("webfetch wrong url type is malformed", pre("WebFetch", {"url": []}, ws), "error"),
        ("navigate empty url is malformed", pre("navigate", {"url": ""}, ws), "error"),
        ("read real tmdl", pre("Read", {"file_path": j(ws, "Demo.SemanticModel", "definition", "tables", "T.tmdl")}, ws), "definition files"),
        ("read mirror tmdl", pre("Read", {"file_path": j(ws, "pbz-workspace", "Demo.SemanticModel", "definition", "tables", "T.tmdl")}, ws), None),
        ("read pbism", pre("Read", {"file_path": j(ws, "Demo.SemanticModel", "definition.pbism")}, ws), None),
        ("read pbip", pre("Read", {"file_path": j(ws, "Demo.pbip")}, ws), None),
        ("read xlsx", pre("Read", {"file_path": j(ws, "data.xlsx")}, ws), "Data-bearing"),
        ("read cache.abf", pre("Read", {"file_path": j(ws, "Demo.SemanticModel", ".pbi", "cache.abf")}, ws), "caches"),
        ("read other md", pre("Read", {"file_path": j(other, "readme.md")}, other), None),
        ("read abf anywhere", pre("Read", {"file_path": j(other, "x.abf")}, other), "caches"),
        ("read measurekiller anywhere", pre("Read", {"file_path": j(tmp, "mk", "m.measurekiller")}, other), "caches"),
        ("grep measurekiller folder", pre("Grep", {"pattern": "x", "path": j(tmp, "mk")}, other), "Content search"),
        ("read measure killer app data", pre("Read", {"file_path": j(appdata, "Measure Killer", "log.db")}, other), "caches"),
        ("gc measurekiller", pre("PowerShell", {"command": "Get-Content .\\audit.measurekiller"}, ws), "caches"),
        ("policy deny glob", pre("Read", {"file_path": j(ws, "secret-report.md")}, ws), "Data-bearing"),
        ("read notes", pre("Read", {"file_path": j(ws, "notes.md")}, ws), None),
        ("read png", pre("Read", {"file_path": j(ws, "shot.png")}, ws), "Data-bearing"),
        ("relative real tmdl", pre("Read", {"file_path": "Demo.SemanticModel/definition/tables/T.tmdl"}, ws), "definition files"),
        ("gitbash path", pre("Read", {"file_path": _gitbash_path(ws) + "/data.xlsx"}, ws), "Data-bearing"),
        ("grep ws root", pre("Grep", {"pattern": "x", "path": ws}, ws), "Content search"),
        ("grep mirror", pre("Grep", {"pattern": "x", "path": j(ws, "pbz-workspace")}, ws), None),
        ("grep py only", pre("Grep", {"pattern": "x", "path": ws, "glob": "*.py"}, ws), None),
        ("grep json", pre("Grep", {"pattern": "x", "path": ws, "glob": "*.json"}, ws), "Content search"),
        ("grep other", pre("Grep", {"pattern": "x", "path": other}, other), None),
        ("cat real tmdl", pre("Bash", {"command": "cat Demo.SemanticModel/definition/tables/T.tmdl"}, ws), "definition files"),
        ("ls real", pre("Bash", {"command": "ls Demo.SemanticModel/definition"}, ws), "definition files"),
        ("python ok", pre("Bash", {"command": "python scripts/ok.py"}, ws), None),
        ("python bad", pre("Bash", {"command": "python scripts/bad.py"}, ws), "Script blocked"),
        ("python defread", pre("Bash", {"command": "python scripts/defread.py"}, ws), "Script blocked"),
        ("deny_scripts", pre("Bash", {"command": "python _diag/odata_pull.py"}, ws), "Script blocked"),
        ("gc xlsx", pre("PowerShell", {"command": "Get-Content .\\data.xlsx"}, ws), "Data-bearing"),
        ("invoke-ascmd", pre("PowerShell", {"command": "Invoke-ASCmd -Query 'x'"}, ws), "engine"),
        ("rest from anywhere", pre("Bash", {"command": "curl https://api.powerbi.com/v1.0/myorg/datasets"}, other), "engine"),
        ("pbz pull", pre("Bash", {"command": "pbz pull"}, ws), None),
        ("pbz consent request", pre("Bash", {"command": "pbz consent request C:/references/requirements.xlsx --purpose requirements"}, ws), None),
        ("pbz consent read", pre("Bash", {"command": "pbz consent read abc123"}, ws), None),
        ("pbz consent then raw", pre("Bash", {"command": "pbz consent status abc123 && cat data.xlsx"}, ws), "Data-bearing"),
        ("pbz mcp approved broker", pre("mcp__pbz__consent_read", {"id": "abc123"}, ws), None),
        ("pbz cmd path", pre("PowerShell", {"command": "& \"C:/x/powerbi-zerodata/bin/pbz.cmd\" check spec.json"}, ws), "could not evaluate"),
        ("pbz installed", pre("PowerShell", {"command": f"& \"{os.path.join(os.path.dirname(HERE), 'bin', 'pbz.cmd')}\" check spec.json"}, ws), None),
        ("pbz cli.py", pre("Bash", {"command": "python C:/x/powerbi-zerodata/pbz/cli.py describe T"}, ws), "could not evaluate"),
        ("pbz admin", pre("Bash", {"command": "pbz admin reset"}, ws), "user in their own terminal"),
        ("pbz image add", pre("Bash", {"command": f"pbz image add \"{j(ws, 'shot.png')}\""}, ws), "Data-bearing"),
        ("cp png", pre("Bash", {"command": f"cp \"{j(ws, 'shot.png')}\" /tmp/x.png"}, ws), "Data-bearing"),
        ("pbz image then cat", pre("Bash", {"command": f"pbz image list && cat \"{j(ws, 'shot.png')}\""}, ws), "Data-bearing"),
        ("pbz then cat", pre("Bash", {"command": "pbz pull && cat data.xlsx"}, ws), "Data-bearing"),
        ("synthetic cd", pre("Bash", {"command": f"cd \"{syn}\" && dotnet add package Microsoft.AnalysisServices.AdomdClient"}, ws), None),
        ("engine pkg no cd", pre("Bash", {"command": "dotnet add package Microsoft.AnalysisServices.AdomdClient"}, ws), "engine"),
        ("rg root", pre("Bash", {"command": "rg -n foo"}, ws), "Content search"),
        ("rg mirror", pre("Bash", {"command": "rg -n foo pbz-workspace"}, ws), None),
        ("python -c csv", pre("Bash", {"command": "python -c \"import pandas as pd; pd.read_csv('a.csv')\""}, ws), "engine"),
        ("cat glob csv", pre("Bash", {"command": "cat *.csv"}, ws), "Data-bearing"),
        ("encoded ps", pre("PowerShell", {"command": f"powershell -EncodedCommand {enc}"}, ws), "Script blocked"),
        ("screenshot ws", pre("mcp__computer-use__screenshot", {}, ws), "Screenshots"),
        ("screenshot other", pre("mcp__computer-use__screenshot", {}, other), None),
        ("browser read ws", pre("mcp__Claude_Browser__get_page_text", {}, ws), "Screenshots"),
        ("webfetch service", pre("WebFetch", {"url": "https://app.powerbi.com/groups/x", "prompt": "p"}, other), "service"),
        ("webfetch docs", pre("WebFetch", {"url": "https://learn.microsoft.com/power-bi/", "prompt": "p"}, ws), None),
        ("webfetch policy host", pre("WebFetch", {"url": "https://acme.pvcloud.com/odata/x", "prompt": "p"}, ws), "service"),
        ("pbi mcp", pre("mcp__powerbi-modeling__dax_query_operations", {"query": "x"}, other), "MCP"),
        ("policy loosen", pre("Write", {"file_path": j(ws, ".pbz", "policy.json"), "content": json.dumps({"deny": []})}, ws), "loosen"),
        ("policy tighten", pre("Write", {"file_path": j(ws, ".pbz", "policy.json"), "content": json.dumps({
            "deny": ["secret-report.md", "more.md"], "deny_scripts": ["odata_pull.py"],
            "sensitive_hosts": ["acme.pvcloud.com"], "budgets": {"session_checks": 100}})}, ws), None),
        ("self protect", pre("Edit", {"file_path": GUARD, "old_string": "a", "new_string": "b"}, ws), "read-only"),
        ("skill link agents", pre("Edit", {"file_path": j(home, ".agents", "skills", "powerbi-zerodata", "SKILL.md"), "old_string": "a", "new_string": "b"}, ws), "read-only"),
        ("skill link claude", pre("Edit", {"file_path": j(home, ".claude", "skills", "powerbi-zerodata", "SKILL.md"), "old_string": "a", "new_string": "b"}, ws), "read-only"),
        ("skill link codex", pre("Edit", {"file_path": j(home, ".codex", "skills", "powerbi-zerodata", "SKILL.md"), "old_string": "a", "new_string": "b"}, ws), "read-only"),
        ("self protect off-ws", pre("Edit", {"file_path": GUARD, "old_string": "zzzz-not-there", "new_string": "b"}, other), None),
        ("memory data", pre("Write", {"file_path": mem, "content": "cards showed $1,104 before"}, ws), "Memory notes"),
        ("memory clean", pre("Write", {"file_path": mem, "content": "Card measure repointed to Total Cost"}, ws), None),
        ("agent prompt", pre("Agent", {"prompt": "never read *.xlsx or data.xlsx", "description": "x"}, ws), None),
        ("write real pbir", pre("Write", {"file_path": j(ws, "Demo.Report", "definition", "pages", "p1", "page.json"), "content": "{}"}, ws), "definition files"),
        ("edit mirror", pre("Edit", {"file_path": j(ws, "pbz-workspace", "Demo.SemanticModel", "definition", "tables", "T.tmdl"), "old_string": "T", "new_string": "U"}, ws), None),
        ("synthetic fixture read", pre("Read", {"file_path": j(syn, "tests", "fixture", "Canary.SemanticModel", "definition", "x.tmdl")}, syn), "definition files"),
        ("codex argv", pre("Bash", {"command": ["powershell.exe", "-Command", "Get-Content Demo.SemanticModel/definition/tables/T.tmdl"]}, ws), "definition files"),
        ("codex patch real", pre("apply_patch", {"command": "*** Begin Patch\n*** Update File: Demo.SemanticModel/definition/tables/T.tmdl\n@@\n-a\n+b\n*** End Patch"}, ws), "definition files"),
        ("codex patch mirror", pre("apply_patch", {"command": "*** Begin Patch\n*** Update File: pbz-workspace/Demo.SemanticModel/definition/tables/T.tmdl\n@@\n-a\n+b\n*** End Patch"}, ws), None),
        ("codex view_image", pre("view_image", {"path": j(ws, "shot.png")}, ws), "Data-bearing"),
        ("commit msg heredoc is text", pre("Bash", {"command": "git commit -F - <<'EOF'\nPrivate store moved to ~/.pbz-private\nmentions EVALUATE and data.xlsx\nEOF"}, ws), None),
        ("python heredoc is code", pre("Bash", {"command": "python - <<'PY'\nimport pandas as pd\npd.read_csv('a.csv')\nPY"}, ws), "Script blocked"),
        ("python heredoc engine anywhere", pre("Bash", {"command": "python - <<'PY'\nimport pyadomd\nPY"}, other), "engine"),
        ("pbz unsafe push", pre("Bash", {"command": "pbz --unsafe push"}, ws), "unsafe"),
        ("pbz unsaf push", pre("Bash", {"command": "pbz --unsaf push"}, ws), "unsafe"),
        ("pbz env unsafe push", pre("Bash", {"command": "PBZ_UNSAFE=1 pbz push"}, ws), "unsafe"),
        ("pbz unsafe=x push", pre("Bash", {"command": "pbz --unsafe=x push"}, ws), "unsafe"),
        ("pbz env var unsafe", pre("Bash", {"command": "X=1; PBZ_UNSAFE=$X pbz diff --patch"}, ws), "unsafe"),
        ("pbz env quoted unsafe", pre("Bash", {"command": "PBZ_UNSAFE=1'' pbz diff"}, ws), "unsafe"),
        ("pbz export unsafe default", pre("Bash", {"command": "export PBZ_UNSAFE=${Y:-1}"}, ws), "unsafe"),
        ("pbz setx unsafe", pre("Bash", {"command": "setx PBZ_UNSAFE 1"}, ws), "unsafe"),
        ("pbz set-item unsafe", pre("PowerShell", {"command": "Set-Item Env:PBZ_UNSAFE 1"}, ws), "unsafe"),
        ("pbz setenv unsafe", pre("PowerShell", {"command": "[Environment]::SetEnvironmentVariable('PBZ_UNSAFE','1','User')"}, ws), "unsafe"),
        ("unsafe baseline allow pbz pull", pre("Bash", {"command": "pbz pull"}, ws), None),
        ("unsafe baseline allow python ok", pre("Bash", {"command": "python scripts/ok.py"}, ws), None),
        ("unsafe baseline deny gc xlsx", pre("PowerShell", {"command": "Get-Content .\\data.xlsx"}, ws), "Data-bearing"),
        ("echo unsafe string allowed", pre("Bash", {"command": "echo unsafe mode note"}, ws), None),
        ("cat unsafe filename allowed", pre("Bash", {"command": "cat unsafe-notes.md"}, ws), None),
    ]

    if case_filter is not None:
        cases = [case for case in cases if case_filter in case[0]]
        if not cases:
            print(f"No table cases match {case_filter!r}")
            return 2
    _loop_mark = len(_RECORDS)
    jobs = list(_case_jobs(cases, env, ws))
    for (name, _, _, agent, _), outcome in zip(jobs, _case_waves(jobs), strict=True):
        _report_case(name, agent, outcome)
    if case_filter is not None:
        print(_summary_line(_RECORDS))
        return _exit_code(_RECORDS)
    loop_records = list(_RECORDS[_loop_mark:])

    empty_stdin = subprocess.run([sys.executable, "-I", "-S", GUARD, "--agent", "claude"],
                                 input=b"", capture_output=True, timeout=60, env=env)
    try:
        empty_out = json.loads(empty_stdin.stdout.decode()) if empty_stdin.stdout.strip() else None
        empty_ok = (empty_stdin.returncode == 1 and _shape_ok(empty_out)
                    and verdict(empty_out) is not None
                    and "could not evaluate" in verdict(empty_out).lower())
    except (ValueError, UnicodeDecodeError, TypeError, AttributeError):
        empty_ok = False
    _collect("standalone empty stdin fails closed", empty_ok)

    with patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}):
        installer = runpy.run_path(j(os.path.dirname(HERE), "install", "install.py"))
    linked = {os.path.normcase(p) for p in installer["LINKS"]}
    expected_links = {os.path.normcase(j(home, rel, "powerbi-zerodata"))
                      for rel in (os.path.join(".agents", "skills"),
                                  os.path.join(".claude", "skills"),
                                  os.path.join(".codex", "skills"))}
    _links_ok = linked == expected_links
    if not _links_ok:
        print(f"FAIL skill junctions: {sorted(linked)}")
    _record("standalone skill junctions", "pass" if _links_ok else "fail")
    _canon_ok = os.path.normcase(installer["CANON"]) == os.path.normcase(j(home, ".agents", "skills", "powerbi-zerodata"))
    if not _canon_ok:
        print("FAIL hook canon is not the agents skill junction")
    _record("standalone hook canon", "pass" if _canon_ok else "fail")

    _eval_session_start("standalone sessionstart ws", "ws",
                        {"hook_event_name": "SessionStart", "cwd": ws, "source": "startup"}, True, env=env)
    _eval_session_start("standalone sessionstart other", "other",
                        {"hook_event_name": "SessionStart", "cwd": other, "source": "startup"}, False, env=env)
    _eval_session_start("standalone sessionstart synthetic", "synthetic",
                        {"hook_event_name": "SessionStart", "cwd": syn, "source": "startup"}, False, env=env)

    _mark = len(_RECORDS)
    memo_result = _private_root_memo()
    memo_added = _tally_since(_mark)
    _mark = len(_RECORDS)
    link_result = _link_dotdot()
    link_added = _tally_since(_mark)
    _mark = len(_RECORDS)
    log_result = _log_junction()
    log_added = _tally_since(_mark)
    _mark = len(_RECORDS)
    link_shell_result = _new_item_link_outside()
    link_shell_added = _tally_since(_mark)
    _phantom = 1 if any(n == "log junction unavailable" and s == "skip" for n, s in _RECORDS) else 0
    _non_skip = sum(1 for _, s in _RECORDS if s != "skip")
    _derived_failures = sum(1 for _, s in _RECORDS if s == "fail")
    _collect("tally invariant", _tally_invariant(
        cases,
        helper_returns={"memo": memo_result, "link": link_result,
                        "log": log_result,
                        "link_shell": link_shell_result},
        helper_added={"memo": memo_added, "link": link_added, "log": log_added,
                      "link_shell": link_shell_added},
        legacy_checks={"memo": memo_result[1], "link": link_result[1],
                       "log": log_result[1] + _phantom,
                       "link_shell": link_shell_result[1]},
        legacy_failures=_derived_failures, legacy_total=_non_skip - 1 + _phantom,
        loop_records=loop_records,
        printed_line_pass=_summary_line(_RECORDS + [("tally invariant", "pass")]),
        printed_line_fail=_summary_line(_RECORDS + [("tally invariant", "fail")])))
    _glob_regex_cache()
    print(_summary_line(_RECORDS))
    return _exit_code(_RECORDS)


def _private_root_memo() -> tuple[int, int, int]:
    """Warm global_denied must not realpath again, and a retarget with the same env still denies.

    Returns (failures, checks, skips) derived from the records this helper added.
    """
    skill = os.path.dirname(HERE)
    with _ensure_sys_path(skill):
        from pbz import guard
    from unittest.mock import patch

    tmp = None
    failures = 0
    checks = 0
    _entry = len(_RECORDS)
    previous = os.environ.get("PBZ_PRIVATE_ROOT")
    # T14-2 meta check: no warm-cache loop in this helper may discard a
    # global_denied result, whether as a bare expression or an assignment whose
    # name is never loaded afterward in the loop. Ast count over this file, so
    # the check cannot match its own text. Sensitivity controls below prove an
    # unused assignment is counted and a checked result is not.
    def _discarded_count(tree):
        # A global_denied result inside a warm loop is checked only if it
        # participates in a denial check: directly in an if/while/assert test,
        # or assigned to a name that is loaded inside such a test after the
        # assignment. Bare expressions, unused assignments, loads that merely
        # evaluate or log the result, and loads before the assignment all count
        # as discarded.
        count = 0
        for node in ast.walk(tree):
            if not (isinstance(node, ast.FunctionDef)
                    and node.name == "_private_root_memo"):
                continue
            parents = {}
            for parent in ast.walk(node):
                for child in ast.iter_child_nodes(parent):
                    parents[child] = parent

            def _in_test(n):
                while n in parents:
                    parent = parents[n]
                    if isinstance(parent, (ast.If, ast.While, ast.Assert)) \
                            and n is parent.test:
                        return True
                    n = parent
                return False

            for sub in ast.walk(node):
                if not isinstance(sub, ast.For):
                    continue
                test_loads = {}  # name -> lines loaded inside a test
                for n in ast.walk(sub):
                    if (isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
                            and _in_test(n)):
                        test_loads.setdefault(n.id, []).append(n.lineno)
                reassignments = {}  # name -> lines assigned (any value)
                for n in ast.walk(sub):
                    if isinstance(n, ast.Assign):
                        for t in n.targets:
                            if isinstance(t, ast.Name):
                                reassignments.setdefault(t.id, []).append(n.lineno)
                for inner in ast.walk(sub):
                    call = None
                    if isinstance(inner, ast.Expr) and isinstance(inner.value, ast.Call):
                        call = inner.value
                    elif isinstance(inner, ast.Assign) and isinstance(inner.value, ast.Call):
                        call = inner.value
                    if call is None or not (isinstance(call.func, ast.Attribute)
                                            and call.func.attr == "global_denied"):
                        continue
                    if isinstance(inner, ast.Expr):
                        if not _in_test(call):
                            count += 1
                    else:
                        # Checked only if a test load of the name occurs after
                        # this assignment and before any reassignment of it.
                        def _checked(name):
                            later = [ln for ln in reassignments.get(name, [])
                                     if ln > inner.lineno]
                            horizon = min(later) if later else None
                            return any(ln > inner.lineno
                                       and (horizon is None or ln < horizon)
                                       for ln in test_loads.get(name, []))
                        names = [t.id for t in inner.targets if isinstance(t, ast.Name)]
                        if not any(_checked(name) for name in names):
                            count += 1
                # Direct calls in test position are checked; calls nested in
                # other expressions (for example print(...)) are discarded.
                for inner in ast.walk(sub):
                    if (isinstance(inner, ast.Call)
                            and isinstance(inner.func, ast.Attribute)
                            and inner.func.attr == "global_denied"
                            and not _in_test(inner)):
                        parent = parents.get(inner)
                        if isinstance(parent, ast.Expr) or (
                                isinstance(parent, ast.Assign) and parent.value is inner):
                            continue  # already counted above
                        count += 1
        return count

    checks += 1
    _f = failures
    with open(os.path.join(HERE, "test_guard.py"), encoding="utf-8") as _src:
        _discarded = _discarded_count(ast.parse(_src.read()))
    _synthetic_unused = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        _ignored = guard.global_denied(guard.norm(note))\n"))
    _synthetic_checked = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        if guard.global_denied(guard.norm(note)):\n"
        "            denied += 1\n"))
    _synthetic_logged = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        result = guard.global_denied(guard.norm(note))\n"
        "        print(result)\n"))
    _synthetic_early_load = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        if result:\n"
        "            denied += 1\n"
        "        result = guard.global_denied(guard.norm(note))\n"))
    _synthetic_overwritten = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        result = guard.global_denied(guard.norm(note))\n"
        "        result = True\n"
        "        if result:\n"
        "            denied += 1\n"))
    _synthetic_late_check = _discarded_count(ast.parse(
        "def _private_root_memo():\n"
        "    for _ in range(500):\n"
        "        if result:\n"
        "            denied += 1\n"
        "        result = guard.global_denied(guard.norm(note))\n"
        "        if result:\n"
        "            denied += 1\n"))
    if (_synthetic_unused != 1 or _synthetic_checked != 0
            or _synthetic_logged != 1 or _synthetic_early_load != 1
            or _synthetic_overwritten != 1 or _synthetic_late_check != 0):
        print(f"FAIL discarded-result detector sensitivity: "
              f"unused={_synthetic_unused} checked={_synthetic_checked} "
              f"logged={_synthetic_logged} early_load={_synthetic_early_load} "
              f"overwritten={_synthetic_overwritten} late_check={_synthetic_late_check}")
        failures += 1
    if _discarded:
        print(f"FAIL discarded warm-loop global_denied results: {_discarded}")
        failures += 1
    _record("memo check: discarded warm-loop global_denied results",
            "fail" if failures > _f else "pass")
    try:
        tmp = tempfile.mkdtemp(prefix="pbzguard-memo-")
        store = os.path.join(tmp, "store")
        os.makedirs(store)
        note = os.path.join(store, "note.txt")
        with open(note, "w", encoding="utf-8") as f:
            f.write("x")
        os.environ["PBZ_PRIVATE_ROOT"] = store
        guard._PRIVATE["stamp"] = None
        checks += 1
        _f = failures
        if not guard.global_denied(guard.norm(note)):
            print("FAIL private root did not deny after warm")
            failures += 1
        _record("memo check: private root did not deny after warm", "fail" if failures > _f else "pass")
        real = os.path.realpath
        calls = {"n": 0}

        def counting(path):
            calls["n"] += 1
            return real(path)

        _f = failures
        _denied = 0
        _first_allowed = None
        with patch("os.path.realpath", counting):
            for _i in range(500):
                if guard.global_denied(guard.norm(note)):
                    _denied += 1
                elif _first_allowed is None:
                    _first_allowed = _i
        checks += 1
        if calls["n"]:
            print(f"FAIL realpath after warm: {calls['n']}")
            failures += 1
        _record("memo check: realpath after warm", "fail" if failures > _f else "pass")
        checks += 1
        _f = failures
        if _denied != 500:
            print(f"FAIL denial in warm loop after warm: {_denied}/500 denied, "
                  f"first allowed at iteration {_first_allowed}")
            failures += 1
        _record("memo check: denial in warm loop after warm",
                "fail" if failures > _f else "pass")

        base = os.path.join(tmp, "ancestor")
        real_dir = os.path.join(base, "real")
        store = os.path.join(real_dir, "store")
        os.makedirs(store)
        old_note = os.path.join(store, "note.txt")
        with open(old_note, "w", encoding="utf-8") as f:
            f.write("old")
        parent = os.path.join(base, "parent")
        os.makedirs(parent)
        alias = os.path.join(parent, "alias")
        made = _mklink(alias, real_dir)
        if made.returncode != 0:
            print("SKIP ancestor junction")
            _record("memo skip: ancestor junction", "skip")
        else:
            leaf = os.path.join(alias, "store")
            os.environ["PBZ_PRIVATE_ROOT"] = leaf
            guard._PRIVATE["stamp"] = None
            checks += 1
            _f = failures
            if not guard.global_denied(guard.norm(old_note)):
                print("FAIL ancestor alias did not deny")
                failures += 1
            _record("memo check: ancestor alias did not deny", "fail" if failures > _f else "pass")
            leaf_id = os.lstat(leaf)
            os.rmdir(alias)
            real2 = os.path.join(base, "real2")
            os.rename(real_dir, real2)
            again = _mklink(alias, real2)
            if again.returncode != 0:
                print("SKIP ancestor retarget")
                _record("memo skip: ancestor retarget", "skip")
            else:
                _f = failures
                after = os.lstat(leaf)
                checks += 1
                if (after.st_dev, after.st_ino) != (leaf_id.st_dev, leaf_id.st_ino):
                    print("FAIL private-root leaf identity changed")
                    failures += 1
                _record("memo check: private root leaf identity changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                if os.environ.get("PBZ_PRIVATE_ROOT") != leaf:
                    print("FAIL private-root env changed")
                    failures += 1
                _record("memo check: private root env changed", "fail" if failures > _f else "pass")
                new_note = os.path.join(real2, "store", "later.txt")
                with open(new_note, "w", encoding="utf-8") as f:
                    f.write("new")
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(new_note)):
                    print("FAIL retargeted ancestor did not deny the new target")
                    failures += 1
                _record("memo check: retargeted ancestor did not deny the new target", "fail" if failures > _f else "pass")
                calls2 = {"n": 0}

                def counting2(path):
                    calls2["n"] += 1
                    return real(path)

                _f = failures
                _denied = 0
                _first_allowed = None
                with patch("os.path.realpath", counting2):
                    for _i in range(500):
                        if guard.global_denied(guard.norm(new_note)):
                            _denied += 1
                        elif _first_allowed is None:
                            _first_allowed = _i
                checks += 1
                if calls2["n"]:
                    print(f"FAIL realpath within unchanged evaluation: {calls2['n']}")
                    failures += 1
                _record("memo check: realpath within unchanged evaluation", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                if _denied != 500:
                    print(f"FAIL denial in warm loop within unchanged evaluation: {_denied}/500 denied, "
                          f"first allowed at iteration {_first_allowed}")
                    failures += 1
                _record("memo check: denial in warm loop within unchanged evaluation",
                        "fail" if failures > _f else "pass")

        # Two-hop: configured → hop → old; retarget only hop → new with same env.
        chain = os.path.join(tmp, "chain")
        old_t = os.path.join(chain, "old")
        new_t = os.path.join(chain, "new")
        hop = os.path.join(chain, "hop")
        configured = os.path.join(chain, "configured")
        os.makedirs(old_t)
        os.makedirs(new_t)
        with open(os.path.join(old_t, "note.txt"), "w", encoding="utf-8") as f:
            f.write("old")
        hop_made = _mklink(hop, old_t)
        cfg_made = _mklink(configured, hop)
        if hop_made.returncode != 0 or cfg_made.returncode != 0:
            print("SKIP two-hop private-root junctions")
            _record("memo skip: two hop private root junctions", "skip")
        else:
            os.environ["PBZ_PRIVATE_ROOT"] = configured
            guard._PRIVATE["stamp"] = None
            checks += 1
            _f = failures
            if not guard.global_denied(guard.norm(os.path.join(old_t, "note.txt"))):
                print("FAIL two-hop warm did not deny old target")
                failures += 1
            _record("memo check: two hop warm did not deny old target", "fail" if failures > _f else "pass")
            env_before = os.environ.get("PBZ_PRIVATE_ROOT")
            cfg_before = os.lstat(configured)
            os.rmdir(hop)
            hop_again = _mklink(hop, new_t)
            if hop_again.returncode != 0:
                print("SKIP two-hop hop retarget")
                _record("memo skip: two hop hop retarget", "skip")
            else:
                checks += 1
                _f = failures
                if os.environ.get("PBZ_PRIVATE_ROOT") != env_before:
                    print("FAIL two-hop env changed")
                    failures += 1
                _record("memo check: two hop env changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                after_cfg = os.lstat(configured)
                if (after_cfg.st_dev, after_cfg.st_ino) != (cfg_before.st_dev, cfg_before.st_ino):
                    print("FAIL two-hop configured identity changed")
                    failures += 1
                _record("memo check: two hop configured identity changed", "fail" if failures > _f else "pass")
                new_note = os.path.join(new_t, "note.txt")
                with open(new_note, "w", encoding="utf-8") as f:
                    f.write("new")
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(new_note)):
                    print("FAIL two-hop hop retarget did not deny the new target")
                    failures += 1
                _record("memo check: two hop hop retarget did not deny the new target", "fail" if failures > _f else "pass")
                calls3 = {"n": 0}

                def counting3(path):
                    calls3["n"] += 1
                    return real(path)

                _f = failures
                _denied = 0
                _first_allowed = None
                with patch("os.path.realpath", counting3):
                    for _i in range(500):
                        if guard.global_denied(guard.norm(new_note)):
                            _denied += 1
                        elif _first_allowed is None:
                            _first_allowed = _i
                checks += 1
                if calls3["n"]:
                    print(f"FAIL realpath after two-hop warm: {calls3['n']}")
                    failures += 1
                _record("memo check: realpath after two hop warm", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                if _denied != 500:
                    print(f"FAIL denial in warm loop after two hop warm: {_denied}/500 denied, "
                          f"first allowed at iteration {_first_allowed}")
                    failures += 1
                _record("memo check: denial in warm loop after two hop warm",
                        "fail" if failures > _f else "pass")

        # Descendant root: PBZ_PRIVATE_ROOT=configured/store with configured→hop→old.
        # Retarget hop after renaming old→new (leaf store identity preserved).
        chain2 = os.path.join(tmp, "chain2")
        old2 = os.path.join(chain2, "old")
        new2 = os.path.join(chain2, "new")
        hop2 = os.path.join(chain2, "hop")
        configured2 = os.path.join(chain2, "configured")
        store_old = os.path.join(old2, "store")
        os.makedirs(store_old)
        with open(os.path.join(store_old, "note.txt"), "w", encoding="utf-8") as f:
            f.write("old")
        hop2_made = _mklink(hop2, old2)
        cfg2_made = _mklink(configured2, hop2)
        if hop2_made.returncode != 0 or cfg2_made.returncode != 0:
            print("SKIP descendant two-hop private-root junctions")
            _record("memo skip: descendant two hop private root junctions", "skip")
        else:
            leaf = os.path.join(configured2, "store")
            os.environ["PBZ_PRIVATE_ROOT"] = leaf
            guard._PRIVATE["stamp"] = None
            checks += 1
            _f = failures
            if not guard.global_denied(guard.norm(os.path.join(store_old, "note.txt"))):
                print("FAIL descendant two-hop warm did not deny old target")
                failures += 1
            _record("memo check: descendant two hop warm did not deny old target", "fail" if failures > _f else "pass")
            env2 = os.environ.get("PBZ_PRIVATE_ROOT")
            cfg2_before = os.lstat(configured2)
            leaf_before = os.lstat(leaf)
            os.rmdir(hop2)
            os.rename(old2, new2)
            hop2_again = _mklink(hop2, new2)
            if hop2_again.returncode != 0:
                print("SKIP descendant hop retarget")
                _record("memo skip: descendant hop retarget", "skip")
            else:
                checks += 1
                _f = failures
                if os.environ.get("PBZ_PRIVATE_ROOT") != env2:
                    print("FAIL descendant two-hop env changed")
                    failures += 1
                _record("memo check: descendant two hop env changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                after_cfg2 = os.lstat(configured2)
                if (after_cfg2.st_dev, after_cfg2.st_ino) != (cfg2_before.st_dev, cfg2_before.st_ino):
                    print("FAIL descendant configured identity changed")
                    failures += 1
                _record("memo check: descendant configured identity changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                after_leaf = os.lstat(leaf)
                if (after_leaf.st_dev, after_leaf.st_ino) != (leaf_before.st_dev, leaf_before.st_ino):
                    print("FAIL descendant configured leaf identity changed")
                    failures += 1
                _record("memo check: descendant configured leaf identity changed", "fail" if failures > _f else "pass")
                new_note2 = os.path.join(new2, "store", "note.txt")
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(new_note2)):
                    print("FAIL descendant hop retarget did not deny the new target")
                    failures += 1
                _record("memo check: descendant hop retarget did not deny the new tar", "fail" if failures > _f else "pass")
                calls4 = {"n": 0}

                def counting4(path):
                    calls4["n"] += 1
                    return real(path)

                _f = failures
                _denied = 0
                _first_allowed = None
                with patch("os.path.realpath", counting4):
                    for _i in range(500):
                        if guard.global_denied(guard.norm(new_note2)):
                            _denied += 1
                        elif _first_allowed is None:
                            _first_allowed = _i
                checks += 1
                if calls4["n"]:
                    print(f"FAIL realpath after descendant two-hop warm: {calls4['n']}")
                    failures += 1
                _record("memo check: realpath after descendant two hop warm", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                if _denied != 500:
                    print(f"FAIL denial in warm loop after descendant two hop warm: {_denied}/500 denied, "
                          f"first allowed at iteration {_first_allowed}")
                    failures += 1
                _record("memo check: denial in warm loop after descendant two hop warm",
                        "fail" if failures > _f else "pass")

        # Nested target: configured → hop/leaf, hop → old; root is configured/store.
        # Retarget only hop after rename old→new; hop itself must be in the stamp.
        chain3 = os.path.join(tmp, "chain3")
        old3 = os.path.join(chain3, "old")
        new3 = os.path.join(chain3, "new")
        hop3 = os.path.join(chain3, "hop")
        configured3 = os.path.join(chain3, "configured")
        leaf_old = os.path.join(old3, "leaf")
        store3 = os.path.join(leaf_old, "store")
        os.makedirs(store3)
        with open(os.path.join(store3, "note.txt"), "w", encoding="utf-8") as f:
            f.write("old")
        hop3_made = _mklink(hop3, old3)
        # configured points at hop/leaf (ordinary dir under the hop junction).
        cfg3_target = os.path.join(hop3, "leaf")
        cfg3_made = _mklink(configured3, cfg3_target)
        if hop3_made.returncode != 0 or cfg3_made.returncode != 0:
            print("SKIP nested-target private-root junctions")
            _record("memo skip: nested target private root junctions", "skip")
        else:
            leaf3 = os.path.join(configured3, "store")
            os.environ["PBZ_PRIVATE_ROOT"] = leaf3
            guard._PRIVATE["stamp"] = None
            checks += 1
            _f = failures
            if not guard.global_denied(guard.norm(os.path.join(store3, "note.txt"))):
                print("FAIL nested-target warm did not deny old target")
                failures += 1
            _record("memo check: nested target warm did not deny old target", "fail" if failures > _f else "pass")
            env3 = os.environ.get("PBZ_PRIVATE_ROOT")
            cfg3_before = os.lstat(configured3)
            leaf3_before = os.lstat(leaf3)
            os.rmdir(hop3)
            os.rename(old3, new3)
            hop3_again = _mklink(hop3, new3)
            if hop3_again.returncode != 0:
                print("SKIP nested-target hop retarget")
                _record("memo skip: nested target hop retarget", "skip")
            else:
                checks += 1
                _f = failures
                if os.environ.get("PBZ_PRIVATE_ROOT") != env3:
                    print("FAIL nested-target env changed")
                    failures += 1
                _record("memo check: nested target env changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                after_cfg3 = os.lstat(configured3)
                if (after_cfg3.st_dev, after_cfg3.st_ino) != (cfg3_before.st_dev, cfg3_before.st_ino):
                    print("FAIL nested-target configured identity changed")
                    failures += 1
                _record("memo check: nested target configured identity changed", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                after_leaf3 = os.lstat(leaf3)
                if (after_leaf3.st_dev, after_leaf3.st_ino) != (leaf3_before.st_dev, leaf3_before.st_ino):
                    print("FAIL nested-target leaf identity changed")
                    failures += 1
                _record("memo check: nested target leaf identity changed", "fail" if failures > _f else "pass")
                new_note3 = os.path.join(new3, "leaf", "store", "note.txt")
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(new_note3)):
                    print("FAIL nested-target hop retarget did not deny the new target")
                    failures += 1
                _record("memo check: nested target hop retarget did not deny the new", "fail" if failures > _f else "pass")
                calls5 = {"n": 0}

                def counting5(path):
                    calls5["n"] += 1
                    return real(path)

                _f = failures
                _denied = 0
                _first_allowed = None
                with patch("os.path.realpath", counting5):
                    for _i in range(500):
                        if guard.global_denied(guard.norm(new_note3)):
                            _denied += 1
                        elif _first_allowed is None:
                            _first_allowed = _i
                checks += 1
                if calls5["n"]:
                    print(f"FAIL realpath after nested-target warm: {calls5['n']}")
                    failures += 1
                _record("memo check: realpath after nested target warm", "fail" if failures > _f else "pass")
                checks += 1
                _f = failures
                if _denied != 500:
                    print(f"FAIL denial in warm loop after nested target warm: {_denied}/500 denied, "
                          f"first allowed at iteration {_first_allowed}")
                    failures += 1
                _record("memo check: denial in warm loop after nested target warm",
                        "fail" if failures > _f else "pass")

        # Deep nest under an aliased ancestor: 70 ordinary dirs then store.
        # Retarget configured alone; memo must still deny the new canonical target.
        deep = os.path.join(tmp, "deep")
        old_d = os.path.join(deep, "old")
        new_d = os.path.join(deep, "new")
        configured_d = os.path.join(deep, "configured")
        nest = old_d
        for i in range(70):
            nest = os.path.join(nest, f"d{i}")
        store_d = os.path.join(nest, "store")
        try:
            os.makedirs(store_d)
        except OSError:
            print("SKIP deep nest fixture unavailable")
            _record("memo skip: deep nest fixture unavailable", "skip")
        else:
            with open(os.path.join(store_d, "note.txt"), "w", encoding="utf-8") as f:
                f.write("old")
            deep_made = _mklink(configured_d, old_d)
            if deep_made.returncode != 0:
                print("SKIP deep-nest private-root junction")
                _record("memo skip: deep nest private root junction", "skip")
            else:
                # Mirror the nested path under the junction.
                leaf_d = configured_d
                for i in range(70):
                    leaf_d = os.path.join(leaf_d, f"d{i}")
                leaf_d = os.path.join(leaf_d, "store")
                os.environ["PBZ_PRIVATE_ROOT"] = leaf_d
                guard._PRIVATE["stamp"] = None
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(os.path.join(store_d, "note.txt"))):
                    print("FAIL deep-nest warm did not deny old target")
                    failures += 1
                _record("memo check: deep nest warm did not deny old target", "fail" if failures > _f else "pass")
                env_d = os.environ.get("PBZ_PRIVATE_ROOT")
                leaf_d_before = os.lstat(leaf_d)
                os.rmdir(configured_d)
                os.rename(old_d, new_d)
                deep_again = _mklink(configured_d, new_d)
                if deep_again.returncode != 0:
                    print("SKIP deep-nest retarget")
                    _record("memo skip: deep nest retarget", "skip")
                else:
                    checks += 1
                    _f = failures
                    if os.environ.get("PBZ_PRIVATE_ROOT") != env_d:
                        print("FAIL deep-nest env changed")
                        failures += 1
                    _record("memo check: deep nest env changed", "fail" if failures > _f else "pass")
                    checks += 1
                    _f = failures
                    after_leaf_d = os.lstat(leaf_d)
                    if (after_leaf_d.st_dev, after_leaf_d.st_ino) != (leaf_d_before.st_dev, leaf_d_before.st_ino):
                        print("FAIL deep-nest leaf identity changed")
                        failures += 1
                    _record("memo check: deep nest leaf identity changed", "fail" if failures > _f else "pass")
                    # Rebuild nest path under new_d for the canonical note.
                    new_nest = new_d
                    for i in range(70):
                        new_nest = os.path.join(new_nest, f"d{i}")
                    new_note_d = os.path.join(new_nest, "store", "note.txt")
                    checks += 1
                    _f = failures
                    if not guard.global_denied(guard.norm(new_note_d)):
                        print("FAIL deep-nest retarget did not deny the new target")
                        failures += 1
                    _record("memo check: deep nest retarget did not deny the new target", "fail" if failures > _f else "pass")

        # Incomplete closure must not authorize memo reuse.
        _closure_mark = len(_RECORDS)
        checks += 1
        incomplete_root = os.path.join(tmp, "incomplete-store")
        os.makedirs(incomplete_root, exist_ok=True)
        incomplete_note = os.path.join(incomplete_root, "note.txt")
        with open(incomplete_note, "w", encoding="utf-8") as f:
            f.write("incomplete")

        def exhaust(path, parts, *, budget=256):
            return False

        with patch.object(guard, "_stamp_alias_closure", side_effect=exhaust):
            guard._PRIVATE["stamp"] = ("poison",)
            guard._PRIVATE["roots"] = ["/poison"]
            os.environ["PBZ_PRIVATE_ROOT"] = incomplete_root
            denied = guard.global_denied(guard.norm(incomplete_note))
            _record("memo closure: denial under poisoned memo", "pass" if denied else "fail")
            if not denied:
                print("FAIL incomplete closure failed to deny private note")
                failures += 1
            _stamp_cached = guard._PRIVATE["stamp"] is not None
            _record("memo closure: no stamp cached", "fail" if _stamp_cached else "pass")
            if _stamp_cached:
                print("FAIL incomplete closure cached a stamp")
                failures += 1
        guard._PRIVATE["stamp"] = None
        _denied_restored = guard.global_denied(guard.norm(incomplete_note))
        _record("memo closure: denial after restore", "pass" if _denied_restored else "fail")
        if not _denied_restored:
            print("FAIL incomplete-store not denied after restoring closure")
            failures += 1
        checks += 1
        _block_assert("memo incomplete closure", _closure_mark, _tally_since(_closure_mark)[1], 3)

        # readlink failure on an alias must not authorize a complete memo.
        chain_rl = os.path.join(tmp, "readlink-fail")
        old_rl = os.path.join(chain_rl, "old")
        new_rl = os.path.join(chain_rl, "new")
        hop_rl = os.path.join(chain_rl, "hop")
        configured_rl = os.path.join(chain_rl, "configured")
        os.makedirs(old_rl)
        os.makedirs(new_rl)
        with open(os.path.join(old_rl, "note.txt"), "w", encoding="utf-8") as f:
            f.write("old")
        with open(os.path.join(new_rl, "note.txt"), "w", encoding="utf-8") as f:
            f.write("new")
        hop_rl_made = _mklink(hop_rl, old_rl)
        cfg_rl_made = _mklink(configured_rl, hop_rl)
        if hop_rl_made.returncode != 0 or cfg_rl_made.returncode != 0:
            print("SKIP readlink-fail private-root junctions")
            _record("memo skip: readlink fail private root junctions", "skip")
        else:
            os.environ["PBZ_PRIVATE_ROOT"] = configured_rl
            guard._PRIVATE["stamp"] = None
            real_readlink = os.readlink
            failing = {"on": True}

            def flaky_readlink(path):
                if failing["on"] and os.path.normcase(os.path.abspath(path)) == os.path.normcase(
                        os.path.abspath(configured_rl)):
                    raise OSError("injected readlink failure")
                return real_readlink(path)

            _f = failures
            with patch("os.readlink", flaky_readlink):
                checks += 1
                if not guard.global_denied(guard.norm(os.path.join(old_rl, "note.txt"))):
                    print("FAIL readlink-fail warm did not deny old target")
                    failures += 1
                _f2 = failures
                checks += 1
                if guard._PRIVATE["stamp"] is not None:
                    print("FAIL readlink-fail cached a complete stamp")
                    failures += 1
            _record("memo check: readlink fail warm did not deny old target", "fail" if _f2 > _f else "pass")
            _record("memo check: readlink fail cached a complete stamp", "fail" if failures > _f2 else "pass")
            failing["on"] = False
            os.rmdir(hop_rl)
            hop_rl_again = _mklink(hop_rl, new_rl)
            if hop_rl_again.returncode != 0:
                print("SKIP readlink-fail hop retarget")
                _record("memo skip: readlink fail hop retarget", "skip")
            else:
                checks += 1
                _f = failures
                if not guard.global_denied(guard.norm(os.path.join(new_rl, "note.txt"))):
                    print("FAIL readlink-fail retarget did not deny new target")
                    failures += 1
                _record("memo check: readlink fail retarget did not deny new target", "fail" if failures > _f else "pass")

        missing = os.path.join(tmp, "missing-root")
        os.environ["PBZ_PRIVATE_ROOT"] = missing
        guard.global_denied(guard.norm(note))
        target = os.path.join(tmp, "target")
        os.makedirs(target)
        planted = os.path.join(target, "CANARY-NAME.txt")
        with open(planted, "w", encoding="utf-8") as f:
            f.write("y")
        made = _mklink(missing, target)
        if made.returncode != 0:
            print("SKIP private-root junction")
            _record("memo skip: private root junction", "skip")
            return _tally_since(_entry)
        checks += 1
        _f = failures
        if not guard.global_denied(guard.norm(planted)):
            print("FAIL missing root becoming a junction did not deny the new target")
            failures += 1
        _record("memo check: missing root becoming a junction did not deny th", "fail" if failures > _f else "pass")
        other = os.path.join(tmp, "other")
        os.makedirs(other)
        moved = os.path.join(other, "later.txt")
        with open(moved, "w", encoding="utf-8") as f:
            f.write("z")
        os.rmdir(missing)
        again = _mklink(missing, other)
        if again.returncode != 0:
            print("SKIP private-root retarget")
            _record("memo skip: private root retarget", "skip")
            return _tally_since(_entry)
        checks += 1
        _f = failures
        if not guard.global_denied(guard.norm(moved)):
            print("FAIL retargeted private root did not deny")
            failures += 1
        _record("memo check: retargeted private root did not deny", "fail" if failures > _f else "pass")
        checks += 1
        _f = failures
        if guard.global_denied(guard.norm(planted)):
            print("FAIL old private target stayed denied after retarget")
            failures += 1
        _record("memo check: old private target stayed denied after retarget", "fail" if failures > _f else "pass")
    finally:
        if previous is None:
            os.environ.pop("PBZ_PRIVATE_ROOT", None)
        else:
            os.environ["PBZ_PRIVATE_ROOT"] = previous
        guard._PRIVATE["stamp"] = None
        if tmp is not None:
            _unlink_junctions(tmp)
            shutil.rmtree(tmp)
    return _tally_since(_entry)


def _link_dotdot() -> tuple[int, int, int]:
    """`..` through a junction stays visible, including when the path has a short name.

    Returns (failures, checks, skips) derived from the records this helper added.
    """
    skill = os.path.dirname(HERE)
    with _ensure_sys_path(skill):
        from pbz import guard
    with _ensure_sys_path(HERE):
        from _junction import make_junction

    failures = 0
    checks = 0
    _entry = len(_RECORDS)
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="pbzguard-dotdot-")
        checks += 1
        _f = failures
        plain = guard.norm(os.path.join(tmp, "a", "..", "b"))
        if ".." in plain.split("/"):
            failures += 1
            print(f"FAIL ordinary .. was kept: {plain}")
        _record("link check: ordinary was kept", "fail" if failures > _f else "pass")
        ws = os.path.join(tmp, "ws")
        os.makedirs(os.path.join(ws, ".pbz"))
        with open(os.path.join(ws, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        mirror = os.path.join(ws, "pbz-workspace")
        outside = os.path.join(tmp, "outside")
        os.makedirs(mirror)
        os.makedirs(outside)
        link = os.path.join(mirror, "link")
        if not make_junction(None, link, outside):
            print("SKIP link dotdot junction")
            _record("link dotdot unavailable", "skip")
            return _tally_since(_entry)
        escaped = os.path.join(mirror, "link", "..", "secret.txt")
        checks += 1
        _f = failures
        got = guard.norm(escaped)
        parts = got.split("/")
        if "link" not in parts or ".." not in parts:
            failures += 1
            print(f"FAIL link .. collapsed: {got}")
        _record("link check: link collapsed", "fail" if failures > _f else "pass")
        short = os.path.join(mirror, "NAME~1")
        os.makedirs(short)
        short_link = os.path.join(short, "link")
        if not make_junction(None, short_link, outside):
            print("SKIP short-name link junction")
            _record("link dotdot unavailable", "skip")
            return _tally_since(_entry)
        checks += 1
        _f = failures
        got = guard.norm(os.path.join(short, "link", "..", "secret.txt"))
        parts = got.split("/")
        if "link" not in parts or ".." not in parts:
            failures += 1
            print(f"FAIL short-name link .. collapsed: {got}")
        _record("link check: short name link collapsed", "fail" if failures > _f else "pass")
        checks += 1
        _f = failures
        reason = guard.classify_path(escaped)
        if reason != "definition":
            failures += 1
            print(f"FAIL classify escaped mirror: {reason}")
        _record("link check: classify escaped mirror", "fail" if failures > _f else "pass")
        normal = os.path.join(mirror, "table.tmdl")
        with open(normal, "w", encoding="utf-8") as handle:
            handle.write("x")
        checks += 1
        _f = failures
        reason = guard.classify_path(normal)
        if reason is not None:
            failures += 1
            print(f"FAIL classify ordinary mirror file: {reason}")
        _record("link check: classify ordinary mirror file", "fail" if failures > _f else "pass")
        model = os.path.join(ws, "Sales.SemanticModel", "definition", "model.tmdl")
        os.makedirs(os.path.dirname(model))
        with open(model, "w", encoding="utf-8") as handle:
            handle.write("table T")
        jump = os.path.join(tmp, "jump")
        if not make_junction(None, jump, outside):
            print("SKIP outside junction")
            _record("link dotdot unavailable", "skip")
            return _tally_since(_entry)
        via_model = os.path.join(tmp, "jump", "..", "ws", "Sales.SemanticModel", "definition", "model.tmdl")
        _pair1_mark = len(_RECORDS)
        checks += 1
        _opened_model = os.path.isfile(via_model)
        if not _opened_model:
            failures += 1
            print("FAIL junction path did not open the model")
        _record("link pair 1: junction path opens the model", "pass" if _opened_model else "fail")
        reason = guard.classify_path(via_model)
        if reason != "definition":
            failures += 1
            print(f"FAIL classify model through junction: {reason}")
        _record("link pair 1: classify model through junction", "pass" if reason == "definition" else "fail")
        _block_assert("link pair 1", _pair1_mark, _tally_since(_pair1_mark)[1], 2)
        private = os.path.join(tmp, "private")
        os.makedirs(private)
        secret = os.path.join(private, "state.json")
        with open(secret, "w", encoding="utf-8") as handle:
            handle.write("{}")
        previous_private = os.environ.get("PBZ_PRIVATE_ROOT")
        os.environ["PBZ_PRIVATE_ROOT"] = private
        guard._PRIVATE["stamp"] = None
        try:
            via_private = os.path.join(tmp, "jump", "..", "private", "state.json")
            _pair2_mark = len(_RECORDS)
            checks += 1
            _opened_private = os.path.isfile(via_private)
            if not _opened_private:
                failures += 1
                print("FAIL junction path did not open the private file")
            _record("link pair 2: junction path opens the private file", "pass" if _opened_private else "fail")
            _denied_private = guard.global_denied(guard.norm(via_private))
            _record("link pair 2: private file through junction denied", "pass" if _denied_private else "fail")
            if not _denied_private:
                failures += 1
                print("FAIL private file through junction was not denied")
            _block_assert("link pair 2", _pair2_mark, _tally_since(_pair2_mark)[1], 2)
        finally:
            guard._PRIVATE["stamp"] = None
            if previous_private is None:
                os.environ.pop("PBZ_PRIVATE_ROOT", None)
            else:
                os.environ["PBZ_PRIVATE_ROOT"] = previous_private
        ext = os.path.join(tmp, "ext-root")
        os.makedirs(os.path.join(ext, ".pbz"))
        with open(os.path.join(ext, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        with open(os.path.join(ext, "note.txt"), "w", encoding="utf-8") as handle:
            handle.write("x")
        jump_in = os.path.join(mirror, "jump")
        if not make_junction(None, jump_in, ext):
            print("SKIP mirror workspace junction")
            _record("link dotdot skip: mirror workspace junction", "skip")
        else:
            note = os.path.join(jump_in, "note.txt")
            checks += 1
            _f = failures
            guard._ROOT.clear()
            reason = guard.classify_path(note)
            if reason != "definition":
                failures += 1
                print(f"FAIL junction workspace inside mirror was allowed: {reason}")
            _record("link check: junction workspace inside mirror was allowed", "fail" if failures > _f else "pass")
            nested = os.path.join(ext, "inner")
            os.makedirs(os.path.join(nested, ".pbz"))
            with open(os.path.join(nested, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
                handle.write("{}")
            with open(os.path.join(nested, "note.txt"), "w", encoding="utf-8") as handle:
                handle.write("x")
            checks += 1
            _f = failures
            guard._ROOT.clear()
            reason = guard.classify_path(os.path.join(jump_in, "inner", "note.txt"))
            if reason != "definition":
                failures += 1
                print(f"FAIL nested workspace through mirror junction was allowed: {reason}")
            _record("link check: nested workspace through mirror junction was all", "fail" if failures > _f else "pass")
        real = os.path.join(tmp, "real-ws")
        os.makedirs(os.path.join(real, ".pbz"))
        with open(os.path.join(real, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        os.makedirs(os.path.join(real, "pbz-workspace"))
        via = os.path.join(tmp, "via")
        if not make_junction(None, via, real):
            print("SKIP junction workspace root")
            _record("link dotdot skip: junction workspace root", "skip")
        else:
            child = os.path.join(via, "child")
            os.makedirs(os.path.join(child, ".pbz"))
            with open(os.path.join(child, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
                handle.write("{}")
            with open(os.path.join(child, "note.txt"), "w", encoding="utf-8") as handle:
                handle.write("x")
            checks += 1
            _f = failures
            guard._ROOT.clear()
            child_root = guard.active_root(os.path.join(child, "note.txt"))
            if child_root != guard.norm(child):
                failures += 1
                print(f"FAIL child of a junction workspace was not its own root: {child_root}")
            _record("link check: child of a junction workspace was not its own ro", "fail" if failures > _f else "pass")
            outside = os.path.join(tmp, "via-ext")
            os.makedirs(os.path.join(outside, "inner", ".pbz"))
            with open(os.path.join(outside, "inner", ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
                handle.write("{}")
            with open(os.path.join(outside, "inner", "note.txt"), "w", encoding="utf-8") as handle:
                handle.write("x")
            via_jump = os.path.join(via, "pbz-workspace", "jump")
            if not make_junction(None, via_jump, outside):
                print("SKIP junction inside a junction workspace")
                _record("link dotdot skip: junction inside a junction workspace", "skip")
            else:
                checks += 1
                _f = failures
                guard._ROOT.clear()
                nested_note = os.path.join(via_jump, "inner", "note.txt")
                reason = guard.classify_path(nested_note)
                if reason != "definition":
                    failures += 1
                    print(f"FAIL nested root inside a junction workspace was allowed: {reason}")
                _record("link check: nested root inside a junction workspace was allo", "fail" if failures > _f else "pass")
    finally:
        if tmp is not None:
            _unlink_junctions(tmp)
            shutil.rmtree(tmp)
    return _tally_since(_entry)


def _log_junction() -> tuple[int, int, int]:
    """guard.log must not follow a junction at private/guard-log.

    Returns (failures, checks, skips) derived from the records this helper added.
    A missing mklink skips with (0, 0, 1).
    """
    skill = os.path.dirname(HERE)
    with _ensure_sys_path(skill):
        from pbz import guard
    with _ensure_sys_path(HERE):
        from _junction import make_junction

    failures = 0
    checks = 0
    _entry = len(_RECORDS)
    tmp = None
    previous = guard.PRIVATE_ROOT
    try:
        tmp = tempfile.mkdtemp(prefix="pbzguard-log-")
        private = os.path.join(tmp, "private")
        outside = os.path.join(tmp, "outside")
        os.makedirs(private)
        os.makedirs(outside)
        guard.PRIVATE_ROOT = private
        link = os.path.join(private, "guard-log")
        if not make_junction(None, link, outside):
            print("SKIP")
            _record("log junction unavailable", "skip")
            return _tally_since(_entry)
        guard.log(None, "agent", "tool", "deny")
        checks += 1
        _f = failures
        leaked = []
        for dirpath, _dirs, filenames in os.walk(outside):
            leaked.extend(os.path.join(dirpath, name) for name in filenames)
        if os.path.isfile(os.path.join(outside, "guard.log")) or leaked:
            failures += 1
            print(f"FAIL guard.log followed the guard-log junction: {leaked}")
        _record("log check: guard log followed the guard log junction", "fail" if failures > _f else "pass")
        os.rmdir(link)
        os.makedirs(link)
        guard.log(None, "agent", "tool", "deny")
        checks += 1
        _f = failures
        written = os.path.join(private, "guard-log", "guard.log")
        if not os.path.isfile(written):
            failures += 1
            print("FAIL guard.log did not write private/guard-log/guard.log")
        _record("log check: guard log did not write private guard log guard", "fail" if failures > _f else "pass")
    finally:
        guard.PRIVATE_ROOT = previous
        if tmp is not None:
            _unlink_junctions(tmp)
            shutil.rmtree(tmp)
    return _tally_since(_entry)


def _new_item_link_outside() -> tuple[int, int, int]:
    """New-Item link types outside a workspace still deny a private target.

    An ordinary directory in a temp folder stays allowed. Returns (failures, checks,
    skips) derived from the records this helper added.
    """
    skill = os.path.dirname(HERE)
    with _ensure_sys_path(skill):
        from pbz import guard

    failures = 0
    checks = 0
    _entry = len(_RECORDS)
    private = cwd = None
    previous = os.environ.get("PBZ_PRIVATE_ROOT")
    try:
        private = tempfile.mkdtemp(prefix="pbzguard-priv-")
        cwd = tempfile.mkdtemp(prefix="pbzguard-cwd-")
        os.environ["PBZ_PRIVATE_ROOT"] = private
        guard._PRIVATE["stamp"] = None
        link = os.path.join(cwd, "link")
        secret = os.path.join(private, "secret")
        folder = os.path.join(cwd, "folder")
        junction = f"New-Item -ItemType Junction -Path {link} -Target {secret}"
        hard = f"New-Item -ItemType HardLink -Path {link} -Target {secret}"
        directory = f"New-Item -ItemType Directory -Path {folder}"
        checks += 1
        _f = failures
        if guard.check_shell(junction, cwd) is None:
            failures += 1
            print("FAIL New-Item Junction outside a workspace was allowed")
        _record("link shell check: new item junction outside a workspace was allowe", "fail" if failures > _f else "pass")
        checks += 1
        _f = failures
        if guard.check_shell(hard, cwd) is None:
            failures += 1
            print("FAIL New-Item HardLink outside a workspace was allowed")
        _record("link shell check: new item hardlink outside a workspace was allowe", "fail" if failures > _f else "pass")
        checks += 1
        _f = failures
        if guard.check_shell(directory, cwd) is not None:
            failures += 1
            print("FAIL New-Item Directory of an ordinary folder was denied")
        _record("link shell check: new item directory of an ordinary folder was den", "fail" if failures > _f else "pass")
    finally:
        if previous is None:
            os.environ.pop("PBZ_PRIVATE_ROOT", None)
        else:
            os.environ["PBZ_PRIVATE_ROOT"] = previous
        guard._PRIVATE["stamp"] = None
        try:
            if cwd is not None:
                _unlink_junctions(cwd)
                shutil.rmtree(cwd)
        finally:
            if private is not None:
                _unlink_junctions(private)
                shutil.rmtree(private)
    return _tally_since(_entry)


def test_guard_launches_use_fixture_private_root():
    """Both launch paths must replace the ambient private root explicitly."""
    class EmptyStdinSeen(Exception):
        pass

    with tempfile.TemporaryDirectory(prefix="pbzguard-env-") as tmp:
        fixture_root = os.path.join(tmp, "private")
        os.makedirs(fixture_root)
        roots = {"run()": {}, "empty stdin": set()}

        def spy(args, *, input, **kwargs):
            env = kwargs.get("env")
            launch = "empty stdin" if input == b"" else "run()"
            root = env.get("PBZ_PRIVATE_ROOT") if env is not None else None
            if launch == "empty stdin":
                roots[launch].add(root)
                raise EmptyStdinSeen
            session_id = json.loads(input)["session_id"]
            roots[launch][session_id] = root
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        with (
            patch.dict(os.environ, {
                "HOME": os.path.join(tmp, "home"),
                "USERPROFILE": os.path.join(tmp, "home"),
                "PBZ_PRIVATE_ROOT": os.path.join(tmp, "ambient-sentinel"),
            }),
            patch.object(sys.modules[__name__], "_RECORDS", []),
            patch.object(sys.modules[__name__], "_accounting_self_checks", return_value=True),
            patch.object(tempfile, "mkdtemp", return_value=tmp),
            patch.object(subprocess, "run", side_effect=spy),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            try:
                main()
            except EmptyStdinSeen:
                pass

        assert roots["empty stdin"] == {fixture_root}, roots
        assert roots["run()"], roots
        assert all(root == os.path.join(fixture_root, session_id, ".pbz-private")
                   for session_id, root in roots["run()"].items()), roots
        assert not os.path.exists(tmp), tmp


def test_guard_wave_matches_sequential_subset():
    with tempfile.TemporaryDirectory(prefix="pbzguard-control-") as tmp:
        workspaces = build(tmp)
        ws, other = workspaces["ws"], workspaces["other"]
        home = os.path.join(tmp, "home")
        env = dict(os.environ, PBZ_PRIVATE_ROOT=os.path.join(tmp, "private"), HOME=home, USERPROFILE=home)
        cases = [
            ("workspace allow", pre("Read", {"file_path": "notes.md"}, ws), None),
            ("workspace deny", pre("Read", {"file_path": "data.xlsx"}, ws), "Data-bearing"),
            ("global deny", pre("Bash", {"command": "python -c 'import pyadomd'"}, other), "engine"),
        ]
        jobs = list(_case_jobs(cases, env, ws))
        sequential = [_case_outcome(name, event, expect, agent, env=case_env)
                      for name, event, expect, agent, case_env in jobs]
        actual = _case_waves(jobs)
        assert actual == sequential, (actual, sequential)
        assert all(passed for _, _, passed in actual), actual
        for _, event, expect, agent, case_env in jobs:
            if expect is None:
                continue
            if expect == "engine":
                log = Path(case_env["PBZ_PRIVATE_ROOT"], "guard-log", "guard.log")
            else:
                log = Path(event["cwd"], ".pbz", "logs", "guard.log")
            lines = log.read_text(encoding="utf-8").splitlines()
            assert len(lines) == 2, lines
            for line in lines:
                fields = line.split("\t")
                assert len(fields) == 4 and fields[1:3] == [agent, event["tool_name"]], line


class T310T1411WitnessTests(__import__("unittest").TestCase):
    def test_bounded_waves_and_indexed_sessions(self):
        import ast
        from pathlib import Path

        source = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        self.assertTrue(any(
            isinstance(node, ast.Call)
            and ast.unparse(node.func).split(".")[-1] == "ThreadPoolExecutor"
            for node in ast.walk(tree)
        ), "Expected ThreadPoolExecutor construction")
        self.assertTrue(any(
            isinstance(node, ast.Assign)
            and any(ast.unparse(target) == "_GUARD_WAVE" for target in node.targets)
            and isinstance(node.value, ast.Constant) and node.value.value == 8
            for node in tree.body
        ), "Expected _GUARD_WAVE = 8")

        sessions = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                sessions.extend(value for key, value in zip(node.keys, node.values)
                                if isinstance(key, ast.Constant) and key.value == "session_id")
            elif isinstance(node, ast.keyword) and node.arg == "session_id":
                sessions.append(node.value)
            elif isinstance(node, ast.Assign) and any(
                ast.unparse(target).endswith(("['session_id']", ".session_id"))
                for target in node.targets
            ):
                sessions.append(node.value)
        index_names = {"i", "n", "ci", "idx", "index", "case_i", "case_idx",
                       "case_index", "case_no", "case_num"}
        self.assertTrue(any(
            isinstance(value, ast.JoinedStr)
            and any(isinstance(part, ast.Name) and part.id in index_names
                    for part in ast.walk(value))
            for value in sessions
        ), "Expected a session_id f-string containing the case index")


class T310T147WitnessTests(__import__("unittest").TestCase):
    def test_managed_temp_directories_and_import_paths(self):
        import ast
        from pathlib import Path

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        parents = {child: parent for parent in ast.walk(tree)
                   for child in ast.iter_child_nodes(parent)}
        unmanaged = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or ast.unparse(node.func) != "tempfile.mkdtemp":
                continue
            ancestor = parents.get(node)
            while ancestor is not None:
                if isinstance(ancestor, ast.Try) and any(
                    isinstance(call, ast.Call) and ast.unparse(call.func).split(".")[-1] == "rmtree"
                    for statement in ancestor.finalbody for call in ast.walk(statement)
                ):
                    break
                if isinstance(ancestor, ast.Call) and ast.unparse(ancestor.func).split(".")[-1] in {
                    "enterContext", "enter_context", "TemporaryDirectory",
                }:
                    break
                ancestor = parents.get(ancestor)
            if ancestor is None:
                unmanaged.append(node.lineno)

        raw_inserts = sum(
            isinstance(node, ast.Call) and ast.unparse(node.func) == "sys.path.insert"
            for node in ast.walk(tree)
        )
        has_helper = any(isinstance(node, ast.FunctionDef) and node.name == "_ensure_sys_path"
                         for node in ast.walk(tree))
        self.assertTrue(
            not unmanaged and has_helper and raw_inserts <= 1,
            f"Unmanaged mkdtemp lines {unmanaged}, _ensure_sys_path present "
            f"{has_helper}, raw sys.path.insert calls {raw_inserts}",
        )


# T14-10: harness witnesses run outside the decision-table tally.
class T1410GuardTests(unittest.TestCase):
    def test_strict_skip_defaults_and_overrides(self):
        from test_guard import _strict_skips

        for environ, platform, expected in (
            ({}, "win32", True),
            ({"PBZ_GUARD_ALLOW_SKIPS": "1"}, "win32", False),
            ({}, "posix", False),
            ({"PBZ_GUARD_STRICT_SKIPS": "1"}, "posix", True),
        ):
            with self.subTest(environ=environ, platform=platform):
                self.assertEqual(_strict_skips(environ, platform), expected)

    def test_strict_exit_for_platform_dependent_skips(self):
        with patch.dict(os.environ, {"PBZ_GUARD_STRICT_SKIPS": "1"}):
            for name in ("log junction unavailable", "link dotdot unavailable", "memo skip: retarget"):
                with self.subTest(name=name):
                    self.assertNotEqual(_exit_code([(name, "skip")]), 0)
            self.assertEqual(_exit_code([("memo skip: deep nest fixture unavailable", "skip")]), 0)

    @unittest.skipUnless(os.name == "posix", "junction-unavailable witness requires POSIX")
    def test_posix_junction_skip_subprocess_exit(self):
        script = (
            "import test_guard as guard; guard._log_junction(); "
            "assert guard._RECORDS == [('log junction unavailable', 'skip')], guard._RECORDS; "
            "raise SystemExit(guard._exit_code(guard._RECORDS))"
        )
        for strict in ("0", "1"):
            with self.subTest(strict=strict):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script], cwd=HERE,
                    env=dict(os.environ, PBZ_GUARD_STRICT_SKIPS=strict, PBZ_GUARD_ALLOW_SKIPS="0"),
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(result.stderr, "")
                self.assertIn("SKIP", result.stdout)
                if strict == "1":
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertEqual(result.returncode, 0)

    def test_skip_opt_out_exits_zero(self):
        with patch.dict(os.environ, {"PBZ_GUARD_ALLOW_SKIPS": "1", "PBZ_GUARD_STRICT_SKIPS": "0"}):
            self.assertEqual(_exit_code([("log junction unavailable", "skip")]), 0)

    def test_case_selection_evaluates_only_matching_table_case(self):
        self.addCleanup(_RECORDS.__setitem__, slice(None), list(_RECORDS))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--case", "file tool malformed"]), 0)
        self.assertEqual(_RECORDS, [
            ("generic file tool malformed path [claude]", "pass"),
            ("generic file tool malformed path [codex]", "pass"),
        ])
        self.assertIn("2/2 passed, 0 skipped", output.getvalue())

    def test_case_selection_without_match_exits_two(self):
        self.addCleanup(_RECORDS.__setitem__, slice(None), list(_RECORDS))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--case", "no-such-t14-10-case"]), 2)

    def test_deep_nest_makedirs_handles_oserror(self):
        # The deep fixture is reached only through platform-dependent link setup.
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        memo = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "_private_root_memo")
        for node in ast.walk(memo):
            if not isinstance(node, ast.Try):
                continue
            covers_makedirs = any(
                isinstance(call, ast.Call) and ast.unparse(call.func) == "os.makedirs"
                and call.args and ast.unparse(call.args[0]) == "store_d"
                for statement in node.body for call in ast.walk(statement)
            )
            if covers_makedirs and any(
                handler.type is not None and ast.unparse(handler.type) == "OSError"
                and any(isinstance(value, ast.Constant)
                        and value.value == "memo skip: deep nest fixture unavailable"
                        for value in ast.walk(handler))
                for handler in node.handlers
            ):
                return
        self.fail("Expected deep-nest makedirs to catch OSError and record its fixture skip")

    def test_policy_budget_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = build(tmp)["ws"]
            policy_path = Path(ws) / ".pbz" / "policy.json"
            original = json.loads(policy_path.read_text(encoding="utf-8"))
            budgets = {
                "session_checks": 300, "per_target": 60, "constants_per_target": 3,
                "probes_per_day": 100, "snapshot_queries_per_day": 200, "smoke_runs_per_day": 50,
            }
            original["budgets"] = budgets
            policy_path.write_text(json.dumps(original), encoding="utf-8")
            home = os.path.join(tmp, "home")
            env = dict(os.environ, PBZ_PRIVATE_ROOT=os.path.join(tmp, "private"),
                       HOME=home, USERPROFILE=home)
            for key, limit in budgets.items():
                for delta, expected in ((1, "loosen"), (-1, None)):
                    with self.subTest(key=key, delta=delta):
                        changed = {**original, "budgets": {**budgets, key: limit + delta}}
                        event = pre("Write", {"file_path": str(policy_path),
                                              "content": json.dumps(changed)}, ws)
                        for agent in ("claude", "codex"):
                            _, diagnostic, passed = _case_outcome(
                                f"T14-10 budget pin {key} {delta:+d}",
                                event, expected, agent, env=env)
                            self.assertTrue(passed, diagnostic)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(main())
    _witness = __import__("unittest").TestLoader().loadTestsFromTestCase(T310T1411WitnessTests)
    _witness.addTests(__import__("unittest").TestLoader().loadTestsFromTestCase(T310T147WitnessTests))
    _witness.addTests(unittest.TestLoader().loadTestsFromTestCase(T1410GuardTests))
    if not __import__("unittest").TextTestRunner(verbosity=1).run(_witness).wasSuccessful():
        sys.exit(1)
    test_guard_launches_use_fixture_private_root()
    test_guard_wave_matches_sequential_subset()
    sys.exit(main())
