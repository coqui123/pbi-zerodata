"""Versioned operational outcomes shared by CLI and MCP; never include raw errors."""
from __future__ import annotations

BLOCKED = {"DESKTOP_OPEN", "DESKTOP_DIRTY", "DESKTOP_STATE_UNKNOWN", "WAITING_ON_DIALOG", "CONFLICT",
           "CONFLICT_RISK", "PENDING_PQ_CHANGES", "BUDGET", "RECOVERY_REQUIRED", "INCOMPARABLE",
           "PENDING_PUSH", "INCOMPLETE", "HUMAN_REVIEW_REQUIRED", "DEPENDENCY_PENDING", "STALE_EVIDENCE",
           "RECOVERY_CONFLICT", "COMMIT_BUSY", "AMBIGUOUS_DESKTOP", "NOT_COMPARABLE", "LOCAL_STATE_UNAVAILABLE",
           "PROJECT_IDENTITY_UNBOUND", "PROJECT_IDENTITY_DUPLICATE", "PROJECT_IDENTITY_CHANGED", "REGISTRY_MISSING",
           "IDENTITY_IN_USE", "ADOPTION_IN_PROGRESS", "ADOPTION_CLAIMED", "ADOPTION_RECOVERY_BLOCKED",
           "LEGACY_BASELINE_UNADOPTED", "AMBIGUOUS_PROJECT"}
UNAVAILABLE = {"ENGINE_UNAVAILABLE", "NOT_AVAILABLE", "UNSUPPORTED", "TIMEOUT", "NOT_READY", "CLI_UNAVAILABLE",
               "ENGINE_VERSION"}
INVALID = {"INVALID", "BAD_REQUEST", "BAD_ARGUMENTS", "UNKNOWN_TOKEN", "SPEC_INVALID"}


def _exec_error(value) -> bool:
    """Synthetic or engine execution verdicts (`ERROR` and `ERROR:CLASS`), never a success."""
    return isinstance(value, str) and (value == "ERROR" or value.startswith("ERROR:"))


def _row_failed(row: dict) -> bool:
    return (row.get("status") in {"FAIL", "ERROR", "PROTOCOL_ERROR", "INVALID"} or row.get("result") in {"FAIL", "DIFF", "ERROR"}
            or _exec_error(row.get("result")) or _exec_error(row.get("status")))


_ENGINE_CLASSES = {"SYNTAX", "UNKNOWN_OBJECT", "TYPE_MISMATCH", "CONVERSION", "CIRCULAR",
                   "DUPLICATE_KEY", "TIMEOUT", "ENGINE_UNAVAILABLE", "BAD_REQUEST", "OTHER"}


def _health_failure_code(out: dict) -> str | None:
    """A health payload with errors is a failure. Evidence records that as FAIL."""
    if out.get("verb") != "health":
        return None
    errors = out.get("errors")
    if errors is None:
        errors = out.get("objects_in_error")
    if isinstance(errors, bool) or errors is None:
        return None
    if isinstance(errors, int):
        return "ASSERTION_FAILED" if errors > 0 else None
    if not isinstance(errors, list) or not errors:
        return None
    for item in errors:
        if isinstance(item, dict):
            cls = item.get("class")
            if isinstance(cls, str) and cls in _ENGINE_CLASSES:
                return "ERROR:" + cls
    return "ASSERTION_FAILED"


def _health_unprocessed(out: dict) -> bool:
    if out.get("verb") != "health" or _health_failure_code(out):
        return False
    tables = out.get("unprocessed_tables")
    return isinstance(tables, list) and len(tables) > 0


def _smoke_incomplete(out: dict) -> bool:
    """Partial smoke coverage is inconclusive, not a successful execution."""
    if out.get("verb") != "smoke":
        return False
    rows = [r for r in out.get("visuals") or [] if isinstance(r, dict)]
    if any(r.get("coverage") not in (None, "FULL") or r.get("note")
           or r.get("status") == "EMPTY" for r in rows):
        return True
    summary = out.get("summary")
    skipped = summary.get("not_executed") if isinstance(summary, dict) else None
    return isinstance(skipped, dict) and any(isinstance(v, int) and not isinstance(v, bool) and v for v in skipped.values())


def envelope(out: dict, diagnostic: bool = False) -> tuple[dict, int]:
    """Keep existing fields while giving callers one canonical status and exit code."""
    out = dict(out)
    candidates = [out.get(k) for k in ("result", "status", "action", "error")]
    known = BLOCKED | UNAVAILABLE | INVALID | {"ROLLED_BACK", "FAILED", "INTERNAL_ERROR", "OTHER"}
    code = next((c for c in candidates if isinstance(c, str) and (c in known or _exec_error(c))),
                str(out.get("error") or out.get("result") or out.get("status") or out.get("action") or "OK"))
    results = out.get("results")
    queries = out.get("queries")
    query_rows = [r for r in (results if results is not None else []) + (queries if queries is not None else [])
                  if isinstance(r, dict)]
    visual_rows = [r for r in out.get("visuals") or [] if isinstance(r, dict)]
    status, rc = "SUCCEEDED", 0
    reload = out.get("reload")
    health_code = _health_failure_code(out)
    assertions = any(_row_failed(r) for r in query_rows) or any(_row_failed(r) for r in visual_rows)
    # Outside diagnostic mode a top-level FAIL/DIFF outranks an UNAVAILABLE code.
    _post_yield = (not diagnostic and code in UNAVAILABLE
                   and (out.get("result") in ("FAIL", "DIFF") or out.get("status") == "FAIL"))
    if out.get("result") == "PUSHED" and reload and reload != "RELOADED":
        status, code, rc = "PARTIAL", "APPLIED_RELOAD_FAILED", 5
    elif code == "INTERNAL_ERROR" or out.get("error") == "INTERNAL_ERROR":
        status, code, rc = "FAILED", "INTERNAL_ERROR", 1
    elif out.get("result") == "PARTIAL":
        status, code, rc = "PARTIAL", "PARTIAL", 5
    elif code == "OTHER":
        # Engine catch-all. Exit 1 is the shipped FAILED code; OTHER is not a success.
        status, rc = "FAILED", 1
    elif code in BLOCKED:
        status, rc = "BLOCKED", 3
    elif code in UNAVAILABLE and not _post_yield:
        status, rc = "UNAVAILABLE", 4
    elif code in INVALID or out.get("spec_valid") is False:
        if code not in INVALID:
            code = "SPEC_INVALID"
        status, rc = "INVALID", 2
    elif code in {"ROLLED_BACK", "FAILED"}:
        status, rc = "FAILED", 1
    elif _exec_error(code) or _exec_error(out.get("result")) or _exec_error(out.get("status")):
        # `--diagnostic` collects check findings without an assertion-failure exit.
        if diagnostic:
            status, code, rc = "FINDINGS", "DIAGNOSTIC_FINDINGS", 0
        else:
            status, code, rc = "FAILED", code if _exec_error(code) else "ASSERTION_FAILED", 1
    elif out.get("ok") is False or out.get("error"):
        status, rc = "FAILED", 2
    elif out.get("status") == "PROTOCOL_ERROR" or out.get("result") == "PROTOCOL_ERROR":
        status, code, rc = "FAILED", "ASSERTION_FAILED", 1
    elif out.get("gate") == "FAIL":
        status, code, rc = "FAILED", "GATE_FAILED", 1
    elif any(f.get("severity") == "error" for f in (
            (out.get("findings") if isinstance(out.get("findings"), list) else ()) if _post_yield
            else out.get("findings", [])) if isinstance(f, dict)):
        status, code, rc = "INVALID", "VALIDATION_FAILED", 2
    elif out.get("status") == "FAIL" or out.get("result") in {"DIFF", "FAIL"}:
        if diagnostic:
            status, code, rc = "FINDINGS", "DIAGNOSTIC_FINDINGS", 0
        else:
            status, code, rc = "FAILED", "ASSERTION_FAILED", 1
    elif assertions:
        status, code, rc = ("FINDINGS", "DIAGNOSTIC_FINDINGS", 0) if diagnostic else ("FAILED", "ASSERTION_FAILED", 1)
    elif health_code:
        status, code, rc = "FAILED", health_code, 1
    elif _health_unprocessed(out):
        status, code, rc = "BLOCKED", "INCOMPLETE", 3
    elif code in {"NEW", "MISSING"} or _smoke_incomplete(out) or any(
            r.get("status") in {"EMPTY", "UNSUPPORTED", "BUDGET"}
            or r.get("result") in {"STALE_DATA", "NOT_COMPARABLE", "NEW", "MISSING"}
            for r in query_rows):
        status, code, rc = "BLOCKED", "INCONCLUSIVE_EVIDENCE", 3
    elif out.get("status") == "BUDGET":
        status, code, rc = "BLOCKED", "BUDGET", 3
    out["outcome"] = {"version": 1, "status": status, "code": code, "exit_code": rc}
    return out, rc
