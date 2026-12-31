"""Performance bands from pbz-engine.

Durations stay in the engine. This module charges the probe budget and keeps the same 1.25
ratio the engine uses when it decides FASTER, SAME, SLOWER or NOISY. Python never sees milliseconds.
"""
from __future__ import annotations

import hashlib
import math
import os

from . import checks, desktop, policy as policy_mod
from .common import PbzError, engine_call

RATIO = 1.25
DURATION = ("LT_100MS", "100_500MS", "500MS_2S", "2_10S", "GT_10S")
SHARE = ("LOW", "MID", "HIGH")
COUNT = ("0", "1_5", "6_20", "21_100", "GT_100")
PLAN = ("0", "1", "2_5", "6_20", "GT_20")
CACHE = ("NONE", "SOME", "MOST")
REWRITE = ("HIT", "MISS", "NONE")
VERDICT = ("FASTER", "SAME", "SLOWER", "NOISY")


def verdict(old: float, new: float, spread: float) -> str:
    """Same rule as engine/Perf.cs. Used by tests; live runs trust the engine's verdict."""
    if (not math.isfinite(old) or old <= 0 or not math.isfinite(new) or new < 0
            or not math.isfinite(spread) or spread < 0):
        return "NOISY"
    ratio = new / old
    delta = abs(new - old)
    if ratio > RATIO or ratio < 1 / RATIO:
        if delta <= spread:
            return "NOISY"
        return "SLOWER" if ratio > RATIO else "FASTER"
    return "SAME"


def _disclosure(ws) -> str:
    pol = policy_mod.load(ws)
    return "shape" if pol.get("disclosure", "shape") == "shape" else "strict"


def _closed(res: dict, ws=None) -> dict:
    """Closed perf fields. Outside the shape tier, magnitude bands are omitted.

    timing, trace, callback, agg_rewrite, verdict and baseline stay when they are
    already closed enums. NO_BASELINE is not a status this function adds.
    """
    shape = _disclosure(ws) == "shape" if ws is not None else True
    out = {"verb": "perf"}
    if res.get("timing") in ("BANDED", "UNAVAILABLE"):
        out["timing"] = res["timing"]
    if shape and res.get("duration_band") in DURATION:
        out["duration_band"] = res["duration_band"]
    if shape and res.get("fe_share") in SHARE:
        out["fe_share"] = res["fe_share"]
    for key in ("se_queries", "dq_events"):
        if shape and res.get(key) in COUNT:
            out[key] = res[key]
    if shape and res.get("cache_hit") in CACHE:
        out["cache_hit"] = res["cache_hit"]
    if isinstance(res.get("callback"), bool):
        out["callback"] = res["callback"]
    if res.get("agg_rewrite") in REWRITE:
        out["agg_rewrite"] = res["agg_rewrite"]
    if res.get("trace") in ("CAPTURED", "UNAVAILABLE"):
        out["trace"] = res["trace"]
    if res.get("verdict") in VERDICT:
        out["verdict"] = res["verdict"]
    if res.get("ratio_verdict") in ("WITHIN_LIMIT", "OVER_LIMIT"):
        out["ratio_verdict"] = res["ratio_verdict"]
    if res.get("baseline") in ("SAVED", "MISSING"):
        out["baseline"] = res["baseline"]
    if shape:
        plan = res.get("plan")
        if isinstance(plan, dict):
            kept = {k: plan[k] for k in ("CallbackDataID", "Spool_Iterator", "CrossApply", "LargeMaterialization")
                    if plan.get(k) in PLAN}
            if kept:
                out["plan"] = kept
    return out


_DOTNET_WHITESPACE = frozenset(
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    + "".join(chr(code) for code in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000")
_PUNCTUATION = frozenset("+-*/^&=<>(),{}.:;!|")


def _normalize_query(text: str) -> str:
    """Exact port of Perf.cs NormalizeQuery (tokenizer + comment collapse).

    .NET char.IsWhiteSpace and Regex \s (no ECMAScript) share the set above;
    Python str.isspace/re \s differ (e.g. U+001C-U+001F) and are not used.
    """
    tokens = []
    index, length = 0, len(text)
    while index < length:
        if text[index] in _DOTNET_WHITESPACE:
            index += 1
            continue
        start, comment = index, False
        if text[index:index + 2] in ("//", "--"):
            comment = True
            index += 2
            while index < length and text[index] not in "\r\n":
                index += 1
        elif text[index:index + 2] == "/*":
            comment = True
            index += 2
            while index + 1 < length and text[index:index + 2] != "*/":
                index += 1
            index = min(length, index + 2)
        elif text[index] in "\"'[":
            close = "]" if text[index] == "[" else text[index]
            index += 1
            while index < length:
                char = text[index]
                index += 1
                if char != close:
                    continue
                if index < length and text[index] == close:
                    index += 1
                    continue
                break
        elif text[index] in _PUNCTUATION:
            index += 1
        else:
            index += 1
            while (index < length and text[index] not in _DOTNET_WHITESPACE
                   and text[index] not in _PUNCTUATION and text[index] not in "\"'["
                   and not (text[index] == "/" and text[index + 1:index + 2] in ("/", "*"))):
                index += 1
        token = text[start:index]
        if comment:
            collapsed, pos = [], 0
            while pos < len(token):
                if token[pos] in _DOTNET_WHITESPACE:
                    collapsed.append(" ")
                    while pos < len(token) and token[pos] in _DOTNET_WHITESPACE:
                        pos += 1
                else:
                    collapsed.append(token[pos])
                    pos += 1
            token = "".join(collapsed)
        tokens.append(token)
    return "\x1f".join(tokens)


def _engine_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest().upper()


def _baseline_filename(identity: str, baseline: str, query: str) -> str | None:
    """The baseline filename the engine writes, or None when it cannot be derived.

    Mirrors Perf.cs: workload=Hash(NormalizeQuery(dax)),
    key=Hash(identity + "\n" + baseline + "\n" + workload), file=Hash(key)+".bin".
    A lone surrogate cannot encode as UTF-8 here (the engine substitutes U+FFFD);
    derivation then fails closed instead of guessing a name.
    """
    try:
        workload = _engine_hash(_normalize_query(query))
        key = _engine_hash(identity + "\n" + baseline + "\n" + workload)
        return _engine_hash(key) + ".bin"
    except (UnicodeEncodeError, ValueError):
        return None


def _baseline_file_state(ws, filename: str | None):
    """State of the expected baseline file only.

    None means unobservable (incomplete observation confirms nothing); "missing"
    is a complete observation of absence; otherwise (digest, st_dev, st_ino) from
    one open handle. Unrelated store entries are never listed or opened.
    """
    if filename is None:
        return None
    path = os.path.join(ws.private, "perf", filename)
    try:
        handle = open(path, "rb")
    except FileNotFoundError:
        return "missing"
    except OSError:
        return None
    try:
        with handle:
            info = os.fstat(handle.fileno())
            hasher = hashlib.sha256()
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
            digest = hasher.hexdigest()
    except OSError:
        # Any failure after a successful open, including FileNotFoundError,
        # is an incomplete observation, never "missing".
        return None
    return (digest, info.st_dev, info.st_ino)


def _save_confirmed(before, after) -> bool:
    """A claimed save is confirmed only by the expected baseline file itself:
    creation, content replacement, or replacement evidenced by changed file
    identity, including the engine atomic temp-file move-overwrite write. Timestamp-only
    changes, deletions, unchanged content and file identity, and incomplete
    observations on either side never confirm. A concurrent writer to the same baseline can
    still confirm; attribution beyond the expected file is not established.
    """
    if not isinstance(after, tuple):
        return False
    if before == "missing":
        return True
    if not isinstance(before, tuple):
        return False
    return after[0] != before[0] or after[1:] != before[1:]


def run(ws, project, query: str, runs: int = 1, baseline: str | None = None, action: str | None = None) -> dict:
    if not isinstance(query, str) or not query.strip():
        raise PbzError("BAD_REQUEST", "a DAX query is required")
    if type(runs) is not int or not 1 <= runs <= 20:
        raise PbzError("BAD_REQUEST", "runs must be from 1 to 20")
    if action not in (None, "save", "compare"):
        raise PbzError("BAD_REQUEST", "invalid baseline action")
    if baseline is not None and not isinstance(baseline, str):
        raise PbzError("BAD_REQUEST", "baseline must be a string")
    if action is not None and not (baseline and baseline.strip()):
        raise PbzError("BAD_REQUEST", "baseline name is required")
    pbip = getattr(project, "pbip", None)
    if not isinstance(pbip, str) or not pbip:
        raise PbzError("BAD_REQUEST", "project pbip path is required")
    identity = hashlib.sha256(os.path.normcase(os.path.abspath(pbip)).encode("utf-8")).hexdigest()
    port = desktop.require_port(project)
    if not checks.spend(ws, "probes"):
        return {"verb": "perf", "status": "BUDGET", "note": "daily probe budget reached; the user can reset it"}
    filename = _baseline_filename(identity, baseline, query) if action == "save" else None
    before = _baseline_file_state(ws, filename) if action == "save" else None
    res = engine_call("perf", {"private_dir": ws.private, "port": port, "dax": query, "runs": runs,
                               "baseline": baseline, "action": action,
                               "project_identity": identity}, timeout=600)
    if not isinstance(res, dict) or res.get("ok") is not True:
        klass = res.get("class") if isinstance(res, dict) else None
        if not isinstance(klass, str) or klass not in {
                "SYNTAX", "UNKNOWN_OBJECT", "TYPE_MISMATCH", "CONVERSION", "CIRCULAR", "DUPLICATE_KEY",
                "TIMEOUT", "ENGINE_UNAVAILABLE", "BAD_REQUEST", "OTHER"}:
            klass = "ENGINE_UNAVAILABLE"
        raise PbzError(klass)
    out = _closed(res, ws)
    if action == "save":
        if out.get("baseline") != "SAVED":
            out["status"] = "INCOMPLETE"
            out["note"] = ("baseline not saved: the measurement evidence was incomplete or unusable, "
                           "so nothing was written; the measurement above is informational only")
        elif not _save_confirmed(before, _baseline_file_state(ws, filename)):
            out.pop("baseline", None)
            out["status"] = "INCOMPLETE"
            out["note"] = ("baseline save not confirmed: the engine reported SAVED, but the on-disk check "
                           "could not verify a baseline creation or replacement")
    elif action == "compare" and "verdict" not in out:
        out["status"] = "INCOMPLETE"
        out["note"] = ("comparison not completed: no verdict was produced because the saved baseline is "
                       "missing, invalid, incompatible or unreadable, or the measurement evidence was incomplete")
    return out


def expect(ws, project, query: str, expect_verdict: str = "NOT_SLOWER", check_id: str = "check") -> dict:
    """Check kind `perf`: not slower than the saved baseline. The query text is not returned."""
    if expect_verdict != "NOT_SLOWER":
        raise PbzError("BAD_REQUEST", "perf expect is NOT_SLOWER")
    result = run(ws, project, query, runs=3, baseline=check_id, action="compare")
    if result.get("status") == "BUDGET":
        return {"status": "BUDGET", "verdict": "UNAVAILABLE"}
    verdict_ = result.get("verdict")
    status = ("FAIL" if result.get("ratio_verdict") == "OVER_LIMIT" or verdict_ == "SLOWER" else
              "PASS" if verdict_ in ("FASTER", "SAME", "NOISY") and result.get("ratio_verdict") == "WITHIN_LIMIT" else "ERROR")
    return {"status": status, "verdict": verdict_ or "UNAVAILABLE"}
