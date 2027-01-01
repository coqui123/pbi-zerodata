"""Revision-bound evidence and `pbz review`: what changed, what it touches, how it ships, which checks
ran on which revision, and what is still unverified.

Every verb that proves something (validate, push, desktop open/reload, health, check, snapshot
compare, smoke, synth test run, handoff) appends a line to `.pbz/evidence.jsonl`: the stage, verdict
counts and ids only (never values), and the revision it ran on: a fingerprint of the mirror and of the
real files as pbz last wrote them. `pbz review` turns pending edits plus that log into a review packet
(`pbz-workspace/REVIEW.md` and JSON). Evidence from another revision is STALE, never PASS.
`pbz review --accept` records the human's acceptance of the current revision (terminal only).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import stat
import unicodedata
from contextlib import contextmanager
from functools import wraps
from types import SimpleNamespace

from . import dpapi
from .common import (
    PbzError, SIZE_CAP, append_checked, file_sha, is_snapshot_result_doc, pbz_state_path, read_checked, read_text,
    write_text, _reparse_link, _workspace_root, list_names)

STAGES = ("PARSED", "BOUND", "LOADED", "EXECUTED", "STATIC_CONTRACT", "SYNTHETIC", "HANDOFF", "HUMAN_ACCEPTED",
          "UNSAFE_ACCEPTED")
LOG = "evidence.jsonl"
LOG_CAP = 1024 * 1024
GENESIS = "0" * 64
_CHAIN_RE = re.compile(r"^[0-9a-f]{64}$")
OVER_CAP = (
    "evidence log is over 1 MiB; archive or remove .pbz/evidence.jsonl by hand in your own terminal"
)
UNUSABLE = "evidence log is unusable"
CLASS_ORDER = ["SECURITY_REVIEW", "REFRESH_REQUIRED", "RECALC_REQUIRED", "LOGIC", "METADATA_ONLY", "REPORT_ONLY", "UNKNOWN"]
_VERBS = {
    "validate", "push", "desktop open", "desktop reload", "health", "check",
    "snapshot compare", "snapshot save", "smoke", "interactions", "synth-test run",
    "handoff", "review --accept", "review --refresh-bound",
}
_STATIC_RESULTS = {
    "MATCH", "MISMATCH", "DEFAULT_UNRESOLVED", "MISSING_ID", "RUNTIME_ONLY",
    "LEGACY", "UNKNOWN_TYPE", "UNSUPPORTED", "REFUSED",
}
_TOP = {"ts", "project", "verb", "mirror_rev", "real_rev", "stage", "summary", "scope"}
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")
_MREV = re.compile(r"^m[0-9a-f]{12}$")
_RREV = re.compile(r"^r[0-9a-f]{12}$")
_SYNTH_RESULTS = {"SAME", "DIFF", "ERROR", "NOT_COMPARABLE"}
_VALIDATION = {"PASS", "FAIL", "NOT_RUN"}
_LOOSE = 256
MIGRATION = "evidence.legacy-migration.json"
_MIGRATION_TAG = b"pbz-evidence-legacy-migration-v1\n"
_MIGRATION_CAP = 256 * 1024
_MIGRATION_FIELDS = {"version", "migrated_at", "anchor", "files", "legacy_records",
                     "chained_records_at_migration", "chained_tip_at_migration", "manifest_mac"}
MIGRATION_MISMATCH = "the legacy evidence migration record does not match the ledger"
MIGRATION_REFUSED = ("legacy evidence cannot be migrated as it stands; see reference/workflow.md "
                     "(Legacy evidence migration)")
LEGACY_INTEGRITY = ("Evidence integrity: the legacy evidence migration record does not match the ledger. "
                    "No evidence from this workspace counts until it is restored or recovered by hand.")
_REDACTED = "[redacted]"
_FIXED_SCOPES = {"validate", "push", "desktop:open", "desktop:reload", "health", "check", "snapshot:compare",
                 "snapshot:save", "smoke", "handoff", "review:--accept", "interactions"}


@contextmanager
def _workspace_lock(ws):
    from .checks import _StateLock
    # This lock belongs to the ledger, not to a particular private cache or project.
    try:
        path = pbz_state_path(ws, "evidence.lock")
        with _StateLock(SimpleNamespace(private=os.path.dirname(path)), "evidence.lock"):
            yield
    except OSError:
        raise PbzError("REFUSED", UNUSABLE) from None


def _prune_index(ws):
    doc = json.loads(read_checked(_index_path(ws), root=_workspace_root(ws), max_bytes=256 * 1024))
    if (not isinstance(doc, dict) or not isinstance(doc.get("anchor"), str)
            or not _CHAIN_RE.fullmatch(doc["anchor"])):
        raise ValueError("anchor")
    pending = doc.get("pending", [])
    if (not isinstance(pending, list)
            or any(not isinstance(n, str) or not re.fullmatch(r"\d{4}\.jsonl", n) for n in pending)
            or len(set(pending)) != len(pending) or pending != sorted(pending)):
        raise ValueError("pending")
    if "cutoff" in doc:
        cutoff = doc["cutoff"]
        if (not isinstance(cutoff, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", cutoff)):
            raise ValueError("cutoff")
        dt.date.fromisoformat(cutoff)
    return doc


def _recover_prune(ws):
    path = _index_path(ws)
    if not os.path.lexists(path):
        return
    try:
        doc = _prune_index(ws)
        pending = doc.get("pending", [])
        from .checks import LEDGER_DAYS
        cutoff = doc.get("cutoff") or (dt.date.today() - dt.timedelta(days=LEDGER_DAYS)).isoformat()
        if pending and any(os.path.basename(p) not in pending and os.path.basename(p) < pending[-1]
                           for p in _segment_paths(ws)):
            return
        segments = []
        prev = None
        key = _chain_key(ws)
        for name in pending:
            segment = pbz_state_path(ws, "evidence.d/" + name)
            text = _read_log(ws, segment)
            if text is None:  # A previous recovery may have deleted a prefix.
                if segments:
                    return
                continue
            newest = _newest_day(text)
            if newest is None or newest >= cutoff:
                return
            first = next((json.loads(line) for line in text.split("\n") if line.strip()), None)
            if not isinstance(first, dict):
                return
            if prev is None:
                prev = first.get("chain_prev")
                if not isinstance(prev, str) or not _CHAIN_RE.fullmatch(prev):
                    return
            prev = _verified_tip(key, prev, text)
            if prev is None:
                return
            segments.append(segment)
        if segments and prev != doc["anchor"]:
            return
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError, PbzError):
        return
    for segment in segments:
        try:
            os.remove(segment)
        except FileNotFoundError:
            pass
        except OSError:
            return
    if pending:
        write_text(path, json.dumps({"anchor": doc["anchor"]}) + "\n", root=_workspace_root(ws))


def _locked(fn):
    @wraps(fn)
    def run(ws, *args, **kwargs):
        with _workspace_lock(ws):
            _recover_prune(ws)
            return fn(ws, *args, **kwargs)
    return run


# ---------------------------------------------------------------- revisions

def mirror_rev(ws, project) -> str:
    from . import mirror
    h = hashlib.sha256()
    for rel, text in sorted(mirror.mirror_texts(ws, project).items()):
        h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(text.encode("utf-8")).digest())
    return "m" + h.hexdigest()[:12]


def real_rev(ws, project) -> str:
    from . import mirror
    man = mirror.load_manifest(ws, project) or {}
    h = hashlib.sha256()
    for rel, rec in sorted((man.get("files") or {}).items()):
        h.update(f"{rel}\0{rec.get('real')}\n".encode("utf-8"))
    return "r" + h.hexdigest()[:12]


def _log_path(ws) -> str:
    return pbz_state_path(ws, LOG)


def _io_error(err: PbzError) -> PbzError:
    if err.code == "REFUSED" and err.detail == SIZE_CAP:
        return PbzError("REFUSED", OVER_CAP)
    return err


def _read_log(ws, path: str | None = None) -> str | None:
    """Checked log text. Missing is None. Present-unusable is REFUSED or UNSAFE_PATH, never a silent empty log."""
    path = path or _log_path(ws)
    if not os.path.lexists(path):
        return None
    try:
        data = read_checked(path, root=_workspace_root(ws), max_bytes=LOG_CAP)
    except PbzError as err:
        raise _io_error(err) from None
    except OSError:
        raise PbzError("REFUSED", UNUSABLE) from None
    try:
        return data.decode("utf-8")
    except UnicodeError:
        raise PbzError("REFUSED", UNUSABLE) from None


def _segment_paths(ws) -> list[str]:
    """Rotated segments, oldest first. A junction at the segment directory is refused."""
    root = _workspace_root(ws)
    directory = os.path.join(root, ".pbz", "evidence.d")
    if not os.path.lexists(directory):
        return []
    directory = pbz_state_path(ws, "evidence.d")
    out = []
    try:
        names = sorted(list_names(directory))
    except OSError:
        raise PbzError("REFUSED", UNUSABLE) from None
    for name in names:
        if re.fullmatch(r"\d{4}\.jsonl", name):
            out.append(os.path.join(directory, name))
    return out


def _log_files(ws) -> list[str]:
    files = list(_segment_paths(ws))
    active = _log_path(ws)
    if os.path.lexists(active):
        files.append(active)
    return files


def _nocr(value):
    if isinstance(value, str):
        return value.replace("\r\n", "\n").replace("\r", "\n")
    if isinstance(value, dict):
        return {k: _nocr(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_nocr(v) for v in value]
    return value


def _canon(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "chain_mac"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _mac(key: bytes, prev: str, entry: dict) -> str:
    return hmac.new(key, (prev + "\n" + _canon(entry)).encode("utf-8"), hashlib.sha256).hexdigest()


def _chain_ok(key, prev: str, obj: dict) -> bool:
    """True when verify_chain would take this object as the next link."""
    got_prev = obj.get("chain_prev")
    got_mac = obj.get("chain_mac")
    if key is None or got_prev != prev or not isinstance(got_mac, str):
        return False
    return _mac(key, prev, obj) == got_mac


def _chain_key(ws):
    try:
        return dpapi.load_key(ws.private, create=False)
    except FileNotFoundError:
        return None


def _manifest_path(ws) -> str:
    return pbz_state_path(ws, MIGRATION)


def _manifest_present(ws) -> bool:
    # lexists on the plain joined path: a dangling link is present-and-invalid,
    # never absent, and pbz_state_path would refuse it before we could tell.
    return os.path.lexists(os.path.join(_workspace_root(ws), ".pbz", MIGRATION))


def _migration_key(ws):
    """(key, usable). A present but unusable key is invalid state, never replaced."""
    try:
        return _chain_key(ws), True
    except (OSError, ValueError, PbzError):
        return None, False


def _reader_state(ws):
    """(key, state, manifest, view) for chain readers.

    Without a manifest the key lookup is the parent behavior exactly: one
    _chain_key call whose error propagates. With a manifest an unusable
    key is invalid state, never retried or replaced.
    """
    if not _manifest_present(ws):
        return _chain_key(ws), "absent", None, None
    key, usable = _migration_key(ws)
    if not usable:
        return None, "invalid", None, None
    state, man, view = _migration(ws, key)
    return key, state, man, view


def _manifest_mac(key: bytes, doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "manifest_mac"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, _MIGRATION_TAG + canon.encode("utf-8"), hashlib.sha256).hexdigest()


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _read_manifest(ws, key) -> dict | None:
    """The manifest when its shape and MAC hold under the existing key, else None. Never creates a key."""
    if key is None:
        return None
    raw = read_checked(_manifest_path(ws), root=_workspace_root(ws), max_bytes=_MIGRATION_CAP)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
    if not isinstance(doc, dict) or set(doc) != _MIGRATION_FIELDS:
        return None
    files = doc["files"]
    if (type(doc["version"]) is not int or doc["version"] != 1 or _canonical_ts(doc["migrated_at"]) is None
            or not all(isinstance(doc[k], str) and _CHAIN_RE.fullmatch(doc[k])
                       for k in ("anchor", "chained_tip_at_migration", "manifest_mac"))
            or not _nn(doc["legacy_records"]) or not _nn(doc["chained_records_at_migration"])
            or not isinstance(files, list) or not files):
        return None
    for entry in files:
        if (not isinstance(entry, dict) or set(entry) != {"prefix_bytes", "prefix_sha256", "records"}
                or not _nn(entry["prefix_bytes"]) or not 1 <= entry["prefix_bytes"] <= LOG_CAP
                or not _nn(entry["records"]) or entry["records"] < 1
                or not isinstance(entry["prefix_sha256"], str) or not _CHAIN_RE.fullmatch(entry["prefix_sha256"])):
            return None
    if doc["legacy_records"] < 1 or doc["legacy_records"] != sum(e["records"] for e in files):
        return None
    if not hmac.compare_digest(doc["manifest_mac"], _manifest_mac(key, doc)):
        return None
    return doc


def _migration(ws, key):
    """Manifest-bound view of the ledger.

    ("absent", None, None) without a manifest. ("invalid", None, None) when the manifest, a bound legacy
    prefix, the separator after a prefix without a final LF, the index anchor or the migration-time
    chained checkpoint does not hold. Otherwise ("valid", manifest, view) where view lists
    (path, legacy_lines, chained_text) per ledger file, in ledger order. Bound files are matched by
    content in order, so rotation renaming the active log does not matter.
    """
    if not _manifest_present(ws):
        return "absent", None, None
    try:
        files = _log_files(ws)
        datas = [(_read_log(ws, path) or "").encode("utf-8") for path in files]
        man = _read_manifest(ws, key)
        if man is None:
            return "invalid", None, None
        anchor = _prune_index(ws)["anchor"] if os.path.lexists(_index_path(ws)) else GENESIS
        bound = man["files"]
        if anchor != man["anchor"]:
            return "invalid", None, None
        # Phase 1: consume bound entries in order, skipping blank-only files.
        # Phase 2: everything after the final bound prefix is chained suffix.
        view = []
        entry_i = 0
        for file_i, (path, data) in enumerate(zip(files, datas)):
            if entry_i >= len(bound):
                view.append((path, [], data.decode("utf-8")))
                continue
            if not data.decode("utf-8").strip():
                view.append((path, [], data.decode("utf-8")))
                continue
            entry = bound[entry_i]
            size = entry["prefix_bytes"]
            final = entry_i == len(bound) - 1
            if len(data) < size or (not final and len(data) != size):
                return "invalid", None, None
            prefix, rest = data[:size], data[size:]
            if not hmac.compare_digest(hashlib.sha256(prefix).hexdigest(), entry["prefix_sha256"]):
                return "invalid", None, None
            if rest and prefix and not prefix.endswith(b"\n") and not rest.startswith(b"\n"):
                return "invalid", None, None
            if rest and not rest.decode("utf-8").strip() \
                    and path != _log_path(ws) and not (
                    final and rest == b"\n" and prefix
                    and not prefix.endswith(b"\n")):
                # A fully bound segment is immutable; only the active log
                # grows. Blankness is decoded-string blankness, matching
                # the suffix scan. The one exception is the separator LF
                # after an unterminated final bound prefix, which an
                # interrupted append may leave behind before rotation.
                return "invalid", None, None
            legacy = [line for line in prefix.decode("utf-8").split("\n") if line.strip()]
            if len(legacy) != entry["records"]:
                return "invalid", None, None
            for line in legacy:
                obj = json.loads(line, object_pairs_hook=_no_dupes)
                if _legacy_payload(obj) is None or not _utf8_ok(obj):
                    return "invalid", None, None
            view.append((path, legacy, rest.decode("utf-8")))
            entry_i += 1
        if entry_i != len(bound):
            return "invalid", None, None
        prev, count, need = anchor, 0, man["chained_records_at_migration"]
        checkpoint = prev if need == 0 else None
        for _path, _legacy, rest in view:
            for line in rest.split("\n"):
                if not line.strip():
                    continue
                obj = json.loads(line)
                if not isinstance(obj, dict) or not _chain_ok(key, prev, obj):
                    return "invalid", None, None
                prev = obj["chain_mac"]
                count += 1
                if count == need:
                    checkpoint = prev
        # Every chained record currently present must authenticate, not
        # only those up to the migration-time checkpoint.
        if checkpoint is None or count < need or checkpoint != man["chained_tip_at_migration"]:
            return "invalid", None, None
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, OSError, PbzError):
        return "invalid", None, None
    return "valid", man, view


def _texts(ws, files, view):
    """Text each chain reader walks per file: the whole file, or what follows its migrated legacy prefix."""
    for i, path in enumerate(files):
        yield path, (view[i][2] if view is not None else _read_log(ws, path))


@_locked
def _require_migration(ws) -> None:
    key, usable = _migration_key(ws)
    if not usable or _migration(ws, key)[0] == "invalid":
        raise PbzError("REFUSED", MIGRATION_MISMATCH)


def _chained_syntax(line: str) -> bool:
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return False
    return isinstance(obj, dict) and all(
        isinstance(obj.get(f), str) and _CHAIN_RE.fullmatch(obj[f]) for f in ("chain_prev", "chain_mac"))


def _utf8_ok(value) -> bool:
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeError:
            return False
        return True
    if isinstance(value, dict):
        return all(_utf8_ok(k) and _utf8_ok(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_utf8_ok(v) for v in value)
    return True


def _legacy_payload(obj) -> dict | None:
    """Closed legacy payload shape: the shared validator, plus two older spellings.

    An acceptance written with verb "review" is read as "review --accept". A scope of the form
    "<closed prefix>:<text>" beside a summary that validates under that prefix's fixed scope is kept;
    review never displays the text after the prefix. Both spellings compose in one record.
    """
    if not isinstance(obj, dict) or obj.get("stage") == "UNSAFE_ACCEPTED":
        return None
    candidates = [obj]
    if obj.get("stage") == "HUMAN_ACCEPTED" and obj.get("verb") == "review":
        candidates.append({**obj, "verb": "review --accept"})
    for cand in candidates:
        clean = _validate_payload(cand, None)
        if clean is not None:
            return clean
        scope = cand.get("scope")
        if not _loose(scope) or ":" not in scope:
            continue
        for fixed in sorted(_FIXED_SCOPES):
            # The complete closed scope must match before its suffix is
            # allowed, so desktop:reload:<text> never validates as
            # desktop:open. The disclosed acceptance spelling
            # review:<text> maps to the fixed review:--accept scope.
            matched = scope.startswith(fixed + ":") or (
                fixed == "review:--accept" and cand.get("verb") == "review --accept"
                and scope.startswith("review:"))
            if matched and fixed != scope:
                clean = _validate_payload({**cand, "scope": fixed}, None)
                if clean is not None:
                    return {**clean, "scope": scope}
    return None

def migrate_legacy(ws) -> dict:
    """Bind the legacy unchained prefix of the ledger with a MAC'd manifest. Human only. Never rewrites the ledger."""
    from .cli import _is_human
    if not _is_human():
        raise PbzError("HUMAN_ONLY", "legacy evidence migration is the human's: run "
                       "`pbz review --migrate-legacy-evidence` yourself in a terminal")
    with _workspace_lock(ws):
        return _migrate_legacy(ws)


def _migrate_legacy(ws) -> dict:
    path = _manifest_path(ws)
    if _manifest_present(ws):
        key, usable = _migration_key(ws)
        state, man, _view = _migration(ws, key) if usable else ("invalid", None, None)
        if state != "valid":
            raise PbzError("REFUSED", MIGRATION_MISMATCH)
        return {"verb": "evidence", "result": "ALREADY_MIGRATED", "legacy_records": man["legacy_records"],
                "files": len(man["files"])}
    files = _log_files(ws)
    datas = [(_read_log(ws, p) or "").encode("utf-8") for p in files]
    plan, legacy, seen_chained, misplaced = [], [], False, False
    suffix: list[str] = []
    for data in datas:
        pos, end, records = 0, None, 0
        for raw in data.split(b"\n"):
            start = pos
            pos += len(raw) + 1
            line = raw.decode("utf-8")
            if not line.strip():
                continue
            if _chained_syntax(line):
                seen_chained = True
                suffix.append(line)
                if end is None:
                    end = start
                continue
            misplaced = misplaced or seen_chained
            legacy.append(line)
            records += 1
        plan.append((len(data) if end is None else end, records))
    if not legacy:
        return {"verb": "evidence", "result": "NOTHING_TO_MIGRATE", "legacy_records": 0, "files": 0}
    try:
        index = _prune_index(ws) if os.path.lexists(_index_path(ws)) else {"anchor": GENESIS}
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError, PbzError):
        raise PbzError("REFUSED", MIGRATION_REFUSED) from None
    if index["anchor"] != GENESIS or index.get("pending") or misplaced:
        raise PbzError("REFUSED", MIGRATION_REFUSED)
    for line in legacy:
        try:
            obj = json.loads(line, object_pairs_hook=_no_dupes)
            ok = _legacy_payload(obj) is not None and _utf8_ok(obj)
        except (ValueError, TypeError, RecursionError):
            ok = False
        if not ok:
            raise PbzError("REFUSED", MIGRATION_REFUSED)
    key, usable = _migration_key(ws)
    if not usable:
        raise PbzError("REFUSED", MIGRATION_REFUSED)
    prev = GENESIS
    for line in suffix:
        obj = json.loads(line)
        if not _chain_ok(key, prev, obj):
            raise PbzError("REFUSED", MIGRATION_REFUSED)
        prev = obj["chain_mac"]
    bearing = [i for i, (_end, records) in enumerate(plan) if records]
    bound = []
    for j, i in enumerate(bearing):
        size = plan[i][0] if j == len(bearing) - 1 else len(datas[i])
        bound.append({"prefix_bytes": size, "prefix_sha256": hashlib.sha256(datas[i][:size]).hexdigest(),
                      "records": plan[i][1]})
    doc = {"version": 1, "migrated_at": dt.datetime.now().replace(microsecond=0).isoformat(),
           "anchor": GENESIS, "files": bound, "legacy_records": len(legacy),
           "chained_records_at_migration": len(suffix), "chained_tip_at_migration": prev,
           "manifest_mac": "0" * 64}
    if len((json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")) > _MIGRATION_CAP:
        raise PbzError("REFUSED", MIGRATION_REFUSED)
    if key is None:
        key = dpapi.load_key(ws.private)
    doc["manifest_mac"] = _manifest_mac(key, doc)
    write_text(path, json.dumps(doc, indent=2, ensure_ascii=False) + "\n", root=_workspace_root(ws))
    return {"verb": "evidence", "result": "MIGRATED", "legacy_records": len(legacy), "files": len(bound)}


@_locked
def _chain_macs(ws, *, exclude_stages: tuple[str, ...] = ()) -> set[str]:
    """chain_mac values on a verified chain prefix before the first break, optionally excluding stages."""
    key, state, _man, view = _reader_state(ws)
    if state == "invalid":
        return set()
    prev = _anchor(ws)
    found = set()
    files = [v[0] for v in view] if view is not None else _log_files(ws)
    for _path, text in _texts(ws, files, view):
        stopped = False
        for line in (text or "").split("\n"):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                stopped = True
                break
            if not isinstance(obj, dict) or "chain_mac" not in obj:
                stopped = True
                break
            if not _chain_ok(key, prev, obj):
                stopped = True
                break
            prev = obj["chain_mac"]
            if obj.get("stage") not in exclude_stages:
                found.add(prev)
        if stopped:
            break
    return found


def _accepted_macs(ws) -> set[str]:
    """chain_mac values the fallback reader accepts before the first break,
    seeded from _anchor; beside an invalid index the GENESIS fallback can
    accept values verify_chain does not count. An invalid legacy migration or
    UNSAFE_ACCEPTED record is excluded."""
    return _chain_macs(ws, exclude_stages=("UNSAFE_ACCEPTED",))


def _index_path(ws) -> str:
    return pbz_state_path(ws, "evidence.chain.json")


def _anchor(ws) -> str:
    # One reader for the anchor: parsing and validation delegate to
    # _prune_index, so every reader sees the same document under the same
    # cap. Missing or unusable index gives GENESIS; never raises.
    try:
        if not os.path.lexists(_index_path(ws)):
            return GENESIS
        return _prune_index(ws)["anchor"]
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError, PbzError):
        return GENESIS


def _verified_tip(key, prev: str, text: str) -> str | None:
    """Last MAC when every line chains from prev. A broken or unauthenticated line returns None."""
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(obj, dict) or not _chain_ok(key, prev, obj):
            return None
        prev = obj["chain_mac"]
    return prev


def _last_mac(text: str | None) -> str | None:
    last = None
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            continue
        mac = obj.get("chain_mac") if isinstance(obj, dict) else None
        if isinstance(mac, str) and _CHAIN_RE.fullmatch(mac):
            last = mac
    return last


def _tip(ws, prefix=None) -> str:
    """Authenticate every chained record before choosing the next tip.

    Legacy unchained lines stay on disk and remain visibly BROKEN to readers.
    They cannot supply a tip; any invalid authenticated link refuses further writes.
    Beside a legacy migration manifest the migration must hold and every line after the bound
    prefixes must be a valid chained link. When requested, track whether
    the acceptance reader reaches the append point and can parse a new record there.
    """
    key, state, man, view = _reader_state(ws)
    if state != "absent":
        if state != "valid":
            raise PbzError("REFUSED", MIGRATION_MISMATCH)
        prev = man["anchor"]
        for path, legacy, rest in view:
            if prefix is not None and legacy and rest and not rest.strip() and path == _log_path(ws):
                # A bound segment has stricter rules for a blank suffix than the active log.
                prefix["check_rotation"] = True
            for line in rest.split("\n"):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except (ValueError, RecursionError):
                    raise PbzError("REFUSED", UNUSABLE) from None
                if not isinstance(obj, dict) or not _chain_ok(key, prev, obj):
                    raise PbzError("REFUSED", UNUSABLE)
                prev = obj["chain_mac"]
        return prev
    if os.path.lexists(_index_path(ws)):
        try:
            _prune_index(ws)
        except (ValueError, TypeError, UnicodeError, RecursionError, OSError, PbzError):
            raise PbzError("REFUSED", UNUSABLE) from None
    prev = _anchor(ws)
    files = _log_files(ws)
    active_path = _log_path(ws)
    for path in files:
        text = _read_log(ws, path) or ""
        lines = text.split("\n")
        if prefix is not None and path == active_path:
            prefix["separated"] = not lines[-1].strip(" \t\r")
        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                if path == active_path:
                    raise PbzError("REFUSED", UNUSABLE) from None
                if prefix is not None:
                    prefix["open"] = False
                continue  # Preserve legacy segment junk; readers still mark it BROKEN.
            if not isinstance(obj, dict) or "chain_mac" not in obj:
                if prefix is not None:
                    prefix["open"] = False
                continue
            if not _chain_ok(key, prev, obj):
                raise PbzError("REFUSED", UNUSABLE)
            prev = obj["chain_mac"]
    return prev


def _stamp(ws, entries: list[dict], prefix) -> None:
    if _manifest_present(ws):
        # Validate with the existing key first: an invalid migration must not create a key.
        prev = _tip(ws, prefix)
        key = dpapi.load_key(ws.private)
    else:
        key = dpapi.load_key(ws.private)
        prev = _tip(ws, prefix)
    for i, entry in enumerate(entries):
        clean = _nocr(entry)
        clean.pop("chain_mac", None)
        clean["chain_prev"] = prev
        clean["chain_mac"] = _mac(key, prev, clean)
        entries[i] = clean
        prev = clean["chain_mac"]


def _rotate(ws) -> str:
    """Move the active log to the next numbered segment, after the highest existing number.

    Reusing a hole left by prune would put a new segment before an older one and break the
    HMAC chain order. The active path is free afterwards.
    """
    src = _log_path(ws)
    directory = pbz_state_path(ws, "evidence.d")
    os.makedirs(directory, exist_ok=True)
    if _reparse_link(directory):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    nums = []
    try:
        names = list_names(directory)
    except OSError:
        raise PbzError("REFUSED", UNUSABLE) from None
    for name in names:
        if len(name) == 10 and name.endswith(".jsonl") and name[:4].isdigit() and name[4] == ".":
            nums.append(int(name[:4]))
    n = max(nums, default=0) + 1
    if n > 9999:
        raise PbzError("REFUSED", UNUSABLE)
    dest = os.path.join(directory, f"{n:04d}.jsonl")
    if os.path.lexists(dest):
        raise PbzError("REFUSED", UNUSABLE)
    os.replace(src, dest)
    return dest


def _newest_day(text: str) -> str | None:
    newest = None
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            continue
        ts = obj.get("ts") if isinstance(obj, dict) else None
        if isinstance(ts, str) and _TS.fullmatch(ts):
            day = ts[:10]
            if newest is None or day > newest:
                newest = day
    return newest


def _prune(ws, today: dt.date | None = None) -> dict:
    """Drop a prefix of rotated segments whose newest record is outside the ledger window.

    The anchor is written before any segment is deleted. A crash after that write leaves an
    anchor that the next prune can finish; a deleted segment without a new anchor cannot be
    verified. Undated segments stay. The active log is never pruned.
    """
    from .checks import LEDGER_DAYS
    cutoff = ((today or dt.date.today()) - dt.timedelta(days=LEDGER_DAYS)).isoformat()
    anchor = _anchor(ws)
    key = _chain_key(ws)
    doomed = []
    for path in _segment_paths(ws):
        text = _read_log(ws, path)
        if text is None:
            continue
        newest = _newest_day(text)
        if newest is None or newest >= cutoff:
            break
        verified = _verified_tip(key, anchor, text)
        if verified is None:
            break
        anchor = verified
        doomed.append(path)
    if doomed:
        write_text(_index_path(ws), json.dumps({"anchor": anchor, "pending": [os.path.basename(p) for p in doomed], "cutoff": cutoff}) + "\n", root=_workspace_root(ws))
        for path in doomed:
            try:
                os.remove(path)
            except OSError:
                raise PbzError("REFUSED", UNUSABLE) from None
        _recover_prune(ws)
    return {"verb": "evidence", "pruned_segments": len(doomed), "anchor_kept": bool(doomed)}


@_locked
def prune(ws, today: dt.date | None = None) -> dict:
    return _prune(ws, today)


@_locked
def verify_chain(ws) -> dict:
    """Recompute the HMAC chain across rotated segments and the active log.

    Beside a valid legacy migration manifest the bound legacy prefixes are skipped and reported.
    """
    key, state, man, view = _reader_state(ws)
    if state == "invalid":
        return {"verb": "evidence", "chain": "BROKEN", "reason": "LEGACY_MIGRATION_MISMATCH", "records": 0}
    try:
        prev = _prune_index(ws)["anchor"] if os.path.lexists(_index_path(ws)) else GENESIS
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError, PbzError):
        return {"verb": "evidence", "chain": "BROKEN", "reason": "MISMATCH", "records": 0}
    chained = 0
    files = [v[0] for v in view] if view is not None else _log_files(ws)
    for _path, text in _texts(ws, files, view):
        for line in (text or "").split("\n"):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                return {"verb": "evidence", "chain": "BROKEN", "reason": "UNCHAINED", "records": chained}
            if not isinstance(obj, dict) or "chain_mac" not in obj:
                return {"verb": "evidence", "chain": "BROKEN", "reason": "UNCHAINED", "records": chained}
            if not _chain_ok(key, prev, obj):
                reason = "NO_KEY" if key is None else "MISMATCH"
                return {"verb": "evidence", "chain": "BROKEN", "reason": reason, "records": chained}
            prev = obj["chain_mac"]
            chained += 1
    if state == "valid":
        return {"verb": "evidence", "chain": "OK", "records": chained, "files": len(files),
                "legacy_records": man["legacy_records"], "legacy_migrated": True}
    return {"verb": "evidence", "chain": "OK", "records": chained, "files": len(files)}


@_locked
def _append_lines(ws, entries: list[dict]) -> tuple[set[str], set[str]] | None:
    """One checked append for the whole batch. A file already over 1 MiB is refused.

    A batch that would cross the cap rotates the active log into a numbered segment first,
    then writes the batch into a new active log. The HMAC chain continues across that split.
    """
    if not entries:
        return
    prefix = {"open": True, "separated": True, "check_rotation": False}
    _stamp(ws, entries, prefix)
    text = "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in entries)
    if len(text.encode("utf-8")) > LOG_CAP:
        raise PbzError("REFUSED", OVER_CAP)
    path = _log_path(ws)
    root = _workspace_root(ws)
    # _stamp proved any migration valid. A migrated legacy prefix without a final LF gets one
    # separator, counted in the cap; a rotated new active log never gets it.
    sep = ""
    rotated = False
    migrated = _manifest_present(ws)
    if migrated:
        active = _read_log(ws) or ""
        if active and not active.endswith("\n"):
            sep = "\n"
    try:
        append_checked(path, sep + text, root=root, max_bytes=LOG_CAP)
    except PbzError as err:
        if not (err.code == "REFUSED" and err.detail == SIZE_CAP and os.path.lexists(path)):
            raise _io_error(err) from None
        try:
            size = os.path.getsize(path)
        except OSError:
            raise PbzError("REFUSED", OVER_CAP) from None
        if size > LOG_CAP:
            raise PbzError("REFUSED", OVER_CAP) from None
        _rotate(ws)
        rotated = True
        prefix["separated"] = True
        try:
            append_checked(path, text, root=root, max_bytes=LOG_CAP)
        except PbzError as err2:
            raise _io_error(err2) from None
        except OSError:
            raise PbzError("REFUSED", UNUSABLE) from None
    except OSError:
        raise PbzError("REFUSED", UNUSABLE) from None
    try:
        pruned = _prune(ws)
    except (PbzError, OSError):
        # Let the acceptance reader resolve the state after a partial prune.
        return None
    # A removed segment can change whether the reader reaches the appended records.
    if pruned and pruned["pruned_segments"]:
        return None
    if migrated and ((rotated and prefix["check_rotation"]) or (pruned and pruned["anchor_kept"])):
        return None
    if not (prefix["open"] and prefix["separated"]):
        return set(), set()
    return ({entry["chain_mac"] for entry in entries if entry.get("stage") != "UNSAFE_ACCEPTED"},
            {entry["chain_mac"] for entry in entries})


def _controls(value: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in value)


def _loose(value) -> bool:
    return isinstance(value, str) and len(value) <= _LOOSE and not _controls(value)


def _nn(value) -> bool:
    return type(value) is int and value >= 0


def _bool(value) -> bool:
    return type(value) is bool


def _canonical_ts(value) -> str | None:
    if not isinstance(value, str) or not _TS.fullmatch(value):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is not None or parsed.microsecond:
        return None
    rendered = parsed.replace(microsecond=0).isoformat()
    return rendered if rendered == value else None


def _components(value, *, synth: bool = False) -> set[str] | None:
    """Scope pieces a companion field may produce, including the null `?` / `None` fallbacks."""
    if value is None:
        return {"?", "None"}
    if synth:
        from .synthtest import NAME_RE
        if not isinstance(value, str) or not NAME_RE.fullmatch(value):
            return None
        return {value}
    if not _loose(value):
        return None
    return {value}


def _count_map(value) -> bool:
    if not isinstance(value, dict):
        return False
    for key, count in value.items():
        if not isinstance(key, str) or _verdict(key) != key or not _nn(count):
            return False
    return True


def _scope_is(scope, expected: str) -> bool:
    return isinstance(scope, str) and len(scope) <= _LOOSE and scope == expected


def _joined(scope, prefix: str, parts: list[set[str]]) -> bool:
    if not isinstance(scope, str) or len(scope) > _LOOSE:
        return False
    choices: list[tuple[str, ...]] = [()]
    for part in parts:
        choices = [acc + (piece,) for acc in choices for piece in part]
    for pieces in choices:
        if scope == prefix + ":".join(pieces):
            return True
    return False


def _closed_str(value, allowed) -> bool:
    """True when value is a str that belongs to allowed. Never hashes a non-str."""
    return isinstance(value, str) and value in allowed


def _tom_flag(value) -> bool:
    """BOUND summary.tom is an actual bool or null — not 0/1/0.0."""
    return value is True or value is False or value is None


def _summary_scope(verb: str, stage: str, scope, summary: dict) -> str | None:
    """Return the scope to keep when the whole summary matches one emitted shape, else None."""
    if not isinstance(summary, dict):
        return None
    try:
        keys = set(summary)
    except TypeError:
        return None
    if stage == "PARSED" and verb == "validate" and keys == {"errors", "warnings", "outcome"}:
        if (_nn(summary.get("errors")) and _nn(summary.get("warnings"))
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _verdict(summary["outcome"]) == summary["outcome"]):
            return "validate" if _scope_is(scope, "validate") else None
    if (stage == "BOUND" and verb in ("push", "review --refresh-bound")
            and (keys == {"result", "errors", "tom", "validation", "outcome"}
                 or (verb == "push" and keys == {"result", "errors", "tom", "validation", "outcome", "unsafe_waivers"}))):
        from .mirror import valid_unsafe_waivers
        waivers_ok = ("unsafe_waivers" not in keys
                      or valid_unsafe_waivers(summary.get("unsafe_waivers")) is not None)
        validation = summary.get("validation")
        ok_val = (isinstance(validation, dict)
                  and set(validation) == {"tom", "report_schema"}
                  and _closed_str(validation.get("tom"), _VALIDATION)
                  and _closed_str(validation.get("report_schema"), _VALIDATION))
        allowed = ({"PUSHED", "DRY_RUN_OK", "INVALID"} if verb == "push"
                   else {"REFRESHED", "INVALID"})
        if (waivers_ok and ok_val and _closed_str(summary.get("result"), allowed)
                and _nn(summary.get("errors"))
                and _tom_flag(summary.get("tom"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _scope_is(scope, "push")):
            return "push"
    if stage == "LOADED" and keys == {"action", "ready", "outcome"}:
        action = summary.get("action")
        if (_closed_str(action, {"open", "reload"}) and _bool(summary.get("ready"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})):
            if action == "open" and verb == "desktop open" and _scope_is(scope, "desktop:open"):
                return "desktop:open"
            if action == "reload" and verb in ("desktop reload", "push") and _scope_is(scope, "desktop:reload"):
                return "desktop:reload"
    if (stage == "EXECUTED" and keys == {"outcome", "status", "executed"}
            and summary.get("executed") is False
            and _closed_str(summary.get("status"), {_verdict(summary.get("status"))})
            and _verdict(summary["status"]) == summary["status"]
            and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
            and _verdict(summary["outcome"]) == summary["outcome"]
            and verb in ("health", "check", "snapshot compare", "snapshot save", "smoke")):
        expected = verb.replace(" ", ":", 1)
        return expected if _scope_is(scope, expected) else None
    if stage == "EXECUTED" and verb == "health" and keys == {"health_errors", "unprocessed_tables", "outcome", "executed"}:
        if (_nn(summary.get("health_errors")) and _nn(summary.get("unprocessed_tables"))
                and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _scope_is(scope, "health")):
            return "health"
    if stage == "EXECUTED" and verb == "check" and keys == {"checks", "ids", "outcome", "executed"}:
        ids = summary.get("ids")
        ids_ok = isinstance(ids, list) and len(ids) <= 50 and all(item is None or _loose(item) for item in ids)
        if (_count_map(summary.get("checks")) and ids_ok and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _scope_is(scope, "check")):
            return "check"
    if stage == "EXECUTED" and verb == "check" and keys == {"id", "status", "outcome", "executed"}:
        pieces = _components(summary.get("id"))
        if (pieces is not None and _closed_str(summary.get("status"), {_verdict(summary.get("status"))})
                and _verdict(summary["status"]) == summary["status"] and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _joined(scope, "check:", [pieces])):
            return scope
    if stage == "EXECUTED" and verb == "snapshot compare" and keys == {"snapshot", "queries", "outcome", "executed"}:
        if (_components(summary.get("snapshot")) is not None and _count_map(summary.get("queries"))
                and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _scope_is(scope, "snapshot:compare")):
            return "snapshot:compare"
    if stage == "EXECUTED" and verb == "snapshot compare" and keys == {"snapshot", "id", "result", "outcome", "executed"}:
        snaps = _components(summary.get("snapshot"))
        ids = _components(summary.get("id"))
        if (snaps is not None and ids is not None
                and _closed_str(summary.get("result"), {_verdict(summary.get("result"))})
                and _verdict(summary["result"]) == summary["result"]
                and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _joined(scope, "snapshot:", [snaps, ids])):
            return scope
    if stage == "EXECUTED" and verb == "smoke" and keys == {"smoke", "partial_filters", "outcome", "executed"}:
        if (_count_map(summary.get("smoke")) and _bool(summary.get("partial_filters"))
                and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _scope_is(scope, "smoke")):
            return "smoke"
    if (stage == "EXECUTED" and verb == "smoke"
            and keys == {"page", "smoke", "partial_filters", "coverage", "outcome", "executed"}):
        pages = _components(summary.get("page"))
        if (pages is not None and _count_map(summary.get("smoke")) and _bool(summary.get("partial_filters"))
                and summary.get("coverage") == "QUERY_ONLY" and _bool(summary.get("executed"))
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _joined(scope, "smoke:", [pages])):
            return scope
    if stage == "SYNTHETIC" and verb == "synth-test run" and keys == {"test", "result", "outcome"}:
        names = _components(summary.get("test"), synth=True)
        if (names is not None and _closed_str(summary.get("result"), _SYNTH_RESULTS)
                and _verdict(summary.get("outcome")) == summary.get("outcome")
                and _closed_str(summary.get("outcome"), {_verdict(summary.get("outcome"))})
                and _joined(scope, "synth-test:", [names])):
            return scope
    if stage == "HANDOFF" and verb == "handoff" and keys == {"file", "outcome"}:
        if (summary.get("file") == "HANDOFF.md" and summary.get("outcome") == "GENERATED"
                and _scope_is(scope, "handoff")):
            return "handoff"
    if (stage in ("HUMAN_ACCEPTED", "UNSAFE_ACCEPTED") and verb == "review --accept" and keys == {"accepted"}
            and summary.get("accepted") is True):
        if scope is None or _scope_is(scope, "review:--accept"):
            return "review:--accept"
    if (stage == "STATIC_CONTRACT" and verb == "interactions"
            and keys == {"ids", "counts", "spec_digest", "outcome", "executed", "native_executed"}):
        ids = summary.get("ids")
        digest = summary.get("spec_digest")
        ids_ok = isinstance(ids, list) and len(ids) <= 50 and all(item is None or _loose(item) for item in ids)
        if (ids_ok and _count_map(summary.get("counts"))
                and isinstance(digest, str) and re.fullmatch(r"s[0-9a-f]{12}", digest)
                and summary.get("outcome") == "INCOMPLETE"
                and summary.get("executed") is False and summary.get("native_executed") is False
                and _scope_is(scope, "interactions")):
            return "interactions"
    return None


def _validate_payload(obj: dict, project_name: str | None) -> dict | None:
    """Closed payload shape shared by chained and legacy records.

    project_name None means any project satisfying the loose bound with a
    non-empty stripped value (migration is workspace-wide); otherwise the
    project must match exactly. Unknown fields are not copied.
    """
    try:
        extras = set(obj) - _TOP
    except TypeError:
        return None
    if extras or any(key not in obj for key in _TOP - {"scope"}):
        return None
    verb, stage = obj.get("verb"), obj.get("stage")
    project = obj.get("project")
    if project_name is None:
        if not _loose(project) or not project.strip():
            return None
    elif project != project_name:
        return None
    if (not isinstance(verb, str) or verb not in _VERBS
            or not isinstance(stage, str) or stage not in STAGES):
        return None
    ts = _canonical_ts(obj.get("ts"))
    if ts is None or not _MREV.fullmatch(str(obj.get("mirror_rev", ""))) or not _RREV.fullmatch(str(obj.get("real_rev", ""))):
        return None
    summary = obj.get("summary")
    if not isinstance(summary, dict):
        return None
    scope = _summary_scope(verb, stage, obj.get("scope"), summary)
    if scope is None:
        return None
    return {"ts": ts, "project": obj["project"], "verb": verb, "mirror_rev": obj["mirror_rev"],
            "real_rev": obj["real_rev"], "stage": stage, "scope": scope, "summary": summary}


def _validate_record(obj: dict, project_name: str) -> dict | None:
    """Whole-record closed shape. Unknown fields are not copied. None means skip."""
    if not isinstance(obj, dict):
        return None
    mac, prev = obj.get("chain_mac"), obj.get("chain_prev")
    if not (isinstance(mac, str) and _CHAIN_RE.fullmatch(mac)
            and isinstance(prev, str) and _CHAIN_RE.fullmatch(prev)):
        return None
    obj = {k: v for k, v in obj.items() if k not in ("chain_mac", "chain_prev")}
    return _validate_payload(obj, project_name)


@_locked
def _load_entries(ws, project) -> tuple[list[dict], int]:
    """Validated chained records for this project. Migrated legacy records are never included."""
    entries, skipped, _state = _scan_entries(ws, project)
    return [e for e in entries if not e.get("_legacy_migrated")], skipped


@_locked
def _review_entries(ws, project) -> tuple[list[dict], int, str]:
    return _scan_entries(ws, project)


def _scan_entries(ws, project) -> tuple[list[dict], int, str]:
    """(entries, skipped, state) with state absent, unmigrated, valid or invalid.

    Migrated legacy records come first, marked with "_legacy_migrated": True after validation. The
    marker is not a payload field, so no ledger line can carry it through validation.
    """
    entries: list[dict] = []
    skipped = 0
    if _manifest_present(ws):
        key, usable = _migration_key(ws)
        state, man, view = _migration(ws, key) if usable else ("invalid", None, None)
        if state == "invalid":
            return [], 1, "invalid"
        files = [v[0] for v in view]
        prev = man["anchor"]
        for _path, lines, _rest in view:
            for line in lines:
                try:
                    clean = _legacy_payload(json.loads(line, object_pairs_hook=_no_dupes))
                except (ValueError, TypeError, RecursionError):
                    clean = None
                if clean is None:
                    skipped += 1
                elif clean["project"] == project.name:
                    entries.append({**clean, "_legacy_migrated": True})
    else:
        state, view = "unmigrated", None
        files = _log_files(ws)
        if not files:
            return [], 0, "absent"
        key = _chain_key(ws)
        prev = _anchor(ws)
    broken = False
    # JSONL delimiter is LF only — do not use splitlines() (it splits on U+2028/U+2029).
    for _path, text in _texts(ws, files, view):
        if text is None:
            continue
        for line in text.split("\n"):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                broken = True
                skipped += 1
                continue
            if not isinstance(obj, dict) or "chain_mac" not in obj:
                broken = True
                skipped += 1
                continue
            linked = False
            if not broken and "chain_mac" in obj:
                if _chain_ok(key, prev, obj):
                    prev = obj["chain_mac"]
                    linked = True
                else:
                    broken = True
            other = obj.get("project")
            if not isinstance(other, str):
                skipped += 1
                continue
            if other != project.name:
                continue
            # A line verify_chain would skip or reject does not count, even if the shape is valid.
            if not linked:
                skipped += 1
                continue
            try:
                clean = _validate_record(obj, project.name)
            except (TypeError, ValueError, RecursionError):
                skipped += 1
                continue
            if clean is None:
                skipped += 1
                continue
            entries.append(clean)
    return entries, skipped, state


# ---------------------------------------------------------------- recording

def _verdict(value) -> str:
    value = str(value).upper()
    allowed = {"PASS", "FAIL", "ERROR", "EMPTY", "UNSUPPORTED", "BUDGET", "SAME", "DIFF", "NEW", "MISSING",
               "STALE_DATA", "OK", "N/A", "PUSHED", "DRY_RUN_OK", "INVALID", "RELOADED", "RELOAD_FAILED",
               "ENGINE_UNAVAILABLE", "DESKTOP_DIRTY", "DESKTOP_STATE_UNKNOWN", "NOT_READY", "TIMEOUT",
               "INCOMPLETE", "BLOCKED", "GENERATED", "UNKNOWN", "PROTOCOL_ERROR",
               "MATCH", "MISMATCH", "DEFAULT_UNRESOLVED", "MISSING_ID", "RUNTIME_ONLY", "LEGACY", "REFRESHED",
               "UNKNOWN_TYPE", "REFUSED", "STATIC_ONLY"}
    if value in allowed:
        return value
    # Engine error classes are closed-vocabulary, never arbitrary diagnostic text.
    if value.startswith("ERROR:") and value[6:] in {"SYNTAX", "UNKNOWN_OBJECT", "TYPE_MISMATCH", "CONVERSION",
            "CIRCULAR", "DUPLICATE_KEY", "TIMEOUT", "ENGINE_UNAVAILABLE", "BAD_REQUEST", "OTHER"}:
        return value
    return "UNKNOWN"


def _counts(items, key="status") -> dict:
    out: dict = {}
    for it in items or []:
        if isinstance(it, dict):
            v = _verdict(it.get(key, "UNKNOWN"))
            out[v] = out.get(v, 0) + 1
    return out


def _outcome(statuses: list[str], empty: str = "INCOMPLETE") -> str:
    statuses = [_verdict(x) for x in statuses]
    if not statuses:
        return empty
    if any(x in ("FAIL", "ERROR", "PROTOCOL_ERROR", "INVALID", "DIFF", "RELOAD_FAILED") or x.startswith("ERROR:") for x in statuses):
        return "FAIL"
    if any(x in ("BUDGET", "ENGINE_UNAVAILABLE", "DESKTOP_DIRTY", "DESKTOP_STATE_UNKNOWN") for x in statuses):
        return "BLOCKED"
    if any(x not in ("PASS", "OK", "SAME", "RELOADED", "N/A") for x in statuses):
        return "INCOMPLETE"
    return "PASS"


def _smoke_partial(rows) -> bool:
    return any(isinstance(r, dict) and (r.get("coverage") == "PARTIAL" or bool(r.get("note"))) for r in rows)


def _smoke_counts(summary, visuals) -> dict:
    """Flatten executed / not_executed buckets, or a legacy status->count map, into verdict counts."""
    if isinstance(summary, dict) and {"executed", "not_executed"} & set(summary):
        counts: dict = {}
        for part in ("executed", "not_executed"):
            bucket = summary.get(part)
            if isinstance(bucket, dict):
                for k, v in bucket.items():
                    if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                        key = _verdict(k)
                        counts[key] = counts.get(key, 0) + v
        return counts
    if isinstance(summary, dict) and summary and all(isinstance(v, int) and not isinstance(v, bool) for v in summary.values()):
        return {_verdict(k): v for k, v in summary.items() if v > 0}
    return _counts(visuals)


def _reload_ready(value) -> bool:
    if isinstance(value, str):
        return value == "RELOADED"
    return isinstance(value, dict) and (value.get("ok") is True or value.get("result") == "RELOADED")


def _bound_summary(findings, result: str) -> dict:
    """One BOUND summary shape for push and refresh, so outcomes cannot drift."""
    f = findings or []
    errors = sum(1 for x in f if x.get("severity") == "error")
    codes = {str(x.get("code", "")) for x in f}
    tom_failed = any(str(x.get("code", "")).startswith(("TOM_", "TMDL_")) and
                     x.get("severity") == "error" for x in f)
    tom = "FAIL" if tom_failed else "PASS" if "TOM_PASSED" in codes else "NOT_RUN"
    schema = "PASS" if "REPORT_SCHEMA_PASSED" in codes else "FAIL" if any(
        x.get("code") == "PBIR" and x.get("severity") == "error" for x in f) else "NOT_RUN"
    return {"result": result, "errors": errors,
            "tom": True if tom == "PASS" else False if tom == "FAIL" else None,
            "validation": {"tom": tom, "report_schema": schema},
            "outcome": "FAIL" if errors or result == "INVALID" else
                       "PASS" if tom == schema == "PASS" else "INCOMPLETE"}


def summarize(verb: str, action: str | None, out: dict) -> tuple[str, dict] | None:
    """Summaries contain only outcomes, object/check identifiers and coarse counts."""
    if not isinstance(out, dict):
        return None
    # `pbz check --validate-only` proves nothing about the model; do not append a line.
    if verb == "check" and (action in ("validate", "validate-only") or str(out.get("verb") or "") == "check validate"):
        return None
    row_key = {"validate": "findings", "push": "findings", "check": "results",
               "snapshot": "queries", "smoke": "visuals", "interactions": "results"}.get(verb)
    if row_key:
        rows = out.get(row_key, [])
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return None
    blocked = out.get("status") or out.get("error") or out.get("class")
    if verb == "validate":
        f = out.get("findings") or []
        errors = sum(1 for x in f if x.get("severity") == "error")
        return "PARSED", {"errors": errors, "warnings": sum(1 for x in f if x.get("severity") == "warning"),
                          "outcome": "FAIL" if errors or out.get("ok") is False else "PASS"}
    if verb == "push" and out.get("result") in ("PUSHED", "DRY_RUN_OK", "INVALID"):
        summary = _bound_summary(out.get("findings") or [], out["result"])
        from .mirror import valid_unsafe_waivers
        waivers = valid_unsafe_waivers(out.get("unsafe_waivers"))
        if waivers is not None:
            summary["unsafe_waivers"] = waivers
        return "BOUND", summary
    if verb == "desktop" and action in ("open", "reload"):
        ready = (_reload_ready(out.get("reload")) if action == "reload" else out.get("engine") == "READY")
        return "LOADED", {"action": action, "ready": ready,
                          "outcome": "PASS" if ready else _outcome([str(blocked or out.get("result") or "NOT_READY")])}
    if verb in ("health", "check", "snapshot", "smoke") and blocked in ("BUDGET", "ENGINE_UNAVAILABLE", "UNSUPPORTED"):
        return "EXECUTED", {"outcome": _outcome([blocked]), "status": blocked, "executed": False}
    if verb == "health" and out.get("status") in ("ERROR", "FAIL"):
        return "EXECUTED", {"outcome": "FAIL", "status": out["status"], "executed": False}
    if out.get("ok") is False:
        return None
    if verb == "health":
        if out.get("status") in ("ERROR", "FAIL"):
            return "EXECUTED", {"outcome": "FAIL", "status": out["status"], "executed": False}
        unprocessed = out.get("unprocessed_tables", [])
        if not isinstance(unprocessed, list):
            return None
        counts = []
        for key in ("errors", "objects_in_error"):
            if key in out:
                value = out[key]
                if not isinstance(value, list) and not (type(value) is int and value >= 0):
                    return None
                counts.append(len(value) if isinstance(value, list) else value)
        count = max(counts, default=0)
        return "EXECUTED", {"health_errors": count, "unprocessed_tables": len(unprocessed),
                            "outcome": "FAIL" if count else "INCOMPLETE" if unprocessed else "PASS", "executed": True}
    if verb == "check":
        res = out.get("results") or []
        return "EXECUTED", {"checks": _counts(res), "ids": [r.get("id") for r in res if isinstance(r, dict)][:50],
                            "outcome": _outcome([r.get("status", "UNKNOWN") for r in res]), "executed": bool(res)}
    if verb == "snapshot" and action == "compare":
        res = out.get("queries") or []
        return "EXECUTED", {"snapshot": out.get("name"), "queries": _counts(res, "result"),
                            "outcome": _outcome([r.get("result", "UNKNOWN") for r in res]), "executed": bool(res)}
    if verb == "smoke":
        counts = _smoke_counts(out.get("summary"), out.get("visuals"))
        rows = out.get("visuals") or []
        base = _outcome(list(counts))
        # Partial coverage must not aggregate to PASS even when every executed status is OK.
        if base == "PASS" and _smoke_partial(rows):
            base = "INCOMPLETE"
        return "EXECUTED", {"smoke": counts, "partial_filters": _smoke_partial(rows),
                            "outcome": base, "executed": bool(counts)}
    if verb == "synth-test" and action == "run":
        result = out.get("result")
        # Only closed engine error classes (see _verdict) like "ERROR:SYNTAX" canonicalize to "ERROR";
        # unknown or malformed ERROR forms stay as-is so record() refuses them.
        if isinstance(result, str) and result.startswith("ERROR:") and _verdict(result) == result:
            result = "ERROR"
        return "SYNTHETIC", {"test": out.get("name"), "result": result,
                             "outcome": _outcome([str(out.get("result", "UNKNOWN"))])}
    if verb == "handoff" and out.get("file") and out.get("result") != "NOTHING_NEW":
        return "HANDOFF", {"file": "HANDOFF.md", "outcome": "GENERATED"}
    if verb == "interactions" and out.get("stage") == "STATIC_CONTRACT":
        res = out.get("results", [])
        counts: dict = {}
        for row in res:
            status = row.get("status")
            if not isinstance(status, str) or status not in _STATIC_RESULTS:
                status = "UNKNOWN"
            counts[status] = counts.get(status, 0) + 1
        digest = out.get("spec_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"s[0-9a-f]{12}", digest):
            return None
        return "STATIC_CONTRACT", {
            "ids": [r.get("id") for r in res][:50],
            "counts": counts,
            "spec_digest": digest,
            "outcome": "INCOMPLETE",
            "executed": False,
            "native_executed": False,
        }
    return None


def _scoped_summaries(verb: str, action: str | None, out: dict) -> list[tuple[str, str, dict]]:
    base = summarize(verb, action, out)
    if base is None:
        return []
    stage, summary = base
    if verb == "check" and out.get("results"):
        if not isinstance(out["results"], list) or not all(isinstance(r, dict) for r in out["results"]):
            return []
        return [(stage, "check:" + str(r.get("id", "?")),
                 {"id": r.get("id"), "status": _verdict(r.get("status", "UNKNOWN")),
                  "outcome": _outcome([r.get("status", "UNKNOWN")]),
                  "executed": r.get("status") not in ("BUDGET", "UNSUPPORTED")})
                for r in out["results"] if isinstance(r, dict)]
    if verb == "snapshot" and out.get("queries"):
        if not isinstance(out["queries"], list) or not all(isinstance(r, dict) for r in out["queries"]):
            return []
        return [(stage, "snapshot:" + str(out.get("name", "?")) + ":" + str(r.get("id", "?")),
                 {"snapshot": out.get("name"), "id": r.get("id"), "result": _verdict(r.get("result", "UNKNOWN")),
                  "outcome": _outcome([r.get("result", "UNKNOWN")]), "executed": True})
                for r in out["queries"] if isinstance(r, dict)]
    if verb == "smoke" and out.get("visuals"):
        pages: dict[str, list] = {}
        if not isinstance(out["visuals"], list) or not all(isinstance(r, dict) for r in out["visuals"]):
            return []
        for r in out["visuals"]:
            pages.setdefault(str(r.get("page", "?")), []).append(r)
        return [(stage, "smoke:" + page,
                 {"page": page, "smoke": _counts(rows), "partial_filters": _smoke_partial(rows),
                  "coverage": "QUERY_ONLY", "outcome": (
                      "INCOMPLETE" if _smoke_partial(rows) and
                      _outcome([r.get("status", "UNKNOWN") for r in rows]) == "PASS" else
                      _outcome([r.get("status", "UNKNOWN") for r in rows])), "executed": True})
                for page, rows in pages.items()]
    if verb == "synth-test" and action == "run":
        # One scope per golden name so two tests on the same revision do not collapse together.
        return [(stage, "synth-test:" + str(out.get("name") or "?"), summary)]
    events = [(stage, verb + (":" + action if action else ""), summary)]
    if verb == "push" and out.get("result") == "PUSHED" and "reload" in out:
        ready = _reload_ready(out["reload"])
        events.append(("LOADED", "desktop:reload", {"action": "reload", "ready": ready,
                      "outcome": "PASS" if ready else _outcome([str(out["reload"])])}))
    return events


def record(ws, project, verb: str, action: str | None, out: dict) -> None:
    if verb == "interactions" and action == "check":
        # The CLI passes the action; evidence stores the bare interactions verb and scope.
        action = None
    events = _scoped_summaries(verb, action, out)
    if not events or project is None:
        return
    if _manifest_present(ws):
        # An invalid migration refuses here, before any fingerprint failure could swallow it.
        _require_migration(ws)
    try:
        shared = {"ts": dt.datetime.now().replace(microsecond=0).isoformat(), "project": project.name,
                  "verb": verb + (f" {action}" if action else ""), "mirror_rev": mirror_rev(ws, project),
                  "real_rev": real_rev(ws, project)}
    except (OSError, ValueError, PbzError):
        return
    lines = []
    for stage, scope, summary in events:
        line = {**shared, "stage": stage, "scope": scope, "summary": summary}
        if _validate_payload(line, project.name) is None:
            raise PbzError("REFUSED", "UNUSABLE")
        lines.append(line)
    _append_lines(ws, lines)


def _refresh_state(ws, project):
    """Live refresh preconditions. Returns (revisions, expected mirrored inventory).

    Fail-closed: pending recovery, excluded mirror additions, pending mirror
    edits, real drift against the manifest, and pending staged visuals or
    images all refuse. Refresh binds saved files only, never unpushed edits
    or unsaved Desktop state.
    """
    from . import mirror
    man = mirror.load_manifest(ws, project)
    if not man:
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    if mirror.pending_recovery(ws, project):
        raise PbzError("REFUSED", "pending recovery; resolve it before refreshing bound evidence")
    if mirror.excluded_mirror_additions(ws, project):
        raise PbzError("REFUSED", "files under excluded directories are not part of the model")
    if any(mirror.mirror_changes(ws, project, man).values()):
        raise PbzError("REFUSED", "mirror has unpushed edits; push or preflight binds them, "
                                  "refresh binds saved files only")
    expected = {rel: info.get("real") for rel, info in (man.get("files") or {}).items()}
    live = {rel: file_sha(path) for rel, path in mirror.project_files(project, ws)}
    if live != expected:
        raise PbzError("REFUSED", "real files differ from the pulled manifest; "
                                  "run `pbz pull` first, then refresh")
    report_json = os.path.join(project.report_dir, "definition", "report.json")
    text = read_text(report_json)[0] if os.path.exists(report_json) else ""
    pkgs, imgs_new = mirror._pending_resources(ws, project, text)
    if pkgs or imgs_new:
        raise PbzError("REFUSED", "pending staged visuals or images; push before "
                                  "refreshing bound evidence")
    return (mirror_rev(ws, project), real_rev(ws, project)), expected


def refresh_bound(ws, project) -> dict:
    """Revalidate the saved files and record BOUND at the current revision.

    For Desktop rewrites followed by pull, where no push is needed and push
    would return NOTHING_TO_PUSH. Never touches HUMAN_ACCEPTED: acceptance
    stays bound to the revision the human accepted. Returns bound_refresh
    metadata with result REFRESHED, UNCHANGED, or INVALID; every refusal
    raises PbzError and appends nothing.
    """
    from . import mirror
    if _manifest_present(ws):
        _require_migration(ws)
    revs, expected = _refresh_state(ws, project)
    entries, _skipped = _load_entries(ws, project)
    latest = None
    for entry in entries:
        if entry.get("stage") == "BOUND" and entry.get("scope") == "push":
            latest = entry
    previous = ({"mirror": latest["mirror_rev"], "real": latest["real_rev"]}
                if latest is not None else None)
    revision = {"mirror": revs[0], "real": revs[1]}
    same_revision = (latest is not None
                     and (latest["mirror_rev"], latest["real_rev"]) == revs)
    if same_revision and latest["summary"].get("outcome") in ("PASS", "FAIL"):
        summary = latest["summary"]
        return {"result": "UNCHANGED", "previous": previous, "revision": revision,
                "errors": summary["errors"], "validation": summary["validation"],
                "outcome": summary["outcome"]}
    out = mirror.preflight(ws, project, expected_inventory=expected)
    result = out.get("result") if isinstance(out, dict) else None
    findings = out.get("findings") if isinstance(out, dict) else None
    if result not in ("PREFLIGHT_OK", "INVALID") or not isinstance(findings, list) \
            or not all(isinstance(f, dict) for f in findings):
        code = _verdict(result) if isinstance(result, str) else "UNKNOWN"
        raise PbzError("REFUSED", f"bound refresh refused ({code}); nothing recorded")
    summary = _bound_summary(findings, "REFRESHED" if result == "PREFLIGHT_OK" else "INVALID")
    # Post-validation consistency: live state must still match the captured
    # revision and inventory, or the verdict binds the wrong bytes.
    revs_after, expected_after = _refresh_state(ws, project)
    if revs_after != revs or expected_after != expected:
        raise PbzError("REFUSED", "project files changed during validation; "
                                  "pull and retry")
    if same_revision and latest["summary"].get("outcome") == "INCOMPLETE" and all(
            summary[key] == latest["summary"].get(key)
            for key in ("errors", "tom", "validation", "outcome")):
        return {"result": "UNCHANGED", "previous": previous, "revision": revision,
                "errors": summary["errors"], "validation": summary["validation"],
                "outcome": summary["outcome"]}
    entry = {"ts": dt.datetime.now().replace(microsecond=0).isoformat(),
             "project": project.name, "verb": "review --refresh-bound",
             "stage": "BOUND", "scope": "push",
             "mirror_rev": revs[0], "real_rev": revs[1], "summary": summary}
    _append_lines(ws, [entry])
    return {"result": summary["result"], "previous": previous, "revision": revision,
            "errors": summary["errors"], "validation": summary["validation"],
            "outcome": summary["outcome"]}


# ---------------------------------------------------------------- release classes

def classify(rec: dict, side: str) -> str:
    if side == "report":
        return "REPORT_ONLY"
    kind = rec.get("kind", "")
    if kind in ("role", "tablePermission", "columnPermission", "member") or "role" in str(rec.get("file", "")).lower():
        return "SECURITY_REVIEW"
    if kind in ("partition", "expression", "refreshPolicy", "dataSource", "parameter"):
        return "REFRESH_REQUIRED"
    parts = {p.get("part", "") for p in rec.get("expressions") or []}
    props = {p.get("prop", "").rsplit(".", 1)[-1] for p in rec.get("props") or []}
    if any("partition" in p or p.endswith("source") for p in parts) or "sourceColumn" in props or "refreshPolicy" in props:
        return "REFRESH_REQUIRED"
    if kind == "table" and rec.get("status") in ("added", "removed"):
        return "REFRESH_REQUIRED"
    if kind == "column" and rec.get("status") in ("added", "removed") and not parts:
        return "REFRESH_REQUIRED"
    if kind == "relationship" or (kind in ("column", "table") and parts) or kind in ("calculationGroup", "calculationItem"):
        return "RECALC_REQUIRED"
    if kind in ("measure", "function") and (parts or rec.get("status") in ("added", "removed", "renamed", "moved")):
        return "LOGIC"
    if props or rec.get("description") or rec.get("annotations") or rec.get("status") in ("renamed", "moved"):
        return "METADATA_ONLY"
    return "UNKNOWN"


NEXT = {
    "SECURITY_REVIEW": "a human reviews role, RLS and OLS changes; test roles in Desktop (View as)",
    "REFRESH_REQUIRED": "after push: refresh in Desktop (the user's Refresh button), then pbz health",
    "RECALC_REQUIRED": "after push: pbz desktop open, pbz refresh (recalculates), pbz health",
    "LOGIC": "pbz check (compiles, then equal / additive checks), pbz snapshot compare, pbz synth test run",
    "METADATA_ONLY": "pbz validate and push are enough",
    "REPORT_ONLY": "pbz push --reload, pbz smoke --page <page>, then the user's visual review (pbz handoff)",
    "UNKNOWN": "inspect the change by hand",
}


# ---------------------------------------------------------------- review

def _status(e: dict | None, cur_m: str, cur_r: str, pending: bool, stage: str,
            edits_unknown: bool = False) -> str:
    if e is None:
        return "NOT_RUN"
    if e.get("mirror_rev") != cur_m:
        return "STALE"
    if stage == "PARSED":
        return "CURRENT"
    if e.get("real_rev") != cur_r:
        return "STALE"
    if stage in ("LOADED", "EXECUTED", "HANDOFF", "HUMAN_ACCEPTED", "UNSAFE_ACCEPTED") and pending:
        return "STALE (pending edits not pushed)"
    if stage in ("LOADED", "EXECUTED", "HANDOFF", "HUMAN_ACCEPTED", "UNSAFE_ACCEPTED") and edits_unknown:
        return "STALE"
    return "CURRENT"


def _state_names(ws, dirname: str, base_dir: str | None = None) -> tuple[str, list[str]]:
    """Anchored directory listing. A link directory is UNSAFE_PATH. Link or hardlinked leaves are omitted, unopened."""
    if base_dir:
        anchor = os.path.abspath(base_dir)
        if _reparse_link(anchor):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    else:
        anchor = pbz_state_path(ws)
    curr = anchor
    for seg in os.path.normpath(dirname).split(os.sep):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        curr = os.path.join(curr, seg)
        if not os.path.lexists(curr):
            return curr, []
        if _reparse_link(curr):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    path = curr
    if not os.path.isdir(path):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    names = []
    for name in sorted(list_names(path)):
        full = os.path.join(path, name)
        if _reparse_link(full):
            continue
        try:
            info = os.lstat(full)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            names.append(name)
    return path, names


def _suggested_tests(ws, project, logic: list[str]) -> list[str]:
    out = []
    if logic:
        out.append("pbz check with a compiles check per changed measure: " + ", ".join(logic[:10]))
    seen = set()
    if project is not None:
        # Per-project suggestions come only from the selected project's
        # own namespace, resolved read-only (evidence never mints).
        from . import identity as _identity
        try:
            project_id = _identity.resolve(ws, project, apply=False).project_id
        except PbzError:
            project_id = None
        if project_id is not None:
            _d, names = _state_names(ws, os.path.join("snapshots", "projects", project_id, "results"), base_dir=ws.private)
            for name in names:
                if name.endswith(".json"):
                    stem = name[:-5]
                    if stem and stem not in seen:
                        seen.add(stem)
                        out.append(f'pbz --project "{project.name}" snapshot compare {stem}')
    legacy_seen = set()
    search_dirs = [
        (ws.private, os.path.join("snapshots", "results"), True),
        (ws.private, "snapshots", False),
        (None, os.path.join("snapshots", "results"), True),
        (None, "snapshots", False),
    ]
    for b_dir, s_dir, is_results in search_dirs:
        _d, names = _state_names(ws, s_dir, base_dir=b_dir)
        for name in names:
            if is_results:
                if name.endswith(".json"):
                    stem = name[:-5]
                    if stem:
                        legacy_seen.add(stem)
            else:
                if name.endswith(".json"):
                    if name.endswith(".spec.json"):
                        # Ambiguous: could be legacy spec for monthly (omit) or legacy result for monthly.spec (suggest)
                        full_leaf = os.path.join(_d, name)
                        try:
                            root_anchor = _workspace_root(ws) if not b_dir else b_dir
                            raw = read_checked(full_leaf, root=root_anchor)
                            doc = json.loads(raw.decode("utf-8-sig"))
                            if is_snapshot_result_doc(doc):
                                stem = name[:-5]
                                if stem:
                                    legacy_seen.add(stem)
                        except PbzError:
                            raise
                        except (OSError, ValueError):
                            pass
                    else:
                        stem = name[:-5]
                        if stem:
                            legacy_seen.add(stem)
    for stem in sorted(legacy_seen):
        target = f'"{project.name}"' if project is not None else "<project>"
        out.append(f"legacy snapshot {stem} (unadopted): adopt with pbz snapshot adopt-legacy --project {target}")
    tdir, test_names = _state_names(ws, "synth-tests")
    names = {n.lower().strip("[]") for n in logic}
    for name in test_names:
        if not name.endswith(".json"):
            continue
        try:
            text = read_checked(os.path.join(tdir, name), root=_workspace_root(ws)).decode("utf-8").lower()
        except (OSError, UnicodeError, PbzError):
            continue
        if not names or any(f"[{n}]" in text for n in names):
            out.append(f"pbz synth test run {name[:-5]}")
    return out


def static_proof_ok(entries: list[dict], *, mirror_rev: str, spec_digest: str) -> bool:
    """True only for a successful static interaction contract on this revision and digest.

    A record of mismatches, unsupported native runs, or missing binding metadata is not proof.
    The result never counts as runtime execution or HUMAN_ACCEPTED.
    """
    if not isinstance(spec_digest, str) or not re.fullmatch(r"s[0-9a-f]{12}", spec_digest):
        return False
    if not isinstance(mirror_rev, str) or not _MREV.fullmatch(mirror_rev):
        return False
    chosen: dict[str, dict] = {}
    for entry in entries:
        if entry.get("_legacy_migrated"):
            continue
        if entry.get("stage") != "STATIC_CONTRACT":
            continue
        if entry.get("stage") in ("HUMAN_ACCEPTED", "UNSAFE_ACCEPTED"):
            return False
        scope = entry.get("scope") or ""
        if not str(scope).startswith("interactions"):
            continue
        if entry.get("mirror_rev") != mirror_rev:
            continue
        summary = entry.get("summary") if isinstance(entry.get("summary"), dict) else None
        if not summary:
            continue
        if summary.get("spec_digest") != spec_digest:
            continue
        chosen[str(scope)] = entry
    if not chosen:
        return False
    for entry in chosen.values():
        summary = entry.get("summary")
        if summary.get("outcome") != "INCOMPLETE":
            return False
        if summary.get("executed") is not False or summary.get("native_executed") is not False:
            return False
        counts = summary.get("counts")
        if not isinstance(counts, dict) or not counts:
            return False
        if any(key not in _STATIC_RESULTS for key in counts):
            return False
        failing = counts.keys() - {"MATCH"}
        if failing or not counts.get("MATCH"):
            return False
    return True


def consume_static(entries: list[dict], *, mirror_rev: str, spec_digest: str | None) -> dict:
    """Evidence-consumption view of a static interaction record.

    Satisfaction is static-only. It cannot fill a runtime requirement or HUMAN_ACCEPTED.
    """
    ok = bool(spec_digest) and static_proof_ok(entries, mirror_rev=mirror_rev, spec_digest=spec_digest or "")
    return {"static_contract": ok, "runtime_satisfied": False, "human_accepted": False}


def _freshness(statuses: list[str]) -> str:
    chained = set(statuses) - {"LEGACY_MIGRATED"}
    if not statuses:
        return "NOT_RUN"
    if not chained:
        return "LEGACY_MIGRATED"
    if set(statuses) == {"CURRENT"}:
        return "CURRENT"
    return "PARTIAL" if "CURRENT" in chained else "STALE"


def _legacy_scope(scope: str) -> str:
    """Closed scope prefix only: free text after it is never shown.

    Anything outside the closed prefixes the validator can produce fails
    closed to the fixed redaction token; no scope component is echoed.
    """
    if scope in _FIXED_SCOPES:
        return scope
    for fixed in sorted(_FIXED_SCOPES, key=len, reverse=True):
        if scope.startswith(fixed + ":"):
            return fixed + ":" + _REDACTED
    for fixed in ("synth-test", "review"):
        if scope.startswith(fixed + ":"):
            return fixed + ":" + _REDACTED
    return _REDACTED


_LEGACY_KEEP = {"outcome", "result", "status", "action", "coverage", "file"}
_COUNT_MAPS = {"checks", "queries", "smoke", "counts"}
_SUMMARY_KEYS = {"errors", "warnings", "outcome", "result", "tom", "validation",
                 "action", "ready", "status", "executed", "health_errors",
                 "unprocessed_tables", "checks", "ids", "id", "snapshot",
                 "queries", "smoke", "partial_filters", "page", "coverage",
                 "test", "file", "accepted", "counts", "spec_digest",
                 "native_executed", "report_schema"}


def _scrub(value):
    if isinstance(value, str):
        return _REDACTED
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    if isinstance(value, dict):
        return {(k if k in _SUMMARY_KEYS else _REDACTED): _scrub(v)
                for k, v in value.items()}
    return value


def _legacy_keep_value(key, value) -> bool:
    """True only for the closed values the summary validator admits."""
    if not isinstance(value, str):
        return False
    if key in ("outcome", "result", "status"):
        return _verdict(value) == value
    if key == "action":
        return value in ("open", "reload")
    if key == "coverage":
        return value == "QUERY_ONLY"
    if key == "file":
        return value == "HANDOFF.md"
    return False


def _redact_summary(summary: dict) -> dict:
    """Legacy summary for display: closed-vocabulary strings stay, every other string is a fixed token."""
    out = {}
    for k, v in summary.items():
        if k not in _SUMMARY_KEYS:
            out[_REDACTED] = _scrub(v)
        elif k == "validation" and isinstance(v, dict):
            out[k] = {vk: (v[vk] if _closed_str(v[vk], _VALIDATION) else _REDACTED)
                      for vk in ("tom", "report_schema") if vk in v}
        elif k in _COUNT_MAPS and _count_map(v):
            out[k] = dict(v)
        elif k in _LEGACY_KEEP and _legacy_keep_value(k, v):
            out[k] = v
        else:
            out[k] = _scrub(v)
    return out


def _md(text: str) -> str:
    """Markdown-escape legacy-derived text for a table cell."""
    for raw, safe in (("\\", "\\\\"), ("|", "\\|"), ("`", "\\`"), ("<", "&lt;"), (">", "&gt;")):
        text = text.replace(raw, safe)
    return text


def review(ws, project, accept: bool = False, current_spec_digest: str | None = None,
           legacy_migration: dict | None = None, bound_refresh: dict | None = None,
           unsafe: bool = False) -> dict:
    from . import changes, consumers
    cur_m, cur_r = mirror_rev(ws, project), real_rev(ws, project)
    if accept:
        from .cli import _is_human
        if not _is_human():
            raise PbzError("HUMAN_ONLY", "acceptance is the reviewer's: run `pbz review --accept` yourself in a terminal")
    entries, skipped, ledger_state = _review_entries(ws, project)
    try:
        ch = changes.run(ws, project, "last", "mirror")
    except PbzError:
        ch = {"result": "NO_HISTORY"}
    edits_unknown = ch.get("result") == "NO_HISTORY"
    model, report = ch.get("model") or [], ch.get("report") or []
    pending = ch.get("result") == "CHANGED"
    rows, by_class = [], {}
    for side, recs in (("model", model), ("report", report)):
        for rec in recs:
            cls = classify(rec, side)
            label = rec.get("name") or rec.get("id") or rec.get("kind")
            if side == "model" and rec.get("table") and rec.get("kind") in ("column", "measure", "hierarchy"):
                label = f"{rec['table']}[{rec['name']}]" if rec["kind"] == "column" else (
                    f"[{rec['name']}]" if rec["kind"] == "measure" else f"{rec['table']}.{rec['name']}")
            row = {"class": cls, "side": side, "kind": rec.get("kind"), "object": label, "status": rec.get("status")}
            if rec.get("expressions"):
                row["parts"] = [f"{p.get('part')}: {p.get('class')}" for p in rec["expressions"]][:6]
            if rec.get("props"):
                row["props"] = [p.get("prop") for p in rec["props"]][:8]
            if rec.get("impact"):
                row["impact"] = rec["impact"]
            if rec.get("page"):
                row["page"] = rec["page"]
            rows.append(row)
            by_class[cls] = by_class.get(cls, 0) + 1
    rows.sort(key=lambda r: (CLASS_ORDER.index(r["class"]), r["side"], str(r["object"]).lower()))
    logic = [r["object"] for r in rows if r["class"] == "LOGIC" and r["kind"] == "measure"]
    # Path checks before acceptance, handoff, or the packet. Render stays on the entries already validated.
    suggested = _suggested_tests(ws, project, logic)
    if accept:
        accepted = {"ts": dt.datetime.now().replace(microsecond=0).isoformat(), "project": project.name,
                    "stage": "UNSAFE_ACCEPTED" if unsafe else "HUMAN_ACCEPTED",
                    "verb": "review --accept", "mirror_rev": cur_m, "real_rev": cur_r,
                    **({"scope": "review:--accept"} if unsafe else {}),
                    "summary": {"accepted": True}}
        batch = [accepted]
        acceptance = _append_lines(ws, batch)
        # _stamp replaces the list element. The replacement is what was written.
        stamped = batch[0]
        mac = stamped.get("chain_mac") if isinstance(stamped, dict) else None
        if unsafe:
            if isinstance(mac, str) and mac in (acceptance[1] if acceptance is not None else _chain_macs(ws)):
                clean = _validate_record(stamped, project.name)
                if clean is not None:
                    entries.append(clean)
        elif isinstance(mac, str) and mac in (acceptance[0] if acceptance is not None else _accepted_macs(ws)):
            from . import handoff
            handoff.accept_generated(ws, project, cur_m, cur_r)
            clean = _validate_record(stamped, project.name)
            if clean is not None:
                entries.append(clean)
    latest: dict = {}
    for e in entries:
        # Latest validated record wins per stage+scope. Superseded outcomes are dropped.
        key = (e["stage"], e.get("scope") or e.get("verb", e["stage"]))
        latest.pop(key, None)
        latest[key] = e
    evidence = []
    for stage in STAGES:
        scoped = [e for (st, _scope), e in latest.items() if st == stage]
        if stage == "UNSAFE_ACCEPTED" and not scoped:
            continue  # default-off identity: no unsafe history, no stage entry
        items = [{"scope": _legacy_scope(e["scope"]), "status": "LEGACY_MIGRATED", "verb": e["verb"],
                  "when": e["ts"], "summary": _redact_summary(e["summary"])} if e.get("_legacy_migrated") else
                 {"scope": e.get("scope") or e.get("verb"),
                  "status": _status(e, cur_m, cur_r, pending, stage, edits_unknown=edits_unknown), "verb": e["verb"],
                  "when": e["ts"], "summary": e.get("summary", {})} for e in scoped]
        statuses = [i["status"] for i in items]
        if any(e.get("_legacy_migrated") and e["stage"] == stage for e in entries):
            # Migrated history beside current is PARTIAL and beside stale is
            # STALE, even when a chained record supersedes it at the same
            # scope; it never supplies proof.
            statuses.append("LEGACY_MIGRATED")
        freshness = _freshness(statuses)
        newest = scoped[-1] if scoped else None
        current = [i for i in items if i["status"] == "CURRENT"]
        summary = (dict(items[0]["summary"]) if len(items) == 1 else
                   {"scopes": len(items), "current_scopes": len(current),
                    "outcomes": _counts([i["summary"] for i in current], "outcome")})
        evidence.append({"stage": stage, "status": freshness, "items": items,
                         **({"verb": newest["verb"], "when": newest["ts"], "summary": summary} if newest else {})})
    try:
        reg = consumers.load_registry(ws)["consumers"]
    except (OSError, ValueError):
        reg = []
    # The stored digest is not the current spec. Callers pass the digest of the spec they just loaded.
    static_view = consume_static(entries, mirror_rev=cur_m, spec_digest=current_spec_digest)
    # Human review comes from chained acceptances only; legacy alone is shown as LEGACY_MIGRATED.
    accepted = next(x for x in evidence if x["stage"] == "HUMAN_ACCEPTED")
    chained_accepts = [i["status"] for i in accepted["items"] if i["status"] != "LEGACY_MIGRATED"]
    coverage = {"external_consumers": "registered" if reg else "none registered",
                "human_visual_review": _freshness(chained_accepts) if chained_accepts else accepted["status"],
                "static_contract": static_view["static_contract"],
                "runtime_from_static": static_view["runtime_satisfied"],
                "human_from_static": static_view["human_accepted"]}
    out = {"verb": "review", "project": project.name, "revision": {"mirror": cur_m, "real": cur_r},
           "pending_edits": pending, "edits_unknown": edits_unknown,
           "classes": {c: by_class[c] for c in CLASS_ORDER if c in by_class},
           "changes": rows[:300], "changes_total": len(rows), "changes_truncated": len(rows) > 300,
           "evidence": evidence, "coverage": coverage,
           "next": [f"{c}: {NEXT[c]}" for c in CLASS_ORDER if c in by_class],
           "suggested_tests": suggested}
    if skipped:
        out["result"] = "INCOMPLETE"
        out["skipped"] = skipped
    if ledger_state == "invalid":
        out["result"] = "INCOMPLETE"
        out["evidence_integrity"] = LEGACY_INTEGRITY
    elif ledger_state == "valid":
        history = [{"stage": e["stage"], "scope": _legacy_scope(e["scope"]),
                    "status": "LEGACY_MIGRATED", "verb": e["verb"], "when": e["ts"],
                    "summary": _redact_summary(e["summary"])}
                   for e in entries if e.get("_legacy_migrated")]
        out["legacy_evidence"] = {"migrated": True, "records": len(history), "items": history,
                                  "note": "Migrated legacy records are shown redacted and never count as proof."}
    if legacy_migration is not None:
        out["legacy_migration"] = legacy_migration
    if bound_refresh is not None:
        out["bound_refresh"] = bound_refresh
    from . import handoff
    out["packet"] = handoff.write_packet(ws, "REVIEW.md", _markdown(out, ws, project, rows), "reviews")
    out["file"] = "pbz-workspace/REVIEW.md"
    return out


def _markdown(out: dict, ws, project, rows: list[dict]) -> str:
    L = [f"# Review packet: {project.name}", "",
         f"Revision: mirror `{out['revision']['mirror']}`, real files `{out['revision']['real']}`. "
         f"Pending edits: {'unknown' if out.get('edits_unknown') else 'yes' if out['pending_edits'] else 'no'}.", ""]
    if out.get("result") == "INCOMPLETE" or out.get("skipped"):
        L += ["## Incomplete evidence", "", "The evidence is INCOMPLETE."]
        if "skipped" in out:
            L.append(f"Skipped {out['skipped']} evidence log entries.")
        if "evidence_integrity" in out:
            L.append(out["evidence_integrity"])
        L.append("")
    if out.get("bound_refresh"):
        meta = out["bound_refresh"]
        L += [f"Bound refresh: {meta['result']} (mirror `{meta['revision']['mirror']}`, "
              f"real files `{meta['revision']['real']}`, outcome {meta['outcome']}).", ""]
    if out.get("legacy_migration"):
        mig = out["legacy_migration"]
        L += ["## Legacy migration", "",
              f"Migration result: {mig['result']}",
              f"Migration scope: {mig['scope']}",
              f"Legacy records: {mig['legacy_records']}", ""]
    if out.get("legacy_evidence"):
        L += ["## Legacy evidence", "",
              f"{out['legacy_evidence']['records']} migrated legacy records for this project are listed as "
              "LEGACY_MIGRATED, redacted. They never count as proof or acceptance.", "",
              "| Stage | Scope | Status | Verb | When |", "|---|---|---|---|---|"]
        for item in out["legacy_evidence"].get("items", []):
            L.append(f"| {item['stage']} | {_md(item['scope'])} | {item['status']} | "
                     f"{_md(item['verb'])} | {item['when']} |")
        L.append("")
    if rows:
        L += ["## Changes by release class", "", "| Class | Kind | Object | Change | Impact |", "|---|---|---|---|---|"]
        for r in rows:
            detail = "; ".join((r.get("parts") or []) + [f"prop {p}" for p in r.get("props") or []]) or r.get("status", "")
            imp = r.get("impact") or {}
            impact = (f"{imp.get('objects_total', 0)} dependents, {imp.get('visuals', 0)} visuals" if imp else "")
            L.append(f"| {r['class']} | {r['kind']} | {r['object']} | {r['status']}: {detail} | {impact} |")
        L += ["", "## Next steps", ""] + [f"- {n}" for n in out["next"]] + [""]
    else:
        if out.get("edits_unknown"):
            L += ["Pending edits could not be determined.", ""]
        else:
            L += ["No pending edits since the last pull or push.", ""]
    if out["suggested_tests"]:
        L += ["## Suggested verification", ""] + [f"- `{t}`" if t.startswith("pbz ") else f"- {t}" for t in out["suggested_tests"]] + [""]
    L += ["## Evidence", "", "| Stage | Status | Verb | When | Summary |", "|---|---|---|---|---|"]
    for e in out["evidence"]:
        if e["stage"] == "UNSAFE_ACCEPTED" and e["status"] == "NOT_RUN" and not e.get("items"):
            continue
        cell = json.dumps(e.get('summary'), ensure_ascii=False) if e.get('summary') else ''
        if e["status"] == "LEGACY_MIGRATED" or any(
                item.get("status") == "LEGACY_MIGRATED"
                for item in (e.get("items") or [])):
            cell = _md(cell)
        status_cell = e["status"]
        if e["stage"] == "UNSAFE_ACCEPTED":
            status_cell = f"{status_cell} (unsafe, not human review)"
        elif e["stage"] == "BOUND" and isinstance(e.get("summary"), dict) and e["summary"].get("unsafe_waivers"):
            status_cell = f"{status_cell} (waived: {', '.join(e['summary']['unsafe_waivers'])})"
        L.append(f"| {e['stage']} | {status_cell} | {e.get('verb', '')} | {e.get('when', '')} | {cell} |")
    L += ["", "### Evidence by scope", "", "| Stage | Scope | Freshness | Outcome |", "|---|---|---|---|"]
    for e in out["evidence"]:
        for item in e.get("items", []):
            if item["status"] == "LEGACY_MIGRATED":
                L.append(f"| {e['stage']} | {_md(item['scope'])} | {item['status']} | "
                         f"{_md(str(item['summary'].get('outcome', 'UNKNOWN')))} |")
                continue
            outcome_cell = item["summary"].get("outcome", "UNKNOWN")
            if e["stage"] == "BOUND" and item["summary"].get("unsafe_waivers"):
                outcome_cell = f"{outcome_cell} (waived: {', '.join(item['summary']['unsafe_waivers'])})"
            L.append(f"| {e['stage']} | {item['scope']} | {item['status']} | {outcome_cell} |")
    L += ["", "## Coverage", "", f"- External consumers: {out['coverage']['external_consumers']}",
          f"- Human visual review: {out['coverage']['human_visual_review']} (`pbz review --accept` in a terminal)"]
    unsafe_acc = next((e for e in out["evidence"] if e["stage"] == "UNSAFE_ACCEPTED"), None)
    if unsafe_acc and unsafe_acc["status"] != "NOT_RUN":
        L.append(f"- Unsafe review acceptance (not human review): {unsafe_acc['status']} (UNSAFE_ACCEPTED)")
    bound_ev = next((e for e in out["evidence"] if e["stage"] == "BOUND"), None)
    if bound_ev and isinstance(bound_ev.get("summary"), dict) and bound_ev["summary"].get("unsafe_waivers"):
        L.append(f"- Push waivers (not clean proof): {', '.join(bound_ev['summary']['unsafe_waivers'])}")
    L.append("")
    pages = sorted({r.get("page") for r in rows if r.get("side") == "report" and r.get("page")}
                   | {str(r["object"]) for r in rows if r.get("side") == "report" and r.get("kind") == "page"
                      and r.get("status") != "removed"})
    if pages:
        from . import layout
        L += ["## Changed pages (layout, no data)", ""]
        for pg in pages[:5]:
            try:
                lay = layout.run(ws, project, pg, show_map=True)
            except PbzError:
                continue
            for p in lay.get("pages", []):
                if p.get("map"):
                    L += [f"### {p['page']}", "", "```"] + p["map"] + ["```", ""]
    L.append("Real-data evidence above is verdicts only (counts and ids); values never enter this packet.")
    return "\n".join(L) + "\n"
