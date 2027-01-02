"""pbz-workspace mirror: pull (real -> sanitized), diff, push (sanitized -> real, validated)."""
from __future__ import annotations

import datetime as dt
import copy
from collections import Counter
from decimal import Decimal, InvalidOperation
import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import time
import unicodedata
import uuid

from . import desktop, pbir, policy as policy_mod, tmdl, tokens, validate
from .classify import Classifier
from .common import (PbzError, Project, Workspace, _contained, _reparse_link, anchor_mirror, append_checked,
                    commit_bytes, file_sha, pbz_state_path, preflight_regular, read_checked, read_text, read_text_checked, remove_file,
                    replace_bytes, sha, write_text, list_names, walk_tree)

SKIP_DIRS = {".pbi", "daxqueries", "tmdlscripts", "customvisuals", "node_modules"}  # cultures: mirrored, see tokens
JSON_EXT = (".json", ".pbir", ".pbism", ".platform")
_UNREAD = object()


def _path_excluded(path: str, root: str) -> bool:
    """True when `path` is under a skipped directory, escapes `root`, or aliases one of those.

    The directory name and the resolved target are both checked, so a junction that is not
    itself named `.pbi` still stays out of the mirror when its target is.
    """
    try:
        rel = os.path.relpath(path, root).replace("\\", "/")
    except ValueError:
        return True
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts) or any(p.lower() in SKIP_DIRS for p in parts):
        return True
    try:
        resolved = os.path.realpath(path)
        rrel = os.path.relpath(resolved, os.path.realpath(root)).replace("\\", "/")
    except (OSError, ValueError):
        return True
    rparts = [p for p in rrel.split("/") if p not in ("", ".")]
    return any(p == ".." for p in rparts) or any(p.lower() in SKIP_DIRS for p in rparts)


def _mirrored_name(name: str) -> bool:
    low = name.lower()
    return low.endswith(".tmdl") or low.endswith(JSON_EXT) or low == ".platform"


def _project_mirror_root(project: Project, rel: str) -> str | None:
    """Mirror folder that owns one project-relative path, or None when the path is out of scope."""
    sm = project.name + ".SemanticModel/"
    rp = project.name + ".Report/"
    if rel.startswith(sm) or rel == sm.rstrip("/"):
        return project.mirror_model
    if rel.startswith(rp) or rel == rp.rstrip("/"):
        return project.mirror_report
    return None


def _path_outside_project(path: str, rel: str, ws: Workspace, project: Project) -> bool:
    """True when `path` escapes the mirror or the owning project mirror tree (cross-project alias).

    An aliased owning project root (for example `Proj.Report` junctioned to `Other.Report`)
    is refused before that root can become its own trusted containment boundary.
    """
    if _path_excluded(path, ws.mirror):
        return True
    owned = _project_mirror_root(project, rel)
    if owned is None:
        return False
    if _reparse_link(owned) or _path_excluded(owned, ws.mirror):
        return True
    return _path_excluded(path, owned)


def _scope(base: str, kind: str) -> list[str]:
    """Relative paths (forward slashes) of mirrored files under a .SemanticModel / .Report folder."""
    out = []
    if _reparse_link(base):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    try:
        info = os.stat(base)
    except FileNotFoundError:
        return out
    except OSError:
        raise PbzError("REFUSED", os.path.basename(base)) from None
    if not stat.S_ISDIR(info.st_mode):
        raise PbzError("REFUSED", os.path.basename(base))
    def unreadable(_err):
        raise PbzError("REFUSED", os.path.basename(base)) from None
    for cur, dirs, files in os.walk(base, onerror=unreadable):
        dirs[:] = [d for d in dirs if not _path_excluded(os.path.join(cur, d), base)]
        relcur = os.path.relpath(cur, base).replace("\\", "/")
        for f in files:
            full = os.path.join(cur, f)
            if _path_excluded(full, base):
                continue
            rel = f if relcur == "." else f"{relcur}/{f}"
            low = f.lower()
            if low.endswith(".tmdl") or low.endswith(JSON_EXT) or low == ".platform":
                if kind == "report" and rel.lower().startswith("staticresources/") and not low.endswith(".json"):
                    continue
                out.append(rel)
    return sorted(out)


def _publication_supported(rel: str) -> bool:
    """Decide file publication eligibility by location before tokenization.

    A successful round trip proves reversibility, not eligibility.
    """
    segments = rel.split("/")
    if len(segments) < 2:
        return False
    first, rest = segments[0].lower(), segments[1:]
    low_rest = [s.lower() for s in rest]
    if first.endswith(".semanticmodel"):
        return (low_rest in ([".platform"], ["definition.pbism"])
                or (rest[0] == "definition" and len(rest) >= 2
                    and low_rest[-1].endswith(".tmdl")))
    if first.endswith(".report"):
        if low_rest in ([".platform"], ["definition.pbir"]):
            return True
        if low_rest[0] == "definition":
            tail = low_rest[1:]
            return (tail in (["report.json"], ["version.json"], ["reportextensions.json"],
                             ["pages", "pages.json"], ["bookmarks", "bookmarks.json"])
                    or (len(tail) == 3 and tail[0] == "pages" and tail[2] == "page.json")
                    or (len(tail) == 5 and tail[0] == "pages" and tail[2] == "visuals"
                        and tail[4] in ("visual.json", "mobile.json"))
                    or (len(tail) == 2 and tail[0] == "bookmarks"
                        and tail[1].endswith(".bookmark.json")))
        return ((len(low_rest) == 3 and low_rest[0] == "staticresources"
                 and low_rest[1] in ("registeredresources", "sharedresources")
                 and low_rest[2].endswith(".json"))
                or (len(low_rest) == 4 and low_rest[:3] == ["staticresources", "sharedresources", "basethemes"]
                    and low_rest[3].endswith(".json")))
    return False


def project_files(project: Project, ws: Workspace | None = None) -> list[tuple[str, str]]:
    """[(mirror-relative path, absolute real path)] for one project.

    When `ws` is supplied, owning source roots must sit under `ws.root` and must not
    themselves be aliases below that workspace. Junctions at or above the workspace remain allowed.
    """
    out = []
    for base, kind in ((project.model_dir, "model"), (project.report_dir, "report")):
        if ws is not None:
            if _reparse_link(base) or _path_excluded(base, ws.root):
                raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        top = os.path.basename(base)
        for rel in _scope(base, kind):
            full = os.path.join(base, *rel.split("/"))
            if ws is not None and _path_excluded(full, ws.root):
                continue
            out.append((f"{top}/{rel}", full))
    return out


def manifest_path(ws: Workspace, project: Project) -> str:
    return os.path.join(ws.private, f"manifest-{project.name}.json")


def base_dir(ws: Workspace, project: Project) -> str:
    return os.path.join(ws.private, "mirror-base", project.name)


def load_manifest(ws: Workspace, project: Project) -> dict:
    path = manifest_path(ws, project)
    if _reparse_link(path):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    try:
        with open(path, encoding="utf-8") as f:
            man = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError):
        raise PbzError("REFUSED", "manifest is malformed") from None
    if not isinstance(man, dict) or (man and not _manifest_files_ok(man.get("files"))):
        raise PbzError("REFUSED", "manifest is malformed")
    return man


def _manifest_files_ok(files) -> bool:
    return isinstance(files, dict) and all(
        isinstance(info, dict)
        and "mirror" in info
        and (info["mirror"] is None or isinstance(info["mirror"], str))
        and (info.get("real") is None or isinstance(info["real"], str))
        and ("lossy" not in info or isinstance(info["lossy"], bool))
        and ("classification" not in info or isinstance(info["classification"], str))
        for info in files.values()
    )


def save_manifest(ws: Workspace, project: Project, man: dict) -> None:
    os.makedirs(ws.private, exist_ok=True)
    write_text(manifest_path(ws, project), json.dumps(man, indent=1))


def real_model(project: Project) -> tmdl.Model:
    return tmdl.load_model(os.path.join(project.model_dir, "definition"))


def _tokenize(rel: str, text: str, model, clf, tm) -> str:
    if rel.lower().endswith(".tmdl"):
        return tokens.tokenize_tmdl(text, rel, model, clf, tm)
    return tokens.tokenize_pbir(text, rel, model, clf, tm)


def _detokenize(rel: str, text: str, tm) -> tuple[str, list[str]]:
    if rel.lower().endswith(".tmdl"):
        return tokens.detokenize_tmdl(text, tm)
    return tokens.detokenize_pbir(text, tm)


UNSAFE_WAIVERS = frozenset({"DESKTOP_OPEN", "scoped_extra_paths"})


def valid_unsafe_waivers(value) -> list[str] | None:
    """Return a copy of value when it is a sorted, duplicate-free closed-vocab waiver list."""
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or item not in UNSAFE_WAIVERS for item in value)):
        return None
    if len(set(value)) != len(value) or value != sorted(value):
        return None
    return list(value)


def _escape_detokenized_text(text: str) -> str:
    """Escape line breaks and control characters in substituted detokenized values."""
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif unicodedata.category(ch) in ("Cc", "Zl", "Zp", "Cf"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def detokenize_render_text(text: str, tm: tokens.TokenMap, *, is_tmdl: bool = True) -> str:
    """Detokenize text for unsafe render only, keeping missing and opaque tokens and escaping controls."""
    def _sub(det_fn):
        def _repl(match):
            piece = match.group(0)
            val, _ = det_fn(piece, tm)
            return piece if val == piece else _escape_detokenized_text(val)
        return _repl

    if is_tmdl:
        return tokens.TOKEN_RE.sub(_sub(tokens.detokenize_tmdl), text)

    def _esc(match):
        try:
            tok = "«" + json.loads('"' + match.group(1) + '"') + "»"
        except ValueError:
            return match.group(0)
        rec = tm.get(tok)
        if rec is None or rec.get("kind") == "hmac":
            return match.group(0)
        return tok

    text = tokens.ESC_TOKEN_RE.sub(_esc, text)
    text = tokens.FULL_JSON_TOKEN_RE.sub(_sub(tokens.detokenize_pbir), text)
    return tokens.TOKEN_RE.sub(_sub(tokens.detokenize_pbir), text)


def render_token_value(tok: str, rec: dict):
    """Render one TokenMap record to its real literal value with control characters escaped."""
    if "value" in rec and rec["value"] is not None:
        val = rec["value"]
        return _escape_detokenized_text(val) if isinstance(val, str) else val
    raws = rec.get("raws") or {}
    raw = raws.get("tmdl") or raws.get("pbir_inner") or raws.get("pbir_full") or tok
    return _escape_detokenized_text(str(raw))


def _checked_raw(path: str, root: str) -> bytes | None:
    """Bytes of a present regular file. Missing is None. An alias or hard link is REFUSED, path only."""
    rel = os.path.relpath(path, root).replace("\\", "/")
    try:
        _contained(path, root)
        try:
            os.lstat(path)
        except FileNotFoundError:
            return None
        return read_checked(path, root=root)
    except (OSError, PbzError):
        raise PbzError("REFUSED", rel) from None


def _split_bom(raw: bytes) -> tuple[str, bytes]:
    bom = raw[:3] if raw.startswith(b"\xef\xbb\xbf") else b""
    return raw[len(bom):].decode("utf-8"), bom


_ALIAS_HASH = object()


def _post_mirror_hash(ws, rel: str) -> str | None | object:
    """Return None if missing, an alias sentinel if aliased, otherwise the checked hash."""
    path = os.path.join(ws.mirror, *rel.split("/"))
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        pass
    else:
        if (stat.S_ISLNK(info.st_mode)
                or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
                or _reparse_link(path)):
            return _ALIAS_HASH
    raw = _checked_raw(path, ws.mirror)
    if raw is None:
        return None
    return hashlib.sha256(raw).hexdigest()


def mirror_changes(ws: Workspace, project: Project, man: dict, *, checked: bool = False) -> dict:
    return _mirror_changes_observed(ws, project, man, checked=checked)[0]


def _mirror_changes_observed(ws: Workspace, project: Project, man: dict, *, checked: bool = False) -> tuple[dict, dict[str, bytes | None | object]]:
    """Classify changes and retain the observations that authorized each classification."""
    anchor_mirror(ws)
    if not isinstance(man, dict):
        raise PbzError("REFUSED", "manifest is malformed")
    files = man.get("files")
    if man and not _manifest_files_ok(files):
        raise PbzError("REFUSED", "manifest is malformed")
    if files is None:
        files = {}
    observed = {}
    changed, added, deleted = [], [], []
    prefixes = (project.name + ".SemanticModel/", project.name + ".Report/")
    for rel, info in files.items():
        p = os.path.join(ws.mirror, *rel.split("/"))
        if _path_outside_project(p, rel, ws, project):
            # This boundary refusal deliberately does not read the target.
            observed[rel] = _UNREAD
            changed.append(rel)
            continue
        raw = _checked_raw(p, ws.mirror)
        observed[rel] = raw
        h = hashlib.sha256(raw).hexdigest() if raw is not None else None
        if h is None:
            if not (info.get("mirror") is None and info.get("lossy") is True):
                deleted.append(rel)
        elif h != info.get("mirror"):
            changed.append(rel)
    for rel in _mirror_texts(ws, project, observed):
        if rel not in files:
            added.append(rel)
    return {"changed": sorted(changed), "added": sorted(added), "deleted": sorted(deleted)}, observed


def excluded_mirror_additions(ws: Workspace, project: Project) -> list[str]:
    """Mirrored-looking files sitting in a skipped directory or an alias of one.

    A blocked directory is reported as its mirror-relative path with a trailing slash.
    Children of that directory are not listed and are not walked: an alias must not
    leak names from outside the workspace. Direct children of the current directory
    that are themselves excluded are reported. Nothing inside a blocked alias is.
    """
    found = []
    if _reparse_link(ws.mirror):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    prefixes = (project.name + ".SemanticModel/", project.name + ".Report/")
    def unreadable(err):
        if err.filename is None or os.path.realpath(err.filename) == os.path.realpath(ws.mirror):
            raise PbzError("REFUSED", project.name) from None
        if err.filename is not None:
            rel = os.path.relpath(err.filename, ws.mirror).replace("\\", "/").rstrip("/") + "/"
            if rel.startswith(prefixes):
                raise PbzError("REFUSED", project.name) from None
    for cur, dirs, files in os.walk(ws.mirror, followlinks=False, onerror=unreadable):
        blocked = []
        for d in dirs:
            full = os.path.join(cur, d)
            rel = os.path.relpath(full, ws.mirror).replace("\\", "/")
            if not rel.endswith("/"):
                dir_rel = rel + "/"
            else:
                dir_rel = rel
            # Project-aware: a junction into another project under the same mirror is blocked.
            if _path_excluded(full, ws.mirror) or (
                    dir_rel.startswith(prefixes) and _path_outside_project(full, dir_rel.rstrip("/") or rel, ws, project)):
                blocked.append(d)
        dirs[:] = [d for d in dirs if d not in blocked]
        for d in blocked:
            rel = os.path.relpath(os.path.join(cur, d), ws.mirror).replace("\\", "/")
            if not rel.endswith("/"):
                rel += "/"
            if rel.startswith(prefixes):
                found.append(rel)
        for name in files:
            full = os.path.join(cur, name)
            if not _mirrored_name(name):
                continue
            rel = os.path.relpath(full, ws.mirror).replace("\\", "/")
            if not rel.startswith(prefixes):
                continue
            if _path_outside_project(full, rel, ws, project):
                found.append(rel)
            else:
                read_mirror_text(full, root=ws.mirror)
    return sorted(set(found))


def read_mirror_text(path: str, *, root: str) -> tuple[str, bytes]:
    """Current mirror text, with path-only closed errors."""
    try:
        return read_text_checked(path, root=root)
    except (OSError, UnicodeError, PbzError):
        raise PbzError("UNSAFE_PATH" if _reparse_link(path) else "REFUSED",
                       os.path.relpath(path, root).replace("\\", "/")) from None


def _read_mine(path: str, root: str) -> tuple[str, bytes]:
    """Read one rebase input from the sanitized mirror."""
    return read_text_checked(path, root=root)


def _read_prepared(path: str, rel: str):
    """Read one pull input. A decode or IO failure names the mirror-relative path and nothing else."""
    try:
        return read_text(path)
    except (OSError, UnicodeError, ValueError):
        raise PbzError("REFUSED", rel) from None


def pull(ws: Workspace, project: Project, force: bool = False, rebase: bool = False) -> dict:
    """Run a pull while this process holds the project commit lock.

    An existing lock is the same refusal as `_pull_blocked`. The lock stays for the
    whole pull, including recovery checks and mirror writes, then it is removed.
    """
    directory = _transaction_dir(ws, project)
    lock = os.path.join(directory, ".commit-lock")
    if _reparse_link(ws.private) or _reparse_link(lock):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(lock, ws.private)
    os.makedirs(directory, exist_ok=True)
    if _reparse_link(directory) or _reparse_link(lock):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(lock, ws.private)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return _pull_blocked(ws, project) or {
            "verb": "pull", "project": project.name, "result": "RECOVERY_REQUIRED", "transactions": []}
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(str(os.getpid()))
        pending = pending_recovery(ws, project)
        if pending:
            return {"verb": "pull", "project": project.name, "result": "RECOVERY_REQUIRED", "transactions": pending}
        return _pull_body(ws, project, force, rebase)
    finally:
        remove_file(lock, root=ws.private)


def _pull_body(ws: Workspace, project: Project, force: bool = False, rebase: bool = False) -> dict:
    # The mirror root and the guide are checked before recovery scans, mirror walks or pull mutations.
    anchor_mirror(ws)
    preflight_regular(os.path.join(ws.mirror, "MIRROR.md"), root=ws.mirror)
    pol = policy_mod.load(ws)
    man = load_manifest(ws, project)
    if man and os.path.isdir(ws.mirror):
        pending = mirror_changes(ws, project, man)
        if any(pending.values()) and not (force or rebase):
            raise PbzError("UNPUSHED_EDITS", "mirror has edits; run `pbz push`, `pbz pull --rebase` or `pbz pull --force`")
    else:
        pending = {"changed": [], "added": [], "deleted": []}
    # One capture: the bytes that are hashed are the bytes that are parsed and tokenized.
    # Owning source roots are validated against the workspace before enumeration/read.
    captured = []
    for rel, real in project_files(project, ws):
        if _path_excluded(real, ws.root) or _reparse_link(real):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        text, bom = _read_prepared(real, rel)
        raw = bom + text.encode("utf-8")
        captured.append((rel, text, bom, hashlib.sha256(raw).hexdigest()))
    prefix = project.name + ".SemanticModel/definition/"
    model_texts = {rel[len(prefix):]: text for rel, text, _bom, _real_h in captured
                   if rel.startswith(prefix) and rel.lower().endswith(".tmdl")}
    model = tmdl.load_model(os.path.join(project.model_dir, "definition"), model_texts)
    clf = Classifier(model, ws.private, pol, project.name)
    with tokens.WorkspaceLock(ws.private):
        tm = tokens.TokenMap(ws.private)
        new_files, lossy, counts = {}, [], {}
        deleted = set(pending["deleted"]) if rebase else set()
        keep = set(pending["changed"] + pending["added"]) | deleted if rebase else set()
        captured_paths = {rel for rel, *_ in captured}
        if rebase:
            pending_paths = set(pending["changed"]) | set(pending["deleted"])
            for rel in sorted(keep):
                if (rel in pending_paths and rel not in captured_paths
                        and not _publication_supported(rel)):
                    raise PbzError("REFUSED", rel)
        conflicts = []
        bdir = base_dir(ws, project)
        # Dropping a manifest entry and its mirror copy can leave an untracked base.
        # Sweep only unsupported locations so a later diff cannot use it as the old side.
        orphan_bases = []
        try:
            base_info = os.stat(bdir)
        except FileNotFoundError:
            base_info = None
        except OSError:
            raise PbzError("REFUSED", project.name) from None
        if base_info is not None:
            if not stat.S_ISDIR(base_info.st_mode):
                raise PbzError("REFUSED", project.name)

            def unreadable(_err):
                raise PbzError("REFUSED", project.name) from None

            for directory, _, names in os.walk(bdir, onerror=unreadable):
                for name in names:
                    rel = os.path.relpath(os.path.join(directory, name), bdir)
                    rel = rel.replace(os.sep, "/")
                    if rel not in captured_paths and not _publication_supported(rel):
                        orphan_bases.append(rel)
        orphan_bases.sort()
        # Phase 1 withholds files outside the supported inventory without tokenizing them.
        # It tokenizes supported files in memory. A malformed supported report file refuses
        # the pull before it writes to the mirror or base.
        prepared = []
        for rel, text, bom, real_h in captured:
            if not _publication_supported(rel):
                if rel in keep:
                    raise PbzError("REFUSED", rel)
                lossy.append(rel)
                prepared.append({"rel": rel, "bom": bom, "real_h": real_h,
                                 "mtext": None, "old": {}, "unsupported": True})
                continue
            try:
                mtext = _tokenize(rel, text, model, clf, tm)
            except PbzError as err:
                if err.code == "REFUSED":
                    raise PbzError("REFUSED", rel) from None
                raise
            back, unknown = _detokenize(rel, mtext, tm)
            if back != text or unknown:
                lossy.append(rel)
                mtext = None
            old = man.get("files", {}).get(rel, {})
            item = {"rel": rel, "bom": bom, "mtext": mtext, "real_h": real_h, "old": old}
            if rel in keep and rel not in deleted and old.get("real") != real_h:
                mine = os.path.join(ws.mirror, *rel.split("/"))
                base = os.path.join(bdir, *rel.split("/"))
                # Rebase inputs are checked before any content read. An aliased tracked
                # path must not be opened as merge input.
                if _path_outside_project(mine, rel, ws, project):
                    raise PbzError("UNSAFE_PATH", "refusing to write through a link")
                _must_stay(mine, ws.mirror)
                if os.path.lexists(base):
                    _must_stay(base, ws.private)
                item["mine_text"], item["mine_bom"] = _read_mine(mine, ws.mirror)
                item["base_text"] = _read_prepared(base, rel)[0] if os.path.exists(base) else None
            prepared.append(item)
        # Preflight every planned mirror/base publish and stale-delete path before the first write,
        # so a later UNSAFE_PATH cannot leave earlier files already changed.
        planned = {item["rel"] for item in prepared}
        for item in prepared:
            rel, mtext = item["rel"], item["mtext"]
            if rel in keep:
                continue
            mpath = os.path.join(ws.mirror, *rel.split("/"))
            bpath = os.path.join(bdir, *rel.split("/"))
            if mtext is None:
                if os.path.exists(mpath):
                    _must_stay(mpath, ws.mirror)
                if item.get("unsupported"):
                    _must_stay(bpath, ws.private)
                continue
            _must_stay(mpath, ws.mirror)
            _must_stay(bpath, ws.private)
        for rel in man.get("files", {}):
            if rel in planned or rel in keep:
                continue
            stale = os.path.join(ws.mirror, *rel.split("/"))
            if os.path.lexists(stale):
                _must_stay(stale, ws.mirror)
            if not _publication_supported(rel):
                _must_stay(os.path.join(bdir, *rel.split("/")), ws.private)
        for rel in orphan_bases:
            _must_stay(os.path.join(bdir, *rel.split("/")), ws.private)
        for item in prepared:
            rel, mtext = item["rel"], item["mtext"]
            if (rel in keep and not item["old"] and mtext is not None
                    and item.get("mine_text") == mtext):
                _must_stay(os.path.join(bdir, *rel.split("/")), ws.private)
        for rel in sorted(keep):
            if rel in planned or rel not in deleted or man.get("files", {}).get(rel) is None:
                continue
            bpath = os.path.join(bdir, *rel.split("/"))
            if os.path.lexists(bpath):
                _must_stay(bpath, ws.private)
        tm.save()  # Persist token definitions durably before publishing any references.
    # Phase 2 reuses those strings. It does not read the same files again.
    for item in prepared:
        rel, bom, mtext = item["rel"], item["bom"], item["mtext"]
        real_h, old = item["real_h"], item["old"]
        mpath = os.path.join(ws.mirror, *rel.split("/"))
        if rel in keep:
            if rel in deleted:
                # Mine is absent. Upstream drift conflicts without advancing its base.
                if old.get("real") != real_h:
                    conflicts.append(rel)
                new_files[rel] = old
                continue
            if old.get("real") == real_h:
                new_files[rel] = old  # real unchanged; keep agent edits as they are
                continue
            if not old:
                if mtext is not None and item["mine_text"] == mtext:
                    write_text(mpath, mtext, bom, root=ws.mirror)
                    write_text(os.path.join(bdir, *rel.split("/")), mtext, bom, root=ws.private)
                    new_files[rel] = {"real": real_h, "mirror": file_sha(mpath)}
                    for t in tokens.TOKEN_RE.findall(mtext):
                        lab = t[1:-1].rsplit("#", 1)[0]
                        kind = "column" if "[" in lab else lab.split(":")[0]
                        counts[kind] = counts.get(kind, 0) + 1
                else:
                    conflicts.append(rel)
                continue
            if mtext is None:
                conflicts.append(rel)
                new_files[rel] = {"real": real_h, "mirror": old.get("mirror"), "lossy": True}
                continue
            if item.get("base_text") is None or old.get("lossy"):
                conflicts.append(rel)
                new_files[rel] = old
                continue
            merged = _merge3(ws, project, rel, mtext, item["mine_text"], item["mine_bom"], item.get("base_text"))
            if merged is None:
                conflicts.append(rel)
            new_files[rel] = {"real": real_h, "mirror": old.get("mirror"), "lossy": mtext is None}
            continue
        if mtext is None:
            if os.path.exists(mpath):
                remove_file(mpath, root=ws.mirror)
            if item.get("unsupported"):
                bpath = os.path.join(bdir, *rel.split("/"))
                if os.path.lexists(bpath):
                    remove_file(bpath, root=ws.private)
            new_files[rel] = {"real": real_h, "mirror": None, "lossy": True}
            continue
        write_text(mpath, mtext, bom, root=ws.mirror)
        write_text(os.path.join(bdir, *rel.split("/")), mtext, bom, root=ws.private)
        new_files[rel] = {"real": real_h, "mirror": file_sha(mpath)}
        for t in tokens.TOKEN_RE.findall(mtext):
            lab = t[1:-1].rsplit("#", 1)[0]
            kind = "column" if "[" in lab else lab.split(":")[0]
            counts[kind] = counts.get(kind, 0) + 1
    for rel in sorted(keep):
        if rel in planned or rel in new_files:
            continue
        old = man.get("files", {}).get(rel)
        if old is None:
            continue
        if rel in deleted:
            bpath = os.path.join(bdir, *rel.split("/"))
            if os.path.lexists(bpath):
                remove_file(bpath, root=ws.private)
            continue
        conflicts.append(rel)
        new_files[rel] = old
    for rel in man.get("files", {}):
        if rel not in new_files and rel not in keep:
            p = os.path.join(ws.mirror, *rel.split("/"))
            if os.path.exists(p):
                remove_file(p, root=ws.mirror)
            if not _publication_supported(rel):
                bpath = os.path.join(bdir, *rel.split("/"))
                if os.path.lexists(bpath):
                    remove_file(bpath, root=ws.private)
    for rel in orphan_bases:
        bpath = os.path.join(bdir, *rel.split("/"))
        if os.path.lexists(bpath):
            remove_file(bpath, root=ws.private)
    man = {"version": 1, "project": project.name, "pulled": dt.datetime.now().isoformat(timespec="seconds"),
           "classification": clf.mode, "files": new_files}
    save_manifest(ws, project, man)
    _write_guide(ws, clf.mode)
    warnings = []
    try:
        snapshot(ws, project, "pull")
    except (OSError, ValueError, TypeError, PbzError):
        warnings.append({"code": "POST_PULL_HISTORY", "message": "pull succeeded; history snapshot was not recorded"})
    out = {"verb": "pull", "project": project.name, "result": "PULLED", "files": len(new_files),
           "classification": clf.mode, "token_occurrences": counts, "lossy_files": lossy, "conflicts": conflicts}
    if warnings:
        out["warnings"] = warnings
    return out


def merge3(base: str, mine: str, theirs: str) -> tuple[str, bool]:
    """Line-based three-way merge in the style of `git merge-file` (no git needed).
    Returns (merged text, clean). Overlapping or adjacent edits from both sides that differ become
    conflict blocks with <<<<<<< mine / ======= / >>>>>>> theirs markers."""
    b, a, t = base.splitlines(keepends=True), mine.splitlines(keepends=True), theirs.splitlines(keepends=True)

    def hunks(other):
        sm = difflib.SequenceMatcher(None, b, other, autojunk=False)
        return [(i1, i2, other[j1:j2]) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal"]

    def apply(hs, s, e):
        out, pos = [], s
        for hs_, he_, lines in hs:
            out += b[pos:hs_] + lines
            pos = he_
        return out + b[pos:e]

    ha, hb = hunks(a), hunks(t)
    out, pos, clean, ia, ib = [], 0, True, 0, 0
    while ia < len(ha) or ib < len(hb):
        first_a = ia < len(ha) and (ib >= len(hb) or ha[ia][0] <= hb[ib][0])
        s, e = (ha[ia] if first_a else hb[ib])[:2]
        ga, gb = [], []
        grew = True
        while grew:  # absorb every hunk from either side that overlaps or touches the region
            grew = False
            while ia < len(ha) and ha[ia][0] <= e:
                ga.append(ha[ia])
                s, e = min(s, ha[ia][0]), max(e, ha[ia][1])
                ia += 1
                grew = True
            while ib < len(hb) and hb[ib][0] <= e:
                gb.append(hb[ib])
                s, e = min(s, hb[ib][0]), max(e, hb[ib][1])
                ib += 1
                grew = True
        out += b[pos:s]
        va, vb = apply(ga, s, e), apply(gb, s, e)
        if not gb or va == vb:
            out += va
        elif not ga:
            out += vb
        else:
            clean = False
            nl = "\r\n" if any(x.endswith("\r\n") for x in va + vb) else "\n"
            fix = lambda xs: xs[:-1] + [xs[-1] + nl] if xs and not xs[-1].endswith(("\n", "\r")) else xs
            out += [f"<<<<<<< mine{nl}"] + fix(va) + [f"======={nl}"] + fix(vb) + [f">>>>>>> theirs{nl}"]
        pos = e
    out += b[pos:]
    return "".join(out), clean


def _merge3(ws: Workspace, project: Project, rel: str, theirs: str | None,
            mine_text: str | None = None, mine_bom: bytes | None = None, base_text: str | None = None) -> str | None:
    """Three-way merge agent edits (mirror) with a new upstream mirror text. All inputs sanitized.

    Pull passes the phase-1 strings so this write cannot fail on a late re-read.
    """
    if theirs is None:
        return None
    mine = os.path.join(ws.mirror, *rel.split("/"))
    base = os.path.join(base_dir(ws, project), *rel.split("/"))
    if mine_text is None:
        mine_text, mine_bom = read_mirror_text(mine, root=ws.mirror)
        if os.path.exists(base):
            try:
                base_text = read_text_checked(base, root=ws.private)[0]
            except (OSError, UnicodeError, PbzError):
                raise PbzError("REFUSED", rel) from None
        else:
            raise PbzError("REFUSED", rel)
    elif base_text is None:
        raise PbzError("REFUSED", rel)
    merged, clean = merge3(base_text, mine_text, theirs)
    write_text(mine, merged, mine_bom or b"", root=ws.mirror)
    write_text(base, theirs, mine_bom or b"", root=ws.private)
    return merged if clean else None


def diff(ws: Workspace, project: Project, patch: bool = False, unsafe: bool = False) -> dict:
    man = load_manifest(ws, project)
    if not man:
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    if patch:
        anchor_mirror(ws)
    changes, observed = _mirror_changes_observed(ws, project, man, checked=patch)
    out = {"verb": "diff", "project": project.name, **changes}
    if patch:
        tm = tokens.TokenMap(ws.private) if unsafe else None
        lines = []
        for rel in changes["changed"] + changes["added"]:
            b_raw = observed[rel]
            if b_raw is _UNREAD:
                raise PbzError("RECOVERY_REQUIRED", f"{rel}: not inspected")
            a_path = os.path.join(base_dir(ws, project), *rel.split("/"))
            a_raw = _checked_raw(a_path, ws.private) if os.path.lexists(a_path) else b""
            a_text = _split_bom(a_raw or b"")[0]
            b_text = _split_bom(b_raw)[0]
            if unsafe:
                is_tmdl = rel.lower().endswith(".tmdl")
                a_text = detokenize_render_text(a_text, tm, is_tmdl=is_tmdl)
                b_text = detokenize_render_text(b_text, tm, is_tmdl=is_tmdl)
            a = a_text.splitlines(keepends=True)
            b = b_text.splitlines(keepends=True)
            lines.extend(difflib.unified_diff(a, b, f"base/{rel}", f"mirror/{rel}"))
        out["patch"] = "".join(lines)
    return out


def _object_summary(rel: str, old: str, new: str) -> list[str]:
    if not rel.lower().endswith(".tmdl"):
        return [rel]
    def objs(text):
        if text is None:
            return {}
        doc = tmdl.parse(rel, text)
        res = {}
        for node in doc.nodes:
            if node.kind in ("measure", "column", "table", "partition", "relationship", "hierarchy", "expression",
                             "role", "calculationItem"):
                regs = [text[r.start:r.end] for r in doc.regions_for(node)]
                res[f"{node.kind} {node.name}"] = sha(json.dumps([node.props, regs], sort_keys=True))
        return res
    a, b = objs(old), objs(new)
    out = [f"+ {k}" for k in b if k not in a] + [f"- {k}" for k in a if k not in b] + \
          [f"~ {k}" for k in b if k in a and a[k] != b[k]]
    return out or [f"~ {rel} (formatting only)"]


def _select(ch: dict, only: list[str] | None) -> tuple[dict, list[str]]:
    """Keep the pending changes whose mirror path matches one of `only` (globs, or a path prefix)."""
    if not only:
        return ch, []
    import fnmatch
    pats = [o.replace("\\", "/").strip("/") for o in only]

    def hit(rel):
        low = rel.lower()
        return any(fnmatch.fnmatch(low, p.lower()) or low.startswith(p.lower() + "/") or low == p.lower()
                   or fnmatch.fnmatch(low, "*/" + p.lower()) for p in pats)

    picked = {k: [r for r in v if hit(r)] for k, v in ch.items()}
    held = sorted(r for v in ch.values() for r in v if not hit(r))
    return picked, held


def _transaction_dir(ws, project) -> str:
    return os.path.join(ws.private, "transactions", project.name)


def _transaction_path(ws, project, entry) -> str:
    """Resolve a journal target, rejecting traversal and symlink escapes before mutation."""
    if entry.get("scope") not in ("workspace", "private"):
        raise PbzError("RECOVERY_PATH", "unknown transaction path scope")
    root = ws.root if entry["scope"] == "workspace" else ws.private
    path = os.path.abspath(os.path.join(root, *entry["path"].split("/")))
    allowed = ((project.model_dir, project.report_dir) if entry["scope"] == "workspace" else
               (base_dir(ws, project), manifest_path(ws, project)))
    canonical = os.path.normcase(os.path.realpath(path))
    if not any(canonical == os.path.normcase(os.path.realpath(a)) or
               canonical.startswith(os.path.normcase(os.path.realpath(a)) + os.sep) for a in allowed):
        raise PbzError("RECOVERY_PATH", "transaction path is outside the project")
    return path


_JOURNAL_STATES = {"PREPARING", "PREPARED", "APPLYING", "COMMITTED", "ROLLED_BACK", "RECOVERY_REQUIRED"}


def _pull_blocked(ws, project) -> dict | None:
    """Ordinary, forced and rebased pulls all stop while a commit lock or pending recovery exists."""
    lock = os.path.join(_transaction_dir(ws, project), ".commit-lock")
    pending = pending_recovery(ws, project)
    if pending or os.path.exists(lock):
        return {"verb": "pull", "project": project.name, "result": "RECOVERY_REQUIRED", "transactions": pending}
    return None


def _journal_ok(journal) -> bool:
    """Known states and entry shapes only. Invalid journals never contribute their payload."""
    if not isinstance(journal, dict) or type(journal.get("version")) is not int or journal["version"] != 1:
        return False
    state = journal.get("state")
    if not isinstance(state, str) or state not in _JOURNAL_STATES:
        return False
    entries = journal.get("entries")
    if not isinstance(entries, list):
        return False
    if "kind" in journal and journal["kind"] != "mirror_edit":
        return False
    mirror_edit = journal.get("kind") == "mirror_edit"
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("scope") not in (("mirror",) if mirror_edit else ("workspace", "private")):
            return False
        path = entry.get("path")
        if not isinstance(path, str) or not path or ".." in path.replace("\\", "/").split("/"):
            return False
        for key in ("before", "after"):
            if key not in entry or (entry[key] is not None and not isinstance(entry[key], str)):
                return False
        if "backup" in entry and not isinstance(entry["backup"], str):
            return False
        install_temps = entry.get("install_temps", [])
        prefix = path.replace("\\", "/").rsplit("/", 1)[-1] + ".pbz-restore-"
        if not isinstance(install_temps, list) or any(
                not isinstance(item, dict) or not _restore_artifact_name(item.get("name"), prefix)
                or type(item.get("dev")) is not int or type(item.get("ino")) is not int
                for item in install_temps):
            return False
        if mirror_edit:
            if "data" not in entry:
                return False
            data = entry["data"]
            if data is not None and not isinstance(data, str):
                return False
            if (data is None) != (entry["before"] is None):
                return False
            applied = entry.get("applied")
            if applied is not None and not isinstance(applied, str):
                return False
        elif entry["before"] is not None and "backup" not in entry:
            return False
    return True


def pending_recovery(ws, project) -> list[dict]:
    """Closed metadata only; journal payloads and backups remain private.

    A junction on the transaction directory, a transaction child, or journal.json is
    unreadable. Nothing inside that link is listed or opened. The private root itself
    may be a junction; only this directory is refused.
    """
    out = []
    directory = _transaction_dir(ws, project)
    if _reparse_link(directory):
        return [{"id": project.name, "state": "UNREADABLE"}]
    for name in sorted(list_names(directory)) if os.path.isdir(directory) else []:
        child = os.path.join(directory, name)
        if _reparse_link(child):
            out.append({"id": name, "state": "UNREADABLE"})
            continue
        if not os.path.isdir(child):
            continue
        path = os.path.join(child, "journal.json")
        if _reparse_link(path):
            out.append({"id": name, "state": "UNREADABLE"})
            continue
        try:
            with open(path, encoding="utf-8") as f:
                journal = json.load(f)
        except (OSError, ValueError):
            out.append({"id": name, "state": "UNREADABLE"})
            continue
        if not _journal_ok(journal):
            out.append({"id": name, "state": "INVALID"})
            continue
        # A retained terminal ROLLED_BACK mirror_edit journal stays
        # reachable through recovery for non-destructive reconciliation;
        # COMMITTED journals need no recovery.
        if journal["state"] != "COMMITTED" and not (
                journal["state"] == "ROLLED_BACK"
                and journal.get("kind") != "mirror_edit"):
            out.append({"id": name, "state": journal["state"]})
    return out


def _journal_save(directory, journal):
    write_text(os.path.join(directory, "journal.json"), json.dumps(journal, indent=1))


def _tree_files(directory):
    return {os.path.relpath(os.path.join(cur, name), directory).replace("\\", "/")
            for cur, _dirs, files in walk_tree(directory) for name in files}


def _must_stay(path: str, root: str | None) -> None:
    """Refuse a link or a junction below `root` before the path is read or deleted."""
    if _reparse_link(path):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(path, root)


def _copy_atomic(source, target, *, root: str | None = None):
    _must_stay(target, root)
    with open(source, "rb") as f:
        payload = f.read()
    replace_bytes(target, payload, root=root)


def _begin_transaction(ws, project, stamp, targets, authorized_before: dict | None = None):
    directory = os.path.join(_transaction_dir(ws, project), stamp)
    # Refuse unsafe targets and journal destinations before any snapshot read or journal write.
    _must_stay(directory, ws.private)
    authorized_before = authorized_before or {}
    for scope, rel, _expected in targets:
        target = _transaction_path(ws, project, {"scope": scope, "path": rel})
        trust = ws.root if scope == "workspace" else ws.private
        if os.path.lexists(target) or scope == "workspace":
            _must_stay(target, trust)
    os.makedirs(directory, exist_ok=False)
    entries = []
    _journal_save(directory, {"version": 1, "state": "PREPARING", "entries": []})
    for index, (scope, rel, expected) in enumerate(targets):
        entry = {"scope": scope, "path": rel, "after": expected}
        target = _transaction_path(ws, project, entry)
        trust = ws.root if scope == "workspace" else ws.private
        _must_stay(target, trust)
        # Additions carry expected absence from before validation. A file created later is not
        # adopted as the authorized baseline and is not copied into the backup.
        if scope == "workspace" and rel in authorized_before:
            entry["before"] = authorized_before[rel]
        else:
            entry["before"] = file_sha(target)
        if entry["before"] is not None:
            try:
                with open(target, "rb") as f:
                    content = f.read()
            except FileNotFoundError as exc:
                raise PbzError("RECOVERY_REQUIRED", "file changed during backup capture") from exc
            if sha(content) != entry["before"]:
                raise PbzError("RECOVERY_REQUIRED", "file changed during backup capture")
            backup = os.path.join(directory, "before", str(index))
            os.makedirs(os.path.dirname(backup), exist_ok=True)
            replace_bytes(backup, content, root=ws.private)
            entry["backup"] = str(index)
        entries.append(entry)
    journal = {"version": 1, "state": "PREPARED", "entries": entries}
    _journal_save(directory, journal)
    return directory, journal


def _install_temp_matches(path, identity):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and info.st_ino != 0
            and (info.st_dev, info.st_ino) == identity)


def _install_before_image(target, content, directory, journal, entry):
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    for _ in range(8):
        temp = target + ".pbz-restore-" + uuid.uuid4().hex
        try:
            fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue
        break
    else:
        raise FileExistsError("restore temp candidates already exist")

    identity = None
    try:
        try:
            info = os.fstat(fd)
            identity = (info.st_dev, info.st_ino)
            entry.setdefault("install_temps", []).append(
                {"name": os.path.basename(temp), "dev": info.st_dev, "ino": info.st_ino})
            _journal_save(directory, journal)
            if not _install_temp_matches(temp, identity):
                return False
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
        if not _install_temp_matches(temp, identity):
            return False
        os.link(temp, target)
    except (OSError, PbzError):
        if identity is not None and _install_temp_matches(temp, identity):
            os.unlink(temp)
        raise

    # A replacement can be linked in the race after the last check.
    if not _install_temp_matches(target, identity):
        return False
    if not _install_temp_matches(temp, identity):
        return False
    os.unlink(temp)
    return True


def _restore_artifact_name(name, prefix):
    return (isinstance(name, str) and name.startswith(prefix) and len(name) == len(prefix) + 32
            and all(char in "0123456789abcdef" for char in name[len(prefix):]))


def _restore_quarantine(quarantine, target) -> bool:
    try:
        os.link(quarantine, target)
    except FileExistsError:
        return False
    try:
        target_info = os.lstat(target)
        quarantine_info = os.lstat(quarantine)
        if (not target_info.st_ino or not quarantine_info.st_ino
                or not stat.S_ISREG(target_info.st_mode) or not stat.S_ISREG(quarantine_info.st_mode)
                or _reparse_link(target) or _reparse_link(quarantine)
                or not os.path.samestat(target_info, quarantine_info)):
            return False
    except OSError:
        return False
    os.unlink(quarantine)
    return True


def _restore_transaction(ws, project, directory, journal, *, preserve_external=False, applied=None):
    if not _journal_ok(journal):
        return {"result": "RECOVERY_REQUIRED"}
    conflicts = []
    # Recovery refuses third-party changes. A live push conflict instead preserves
    # those bytes while undoing every other push-owned write.
    for entry in journal["entries"]:
        if preserve_external and applied is not None and (entry["scope"], entry["path"]) not in applied:
            continue
        target = _transaction_path(ws, project, entry)
        trust = ws.root if entry.get("scope") == "workspace" else ws.private
        _must_stay(target, trust)
        if file_sha(target) not in (entry["before"], entry["after"]):
            conflicts.append(entry["path"])
        if "backup" in entry:
            backup = os.path.realpath(os.path.join(directory, "before", entry["backup"]))
            if not backup.startswith(os.path.realpath(directory) + os.sep) or file_sha(backup) != entry["before"]:
                raise PbzError("RECOVERY_BACKUP", "transaction backup is missing or invalid")
    if conflicts and not preserve_external:
        journal["state"] = "RECOVERY_REQUIRED"
        _journal_save(directory, journal)
        return {"result": "RECOVERY_CONFLICT", "conflicts": conflicts}
    for entry in reversed(journal["entries"]):
        if preserve_external and (entry["path"] in conflicts or
                (applied is not None and (entry["scope"], entry["path"]) not in applied)):
            continue
        target = _transaction_path(ws, project, entry)
        current = file_sha(target)
        if current not in (entry["before"], entry["after"]):
            conflicts.append(entry["path"])
            if not preserve_external:
                journal["state"] = "RECOVERY_REQUIRED"
                _journal_save(directory, journal)
                return {"result": "RECOVERY_CONFLICT", "conflicts": conflicts}
            continue
        if current != entry["before"]:
            trust = ws.root if entry.get("scope") == "workspace" else ws.private
            _must_stay(target, trust)
            quarantine = target + ".pbz-restore-" + uuid.uuid4().hex
            recorded = entry.get("quarantines")
            if not isinstance(recorded, list):
                recorded = entry["quarantines"] = []
            recorded.append(os.path.basename(quarantine))
            _journal_save(directory, journal)
            restored = False
            try:
                os.rename(target, quarantine)
            except FileNotFoundError:
                if current is not None:
                    conflicts.append(entry["path"])
                    if not preserve_external:
                        journal["state"] = "RECOVERY_REQUIRED"
                        _journal_save(directory, journal)
                        return {"result": "RECOVERY_CONFLICT", "conflicts": conflicts}
                    continue
                if entry["before"] is None:
                    restored = not os.path.lexists(target)
                else:
                    with open(os.path.join(directory, "before", entry["backup"]), "rb") as f:
                        content = f.read()
                    try:
                        installed = _install_before_image(target, content, directory, journal, entry)
                    except FileExistsError:
                        pass
                    else:
                        restored = installed and file_sha(target) == entry["before"]
            else:
                if file_sha(quarantine) != current:
                    # Preserve a save captured between the ownership read and rename.
                    # Keep the inode named: an editor may still write through an open handle.
                    try:
                        with open(quarantine, "rb") as f:
                            captured_bytes = f.read()
                        _install_before_image(target, captured_bytes, directory, journal, entry)
                    except OSError:
                        try:
                            _restore_quarantine(quarantine, target)
                        except OSError:
                            pass
                elif entry["before"] is None:
                    if not os.path.lexists(target) and file_sha(quarantine) == current:
                        os.remove(quarantine)
                        restored = not os.path.lexists(target)
                else:
                    with open(os.path.join(directory, "before", entry["backup"]), "rb") as f:
                        content = f.read()
                    try:
                        installed = _install_before_image(target, content, directory, journal, entry)
                    except FileExistsError:
                        # An editor recreated the target after the rename; the
                        # conflict path below retains the quarantine.
                        pass
                    except OSError:
                        try:
                            _restore_quarantine(quarantine, target)
                        except OSError:
                            pass
                        raise
                    else:
                        if installed and file_sha(target) == entry["before"] \
                                and file_sha(quarantine) == current:
                            os.remove(quarantine)
                            restored = file_sha(target) == entry["before"]
            if not restored:
                conflicts.append(entry["path"])
                journal["state"] = "RECOVERY_REQUIRED"
                _journal_save(directory, journal)
                return {"result": "RECOVERY_CONFLICT", "conflicts": conflicts}
        owned_names = set()
        recorded = entry.get("quarantines")
        parent, basename = os.path.split(target)
        prefix = basename + ".pbz-restore-"
        if isinstance(recorded, list):
            for name in recorded:
                if _restore_artifact_name(name, prefix):
                    owned_names.add(name)
        install_temps = {}
        for item in entry.get("install_temps", []):
            install_temps.setdefault(item["name"], set()).add((item["dev"], item["ino"]))
        artifacts = []
        scan_failed = False
        normalized_prefix = os.path.normcase(prefix)
        try:
            with os.scandir(parent) as iterator:
                artifacts = [item.name for item in iterator
                             if os.path.normcase(item.name).startswith(normalized_prefix)]
        except OSError:
            artifacts = []
            scan_failed = True
        unowned = scan_failed

        def target_restored():
            if entry["before"] is None:
                return not os.path.lexists(target)
            return file_sha(target) == entry["before"]

        for name in artifacts:
            artifact = os.path.join(parent, name)
            try:
                info = os.lstat(artifact)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or _reparse_link(artifact):
                unowned = True
                continue
            if name in install_temps:
                if any(_install_temp_matches(artifact, identity) for identity in install_temps[name]):
                    if not target_restored():
                        unowned = True
                        continue
                    os.unlink(artifact)
                    if not target_restored():
                        unowned = True
                else:
                    unowned = True
                continue
            digest = file_sha(artifact)
            if digest is None:
                continue
            if name in owned_names and digest in (entry["before"], entry["after"]):
                if not target_restored():
                    unowned = True
                    continue
                os.unlink(artifact)
                if not target_restored():
                    unowned = True
            else:
                unowned = True
        if unowned:
            conflicts.append(entry["path"])
            if scan_failed or not preserve_external:
                journal["state"] = "RECOVERY_REQUIRED"
                _journal_save(directory, journal)
                return {"result": "RECOVERY_CONFLICT", "conflicts": conflicts}
    journal["state"] = "ROLLED_BACK"
    _journal_save(directory, journal)
    return {"result": "ROLLED_BACK", **({"conflicts": conflicts} if conflicts else {})}


def _process_alive(pid: int) -> bool:
    # On Windows os.kill(pid, 0) can terminate a process. Query a read-only process
    # handle instead; denied/unknown state remains conservatively alive.
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel.GetExitCodeProcess.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() != 87  # invalid PID; all other errors are unknown/alive
        try:
            code = wintypes.DWORD()
            return not kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value == 259
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _pause_for_recover_hold() -> None:
    """Test seam. Unset in production.

    PBZ_RECOVER_HOLD is a directory. After this process owns the recovery guard,
    it writes held-<pid> and waits until release appears, so another recoverer
    collides with the held guard instead of starting at the same moment.
    """
    hold = os.environ.get("PBZ_RECOVER_HOLD")
    if not hold:
        return
    os.makedirs(hold, exist_ok=True)
    with open(os.path.join(hold, "held-" + str(os.getpid())), "w"):
        pass
    release = os.path.join(hold, "release")
    deadline = time.monotonic() + 20
    while not os.path.exists(release) and time.monotonic() < deadline:
        time.sleep(0.01)


def recover(ws, project, transaction_id: str | None = None) -> dict:
    """Hold the project commit lock throughout undo, including recovery after process exit."""
    parent = _transaction_dir(ws, project)
    lock = os.path.join(parent, ".commit-lock")
    owned = False
    claimed = None
    guard_fd = -1
    try:
        _contained(lock, ws.private)
        os.makedirs(parent, exist_ok=True)
        # Keep this inode: all recoverers must share the guard, including across the
        # rename/create gap. Otherwise a delayed stale-owner read can steal a fresh lock.
        guard = lock + ".recover"
        preflight_regular(guard, root=ws.private)
        guard_fd = os.open(guard, os.O_CREAT | os.O_RDWR, 0o600)
        info = os.fstat(guard_fd)
        current = os.lstat(guard)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _reparse_link(guard)
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        os.lseek(guard_fd, 0, os.SEEK_SET)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(guard_fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(guard_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"verb": "recover", "result": "COMMIT_BUSY"}
        if info.st_size == 0:
            os.write(guard_fd, b"\0")
            os.lseek(guard_fd, 0, os.SEEK_SET)
        _pause_for_recover_hold()
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                owner = int(read_checked(lock, root=ws.private))
                if owner <= 0:
                    raise ValueError()
            except ValueError:
                return {"verb": "recover", "result": "RECOVERY_REQUIRED"}
            if _process_alive(owner):
                return {"verb": "recover", "result": "COMMIT_BUSY"}
            claim = lock + ".claim-" + str(os.getpid())
            try:
                os.rename(lock, claim)
            except OSError:
                return {"verb": "recover", "result": "COMMIT_BUSY"}
            claimed = claim
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                return {"verb": "recover", "result": "COMMIT_BUSY"}
        owned = True
        with os.fdopen(fd, "w") as handle:
            handle.write(str(os.getpid()))
        return _recover(ws, project, transaction_id, _owns_lock=True, _claimed_stale=(claimed is not None))
    except OSError:
        return {"verb": "recover", "result": "RECOVERY_REQUIRED"}
    finally:
        try:
            if owned:
                remove_file(lock, root=ws.private)
            if claimed is not None:
                remove_file(claimed, root=ws.private)
        finally:
            if guard_fd >= 0:
                os.close(guard_fd)


def _recover(ws, project, transaction_id: str | None = None, *, _owns_lock=False,
             _claimed_stale: bool = False) -> dict:
    """Roll back interrupted, uncommitted pushes. Never resume a half-validated commit."""
    anchor_mirror(ws)
    if desktop.find_instance(project):
        return {"verb": "recover", "result": "DESKTOP_OPEN"}
    directory = _transaction_dir(ws, project)
    if _reparse_link(directory):
        return {"verb": "recover", "result": "RECOVERY_REQUIRED",
                "transactions": [{"id": project.name, "result": "RECOVERY_REQUIRED"}]}
    lock = os.path.join(directory, ".commit-lock")
    if _reparse_link(lock):
        return {"verb": "recover", "result": "RECOVERY_REQUIRED",
                "transactions": [{"id": project.name, "result": "RECOVERY_REQUIRED"}]}
    stale_lock = False
    if os.path.exists(lock) and not _owns_lock:
        try:
            with open(lock) as f:
                owner = int(f.read())
            if owner <= 0:
                raise ValueError()
            if _process_alive(owner):
                return {"verb": "recover", "result": "COMMIT_BUSY"}
            stale_lock = True
        except (OSError, ValueError):
            return {"verb": "recover", "result": "RECOVERY_REQUIRED"}
    pending = pending_recovery(ws, project)
    if transaction_id is not None:
        if not any(p["id"] == transaction_id for p in pending):
            return {"verb": "recover", "result": "NOT_FOUND", "transactions": []}
        pending = [p for p in pending if p["id"] == transaction_id]
    results = []
    for item in pending:
        # pending_recovery already refused this link. Do not open it from here either.
        if item.get("state") == "UNREADABLE":
            results.append({"id": item["id"], "result": "RECOVERY_REQUIRED"})
            continue
        directory = os.path.join(_transaction_dir(ws, project), item["id"])
        journal_path = os.path.join(directory, "journal.json")
        if _reparse_link(directory) or _reparse_link(journal_path):
            results.append({"id": item["id"], "result": "RECOVERY_REQUIRED"})
            continue
        try:
            with open(journal_path, encoding="utf-8") as f:
                journal = json.load(f)
            if not _journal_ok(journal):
                result = {"result": "RECOVERY_REQUIRED"}
            elif journal.get("kind") == "mirror_edit":
                from .mirror_txn import restore
                result = restore(ws, project, directory, journal)
                if result["result"] == "ROLLED_BACK":
                    shutil.rmtree(directory, ignore_errors=True)
            else:
                result = _restore_transaction(ws, project, directory, journal)
        except (OSError, ValueError, KeyError, PbzError):
            result = {"result": "RECOVERY_REQUIRED"}
        results.append({"id": item["id"], **result})
    failed = any(r["result"] != "ROLLED_BACK" for r in results)
    if stale_lock and not failed:
        remove_file(lock, root=ws.private)
    return {"verb": "recover", "result": "RECOVERY_REQUIRED" if failed
            else "RECOVERED" if results or stale_lock or _claimed_stale else "NOTHING_TO_RECOVER", "transactions": results}


_UNSUPPORTED_HINT = ("the visual declares a visualContainer schema this build does not model; a push "
                     "must keep the $schema declaration bytes and a parseable candidate; revert the "
                     "change in the mirror or make it in Power BI Desktop")


def _candidate_root(text: str):
    """Parsed root of a push candidate, or None: no parse, not an object, or a non-ASCII number spelling."""
    try:
        root = pbir.parse_json(text)
    except pbir.JsonError:
        return None
    if not isinstance(root, pbir.JObj):
        return None
    stack = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, pbir.JLit) and node.raw not in ("true", "false", "null") \
                and not tokens.ASCII_NUMBER_RE.fullmatch(node.raw):
            return None
        if isinstance(node, pbir.JObj):
            stack.extend(value for _, value in node.pairs)
        elif isinstance(node, pbir.JArr):
            stack.extend(node.items)
    return root


_GROW_TO_FIT = {"expr": {"Literal": {"Value": "'growToFit'"}}}
_SCOPED_EDITS_HINT = ("visualContainer 2.13.0 table visuals accept a position.width number and/or "
                      "columnHeaders.columnAdjustment='growToFit', with nothing else riding along; "
                      "revert the other changes in the mirror or make them in Power BI Desktop")
_MALFORMED_SCOPED_HINT = ("the visualContainer 2.13.0 table visual has an ambiguous or malformed "
                          "columnHeaders or position shape, so the scoped edit cannot be verified; "
                          "fix the shape in Power BI Desktop")
_INTERNAL_SCOPED_HINT = ("the scoped-edit guard could not verify this visual; no change was pushed; "
                         "make the edit in Power BI Desktop")


def _scoped_py(node):
    """Plain value of a pbir AST node with JSON numbers as exact Decimals.

    Raises ValueError on a non-ASCII number spelling (the real document does
    not pass _candidate_root) and InvalidOperation on a token outside
    Decimal range; the caller turns both into a fail-closed refusal.
    """
    if isinstance(node, pbir.JObj):
        return {key.value: _scoped_py(value) for key, value in node.pairs}
    if isinstance(node, pbir.JArr):
        return [_scoped_py(item) for item in node.items]
    if isinstance(node, pbir.JStr):
        return node.value
    if node.raw == "true":
        return True
    if node.raw == "false":
        return False
    if node.raw == "null":
        return None
    if not tokens.ASCII_NUMBER_RE.fullmatch(node.raw):
        raise ValueError("non-ASCII number spelling")
    number = Decimal(node.raw)
    if not number.is_finite():
        raise ValueError("unrepresentable scoped number")
    return number


def _py_paths(a, b, path: tuple = ()) -> list[tuple]:
    """Every path where two scoped-converted JSON values differ.

    Decimals compare numerically (1 == 1.0); bool is distinct from numbers;
    object key order is insignificant; array order and length are significant.
    """
    if isinstance(a, bool) or isinstance(b, bool):
        return [] if type(a) is type(b) and a == b else [path]
    if isinstance(a, Decimal) or isinstance(b, Decimal):
        return [] if isinstance(a, Decimal) and isinstance(b, Decimal) and a == b else [path]
    if type(a) is not type(b):
        return [path]
    if isinstance(a, dict):
        out = []
        for key, value in a.items():
            if key not in b:
                out.append(path + (key,))
            else:
                out += _py_paths(value, b[key], path + (key,))
        return out + [path + (key,) for key in b if key not in a]
    if isinstance(a, list):
        if len(a) != len(b):
            return [path]
        return [p for i, (x, y) in enumerate(zip(a, b)) for p in _py_paths(x, y, path + (i,))]
    return [] if a == b else [path]


def _canon(value):
    """Hashable canonical key under the scoped comparator's equality."""
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, Decimal):
        return ("num", value)
    if isinstance(value, dict):
        return ("obj", tuple(sorted((key, _canon(item)) for key, item in value.items())))
    if isinstance(value, list):
        return ("arr", tuple(_canon(item) for item in value))
    return ("lit", value)


def _headers(doc):
    """(state, entries): state is absent, list, or malformed for columnHeaders."""
    visual = doc.get("visual") if isinstance(doc.get("visual"), dict) else {}
    objects = visual.get("objects")
    if not isinstance(objects, dict) or "columnHeaders" not in objects:
        return ("absent", [])
    headers = objects["columnHeaders"]
    return ("list", headers) if isinstance(headers, list) else ("malformed", [])


def _is_default(entry) -> bool:
    return isinstance(entry, dict) and entry.get("selector") is None


def _has_grow(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    props = entry.get("properties")
    return isinstance(props, dict) and not _py_paths(props.get("columnAdjustment"), _GROW_TO_FIT)


def _identity(entry):
    """Canonical entry identity stripped of selector and columnAdjustment."""
    stripped = {key: value for key, value in entry.items() if key != "selector"}
    props = stripped.get("properties")
    if isinstance(props, dict):
        stripped = {**stripped,
                    "properties": {k: v for k, v in props.items() if k != "columnAdjustment"}}
    return _canon(stripped)


def _grow_changed(real, cand) -> bool:
    """True when a selector-less growToFit is gained or transferred.

    Fires on a selector-less grow count increase, a directional membership
    transfer between selector classes, a selector-specific grow gain beside
    an existing default grow, or any semantic header change in an ambiguous
    document outside the pure non-grow insertion/deletion exception.
    Enforcement is per document.
    """
    _, real_entries = _headers(real)
    _, cand_entries = _headers(cand)
    real_default = [e for e in real_entries if _is_default(e)]
    cand_default = [e for e in cand_entries if _is_default(e)]
    cand_grow = sum(1 for e in cand_default if _has_grow(e))
    if not cand_grow:
        return False
    if cand_grow > sum(1 for e in real_default if _has_grow(e)):
        return True
    def counts(entries, default):
        return Counter(_identity(e) for e in entries
                       if isinstance(e, dict) and _is_default(e) is default)
    real_sl, cand_sl = counts(real_entries, True), counts(cand_entries, True)
    real_ss, cand_ss = counts(real_entries, False), counts(cand_entries, False)
    for key in set(real_sl) | set(cand_sl) | set(real_ss) | set(cand_ss):
        if (real_sl[key] > cand_sl[key] and cand_ss[key] > real_ss[key]) or \
                (real_ss[key] > cand_ss[key] and cand_sl[key] > real_sl[key]):
            return True
    # A selector-specific grow appearing beside an existing default grow is
    # indistinguishable from a membership transfer with property edits.
    real_ss_grow = sum(1 for e in real_entries
                       if isinstance(e, dict) and not _is_default(e) and _has_grow(e))
    cand_ss_grow = sum(1 for e in cand_entries
                       if isinstance(e, dict) and not _is_default(e) and _has_grow(e))
    if cand_ss_grow > real_ss_grow and sum(1 for e in real_default if _has_grow(e)):
        return True
    if (len(real_default) >= 2 or len(cand_default) >= 2) \
            and _py_paths(_headers(real)[1], _headers(cand)[1]):
        # Ambiguous defaults: any header change beside a grow refuses, except a
        # pure non-grow selector-less insertion/deletion that leaves grow
        # carriers and selector entries untouched.
        def _pure_insert_delete(short, long):
            inserted = []
            idx = 0
            for entry in long:
                if idx < len(short) and _canon(entry) == _canon(short[idx]):
                    idx += 1
                else:
                    inserted.append(entry)
            return idx == len(short) and all(
                isinstance(e, dict) and _is_default(e) and not _has_grow(e)
                for e in inserted)
        index_gain = len(real_default) >= 2 and len(cand_default) >= 2 and any(
            _has_grow(cand_default[i])
            and not (_has_grow(real_default[i]) if i < len(real_default) else False)
            for i in range(len(cand_default)))
        insertion = _pure_insert_delete(real_entries, cand_entries)
        deletion = _pure_insert_delete(cand_entries, real_entries) and [
            i for i, e in enumerate(real_default) if _has_grow(e)] == [
            i for i, e in enumerate(cand_default) if _has_grow(e)]
        if not deletion and not (insertion and not index_gain):
            return True
    return False


def _scoped_edit_refusal(real_root, cand_root) -> dict | None:
    """Refusal fields when a scoped edit carries unrelated changes, else None.

    The scoped edits are setting position.width to a JSON number (creation and
    repair included) and gaining columnAdjustment='growToFit' on the default
    columnHeaders entry; the pair may land together. The candidate must then
    equal the real document with those edits applied, under exact Decimal
    comparison. Ambiguous or malformed header shapes refuse when a grow
    transition engages. Enforcement is per document: a scoped edit in one
    visual does not restrict generic edits in another. Conversion failures
    refuse fail-closed even without a transition; otherwise candidates with
    neither transition are left to the generic guard, subject to the
    enumerated conservative grow triggers. Paths name object members and
    array indexes only.
    """
    try:
        return _scoped_edit_check(real_root, cand_root)
    except Exception:
        return {"reason": "scoped_guard_internal", "paths": ["visual"]}


def _scoped_edit_check(real_root, cand_root) -> dict | None:
    try:
        real, cand = _scoped_py(real_root), _scoped_py(cand_root)
    except (ValueError, InvalidOperation):
        return {"reason": "malformed_scoped_shape", "paths": ["visual"]}
    real_pos = real.get("position") if isinstance(real.get("position"), dict) else {}
    cand_pos = cand.get("position") if isinstance(cand.get("position"), dict) else {}
    width = cand_pos.get("width")
    width_changed = isinstance(width, Decimal) and (
        not isinstance(real_pos.get("width"), Decimal) or width != real_pos["width"])
    grow_changed = _grow_changed(real, cand)
    if not (width_changed or grow_changed):
        return None
    if width_changed and "position" in real and not isinstance(real["position"], dict):
        return {"reason": "malformed_scoped_shape", "paths": ["position"]}
    if grow_changed:
        refusal = _malformed_headers_refusal(real, cand)
        if refusal is not None:
            return refusal
    expected = copy.deepcopy(real)
    if width_changed:
        expected.setdefault("position", {})["width"] = width
    if grow_changed:
        evisual = expected.setdefault("visual", {})
        eobjects = evisual.setdefault("objects", {})
        entries = eobjects.setdefault("columnHeaders", [])
        index = next((i for i, e in enumerate(entries) if _is_default(e)), None)
        if index is None:
            entries.append({"properties": {"columnAdjustment": copy.deepcopy(_GROW_TO_FIT)}})
        else:
            entries[index].setdefault("properties", {})["columnAdjustment"] = \
                copy.deepcopy(_GROW_TO_FIT)
    paths = [".".join(str(part) for part in path) for path in _py_paths(expected, cand)]
    return {"paths": paths, "_waivable_reason": "scoped_extra_paths"} if paths else None


def _malformed_headers_refusal(real, cand) -> dict | None:
    """Enumerated ambiguous/malformed header refusals for a grow transition."""
    for doc in (real, cand):
        visual = doc.get("visual") if isinstance(doc.get("visual"), dict) else {}
        if "objects" in visual and not isinstance(visual["objects"], dict):
            return {"reason": "malformed_scoped_shape",
                    "paths": ["visual.objects.columnHeaders"]}
        state, entries = _headers(doc)
        if state == "malformed" or any(not isinstance(e, dict) for e in entries) \
                or sum(1 for e in entries if _is_default(e)) >= 2:
            return {"reason": "malformed_scoped_shape",
                    "paths": ["visual.objects.columnHeaders"]}
    _, entries = _headers(real)
    for index, entry in enumerate(entries):
        if _is_default(entry) and "properties" in entry \
                and not isinstance(entry["properties"], dict):
            return {"reason": "malformed_scoped_shape",
                    "paths": [f"visual.objects.columnHeaders.{index}.properties"]}
    return None


def _unsupported_guard(ws: Workspace, project: Project, changed: list[str], files: dict,
                       new_real: dict, *, unsafe: bool = False, waivers: set[str] | None = None) -> dict | None:
    """The generic guard for a changed visual whose real file declares an unmodeled
    visualContainer version (state "unsupported"). The real file must not have drifted
    since pull, the detokenized candidate must parse as a JSON object with ASCII number
    spellings only, and the candidate's $schema bytes must equal the real file's.
    Other changes are carried, whether they came from pbz edit, style, or a direct
    edit of the mirror file, except a 2.13.0 tableEx width set or growToFit gain and
    the enumerated conservative grow triggers and conversion failures in
    _scoped_edit_refusal: those scoped
    edits may land together but carry nothing else (see _scoped_edit_refusal). Known-version and unrecognized
    visuals get no guard here.
    """
    for rel in changed:
        if rel.rsplit("/", 1)[-1].lower() != "visual.json" or not tokens._report_document(rel):
            continue  # the same document predicate pull applies before tokenizing
        try:
            raw = _checked_raw(_real_path(ws, rel), ws.root)
        except PbzError:
            raw = None
        if raw is None or hashlib.sha256(raw).hexdigest() != files[rel].get("real"):
            return {"verb": "push", "project": project.name, "result": "CONFLICT", "files": [rel],
                    "hint": "real files changed since pull (Desktop save?). Run `pbz pull --rebase`."}
        try:
            real_text, _real_bom = _split_bom(raw)
            real_root = pbir.parse_json(real_text)
        except (UnicodeDecodeError, pbir.JsonError):
            continue  # not recognizable; the existing flows govern this file
        state, version = tokens.visual_schema_state(real_root.get("$schema"))
        if state != "unsupported":
            continue
        cand_text = new_real[rel][0]
        cand_root = _candidate_root(cand_text)
        if cand_root is None:
            return {"verb": "push", "project": project.name, "result": "UNSUPPORTED", "file": rel,
                    "reason": "unparseable_candidate", "hint": _UNSUPPORTED_HINT}
        real_schema = real_root.get("$schema")
        cand_schema = cand_root.get("$schema")
        real_slice = real_text[real_schema.start:real_schema.end] if real_schema is not None else None
        cand_slice = cand_text[cand_schema.start:cand_schema.end] if cand_schema is not None else None
        if cand_slice != real_slice:
            return {"verb": "push", "project": project.name, "result": "UNSUPPORTED", "file": rel,
                    "paths": ["$schema"], "hint": _UNSUPPORTED_HINT}
        visual = real_root.get("visual")
        kind = visual.get("visualType") if isinstance(visual, pbir.JObj) else None
        if version == "2.13.0" and isinstance(kind, pbir.JStr) and kind.value == "tableEx":
            refusal = _scoped_edit_refusal(real_root, cand_root)
            if refusal is not None:
                tag = refusal.pop("_waivable_reason", None)
                if unsafe and tag == "scoped_extra_paths":
                    if waivers is not None:
                        waivers.add("scoped_extra_paths")
                    continue
                hint = {"malformed_scoped_shape": _MALFORMED_SCOPED_HINT,
                        "scoped_guard_internal": _INTERNAL_SCOPED_HINT}.get(
                            refusal.get("reason"), _SCOPED_EDITS_HINT)
                return {"verb": "push", "project": project.name, "result": "UNSUPPORTED", "file": rel,
                        **refusal, "hint": hint}
    return None


def _pending_resources(ws, project, report_json_text: str):
    """(custom visual packages, staged images) registered by this report.json.

    One detection path shared by push staging and bound-evidence refresh, so
    the two cannot diverge on what counts as pending.
    """
    from . import images, visuals
    if not report_json_text:
        return {}, {}
    return visuals.pending_for(ws, report_json_text), images.staged(ws, project, report_json_text)


def _staged_inventory(stage: str, project: Project) -> dict:
    """Mirrored inventory of the staged copy: {rel: raw-byte sha256}.

    _scope runs directly on the staged dirs; the stage lives under
    ws.private, outside the ws.root filter project_files applies.
    """
    out = {}
    for top, kind in ((project.name + ".SemanticModel", "model"),
                      (project.name + ".Report", "report")):
        base = os.path.join(stage, top)
        if not os.path.isdir(base):
            continue
        for rel in _scope(base, kind):
            out[f"{top}/{rel}"] = file_sha(os.path.join(base, *rel.split("/")))
    return out


def _push(ws: Workspace, project: Project, reload: bool = False, dry_run: bool = False,
         only: list[str] | None = None, preflight_only: bool = False, unsafe: bool = False,
         expected_inventory: dict | None = None) -> dict:
    # The push log is checked before any project mutation. A later append failure stays a warning.
    preflight_push_log(ws)
    pending = pending_recovery(ws, project)
    if pending:
        return {"verb": "push", "result": "RECOVERY_REQUIRED", "transactions": pending}
    man = load_manifest(ws, project)
    if not man:
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    anchor_mirror(ws)
    blocked = excluded_mirror_additions(ws, project)
    if blocked:
        return {"verb": "push", "project": project.name, "result": "REFUSED",
                "files": blocked, "hint": "files under excluded directories are not part of the model"}
    ch, held = _select(mirror_changes(ws, project, man, checked=True), only)
    if not any(ch.values()) and not preflight_only:
        return {"verb": "push", "project": project.name, "result": "NOTHING_TO_PUSH",
                **({"held_back": held} if held else {})}
    files = man.get("files", {})
    touched = ch["changed"] + ch["added"] + ch["deleted"]
    outside_paths = [rel for rel in touched
                     if _path_outside_project(os.path.join(ws.mirror, *rel.split("/")), rel, ws, project)]
    if outside_paths:
        return {"verb": "push", "project": project.name, "result": "REFUSED", "files": sorted(outside_paths),
                "hint": "files under excluded directories are not part of the model"}
    conflicts = []
    for rel in ch["changed"] + ch["deleted"]:
        real = _real_path(ws, rel)
        _must_stay(real, ws.root)
        if file_sha(real) != files[rel].get("real"):
            conflicts.append(rel)
        if files[rel].get("lossy"):
            conflicts.append(rel + " (not round-trippable, edit in Desktop)")
    for rel in ch["added"]:
        real = _real_path(ws, rel)
        _must_stay(real, ws.root)
        if os.path.exists(real):
            conflicts.append(rel)
    if conflicts:
        return {"verb": "push", "project": project.name, "result": "CONFLICT", "files": conflicts,
                "hint": "real files changed since pull (Desktop save?). Run `pbz pull --rebase`."}
    waivers: set[str] = set()
    model_touched = any(r.startswith(project.name + ".SemanticModel/") for r in touched)
    open_inst = desktop.find_instance(project)
    if not preflight_only or unsafe:
        if open_inst and (model_touched or not reload):
            if unsafe:
                waivers.add("DESKTOP_OPEN")
            else:
                return {"verb": "push", "project": project.name, "result": "DESKTOP_OPEN",
                        "hint": "close Desktop first (`pbz desktop close`), or use --reload for report-only changes"}
        if open_inst and (open_inst.get("unsaved") or
                          (unsafe and "DESKTOP_OPEN" in waivers and open_inst.get("unsaved") is not False)):
            return {"verb": "push", "project": project.name, "result": "DESKTOP_DIRTY",
                    "hint": "Desktop has unsaved changes a reload would discard: ask the user to save (then pbz pull "
                            "--rebase) or close it"}
        if model_touched and os.path.exists(os.path.join(project.model_dir, ".pbi", "unappliedChanges.json")):
            return {"verb": "push", "project": project.name, "result": "PENDING_PQ_CHANGES",
                    "hint": "Desktop holds Power Query edits that were never applied; applying them later would "
                            "overwrite these model changes. Ask the user to apply or discard them in Desktop, save, "
                            "then pbz pull --rebase"}
    tm = tokens.TokenMap(ws.private)
    new_real: dict[str, tuple[str, bytes]] = {}
    captured_mirror: dict[str, tuple[str, bytes]] = {}
    unknown_all: list[str] = []
    for rel in ch["changed"] + ch["added"]:
        raw = _checked_raw(os.path.join(ws.mirror, *rel.split("/")), ws.mirror)
        if raw is None:
            return {"verb": "push", "project": project.name, "result": "CONFLICT",
                    "hint": "project files changed during validation; pull and retry"}
        mtext, bom = _split_bom(raw)
        captured_mirror[rel] = (mtext, bom)
        rtext, unknown = _detokenize(rel, mtext, tm)
        unknown_all += unknown
        new_real[rel] = (rtext, bom)
    if unknown_all:
        return {"verb": "push", "project": project.name, "result": "UNKNOWN_TOKEN",
                "tokens": sorted(set(unknown_all))}
    refused = _unsupported_guard(ws, project, ch["changed"], files, new_real, unsafe=unsafe, waivers=waivers)
    if refused:
        return refused
    # Candidate bytes and the preconditions they were read against, before validation.
    # Added paths were authorized as absent. Do not hash a file that appears later.
    pre_real = {rel: files[rel].get("real") for rel in ch["changed"] + ch["deleted"]}
    pre_real.update({rel: None for rel in ch["added"]})
    pre_mirror = {rel: hashlib.sha256(bom + mtext.encode("utf-8")).hexdigest()
                  for rel, (mtext, bom) in captured_mirror.items()}
    pre_mirror.update({rel: None for rel in ch["deleted"]})
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
    # The staged copy is not the real project. Name a pbz-workspace directory so
    # definition reads trust this tree and still refuse the real model folder.
    stage_root = os.path.join(ws.private, "stage", stamp)
    stage = os.path.join(stage_root, "pbz-workspace")
    # A junction at private/stage would make copytree write the real model outside the store.
    _contained(stage_root, ws.private)
    transaction = None
    try:
        for src in (project.model_dir, project.report_dir):
            if os.path.isdir(src):
                shutil.copytree(src, os.path.join(stage, os.path.basename(src)),
                                ignore=shutil.ignore_patterns(".pbi", "DAXQueries", "TMDLScripts"))
        if os.path.exists(project.pbip):
            shutil.copy2(project.pbip, os.path.join(stage, os.path.basename(project.pbip)))
        for rel, (rtext, bom) in new_real.items():
            write_text(os.path.join(stage, *rel.split("/")), rtext, bom)
        for rel in ch["deleted"]:
            p = os.path.join(stage, *rel.split("/"))
            if os.path.exists(p):
                remove_file(p, root=stage)
                _prune_empty(p, os.path.join(stage, rel.split("/")[0]))
        from . import images, visuals  # private custom visuals and images staged since the last push travel with it
        srj = os.path.join(stage, project.name + ".Report", "definition", "report.json")
        new_rj = read_text(srj)[0] if os.path.exists(srj) else ""
        pkgs, imgs_new = _pending_resources(ws, project, new_rj)
        real_rj = os.path.join(project.report_dir, "definition", "report.json")
        imgs_drop = images.dropped(read_text(real_rj)[0], new_rj) if new_rj and os.path.exists(real_rj) else []
        if expected_inventory is not None and (pkgs or imgs_new or imgs_drop):
            # Bound refresh validates saved files only. Pending resources live
            # outside the mirrored inventory, so the staged hash check cannot
            # see them; refuse explicitly before installing or deleting.
            return {"verb": "push", "project": project.name, "result": "CONFLICT",
                    "hint": "pending staged visuals or images; push before refreshing bound evidence"}
        if pkgs:
            visuals.install(pkgs, os.path.join(stage, project.name + ".Report"))
        images.install(imgs_new, os.path.join(stage, project.name + ".Report"), root=ws.private)
        images.delete(imgs_drop, os.path.join(stage, project.name + ".Report"), root=ws.private)
        if expected_inventory is not None and _staged_inventory(stage, project) != expected_inventory:
            return {"verb": "push", "project": project.name, "result": "CONFLICT",
                    "hint": "staged files differ from the captured inventory; pull and retry"}
        findings = validate.run_stage(ws, project, stage, tm)
        if expected_inventory is not None and _staged_inventory(stage, project) != expected_inventory:
            return {"verb": "push", "project": project.name, "result": "CONFLICT",
                    "hint": "staged files changed during validation; pull and retry"}
        if any(file_sha(_real_path(ws, rel)) != pre_real[rel] for rel in pre_real) or \
                any(_post_mirror_hash(ws, rel) != pre_mirror[rel] for rel in pre_mirror):
            return {"verb": "push", "project": project.name, "result": "CONFLICT",
                    "hint": "project files changed during validation; pull and retry"}
        errors = [f for f in findings if f["severity"] == "error"]
        summary = []
        for rel in touched:
            old = None
            bpath = os.path.join(base_dir(ws, project), *rel.split("/"))
            if os.path.exists(bpath):
                old = read_text(bpath)[0]
            # Changed/added text came from the checked capture. Deleted entries stay None —
            # never reopen the mirror (a recreated alias must not be read for the summary).
            new = captured_mirror[rel][0] if rel in captured_mirror else None
            summary += _object_summary(rel, old, new)
        if errors or dry_run or preflight_only:
            out = {"verb": "push", "project": project.name, "result": "INVALID" if errors else "DRY_RUN_OK",
                   "objects": summary, "findings": findings, **({"held_back": held} if held else {})}
            if unsafe and waivers and not errors:
                out["unsafe_waivers"] = sorted(waivers)
            return out
        authored_before = {}
        authored_after = {}
        for rel in ch["changed"] + ch["added"]:
            bpath = os.path.join(base_dir(ws, project), *rel.split("/"))
            authored_before[rel] = read_text(bpath)[0] if os.path.exists(bpath) else None
            authored_after[rel] = captured_mirror[rel][0]
        # Include every resource file, not only its report.json registration, in recovery.
        resource_paths = set()
        for guid in pkgs:
            prefix = f"{project.name}.Report/CustomVisuals/{guid}"
            resource_paths.update(prefix + "/" + p for p in
                                  _tree_files(os.path.join(project.report_dir, "CustomVisuals", guid)) |
                                  _tree_files(os.path.join(stage, project.name + ".Report", "CustomVisuals", guid)))
        resource_paths.update(f"{project.name}.Report/StaticResources/RegisteredResources/{item}"
                              for item in set(imgs_new) | set(imgs_drop))
        real_targets = {}
        for rel in set(touched) | resource_paths:
            if rel in new_real:
                rtext, bom = new_real[rel]
                real_targets[rel] = hashlib.sha256(bom + rtext.encode("utf-8")).hexdigest()
            else:
                real_targets[rel] = file_sha(os.path.join(stage, *rel.split("/")))
        new_files = copy.deepcopy(files)
        private_targets = {}
        for rel in ch["changed"] + ch["added"]:
            mtext, bom = captured_mirror[rel]
            mirror_hash = hashlib.sha256(bom + mtext.encode("utf-8")).hexdigest()
            new_files[rel] = {"real": real_targets[rel], "mirror": mirror_hash}
            private_targets[os.path.relpath(os.path.join(base_dir(ws, project), *rel.split("/")), ws.private).replace("\\", "/")] = mirror_hash
        for rel in ch["deleted"]:
            new_files.pop(rel, None)
            private_targets[os.path.relpath(os.path.join(base_dir(ws, project), *rel.split("/")), ws.private).replace("\\", "/")] = None
        expected_manifest = {**man, "files": new_files}
        private_targets[os.path.relpath(manifest_path(ws, project), ws.private).replace("\\", "/")] = sha(json.dumps(expected_manifest, indent=1))
        transaction = _begin_transaction(ws, project, stamp,
                                         [("workspace", p, h) for p, h in sorted(real_targets.items())] +
                                         [("private", p, h) for p, h in sorted(private_targets.items())],
                                         pre_real)
        directory, journal = transaction
        applied = set()
        if any(file_sha(_transaction_path(ws, project, e)) != e["before"] for e in journal["entries"]):
            journal["state"] = "ROLLED_BACK"
            _journal_save(directory, journal)
            transaction = None
            return {"verb": "push", "result": "CONFLICT", "hint": "project files changed during staging; pull and retry"}
        journal["state"] = "APPLYING"
        _journal_save(directory, journal)
        # Conservative privacy accounting precedes mutation. Failed attempts may retain literal
        # hashes, but recovery must never loosen disclosure budgets or lose authored literals.
        from .checks import record_authored
        record_authored(ws, authored_before, authored_after)
        backup = os.path.join(ws.private, "backups", stamp)
        for rel in sorted(set(ch["changed"] + ch["deleted"]) | resource_paths):
            real = _real_path(ws, rel)
            _must_stay(real, ws.root)
            if not os.path.isfile(real):
                continue
            dst = os.path.join(backup, *rel.split("/"))
            _must_stay(dst, ws.private)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(real, "rb") as f:
                replace_bytes(dst, f.read(), root=ws.private)
        if any(file_sha(_real_path(ws, rel)) != h for rel, h in pre_real.items()) or \
                any(_post_mirror_hash(ws, rel) != h for rel, h in pre_mirror.items()):
            restored = _restore_transaction(ws, project, directory, journal, preserve_external=True, applied=applied)
            transaction = None
            return {"verb": "push", "project": project.name, **restored,
                    "result": "CONFLICT" if restored.get("result") == "ROLLED_BACK" else restored["result"]}
        for rel, (rtext, bom) in new_real.items():
            write_text(_real_path(ws, rel), rtext, bom, root=ws.root)
            applied.add(("workspace", rel))
        for rel in ch["deleted"]:
            remove_file(_real_path(ws, rel), root=ws.root)
            applied.add(("workspace", rel))
            _prune_empty(_real_path(ws, rel), os.path.join(ws.root, rel.split("/")[0]))
        # Commit staged resources by atomic file replacement as well; directory replacement
        # could otherwise leave a partially copied package with an unrecognizable hash.
        for rel in sorted(resource_paths):
            target = _real_path(ws, rel)
            source = os.path.join(stage, *rel.split("/"))
            _must_stay(target, ws.root)
            if os.path.isfile(source):
                _copy_atomic(source, target, root=ws.root)
                applied.add(("workspace", rel))
            elif os.path.lexists(target):
                remove_file(target, root=ws.root)
                applied.add(("workspace", rel))
                _prune_empty(target, project.report_dir)
        if any(file_sha(_real_path(ws, rel)) != h for rel, h in real_targets.items()) or \
                any(_post_mirror_hash(ws, rel) != h for rel, h in pre_mirror.items()):
            restored = _restore_transaction(ws, project, directory, journal, preserve_external=True, applied=applied)
            transaction = None
            return {"verb": "push", "project": project.name, **restored,
                    "result": "CONFLICT" if restored.get("result") == "ROLLED_BACK" else restored["result"]}
        installed, img_in, img_out = sorted(pkgs), sorted(imgs_new), sorted(imgs_drop)
        for rel in ch["changed"] + ch["added"]:
            mtext, bom = captured_mirror[rel]
            mirror_hash = hashlib.sha256(bom + mtext.encode("utf-8")).hexdigest()
            files[rel] = {"real": real_targets[rel], "mirror": mirror_hash}
            bp = os.path.join(base_dir(ws, project), *rel.split("/"))
            write_text(bp, mtext, bom, root=ws.private)
            applied.add(("private", os.path.relpath(bp, ws.private).replace("\\", "/")))
        for rel in ch["deleted"]:
            files.pop(rel, None)
            bp = os.path.join(base_dir(ws, project), *rel.split("/"))
            if os.path.exists(bp):
                remove_file(bp, root=ws.private)
                applied.add(("private", os.path.relpath(bp, ws.private).replace("\\", "/")))
        man["files"] = files
        save_manifest(ws, project, man)
        applied.add(("private", os.path.relpath(manifest_path(ws, project), ws.private).replace("\\", "/")))
        journal["state"] = "COMMITTED"
        _journal_save(directory, journal)
        transaction = None  # Project and synchronization metadata have committed together.
        waiver_list = sorted(waivers) if (unsafe and waivers) else None
        warnings = []
        for phase, operation in (
            ("RESOURCE_CLEANUP", lambda: (visuals.clear_pending(ws, installed), images.clear_pending(ws, project, img_in))),
            ("HISTORY", lambda: (_log_push(ws, project, stamp, summary, waivers=waiver_list) if waiver_list else _log_push(ws, project, stamp, summary), snapshot(ws, project, "push"))),
        ):
            try:
                operation()
            except (OSError, ValueError, PbzError):
                warnings.append({"code": "POST_COMMIT_" + phase, "message": "commit succeeded; follow-up work is incomplete"})
        result = {"verb": "push", "project": project.name, "result": "PUSHED", "objects": summary,
                  "findings": findings, "backup": stamp}
        if waiver_list:
            result["unsafe_waivers"] = waiver_list
        if installed:
            result["custom_visuals_installed"] = installed
        if img_in:
            result["images_installed"] = img_in
        if img_out:
            result["images_removed"] = img_out
        if held:
            result["held_back"] = held  # still pending in the mirror
        if warnings:
            result["warnings"] = warnings
        if reload and open_inst:
            try:
                result["reload"] = desktop.reload(project)
            except Exception:
                result["reload"] = "RELOAD_FAILED"
        return result
    except BaseException:
        if transaction is None:
            raise
        directory, journal = transaction
        try:
            restored = _restore_transaction(ws, project, directory, journal)
        except (OSError, ValueError, PbzError):
            restored = {"result": "RECOVERY_REQUIRED"}
        return {"verb": "push", "project": project.name, **restored,
                "error": "COMMIT_FAILED", "transaction": stamp,
                "hint": "inspect recovery status before retrying; diagnostic content remains private"}
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)


def push(ws: Workspace, project: Project, reload: bool = False, dry_run: bool = False,
         only: list[str] | None = None, preflight_only: bool = False, unsafe: bool = False,
         expected_inventory: dict | None = None) -> dict:
    preflight_push_log(ws)
    if dry_run or preflight_only:
        return _push(ws, project, reload, dry_run, only, preflight_only, unsafe=unsafe,
                     expected_inventory=expected_inventory)
    directory = _transaction_dir(ws, project)
    lock = os.path.join(directory, ".commit-lock")
    if _reparse_link(ws.private) or _reparse_link(lock):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(lock, ws.private)
    os.makedirs(directory, exist_ok=True)
    if _reparse_link(directory) or _reparse_link(lock):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(lock, ws.private)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return {"verb": "push", "result": "RECOVERY_REQUIRED" if pending_recovery(ws, project) else "COMMIT_BUSY",
                "hint": "another commit or an interrupted commit owns the project lock"}
    try:
        with os.fdopen(fd, "w") as f:
            f.write(str(os.getpid()))
        return _push(ws, project, reload, dry_run, only, preflight_only, unsafe=unsafe,
                     expected_inventory=expected_inventory)
    finally:
        remove_file(lock, root=ws.private)


def preflight(ws: Workspace, project: Project, only: list[str] | None = None, unsafe: bool = False,
              expected_inventory: dict | None = None) -> dict:
    """Run the same private staged validators as push, without changing files or Desktop.

    Safe preflight is unchanged while Desktop is open or dirty. Unsafe preflight applies
    the push waivers and evaluates the retained Desktop refusals (DESKTOP_DIRTY,
    PENDING_PQ_CHANGES) for the state observed at preflight time. It validates the saved
    files plus mirror changes, not unsaved UI state. Conflict/token checks still apply.
    """
    result = push(ws, project, dry_run=True, only=only, preflight_only=True, unsafe=unsafe,
                  expected_inventory=expected_inventory)
    result["verb"] = "preflight"
    if result.get("result") == "DRY_RUN_OK":
        result["result"] = "PREFLIGHT_OK"
    if unsafe and result.get("result") == "PREFLIGHT_OK":
        result["unsafe"] = True
    result["scope"] = "saved files plus selected mirror changes"
    return result


def _real_path(ws: Workspace, rel: str) -> str:
    return os.path.join(ws.root, *rel.split("/"))


def _prune_empty(path: str, stop: str) -> None:
    """Remove the folders a deleted file leaves empty (a deleted visual's folder), up to `stop`."""
    stop = os.path.normcase(os.path.abspath(stop))
    d = os.path.dirname(os.path.abspath(path))
    while os.path.normcase(d).startswith(stop + os.sep) and os.path.isdir(d) and not list_names(d):
        os.rmdir(d)
        d = os.path.dirname(d)


def revert(ws: Workspace, project: Project, paths: list[str] | None = None, obj: str | None = None) -> dict:
    """Discard mirror edits: whole files back to the last pulled / pushed text (`paths`, globs allowed), or
    one TMDL object (`obj` = "measure 'Table'[Name]" style: kind, table, name) back to its base block."""
    from .mirror_txn import transaction

    def apply():
        man = load_manifest(ws, project)
        if not man:
            raise PbzError("NO_MIRROR", "run `pbz pull` first")
        bdir = base_dir(ws, project)
        if obj:
            return _revert_object(ws, project, bdir, obj)
        changes, observed = _mirror_changes_observed(ws, project, man)
        ch, _held = _select(changes, paths or ["*"])
        for rel in ch["changed"] + ch["deleted"] + ch["added"]:
            if observed[rel] is _UNREAD:
                raise PbzError("RECOVERY_REQUIRED", f"{rel}: not inspected")
        expected = {os.path.join(ws.mirror, *rel.split("/")): observed[rel]
                    for rel in ch["changed"] + ch["deleted"] + ch["added"]}
        ops, done = [], []
        readable = []
        for rel in ch["changed"] + ch["deleted"]:
            bp = os.path.join(bdir, *rel.split("/"))
            _must_stay(bp, ws.private)
            if not os.path.exists(bp):
                continue
            readable.append((rel, bp))
        for rel, bp in readable:
            _must_stay(bp, ws.private)
            text, bom = _read_prepared(bp, rel)
            ops.append(("write", os.path.join(ws.mirror, *rel.split("/")), text, bom))
            done.append(rel)
        for rel in ch["added"]:
            ops.append(("delete", os.path.join(ws.mirror, *rel.split("/"))))
            done.append(rel)
        if ops:
            commit_bytes(ops, root=anchor_mirror(ws), expected=expected)
        return {"verb": "revert", "project": project.name, "files": sorted(done),
                "result": "REVERTED" if done else "NOTHING_TO_REVERT"}

    return transaction(ws.mirror, apply, ws=ws, project=project)


def _revert_object(ws: Workspace, project: Project, bdir: str, obj: str) -> dict:
    import re as _re
    m = _re.match(r"^\s*(measure|column|hierarchy|partition|calculationItem)\s+(?:'((?:[^']|'')+)'|([^\s\[]+))\s*\[(.+)\]\s*$", obj)
    if not m:
        raise PbzError("BAD_REQUEST", "object as: measure 'Table'[Name] (kinds: measure column hierarchy partition calculationItem)")
    kind, table, name = m.group(1), (m.group(2) or m.group(3)).replace("''", "'"), m.group(4)
    mdef = os.path.join(project.mirror_model, "definition")
    bdef = os.path.join(bdir, project.name + ".SemanticModel", "definition")

    def find(model):
        for rel, doc in model.docs.items():
            for n in doc.nodes:
                owner = n.parent.parent if kind == "calculationItem" and n.parent is not None else n.parent
                if n.kind == kind and n.name.lower() == name.lower() and owner is not None \
                        and owner.kind == "table" and owner.name.lower() == table.lower():
                    return rel, doc, n
        return None

    mine = find(tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model)))
    base = find(tmdl.load_model(bdef, root=ws.private)) if os.path.isdir(bdef) else None
    if mine is None and base is None:
        raise PbzError("NOT_FOUND", obj)
    if base is None:  # added since the last pull: drop it
        rel, doc, n = mine
        new = apply_block(doc.text, tmdl.block_span(doc, n), "")
    elif mine is None:  # deleted in the mirror: put the base block back at the end of its table
        rel, bdoc, bn = base
        mt = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
        tdoc = next((d for r, d in mt.docs.items() if r == rel), None)
        if tdoc is None:
            raise PbzError("NOT_FOUND", f"table file {rel} (revert the whole file instead)")
        tnode = next(x for x in tdoc.nodes if x.kind == "table" and x.parent is None)
        s, e = tmdl.block_span(bdoc, bn)
        end = tmdl.block_span(tdoc, tnode)[1]
        block = bdoc.text[s:e]
        body = tdoc.text[:end].rstrip("\r\n")
        eol = "\r\n" if "\r\n" in tdoc.text else "\n"
        new = body + eol + eol + block.rstrip("\r\n") + eol + tdoc.text[end:]
        doc = tdoc
    else:
        rel, doc, n = mine
        _brel, bdoc, bn = base
        new = apply_block(doc.text, tmdl.block_span(doc, n), bdoc.text[slice(*tmdl.block_span(bdoc, bn))])
    path = os.path.join(mdef, *rel.split("/"))
    text, bom = read_mirror_text(path, root=ws.mirror)
    if text != doc.text:
        raise PbzError("RECOVERY_REQUIRED", "file changed before apply")
    commit_bytes([("write", path, new, bom)], root=anchor_mirror(ws),
                 expected={path: bom + doc.text.encode("utf-8")})
    return {"verb": "revert", "project": project.name, "object": f"{kind} {table}[{name}]",
            "result": "REVERTED", "files": [f"{project.name}.SemanticModel/definition/{rel}"]}


def apply_block(text: str, span: tuple[int, int], new: str) -> str:
    return text[:span[0]] + new + text[span[1]:]


# ---------------------------------------------------------------- mirror history (sanitized snapshots)

HISTORY_KEEP = 20
_SNAPSHOT_STAMP = re.compile(r"^\d{8}_\d{6}(?:_\d{3})?$")
_BLOB_ID = re.compile(r"^[0-9a-f]{64}$")


def history_dir(ws: Workspace, project: Project) -> str:
    return os.path.join(ws.private, "mirror-history", project.name)


def mirror_texts(ws: Workspace, project: Project) -> dict[str, str]:
    """{mirror-relative path: text} of the project's current mirror files (sanitized)."""
    return _mirror_texts(ws, project)


def _mirror_texts(ws: Workspace, project: Project, observed: dict[str, bytes | None | object] | None = None) -> dict[str, str]:
    anchor_mirror(ws)
    out = {}
    def unreadable(_err):
        raise PbzError("REFUSED", project.name) from None
    for base in (project.mirror_model, project.mirror_report):
        try:
            _contained(base, ws.mirror)
        except PbzError:
            raise PbzError("UNSAFE_PATH", os.path.basename(base)) from None
        if _reparse_link(base):
            raise PbzError("UNSAFE_PATH", os.path.basename(base))
        try:
            info = os.stat(base)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable(None)
        if not stat.S_ISDIR(info.st_mode):
            unreadable(None)
        top = os.path.basename(base)
        for cur, dirs, files in os.walk(base, followlinks=False, onerror=unreadable):
            kept = []
            for d in dirs:
                if d.lower() in SKIP_DIRS:
                    continue
                full = os.path.join(cur, d)
                if _reparse_link(full):
                    raise PbzError("UNSAFE_PATH", os.path.relpath(full, ws.mirror).replace("\\", "/"))
                kept.append(d)
            dirs[:] = kept
            for f in files:
                if _mirrored_name(f):
                    full = os.path.join(cur, f)
                    rel = f"{top}/" + os.path.relpath(full, base).replace("\\", "/")
                    text, bom = read_mirror_text(full, root=ws.mirror)
                    out[rel] = text
                    if observed is not None and rel not in observed:
                        observed[rel] = bom + text.encode("utf-8")
    return out


def snapshot(ws: Workspace, project: Project, event: str) -> str:
    """Record a checked current mirror (content-addressed, last HISTORY_KEEP kept).

    This validates new snapshots only; previously stored history is not reclassified as clean.
    """
    texts = mirror_texts(ws, project)
    hdir = history_dir(ws, project)
    # A junction at mirror-history would make makedirs create the snapshot outside the store.
    _contained(hdir, ws.private)
    blobs, snaps = os.path.join(hdir, "blobs"), os.path.join(hdir, "snapshots")
    os.makedirs(blobs, exist_ok=True)
    os.makedirs(snaps, exist_ok=True)
    for child in (blobs, snaps):
        if _reparse_link(child):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        _contained(child, ws.private)
    files = {}
    for rel, text in texts.items():
        h = sha(text)
        bp = os.path.join(blobs, h + ".txt")
        if not os.path.exists(bp):
            write_text(bp, text, root=ws.private)
        files[rel] = h
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    n = 1
    while os.path.exists(os.path.join(snaps, f"{stamp}.json")):
        n += 1
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{n:03d}"  # sorts after the bare stamp
    write_text(os.path.join(snaps, f"{stamp}.json"),
               json.dumps({"stamp": stamp, "event": event, "files": files}), root=ws.private)
    names = sorted(list_names(snaps))
    kept = names[-HISTORY_KEEP:]
    live, readable = set(), True
    for name in kept:
        try:
            snap_path = os.path.join(snaps, name)
            if _reparse_link(snap_path):
                raise OSError("link")
            with open(snap_path, encoding="utf-8") as f:
                doc = json.load(f)
            blob_ids = doc.get("files") if isinstance(doc, dict) else None
            if not isinstance(blob_ids, dict):
                readable = False
                break
            live |= set(blob_ids.values())
        except (OSError, ValueError, TypeError):
            readable = False
            break
    if readable:
        for old in names[:-HISTORY_KEEP]:
            remove_file(os.path.join(snaps, old), root=snaps)
        for b in list_names(blobs):
            if b[:-4] not in live:
                remove_file(os.path.join(blobs, b), root=blobs)
    return stamp


def history_list(ws: Workspace, project: Project) -> list[dict]:
    snaps = os.path.join(history_dir(ws, project), "snapshots")
    _must_stay(snaps, ws.private)
    out = []
    for name in sorted(list_names(snaps)) if os.path.isdir(snaps) else []:
        try:
            snap_path = os.path.join(snaps, name)
            if _reparse_link(snap_path):
                raise OSError("link")
            with open(snap_path, encoding="utf-8") as f:
                s = json.load(f)
            if not isinstance(s, dict) or not isinstance(s.get("stamp"), str) or not isinstance(s.get("files"), dict):
                raise ValueError("snapshot")
            out.append({"stamp": s["stamp"], "event": s.get("event", ""), "files": len(s.get("files", {}))})
        except (OSError, ValueError, TypeError):
            stamp = name[:-5] if name.endswith(".json") else name
            out.append({"stamp": stamp, "event": "UNREADABLE", "files": 0})
    return out


def history_texts(ws: Workspace, project: Project, stamp: str) -> dict[str, str]:
    if not isinstance(stamp, str) or _SNAPSHOT_STAMP.fullmatch(stamp) is None:
        shown = stamp if isinstance(stamp, str) else ""
        raise PbzError("NOT_FOUND", f"snapshot {shown}".rstrip())
    hdir = history_dir(ws, project)
    path = os.path.join(hdir, "snapshots", stamp + ".json")
    try:
        if not os.path.lexists(path):
            raise FileNotFoundError(path)
        doc = json.loads(read_checked(path, root=hdir).decode("utf-8"))
        files = doc["files"]
    except PbzError:
        raise
    except (OSError, ValueError, KeyError, TypeError):
        raise PbzError("NOT_FOUND", f"snapshot {stamp}") from None
    if not isinstance(files, dict):
        raise PbzError("NOT_FOUND", f"snapshot {stamp}")
    out = {}
    for rel, blob in files.items():
        if not isinstance(rel, str) or not isinstance(blob, str) or _BLOB_ID.fullmatch(blob) is None:
            raise PbzError("NOT_FOUND", f"snapshot {stamp}")
        blob_path = os.path.join(hdir, "blobs", blob + ".txt")
        if not os.path.lexists(blob_path):
            raise PbzError("NOT_FOUND", f"snapshot {stamp}")
        text, _bom = read_text_checked(blob_path, root=hdir)
        out[rel] = text
    return out


def preflight_push_log(ws: Workspace) -> str:
    """Refuse an aliased or hardlinked push log before push mutates the project. No content is read."""
    path = pbz_state_path(ws, "push-log.jsonl")
    preflight_regular(path, root=ws.root)
    return path


def _log_push(ws: Workspace, project: Project, stamp: str, summary: list[str],
              waivers: list[str] | None = None) -> None:
    path = pbz_state_path(ws, "push-log.jsonl")
    rec: dict = {"stamp": stamp, "project": project.name, "objects": summary}
    norm = valid_unsafe_waivers(waivers)
    if norm is not None:
        rec["unsafe_waivers"] = norm
    line = json.dumps(rec) + "\n"
    append_checked(path, line, root=ws.root)


def _write_guide(ws: Workspace, mode: str) -> None:
    anchor_mirror(ws)
    path = os.path.join(ws.mirror, "MIRROR.md")
    preflight_regular(path, root=ws.mirror)
    text = f"""# pbz-workspace (sanitized mirror)

Edit these files instead of the real project folders. They are the real TMDL and PBIR files with
sensitive literal values replaced by tokens. Names and formulas are unchanged.

- `«Table[Column]#n»`: one specific value of that column (stable across pulls). Keep, move or copy it.
- `«lit#n»`: a sensitive text value not tied to a known column.
- `«pii#n»`: an email, user name or similar personal identifier.
- `«num#n»`: a number typed into static text.
- `«payload:...»`: embedded data (Enter Data table, inline chart values). Do not edit inside it.

Plain literals you type pass through unchanged. Invented tokens make `pbz push` fail.
Classification mode: **{mode}** ({'engine value index' if mode == 'index' else 'name heuristics only; open the model in Desktop and run `pbz index` for exact classification'}).

Loop: `pbz pull` -> edit -> `pbz diff` -> `pbz push` -> `pbz desktop open` -> `pbz health` / `pbz check` -> `pbz handoff`.
"""
    write_text(path, text, root=ws.mirror)
