"""Durable, per-path undo for mirror edits under the project's commit lock."""
from __future__ import annotations

import base64
from contextvars import ContextVar
import copy
import errno
import json
import os
import shutil
import stat
import sys
import uuid

from .common import (PbzError, _contained, _path_inside, _reparse_link, read_checked, remove_file, replace_bytes, sha)

_active = ContextVar("mirror_edit", default=None)
_entry_index = ContextVar("mirror_entry_index", default=None)


def _save(directory, journal):
    path = os.path.join(directory, "journal.json")
    replace_bytes(path, json.dumps(journal).encode("utf-8"), root=directory)
    # The intent and before-image must reach disk before the mirror write.
    with open(path, "r+b") as handle:
        os.fsync(handle.fileno())
    if os.name != "nt":
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _raw(path, root):
    _contained(path, root)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    return read_checked(path, root=root)


def _hash(data):
    return None if data is None else sha(data)


def _lookup_entry(journal, rel):
    bound = _entry_index.get()
    if bound is None or bound[0] is not journal:
        bound = (journal, {}, False)
        _entry_index.set(bound)
    _, index, authoritative = bound
    if authoritative:
        return index.get(str(rel)), index
    entry = next((e for e in journal["entries"] if e["path"] == rel), None)
    if entry is not None:
        index[str(rel)] = entry
    return entry, index


def _real_directory(info):
    return (stat.S_ISDIR(info.st_mode)
            and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def enlist(path, before, after):
    """Record first-touch before-image and next expected version before the writer applies it."""
    active = _active.get()
    if active is None:
        return
    ws, project, directory, journal = active
    path = os.path.abspath(path)
    try:
        rel = os.path.relpath(path, ws.mirror).replace("\\", "/")
    except ValueError:
        raise PbzError("RECOVERY_REQUIRED", os.path.basename(path)) from None
    if not any(_path_inside(path, root)
               for root in (project.mirror_model, project.mirror_report)):
        raise PbzError("RECOVERY_REQUIRED", rel)
    entry, index = _lookup_entry(journal, rel)
    if entry is None:
        entry = {"scope": "mirror", "created_dirs": [], "path": rel, "before": _hash(before),
                 "data": None if before is None else base64.b64encode(before).decode("ascii"),
                 "after": _hash(before), "applied": _hash(before)}
        journal["entries"].append(entry)
        index[str(rel)] = entry
    if entry["after"] != _hash(before):
        raise PbzError("RECOVERY_REQUIRED", rel)
    ancestors = []
    if after is not None:
        parts = rel.split("/")
        ancestors = ["/".join(parts[:end]) for end in range(1, len(parts))]
        entry.setdefault("created_dirs", []).extend(
            ancestor for ancestor in ancestors
            if ancestor not in entry["created_dirs"]
            and not os.path.lexists(os.path.join(ws.mirror, ancestor))
        )
    entry["after"] = _hash(after)
    _save(directory, journal)

    for ancestor in ancestors:
        if ancestor in entry.get("created_dir_ids", {}):
            continue
        ancestor_path = os.path.join(ws.mirror, ancestor)
        _contained(ancestor_path, ws.mirror)
        try:
            os.mkdir(ancestor_path)
        except FileExistsError:
            continue
        if ancestor not in entry.setdefault("created_dirs", []):
            entry["created_dirs"].append(ancestor)
        try:
            info = os.lstat(ancestor_path)
        except FileNotFoundError:
            continue
        if _real_directory(info) and info.st_ino:
            entry.setdefault("created_dir_ids", {})[ancestor] = [info.st_dev, info.st_ino]
            _save(directory, journal)


def mark_intended(path, after):
    """Record the intended final version before local undo applies it."""
    active = _active.get()
    if active is None:
        return
    ws, _project, directory, journal = active
    try:
        rel = os.path.relpath(os.path.abspath(path), ws.mirror).replace("\\", "/")
    except ValueError:
        raise PbzError("RECOVERY_REQUIRED", os.path.basename(path)) from None
    entry, _ = _lookup_entry(journal, rel)
    if entry is None:
        raise StopIteration
    entry["after"] = _hash(after)
    _save(directory, journal)


def mark_applied(path, after):
    """Record the version this operation successfully wrote."""
    active = _active.get()
    if active is None:
        return
    ws, _project, directory, journal = active
    try:
        rel = os.path.relpath(os.path.abspath(path), ws.mirror).replace("\\", "/")
    except ValueError:
        raise PbzError("RECOVERY_REQUIRED", os.path.basename(path)) from None
    entry, _ = _lookup_entry(journal, rel)
    if entry is None:
        raise StopIteration
    entry["applied"] = _hash(after)
    _save(directory, journal)


class _RestoreFail(Exception):
    """One entry failed at a named stage; its marker carries the obligation."""

    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


_MARKER_STATES = ("in_progress", "failed", "completed")
_FAILURE_STAGES = frozenset({
    "invalid", "inspect", "unowned", "unowned-absence", "destination-collision",
    "quarantine-path", "quarantine-inspect", "quarantine-changed", "cleanup",
    "rename", "verify", "preservation-collision", "preservation-install",
    "disappeared", "collision", "enumeration", "artifact",
    "retained_terminal_unverified", "initialized", "verified", "malformed",
    "unreadable", "state", "initialize", "transition", "unresolved", "failed",
    "directory-cleanup",
})
_HEX = set("0123456789abcdef")


def _marker_state(entry):
    """None for an unmarked entry, a marker state, or "malformed".

    A malformed marker is unresolved evidence: it is never overwritten or
    downgraded, and the entry stays ineligible for automatic restoration.
    """
    if not isinstance(entry, dict):
        return "malformed"
    if "recovery" not in entry:
        return None
    marker = entry["recovery"]
    if (isinstance(marker, dict) and marker.get("state") in _MARKER_STATES
            and isinstance(marker.get("stage", ""), str)):
        return marker["state"]
    return "malformed"


def _set_marker(entry, state, stage):
    entry["recovery"] = {"state": state, "stage": stage}


def _load_journal(directory):
    with open(os.path.join(directory, "journal.json"), encoding="utf-8") as handle:
        journal = json.load(handle)
    if not isinstance(journal, dict) or not isinstance(journal.get("entries"), list):
        raise ValueError("journal is not authoritative")
    return journal


def _transition(directory, authoritative, mutate):
    """Apply one journal transition failure-atomically.

    The mutation is applied to a candidate copy and saved; only on save
    success does the candidate become authoritative. If the save raises, the
    journal is reloaded from disk: a disk copy equal to the candidate means
    the save published before raising (adopt it), a disk copy equal to the
    prior authoritative journal means it did not (retain the prior state),
    and anything else, including a failed reload, is unknown and fails
    closed. Returns (status, authoritative) with status one of "adopted",
    "retained", or "unknown".
    """
    candidate = copy.deepcopy(authoritative)
    mutate(candidate)
    try:
        _save(directory, candidate)
    except Exception:
        try:
            disk = _load_journal(directory)
        except Exception:
            return "unknown", authoritative
        if disk == candidate:
            return "adopted", candidate
        if disk == authoritative:
            return "retained", authoritative
        return "unknown", authoritative
    return "adopted", candidate


def _sync_caller(journal, authoritative):
    try:
        journal.clear()
        journal.update(copy.deepcopy(authoritative))
    except Exception:
        pass


def _entry_target(ws, project, entry):
    if not isinstance(entry, dict) or entry.get("scope") != "mirror":
        raise ValueError("entry scope")
    rel = entry.get("path")
    if not isinstance(rel, str) or not rel:
        raise ValueError("entry path")
    parts = rel.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("entry path")
    if not rel.startswith((project.name + ".SemanticModel/",
                             project.name + ".Report/")):
        raise ValueError("entry path")
    return rel, os.path.abspath(os.path.join(ws.mirror, *rel.split("/")))


def _entry_data(entry):
    """Validate hashes and the inline before-image; return before bytes."""
    before = entry["before"]
    after = entry["after"]
    data = entry["data"]
    for value in (before, after, entry.get("applied")):
        if value is not None and not isinstance(value, str):
            raise ValueError("entry hash")
    if before is None:
        if data is not None:
            raise ValueError("entry data")
        return None
    if not isinstance(data, str):
        raise ValueError("entry data")
    decoded = base64.b64decode(data, validate=True)
    if _hash(decoded) != before:
        raise ValueError("entry data")
    return decoded


def _is_artifact_name(name, basename):
    # The basename portion compares with filesystem case semantics
    # (normcase is identity on POSIX); the literal delimiter and the
    # 32 lowercase hexadecimal suffix are exact grammar, never folded.
    delimiter = ".pbz-restore-"
    if len(name) != len(basename) + len(delimiter) + 32:
        return False
    if os.path.normcase(name[:len(basename)]) != os.path.normcase(basename):
        return False
    if name[len(basename):len(basename) + len(delimiter)] != delimiter:
        return False
    suffix = name[len(basename) + len(delimiter):]
    return all(char in _HEX for char in suffix)


def _discover(directory):
    """Names in a target directory. Enumeration failure, including an
    absent directory, propagates and is never read as absence of
    artifacts; the pre-pass blocks every potentially affected entry."""
    return os.listdir(directory)


def _install_no_clobber(path, data, root=None):
    """Install bytes with O_EXCL. A partial write is left as written."""
    _contained(path, root)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    _contained(path, root)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            wrote = os.write(fd, view)
            if wrote <= 0:
                raise OSError("write made no progress")
            view = view[wrote:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _rename_no_replace(source, destination):
    """Atomic rename that never replaces the destination.

    Windows os.rename fails when the destination exists. Linux renameat2
    with RENAME_NOREPLACE gives the same guarantee. Other POSIX systems
    have no renameat2, so the move fails closed without removing the
    target; there is no replacing-rename or hardlink-then-unlink fallback.
    """
    if os.name == "nt":
        os.rename(source, destination)
        return
    if sys.platform.startswith("linux"):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is None:
            raise OSError(errno.ENOSYS, "renameat2 unavailable", source, destination)
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                              ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        result = renameat2(-100, os.fsencode(source), -100,
                           os.fsencode(destination), 1)  # RENAME_NOREPLACE
        if result != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), source, destination)
        return
    raise OSError(errno.ENOTSUP, "atomic no-replace rename unavailable",
                  source, destination)


def _install_and_verify(path, data, root, expected_hash):
    try:
        _install_no_clobber(path, data, root=root)
    except FileExistsError:
        raise _RestoreFail("competing-creation") from None
    except Exception:
        raise _RestoreFail("install") from None
    try:
        installed = _hash(_raw(path, root))
    except Exception:
        raise _RestoreFail("verify") from None
    if installed != expected_hash:
        raise _RestoreFail("verify")


def _confirmed_absent(path):
    """True only on confirmed nonexistence. lexists also returns False
    when lstat fails inconclusively, which must never publish completed
    restoration evidence."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        raise _RestoreFail("absence-verification") from None
    return False


def _remove_quarantine(quarantine, root, expected_hash):
    """Universal quarantine-cleanup invariant: every quarantine deletion
    requires a final rehash immediately before unlink, compared against
    the initially inspected quarantine bytes. A differing rehash retains
    the quarantine. The disclosed residual is only the interval between
    that final rehash and unlink."""
    try:
        final = _hash(_raw(quarantine, root))
    except Exception:
        raise _RestoreFail("quarantine-changed") from None
    if final != expected_hash:
        raise _RestoreFail("quarantine-changed")
    try:
        remove_file(quarantine, root=root)
    except Exception:
        raise _RestoreFail("cleanup") from None


def _target_hash(path, root):
    return _hash(_raw(path, root))


def _prepass(ws, project, entries):
    """Journal-wide precedence before any entry mutation.

    Returns (infos, blocked): infos[i] is (rel, path) or None when the
    entry target cannot be established; blocked maps an entry index to a
    failure stage for retained artifacts, artifact-versus-target
    collisions (derived from the journal inventory and grammar alone, so
    protection does not depend on successful discovery), duplicate
    targets, and directories whose enumeration failed.
    """
    infos = []
    for entry in entries:
        try:
            infos.append(_entry_target(ws, project, entry))
        except Exception:
            infos.append(None)
    blocked = {}
    inventory = {}
    for index, info in enumerate(infos):
        if info is None:
            continue
        key = os.path.normcase(info[1])
        if key in inventory:
            blocked.setdefault(inventory[key], "collision")
            blocked.setdefault(index, "collision")
        else:
            inventory[key] = index
    for index, info in enumerate(infos):
        if info is None:
            continue
        for other, other_info in enumerate(infos):
            if other == index or other_info is None:
                continue
            if (os.path.normcase(os.path.dirname(info[1]))
                    == os.path.normcase(os.path.dirname(other_info[1]))
                    and _is_artifact_name(os.path.basename(other_info[1]),
                                          os.path.basename(info[1]))):
                blocked.setdefault(index, "collision")
                blocked.setdefault(other, "collision")
    # Directory identity is filesystem-aware: case aliases of one
    # directory share enumeration results and failures, so incomplete
    # discovery through one spelling blocks entries using another.
    names_by_dir = {}
    failed_dirs = set()
    for info in infos:
        if info is None:
            continue
        directory = os.path.dirname(info[1])
        key = os.path.normcase(directory)
        if key in names_by_dir or key in failed_dirs:
            continue
        try:
            names_by_dir[key] = _discover(directory)
        except OSError:
            failed_dirs.add(key)
    for index, info in enumerate(infos):
        if info is None:
            continue
        directory = os.path.dirname(info[1])
        key = os.path.normcase(directory)
        if key in failed_dirs:
            blocked.setdefault(index, "enumeration")
            continue
        for name in names_by_dir.get(key, []):
            if _is_artifact_name(name, os.path.basename(info[1])):
                blocked.setdefault(index, "artifact")
                artifact_key = os.path.normcase(os.path.join(directory, name))
                if artifact_key in inventory:
                    blocked.setdefault(inventory[artifact_key], "collision")
    return infos, blocked, inventory


def _completed_verifies(ws, entry, info):
    if info is None:
        return False
    try:
        _entry_data(entry)
        return _target_hash(info[1], ws.mirror) == entry["before"]
    except Exception:
        return False


def _process_entry(ws, entry, info, inventory):
    """Restore one newly initialized entry. Returns (success, stage).

    No journal saves happen here; the caller records the outcome as a
    candidate-copy marker transition.
    """
    if info is None:
        return False, "invalid"
    _rel, path = info
    try:
        data = _entry_data(entry)
    except Exception:
        return False, "invalid"
    before = entry["before"]
    try:
        current_data = _raw(path, ws.mirror)
    except Exception:
        return False, "inspect"
    current = _hash(current_data)
    if current == before:
        return True, "verified"
    if current_data is None:
        # Absence ownership is strict: recreate only when `applied` itself
        # records the absent hash. An intended-but-unapplied deletion
        # followed by an external deletion is never undone.
        if not ("applied" in entry and entry["applied"] is None):
            return False, "unowned-absence"
        try:
            _install_and_verify(path, data, ws.mirror, before)
        except _RestoreFail as fail:
            return False, fail.stage
        return True, "verified"
    owned = {entry["after"]}
    if "applied" in entry:
        owned.add(entry["applied"])
    if current not in owned:
        return False, "unowned"
    quarantine = path + ".pbz-restore-" + uuid.uuid4().hex
    if os.path.normcase(quarantine) in inventory or os.path.lexists(quarantine):
        # A grammar-matching sibling at the selected destination is a
        # retained artifact: fail immediately, never pick a fresh suffix
        # and disregard it.
        return False, "destination-collision"
    try:
        _contained(quarantine, ws.mirror)
    except Exception:
        return False, "quarantine-path"
    try:
        _rename_no_replace(path, quarantine)
    except FileNotFoundError:
        # Disappearance after a present-file inspection. When before is
        # absent the desired state is established; when before is present
        # the absence is preserved and recovery is required, irrespective
        # of any older absent applied hash.
        try:
            if before is None and _confirmed_absent(path):
                return True, "verified"
        except _RestoreFail as fail:
            return False, fail.stage
        return False, "disappeared"
    except FileExistsError:
        return False, "destination-collision"
    except Exception:
        # Includes Windows refusing to rename an open file and filesystem
        # refusal of the no-replace move: fail closed, names preserved.
        return False, "rename"
    try:
        captured_data = _raw(quarantine, ws.mirror)
    except Exception:
        return False, "quarantine-inspect"
    if captured_data is None:
        return False, "quarantine-inspect"
    captured = _hash(captured_data)
    try:
        if captured == before:
            # An intervening save already established the desired state:
            # reinstall the captured bytes no-clobber, verify, final-rehash
            # the quarantine, and only then remove it.
            _install_and_verify(path, captured_data, ws.mirror, before)
            _remove_quarantine(quarantine, ws.mirror, captured)
            if _target_hash(path, ws.mirror) != before:
                return False, "verify"
            return True, "verified"
        if captured != current:
            # Detectable change between inspection and capture is an
            # intervening modification, even when the captured hash is the
            # other historical ownership hash. Preserve the captured bytes
            # at the target no-clobber; the quarantine is always kept.
            try:
                _install_no_clobber(path, captured_data, root=ws.mirror)
            except FileExistsError:
                return False, "preservation-collision"
            except Exception:
                return False, "preservation-install"
            return False, "intervening-save"
        # Captured bytes match the initially inspected owned hash.
        if before is None:
            _remove_quarantine(quarantine, ws.mirror, captured)
            if not _confirmed_absent(path):
                return False, "competing-creation"
            return True, "verified"
        _install_and_verify(path, data, ws.mirror, before)
        _remove_quarantine(quarantine, ws.mirror, captured)
        if _target_hash(path, ws.mirror) != before:
            return False, "verify"
        return True, "verified"
    except _RestoreFail as fail:
        return False, fail.stage
    except Exception:
        return False, "verify"


def _reconcile_retained(ws, project, directory, journal):
    """A retained journal whose terminal ROLLED_BACK publication already
    reached disk is reconciled without rerunning destructive restoration:
    confirm it only when every entry is completed, still verifies against
    before, and no quarantine artifacts exist. Otherwise it is retained at
    RECOVERY_REQUIRED for manual reconciliation and nothing else changes.
    """
    try:
        disk = _load_journal(directory)
    except Exception:
        return {"result": "RECOVERY_REQUIRED"}
    if disk.get("state") != "ROLLED_BACK":
        return {"result": "RECOVERY_REQUIRED"}
    entries = disk["entries"]
    infos, blocked, _inventory = _prepass(ws, project, entries)
    verified = not blocked and all(
        _marker_state(entry) == "completed"
        and _completed_verifies(ws, entry, infos[index])
        for index, entry in enumerate(entries))
    if verified:
        _sync_caller(journal, disk)
        return {"result": "ROLLED_BACK"}
    def retain(candidate):
        candidate["state"] = "RECOVERY_REQUIRED"
        # Make the manual-reconciliation obligation durable: unmarked
        # entries of a terminal journal must never reacquire automatic
        # restoration eligibility on a later retry through historical
        # hashes. Existing markers are preserved, never downgraded.
        for entry in candidate["entries"]:
            if _marker_state(entry) is None:
                _set_marker(entry, "failed", "retained_terminal_unverified")
    status, authoritative = _transition(directory, disk, retain)
    _sync_caller(journal, authoritative)
    return {"result": "RECOVERY_REQUIRED"}


def _cleanup_created_dirs(ws, entries):
    directories = {}
    for entry in entries:
        created = entry.get("created_dirs")
        identities = entry.get("created_dir_ids")
        if not isinstance(created, list) or not all(isinstance(rel, str) for rel in created):
            continue
        for rel in created:
            identity = identities.get(rel) if isinstance(identities, dict) else None
            recorded = directories.setdefault(rel, set())
            if (isinstance(identity, list) and len(identity) == 2
                    and all(type(value) is int for value in identity) and identity[1]):
                recorded.add(tuple(identity))

    cleaned = True
    for rel in sorted(directories, key=lambda rel: (len(rel.split("/")), rel), reverse=True):
        path = os.path.join(ws.mirror, rel)
        try:
            if os.path.relpath(path, ws.mirror) == ".":
                cleaned = False
                continue
            if len(directories[rel]) != 1:
                continue
            _contained(path, ws.mirror)
            info = os.lstat(path)
            if ((info.st_dev, info.st_ino) not in directories[rel]
                    or not _real_directory(info) or _reparse_link(path) or os.listdir(path)):
                continue
            try:
                os.rmdir(path)
            except OSError as error:
                if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    cleaned = False
        except FileNotFoundError:
            pass
        except (OSError, PbzError, ValueError):
            cleaned = False
    return cleaned


def restore(ws, project, directory, journal, _live=False):
    """Undo only owned versions. A newer version is preserved and requires recovery.

    Restoration is marker-guarded: unmarked entries receive a durable
    restoration-in-progress marker before any discovery or mutation,
    inherited unresolved markers fail untouched until an operator removes
    them, and completed entries never reacquire ownership through
    historical hashes. Every marker and terminal-state transition is a
    candidate-copy save with authoritative reload on failure.
    """
    failures = []

    def record_failure(index, stage, fallback="failed"):
        if not isinstance(stage, str) or stage not in _FAILURE_STAGES:
            stage = fallback
        failures.append({"entry": index, "stage": stage})

    def result(desired="RECOVERY_REQUIRED"):
        return {"result": desired, **({"failures": failures} if failures else {})}

    if not isinstance(journal, dict) or not isinstance(journal.get("entries"), list):
        record_failure(None, "malformed")
        return result()
    # Disk is the authority on recovery and retry: a caller object can be
    # stale when an earlier save published before raising and its reload
    # failed, so persisted markers and terminal state must govern
    # eligibility, and unestablishable disk authority fails closed
    # without saves or target mutations. The one exception is the live
    # transaction journal (_live), which this process just wrote and
    # which must roll back from memory when journal reads fail.
    try:
        disk = _load_journal(directory)
    except Exception:
        if not _live:
            record_failure(None, "unreadable")
            return result()
        disk = copy.deepcopy(journal)
    if disk.get("state") == "ROLLED_BACK":
        retained = _reconcile_retained(ws, project, directory, journal)
        if retained["result"] == "RECOVERY_REQUIRED":
            record_failure(None, "retained_terminal_unverified")
        return result(retained["result"])
    if disk.get("state") not in ("APPLYING", "RECOVERY_REQUIRED"):
        record_failure(None, "state")
        return result()
    authoritative = disk
    _sync_caller(journal, authoritative)
    entries = authoritative["entries"]
    kinds = []
    for entry in entries:
        marker = _marker_state(entry)
        if marker is None:
            kinds.append("new")
        elif marker == "completed":
            kinds.append("completed")
        else:
            kinds.append("unresolved")
    if "new" in kinds:
        def initialize(candidate):
            for index, kind in enumerate(kinds):
                if kind == "new":
                    _set_marker(candidate["entries"][index],
                                "in_progress", "initialized")
        status, authoritative = _transition(directory, authoritative, initialize)
        if status != "adopted":
            # Pre-publication failure: no discovery or mutation happened.
            # Unknown authoritative state: fail closed, no further saves.
            _sync_caller(journal, authoritative)
            record_failure(None, "initialize")
            return result()
        entries = authoritative["entries"]
    infos, blocked, inventory = _prepass(ws, project, entries)
    stop = False
    for index in reversed(range(len(entries))):
        if stop:
            break
        entry = authoritative["entries"][index]
        if kinds[index] == "unresolved":
            marker = entry.get("recovery") if isinstance(entry, dict) else None
            stage = marker.get("stage") if isinstance(marker, dict) else None
            record_failure(index, stage, "unresolved")
            continue
        if kinds[index] == "completed":
            if index in blocked or not _completed_verifies(
                    ws, entry, infos[index]):
                record_failure(index, blocked.get(index), "verify")
            continue
        if index in blocked:
            success, stage = False, blocked[index]
        else:
            success, stage = _process_entry(ws, entry, infos[index], inventory)
        if success:
            def complete(candidate, index=index):
                _set_marker(candidate["entries"][index], "completed", "verified")
            status, authoritative = _transition(directory, authoritative, complete)
        else:
            record_failure(index, stage)
            def fail(candidate, index=index, stage=stage):
                _set_marker(candidate["entries"][index], "failed", stage)
            status, authoritative = _transition(directory, authoritative, fail)
        if status != "adopted":
            record_failure(index, "transition")
            stop = status == "unknown"
    if stop:
        _sync_caller(journal, authoritative)
        return result()
    if not failures:
        # Reverify completed entries before publishing ROLLED_BACK.
        entries = authoritative["entries"]
        infos, blocked, _inventory = _prepass(ws, project, entries)
        for index, entry in enumerate(entries):
            if (index in blocked or _marker_state(entry) != "completed"
                    or not _completed_verifies(ws, entry, infos[index])):
                record_failure(index, blocked.get(index), "verify")
    if not failures and not _cleanup_created_dirs(ws, authoritative["entries"]):
        record_failure(None, "directory-cleanup")
    desired = "RECOVERY_REQUIRED" if failures else "ROLLED_BACK"
    status, authoritative = _transition(
        directory, authoritative,
        lambda candidate: candidate.__setitem__("state", desired))
    _sync_caller(journal, authoritative)
    if status == "adopted":
        return result(desired)
    record_failure(None, "transition")
    return result()


def transaction(root, fn, *, ws=None, project=None):
    """Run writer-mediated edits, keeping durable undo until the entire operation succeeds."""
    from . import mirror
    if ws is None or project is None:
        raise TypeError("transaction requires ws and project")
    mirror.anchor_mirror(ws)
    parent = mirror._transaction_dir(ws, project)
    lock = os.path.join(parent, ".commit-lock")
    _contained(lock, ws.private)
    os.makedirs(parent, exist_ok=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise PbzError("COMMIT_BUSY", "project commit lock is held") from None
    token = index_token = None
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(str(os.getpid()))
        if mirror.pending_recovery(ws, project):
            raise PbzError("RECOVERY_REQUIRED", project.name)
        directory = os.path.join(parent, "edit-" + uuid.uuid4().hex)
        os.makedirs(directory)
        journal = {"version": 1, "kind": "mirror_edit", "state": "APPLYING", "entries": []}
        _save(directory, journal)
        token = _active.set((ws, project, directory, journal))
        index_token = _entry_index.set((journal, {}, True))
        committed = False
        try:
            result = fn()
            journal["state"] = "COMMITTED"
            try:
                _save(directory, journal)
                committed = True
            except BaseException:
                try:
                    with open(os.path.join(directory, "journal.json"), encoding="utf-8") as handle:
                        journal = json.load(handle)
                except (OSError, ValueError):
                    raise PbzError("RECOVERY_REQUIRED", project.name) from None
                if journal.get("state") == "COMMITTED":
                    shutil.rmtree(directory, ignore_errors=True)
                    return result
                raise
            shutil.rmtree(directory, ignore_errors=True)
            return result
        except BaseException:
            try:
                if journal.get("state") == "COMMITTED" and not committed:
                    journal["state"] = "APPLYING"
                restored = restore(ws, project, directory, journal, _live=True)
            except (OSError, PbzError):
                raise PbzError("RECOVERY_REQUIRED", project.name) from None
            if restored["result"] != "ROLLED_BACK":
                raise PbzError("RECOVERY_REQUIRED", project.name) from None
            shutil.rmtree(directory, ignore_errors=True)
            raise
    finally:
        if index_token is not None:
            _entry_index.reset(index_token)
        if token is not None:
            _active.reset(token)
        remove_file(lock, root=ws.private)
