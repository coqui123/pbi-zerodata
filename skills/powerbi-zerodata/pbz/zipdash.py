"""pbz zip: a zip archive of the real dashboard project files (target main), of the mirror clone
tree (target mirror), or of both.

`.pbz` state and the private store are never archived. Publication is build-both-then-publish:
every archive is built into a temp in the destination first, then each is published with an
atomic no-clobber hard link (or a replace under --force).
"""
from __future__ import annotations

import hashlib
import os
import stat
import time
import zipfile  # noqa: F401
from os import fstat, fsync, link, replace
from tempfile import mkstemp
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from . import mirror
from .common import (PbzError, anchor_mirror, read_checked, walk_tree, _comparable_path, _discard_created,
                     _drop_owned, _regular_single, _reparse_link, _refuse_dotdot_through_link, _still_owned)

LINK_DETAIL = "refusing to write through a link"


def run(ws, project, target, out_dir, force) -> dict:
    if target in ("main", "both") and out_dir is None:
        raise PbzError("BAD_REQUEST", f"zip target {target} requires --out")
    if target not in ("main", "mirror", "both"):
        raise PbzError("BAD_REQUEST", f"unknown zip target: {target}")
    targets = ["main", "mirror"] if target == "both" else [target]
    dest_in = out_dir if out_dir is not None else ws.root
    state = {"target": targets[0]}
    try:
        archives = _zip(ws, project, targets, dest_in, force, state)
    except PbzError:
        raise
    except (OSError, ValueError):
        raise PbzError("FAILED", f"zip failed for target {state['target']}") from None
    return {"verb": "zip", "project": project.name, "result": "ZIPPED", "archives": archives}


def _zip(ws, project, targets, dest_in, force, state) -> list:
    plans0 = {}
    for t in targets:
        state["target"] = t
        plans0[t] = _phase0(ws, project, t)
    state["target"] = targets[0]
    dest, dest_ident, protected = _resolve_dest(ws, dest_in)
    plans = {}
    for t in targets:
        state["target"] = t
        members = _enumerate(ws, project, t, plans0[t])
        archive_name = f"{project.name}-{t}.zip"
        plans[t] = {**plans0[t], "members": members, "archive_name": archive_name,
                    "dest": dest, "dest_ident": dest_ident, "protected": protected}
        _check_leaf(os.path.join(dest, archive_name), force)
    built = {}
    for t in targets:
        state["target"] = t
        try:
            built[t] = _build_one(t, ws, project, plans[t])
        except BaseException:
            for done in built.values():
                _drop_temp(done)
            raise
    published = []
    for t in targets:
        state["target"] = t
        try:
            _publish_one(built[t], dest, dest_ident, protected, force)
        except Exception:
            # Unpublished temps go only while the destination identity still verifies.
            for u in targets:
                if u not in published:
                    _drop_temp(built[u])
            if published:
                first = published[0]
                raise PbzError("FAILED", f"zip incomplete: {first} archive written "
                                         f"({plans[first]['archive_name']}); {t} archive failed") from None
            raise
        published.append(t)
    return [built[t]["record"] for t in targets]


# ---------------------------------------------------------------- destination

def _dest_link_check(ws, dest: str) -> None:
    root = ws.root
    if os.path.normcase(dest) == os.path.normcase(root):
        return
    try:
        rel = os.path.relpath(dest, root)
    except ValueError:  # another drive: outside
        rel = None
    if rel is not None and rel != ".." and not rel.startswith(".." + os.sep):
        cur = root
        for part in rel.split(os.sep):
            cur = os.path.join(cur, part)
            if _reparse_link(cur):
                raise PbzError("UNSAFE_PATH", LINK_DETAIL)
    elif _reparse_link(dest):
        raise PbzError("UNSAFE_PATH", LINK_DETAIL)


def _dest_contained(dest: str, protected: list) -> None:
    real = os.path.normcase(_comparable_path(os.path.realpath(dest)))
    for p in protected:
        pr = os.path.normcase(_comparable_path(os.path.realpath(p)))
        if real == pr or real.startswith(pr + os.sep):
            raise PbzError("REFUSED", "zip destination is inside a protected tree")


def _resolve_dest(ws, dest_in: str):
    _refuse_dotdot_through_link(dest_in)
    dest = os.path.abspath(dest_in)
    _dest_link_check(ws, dest)
    if not os.path.lexists(dest):
        raise PbzError("NOT_FOUND", f"zip destination not found: {dest_in}")
    if not os.path.isdir(dest):
        raise PbzError("BAD_REQUEST", f"zip destination is not a directory: {dest_in}")
    protected = [d for p in ws.projects for d in (p.model_dir, p.report_dir)] + [ws.mirror, ws.pbz_dir, ws.private]
    _dest_contained(dest, protected)
    info = os.stat(dest)
    return dest, (info.st_dev, info.st_ino), protected


def _dest_recheck(ws, dest: str, dest_ident: tuple, protected: list) -> None:
    _dest_link_check(ws, dest)
    _dest_contained(dest, protected)
    info = os.stat(dest)
    if (info.st_dev, info.st_ino) != dest_ident:
        raise PbzError("UNSAFE_PATH", LINK_DETAIL)


def _drop_temp(built: dict) -> None:
    """Drop a built temp only while the destination is still the directory it was built in."""
    _drop_temp_guarded(built["dest"], built["dest_ident"], built["tmp"], built["temp_ident"])


def _drop_temp_guarded(dest: str, dest_ident: tuple, tmp: str, temp_ident: tuple) -> None:
    try:
        info = os.stat(dest)
    except OSError:
        return
    if (info.st_dev, info.st_ino) != dest_ident:
        return
    _drop_owned(tmp, temp_ident[0], temp_ident[1])
    # Verification lstat: removal is confirmed or the temp is documented residue; the result never
    # changes the caller's outcome.
    os.path.lexists(tmp)


def _check_leaf(final: str, force: bool) -> None:
    if not os.path.lexists(final):
        return
    name = os.path.basename(final)
    refused = PbzError("REFUSED", f"refusing to overwrite a linked or non-regular archive: {name}")
    if _reparse_link(final):
        raise refused
    if not stat.S_ISREG(os.lstat(final).st_mode):
        raise refused
    if not force:
        raise PbzError("BAD_REQUEST", f"archive already exists: {name}")


# ---------------------------------------------------------------- sources

def _member(ws, full: str) -> str:
    return os.path.relpath(full, ws.root).replace(os.sep, "/")


def _load_manifest(ws, project) -> None:
    failed = PbzError("FAILED", "zip failed for target mirror")
    try:
        man = mirror.load_manifest(ws, project)
    except ValueError:
        raise failed from None
    if not isinstance(man, dict):
        raise failed
    if not man:
        raise PbzError("NO_MIRROR", f"no mirror for project {project.name}; run pbz pull first")


def _check_roots(roots: list) -> None:
    for path, ident in roots:
        if _reparse_link(path):
            raise PbzError("UNSAFE_PATH", LINK_DETAIL)
        info = os.lstat(path)
        if (info.st_dev, info.st_ino) != ident:
            raise PbzError("UNSAFE_PATH", LINK_DETAIL)


def _walk_members(ws, top: str, members: list) -> None:
    for cur, _dirs, files in walk_tree(top):
        for fn in files:
            full = os.path.join(cur, fn)
            info = os.lstat(full)
            if not _regular_single(info):
                raise PbzError("UNSAFE_PATH", LINK_DETAIL)
            members.append((_member(ws, full), full, info))


def _refuse_private_overlap(ws, root_paths: list) -> None:
    """Fail closed if the private store physically lives inside a tree this verb would archive."""
    priv = os.path.normcase(_comparable_path(os.path.realpath(ws.private)))
    for path in root_paths:
        rp = os.path.normcase(_comparable_path(os.path.realpath(path)))
        if priv == rp or priv.startswith(rp + os.sep):
            raise PbzError("UNSAFE_PATH", LINK_DETAIL)


def _phase0(ws, project, target: str) -> dict:
    roots: list = []
    if target == "main":
        for path, kind in ((project.pbip, "file"), (project.model_dir, "dir"), (project.report_dir, "dir")):
            if _reparse_link(path):
                raise PbzError("UNSAFE_PATH", LINK_DETAIL)
            if not os.path.lexists(path):
                raise PbzError("NOT_FOUND", f"project file not found: {project.name}")
            info = os.lstat(path)
            ok = stat.S_ISREG(info.st_mode) if kind == "file" else stat.S_ISDIR(info.st_mode)
            if not ok:
                raise PbzError("UNSAFE_PATH", LINK_DETAIL)
            roots.append((path, (info.st_dev, info.st_ino)))
            if kind == "file":
                pbip_info = info
        _refuse_private_overlap(ws, [project.model_dir, project.report_dir])
        return {"roots": roots, "trust_root": ws.root, "pbip_info": pbip_info}
    mdir = anchor_mirror(ws)
    if not os.path.isdir(mdir):
        raise PbzError("NO_MIRROR", f"no mirror for project {project.name}; run pbz pull first")
    _load_manifest(ws, project)
    _refuse_private_overlap(ws, [ws.mirror])
    info = os.lstat(mdir)
    roots.append((mdir, (info.st_dev, info.st_ino)))
    return {"roots": roots, "trust_root": ws.mirror}


def _enumerate(ws, project, target: str, phase0: dict) -> list:
    members: list = []
    roots = phase0["roots"]
    if target == "main":
        info = phase0["pbip_info"]
        if not _regular_single(info):
            raise PbzError("UNSAFE_PATH", LINK_DETAIL)
        members.append((_member(ws, project.pbip), project.pbip, info))
        for path, _ident in roots[1:]:
            _walk_members(ws, path, members)
    else:
        _walk_members(ws, roots[0][0], members)
    for _name, _full, info in members:
        try:
            year = time.localtime(info.st_mtime).tm_year
        except (OverflowError, OSError, ValueError):
            year = 0
        if year < 1980 or year > 2107:
            raise PbzError("FAILED", f"zip failed for target {target}")
    members.sort(key=lambda m: m[0])
    return members


# ---------------------------------------------------------------- build and publish

def _sha256_of(path: str):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        info = fstat(f.fileno())
        ident = (info.st_dev, info.st_ino)
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest(), ident


def _build_one(target: str, ws, project, plan: dict) -> dict:
    if target == "mirror":
        anchor_mirror(ws)
        _load_manifest(ws, project)
    _check_roots(plan["roots"])
    _dest_recheck(ws, plan["dest"], plan["dest_ident"], plan["protected"])
    archive_name = plan["archive_name"]
    members = plan["members"]
    fd, tmp = mkstemp(prefix=f".{archive_name}.tmp-", suffix=".zip", dir=plan["dest"])
    try:
        st = fstat(fd)
        temp_ident = (st.st_dev, st.st_ino)
    except OSError:
        try:
            info = os.stat(plan["dest"])
            verified = (info.st_dev, info.st_ino) == plan["dest_ident"]
        except OSError:
            verified = False
        if verified:
            _discard_created(fd, tmp)
            # Verification lstat: the result never changes the outcome.
            os.path.lexists(tmp)
        else:
            # Destination no longer verified: close only; the empty temp stays as documented residue.
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    try:
        raw = None
        primary = None
        try:
            raw = os.fdopen(fd, "wb")
            with ZipFile(raw, "w", ZIP_DEFLATED) as zf:
                for member, full, info in members:
                    data = read_checked(full, root=plan["trust_root"])
                    zi = ZipInfo(member, date_time=time.localtime(info.st_mtime)[:6])
                    zi.compress_type = ZIP_DEFLATED
                    zi.external_attr = (info.st_mode & 0xFFFF) << 16
                    zf.writestr(zi, data)
            raw.flush()
            fsync(raw.fileno())
        except BaseException as e:
            primary = e
        if raw is not None:
            try:
                raw.close()
            except OSError as e:
                if primary is None:
                    primary = e
        else:
            try:
                os.close(fd)
            except OSError:
                pass
        if primary is not None:
            raise primary
        sha, hash_ident = _sha256_of(tmp)
        if hash_ident != temp_ident:
            raise PbzError("UNSAFE_PATH", LINK_DETAIL)
        if target == "mirror":
            anchor_mirror(ws)
        _check_roots(plan["roots"])
    except BaseException:
        _drop_temp_guarded(plan["dest"], plan["dest_ident"], tmp, temp_ident)
        raise
    final = os.path.join(plan["dest"], archive_name)
    return {"target": target, "tmp": tmp, "temp_ident": temp_ident, "final": final,
            "ws": ws, "dest": plan["dest"], "dest_ident": plan["dest_ident"],
            "record": {"target": target, "file": final, "files": len(members),
                       "bytes": sum(info.st_size for _m, _f, info in members), "sha256": sha}}


def _publish_one(built: dict, dest: str, dest_ident: tuple, protected: list, force: bool) -> None:
    tmp, final = built["tmp"], built["final"]
    dev, ino = built["temp_ident"]
    # A failed recheck leaves the temp in place: the destination is unverified (retained-temp residue).
    _dest_recheck(built["ws"], dest, dest_ident, protected)
    if not _still_owned(tmp, dev, ino):
        _drop_temp_guarded(dest, dest_ident, tmp, (dev, ino))
        raise PbzError("UNSAFE_PATH", LINK_DETAIL)
    try:
        _check_leaf(final, force)
    except PbzError:
        _drop_temp_guarded(dest, dest_ident, tmp, (dev, ino))
        raise
    if force:
        replace(tmp, final)
    else:
        try:
            link(tmp, final)
        except FileExistsError:
            _drop_temp_guarded(dest, dest_ident, tmp, (dev, ino))
            raise PbzError("BAD_REQUEST", f"archive already exists: {os.path.basename(final)}") from None
    # A temp left after a successful publish is documented residue; the result stays ZIPPED.
    _drop_temp_guarded(dest, dest_ident, tmp, (dev, ino))
