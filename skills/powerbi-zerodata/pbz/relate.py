"""`pbz relationship add|remove|set`: edit relationships.tmdl in the mirror with metadata guards: both
columns exist, types match, no duplicate, and no second active filter path between two tables (Desktop
rejects ambiguous models). Data checks (key uniqueness, orphans) stay with `pbz check`. Names only."""
from __future__ import annotations

import os
import re
import uuid

from . import lexers, mirror, tmdl
from .common import PbzError, commit_bytes
from .tokens import apply_edits

REF = (re.compile(r"^\s*'((?:[^']|'')+)'\s*\[(.+)\]\s*$"), re.compile(r"^\s*([^\[\]']+?)\s*\[(.+)\]\s*$"))


def _model(project):
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    return mdef, tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))


def _col(model, ref: str):
    for rx in REF:
        m = rx.match(ref)
        if m:
            c = model.column(m.group(1).replace("''", "'"), m.group(2))
            if c is None:
                raise PbzError("NOT_FOUND", ref)
            return c
    raise PbzError("BAD_REQUEST", f"{ref}: use 'Table'[Column]")


def _endpoint(c) -> str:
    return f"{lexers.tmdl_name(c.table)}.{lexers.tmdl_name(c.name)}"


def _find(model, a, b):
    ends = {(a.table.lower(), a.name.lower()), (b.table.lower(), b.name.lower())}
    return [r for r in model.relationships
            if {(r.from_table.lower(), r.from_column.lower()), (r.to_table.lower(), r.to_column.lower())} == ends]


def _one(model, a, b):
    hits = _find(model, a, b)
    if not hits:
        raise PbzError("NOT_FOUND", "no relationship between these columns")
    if len(hits) > 1:
        files = ", ".join(sorted({r.node.file for r in hits}))
        pair = f"{a.table}[{a.name}] -> {b.table}[{b.name}]"
        raise PbzError("AMBIGUOUS", f"found {len(hits)} relationships for {pair} in {files}. "
                       f"Remove the duplicate relationship block(s) by hand from {files}, then retry.")
    return hits[0]


def _active_path(model, t1: str, t2: str, skip=None) -> bool:
    """Check active relationship connectivity for the ambiguity guard.

    This check is undirected by design.
    """
    adj: dict[str, set] = {}
    for r in model.relationships:
        if r.active and r is not skip:
            adj.setdefault(r.from_table.lower(), set()).add(r.to_table.lower())
            adj.setdefault(r.to_table.lower(), set()).add(r.from_table.lower())
    seen, todo = {t1.lower()}, [t1.lower()]
    while todo:
        x = todo.pop()
        for y in adj.get(x, ()):
            if y == t2.lower():
                return True
            if y not in seen:
                seen.add(y)
                todo.append(y)
    return False


def _rel_path(mdef: str, *, root: str) -> tuple[str, str, bytes]:
    path = os.path.join(mdef, "relationships.tmdl")
    if os.path.exists(path):
        text, bom = mirror.read_mirror_text(path, root=root)
        return path, text, bom
    return path, "", b""


def plan_add(model, text: str, from_ref: str, to_ref: str, inactive: bool = False, both: bool = False,
             many_to_many: bool = False, force: bool = False) -> tuple[str, dict]:
    """Plan one relationship onto `text` and the in-memory model. Does not write."""
    a, b = _col(model, from_ref), _col(model, to_ref)
    if a.table.lower() == b.table.lower():
        raise PbzError("BAD_REQUEST", "both columns are in the same table")
    if _find(model, a, b):
        raise PbzError("DUPLICATE", "a relationship between these columns exists; use `pbz relationship set`")
    if a.data_type.lower() != b.data_type.lower() and not force:
        raise PbzError("TYPE_MISMATCH", f"{a.data_type} vs {b.data_type} (pass --force to add it anyway)")
    if not inactive and _active_path(model, a.table, b.table):
        raise PbzError("AMBIGUOUS_PATH", "the tables are already connected by active relationships; add it --inactive "
                                         "and activate it with USERELATIONSHIP")
    eol = "\r\n" if "\r\n" in text else "\n"
    name = str(uuid.uuid4())
    lines = [f"relationship {name}"]
    if inactive:
        lines.append("\tisActive: false")
    if both:
        lines.append("\tcrossFilteringBehavior: bothDirections")
    if many_to_many:
        lines.append("\ttoCardinality: many")
    lines += [f"\tfromColumn: {_endpoint(a)}", f"\ttoColumn: {_endpoint(b)}"]
    block = eol.join(lines) + eol
    new = (text.rstrip("\r\n") + eol + eol if text.strip() else "") + block
    model.relationships.append(tmdl.Relationship(
        name, a.table, a.name, b.table, b.name, both, not inactive, None))
    label = f"{a.table}[{a.name}] -> {b.table}[{b.name}]"
    return new, {"relationship": label, "name": name,
                 "checks": {"types_match": a.data_type.lower() == b.data_type.lower(), "active": not inactive,
                            "cross_filter": "both" if both else "single",
                            "cardinality": "many-many" if many_to_many else "many-one"},
                 "verify": (
                     f"pbz check: no_orphans from {a.table}[{a.name}]; destination uniqueness not required for many-many (Desktop open)"
                     if many_to_many else
                     f"pbz check: unique on {b.table}[{b.name}], no_orphans from {a.table}[{a.name}] (Desktop open)")}


def _mirror_rel(ws, path: str) -> str:
    return os.path.relpath(path, ws.mirror).replace("\\", "/")


def _apply(path: str, bom: bytes, body: str, dry_run: bool, out: dict, rel: str) -> dict:
    out["files"] = [rel]
    if dry_run:
        out["result"] = "DRY_RUN"
        return out
    commit_bytes([("write", path, body, bom)])
    return out


def add(ws, project, from_ref: str, to_ref: str, inactive: bool = False, both: bool = False,
        many_to_many: bool = False, force: bool = False, dry_run: bool = False) -> dict:
    mdef, model = _model(project)
    path, text, bom = _rel_path(mdef, root=ws.mirror)
    new, info = plan_add(model, text, from_ref, to_ref, inactive, both, many_to_many, force)
    out = {"verb": "relationship", "action": "added", "relationship": info["relationship"], "name": info["name"],
           "checks": info["checks"], "verify": info["verify"], "next": "pbz diff, pbz push"}
    return _apply(path, bom, new, dry_run, out, _mirror_rel(ws, path))


def _edit_region(model, rel, text: str) -> tuple[int, int]:
    node = rel.node
    start, end = tmdl.block_span(model.docs[node.file], node)
    limit = min((r.node.block_start for r in model.relationships
                 if r is not rel and r.node is not None and r.node.file == node.file
                 and r.node.block_start > start), default=len(text))
    end = min(end, limit)
    offset = end
    for line in text[end:limit].splitlines(keepends=True):
        offset += len(line)
        if not line.strip():
            continue
        if not re.match(r"^[ \t]+\S", line):
            break
        end = offset
    trailing = re.search(r"(?m)^(?:[^\S\r\n]*\r?\n)*[^\S\r\n]*\Z", text[start:end])
    return start, start + trailing.start() if trailing else end


def remove(ws, project, from_ref: str, to_ref: str, dry_run: bool = False) -> dict:
    mdef, model = _model(project)
    a, b = _col(model, from_ref), _col(model, to_ref)
    r = _one(model, a, b)
    doc = model.docs[r.node.file]
    s, e = _edit_region(model, r, doc.text)
    # Remove separator lines that the parser included in the original span.
    if e < r.node.block_end:
        blanks = re.match(r"(?:[^\S\r\n]*\r?\n)*(?:[^\S\r\n]+\Z)?", doc.text[e:r.node.block_end])
        e += blanks.end()
    path = os.path.join(mdef, *r.node.file.split("/"))
    _t, bom = mirror.read_mirror_text(path, root=ws.mirror)
    out = {"verb": "relationship", "action": "removed", "relationship": f"{a.table}[{a.name}] -> {b.table}[{b.name}]",
           "next": "pbz unused / pbz validate (measures using USERELATIONSHIP on it break), pbz diff, pbz push"}
    return _apply(path, bom, apply_edits(doc.text, [(s, e, "")]), dry_run, out, _mirror_rel(ws, path))


def set_(ws, project, from_ref: str, to_ref: str, active: bool | None = None, both: bool | None = None,
         dry_run: bool = False) -> dict:
    mdef, model = _model(project)
    a, b = _col(model, from_ref), _col(model, to_ref)
    r = _one(model, a, b)
    if active and not r.active and _active_path(model, r.from_table, r.to_table, skip=r):
        raise PbzError("AMBIGUOUS_PATH", "activating it would create a second active path between the tables")
    doc = model.docs[r.node.file]
    s, e = _edit_region(model, r, doc.text)
    block = doc.text[s:e]

    edits_block = block
    insertions = []
    for prop, option, enabled, disabled, insert_when in (
        ("isActive", active, "true", "false", False),
        ("crossFilteringBehavior", both, "bothDirections", "singleDirection", True),
    ):
        if option is None:
            continue
        value = enabled if option else disabled
        direct = re.compile(rf"(?m)^(?:\t| +){prop}[ \t]*:.*(?:\r?\n|$)")
        matches = direct.findall(edits_block)
        if (len(matches) == 1 and matches[0].startswith("\t")
                and matches[0].partition(":")[2].strip() == value):
            continue
        edits_block = direct.sub("", edits_block)
        if option is insert_when:
            insertions.append((prop, value))
    sub = tmdl.parse(doc.path, edits_block)
    node = next((n for n in sub.nodes if n.kind == "relationship"), None)
    eds = []
    if node is not None:
        for prop, value in insertions:
            eds += tmdl.prop_edit(sub, node, prop, value)
    edits_block = apply_edits(edits_block, sorted(eds)) if eds else edits_block
    if edits_block == block:
        return {"verb": "relationship", "action": "unchanged",
                "relationship": f"{a.table}[{a.name}] -> {b.table}[{b.name}]", "files": []}
    path = os.path.join(mdef, *r.node.file.split("/"))
    _t, bom = mirror.read_mirror_text(path, root=ws.mirror)
    out = {"verb": "relationship", "action": "updated", "relationship": f"{a.table}[{a.name}] -> {b.table}[{b.name}]",
           "active": active if active is not None else r.active,
           "cross_filter": ("both" if both else "single") if both is not None else ("both" if r.both else "single"),
           "next": "pbz diff, pbz push"}
    return _apply(path, bom, doc.text[:s] + edits_block + doc.text[e:], dry_run, out, _mirror_rel(ws, path))


def _table_arg(model, ref: str) -> str:
    text = (ref or "").strip()
    for rx in REF:
        m = rx.match(text)
        if m:
            col = model.column(m.group(1).replace("''", "'"), m.group(2))
            if col is None:
                raise PbzError("NOT_FOUND", ref)
            return col.table
    table = model.table(text.strip("'"))
    if table is None:
        raise PbzError("NOT_FOUND", ref)
    return table.name


def _active_paths(model, left: str, right: str) -> list[list[str]]:
    """Up to two simple paths of active relationship names. Inactive relationships are ignored."""
    adj: dict[str, list[tuple[str, str, int]]] = {}
    for i, rel in enumerate(model.relationships):
        if not rel.active:
            continue
        source, target = rel.to_table.lower(), rel.from_table.lower()
        adj.setdefault(source, []).append((target, rel.name, 2 * i))
        if rel.both:
            adj.setdefault(target, []).append((source, rel.name, 2 * i + 1))
    start, goal = left.lower(), right.lower()
    if start == goal:
        return []

    def find_path(skip=None):
        parents = {start: None}
        stack = [start]
        while stack and goal not in parents:
            cur = stack.pop()
            for nxt, name, edge in adj.get(cur, ()):
                if edge != skip and nxt not in parents:
                    parents[nxt] = (cur, name, edge)
                    stack.append(nxt)
        if goal not in parents:
            return []
        path = []
        cur = goal
        while cur != start:
            cur, name, edge = parents[cur]
            path.append((name, edge))
        return path[::-1]

    first = find_path()
    if not first:
        return []
    found = [[name for name, _edge in first]]
    # A different simple path must omit at least one edge of the first path.
    for _name, edge in first:
        second = find_path(edge)
        if second:
            found.append([name for name, _edge in second])
            break
    return found


def paths(ws, project, left: str, right: str) -> dict:
    """Find active filter paths from the filter source to the filtered endpoint.

    `from` is the filter source table or column reference.
    `to` is the filtered table or column reference.
    For paths, active relationships traverse from the toColumn table to the fromColumn table, with the reverse edge added when bothDirections is represented.
    In this traversal, cardinality-specific semantics are not modeled.
    ONE lists relationship names. AMBIGUOUS and NONE return an empty list.
    """
    _mdef, model = _model(project)
    a, b = _table_arg(model, left), _table_arg(model, right)
    found = _active_paths(model, a, b)
    if not found:
        status, names = "NONE", []
    elif len(found) == 1:
        status, names = "ONE", found[0]
    else:
        status, names = "AMBIGUOUS", []
    return {"verb": "relationship", "action": "paths", "from": a, "to": b,
            "status": status, "relationships": names}
