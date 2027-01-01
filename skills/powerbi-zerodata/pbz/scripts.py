"""Export and apply a measure script.

The file is JSON under the workspace: version, then measures with a table, a name and an
expression. Applying it is one commit. New text that looks like a token is refused unless that
same token is already in the measure.
Applying reads it confined to the workspace, size-bounded.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

from . import tmdl
from .common import PbzError, commit_bytes, read_checked, read_definition_text, write_text, _contained, _workspace_root
from .tokens import TOKEN_RE

MAX_SCRIPT_BYTES = 10 * 1024 * 1024


def _script_expression(expression: str) -> str:
    """The expression text export writes. Apply uses this same strip."""
    return expression.strip()


def _measures(project):
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    rows = []
    for table in model.tables.values():
        for measure in table.measures.values():
            rows.append({"table": table.name, "name": measure.name,
                         "expression": _script_expression(measure.expression)})
    return model, rows


def _shape(doc, text: str, changed: set[tuple[str, str]]) -> tuple:
    nodes = []
    for node in doc.nodes:
        parent = None if node.parent is None else (node.parent.kind, node.parent.name, node.parent.indent)
        nodes.append((node.kind, node.name, node.indent, parent, tuple(sorted(node.props.items()))))
    regions = []
    for reg in doc.regions:
        parent_name = reg.node.parent.name if reg.node.parent is not None else None
        if reg.node.kind == "measure" and reg.prop == "expression" and (parent_name, reg.node.name) in changed:
            continue
        parent = None if reg.node.parent is None else (reg.node.parent.kind, reg.node.parent.name)
        regions.append((reg.kind, reg.prop, reg.node.kind, reg.node.name, parent, text[reg.start:reg.end]))
    return tuple(nodes), tuple(regions)


def _expressions_only(rel: str, before: str, after: str, expected: dict[tuple[str, str], str]) -> bool:
    """True when the splice is the same document with only those measure expressions changed."""
    try:
        old = tmdl.parse(rel, before)
        new = tmdl.parse(rel, after)
    except Exception:
        return False
    changed = set(expected)
    if _shape(old, before, changed) != _shape(new, after, changed):
        return False
    hits_by_key = {}
    for node in new.nodes:
        if node.kind == "measure" and node.parent is not None and node.parent.kind == "table":
            hits_by_key.setdefault((node.parent.name, node.name), []).append(node)
    for key, expr in expected.items():
        hits = hits_by_key.get(key, ())
        if len(hits) != 1:
            return False
        regs = [reg for reg in new.regions_for(hits[0]) if reg.prop == "expression"]
        if len(regs) != 1 or after[regs[0].start:regs[0].end] != expr:
            return False
    return True


def export(ws, project, path: str) -> dict:
    _model, rows = _measures(project)
    for row in rows:
        row["base"] = hashlib.sha256(row["expression"].encode("utf-8")).hexdigest()
    doc = {"version": 1, "measures": rows}
    write_text(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n", root=_workspace_root(ws))
    return {"verb": "script", "action": "export", "measures": len(rows), "file": os.path.basename(path)}


def apply(ws, project, path: str) -> dict:
    root = _workspace_root(ws)
    _contained(path, root)
    if not os.path.lexists(path):
        raise PbzError("BAD_REQUEST", "script file could not be read")
    try:
        raw = read_checked(path, root=root, max_bytes=MAX_SCRIPT_BYTES)
        doc = json.loads(raw.decode("utf-8"))
    except PbzError:
        raise
    except (OSError, UnicodeError, ValueError) as err:
        raise PbzError("BAD_REQUEST", "script file could not be read") from err
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("measures"), list):
        raise PbzError("BAD_REQUEST", "script version must be 1")
    model, _rows = _measures(project)
    by_file: dict[str, list] = {}
    changed = []
    seen = set()
    for item in doc["measures"]:
        if not isinstance(item, dict):
            raise PbzError("BAD_REQUEST", "each measure needs table, name and expression")
        table, name, expr = item.get("table"), item.get("name"), item.get("expression")
        if not all(isinstance(x, str) and x.strip() for x in (table, name, expr)):
            raise PbzError("BAD_REQUEST", "each measure needs table, name and expression")
        found = model.measure(name)
        if found is None or found.table.lower() != table.lower() or found.node is None:
            raise PbzError("NOT_FOUND", "measure not found")
        existing = set(TOKEN_RE.findall(found.expression))
        for token in TOKEN_RE.findall(expr):
            if token not in existing:
                raise PbzError("REFUSED", "script introduced a token that is not already in the measure")
        doc_ = model.docs[found.node.file]
        reg = next((r for r in doc_.regions if r.node is found.node and r.kind == "dax"), None)
        if reg is None:
            raise PbzError("BAD_REQUEST", "measure has no expression")
        key = (found.node.file, reg.start, reg.end)
        if key in seen:
            raise PbzError("BAD_REQUEST", "duplicate measure in script")
        seen.add(key)
        current = _script_expression(found.expression)
        if _script_expression(expr) == current:
            continue
        if "base" in item:
            base = item["base"]
            if not isinstance(base, str) or re.fullmatch(r"[0-9a-f]{64}", base) is None:
                raise PbzError("BAD_REQUEST", "script base fingerprint is malformed")
            if hashlib.sha256(current.encode("utf-8")).hexdigest() != base:
                raise PbzError("REFUSED", f"script is stale for {table}[{name}]")
        by_file.setdefault(found.node.file, [])
        by_file[found.node.file].append((reg.start, reg.end, expr, found.table, found.name))
        changed.append(name)
    ops = []
    expected_bytes = {}
    for rel, edits in by_file.items():
        before = model.docs[rel].text
        text = before
        for start, end, expr, _table, _name in sorted(edits, key=lambda item: item[0], reverse=True):
            text = text[:start] + expr + text[end:]
        expected = {(table, name): expr for _start, _end, expr, table, name in edits}
        if not _expressions_only(rel, before, text, expected):
            raise PbzError("REFUSED", "script did not keep the measure")
        path_ = os.path.join(project.mirror_model, "definition", *rel.split("/"))
        _old, bom = read_definition_text(path_)
        expected_bytes[path_] = bom + before.encode("utf-8")
        ops.append(("write", path_, text, bom))
    if ops:
        commit_bytes(ops, root=ws.root, expected=expected_bytes)
    return {"verb": "script", "action": "apply", "measures": changed, "result": "CHANGED" if changed else "NOTHING_TO_CHANGE"}
