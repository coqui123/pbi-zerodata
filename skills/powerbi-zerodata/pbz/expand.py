"""DEFINE block for a measure, its dependency closure and the UDFs it calls.

The text is the sanitized mirror. It is not executed against the real model.
"""
from __future__ import annotations

import os

from . import deps, lexers, tmdl
from .common import PbzError


def _compact_dax(raw: str) -> str:
    """Collapse whitespace between tokens while preserving string literals and comment newlines."""
    toks = [t for t in lexers.lex_dax(raw) if t.kind != "ws"]
    if not toks:
        return ""
    out = []
    for i, tok in enumerate(toks):
        if i > 0:
            prev = toks[i - 1]
            if prev.kind == "comment" and (prev.text.startswith("//") or prev.text.startswith("--")):
                out.append("\n")
            elif prev.end < tok.start:
                out.append(" ")
        out.append(tok.text)
    return "".join(out).strip()


def _measure(model, target: str):
    name = target.strip()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    found = model.measure(name)
    if found is None:
        raise PbzError("NOT_FOUND", "measure not found")
    return found


def _resolve_function(model, name: str, indexes):
    """Function node by DAX's case-insensitive name, or None."""
    if not name:
        return None
    found = model.functions.get(name)
    if found is not None:
        return found
    if "functions" not in indexes:
        by_name = {}
        for key, node in model.functions.items():
            by_name.setdefault(key.lower(), node)
            by_name.setdefault(getattr(node, "name", "").lower(), node)
        indexes["functions"] = by_name
    return indexes["functions"].get(name.lower())


def _function_body(model, node, indexes) -> str:
    doc = model.docs.get(node.file)
    if doc is None:
        if "docs" not in indexes:
            by_path = {}
            for path, item in model.docs.items():
                by_path.setdefault(path.lower(), item)
            indexes["docs"] = by_path
        doc = indexes["docs"].get((node.file or "").lower())
    if doc is None:
        return ""
    reg = next((r for r in doc.regions_for(node) if r.kind == "dax"), None)
    if reg is None:
        return ""
    return doc.text[reg.start:reg.end]


def run(ws, project, target: str) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    root = _measure(model, target)
    res = deps.Resolver(model)
    order, seen = [], set()
    functions: list[str] = []
    bodies: dict[str, str] = {}
    fn_seen: set[str] = set()
    indexes = {}

    def walk_function(name: str):
        key = name.lower()
        if key in fn_seen:
            return
        fn_seen.add(key)
        node = _resolve_function(model, name, indexes)
        if node is None:
            return
        raw = _function_body(model, node, indexes)
        body = _compact_dax(raw)
        if not body:
            return
        info = deps.dax(raw, "", res, function=True)
        for ref in info.refs:
            if ref.kind == "measure":
                walk(ref.name)
            elif ref.kind == "function":
                walk_function(ref.name)
        functions.append(node.name)
        bodies[node.name] = body

    def walk(name: str):
        key = name.lower()
        if key in seen:
            return
        found = model.measure(name)
        if found is None:
            return
        seen.add(key)
        info = deps.dax(found.expression, found.table, res)
        for ref in info.refs:
            if ref.kind == "measure":
                walk(ref.name)
            elif ref.kind == "function":
                walk_function(ref.name)
        order.append(found)

    walk(root.name)
    lines = ["DEFINE"]
    for measure in order:
        expr = _compact_dax(measure.expression)
        table = measure.table.replace("'", "''")
        name = measure.name.replace("]", "]]")
        lines.append(f"MEASURE '{table}'[{name}] = {expr}")
    for name in functions:
        lines.append(f"FUNCTION {name} = {bodies[name]}")
    return {"verb": "expand", "project": project.name, "measure": root.name,
            "measures": [m.name for m in order], "functions": functions,
            "dax": "\n".join(lines)}
