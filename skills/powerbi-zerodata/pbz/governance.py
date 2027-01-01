"""`pbz culture | translate | perspective | role`: edit translations, perspectives and security roles in
the mirror by object name (then diff / validate / push). Role members and translated strings that look
like personal names are tokenized again on the next pull. Output: names and counts only."""
from __future__ import annotations

from collections import Counter
import copy
import json
import os
import re

from . import deps, lexers, mirror_txn, tmdl, tokens
from .common import PbzError, definition_root, commit_bytes, preflight_regular, read_checked, read_definition_text, sha, write_text, list_names
from .tokens import TOKEN_RE, TokenMap, apply_edits

CODE_RE = re.compile(r"^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$")
REF = (re.compile(r"^\s*'((?:[^']|'')+)'\s*\[(.+)\]\s*$"), re.compile(r"^\s*([^\[\]']+?)\s*\[(.+)\]\s*$"))


def _q(name: str) -> str:
    return lexers.tmdl_name(name)


def _file_name(name: str) -> str:
    return re.sub(r'[<>:"/\\|?*]', "_", name)


def _model(project):
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    return mdef, tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))


def _rel(project, rel: str) -> str:
    return f"{project.name}.SemanticModel/definition/{rel}"


def _write_op(mdef: str, rel: str, text: str) -> tuple:
    path = os.path.join(mdef, *rel.split("/"))
    bom = read_definition_text(path)[1] if os.path.exists(path) else b""
    return ("write", path, text, bom)


def _commit(ops, root: str) -> None:
    ops = [op for op in ops if op]
    if ops:
        commit_bytes(ops, root=root)


def _commit_texts(mdef: str, planned: dict) -> None:
    _commit([_write_op(mdef, rel, text) for rel, text in planned.items()], mdef)


def _require_code(code: str) -> str:
    if not isinstance(code, str) or not CODE_RE.fullmatch(code):
        raise PbzError("BAD_REQUEST", "culture code like de-DE or fr-FR")
    return code


def _require_model_tmdl(mdef: str) -> None:
    if not os.path.isfile(os.path.join(mdef, "model.tmdl")):
        raise PbzError("NO_MIRROR", "model.tmdl is missing; run `pbz pull` first")


def _destination(mdef: str, folder: str, name: str) -> str:
    filename = _file_name(name)
    if not filename or filename in (".", ".."):
        raise PbzError("BAD_REQUEST", "that name is not a file name")
    rel = f"{folder}/{filename}.tmdl"
    if os.path.exists(os.path.join(mdef, *rel.split("/"))):
        raise PbzError("NAME_TAKEN", "that file name is already used")
    return rel


def _write(mdef: str, rel: str, text: str) -> None:
    path = os.path.join(mdef, *rel.split("/"))
    bom = read_definition_text(path)[1] if os.path.exists(path) else b""
    write_text(path, text, bom)


def _eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _ref_line(mdef: str, kind: str, name: str, add: bool):
    """Plan `ref <kind> <name>` in model.tmdl. Does not write. None when the line is already right."""
    path = os.path.join(mdef, "model.tmdl")
    if not os.path.isfile(path):
        raise PbzError("NO_MIRROR", "model.tmdl is missing; run `pbz pull` first")
    text, bom = read_definition_text(path)
    eol = _eol(text)
    pat = re.compile(rf"(?m)^ref {kind} ('(?:[^']|'')*'|\S+)[ \t]*(?:\r?\n|$)")
    hits = [m for m in pat.finditer(text) if tmdl.unquote(m.group(1)).lower() == name.lower()]
    if add and not hits:
        refs = list(re.finditer(r"(?m)^ref \w+ [^\r\n]*", text))
        line = f"ref {kind} {_q(name)}"
        new = text[:refs[-1].end()] + eol + line + text[refs[-1].end():] if refs else text.rstrip("\r\n") + eol + eol + line + eol
        return ("write", path, new, bom)
    if not add and hits:
        return ("write", path, apply_edits(text, [(m.start(), m.end(), "") for m in hits]), bom)
    return None


def culture_docs(mdef: str) -> dict:
    """{rel: TmdlDoc} of the mirror's culture files (load_model skips them).

    A missing directory is an empty set. A directory that cannot be inspected is refused.
    """
    out = {}
    cdir = os.path.join(mdef, "cultures")
    try:
        os.lstat(cdir)
    except FileNotFoundError:
        return {}
    except OSError:
        raise PbzError("REFUSED", "culture files could not be listed") from None
    for f in sorted(list_names(cdir)):
        if f.lower().endswith(".tmdl"):
            out[f"cultures/{f}"] = tmdl.parse(f"cultures/{f}", read_definition_text(os.path.join(cdir, f))[0])
    return out


def _target(model, ref: str):
    """('table'|'column'|'measure'|'hierarchy', table, name) for a user reference."""
    for rx in REF:
        m = rx.match(ref)
        if m:
            t, n = m.group(1).replace("''", "'"), m.group(2)
            tab = model.table(t)
            if tab is None:
                raise PbzError("NOT_FOUND", f"table {t}")
            c = model.column(tab.name, n)
            if c:
                return "column", tab.name, c.name
            if n in tab.measures or any(x.lower() == n.lower() for x in tab.measures):
                return "measure", tab.name, next(x for x in tab.measures if x.lower() == n.lower())
            if any(h.lower() == n.lower() for h in tab.hierarchies):
                return "hierarchy", tab.name, next(h for h in tab.hierarchies if h.lower() == n.lower())
            raise PbzError("NOT_FOUND", ref)
    m = re.match(r"^\s*\[(.+)\]\s*$", ref)
    if m:
        mm = model.measure(m.group(1))
        if mm is None:
            raise PbzError("NOT_FOUND", ref)
        return "measure", mm.table, mm.name
    tab = model.table(ref.strip().strip("'"))
    if tab is None:
        raise PbzError("NOT_FOUND", ref)
    return "table", "", tab.name


def _child(node, kind: str, name: str):
    return next((c for c in node.children if c.kind == kind and c.name.lower() == name.lower()), None)


def _append_child(doc_text: str, doc, parent, line: str) -> str:
    """Insert `line` (already indented) as the last child of parent."""
    s, e = tmdl.block_span(doc, parent)
    eol = _eol(doc_text)
    block = doc_text[s:e]
    body = block.rstrip("\r\n")
    insert_at = s + len(body)
    return doc_text[:insert_at] + eol + line + doc_text[insert_at:] if doc_text[insert_at:] else \
        doc_text[:insert_at] + eol + line + eol


# ---------------------------------------------------------------- cultures


def _culture_names(path: str) -> list[str]:
    """Culture filenames, or none when the directory is absent.

    A directory that exists but cannot be inspected is refused. It is not an empty culture set.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return []
    except OSError:
        raise PbzError("REFUSED", "culture files could not be listed") from None
    try:
        return list_names(path)
    except OSError:
        raise PbzError("REFUSED", "culture files could not be listed") from None


def cultures_mirrored(project) -> bool:
    """True when every real culture file is in the mirror (older mirrors skipped cultures)."""
    real = os.path.join(project.model_dir, "definition", "cultures")
    mine = os.path.join(project.mirror_model, "definition", "cultures")
    have = {f.lower() for f in _culture_names(mine)}
    return all(f.lower() in have for f in _culture_names(real) if f.lower().endswith(".tmdl"))


def _culture_objects(doc, kind: str, table: str, name: str):
    """Translation nodes of one object across a culture doc."""
    out = []
    for n in doc.nodes:
        if kind == "table" and n.kind == "table" and n.parent is not None and n.parent.kind == "model" \
                and n.name.lower() == name.lower():
            out.append(n)
        elif n.kind == kind and n.parent is not None and n.parent.kind == "table" and \
                n.parent.name.lower() == table.lower() and n.name.lower() == name.lower():
            out.append(n)
    return out


def culture_rename_texts(mdef: str, kind: str, table: str, old: str, new: str) -> dict[str, str]:
    """{rel: new text} renaming translation entries. Does not write."""
    out = {}
    for rel, doc in culture_docs(mdef).items():
        edits = []
        lines = doc.text.splitlines(keepends=True)
        for n in _culture_objects(doc, kind, table, old):
            off = sum(len(x) for x in lines[:n.line])
            m = re.match(rf"^(\t*{n.kind}\s+)('(?:[^']|'')*'|[^\s=]+)", lines[n.line])
            if m:
                edits.append((off + m.start(2), off + m.end(2), _q(new)))
        if edits:
            out[rel] = apply_edits(doc.text, edits)
    return out


def culture_edits_rename(mdef: str, kind: str, table: str, old: str, new: str) -> list[str]:
    """Rename an object's translation entries in every mirrored culture file. Returns changed rels."""
    planned = culture_rename_texts(mdef, kind, table, old, new)
    _commit_texts(mdef, planned)
    return list(planned)


def culture_edits_drop(mdef: str, objects: list[tuple]) -> dict[str, str]:
    """{rel: new text} with the translation blocks of removed (kind, table, name) objects cut."""
    out = {}
    for rel, doc in culture_docs(mdef).items():
        cuts = []
        for kind, table, name in objects:
            for n in _culture_objects(doc, kind, table, name):
                cuts.append(tmdl.block_span(doc, n) + ("",))
        if cuts:
            out[rel] = apply_edits(doc.text, sorted(set(cuts)))
    return out


def culture_move_texts(mdef: str, src: str, dst: str, measure: str) -> dict[str, str]:
    """{rel: new text} moving every translation hit of a measure. Does not write."""
    out = {}
    for rel, doc in culture_docs(mdef).items():
        hits = _culture_objects(doc, "measure", src, measure)
        if not hits:
            continue
        text = doc.text
        moved = False
        for _ in range(len(hits)):
            cur = tmdl.parse(rel, text) if moved else doc
            left = _culture_objects(cur, "measure", src, measure)
            if not left:
                break
            s, e = tmdl.block_span(cur, left[0])
            block = text[s:e].rstrip("\r\n")
            text = apply_edits(text, [(s, e, "")])
            doc2 = tmdl.parse(rel, text)
            model_node = left[0].parent.parent
            mnode = next((n for n in doc2.nodes if n.kind == "model" and n.name == model_node.name), None)
            tnode = _child(mnode, "table", dst) if mnode is not None else None
            if tnode is None and mnode is not None:
                text = _append_child(text, doc2, mnode, f"{chr(9) * 3}table {_q(dst)}")
                doc2 = tmdl.parse(rel, text)
                mnode = next(n for n in doc2.nodes if n.kind == "model" and n.name == model_node.name)
                tnode = _child(mnode, "table", dst)
            if tnode is None:
                break
            text = _append_child(text, doc2, tnode, block)
            moved = True
        if moved:
            out[rel] = text
    return out


def culture_edits_move(mdef: str, src: str, dst: str, measure: str) -> list[str]:
    """Move a measure's translations from table src to table dst in every culture file."""
    planned = culture_move_texts(mdef, src, dst, measure)
    _commit_texts(mdef, planned)
    return list(planned)


def perspective_move_texts(mdef: str, src: str, dst: str, measure: str, texts: dict | None = None) -> dict[str, str]:
    """{rel: new text} moving perspective membership. `texts` overrides disk (planned TMDL). Does not write."""
    if texts is None:
        pairs = [(r, d) for r, d in tmdl.load_model(mdef, root=definition_root(mdef)).docs.items() if r.startswith("perspectives/")]
    else:
        pairs = [(r, tmdl.parse(r, t)) for r, t in texts.items() if r.startswith("perspectives/")]
    out = {}
    for rel, doc in pairs:
        text = doc.text
        moved = False
        count = sum(n.kind == "perspective" for n in doc.nodes)
        for i in range(count):
            doc_i = tmdl.parse(rel, text)
            p = [n for n in doc_i.nodes if n.kind == "perspective"][i]
            pt = _child(p, "perspectiveTable", src)
            pm = _child(pt, "perspectiveMeasure", measure) if pt is not None else None
            if pm is None:
                continue
            start, end = tmdl.block_span(doc_i, pm)
            text = text[:start] + text[end:]
            d2 = tmdl.parse(rel, text)
            p2 = next(n for n in d2.nodes if n.kind == "perspective" and n.name == p.name)
            if _child(p2, "perspectiveTable", dst) is None:
                text = _append_child(text, d2, p2, f"\tperspectiveTable {_q(dst)}")
                d2 = tmdl.parse(rel, text)
                p2 = next(n for n in d2.nodes if n.kind == "perspective" and n.name == p.name)
            text = _append_child(text, d2, _child(p2, "perspectiveTable", dst), f"\t\tperspectiveMeasure {_q(measure)}")
            moved = True
        if moved:
            out[rel] = text
    return out


def perspective_edits_move(mdef: str, src: str, dst: str, measure: str) -> list[str]:
    """Move a measure's perspective membership from perspectiveTable src to dst (created if missing)."""
    planned = perspective_move_texts(mdef, src, dst, measure)
    _commit_texts(mdef, planned)
    return list(planned)


def culture_add(ws, project, code: str) -> dict:
    if not isinstance(code, str) or not CODE_RE.fullmatch(code):
        raise PbzError("BAD_REQUEST", "culture code like de-DE or fr-FR")
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, model = _model(project)
    rel = f"cultures/{code}.tmdl"
    if os.path.exists(os.path.join(mdef, *rel.split("/"))):
        raise PbzError("NAME_TAKEN", code)
    mname = model.model_node.name if model.model_node is not None else "Model"
    _commit([_write_op(mdef, rel, f"cultureInfo {code}\n\n\ttranslations\n\n\t\tmodel {_q(mname)}\n"),
             _ref_line(mdef, "cultureInfo", code, True)], mdef)
    return {"verb": "culture", "action": "added", "culture": code, "files": [_rel(project, rel), _rel(project, "model.tmdl")],
            "next": f"pbz translate {code} <object> --caption ..., pbz culture missing {code}"}


def culture_remove(ws, project, code: str) -> dict:
    code = _require_code(code)
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, _model_ = _model(project)
    rel = f"cultures/{code}.tmdl"
    path = os.path.join(mdef, *rel.split("/"))
    if not os.path.exists(path):
        raise PbzError("NOT_FOUND", f"culture {code}")
    ref = _ref_line(mdef, "cultureInfo", code, False)
    files = [_rel(project, rel)]
    ops = [("delete", path)]
    if ref:
        ops.append(ref)
        files.append(_rel(project, "model.tmdl"))
    _commit(ops, mdef)
    return {"verb": "culture", "action": "removed", "culture": code, "files": files, "next": "pbz diff, pbz push"}


def _culture(mdef: str, code: str):
    code = _require_code(code)
    rel = f"cultures/{code}.tmdl"
    path = os.path.join(mdef, *rel.split("/"))
    if not os.path.exists(path):
        raise PbzError("NOT_FOUND", f"culture {code} (pbz culture add {code})")
    return rel, path


def translate(ws, project, code: str, target: str, caption: str | None = None, description: str | None = None,
              folder: str | None = None) -> dict:
    code = _require_code(code)
    if caption is None and description is None and folder is None:
        raise PbzError("BAD_REQUEST", "give --caption, --description or --folder")
    for s in (caption, description, folder):
        if s is not None and (TOKEN_RE.search(s) or "\n" in s or "\r" in s):
            raise PbzError("BAD_REQUEST", "translations are single-line plain text")
    mdef, model = _model(project)
    rel, path = _culture(mdef, code)
    kind, table, name = _target(model, target)
    mname = model.model_node.name if model.model_node is not None else "Model"
    text = read_definition_text(path)[0]

    def parse():
        return tmdl.parse(rel, text)

    doc = parse()
    root = next((n for n in doc.nodes if n.kind == "cultureInfo"), None)
    if root is None:
        raise PbzError("BAD_REQUEST", f"culture {code} has no cultureInfo declaration")
    tr = _child(root, "translations", "")
    if tr is None:
        text = _append_child(text, doc, root, f"\ttranslations")
        doc = parse()
        root = next(n for n in doc.nodes if n.kind == "cultureInfo")
        tr = _child(root, "translations", "")
    mnode = _child(tr, "model", mname)
    if mnode is None:
        text = _append_child(text, doc, tr, f"\t\tmodel {_q(mname)}")
        doc = parse()
        tr = _child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", "")
        mnode = _child(tr, "model", mname)
    tname = name if kind == "table" else table
    tnode = _child(mnode, "table", tname)
    if tnode is None:
        text = _append_child(text, doc, mnode, f"\t\t\ttable {_q(tname)}")
        doc = parse()
        mnode = _child(_child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", ""), "model", mname)
        tnode = _child(mnode, "table", tname)
    obj = tnode
    if kind != "table":
        obj = _child(tnode, kind, name)
        if obj is None:
            text = _append_child(text, doc, tnode, f"\t\t\t\t{kind} {_q(name)}")
            doc = parse()
            mnode = _child(_child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", ""), "model", mname)
            obj = _child(_child(mnode, "table", tname), kind, name)
    edits = []
    for prop, val in (("caption", caption), ("description", description), ("displayFolder", folder)):
        if val is not None:
            edits += tmdl.prop_edit(doc, obj, prop, val)
    text = apply_edits(text, sorted(edits)) if edits else text
    _write(mdef, rel, text)
    label = name if kind == "table" else (f"{table}[{name}]" if kind == "column" else f"{table}.{name}" if kind == "hierarchy" else f"[{name}]")
    return {"verb": "translate", "culture": code, "object": label, "kind": kind,
            "set": [p for p, v in (("caption", caption), ("description", description), ("displayFolder", folder)) if v is not None],
            "files": [_rel(project, rel)], "next": "pbz diff, pbz validate, pbz push"}


_TRANSLATION_PROPS = ("caption", "description", "displayFolder")


def _local_json(path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise PbzError("BAD_REQUEST", "a local translations file is required")
    if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", path.strip()):
        raise PbzError("REFUSED", "translations are a local file")
    if os.path.lexists(path) and not os.path.isfile(path):
        raise PbzError("REFUSED", "translations file must be a regular file")
    return path


def _translation_rows(mdef: str) -> list[dict]:
    rows = []
    for rel, doc in culture_docs(mdef).items():
        code = rel.split("/")[-1][:-5]
        for node in doc.nodes:
            if node.kind == "linguisticMetadata":
                continue
            if node.kind == "table" and node.parent is not None and node.parent.kind == "model":
                kind, table, obj = "table", node.name, node.name
            elif node.kind in ("column", "measure", "hierarchy") and node.parent is not None and node.parent.kind == "table":
                kind, table, obj = node.kind, node.parent.name, node.name
            else:
                continue
            for prop in _TRANSLATION_PROPS:
                if prop not in node.props:
                    continue
                value = node.props[prop].strip()
                if value:
                    rows.append({"culture": code, "objectType": kind, "table": table, "object": obj,
                                 "property": prop, "value": value})
    rows.sort(key=lambda r: (r["culture"].lower(), r["objectType"], r["table"].lower(), r["object"].lower(), r["property"]))
    return rows


def _anchored(path: str, root: str) -> str:
    """Absolute local path inside `root`. A link, a junction, or a hard link is refused before any byte moves."""
    if not isinstance(root, str) or not root:
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    path = os.path.abspath(_local_json(path))
    preflight_regular(path, root=root)
    return path


def translation_export(ws, project, path: str) -> dict:
    """Flat JSON of culture captions. Counts only come back; the file holds the strings."""
    path = _anchored(path, ws.root)
    mdef, _model_ = _model(project)
    rows = _translation_rows(mdef)
    write_text(path, json.dumps({"version": 1, "translations": rows}, indent=1, ensure_ascii=False) + "\n", root=ws.root)
    return {"verb": "translate", "action": "export", "cultures": len({r["culture"] for r in rows}),
            "translations": len(rows)}


def _resolve_translation(model, kind: str, table: str, obj: str):
    if kind == "table":
        hit = model.table(obj or table)
        if hit is None:
            raise PbzError("NOT_FOUND", "table")
        return "table", "", hit.name
    host = model.table(table)
    if host is None:
        raise PbzError("NOT_FOUND", "table")
    if kind == "column":
        col = model.column(host.name, obj)
        if col is None:
            raise PbzError("NOT_FOUND", "column")
        return "column", host.name, col.name
    if kind == "measure":
        measure = next((item for item_name, item in host.measures.items() if item_name.lower() == obj.lower()), None)
        if measure is None:
            raise PbzError("NOT_FOUND", "measure")
        return "measure", host.name, measure.name
    if kind == "hierarchy":
        hier = next((item for item in host.hierarchies if item.lower() == obj.lower()), None)
        if hier is None:
            raise PbzError("NOT_FOUND", "hierarchy")
        return "hierarchy", host.name, hier
    raise PbzError("BAD_REQUEST", "objectType is table, column, measure or hierarchy")


def _translation_object(text, doc, rel, mname, code, kind, table, name):
    """Find the translation object, appending and reparsing missing ancestors."""

    def parse():
        return tmdl.parse(rel, text)

    root = next((n for n in doc.nodes if n.kind == "cultureInfo"), None)
    if root is None:
        raise PbzError("BAD_REQUEST", f"culture {code} has no cultureInfo declaration")
    tr = _child(root, "translations", "")
    if tr is None:
        text = _append_child(text, doc, root, "\ttranslations")
        doc = parse()
        root = next(n for n in doc.nodes if n.kind == "cultureInfo")
        tr = _child(root, "translations", "")
    mnode = _child(tr, "model", mname)
    if mnode is None:
        text = _append_child(text, doc, tr, f"\t\tmodel {_q(mname)}")
        doc = parse()
        tr = _child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", "")
        mnode = _child(tr, "model", mname)
    tname = name if kind == "table" else table
    tnode = _child(mnode, "table", tname)
    if tnode is None:
        text = _append_child(text, doc, mnode, f"\t\t\ttable {_q(tname)}")
        doc = parse()
        mnode = _child(_child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", ""), "model", mname)
        tnode = _child(mnode, "table", tname)
    obj = tnode
    if kind != "table":
        obj = _child(tnode, kind, name)
        if obj is None:
            text = _append_child(text, doc, tnode, f"\t\t\t\t{kind} {_q(name)}")
            doc = parse()
            mnode = _child(_child(next(n for n in doc.nodes if n.kind == "cultureInfo"), "translations", ""), "model", mname)
            obj = _child(_child(mnode, "table", tname), kind, name)
    return text, doc, obj


def _add_ref_text(text: str, kind: str, name: str) -> str:
    eol = _eol(text)
    pat = re.compile(rf"(?m)^ref {kind} ('(?:[^']|'')*'|\S+)[ \t]*(?:\r?\n|$)")
    if any(tmdl.unquote(m.group(1)).lower() == name.lower() for m in pat.finditer(text)):
        return text
    refs = list(re.finditer(r"(?m)^ref \w+ [^\r\n]*", text))
    line = f"ref {kind} {_q(name)}"
    if refs:
        return text[:refs[-1].end()] + eol + line + text[refs[-1].end():]
    return text.rstrip("\r\n") + eol + eol + line + eol


def translation_import(ws, project, path: str) -> dict:
    """Write cultures/{code}.tmdl from flat JSON. Token-like values are refused. Counts only."""
    path = _anchored(path, ws.root)
    if not os.path.lexists(path):
        raise PbzError("BAD_REQUEST", "translations file could not be read")
    try:
        data = json.loads(read_checked(path, root=ws.root).decode("utf-8-sig"))
    except PbzError:
        raise
    except (OSError, UnicodeError, ValueError) as err:
        raise PbzError("BAD_REQUEST", "translations file could not be read") from err
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("translations"), list):
        raise PbzError("BAD_REQUEST", "translations file needs version 1 and a translations array")
    mdef, model = _model(project)
    planned = []
    for row in data["translations"]:
        if not isinstance(row, dict):
            raise PbzError("BAD_REQUEST", "each translation is an object")
        code, kind, table, obj = row.get("culture"), row.get("objectType"), row.get("table"), row.get("object")
        prop, value = row.get("property"), row.get("value")
        if not isinstance(code, str) or not CODE_RE.fullmatch(code):
            raise PbzError("BAD_REQUEST", "culture code like de-DE or fr-FR")
        if kind not in ("table", "column", "measure", "hierarchy"):
            raise PbzError("BAD_REQUEST", "objectType is table, column, measure or hierarchy")
        if prop not in _TRANSLATION_PROPS:
            raise PbzError("BAD_REQUEST", "property is caption, description or displayFolder")
        if not isinstance(table, str) or not isinstance(obj, str) or not isinstance(value, str):
            raise PbzError("BAD_REQUEST", "translation fields must be strings")
        if TOKEN_RE.search(value) or "\n" in value or "\r" in value:
            raise PbzError("BAD_REQUEST", "translations are single-line plain text")
        planned.append((code, *_resolve_translation(model, kind, table, obj), prop, value))
    texts: dict[str, str] = {}
    cultures = {code for code, *_rest in planned}
    mname = model.model_node.name if model.model_node is not None else "Model"
    for code in sorted(cultures):
        rel = f"cultures/{code}.tmdl"
        full = os.path.join(mdef, *rel.split("/"))
        if os.path.exists(full):
            texts[rel] = read_definition_text(full)[0]
        else:
            texts[rel] = f"cultureInfo {code}\n\n\ttranslations\n\n\t\tmodel {_q(mname)}\n"
    docs = {}
    pending = {}
    for code, kind, table, name, prop, value in planned:
        rel = f"cultures/{code}.tmdl"
        if rel not in docs:
            docs[rel] = tmdl.parse(rel, texts[rel])
            pending[rel] = {}
        text, doc, obj = _translation_object(texts[rel], docs[rel], rel, mname, code, kind, table, name)
        texts[rel], docs[rel] = text, doc
        # Validate now so this row's refusal precedes any later ancestor error.
        tmdl.prop_edit(doc, obj, prop, value)
        identity = []
        while obj is not None:
            identity.append((obj.kind, obj.name))
            obj = obj.parent
        pending[rel].setdefault((tuple(reversed(identity)), prop), []).append(value)
    for rel, rows in pending.items():
        doc = docs[rel]
        edits = []
        eof_insert = False
        # New properties at the same offset appear in reverse first-seen order.
        for (identity, prop), values in reversed(rows.items()):
            root, *children = identity
            obj = next(n for n in doc.nodes if (n.kind, n.name) == root and n.parent is None)
            for kind, name in children:
                obj = _child(obj, kind, name)
            if len(values) == 1:
                prop_edits = tmdl.prop_edit(doc, obj, prop, values[0])
            else:
                # Surrounding spaces prevent a match against a stripped value.
                sentinel = " translation value "
                prop_edits = tmdl.prop_edit(doc, obj, prop, sentinel)
                start, end, replacement = prop_edits[0]
                # A valued property replaces only its value. A bare line has no value yet.
                current = doc.text[start:end] if replacement == sentinel else None
                for value in values:
                    if current is None or current.strip() != value:
                        current = value
                if replacement.endswith("\n"):
                    prop_edits = tmdl.prop_edit(doc, obj, prop, current)
                else:
                    prop_edits = [(start, end, replacement.replace(sentinel, current))]
            for start, end, replacement in prop_edits:
                if start == end == len(doc.text) and replacement.startswith(("\n", "\r\n")):
                    # A declaration without its own line ending needs only one separator.
                    if eof_insert:
                        replacement = replacement[2 if replacement.startswith("\r\n") else 1:]
                    eof_insert = True
                edits.append((start, end, replacement))
        if edits:
            texts[rel] = apply_edits(texts[rel], edits)
    model_path = os.path.join(mdef, "model.tmdl")
    model_text, model_bom = read_definition_text(model_path)
    new_model = model_text
    for code in sorted(cultures):
        new_model = _add_ref_text(new_model, "cultureInfo", code)
    ops = [_write_op(mdef, rel, text) for rel, text in texts.items()]
    if new_model != model_text:
        ops.append(("write", model_path, new_model, model_bom))
    _commit(ops, mdef)
    return {"verb": "translate", "action": "import", "cultures": len(cultures),
            "translations": len(planned), "files": len(ops)}


def _translated(doc) -> set[tuple]:
    out = set()
    for n in doc.nodes:
        if "caption" not in n.props:
            continue
        if n.kind == "table" and n.parent is not None and n.parent.kind == "model":
            out.add(("table", "", n.name.lower()))
        elif n.kind in ("column", "measure", "hierarchy") and n.parent is not None and n.parent.kind == "table":
            out.add((n.kind, n.parent.name.lower(), n.name.lower()))
    return out


def culture_list(ws, project, code: str | None = None) -> dict:
    mdef, model = _model(project)
    out = []
    for rel, doc in culture_docs(mdef).items():
        c = rel.split("/")[-1][:-5]
        if code and c.lower() != code.lower():
            continue
        out.append({"culture": c, "captions": len(_translated(doc)),
                    "linguistic_schema": any(n.kind == "linguisticMetadata" for n in doc.nodes)})
    if code and not out:
        raise PbzError("NOT_FOUND", f"culture {code}")
    return {"verb": "culture", "action": "list", "cultures": out}


def culture_missing(ws, project, code: str) -> dict:
    code = _require_code(code)
    mdef, model = _model(project)
    rel, path = _culture(mdef, code)
    done = _translated(tmdl.parse(rel, read_definition_text(path)[0]))
    missing = []
    for t in model.tables.values():
        if t.private or t.hidden:
            continue
        if ("table", "", t.name.lower()) not in done:
            missing.append(t.name)
        missing += [f"{t.name}[{c.name}]" for c in t.columns.values()
                    if not c.hidden and ("column", t.name.lower(), c.name.lower()) not in done]
        missing += [f"[{m.name}]" for m in t.measures.values()
                    if not (m.node and m.node.flag("isHidden")) and ("measure", t.name.lower(), m.name.lower()) not in done]
        missing += [f"{t.name}.{h}" for h in t.hierarchies if ("hierarchy", t.name.lower(), h.lower()) not in done]
    return {"verb": "culture", "action": "missing", "culture": code, "count": len(missing), "objects": missing[:300]}


# ---------------------------------------------------------------- perspectives


def _perspective(mdef: str, name: str):
    for rel, doc in ((r, d) for r, d in tmdl.load_model(mdef, root=definition_root(mdef)).docs.items() if r.startswith("perspectives/")):
        node = next((n for n in doc.nodes if n.kind == "perspective" and n.name.lower() == name.lower()), None)
        if node is not None:
            return rel, doc, node
    raise PbzError("NOT_FOUND", f"perspective {name}")


def perspective_add(ws, project, name: str) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, model = _model(project)
    if TOKEN_RE.search(name) or not name.strip():
        raise PbzError("BAD_REQUEST", "a perspective needs a plain name")
    if any(p.lower() == name.lower() for p in model.perspectives):
        raise PbzError("NAME_TAKEN", name)
    rel = _destination(mdef, "perspectives", name)
    _commit([_write_op(mdef, rel, f"perspective {_q(name)}\n"), _ref_line(mdef, "perspective", name, True)], mdef)
    return {"verb": "perspective", "action": "added", "perspective": name,
            "files": [_rel(project, rel), _rel(project, "model.tmdl")],
            "next": f"pbz perspective include \"{name}\" <objects...>"}


def perspective_remove(ws, project, name: str) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, _m = _model(project)
    rel, _doc, node = _perspective(mdef, name)
    ref = _ref_line(mdef, "perspective", node.name, False)
    files = [_rel(project, rel)]
    ops = [("delete", os.path.join(mdef, *rel.split("/")))]
    if ref:
        ops.append(ref)
        files.append(_rel(project, "model.tmdl"))
    _commit(ops, mdef)
    return {"verb": "perspective", "action": "removed", "perspective": node.name, "files": files,
            "next": "pbz diff, pbz push"}


PKIND = {"column": "perspectiveColumn", "measure": "perspectiveMeasure", "hierarchy": "perspectiveHierarchy"}


def perspective_edit(ws, project, name: str, targets: list[str], include: bool) -> dict:
    mdef, model = _model(project)
    if not targets:
        raise PbzError("BAD_REQUEST", "list the objects: Table, 'T'[Column], [Measure] or T.Hierarchy")
    rel, doc, pnode = _perspective(mdef, name)
    text = doc.text
    changed = []
    for ref in targets:
        if re.match(r"^[^\[\]]+\.[^\[\]]+$", ref) and not model.table(ref):
            t, h = ref.split(".", 1)
            kind, table, obj = ("hierarchy", model.table(t).name, h) if model.table(t) and h in model.table(t).hierarchies \
                else _target(model, ref)
        else:
            kind, table, obj = _target(model, ref)
        doc = tmdl.parse(rel, text)
        pnode = next(n for n in doc.nodes if n.kind == "perspective" and n.name.lower() == name.lower())
        tname = obj if kind == "table" else table
        pt = _child(pnode, "perspectiveTable", tname)
        if include:
            if pt is None:
                text = _append_child(text, doc, pnode, f"\tperspectiveTable {_q(tname)}")
                doc = tmdl.parse(rel, text)
                pnode = next(n for n in doc.nodes if n.kind == "perspective" and n.name.lower() == name.lower())
                pt = _child(pnode, "perspectiveTable", tname)
            members = []
            t = model.table(tname)
            if kind == "table":
                members = [("column", c) for c in t.columns if not t.columns[c].hidden] + \
                          [("measure", m) for m in t.measures] + [("hierarchy", h) for h in t.hierarchies]
            else:
                members = [(kind, obj)]
            for k, n in members:
                doc = tmdl.parse(rel, text)
                pnode = next(x for x in doc.nodes if x.kind == "perspective" and x.name.lower() == name.lower())
                pt = _child(pnode, "perspectiveTable", tname)
                if _child(pt, PKIND[k], n) is None:
                    text = _append_child(text, doc, pt, f"\t\t{PKIND[k]} {_q(n)}")
                    changed.append(f"+ {k} {tname}.{n}")
        else:
            if pt is None:
                continue
            if kind == "table":
                text = apply_edits(text, [tmdl.block_span(doc, pt) + ("",)])
                changed.append(f"- table {tname}")
            else:
                ch = _child(pt, PKIND[kind], obj)
                if ch is not None:
                    text = apply_edits(text, [tmdl.block_span(doc, ch) + ("",)])
                    changed.append(f"- {kind} {tname}.{obj}")
    if text != read_definition_text(os.path.join(mdef, *rel.split("/")))[0]:
        _write(mdef, rel, text)
    return {"verb": "perspective", "action": "include" if include else "exclude", "perspective": name,
            "changes": changed, "files": [_rel(project, rel)] if changed else [], "next": "pbz diff, pbz push"}


# ---------------------------------------------------------------- roles


def _role(mdef: str, model, name: str):
    node = next((n for k, n in model.role_nodes.items() if k.lower() == name.lower()), None)
    if node is None:
        raise PbzError("NOT_FOUND", f"role {name}")
    return node.file, model.docs[node.file], node


def role_add(ws, project, name: str, permission: str = "read") -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, model = _model(project)
    if permission not in ("read", "readRefresh", "refresh", "administrator", "none"):
        raise PbzError("BAD_REQUEST", "permission: read, readRefresh, refresh, administrator or none")
    if TOKEN_RE.search(name) or not name.strip():
        raise PbzError("BAD_REQUEST", "a role needs a plain name")
    if any(r.lower() == name.lower() for r in model.role_nodes):
        raise PbzError("NAME_TAKEN", name)
    rel = _destination(mdef, "roles", name)
    _commit([_write_op(mdef, rel, f"role {_q(name)}\n\tmodelPermission: {permission}\n"),
             _ref_line(mdef, "role", name, True)], mdef)
    return {"verb": "role", "action": "added", "role": name,
            "files": [_rel(project, rel), _rel(project, "model.tmdl")],
            "next": f"pbz role filter \"{name}\" <table> \"<DAX>\", then pbz push; members are usually assigned in the service"}


def role_remove(ws, project, name: str) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    _require_model_tmdl(mdef)
    mdef, model = _model(project)
    rel, _doc, node = _role(mdef, model, name)
    ref = _ref_line(mdef, "role", node.name, False)
    files = [_rel(project, rel)]
    ops = [("delete", os.path.join(mdef, *rel.split("/")))]
    if ref:
        ops.append(ref)
        files.append(_rel(project, "model.tmdl"))
    _commit(ops, mdef)
    return {"verb": "role", "action": "removed", "role": node.name, "files": files, "next": "pbz diff, pbz push"}


def role_filter(ws, project, name: str, table: str, dax: str | None) -> dict:
    from bisect import bisect_left, bisect_right

    mdef, model = _model(project)
    rel, doc, node = _role(mdef, model, name)
    if doc.unclosed_fence:
        raise PbzError("REFUSED", "unclosed TMDL expression fence")
    if node.parent is not None or sum(
        n.kind == "role" and n.name.lower() == name.lower()
        for other_doc in model.docs.values() for n in other_doc.nodes
    ) != 1:
        raise PbzError("REFUSED", "duplicate or nested role declaration")

    t = model.table(table)
    if t is None:
        raise PbzError("NOT_FOUND", f"table {table}")
    text = doc.text
    eol = _eol(text)
    no_filter = f"no filter on {t.name} in role {node.name}"
    if dax is not None:
        d = deps.dax(dax, t.name, deps.Resolver(model), row_home=True)
        if d.unresolved:
            raise PbzError("UNKNOWN_REF", ", ".join(sorted({f"{u.table}[{u.name}]" if u.table else f"[{u.name}]" for u in d.unresolved})))
        body = dax.strip()
        if body.startswith("```") or ("\n" not in body and len(body.splitlines()) > 1):
            raise PbzError("REFUSED", "unsupported row filter body")
        if "\n" in body:
            value = eol + eol.join("\t\t\t" + ln.strip() for ln in body.splitlines() if ln.strip())
        else:
            value = " " + body
        line = f"\ttablePermission {_q(t.name)} ={value}"

    targets = [c for c in node.children if c.kind == "tablePermission" and c.name.lower() == t.name.lower()]
    if len(targets) > 1:
        raise PbzError("REFUSED", "duplicate tablePermission declarations")

    offsets = doc.line_offsets + [len(text)]
    bare_flag = re.compile(r"\t*[A-Za-z]+")

    def intersects(start, end, span):
        left, right = span
        if left == right:
            return start <= left < end
        return start < right and left < end

    def property_syntax(content):
        return tmdl.PROP_RE.match(content) or tmdl.PROP_EXPR_RE.match(content) or bare_flag.fullmatch(content)

    def line_at(offset):
        return bisect_right(doc.line_offsets, offset) - 1

    def fenced(rest):
        return rest is not None and rest.strip().startswith("```")

    def region_fenced(region):
        start_line = line_at(region.start)
        if start_line <= 0 or region.start != doc.line_offsets[start_line]:
            return False
        creating_line = doc.lines[start_line - 1][1]
        match = tmdl.DECL_RE.match(creating_line) or tmdl.PROP_EXPR_RE.match(creating_line)
        return match is not None and fenced(match.group("rest"))

    if not targets:
        if dax is None:
            raise PbzError("NOT_FOUND", no_filter)
        for r in doc.regions:
            if r.kind not in ("dax", "m") or r.start >= r.end or region_fenced(r):
                continue
            first_line = max(r.node.line + 1, line_at(r.start))
            for _, content in doc.lines[first_line:line_at(r.end - 1) + 1]:
                match = tmdl.DECL_RE.match(content)
                if match and match.group("kw") == "tablePermission":
                    declared_name = match.group("name")
                    if declared_name and tmdl.unquote(declared_name).lower() == t.name.lower():
                        raise PbzError("REFUSED", f"tablePermission for {t.name} inside an unfenced expression")
        # G9: the appended permission must stay under this role and inherit no note.
        if node.indent != 0 or any(n.parent is None and n.line > node.line for n in doc.nodes):
            raise PbzError("REFUSED", "role is not the final top-level declaration")
        for i, (offset, content) in enumerate(doc.lines):
            if content.strip().startswith("///") and not any(
                intersects(offset, offsets[i + 1], (r.start, r.end)) for r in doc.regions
            ):
                raise PbzError("REFUSED", "unowned TMDL description before append")
            if i > node.line and not content.startswith("\t") and property_syntax(content):
                raise PbzError("REFUSED", "top-level property after role declaration")
        text = text.rstrip("\r\n") + eol + eol + line + eol
    else:
        def is_description(region):
            return region.kind == "text" and region.prop == "description"

        def region_end(region):
            if is_description(region) or region.kind == "member" or not region_fenced(region):
                return region.end
            # take_expr records the closing fence's start as the region end.
            offset, content = doc.lines[line_at(region.end)]
            return offset + len(content)

        tp = targets[0]
        decl_offset, declaration = doc.lines[tp.line]
        match = tmdl.DECL_RE.match(declaration)
        rest = match.group("rest")
        is_fenced = fenced(rest)
        owned_regions = doc.regions_for(tp)
        expressions = [r for r in owned_regions if not is_description(r)]

        # G1-G4: identify the declaration filter and reject ambiguous structure.
        if any(r.prop != "expression" for r in expressions) or len(expressions) > 1:
            raise PbzError("REFUSED", "unexpected tablePermission expression regions")
        expression = expressions[0] if expressions else None
        cut_lines = [tp.line]
        if expression is not None:
            if rest is None or not text[expression.start:expression.end].strip():
                raise PbzError("REFUSED", "missing or empty declaration filter")
            inline = bool(rest.strip()) and not is_fenced
            expected_start = decl_offset + match.start("rest") if inline else offsets[tp.line + 1]
            if expression.start != expected_start:
                raise PbzError("REFUSED", "unexpected declaration filter offset")
            expression_end = region_end(expression)
            end_line = line_at(expression.end if is_fenced else expression.end - 1)
            cut_lines.append(end_line)
            if not is_fenced:
                continuation = [content for _, content in doc.lines[tp.line + 1:end_line + 1]
                                if content.strip()]
                if not inline and (not continuation or tmdl._indent(continuation[0]) <= tp.indent + 1):
                    raise PbzError("REFUSED", "unexpected declaration filter continuation")
                for content in continuation:
                    decl = tmdl.DECL_RE.match(content)
                    if property_syntax(content) or (decl and (
                        decl.group("kw") in tmdl.DECL_KINDS
                        or (decl.group("name") and decl.group("rest") is not None)
                    )):
                        raise PbzError("REFUSED", "structural line inside unfenced row filter")

        for child in tp.children:
            if child.kind not in ("columnPermission", "annotation") or (
                expression is not None
                and intersects(expression.start, expression_end, tmdl.block_span(doc, child))
            ):
                raise PbzError("REFUSED", "unexpected child of tablePermission")
        if rest is not None and expression is None:
            raise PbzError("REFUSED", "assignment without a declaration filter region")

        # G8: account for physical lines in each block, including descendant blocks.
        descriptions = [r for r in doc.regions if is_description(r)]
        block = tmdl.block_span(doc, tp)

        def block_lines(span):
            return range(bisect_left(offsets, span[0]), bisect_left(offsets, span[1]))

        def accounted_lines(owner, span):
            regions = [(r.start, region_end(r)) for r in doc.regions_for(owner)]
            children = [(child, tmdl.block_span(doc, child)) for child in owner.children]
            accounted = {owner.line}
            properties = {}
            for i in block_lines(span):
                offset, content = doc.lines[i]
                if not content.strip() or i == owner.line:
                    continue
                end = offsets[i + 1]
                if any(intersects(offset, end, region) for region in regions):
                    accounted.add(i)
                elif (content.strip().startswith("///")
                      and any(intersects(offset, end, (r.start, r.end)) for r in descriptions)):
                    accounted.add(i)
                elif (tmdl._indent(content) == owner.indent + 1
                      and not any(intersects(offset, end, child_span) for _, child_span in children)):
                    prop = tmdl.PROP_RE.match(content)
                    if prop or bare_flag.fullmatch(content):
                        key = prop.group("prop") if prop else content.strip()
                        if key in owner.props:
                            properties.setdefault(key, []).append(i)
            accounted.update(lines[0] for lines in properties.values() if len(lines) == 1)
            for child, child_span in children:
                accounted.update(accounted_lines(child, child_span))
            return accounted

        accounted = accounted_lines(tp, block)
        if any(doc.lines[i][1].strip() and i not in accounted for i in block_lines(block)):
            raise PbzError("REFUSED", "unaccounted text in tablePermission block")

        has_content = bool(tp.props or tp.children or any(is_description(r) for r in owned_regions))
        # G10 applies to partial edits, before the removal no-filter check.
        if has_content and any(re.search(r"[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]", doc.lines[i][1])
                               for i in cut_lines):
            raise PbzError("REFUSED", "unsupported line separator at filter boundary")
        if dax is None and rest is None:
            raise PbzError("NOT_FOUND", no_filter)
        # G6 applies whenever the permission declaration will remain.
        if (dax is not None or has_content) and tp.indent != 1:
            raise PbzError("REFUSED", "unexpected tablePermission indentation")

        if not has_content:
            # G7: a whole-block edit must not erase a different node's description.
            if any(r.node is not tp and intersects(*block, (r.start, r.end)) for r in descriptions):
                raise PbzError("REFUSED", "foreign description inside tablePermission block")
            start, end = block
            replacement = "" if dax is None else line + eol + eol
        elif dax is None:
            start = decl_offset + match.end("name")
            end = expression_end
            replacement = ""
        else:
            end = expression_end if expression is not None else decl_offset + len(declaration)
            # G5: the new unfenced expression must not absorb the next line.
            suffix = next((content for _, content in doc.lines[cut_lines[-1] + 1:] if content.strip()), "")
            if tmdl._indent(suffix) > tp.indent + 1:
                raise PbzError("REFUSED", "row filter would absorb following text")
            if expression is None:
                start = end
                replacement = " =" + value
            else:
                start = decl_offset + declaration.index("=", match.end("name"))
                replacement = "=" + value
        text = apply_edits(text, [(start, end, replacement)])

    _write(mdef, rel, text)
    if dax is None:
        return {"verb": "role", "action": "unfiltered", "role": node.name, "table": t.name, "next": "pbz diff, pbz push"}
    return {"verb": "role", "action": "filtered", "role": node.name, "table": t.name,
            "references": sorted({f"{r.table}[{r.name}]" if r.kind == "column" else f"[{r.name}]" for r in d.refs
                                  if r.kind in ("column", "measure")}),
            "next": "pbz diff, pbz push; test with View as role in Desktop (the user)"}


def _member_token(ws, member: str) -> str:
    """A token already in hand, or the same `pii` token `tokenize_tmdl` writes for a role member."""
    if TOKEN_RE.fullmatch(member or ""):
        return member
    with tokens.WorkspaceLock(ws.private):
        tm = TokenMap(ws.private)
        token = tm.raw("pii", member, "tmdl")
        tm.save()
    if not TOKEN_RE.fullmatch(token):
        raise PbzError("REFUSED", "member must be a token")
    return token


_PII_TOKEN_RE = re.compile(r"^«pii#([0-9]+)»$")


def _role_member_error(code: str, detail: str) -> PbzError:
    """A sanitized error with no chained cause or context attached."""
    error = PbzError(code, detail)
    error.__cause__ = None
    error.__context__ = None
    error.__suppress_context__ = True
    return error


def _direct_members(node) -> list:
    return [child for child in node.children if child.kind == "member"]


def _member_counter(node) -> Counter:
    return Counter(child.name for child in _direct_members(node))


def _all_roles(model) -> list:
    return [(rel, node) for rel, doc in model.docs.items()
            for node in doc.nodes if node.kind == "role"]


def _structural_role_check(doc, node) -> None:
    """Refuse text that would make member insertion ownership ambiguous.

    The scan runs from the role declaration to the next top-level
    declaration, because a zero-tab property or a stray description can
    sit outside the parser block span while still belonging to the role
    in any reading that matters. Fenced and unfenced expression regions
    and sibling descriptions owned by the next declaration are preserved.
    """
    span = tmdl.block_span(doc, node)
    descendant_ids = {id(node)}
    stack = list(node.children)
    while stack:
        child = stack.pop()
        descendant_ids.add(id(child))
        stack.extend(child.children)
    following = [other.line for other in doc.nodes
                 if other.indent == 0 and other.line > node.line]
    end_line = min(following) if following else len(doc.lines)
    for index in range(node.line + 1, end_line):
        offset, content = doc.lines[index]
        stripped = content.strip()
        if not stripped:
            continue
        if any(region.prop != "description" and region.start <= offset < region.end
               for region in doc.regions):
            continue
        if stripped.startswith("///"):
            owners = [region.node for region in doc.regions
                      if region.prop == "description"
                      and offset <= region.start < offset + len(content)]
            if not owners:
                raise PbzError("REFUSED", "unowned TMDL description in role block")
            if any(id(owner) in descendant_ids for owner in owners) \
                    and not span[0] <= offset < span[1]:
                raise PbzError("REFUSED", "ambiguous TMDL description in role block")
            continue
        if not content.startswith("\t") and (
                re.match(r"[A-Za-z]+\s*[:=]", stripped)
                or re.fullmatch(r"[A-Za-z]+", stripped)):
            raise PbzError("REFUSED", "zero-tab property or flag in role block")


def _select_role(model, name: str):
    roles = _all_roles(model)
    hits = [(index, rel, node) for index, (rel, node) in enumerate(roles)
            if node.name.lower() == name.lower()]
    if not hits:
        raise PbzError("NOT_FOUND", "role not found")
    if len(hits) != 1:
        raise PbzError("REFUSED", "duplicate role declaration")
    index, rel, node = hits[0]
    doc = model.docs[rel]
    if doc.unclosed_fence:
        raise PbzError("REFUSED", "unclosed TMDL expression fence")
    if node.parent is not None or node.indent != 0:
        raise PbzError("REFUSED", "nested or indented role declaration")
    _structural_role_check(doc, node)
    return index, rel, doc, node, roles


def _verify_role_candidate(model, rel, doc, node, target_index, original_roles,
                           candidate, action, token, span_check) -> None:
    """Reparse-verify a candidate before any persistence.

    Text outside the insertion or removal span must be byte-identical,
    exactly one target role must remain, the target member multiset must
    move by exactly the one token, and every other role member multiset
    must be unchanged.
    """
    refused = PbzError("REFUSED", "role member edit could not be verified")
    if candidate == doc.text:
        raise refused
    if action == "add":
        insert_at, inserted = span_check
        if candidate[:insert_at] != doc.text[:insert_at] \
                or candidate[insert_at:insert_at + len(inserted)] != inserted \
                or candidate[insert_at + len(inserted):] != doc.text[insert_at:]:
            raise refused
    else:
        start, end = span_check
        if candidate != doc.text[:start] + doc.text[end:]:
            raise refused
    texts = {other_rel: other_doc.text for other_rel, other_doc in model.docs.items()}
    texts[rel] = candidate
    candidate_model = None
    error = None
    try:
        candidate_model = tmdl.load_model("", texts=texts)
    except Exception:
        error = refused
    if error is not None:
        raise error
    candidate_doc = candidate_model.docs.get(rel)
    if candidate_doc is None or candidate_doc.unclosed_fence:
        raise refused
    candidate_roles = _all_roles(candidate_model)
    if len(candidate_roles) != len(original_roles) or \
            [(other_rel, other.name.lower()) for other_rel, other in candidate_roles] != \
            [(other_rel, other.name.lower()) for other_rel, other in original_roles]:
        raise refused
    if sum(other.name.lower() == node.name.lower()
           for _other_rel, other in candidate_roles) != 1:
        raise refused
    for index, ((_rel, original), (_crel, changed)) in enumerate(
            zip(original_roles, candidate_roles)):
        if index != target_index and _member_counter(changed) != _member_counter(original):
            raise refused
    original_counter = _member_counter(original_roles[target_index][1])
    candidate_target = candidate_roles[target_index][1]
    candidate_counter = _member_counter(candidate_target)
    if action == "add":
        expected = original_counter + Counter({token: 1})
    else:
        expected = original_counter - Counter({token: 1})
    if candidate_counter != expected:
        raise refused
    original_total = sum(sum(_member_counter(other).values())
                         for _rel, other in original_roles)
    candidate_total = sum(sum(_member_counter(other).values())
                          for _rel, other in candidate_roles)
    if candidate_total != original_total + (1 if action == "add" else -1):
        raise refused
    if action == "add":
        hits = [child for child in _direct_members(candidate_target)
                if child.name == token]
        if len(hits) != 1 or hits[0].indent != 1 \
                or hits[0].parent is not candidate_target:
            raise refused
    elif token in candidate_counter:
        raise refused


def _validate_pii_token(tm, token: str, expected_value: str | None = None) -> str:
    """Exact consistency for a supplied or derived pii token.

    The token must be the canonical pii representation, the forward
    record must be a raw pii mapping whose tmdl representation matches
    the stored value, the canonical reverse key must resolve to exactly
    this token, and the allocator counter must cover the ordinal. Any
    inconsistency refuses sanitized with no repair attempted.
    """
    refused = PbzError("REFUSED", "member token is not a compatible pii token")
    match = _PII_TOKEN_RE.fullmatch(token or "")
    if match is None:
        raise refused
    ordinal = int(match.group(1))
    if ordinal < 1 or token != f"«pii#{ordinal}»":
        raise refused
    data = getattr(tm, "data", None)
    if not isinstance(data, dict):
        raise refused
    forward = data.get("tokens")
    reverse = data.get("keys")
    counters = data.get("next")
    if not isinstance(forward, dict) or not isinstance(reverse, dict) \
            or not isinstance(counters, dict):
        raise refused
    record = forward.get(token)
    if not isinstance(record, dict):
        raise refused
    value = record.get("value")
    raws = record.get("raws")
    if record.get("label") != "pii" or record.get("kind") != "raw" \
            or not isinstance(value, str) or not value \
            or "\n" in value or "\r" in value or TOKEN_RE.fullmatch(value) \
            or (expected_value is not None and value != expected_value) \
            or not isinstance(raws, dict) or raws.get("tmdl") != value:
        raise refused
    if reverse.get(f"raw\0pii\0{sha(value)}\0tmdl") != token:
        raise refused
    counter = counters.get("pii")
    existing_ordinals = [int(found.group(1)) for found in
                         (_PII_TOKEN_RE.fullmatch(other) for other in forward)
                         if found is not None]
    if isinstance(counter, bool) or not isinstance(counter, int) \
            or counter < ordinal or counter < max(existing_ordinals, default=0):
        raise refused
    return value


def _load_token_map(ws):
    tm = None
    error = None
    try:
        tm = TokenMap(ws.private)
    except PbzError as exc:
        if exc.code == "REFUSED":
            raise
        error = _role_member_error("FAILED", "token map could not be loaded")
    except Exception:
        error = _role_member_error("FAILED", "token map could not be loaded")
    if error is not None:
        raise error
    return tm


def _persist_token_map(ws, tm, token: str, expected_value: str) -> None:
    """Make the exact mapping durable before any mirror publication.

    A clean confirmed map needs no save. Otherwise save, and if that
    save raises, reload, verify the exact mapping, and complete the
    durability protocol by saving the reloaded map again. Readback
    alone never authorizes publication. After a successful save the
    mapping is reloaded and verified confirmed before returning.
    """
    if not getattr(tm, "dirty", True) and not getattr(tm, "_unconfirmed", True):
        return
    error = None
    try:
        tm.save()
    except Exception:
        try:
            reloaded = TokenMap(ws.private)
            _validate_pii_token(reloaded, token, expected_value)
            reloaded.save()
            _validate_pii_token(reloaded, token, expected_value)
            if getattr(reloaded, "_unconfirmed", True):
                raise PbzError("FAILED", "token map durability is unconfirmed")
        except Exception:
            error = _role_member_error(
                "FAILED", "token map durability could not be established")
    if error is not None:
        raise error
    try:
        reloaded = TokenMap(ws.private)
        _validate_pii_token(reloaded, token, expected_value)
        if getattr(reloaded, "_unconfirmed", True):
            raise PbzError("FAILED", "token map durability is unconfirmed")
    except Exception:
        error = _role_member_error(
            "FAILED", "token map durability could not be established")
    if error is not None:
        raise error


def _role_member_locked(ws, project, name: str, action: str, member: str) -> dict:
    """Role member edit with both locks held and the model re-read."""
    mdef, model = _model(project)
    target_index, rel, doc, node, roles = _select_role(model, name)
    mem = _direct_members(node)
    if action == "remove":
        hits = [child for child in mem if child.name.lower() == member.lower()]
        if not hits:
            raise PbzError("NOT_FOUND", "member not found")
        if len(hits) != 1:
            raise PbzError("REFUSED", "duplicate member token in role")
        hit = hits[0]
        start, end = tmdl.block_span(doc, hit)
        for offset, content in doc.lines:
            if start <= offset < end and content.strip().startswith("///") \
                    and not any(region.prop != "description"
                                and region.start <= offset < region.end
                                for region in doc.regions):
                raise PbzError("REFUSED", "member block carries a description")
        tmdl.refuse_out_of_span_description(doc, hit)
        candidate = apply_edits(doc.text, [(start, end, "")])
        _verify_role_candidate(model, rel, doc, node, target_index, roles,
                               candidate, action, hit.name, (start, end))
        _commit_texts(mdef, {rel: candidate})
        return {"verb": "role", "action": "member-removed", "role": node.name,
                "members": len(mem) - 1}
    supplied = TOKEN_RE.fullmatch(member) is not None
    tm = None
    token = member
    expected_value = None
    if supplied:
        if any(child.name.lower() == token.lower() for child in mem):
            return {"verb": "role", "action": "unchanged", "role": node.name}
    else:
        tm = _load_token_map(ws)
        pre_existing = {}
        pre_data = copy.deepcopy(getattr(tm, "data", None))
        if isinstance(pre_data, dict) and isinstance(pre_data.get("tokens"), dict):
            pre_existing = pre_data["tokens"]
        error = None
        try:
            token = tm.raw("pii", member, "tmdl")
        except Exception:
            error = _role_member_error("FAILED", "member token could not be derived")
        if error is not None:
            raise error
        if not isinstance(token, str) or _PII_TOKEN_RE.fullmatch(token) is None:
            raise PbzError("REFUSED", "member token is not a compatible pii token")
        if token in pre_existing:
            # Derivation must never reissue a token that already named a
            # different identity, even if an inconsistent counter made
            # the allocator hand it out again in memory.
            prior = pre_existing[token]
            prior_raws = prior.get("raws") if isinstance(prior, dict) else None
            if not isinstance(prior, dict) or prior.get("label") != "pii" \
                    or prior.get("kind") != "raw" or prior.get("value") != member \
                    or (isinstance(prior_raws, dict)
                        and prior_raws.get("tmdl") not in (None, member)):
                raise PbzError("REFUSED", "member token is not a compatible pii token")
        if token in pre_existing:
            snapshot = type("Snapshot", (), {"data": pre_data})()
            _validate_pii_token(snapshot, token, member)
        if any(child.name.lower() == token.lower() for child in mem):
            if token not in pre_existing:
                raise PbzError("REFUSED", "member token is not a compatible pii token")
            return {"verb": "role", "action": "unchanged", "role": node.name}
        if token not in pre_existing and any(
                token in other_doc.text for other_doc in model.docs.values()):
            raise PbzError("REFUSED", "member token is not a compatible pii token")
        expected_value = member
    line = f"\tmember {_q(token)}"
    eol = _eol(doc.text)
    candidate = _append_child(doc.text, doc, node, line)
    if doc.text and not doc.text.endswith("\n") and candidate.endswith(eol):
        candidate = candidate[:-len(eol)]
    span = tmdl.block_span(doc, node)
    insert_at = span[0] + len(doc.text[span[0]:span[1]].rstrip("\r\n"))
    _verify_role_candidate(model, rel, doc, node, target_index, roles,
                           candidate, action, token, (insert_at, eol + line))
    if supplied:
        tm = _load_token_map(ws)
        expected_value = _validate_pii_token(tm, token)
    else:
        _validate_pii_token(tm, token, expected_value)
    _persist_token_map(ws, tm, token, expected_value)
    _commit_texts(mdef, {rel: candidate})
    return {"verb": "role", "action": "member-added", "role": node.name,
            "members": len(mem) + 1, "note": "the member is stored as a token"}


def role_member(ws, project, name: str, action: str, member: str) -> dict:
    """Add or remove a role member as an owned, verified edit.

    The mirror transaction takes the project commit lock first, then
    the workspace allocator lock is held inside it while the model is
    re-read, the candidate is reparse-verified, any token mapping is
    made durable, and the mirror write is enlisted in the transaction
    journal. Errors are sanitized: no raw member identity, reverse
    key, or token-map contents ever reach a diagnostic.
    """
    if action not in ("add", "remove"):
        raise PbzError("BAD_REQUEST", "action is add or remove")
    if not isinstance(name, str) or not name.strip():
        raise PbzError("BAD_REQUEST", "role name is required")
    if not isinstance(member, str) or not member:
        raise PbzError("BAD_REQUEST", "member is required")

    def operation():
        with tokens.WorkspaceLock(ws.private):
            return _role_member_locked(ws, project, name, action, member)

    result = None
    error = None
    try:
        result = mirror_txn.transaction(ws.mirror, operation, ws=ws, project=project)
    except PbzError as exc:
        generic = {
            "FAILED": "role member edit failed",
            "RECOVERY_REQUIRED": "role member edit requires recovery",
            "COMMIT_BUSY": "role member edit is busy",
            "UNSAFE_PATH": "refusing to write through a link",
        }
        if exc.code in ("BAD_REQUEST", "NOT_FOUND", "REFUSED", "NO_MIRROR") \
                and exc.detail and member not in exc.detail and len(exc.detail) <= 160:
            detail = exc.detail
        else:
            detail = generic.get(exc.code, "role member edit failed")
        error = _role_member_error(exc.code, detail)
    except Exception:
        error = _role_member_error("FAILED", "role member edit failed")
    if error is not None:
        raise error
    return result
