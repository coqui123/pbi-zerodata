"""`pbz move measure <name> --to <table>`: move a measure to another table (for example a measure table)
in the mirror, fixing every reference that names its home table: qualified DAX references and the PBIR
entity of each visual, filter, sort and bookmark reference. Names only."""
from __future__ import annotations

import json
import os

from . import deps, lexers, pbir, tmdl
from .common import PbzError, commit_bytes, read_definition_text
from .tokens import apply_edits


def _insert_point(doc, tnode) -> tuple[int, str]:
    """Offset in the target table's file to insert a measure block, and the separator to put before it."""
    kids = [c for c in tnode.children if c.kind not in ("annotation", "extendedProperty", "changedProperty")]
    measures = [c for c in kids if c.kind == "measure"]
    if measures:
        return tmdl.block_span(doc, measures[-1])[1], ""
    if kids:
        return tmdl.block_span(doc, kids[0])[0], ""
    s, e = tmdl.block_span(doc, tnode)
    return e, "\n"


def dax_qualifier_edits(text: str, start: int, end: int, measure: str, src: str, dst: str) -> list[tuple[int, int, str]]:
    """Edits requalifying 'src'[measure] / src[measure] as 'dst'[measure] inside text[start:end] (one DAX
    expression). Offsets are in `text`."""
    low, slow = measure.lower(), src.lower()
    out = []
    sig = lexers.significant(lexers.lex_dax(text[start:end], start))
    for i, tok in enumerate(sig[:-1]):
        nxt = sig[i + 1]
        if nxt.kind == "bracket" and nxt.value.lower() == low and (
                (tok.kind == "table" and tok.value.lower() == slow) or (tok.kind == "ident" and tok.text.lower() == slow)):
            out.append((tok.start, tok.end, lexers.dax_table_name(dst)))
    return out


def pbir_move_edits(root, measure: str, src: str, dst: str) -> tuple[list[tuple[int, int, str]], bool]:
    """(edits, refused) moving the PBIR references of `measure` from entity `src` to `dst` in one parsed
    document: SourceRef entities, From aliases used only by the measure, and queryRef / metadata strings.
    refused: a From alias serves the measure and other fields of `src` (edit that filter by hand)."""
    low, slow = measure.lower(), src.lower()
    pedits = []
    scopes: list[dict] = []

    def visit(node, scope):
        if isinstance(node, pbir.JArr):
            for v in node.items:
                visit(v, scope)
            return
        if not isinstance(node, pbir.JObj):
            return
        frm = node.get("From")
        if isinstance(frm, pbir.JArr):
            scope = {"aliases": {}, "uses": {}, "moved": set()}
            for ent in frm.items:
                if isinstance(ent, pbir.JObj) and isinstance(ent.get("Name"), pbir.JStr) and isinstance(ent.get("Entity"), pbir.JStr):
                    scope["aliases"][ent.get("Name").value] = ent.get("Entity")
            scopes.append(scope)
        for key in ("Column", "Measure"):
            ref = node.get(key)
            if not isinstance(ref, pbir.JObj):
                continue
            prop, expr = ref.get("Property"), ref.get("Expression")
            sr = expr.get("SourceRef") if isinstance(expr, pbir.JObj) else None
            if not isinstance(sr, pbir.JObj):
                continue
            ent, alias = sr.get("Entity"), sr.get("Source")
            hit = key == "Measure" and isinstance(prop, pbir.JStr) and prop.value.lower() == low
            if isinstance(ent, pbir.JStr) and ent.value.lower() == slow and hit:
                pedits.append((ent.start, ent.end, json.dumps(dst, ensure_ascii=False)))
            elif isinstance(alias, pbir.JStr) and scope is not None:
                scope["uses"].setdefault(alias.value, []).append(hit)
        for _k, v in node.pairs:
            visit(v, scope)

    visit(root, None)
    refused = False
    for sc in scopes:
        for alias, hits in sc["uses"].items():
            ent = sc["aliases"].get(alias)
            if ent is None or ent.value.lower() != slow or not any(hits):
                continue
            if all(hits):
                pedits.append((ent.start, ent.end, json.dumps(dst, ensure_ascii=False)))
            else:
                refused = True
    for key, node in pbir.string_nodes(root):
        if key in ("queryRef", "metadata") and node.value.lower() == f"{slow}.{low}":
            pedits.append((node.start, node.end, json.dumps(f"{dst}.{measure}", ensure_ascii=False)))
    return pedits, refused


def _mirror_rel(ws, path: str) -> str:
    return os.path.relpath(path, ws.mirror).replace("\\", "/")


def plan_pbir(ws, report_dir, edit_fn) -> list[tuple]:
    """Planned PBIR writes: (path, text, bom, rel). Raises before any write.

    REFUSED lists files that do not parse. UNSUPPORTED lists shared-alias conflicts
    (a From alias used by this measure and by other fields of its old table).
    """
    bad, shared, plans = [], [], []
    for path in pbir.report_files(report_dir):
        rel = _mirror_rel(ws, path)
        text, bom = read_definition_text(path)
        try:
            root = pbir.parse_json(text)
        except (pbir.JsonError, IndexError, ValueError):
            bad.append(rel)
            continue
        edits, file_refused = edit_fn(root, text)
        if file_refused:
            shared.append(rel)
            continue
        if edits:
            plans.append((path, apply_edits(text, sorted(set(edits))), bom, rel))
    if bad:
        raise PbzError("REFUSED", "PBIR parse failed: " + ", ".join(sorted(set(bad))))
    if shared:
        raise PbzError("UNSUPPORTED", "a filter shares one source alias between this measure and other fields of "
                       "its old table: " + ", ".join(sorted(set(shared))))
    return plans


def _block_dax_regions(doc, node) -> list:
    """DAX regions of `doc` inside node's block span, in span order. A DAX region
    crossing the block boundary refuses: its bindings cannot be delimited."""
    s, e = tmdl.block_span(doc, node)
    out = []
    for reg in doc.regions:
        if reg.kind != "dax":
            continue
        if s <= reg.start and reg.end <= e:
            out.append(reg)
        elif reg.start < e and s < reg.end:
            raise PbzError("REFUSED", "a DAX expression crosses the moved measure's block boundary")
    return out


def _block_bindings(doc, regions, res) -> list:
    """Every deps Binding in `regions`, concatenated in region order."""
    out = []
    for reg in regions:
        out.extend(deps.dax_region(doc.text, reg, res).bindings)
    return out


def _binding_tuples(doc, regions, res) -> list:
    """[(kind, table, name, uncertain)] for every binding in `regions`, in order."""
    return [(b.ref.kind, b.ref.table, b.ref.name, b.uncertain)
            for b in _block_bindings(doc, regions, res)]


def _binding_key(binding, measure: str):
    """Comparison key for one binding tuple: a self-measure occurrence compares by
    (kind, name, uncertain); its owner legitimately changes with the move."""
    kind, table, name, uncertain = binding
    if kind == "measure" and name.lower() == measure.lower():
        return (kind, "", name, uncertain)
    return binding


def move_measure(ws, project, name: str, target: str) -> dict:
    from .rename import translated_names
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    m = model.measure(name)
    if m is None or m.node is None:
        raise PbzError("NOT_FOUND", f"measure {name}")
    src, dst = model.table(m.table), model.table(target)
    if dst is None or dst.node is None:
        raise PbzError("NOT_FOUND", f"table {target}")
    if src.name == dst.name:
        raise PbzError("BAD_REQUEST", "the measure already lives in that table")
    if dst.columns.get(m.name) or any(c.lower() == m.name.lower() for c in dst.columns):
        raise PbzError("NAME_TAKEN", f"{dst.name} has a column named {m.name}")
    if m.name.lower() in translated_names(project):
        raise PbzError("UNSUPPORTED", "cultures not in this mirror: run pbz pull")
    sdoc, ddoc = model.docs[src.file], model.docs[dst.file]
    s, e = tmdl.block_span(sdoc, m.node)
    tmdl.refuse_out_of_span_description(sdoc, m.node)
    block = sdoc.text[s:e]
    eol = "\r\n" if "\r\n" in block else "\n"
    if not block.endswith(eol):
        block += eol
    if not block.endswith(eol * 2):
        block += eol
    res = deps.Resolver(model)
    pre_bindings = _block_bindings(sdoc, _block_dax_regions(sdoc, m.node), res)
    pre = [(b.ref.kind, b.ref.table, b.ref.name, b.uncertain) for b in pre_bindings]
    block_edits = []
    for b in pre_bindings:
        if b.ref.kind != "measure" or b.ref.table != src.name or b.ref.name.lower() != m.name.lower():
            continue
        if b.qualifier is None:
            continue
        q0, q1 = b.qualifier
        toks = lexers.significant(lexers.lex_dax(sdoc.text[q0:q1]))
        if not toks:
            continue
        tok = toks[0]
        qname = tok.value if tok.kind == "table" else tok.text if tok.kind == "ident" else None
        if qname is None or res.table(qname) != src.name:
            continue
        block_edits.append((q0 - s, q1 - s, lexers.dax_table_name(dst.name)))
    if block_edits:
        block = apply_edits(block, sorted(set(block_edits)))
    changed = []
    texts = {rel: doc.text for rel, doc in model.docs.items()}
    edits: dict[str, list] = {}
    for rel, doc in model.docs.items():  # qualified references 'Src'[Measure] -> 'Dst'[Measure]
        for reg in doc.regions:
            if reg.kind != "dax":
                continue
            for ed in dax_qualifier_edits(doc.text, reg.start, reg.end, m.name, src.name, dst.name):
                if rel == src.file and ed[0] < e and ed[1] > s:
                    # Inside the moved block: the extracted copy already
                    # carries the rewritten qualifier and the original span
                    # is deleted whole, so no overlapping edit is collected.
                    continue
                edits.setdefault(rel, []).append(ed)
    edits.setdefault(src.file, []).append((s, e, ""))
    at, sep = _insert_point(ddoc, dst.node)
    edits.setdefault(dst.file, []).append((at, at, sep + block))
    for rel, eds in edits.items():
        if eds and model.docs[rel].unclosed_fence:
            raise PbzError("REFUSED", "unclosed TMDL expression fence")
    planned = dict(texts)
    for rel, eds in edits.items():
        planned[rel] = apply_edits(texts[rel], sorted(eds))
    if pre:
        bare_pre = sum(1 for b in pre_bindings if b.qualifier is None)
        insertions = 0
        while insertions < bare_pre:
            pdoc = tmdl.parse(dst.file, planned[dst.file])
            pnode = None
            for node in pdoc.nodes:
                if node.kind != "measure" or node.name.lower() != m.name.lower():
                    continue
                t = node
                while t is not None and t.kind != "table":
                    t = t.parent
                if t is not None and t.name.lower() == dst.name.lower():
                    pnode = node
                    break
            if pnode is None:
                break
            cur_bindings = _block_bindings(pdoc, _block_dax_regions(pdoc, pnode), res)
            if len(cur_bindings) != len(pre_bindings):
                break
            target = None
            for i, (pb, cb) in enumerate(zip(pre_bindings, cur_bindings)):
                pid = (pb.ref.kind, "" if pb.ref.kind == "measure" and pb.ref.name.lower() == m.name.lower() else pb.ref.table, pb.ref.name)
                cid = (cb.ref.kind, "" if cb.ref.kind == "measure" and cb.ref.name.lower() == m.name.lower() else cb.ref.table, cb.ref.name)
                if cid == pid:
                    continue
                if pb.ref.kind == "column" and not pb.uncertain and pb.qualifier is None and cb.qualifier is None:
                    target = (i, cb)
                    break
            if target is None:
                break
            i, cb = target
            at = cb.start
            planned[dst.file] = (planned[dst.file][:at]
                                 + lexers.dax_table_name(pre_bindings[i].ref.table)
                                 + planned[dst.file][at:])
            insertions += 1
    pbir_plans = plan_pbir(ws, project.mirror_report,
                           lambda root, _text: pbir_move_edits(root, m.name, src.name, dst.name))
    from .governance import culture_move_texts, perspective_move_texts
    cultures = culture_move_texts(mdef, src.name, dst.name, m.name)
    perspectives = perspective_move_texts(mdef, src.name, dst.name, m.name, planned)
    if pre:
        effective = {rel: perspectives.get(rel, planned[rel]) for rel in planned}
        check = tmdl.load_model(mdef, texts=effective, root=os.path.dirname(project.mirror_model))
        m2 = check.measure(m.name)
        if m2 is None or m2.node is None or m2.table != dst.name:
            raise PbzError("REFUSED", "the moved measure cannot be verified in its new table")
        cdoc = check.docs[m2.node.file]
        got = _binding_tuples(cdoc, _block_dax_regions(cdoc, m2.node), deps.Resolver(check))
        if [_binding_key(t, m.name) for t in got] != [_binding_key(t, m.name) for t in pre]:
            raise PbzError("REFUSED", "moving this measure would change what its references bind to")
    ops = []
    for rel, text in planned.items():
        final = perspectives.get(rel, text)
        if final == texts[rel]:
            continue
        path = os.path.join(mdef, *rel.split("/"))
        _t, bom = read_definition_text(path)
        ops.append(("write", path, final, bom))
        changed.append(f"{project.name}.SemanticModel/definition/{rel}")
    for rel, text in cultures.items():
        path = os.path.join(mdef, *rel.split("/"))
        _t, bom = read_definition_text(path)
        ops.append(("write", path, text, bom))
        changed.append(f"{project.name}.SemanticModel/definition/{rel}")
    for path, text, bom, rel in pbir_plans:
        ops.append(("write", path, text, bom))
        changed.append(rel)
    commit_bytes(ops)
    return {"verb": "move", "measure": m.name, "from": src.name, "to": dst.name, "files": sorted(set(changed)),
            "next": "pbz diff, pbz validate, then pbz push"}
