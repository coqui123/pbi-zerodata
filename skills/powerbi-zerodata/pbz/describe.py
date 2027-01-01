"""Data dictionary for the agent: names, types, classes, buckets, category labels, usage. No raw values."""
from __future__ import annotations

import json
import os
import re

from . import index_store, lexers, pbir, policy as policy_mod, tmdl, tokens
from .classify import Classifier
from .common import PbzError, read_text_checked, list_names


_LOAD_STORED = object()


def _index_summary(ws, project=None, *, stored=_LOAD_STORED, internal=False) -> dict:
    from . import memory
    from .engine import _COUNTS, _SHARES
    if stored is _LOAD_STORED:
        stored = index_store.load(ws.private, project.name if project else None)
    if stored is None:
        return {}
    try:
        data = json.loads(stored["index-summary.json"])
    except (ValueError, UnicodeError):
        return {}
    if not isinstance(data, dict) or project is None or data.get("project") != project.name:
        return {}
    if not internal and policy_mod.load(ws).get("disclosure", "shape") != "shape":
        data = memory._strip_bands(data)
    out = {}
    for table in memory._list(data.get("tables")):
        name = memory._name(table.get("table"))
        if name is None:
            continue
        entry = {"table": name, "columns": []}
        if isinstance(table.get("rows_bucket"), str) and table["rows_bucket"] in _COUNTS:
            entry["rows_bucket"] = table["rows_bucket"]
        for col in memory._list(table.get("columns")):
            cname = memory._name(col.get("column"))
            if cname is None:
                continue
            column = {"column": cname}
            for key in ("card_bucket", "blank_bucket", "class"):
                vocab = _COUNTS if key == "card_bucket" else _SHARES if key == "blank_bucket" else None
                if isinstance(col.get(key), str) and (vocab is None or col[key] in vocab):
                    column[key] = col[key]
            entry["columns"].append(column)
        out[name] = entry
    return out


def field_usage(project, model) -> dict:
    """(kind, table, name) -> [page | visual | type] from the mirror report."""
    use: dict = {}
    pages_dir = os.path.join(project.mirror_report, "definition", "pages")
    if not os.path.isdir(pages_dir):
        return use
    for pid in sorted(list_names(pages_dir)):
        pjson = os.path.join(pages_dir, pid, "page.json")
        if not os.path.isfile(pjson):
            continue
        proot = pbir.parse_json(read_text_checked(pjson, root=os.path.dirname(project.mirror_report))[0])
        pname = (proot.get("displayName").value
                 if isinstance(proot, pbir.JObj) and isinstance(proot.get("displayName"), pbir.JStr) else pid)
        for ref in pbir.walk_fields(proot, model):
            kind = "column" if ref.kind in ("aggregation", "hierarchy") else ref.kind
            use.setdefault((kind, ref.table, ref.name), set()).add(f"{pname} | (page filter)")
        vdir = os.path.join(pages_dir, pid, "visuals")
        for vid in sorted(list_names(vdir)) if os.path.isdir(vdir) else []:
            vjson = os.path.join(vdir, vid, "visual.json")
            if not os.path.isfile(vjson):
                continue
            vroot = pbir.parse_json(read_text_checked(vjson, root=os.path.dirname(project.mirror_report))[0])
            v = vroot.get("visual") if isinstance(vroot, pbir.JObj) else None
            vt = v.get("visualType").value if isinstance(v, pbir.JObj) and isinstance(v.get("visualType"), pbir.JStr) else "?"
            for ref in pbir.walk_fields(vroot, model):
                kind = "column" if ref.kind in ("aggregation", "hierarchy") else ref.kind
                use.setdefault((kind, ref.table, ref.name), set()).add(f"{pname} | {vid} | {vt}")
    return {k: sorted(v) for k, v in use.items()}


def _deps(expr: str, table: str, model) -> list[str]:
    out = []
    sig = lexers.significant(lexers.lex_dax(expr))
    for i, t in enumerate(sig):
        if t.kind != "bracket":
            continue
        prev = sig[i - 1] if i else None
        if prev is not None and prev.end == t.start and prev.kind in ("table", "ident"):
            out.append(f"{prev.value}[{t.value}]")
        elif model.measure(t.value):
            out.append(f"[{t.value}]")
        elif model.column(table, t.value):
            out.append(f"{table}[{t.value}]")
    return sorted(set(out))


def _parse_target(target: str):
    m = re.match(r"^\s*'((?:[^']|'')+)'\s*\[(.+)\]\s*$", target) or re.match(r"^\s*([^\[\]']+?)\s*\[(.+)\]\s*$", target)
    if m:
        return "column", m.group(1).replace("''", "'"), m.group(2)
    m = re.match(r"^\s*\[(.+)\]\s*$", target)
    if m:
        return "measure", None, m.group(1)
    return "name", None, target.strip().strip("'")


def overview(ws, project) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    summ = _index_summary(ws, project)
    shape = policy_mod.load(ws).get("disclosure", "shape") == "shape"
    pages_dir = os.path.join(project.mirror_report, "definition", "pages")
    pages = []
    if os.path.isdir(pages_dir):
        for pid in sorted(list_names(pages_dir)):
            pj = os.path.join(pages_dir, pid, "page.json")
            if os.path.isfile(pj):
                root = pbir.parse_json(read_text_checked(pj, root=os.path.dirname(project.mirror_report))[0])
                name = root.get("displayName").value if isinstance(root.get("displayName"), pbir.JStr) else pid
                vdir = os.path.join(pages_dir, pid, "visuals")
                pages.append({"id": pid, "name": name, "visuals": len(list_names(vdir)) if os.path.isdir(vdir) else 0})
    return {"verb": "describe", "project": project.name,
            "tables": [{"table": t.name, "columns": len(t.columns), "measures": len(t.measures),
                        "storage": sorted({k for _n, k, _e in t.partitions}) or ["none"], "hidden": t.hidden,
                        **({"rows_bucket": summ.get(t.name, {}).get("rows_bucket", "unknown")}
                           if shape else {})}
                       for t in model.tables.values()],
            "relationships": len(model.relationships), "roles": model.roles, "pages": pages}


def describe(ws, project, target: str | None, unsafe: bool = False) -> dict:
    if not target:
        return overview(ws, project)
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    stored = index_store.load(ws.private, project.name)
    clf = Classifier(model, ws.private, policy_mod.load(ws), project.name, stored=stored)
    summ = _index_summary(ws, project, stored=stored)
    kind, table, name = _parse_target(target)
    if kind == "name" and name in model.tables:
        return _table(model, clf, summ, model.tables[name],
                      tm=tokens.TokenMap(ws.private) if unsafe else None)
    if kind == "name" and model.measure(name) or kind == "measure":
        m = model.measure(name)
        if not m:
            raise PbzError("NOT_FOUND", target)
        usage = field_usage(project, model)
        measure_refs = {f"[{m.name}]", f"{m.table}[{m.name}]"}
        dependents = sorted(f"[{x.name}]" for x in model.all_measures()
                            if x.name != m.name
                            and not measure_refs.isdisjoint(_deps(x.expression, x.table, model)))
        dax = m.expression.strip()
        fmt = m.format_string
        folder = m.folder
        if unsafe:
            from . import mirror
            tm = tokens.TokenMap(ws.private)
            dax = mirror.detokenize_render_text(dax, tm, is_tmdl=True)
            if isinstance(fmt, str):
                fmt = mirror.detokenize_render_text(fmt, tm, is_tmdl=True)
            if isinstance(folder, str):
                folder = mirror.detokenize_render_text(folder, tm, is_tmdl=True)
        return {"verb": "describe", "measure": m.name, "table": m.table, "format": fmt,
                "folder": folder, "dax": dax, "depends_on": _deps(m.expression, m.table, model),
                "used_by_measures": dependents, "used_by_visuals": usage.get(("measure", m.table, m.name), [])}
    if kind == "column":
        col = model.column(table, name)
        if not col:
            raise PbzError("NOT_FOUND", target)
        usage = field_usage(project, model)
        return {"verb": "describe", **_column(model, clf, summ, col),
                "used_by_visuals": usage.get(("column", col.table, col.name), [])}
    if kind == "name":
        hits = [c for c in model.all_columns() if c.name.lower() == name.lower()]
        if len(hits) == 1:
            usage = field_usage(project, model)
            return {"verb": "describe", **_column(model, clf, summ, hits[0]),
                    "used_by_visuals": usage.get(("column", hits[0].table, hits[0].name), [])}
    raise PbzError("NOT_FOUND", target)


def _column(model, clf, summ, col) -> dict:
    info = next((c for c in summ.get(col.table, {}).get("columns", []) if c.get("column") == col.name), {})
    cls = clf.column_class(col.table, col.name)
    keys = [f"{r.from_table}[{r.from_column}] -> {r.to_table}[{r.to_column}]" for r in model.relationships
            if (r.from_table, r.from_column) == (col.table, col.name) or (r.to_table, r.to_column) == (col.table, col.name)]
    out = {"column": f"{col.table}[{col.name}]", "type": col.data_type, "class": cls,
           "calculated": col.calculated, "hidden": col.hidden}
    if col.sort_by:
        out["sort_by"] = col.sort_by
    if keys:
        out["relationships"] = keys
    for k in ("card_bucket", "blank_bucket"):
        if k in info:
            out[k] = info[k]
    vals = clf.category_values(col.table, col.name)
    if vals is not None:
        out["values"] = vals
    return out


def _table(model, clf, summ, t, *, tm=None) -> dict:
    src = []
    for pname, pkind, expr in t.partitions:
        funcs = sorted(set(re.findall(r"\b((?:[A-Z][A-Za-z]+\.)+[A-Z][A-Za-z]+)\s*\(", expr)))
        src.append({"partition": pname, "kind": pkind, "functions": funcs[:12]})
    if tm is not None:
        from . import mirror
        measures = [{"name": m.name,
                     "folder": mirror.detokenize_render_text(m.folder, tm, is_tmdl=True) if isinstance(m.folder, str) else m.folder}
                    for m in t.measures.values()]
    else:
        measures = [{"name": m.name, "folder": m.folder} for m in t.measures.values()]
    out = {"verb": "describe", "table": t.name, "file": t.file, "hidden": t.hidden, "calculated": t.calculated,
           "partitions": src,
           **({"rows_bucket": summ.get(t.name, {}).get("rows_bucket", "unknown (run pbz index)")}
              if clf.policy.get("disclosure", "shape") == "shape" else {}),
           "columns": [_column(model, clf, summ, c) for c in t.columns.values()],
           "measures": measures,
           "hierarchies": t.hierarchies,
           "relationships": [f"{r.from_table}[{r.from_column}] -> {r.to_table}[{r.to_column}]"
                             + (" (both)" if r.both else "") + ("" if r.active else " (inactive)")
                             for r in model.relationships if t.name in (r.from_table, r.to_table)]}
    return out


def values(ws, project, column: str, unsafe: bool = False) -> dict:
    kind, table, name = _parse_target(column)
    if kind != "column":
        raise PbzError("BAD_REQUEST", "use 'Table'[Column]")
    real = tmdl.load_model(os.path.join(project.mirror_model, "definition"), root=os.path.dirname(project.mirror_model))
    stored = index_store.load(ws.private, project.name)
    clf = Classifier(real, ws.private, policy_mod.load(ws), project.name, stored=stored)
    lab = f"{table}[{name}]"
    cls = clf.column_class(table, name)
    out = {"verb": "values", "column": lab, "class": cls, "classification": clf.mode}
    vals = clf.category_values(table, name)
    if vals is not None:
        out["values"] = vals
    else:
        info = next((c for c in _index_summary(ws, project, stored=stored).get(table, {}).get("columns", []) if c.get("column") == name), {})
        if "card_bucket" in info:
            out["distinct_bucket"] = info["card_bucket"]
        tm = tokens.TokenMap(ws.private)
        if unsafe:
            from . import mirror
            raw_vals = [mirror.render_token_value(t, r) for t, r in tm.data.get("tokens", {}).items()
                        if r.get("label") == lab and r.get("kind") != "hmac"]
            out["values_in_mirror"] = sorted(raw_vals, key=lambda v: (type(v).__name__, str(v)))
            opaque_toks = sorted(t for t, r in tm.data.get("tokens", {}).items()
                                 if r.get("kind") == "hmac" and (r.get("label") == f"{lab}@g" or r.get("column") == lab))
            if opaque_toks:
                out["opaque_tokens"] = opaque_toks
        else:
            out["tokens_in_mirror"] = sorted(t for t, r in tm.data.get("tokens", {}).items() if r.get("label") == lab)
        if cls == "category":
            out["note"] = "category column but no index yet: run `pbz index` with Desktop open"
    return out
