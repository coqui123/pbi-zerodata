"""Model lint rules (metadata only). Findings name objects, never values."""
from __future__ import annotations

import re

from . import lexers

DATE_NAME = re.compile(r"(?i)date|calendar")


def date_tables(model) -> set[str]:
    out = set()
    for t in model.tables.values():
        if DATE_NAME.search(t.name):
            out.add(t.name)
    for r in model.relationships:
        col = model.column(r.to_table, r.to_column)
        if col and col.data_type.lower().startswith("date"):
            out.add(r.to_table)
    return out


def expanded(model, table: str) -> set[str]:
    """Tables in the expanded table of `table` (follow many -> one along active relationships)."""
    seen, todo = {table}, [table]
    while todo:
        t = todo.pop()
        for r in model.relationships:
            if r.active and r.from_table == t and r.to_table not in seen:
                seen.add(r.to_table)
                todo.append(r.to_table)
    return seen


def _whole_table_calls(expr: str, funcs=("REMOVEFILTERS", "ALL", "ALLNOBLANKROW", "ALLCROSSFILTERED")):
    sig = lexers.significant(lexers.lex_dax(expr))
    for i, t in enumerate(sig):
        if t.kind == "ident" and t.text.upper() in funcs and i + 3 < len(sig) and sig[i + 1].text == "(":
            a = sig[i + 2]
            if a.kind in ("table", "ident") and sig[i + 3].text == ")" and not (i + 3 < len(sig) and sig[i + 3].kind == "bracket"):
                yield t.text.upper(), a.value if a.kind == "table" else a.text


def run(model) -> list[dict]:
    out: list[dict] = []
    seen: dict[str, str] = {}
    for m in model.all_measures():
        key = m.name.lower()
        if key in seen:
            out.append({"severity": "error", "code": "DUP_MEASURE", "where": f"{m.table}[{m.name}]",
                        "message": f"measure name also used in table {seen[key]}"})
        seen[key] = m.table
    dates = date_tables(model)
    names = {t.lower() for t in model.tables}
    for m in model.all_measures():
        if m.node is not None and "formatString" in m.node.props \
                and any(c.kind == "formatStringDefinition" for c in m.node.children):
            # TOM accepts it, but Desktop shows "Issues were found" and does not open the model
            out.append({"severity": "error", "code": "FORMAT_STRING_CONFLICT", "where": f"{m.table}[{m.name}]",
                        "message": "measure has both formatString and formatStringDefinition; Desktop refuses to "
                                   "open the model (pbz repair drops the static formatString)"})
        for fn, tab in _whole_table_calls(m.expression):
            if tab.lower() not in names:
                continue
            resolved = tab
            if tab not in model.tables:
                matches = [t for t in model.tables if t.lower() == tab.lower()]
                if len(matches) == 1:
                    resolved = matches[0]
            hit = sorted(d for d in expanded(model, resolved) & dates if d != resolved)
            if hit:
                out.append({"severity": "warning", "code": "EXPANDED_TABLE_CLEARS_DATE", "where": f"{m.table}[{m.name}]",
                            "message": f"{fn}('{resolved}') also clears filters on {', '.join(hit)} through the expanded "
                                       f"table. Scope it to columns or use ALLSELECTED for the selected window."})
        sig = lexers.significant(lexers.lex_dax(m.expression))
        for i, t in enumerate(sig):
            if (t.kind == "ident" and t.text.upper() in ("CONTAINSSTRING", "SEARCH", "FIND")
                    and i + 1 < len(sig) and sig[i + 1].text == "("):
                depth = 1
                braces = 0
                arg_start = i + 2
                args = []
                for k in range(arg_start, len(sig)):
                    if sig[k].text == "(":
                        depth += 1
                    elif sig[k].text == ")":
                        depth -= 1
                    elif sig[k].text == "{":
                        braces += 1
                    elif sig[k].text == "}":
                        braces -= 1
                    if depth == 0 or (depth == 1 and braces == 0 and sig[k].text == ","):
                        args.append(sig[arg_start:k])
                        arg_start = k + 1
                    if depth == 0:
                        break
                if depth == 0 and len(args) >= 2:
                    needle = args[1 if t.text.upper() == "CONTAINSSTRING" else 0]
                    if len(needle) == 1 and needle[0].kind == "str" and 0 < len(needle[0].value.strip()) <= 4:
                        out.append({"severity": "info", "code": "SHORT_SUBSTRING", "where": f"{m.table}[{m.name}]",
                                    "message": f"{t.text.upper()} with a {len(needle[0].value.strip())}-character literal "
                                               "matches inside longer values (case-insensitive). Prefer exact match."})
            prev = sig[i - 1] if i > 0 else None
            prev2 = sig[i - 2] if i > 1 else None
            prev_is_keyword = (prev is not None and prev.kind == "ident" and prev.value.upper() == "RETURN"
                               and prev2 is not None
                               and not (prev2.kind == "ident" and prev2.value.upper() in ("VAR", "NOT", "AND", "OR", "IN"))
                               and (prev2.kind in ("num", "str", "bracket", "ident", "table")
                                    or prev2.text in (")", "}")))
            keyword_return = (t.kind == "ident" and t.value.upper() == "RETURN" and prev is not None
                              and not prev_is_keyword
                              and not (prev.kind == "ident" and prev.value.upper() in ("VAR", "NOT", "AND", "OR", "IN"))
                              and (prev.kind in ("num", "str", "bracket", "ident", "table")
                                   or prev.text in (")", "}")))
            if not keyword_return and t.kind in ("table", "ident") and i + 1 < len(sig) and sig[i + 1].kind == "bracket":
                tab, col = t.value, sig[i + 1].value
                if tab.lower() in names and not model.column(tab, col) and not model.measure(col):
                    out.append({"severity": "warning", "code": "UNKNOWN_REF", "where": f"{m.table}[{m.name}]",
                                "message": f"reference '{tab}'[{col}] not found in the model"})
    tags: dict[str, list] = {}
    for doc in model.docs.values():
        for node in doc.nodes:
            tag = node.props.get("lineageTag", "").strip()
            if tag:
                parent = node.parent.name + "." if node.parent is not None and node.parent.kind == "table" else ""
                tags.setdefault(tag.lower(), []).append(f"{node.kind} {parent}{node.name}")
    for tag, objs in tags.items():
        if len(objs) > 1:  # Desktop loads such models, but Git sync and deployment match objects by tag
            out.append({"severity": "warning", "code": "DUPLICATE_LINEAGE_TAG", "where": objs[0],
                        "message": f"lineageTag shared by {len(objs)} objects: " + ", ".join(objs[:5])
                                   + " (pbz repair --lineage gives the copies new tags)"})
    both = [r for r in model.relationships if r.both]
    if both:
        out.append({"severity": "info", "code": "BIDIRECTIONAL", "where": "relationships",
                    "message": f"{len(both)} relationship(s) filter both directions: "
                               + ", ".join(f"{r.from_table}->{r.to_table}" for r in both[:8])})
    return out
