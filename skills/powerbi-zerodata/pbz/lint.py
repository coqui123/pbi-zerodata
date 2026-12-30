"""Model lint rules (metadata only). Findings name objects, never values."""
from __future__ import annotations

import re
from functools import lru_cache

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

        def var_assignment(i):
            return (i >= 2 and sig[i].text == "=" and sig[i - 1].kind == "ident"
                    and sig[i - 2].kind == "ident" and sig[i - 2].value.upper() == "VAR")

        def infix_operator(i):
            return (sig[i].text == "=" or sig[i].kind == "op") and not var_assignment(i)

        def uniform_case(token):
            return token.text in (token.text.upper(), token.text.lower())

        # Mixed-case Not retains the existing ambiguity with an identifier.
        def uniform_not(token):
            return (token.kind == "ident" and token.value.upper() == "NOT"
                    and uniform_case(token))

        def word(i):
            return sig[i].value.upper() if 0 <= i < len(sig) and sig[i].kind == "ident" else ""

        def bracket_resolves(i):
            name = sig[i + 1].value
            return bool(model.measure(name)) or any(
                c.name.lower() == name.lower() for c in model.all_columns())

        def stacked_return_candidate(i):
            # Keep an ambiguous bracketed RETURN in the lookahead count so the
            # enclosing expression can reserve a delimiter for this group.
            return (word(i - 1) == "NOT" and word(i - 2) in ("NOT", "AND", "OR")
                    and i + 1 < len(sig) and sig[i + 1].kind == "bracket"
                    and bracket_resolves(i)
                    and (not uniform_not(sig[i - 1])
                         or word(i - 2) == "NOT" and not uniform_not(sig[i - 2])))

        def stacked_operator(i, after_return):
            """Return True for an operator, False for a value, or None for the caller's fallback."""
            previous = word(i - 1)
            current = word(i)
            if current not in ("NOT", "AND", "OR", "IN"):
                return None
            if current == "NOT" and previous in ("NOT", "AND", "OR"):
                if uniform_not(sig[i]) and (previous != "NOT" or uniform_not(sig[i - 1])):
                    return True
                if word(i + 1) == "RETURN" and i + 2 < len(sig) and sig[i + 2].kind == "bracket":
                    return None
            if i >= 2 and current == "IN" and (
                    (previous in ("IN", "AND", "OR") and (
                        after_return or sig[i - 2].text in ("=", "(", ",") or sig[i - 2].kind == "op"))
                    or (previous in ("IN", "AND", "OR") and word(i - 2) in ("NOT", "AND", "OR")
                        and (previous != "IN" or not uniform_case(sig[i - 1]))
                        and uniform_case(sig[i]))):
                return True
            # An operator-named value can be the left operand of a word operator.
            if previous in ("NOT", "AND", "OR", "IN") and not uniform_case(sig[i - 1]) \
                    and current != "NOT" and (uniform_case(sig[i])
                        or previous != "NOT" and i >= 2
                        and (after_return or sig[i - 2].text in ("=", "(", ",")
                             or sig[i - 2].kind == "op")
                        and (word(i + 1) not in ("RETURN", "VAR")
                             or word(i + 1) == "RETURN" and i + 2 < len(sig)
                             and sig[i + 2].kind == "bracket")):
                return True
            if previous in ("NOT", "AND", "OR"):
                return False
            return None

        def trailing_negated_return(i, nest=0, groups=None):
            if word(i - 1) != "NOT":
                return False
            if i + 1 == len(sig) or sig[i + 1].text in (")", "}", ","):
                return True
            # A resolvable bracket can be the next RETURN's result.
            if word(i + 1) == "RETURN" and (
                    not uniform_case(sig[i])
                    or (i + 2 < len(sig) and sig[i + 2].kind == "bracket"
                        and bracket_resolves(i + 1))):
                return True
            if word(i + 1) in ("IN", "AND", "OR"):
                # A word operator needs a right operand. A mixed-case word
                # can instead be the result value before a VAR assignment.
                return (i + 2 < len(sig) and sig[i + 2].text not in (")", "}", ",")
                        and sig[i + 2].text != "=" and word(i + 2) != "RETURN"
                        and (word(i + 2) != "VAR" or uniform_case(sig[i + 1])))
            if not infix_operator(i + 1):
                return False
            # A sign can start the result expression if this group still needs a RETURN.
            return (sig[i + 1].text not in ("+", "-") or groups is None
                    or (i >= 2 and infix_operator(i - 2) and uniform_not(sig[i - 1]))
                    or bounded_returns(i + 1, nest) >= groups)

        # After a RETURN delimiter, NOT Return[Column] starts the result expression.
        def negated_return_ref(i, *, allow_space=False):
            return (word(i - 1) == "NOT" and i + 1 < len(sig)
                    and sig[i + 1].kind == "bracket"
                    and (allow_space or sig[i].end == sig[i + 1].start))

        def negated_infix_bracket(i):
            return (i >= 2 and word(i - 1) == "NOT"
                    and i + 1 < len(sig) and sig[i + 1].kind == "bracket"
                    and (infix_operator(i - 2) or word(i - 2) == "IN"))

        # Preserve the delimiter candidate when a bare bracket resolves on its own.
        def negated_infix_ref(i):
            return (negated_infix_bracket(i)
                    and (not uniform_case(sig[i]) or not bracket_resolves(i)))

        def spaced_infix_return(i):
            return (negated_infix_bracket(i) and not uniform_not(sig[i - 1])
                    and sig[i].end != sig[i + 1].start)

        @lru_cache(maxsize=None)
        def bounded_returns(start, base_nest, count_spaced_infix=False):
            depth = base_nest
            count = 0
            last_counted = -1
            for n in range(start, len(sig)):
                t = sig[n]
                stacked = stacked_operator(n - 1, n - 3 == last_counted or n - 3 in return_keywords)
                if t.text in ("(", "{"):
                    depth += 1
                elif t.text in (")", "}"):
                    if depth == base_nest:
                        break
                    depth -= 1
                elif depth == base_nest and t.text == ",":
                    break
                elif depth == base_nest and t.kind == "ident" \
                        and t.value.upper() == "VAR" and not (
                            n + 1 < len(sig) and sig[n + 1].kind == "bracket") and not (
                            n > 0 and stacked is not True
                            and ((stacked is False and word(n - 1) != "NOT")
                                 or sig[n - 1].kind in ("num", "str", "bracket", "table")
                                       or sig[n - 1].text in (")", "}")
                                       or (sig[n - 1].kind == "ident" and (
                                           sig[n - 1].value.upper() not in
                                           ("VAR", "RETURN", "NOT", "AND", "OR", "IN")
                                           or (n > 1 and ((n - 2) == last_counted
                                                          or ((sig[n - 2].text == "=" or sig[n - 2].kind == "op")
                                                              and not (sig[n - 1].value.upper() == "NOT"
                                                                       and uniform_not(sig[n - 1])
                                                                       and sig[n - 2].text == "="
                                                                       and not var_assignment(n - 2)))
                                                          or (sig[n - 2].kind == "ident"
                                                              and sig[n - 2].value.upper() == "IN"
                                                              and (word(n - 1) != "NOT"
                                                                   or (not uniform_not(sig[n - 1])
                                                                       and bounded_returns(n + 1, base_nest) <= 1))))))))):
                    count -= 1
                # A spaced bracket after infix Not can be the enclosing VAR's result.
                elif (depth == base_nest and count_spaced_infix and last_counted >= 0
                      and word(n) == "RETURN" and spaced_infix_return(n) and negated_infix_ref(n)):
                    count += 1
                    last_counted = n
                elif depth == base_nest and t.kind == "ident" \
                        and t.value.upper() == "RETURN" and n > 0 \
                        and (n - 1) != last_counted and not trailing_negated_return(n) \
                        and not negated_infix_ref(n) \
                        and not ((n - 2 == last_counted or n - 2 in return_keywords)
                                 and negated_return_ref(n)
                                 and (not uniform_case(t) or not bracket_resolves(n))) \
                        and stacked is not True and (
                            stacked is False
                            or sig[n - 1].kind in ("num", "str", "bracket", "table")
                            or sig[n - 1].text in (")", "}")
                            or (sig[n - 1].kind == "ident"
                                and (sig[n - 1].value.upper() not in
                                     ("VAR", "RETURN", "AND", "OR", "IN")
                                     or (n - 2) == last_counted
                                     or (n > 1 and (sig[n - 2].text in ("=", "(", ",") or sig[n - 2].kind == "op"
                                                    or (sig[n - 2].kind == "ident"
                                                        and sig[n - 2].value.upper() == "IN")
                                                    or (word(n - 1) == "RETURN"
                                                        and word(n - 2) in ("NOT", "AND", "OR"))))))) and not (
                            (n - 2 != last_counted or not uniform_case(t))
                            and stacked is not False and not stacked_return_candidate(n)
                            and n + 1 < len(sig) and sig[n + 1].kind == "bracket"
                            and sig[n - 1].kind == "ident"
                            and sig[n - 1].value.upper() == "NOT"
                            and not (n > 1 and sig[n - 2].kind == "ident"
                                     and sig[n - 2].value.upper() == "IN")
                            and ((n > 1 and infix_operator(n - 2) and uniform_not(sig[n - 1]))
                                 or uniform_not(sig[n - 1])
                                 and ((n > 1 and sig[n - 2].kind == "ident"
                                       and sig[n - 2].value.upper() == "RETURN")
                                      or any(tname.lower() == "return" and any(
                                          c.name.lower() == sig[n + 1].value.lower()
                                          for c in tbl.columns.values())
                                          for tname, tbl in model.tables.items()))
                                 or not (uniform_case(t) and not uniform_not(sig[n - 1])
                                         and var_assignment(n - 2))
                                 and not (model.measure(sig[n + 1].value)
                                     or any(c.name.lower() == sig[n + 1].value.lower()
                                            for c in model.all_columns()))
                                 or (sig[n].end == sig[n + 1].start
                                     and not (uniform_case(t) and not uniform_not(sig[n - 1])
                                              and bracket_resolves(n))))):
                    count += 1
                    last_counted = n
            return count

        return_keywords: dict[int, int] = {}
        var_frames = []
        nest = 0
        for j, tok in enumerate(sig):
            if tok.text in ("(", "{"):
                nest += 1
            elif tok.text in (")", "}"):
                nest -= 1
                var_frames = [f for f in var_frames if f[0] <= nest]
            elif tok.kind == "ident" and tok.value.upper() == "VAR" and not (
                    j + 1 < len(sig) and sig[j + 1].kind == "bracket"):
                stacked = stacked_operator(j - 1, j - 3 in return_keywords)
                sibling = (stacked is not True and var_frames
                           and var_frames[-1][0] == nest and var_frames[-1][1] and j > 0 and (j - 1) not in return_keywords
                           and ((stacked is False and word(j - 1) != "NOT") or not (sig[j - 1].kind == "ident"
                                    and (sig[j - 1].value.upper() in ("AND", "OR", "IN")
                                          and not ((j - 2) in return_keywords
                                                   or sig[j - 2].text == "=" or sig[j - 2].kind == "op"
                                                   or word(j - 2) == "IN")
                                         or (sig[j - 1].value.upper() == "NOT"
                                             and j > 1 and not (
                                                 sig[j - 2].kind in ("num", "str", "bracket", "table")
                                                 or sig[j - 2].text in (")", "}")
                                                 or (sig[j - 2].kind == "ident"
                                                     and sig[j - 2].value.upper() not in
                                                     ("VAR", "RETURN", "NOT", "AND", "OR", "IN")))
                                             and not ((((j - 2) in return_keywords and not uniform_not(sig[j - 1])
                                                       or word(j - 2) in ("NOT", "AND", "OR")
                                                       or word(j - 2) == "IN" and not uniform_not(sig[j - 1]))
                                                      and bounded_returns(j + 1, nest, count_spaced_infix=True) <= len(
                                                          {f[2] for f in var_frames if f[0] == nest}))
                                                      or (infix_operator(j - 2)
                                                          and (sig[j - 2].text != "=" or not uniform_not(sig[j - 1]))
                                                          and bounded_returns(j + 1, nest, count_spaced_infix=True) <= len(
                                                              {f[2] for f in var_frames
                                                               if f[0] == nest}))
                                                      or (var_assignment(j - 2)
                                                          and bounded_returns(
                                                              j + 1, nest, count_spaced_infix=True) <= len(
                                                              {f[2] for f in var_frames
                                                               if f[0] == nest})))))))
                           and (sig[j - 1].kind in ("num", "str", "bracket", "ident", "table")
                                or sig[j - 1].text in (")", "}")))
                var_frames.append([nest, False, var_frames[-1][2] if sibling else j])
            elif tok.text == "=" and var_frames and var_frames[-1][0] == nest:
                var_frames[-1][1] = True
            elif tok.kind == "ident" and tok.value.upper() == "RETURN" and var_frames \
                    and var_frames[-1][0] == nest and var_frames[-1][1] and j > 0:
                prev_tok = sig[j - 1]
                prev2_tok = sig[j - 2] if j > 1 else None
                stacked = stacked_operator(j - 1, j - 3 in return_keywords)
                operator_prev = stacked if stacked is not None else (
                    word(j - 1) in ("NOT", "AND", "OR", "IN")
                    and j - 2 not in return_keywords
                    and not (word(j - 1) == "NOT" and word(j - 2) in ("NOT", "AND", "OR"))
                    and not (prev2_tok is not None and (
                        prev2_tok.text in ("=", "(", ",") or prev2_tok.kind == "op"
                        or word(j - 2) == "IN")))
                negated_qualifier = False
                groups = len({f[2] for f in var_frames if f[0] == nest})
                # A bare NOT can be the inner result. Reserve a delimiter
                # for the outer group when the bracket resolves on its own.
                if j - 2 in return_keywords and negated_return_ref(
                        j, allow_space=uniform_not(prev_tok)) and (
                        tok.end == sig[j + 1].start or not uniform_case(tok)
                        or not bracket_resolves(j)) and (
                        not uniform_case(tok)
                        or bounded_returns(j + 2, nest) >= groups
                        or not bracket_resolves(j)):
                    continue
                # A literal or qualified column can start the result after a bare Not value.
                if (stacked is None and word(j - 1) == "NOT" and j + 1 < len(sig)
                        and sig[j + 1].kind not in ("num", "str", "table")
                        and not (sig[j + 1].kind == "ident" and j + 2 < len(sig)
                                 and sig[j + 2].kind == "bracket")):
                    # Mixed-case Not can be a value followed by a delimiter
                    # whose result starts with an independently resolvable bracket.
                    bracket_result = (not uniform_not(prev_tok) and sig[j + 1].kind == "bracket"
                                      and bracket_resolves(j))
                    preceding_var_is_sibling = False
                    scan_nest = nest
                    returns_after = 0
                    last_counted = -1
                    initial_groups = groups
                    for k in range(j + 2 if sig[j + 1].kind == "bracket" else j + 1, len(sig)):
                        if sig[k].text in ("(", "{"):
                            scan_nest += 1
                        elif sig[k].text in (")", "}"):
                            if scan_nest == nest:
                                break
                            scan_nest -= 1
                        elif scan_nest == nest and sig[k].text == ",":
                            break
                        elif scan_nest == nest and sig[k].kind == "ident" \
                                and sig[k].value.upper() in ("RETURN", "VAR") \
                                and not (k + 1 < len(sig) and sig[k + 1].kind == "bracket"
                                         and sig[k].value.upper() == "VAR"):
                            stacked = stacked_operator(
                                k - 1, k - 3 == last_counted or k - 3 in return_keywords)
                            if sig[k].value.upper() == "VAR":
                                sibling_var = (stacked is not True and (k - 1) != last_counted
                                               and not (stacked is False and word(k - 1) == "NOT"
                                                        and j - 2 in return_keywords
                                                        and bracket_result) and (
                                    (stacked is False and word(k - 1) != "NOT") or not (
                                    sig[k - 1].kind == "ident"
                                    and (sig[k - 1].value.upper() in ("AND", "OR", "IN")
                                          and not ((k - 2) == last_counted or sig[k - 2].text == "=" or sig[k - 2].kind == "op"
                                                   or (sig[k - 2].kind == "ident"
                                                       and sig[k - 2].value.upper() == "IN"))
                                         or (sig[k - 1].value.upper() == "NOT"
                                             and not (
                                                 sig[k - 2].kind in ("num", "str", "bracket", "table")
                                                 or sig[k - 2].text in (")", "}")
                                                 or (sig[k - 2].kind == "ident"
                                                     and sig[k - 2].value.upper() not in
                                                     ("VAR", "RETURN", "NOT", "AND", "OR", "IN")))
                                             and not ((((k - 2 == last_counted or k - 2 in return_keywords
                                                         or word(k - 2) == "IN")
                                                        and not uniform_not(sig[k - 1])
                                                        or word(k - 2) in ("NOT", "AND", "OR"))
                                                       and bounded_returns(k + 1, nest, count_spaced_infix=True) <= groups)
                                                      or (infix_operator(k - 2)
                                                          and (not uniform_not(sig[k - 1])
                                                               or sig[k - 2].text != "=" and not bracket_result)
                                                          and bounded_returns(k + 1, nest, count_spaced_infix=True) <= groups)
                                                      or (var_assignment(k - 2)
                                                          and bounded_returns(k + 1, nest, count_spaced_infix=True) <= groups)))))) and (
                                    sig[k - 1].kind in ("num", "str", "bracket", "ident", "table")
                                    or sig[k - 1].text in (")", "}")))
                                preceding_var_is_sibling = sibling_var
                                if sibling_var and returns_after == 0 and groups == initial_groups:
                                    # Another assignment in this group keeps the current
                                    # RETURN in the value expression, even before a spaced bracket.
                                    if groups == 1:
                                        negated_qualifier = True
                                        break
                                elif not sibling_var:
                                    groups += 1
                                continue
                            # A sibling assignment can use NOT RETURN[Column]
                            # as its value when another delimiter follows.
                            spaced_delimiter = last_counted >= 0 and spaced_infix_return(k)
                            if not spaced_delimiter and (
                                    stacked is True or negated_infix_ref(k)
                                    or (preceding_var_is_sibling and var_assignment(k - 2)
                                        and uniform_not(sig[k - 1]) and k + 1 < len(sig)
                                        and sig[k + 1].kind == "bracket"
                                        and bounded_returns(k + 2, nest) > 0)
                                    or trailing_negated_return(k, nest, groups)
                                    or (k - 2 == last_counted and negated_return_ref(k))
                                    or (groups == initial_groups and not preceding_var_is_sibling
                                        and negated_infix_bracket(k) and bracket_resolves(k))):
                                continue
                            if (k - 1) != last_counted and (
                                    spaced_delimiter or stacked is False or stacked_return_candidate(k) or (not (
                                    sig[k - 1].kind == "ident"
                                    and sig[k - 1].value.upper() in ("AND", "OR", "IN")
                                    and not ((k - 2) == last_counted
                                             or sig[k - 2].text in ("=", "(", ",") or sig[k - 2].kind == "op"
                                             or (sig[k - 2].kind == "ident"
                                                 and sig[k - 2].value.upper() == "IN"))) and not (
                                    not (sig[k - 2].kind == "ident"
                                         and sig[k - 2].value.upper() == "IN")
                                    and sig[k - 1].kind == "ident"
                                    and sig[k - 1].value.upper() in ("NOT", "AND", "OR", "IN")
                                    and not (word(k - 1) != "NOT" and infix_operator(k - 2))
                                    and k + 1 < len(sig) and sig[k + 1].kind == "bracket"
                                    and ((sig[k].text != sig[k].text.upper()
                                          and sig[k].text != sig[k].text.lower()
                                          and ((sig[k - 1].text == sig[k - 1].text.upper()
                                                or sig[k - 1].text == sig[k - 1].text.lower())
                                               or ((sig[k - 2].text not in ("=", "(", ",") and sig[k - 2].kind != "op")
                                               or (sig[k - 2].text == "=" and not var_assignment(k - 2)))
                                               or not (model.measure(sig[k + 1].value)
                                                       or any(c.name.lower() == sig[k + 1].value.lower()
                                                              for c in model.all_columns()))
                                               or any(tname.lower() == "return" and any(
                                                   c.name.lower() == sig[k + 1].value.lower()
                                                   for c in tbl.columns.values())
                                                   for tname, tbl in model.tables.items())))
                                         or (((sig[k - 2].text not in ("=", "(", ",")
                                                and (sig[k - 2].kind != "op"
                                                     or (sig[k - 1].value.upper() == "NOT"
                                                         and (uniform_not(sig[k - 1])
                                                              or sig[k].end == sig[k + 1].start))))
                                               or (sig[k - 2].text == "=" and not var_assignment(k - 2)
                                                   and (word(k - 1) != "NOT" or uniform_not(sig[k - 1])
                                                        or sig[k].end == sig[k + 1].start)))
                                             and not (sig[k - 2].kind == "ident"
                                                      and sig[k - 2].value.upper() == "RETURN"))
                                         or ((sig[k - 1].text == sig[k - 1].text.upper()
                                              or sig[k - 1].text == sig[k - 1].text.lower())
                                             and (((sig[k - 2].text not in ("=", "(", ",") and sig[k - 2].kind != "op")
                                               or (sig[k - 2].text == "=" and not var_assignment(k - 2)))
                                                  or not (model.measure(sig[k + 1].value)
                                                          or any(c.name.lower() == sig[k + 1].value.lower()
                                                                 for c in model.all_columns()))
                                                  or any(tname.lower() == "return" and any(
                                                      c.name.lower() == sig[k + 1].value.lower()
                                                      for c in tbl.columns.values())
                                                      for tname, tbl in model.tables.items()))))))) and (
                                    sig[k - 1].kind in ("num", "str", "bracket", "ident", "table")
                                    or sig[k - 1].text in (")", "}")):
                                returns_after += 1
                                last_counted = k
                                if returns_after >= groups:
                                    negated_qualifier = True
                                    break
                # An inner group's result can contain an infix reference after
                # a uniform-case NOT while its enclosing VAR awaits a delimiter.
                if (negated_infix_ref(j) and uniform_not(prev_tok)
                        and any(r > var_frames[-1][2] and depth == nest
                                for r, depth in return_keywords.items())
                        and bounded_returns(j + 2, nest) < groups):
                    continue
                # A bare Return value before the inner delimiter can leave a
                # spaced RETURN bracket for the enclosing group if it still needs a delimiter.
                outer_delimiter = (word(j - 2) == "RETURN" and j + 1 < len(sig)
                                   and sig[j + 1].kind == "bracket" and tok.end != sig[j + 1].start
                                   and bounded_returns(j + 2, nest) < groups)
                if (((j - 1) not in return_keywords or outer_delimiter)
                        and not operator_prev and not negated_qualifier
                        and not (negated_return_ref(j, allow_space=uniform_not(prev_tok))
                                 and not uniform_case(tok)
                                 and bounded_returns(j + 2, nest) > 0)
                        and not trailing_negated_return(
                            j, nest, len(
                                {f[2] for f in var_frames if f[0] == nest}))) and (
                        prev_tok.kind in ("num", "str", "bracket", "ident", "table")
                        or prev_tok.text in (")", "}")):
                    return_keywords[j] = nest
                    bounded_returns.cache_clear()
                    group = var_frames[-1][2]
                    var_frames = [f for f in var_frames if f[2] != group]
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
                if depth == 0 and len(args) >= 2 and args[0] and args[1]:
                    needle = args[1 if t.text.upper() == "CONTAINSSTRING" else 0]
                    if len(needle) == 1 and needle[0].kind == "str" and 0 < len(needle[0].value.strip()) <= 4:
                        out.append({"severity": "info", "code": "SHORT_SUBSTRING", "where": f"{m.table}[{m.name}]",
                                    "message": f"{t.text.upper()} with a {len(needle[0].value.strip())}-character literal "
                                               "matches inside longer values (case-insensitive). Prefer exact match."})
            keyword_return = i in return_keywords or (
                t.kind == "ident" and t.value.upper() in ("NOT", "AND", "OR", "IN"))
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
