"""Join Power Query origins to model usage, and describe a source-column change.

Native SQL is read only when the query text is visible. A tokenized query is OPAQUE and is not
detokenized. Server and database names are HMAC'd, or REDACTED when this workspace has no key.
OpenLineage output is a local file. Nothing is sent to a network.
"""
from __future__ import annotations

import json
import os
import re
import unicodedata
import uuid

from . import dpapi, lexers, mlineage, tmdl, unused
from .common import PbzError, write_text, _workspace_root
from .tokens import TOKEN_RE

_SELECT = re.compile(r"(?is)\bselect\b(?P<cols>.*?)\bfrom\b")


def _key(ws, value: str) -> str:
    try:
        key = dpapi.load_key(ws.private, create=False)
    except (OSError, FileNotFoundError):
        return "REDACTED"
    except Exception:
        return "REDACTED"
    return dpapi.hmac_hex(key, value)


def _dependents(node, objects: list, visuals: list) -> None:
    """Walk a lineage node. Children carry object names; used_in carries visual keys. No nested trees."""
    if not isinstance(node, dict):
        return
    used = node.get("used_in")
    if isinstance(used, dict):
        for key, vals in used.items():
            if isinstance(key, str) and key and key not in visuals:
                visuals.append(key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str) and item and item not in visuals:
                        visuals.append(item)
    for child in node.get("children") or []:
        if not isinstance(child, dict):
            continue
        name = child.get("object")
        if isinstance(name, str) and name and name not in objects:
            objects.append(name)
        _dependents(child, objects, visuals)


def _skip_m_string(text: str, i: int) -> int | None:
    """Index after an M `"` string starting at i, treating `""` as an escaped quote."""
    if i >= len(text) or text[i] != '"':
        return None
    i += 1
    n = len(text)
    while i < n:
        if text[i] == '"':
            if i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            return i + 1
        i += 1
    return None


def _comma_after_balanced_arg(text: str, i: int) -> int | None:
    """Index of the comma that ends NativeQuery's first argument.

    Parentheses, braces, brackets, and quotes nest, so `Sql.Database(server, database)`
    and `Source{[Schema="x",Item="y"]}[Data]` each stay one argument. A comma inside a
    quote, comment, or « » token does not end the argument.
    """
    n = len(text)
    paren = brace = bracket = 0
    while i < n:
        if text.startswith("«", i):
            j = text.find("»", i + 1)
            if j < 0 or "\n" in text[i:j]:
                return None
            i = j + 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                return None
            i = j + 2
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        ch = text[i]
        if ch == '"':
            j = _skip_m_string(text, i)
            if j is None:
                return None
            i = j
            continue
        if ch == "(":
            paren += 1
            i += 1
            continue
        if ch == ")":
            if paren == 0:
                return None
            paren -= 1
            i += 1
            continue
        if ch == "{":
            brace += 1
            i += 1
            continue
        if ch == "}":
            if brace == 0:
                return None
            brace -= 1
            i += 1
            continue
        if ch == "[":
            bracket += 1
            i += 1
            continue
        if ch == "]":
            if bracket == 0:
                return None
            bracket -= 1
            i += 1
            continue
        if ch == "," and paren == 0 and brace == 0 and bracket == 0:
            return i
        i += 1
    return None


def _skip_ws_and_comments(text: str, i: int) -> int | None:
    n = len(text)
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                return None
            i = j + 2
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        return i
    return i


def _sql_argument_closed(text: str, end: int) -> bool:
    """True when the SQL literal is the whole argument, not the start of an `&` chain."""
    nxt = _skip_ws_and_comments(text, end)
    return nxt is not None and nxt < len(text) and text[nxt] in ",)"


def _sql_literal(text: str, i: int) -> tuple[str, str] | None:
    """(quote, body) of the SQL argument, or None when it is not one string or token."""
    i = _skip_ws_and_comments(text, i)
    if i is None or i >= len(text):
        return None
    if text.startswith("«", i):
        j = text.find("»", i + 1)
        if j < 0 or "\n" in text[i:j] or not _sql_argument_closed(text, j + 1):
            return None
        return "«", text[i + 1:j]
    # M has no triple-quoted strings. `"""..."""` is a normal string whose value
    # starts and ends with a quote, so the `""` unescape leaves a `"` in the body.
    if text[i] != '"':
        return None
    j = _skip_m_string(text, i)
    if j is None or not _sql_argument_closed(text, j):
        return None
    return '"', text[i + 1:j - 1].replace('""', '"')


def _call_candidates(sig: list, names: set) -> list:
    """Exact-case call candidates from significant M tokens.

    A candidate is an `ident` token whose text is in `names`, whose previous
    significant token is not `.`, and whose next significant token is `(`.
    Comments and whitespace are insignificant, so a comment between the name
    and `(` still candidates; text inside comments, strings, quoted
    identifiers, and bracket field access never lexes as such an ident, and
    longer or differently cased identifiers do not match.
    """
    found = []
    for idx, tok in enumerate(sig):
        if tok.kind != "ident" or tok.text not in names:
            continue
        if idx > 0 and sig[idx - 1].text == ".":
            continue
        if idx + 1 >= len(sig) or sig[idx + 1].text != "(":
            continue
        found.append((tok, sig[idx + 1]))
    return found


def _native_query_sql(text: str, candidates: list) -> tuple[str, str] | None:
    """SQL string passed to the first parseable NativeQuery candidate, if any."""
    for _name, paren in candidates:
        comma = _comma_after_balanced_arg(text, paren.end)
        if comma is None:
            continue
        found = _sql_literal(text, comma + 1)
        if found is not None:
            return found
    return None


def _argument_end(text: str, i: int) -> int | None:
    """Index of the top-level comma or closing paren that ends an argument.

    Same nesting rules as `_comma_after_balanced_arg`, but the candidate's
    own closing paren also ends the argument, so extraction stays bounded
    inside that candidate's parentheses.
    """
    n = len(text)
    paren = brace = bracket = 0
    while i < n:
        if text.startswith("«", i):
            j = text.find("»", i + 1)
            if j < 0 or "\n" in text[i:j]:
                return None
            i = j + 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                return None
            i = j + 2
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        ch = text[i]
        if ch == '"':
            j = _skip_m_string(text, i)
            if j is None:
                return None
            i = j
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            if paren == 0:
                return i if brace == 0 and bracket == 0 else None
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            if brace == 0:
                return None
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket == 0:
                return None
            bracket -= 1
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            return i
        i += 1
    return None


def _eligible_literal(arg: str) -> str | None:
    """Value of a complete argument that is one M string or one whole token.

    Only whitespace may surround the literal, so a comment, a concatenation,
    or any other expression in the argument yields None.
    """
    stripped = arg.strip()
    if TOKEN_RE.fullmatch(stripped):
        return stripped
    if not stripped.startswith('"'):
        return None
    if _skip_m_string(stripped, 0) != len(stripped):
        return None
    return stripped[1:-1].replace('""', '"')


def _sql_database(text: str, candidates: list) -> tuple[str, str] | None:
    """(server, database) from the first fully valid Sql.Database candidate.

    Extraction is bounded to each candidate's own first two balanced
    arguments; an invalid candidate yields no fields and cannot borrow
    delimiters or literal text from a later call. Only whitespace may
    surround the literals, so a comment between the name and `(`, before
    the first literal, or between the literal arguments fails closed.
    """
    for name, paren in candidates:
        if text[name.end:paren.start].strip():
            continue
        comma = _comma_after_balanced_arg(text, paren.end)
        if comma is None:
            continue
        server = _eligible_literal(text[paren.end:comma])
        if server is None:
            continue
        end = _argument_end(text, comma + 1)
        if end is None:
            continue
        database = _eligible_literal(text[comma + 1:end])
        if database is None:
            continue
        return server, database
    return None


# Niladic builtins (CURRENT_TIMESTAMP, CURRENT_DATE, USER, ...) are functions, not
# column names: unaliased they yield no reliable output name, so fail closed.
_SQL_ID = (r"(?:\[[^\[\]]+\]|(?!(?:as|distinct|top|null|true|false|case|end|current_timestamp|current_date|"
           r"current_user|system_user|session_user|user)\b)[A-Za-z_][A-Za-z0-9_]*)")
_SQL_COLUMN = re.compile(
    rf"(?:{_SQL_ID}\s*\.\s*)*(?P<column>{_SQL_ID})(?:\s+(?P<alias>{_SQL_ID}))?", re.I
)


def _unwrap_parens(expr: str) -> str:
    """Strip balanced outer parentheses (and a unary +, - or ~ before them) repeatedly.

    Returns "" (fail closed) when more than _MAX_DEPTH layers would need peeling.
    """
    for _ in range(_MAX_DEPTH + 1):
        expr = expr.strip()
        body = expr[1:].lstrip() if expr[:1] in "+-~" else expr
        if not body.startswith("("):
            return expr
        depth = 0
        for i, ch in enumerate(body):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0:
                break
        if i != len(body) - 1:
            return expr
        expr = body[1:-1]
    return ""


# Nesting deeper than this (groups, calls, CASE, OVER bodies) fails closed instead of
# exhausting the stack or time on hostile input.
_MAX_DEPTH = 64


# Bracketed identifiers are one token, so their text ([Beta +], [a,]) is never read as syntax.
# Quoted text never gets here: _select_list refuses any projection containing a quote.
# T-SQL numbers are ASCII digits only: fullwidth, Arabic-Indic, superscript or fraction
# digits are neither a number nor a name (see _expr_word), so they fail closed.
_EXPR_TOKEN = re.compile(r"\s+|\[[^\[\]]+\]|0x[0-9a-f]*|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]*)?"
                         r"|[^\W\d][\w@#$]*|[@#][\w@#$]*|<>|!=|!<|!>|<=|>=|.", re.I | re.S)
_EXPR_WORD = re.compile(r"[^\W\d][\w@#$]*|[@#][\w@#$]*")


def _expr_word(tok: str) -> bool:
    """An unbracketed word that starts with no numeric character (not ², ½, Ⅻ)."""
    return _EXPR_WORD.fullmatch(tok) is not None and unicodedata.category(tok[0])[0] != "N"
_BINARY_OPS = {"+", "-", "*", "/", "%", "=", "<", ">", "<=", ">=", "<>", "!=", "!<", "!>", "&", "|", "^",
               "and", "or", "like", "in", "is", "between", "collate"}
# Binary operators whose result is a predicate (IS and BETWEEN are tracked on their own).
_COMPARISON_OPS = {"=", "<", ">", "<=", ">=", "<>", "!=", "!<", "!>", "like", "in"}
# Every Transact-SQL reserved keyword (Microsoft's "Reserved Keywords (Transact-SQL)" table;
# WITHIN GROUP as "within" and "group") is never a name, part or alias unbracketed
# (Alpha AS WHERE, Alpha AS PERCENT, DEFAULT + 1); bracketed ([PERCENT]) it is.
# NULL is a literal operand only: never a call, name part or CAST type (NULL(), NULL.Gamma, AS NULL).
# The leading TOP n [PERCENT] [WITH TIES] clause is consumed by _select_list before any of this.
_RESERVED = _BINARY_OPS | {
    "add", "all", "alter", "any", "as", "asc", "authorization", "backup", "begin", "break", "browse",
    "bulk", "by", "cascade", "case", "check", "checkpoint", "close", "clustered", "coalesce", "column",
    "commit", "compute", "constraint", "contains", "containstable", "continue", "convert", "create",
    "cross", "current", "current_date", "current_time", "current_timestamp", "current_user", "cursor",
    "database", "dbcc", "deallocate", "declare", "default", "delete", "deny", "desc", "disk",
    "distinct", "distributed", "double", "drop", "dump", "else", "end", "errlvl", "escape", "except",
    "exec", "execute", "exists", "exit", "external", "fetch", "file", "fillfactor", "for", "foreign",
    "freetext", "freetexttable", "from", "full", "function", "goto", "grant", "group", "having",
    "holdlock", "identity", "identity_insert", "identitycol", "if", "index", "inner", "insert",
    "intersect", "into", "join", "key", "kill", "left", "lineno", "load", "merge", "national",
    "nocheck", "nonclustered", "not", "null", "nullif", "of", "off", "offsets", "on", "open",
    "opendatasource", "openquery", "openrowset", "openxml", "option", "order", "outer", "over",
    "percent", "pivot", "plan", "precision", "primary", "print", "proc", "procedure", "public",
    "raiserror", "read", "readtext", "reconfigure", "references", "replication", "restore",
    "restrict", "return", "revert", "revoke", "right", "rollback", "rowcount", "rowguidcol", "rule",
    "save", "schema", "securityaudit", "select", "semantickeyphrasetable",
    "semanticsimilaritydetailstable", "semanticsimilaritytable", "session_user", "set", "setuser",
    "shutdown", "some", "statistics", "system_user", "table", "tablesample", "textsize", "then", "to",
    "top", "tran", "transaction", "trigger", "truncate", "try_convert", "tsequal", "union", "unique",
    "unpivot", "update", "updatetext", "use", "user", "values", "varying", "view", "waitfor", "when",
    "where", "while", "with", "within", "writetext"}
# Reserved words that are scalar functions may still start a call: LEFT(a, 1), RIGHT(a, 1),
# COALESCE(a, 1), NULLIF(a, 0), CONVERT(int, a), TRY_CONVERT(int, a); not LEFT.Beta or bare COALESCE.
_RESERVED_CALLS = {"left", "right", "coalesce", "nullif", "convert", "try_convert"}
# Reserved niladic builtins are operands without parentheses (CURRENT_TIMESTAMP AS ts); never a
# call or name part (CURRENT_USER(), USER.Beta). Unaliased they fail closed through _SQL_ID.
_RESERVED_OPERANDS = {"current_timestamp", "current_date", "current_user", "session_user", "system_user", "user"}
# A complete ROWS/RANGE frame, tokens joined by single spaces and lowercased. RANGE takes no
# n PRECEDING/FOLLOWING. A BETWEEN end never comes before its start: CURRENT ROW ends at no
# PRECEDING, n FOLLOWING ends at no CURRENT ROW or PRECEDING.
_FRAME = re.compile(r"rows (?:unbounded preceding|current row|[0-9]+ preceding"
                    r"|between (?:(?:unbounded preceding|[0-9]+ preceding)"
                    r" and (?:unbounded following|current row|[0-9]+ (?:preceding|following))"
                    r"|current row and (?:unbounded following|current row|[0-9]+ following)"
                    r"|[0-9]+ following and (?:unbounded following|[0-9]+ following)))"
                    r"|range (?:unbounded preceding|current row"
                    r"|between (?:unbounded preceding|current row) and (?:unbounded following|current row))")
# CASE phase on the stack -> keywords that may follow the expression completed in that phase.
_CASE_NEXT = {"case": ("when",), "when": ("then",), "then": ("when", "else", "end"), "else": ("end",)}


def _expr_complete(expr: str, level: int = 0) -> bool:
    """True when expr alternates operands and operators correctly at every depth.

    Fails closed on a dangling or leading operator (Beta +, * Beta, COALESCE(Beta +,1)),
    an empty argument (COALESCE(Beta,,1)), a dangling dot (Beta.), adjacent operands
    (Alpha Beta Gamma), an unfinished CASE or BETWEEN, * outside COUNT ((*), SUM(*)), AS outside
    CAST/TRY_CAST ((a AS x), COALESCE(a AS b, 1)), an incomplete window item and OVER
    not right after a call (Alpha OVER (...), f() OVER () OVER ()). COUNT(*),
    CAST(a AS int), CASE ... END, BETWEEN ... AND and f() [WITHIN GROUP (...)] OVER (...)
    stay valid. More than _MAX_DEPTH open levels in total (level, the open levels of the
    enclosing expressions and OVER bodies, plus this stack) fails closed.
    """
    if level > _MAX_DEPTH:
        return False
    toks = [t for t in _EXPR_TOKEN.findall(expr) if not t.isspace()]
    # "call", "group", "list" (after IN), "cast" (CAST/TRY_CAST before its AS type), "between",
    # or the phase of an open CASE
    stack: list[str] = []
    want = True  # expecting an operand
    closed = ""  # what the last ")" closed: a stack kind, "within" or "over"
    # Predicate state per scope (preds[0] top level, preds[k] inside stack[k - 1]), low bits
    # (& 3): 0 none, 1 after BETWEEN ... AND (its high operand may still grow: a BETWEEN 1 AND
    # 2 + 3), 2 after IS [NOT] NULL or a group closing over a predicate. AND, OR, a comma or a
    # CASE keyword resets them. A predicate is never IS's or BETWEEN's operand, nor (2) another
    # operator's. Flag 4: AND, OR, a comparison or NOT joined this scope, so a group over it is
    # a predicate too ((a IS NULL OR b = 1) IS NULL, (b = 1) IS NULL, (NOT a) IS NULL); a
    # BETWEEN bound, low or high, with a comparison or NOT fails closed. Flag 8: this group is an operator's operand (1 + (...)).
    # Flag 16: a comparison joined this operand chain since the last AND, OR, comma or CASE
    # keyword, so no IS, BETWEEN or other comparison may follow (a = 1 IS NULL, a = 1 = 2).
    preds = [0]
    i = 0
    while i < len(toks):
        tok, low = toks[i], toks[i].lower()
        prev = toks[i - 1].lower() if i else ""
        nxt = toks[i + 1].lower() if i + 1 < len(toks) else ""
        name = tok.startswith("[") or (_expr_word(tok) and low not in _RESERVED)
        if want:
            if prev == "in" and tok != "(":  # IN takes a parenthesized list only: not Alpha IN Beta
                return False
            if prev == ".":  # t.Col, t.[Col], COUNT(t.*)
                if tok == "*":
                    # COUNT's whole argument: COUNT( name[.name...] . * ) only; not (t.*), SUM(t.*),
                    # COUNT(Beta+t.*), COUNT(-t.*)
                    j = i - 2  # the parts after each earlier "." were already checked as names
                    while j >= 2 and toks[j - 1] == ".":
                        j -= 2
                    if not (nxt == ")" and stack[-1:] == ["count"] and j >= 2 and toks[j - 1] == "(" and (
                            toks[j - 2].lower() == "count" and (j < 3 or toks[j - 3] != ".")) and (
                            toks[j].startswith("[") or (
                                _expr_word(toks[j]) and toks[j].lower() not in _RESERVED))):
                        return False
                elif not name:
                    return False
                want = False
            elif tok in ("+", "-", "~") or low == "not" or (
                    low in ("distinct", "all") and prev == "(" and stack[-1:] in (["call"], ["count"])):
                if low == "not":  # (NOT a) IS NULL: a negation is a predicate
                    if preds[-1] & 3 == 1:  # a BETWEEN 1 AND NOT b: a negation is no high bound
                        return False
                    # NOT starts a predicate only: never an arithmetic, comparison or unary
                    # operator's operand (1 + NOT a, -NOT a, ~NOT a, a = NOT b)
                    if prev in ("+", "-", "~") or prev in _BINARY_OPS - {"and", "or"}:
                        return False
                    preds[-1] |= 4
            elif len(tok) == 1 and unicodedata.category(tok) == "Sc":
                # $5, $-5: prefix of an amount; a bare $ is a money literal of 0
                want = bool(nxt) and nxt[0] in "0123456789.+-"
            elif tok == "(":
                # a IN (1, 2) takes a comma list; any other group is one expression, so
                # (Alpha, Beta), ((Alpha, Beta)) and COALESCE((Alpha, Beta), 1) fail closed
                stack.append("list" if prev == "in" else "group")
                # NOT, AND, OR, a comma or a CASE keyword may take a predicate group; others not
                preds.append(8 if prev in _BINARY_OPS - {"and", "or"} or prev == "~" else 0)
            elif low == "case":
                stack.append("case")
                preds.append(0)
            elif low == "when" and prev == "case" and stack[-1:] == ["case"]:
                stack[-1] = "when"
            elif tok == ")" and prev == "(" and stack[-1:] == ["call"] and (
                    toks[i - 2].lower() not in _RESERVED_CALLS):  # GETDATE(); not COALESCE(), LEFT()
                closed = stack.pop()
                preds.pop()
                want = False
            elif tok == "*" and prev == "(" and nxt == ")" and stack[-1:] == ["count"] and (
                    toks[i - 2].lower() == "count" and (i < 3 or toks[i - 3] != ".")):  # COUNT(*); not (*), SUM(*), dbo.COUNT(*)
                want = False
            elif name or low == "null" or low in _RESERVED_OPERANDS or tok[0] in "0123456789" or (
                    tok[0] == "." and len(tok) > 1) or (
                    low in _RESERVED_CALLS and nxt == "("):  # LEFT(a, 1); not LEFT.Beta
                # An exponent with no digits (1e, 1e+, .5E-) is never an operand: 1e+ + Beta,
                # 1e + [Beta] fail closed; 1e2+Beta, 1e+2+Beta stay valid. Not hex (0xE).
                if re.fullmatch(r"(?:[0-9]+\.?[0-9]*|\.[0-9]+)e[+-]?", tok, re.I):
                    return False
                want = False
            else:
                return False
        elif low in ("between", "is") and (preds[-1] & 19 or stack[-1:] == ["between"]):
            # a IS NULL IS NULL, a BETWEEN 1 AND 2 BETWEEN 3 AND 4, a BETWEEN b IS NULL AND 1,
            # (a IS NULL) IS NULL, a BETWEEN 1 AND IIF(c IS NULL, 1, 2) IS NULL, a = 1 IS NULL
            return False
        elif low == "between":  # x BETWEEN lo AND hi: the AND is owed before the expression may end
            stack.append("between")
            preds.append(0)
            want = True
        elif low == "and" and stack[-1:] == ["between"]:
            stack.pop()
            if preds.pop():  # a BETWEEN (b IS NULL) AND 1: a grouped predicate is no low bound
                return False
            preds[-1] = preds[-1] & ~3 | 1
            want = True
        elif low == "is":  # IS [NOT] NULL only: not Beta IS Gamma, Beta IS NOT Gamma
            i += 2 if nxt == "not" else 1
            if i >= len(toks) or toks[i].lower() != "null":
                return False
            preds[-1] = preds[-1] & ~3 | 2
        elif low == "as" and stack[-1:] == ["cast"]:  # CAST(a AS int); not (a AS x), COALESCE(a AS b, 1)
            # The type is one name with an optional (max), (n) or (p, s), then CAST's ")":
            # not CAST(a AS 1), CAST(a AS int + 1), TRY_CAST(a AS (b+c)).
            i += 1
            if i >= len(toks) or not (toks[i].startswith("[") or (
                    toks[i][0] not in "@#" and _expr_word(toks[i]) and toks[i].lower() not in _RESERVED)):
                return False
            i += 1
            if toks[i:i + 1] == ["("]:
                # At most three argument tokens then ")": look no further, so a long tail
                # (repeated CASTs) is never copied or scanned per CAST.
                window = toks[i + 1:i + 5]
                if ")" not in window:
                    return False
                args = window[:window.index(")")]
                digits = [a.isascii() and a.isdigit() for a in args[::2]]
                if not (len(args) == 1 and args[0].lower() == "max") and not (
                        len(args) in (1, 3) and all(digits) and args[1::2] in ([], [","])):
                    return False
                i += len(args) + 2
            if toks[i:i + 1] != [")"]:
                return False
            closed = stack.pop()
            preds.pop()
        elif low == "collate":
            # Beta COLLATE Latin1_General_CI_AS: exactly one plain collation name, never an
            # operand (COLLATE 1, COLLATE NULL, COLLATE (Gamma+1)), a bracket or a name part.
            # A finished predicate takes none: a IS NULL COLLATE x, (a = 1) COLLATE x.
            if preds[-1] & 3 == 2:
                return False
            i += 1
            if i >= len(toks) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", toks[i]) or (
                    toks[i].lower() in _RESERVED or toks[i + 1:i + 2] in (["."], ["("])):
                return False
        elif low in _BINARY_OPS:
            # OR binds looser than BETWEEN, so an OR before the owed AND at the same level
            # splits the BETWEEN (Beta BETWEEN 1 OR 5 AND Gamma); inside a group it is an operand
            if low == "or" and stack[-1:] == ["between"]:
                return False
            if low in ("and", "or"):
                preds[-1] = preds[-1] & 8 | 4
            elif preds[-1] & 3 == 2:  # a IS NULL + 1, (a IS NULL) = 1
                return False
            elif low in _COMPARISON_OPS:  # (b = 1) IS NULL: a comparison is a predicate
                # a BETWEEN 1 AND b = 2: a comparison is no high bound; a = 1 = 2,
                # a = 1 LIKE b: nor another comparison's operand
                if preds[-1] & 3 == 1 or preds[-1] & 16:
                    return False
                preds[-1] |= 20
            want = True
        elif low == "not" and nxt in ("in", "like", "between"):
            pass  # x NOT IN (...): NOT joins the operator after it
        elif tok == ".":
            if not (toks[i - 1].startswith("[") or _EXPR_WORD.fullmatch(toks[i - 1])) or prev in _RESERVED:
                return False
            want = True
        elif tok == "(":  # a call: only right after a name
            if not (toks[i - 1].startswith("[") or _EXPR_WORD.fullmatch(toks[i - 1])) or (
                    prev in _RESERVED - _RESERVED_CALLS):
                return False
            stack.append("cast" if prev in ("cast", "try_cast") else "count" if prev == "count" and (i < 2 or toks[i - 2] != ".") else "call")
            preds.append(0)
            want = True
        elif tok in (")", ","):
            # CAST takes no comma and closes only after its AS type.
            if not stack or stack[-1] not in (("call", "count", "group", "list") if tok == ")" else ("call", "list")):
                return False
            if tok == ")":
                closed = stack.pop()
                # A group over a predicate is one: (a IS NULL) IS NULL, (a OR b) IS NULL; a
                # call's value is not. 1 + (a IS NULL), a BETWEEN 1 AND (b OR c) fail closed.
                inner = preds.pop()
                if inner & 7 and closed == "list":  # a IN (b IS NULL), a IN (1, (b = 2)): no predicate element
                    return False
                if inner & 7 and closed == "group":
                    if inner & 8 or preds[-1] & 3 == 1:
                        return False
                    preds[-1] = preds[-1] & ~3 | 2
                elif closed == "list":  # a IN (1) + 1, a IN (1) IS NULL: the list ends the predicate
                    preds[-1] = preds[-1] & ~3 | 2
            else:
                if preds[-1] & 7 and stack[-1] == "list":  # a IN (b = 1, 2), a IN (NOT b, 2)
                    return False
                want = True
                preds[-1] = 0
        elif low in ("when", "then", "else", "end"):
            if not stack or low not in _CASE_NEXT.get(stack[-1], ()):
                return False
            preds[-1] = 0
            if low == "end":
                stack.pop()
                preds.pop()
            else:
                stack[-1] = low
                want = True
        elif low == "over" or (low == "within" and nxt == "group"):
            # ROW_NUMBER() OVER (...), f(x) WITHIN GROUP (...) OVER (...): only right after a
            # call, one of each; each window item must be complete
            if prev != ")" or closed not in (("call", "count", "within") if low == "over" else ("call", "count")):
                return False
            closed = low
            i += 1 if low == "over" else 2
            if i >= len(toks) or toks[i] != "(":
                return False
            opened, depth = i, 0
            while i < len(toks):
                depth += toks[i] == "("
                depth -= toks[i] == ")"
                if depth == 0:
                    break
                i += 1
            if depth or not _window_complete(
                    toks[opened + 1:i], within=low == "within", level=level + len(stack) + 1):
                return False
        else:
            return False
        if level + len(stack) > _MAX_DEPTH:
            return False
        i += 1
    return not want and not stack


def _window_complete(body: list[str], within: bool = False, level: int = 0) -> bool:
    """True when every PARTITION BY / ORDER BY item of an OVER or WITHIN GROUP body is complete.

    A trailing ASC/DESC is allowed per ORDER BY item only. PARTITION BY, ORDER BY and a
    ROWS/RANGE frame come at most once each, in that order; the frame needs ORDER BY and must
    be complete (ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW). A WITHIN GROUP body is
    exactly one ORDER BY. Text before the first clause (a named window) fails closed.
    """
    items: list[tuple[str, list[str]]] = []  # (clause, item tokens)
    cur = None
    seen = ""  # last clause seen: "", "partition" or "order"
    depth = k = 0
    while k < len(body):
        tok, low = body[k], body[k].lower()
        if depth == 0 and low in ("partition", "order") and k + 1 < len(body) and body[k + 1].lower() == "by":
            # ORDER BY twice, PARTITION BY twice, after ORDER BY or in WITHIN GROUP
            if seen == "order" or seen == low or (within and low == "partition"):
                return False
            seen = low
            if cur is not None:
                items.append(cur)
            cur = (low, [])
            k += 2
            continue
        if depth == 0 and low in ("rows", "range"):
            frame = " ".join(body[k:]).lower()
            if within or seen != "order" or not _FRAME.fullmatch(frame):
                return False
            # Offsets are bigint row counts; a longer one fails closed before int() could raise.
            nums = [n.lstrip("0") or "0" for n in re.findall(r"[0-9]+", frame)]
            if any(len(n) > 19 or int(n) > 2**63 - 1 for n in nums):
                return False
            # Same-direction offsets: the end lies no further back (or forward) than the start.
            offsets = re.fullmatch(r"rows between [0-9]+ (preceding|following) and [0-9]+ \1", frame)
            if offsets:
                start, end = int(nums[0]), int(nums[1])
                if (end > start) if offsets[1] == "preceding" else (end < start):
                    return False
            break
        if cur is None:
            return False
        if depth == 0 and tok == ",":
            items.append(cur)
            cur = (cur[0], [])
        else:
            depth += tok == "("
            depth -= tok == ")"
            cur[1].append(tok)
        k += 1
    if cur is not None:
        items.append(cur)
    if within and seen != "order":  # WITHIN GROUP (), WITHIN GROUP needs its ORDER BY
        return False
    for clause, item in items:
        if clause == "order" and item and item[-1].lower() in ("asc", "desc"):
            item = item[:-1]
        if not _expr_complete(" ".join(item), level):
            return False
    return True


def _select_list(sql: str) -> list[str]:
    """Return all projection names or none if any output is ambiguous."""
    match = _SELECT.search(sql)
    if not match:
        return []
    cols = match.group("cols")
    if "'" in cols or '"' in cols or "--" in cols or "/*" in cols:
        return []
    cols = re.sub(r"^\s*(?:(?:distinct|all)\b\s*)?", "", cols, flags=re.I)
    if re.match(r"top\b", cols, re.I):
        # Consume the whole TOP clause, decimal operand included; a parameterized
        # or other TOP, or a decimal operand without PERCENT, fails closed.
        top = re.match(r"top\s*(?:(?P<n>[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?![\w.])|\(\s*(?P<p>[0-9]+(?:\.[0-9]*)?|\.[0-9]+)\s*\))"
                       r"(?P<pct>\s*\bpercent\b)?(?:\s*\bwith\s+ties\b)?\s*", cols, re.I)
        if not top or ("." in (top["n"] or top["p"]) and not top["pct"]):
            return []
        cols = cols[top.end():]
    names = []
    start = depth = 0
    alias_at = None
    # Consume bracketed identifiers intact, including commas and AS text. AS is a whole
    # token only: never the tail of an identifier like Price$AS, @AS or #AS.
    for token in re.finditer(r"\[[^\[\]]+\]|[\[\](),]|(?<![\w@#$])as(?![\w@#$])", cols + ",", re.I):
        value = token.group()
        if value in ("[", "]"):
            return []
        if value == "(":
            depth += 1
        elif value == ")":
            depth -= 1
            if depth < 0:
                return []
        elif depth == 0 and value.lower() == "as":
            if alias_at is not None:
                return []
            alias_at = token.start()
        elif depth == 0 and value == ",":
            if alias_at is None:
                column = _SQL_COLUMN.fullmatch(cols[start:token.start()].strip())
                # An unbracketed reserved word is never a bare alias or name part (Beta AND,
                # NOT.Beta); [AND], [NOT].Beta are.
                if not column or any(word.lower() in _RESERVED
                                     for word in re.findall(r"\[[^\[\]]+\]|\w+", column.group())
                                     if not word.startswith("[")):
                    return []
                name = column["alias"] or column["column"]
            else:
                expr = cols[start:alias_at].strip()
                name = cols[alias_at + 2:token.start()].strip()
                # An unbracketed operator word is no alias either (Alpha AS AND); [AND] is.
                if (not expr or expr.endswith("*") or not re.fullmatch(_SQL_ID, name, re.I)
                        or name.lower() in _RESERVED):
                    return []
                if not _expr_complete(expr):
                    return []
                inner = expr
                for _ in range(_MAX_DEPTH + 1):  # -+(1), -(+(1)), ~(1): peel unary ops and parens to a fixpoint
                    prev, inner = inner, re.sub(r"^(?:[+~-]\s*)+", "", _unwrap_parens(inner))
                    if inner == prev:
                        break
                else:
                    return []
                if not inner or inner.endswith("*"):  # (*), ((t.*)) are wildcards too
                    return []
                # Money symbols: any Unicode currency symbol (category Sc) is
                # folded to $; thousands groups like 1,234.56.
                # A bare symbol ($, ($)) is a T-SQL money literal of 0 too.
                inner = "".join("$" if unicodedata.category(ch) == "Sc" else ch for ch in inner)
                if re.fullmatch(r"null|true|false|0x[0-9a-f]*|\$\s*(?:[+-]\s*)?|"
                                r"(?:\$\s*(?:[+-]\s*)?)?"
                                r"(?:[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]*)?|[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
                                r"(?:e[+-]?[0-9]*)?",  # 1e and 1e+ are literals too
                                inner, re.I):
                    return []
            names.append(name[1:-1] if name.startswith("[") else name)
            start = token.end()
            alias_at = None
    return names if depth == 0 else []


def native_sql(ws, project) -> dict:
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
    queries = []
    for table in model.tables.values():
        for part in table.partition_nodes:
            doc = model.docs.get(part.file)
            if doc is None:
                continue
            reg = next((r for r in doc.regions_for(part) if r.kind == "m"), None)
            if reg is None:
                continue
            text = doc.text[reg.start:reg.end]
            sig = lexers.significant(lexers.lex_m(text))
            native_candidates = _call_candidates(sig, {"NativeQuery", "Value.NativeQuery"})
            db_candidates = _call_candidates(sig, {"Sql.Database"})
            if not native_candidates and not db_candidates:
                continue
            item = {"table": table.name, "partition": part.name}
            sql = _native_query_sql(text, native_candidates)
            body = "" if sql is None else sql[1]
            if (sql is None or sql[0] == "«" or '"' in body or "#(" in body
                    or TOKEN_RE.search(body) or not re.match(r"(?i)\s*select\b", body)):
                item["status"] = "OPAQUE"
            else:
                item["status"] = "PARSED"
                item["columns"] = _select_list(body)
            db = _sql_database(text, db_candidates)
            if db and not TOKEN_RE.search(db[0]) and not TOKEN_RE.search(db[1]):
                item["server"] = _key(ws, db[0])
                item["database"] = _key(ws, db[1])
            elif db:
                item["server"] = "OPAQUE"
                item["database"] = "OPAQUE"
            queries.append(item)
    return {"verb": "lineage", "native_sql": queries}


def _mapping(ws, project):
    report = mlineage.run(ws, project)
    rows = []
    for table in report.get("tables") or []:
        for item in table.get("columns") or []:
            rows.append({"table": table.get("table"), **item})
    return rows


def from_source(ws, project, table: str, column: str) -> dict:
    rows = [r for r in _mapping(ws, project)
            if r.get("table", "").lower() == table.lower() and str(r.get("source", "")).lower() == column.lower()]
    trees = []
    for row in rows[:5]:
        ref = f"'{row['table']}'[{row['column']}]"
        try:
            trees.append(unused.lineage(ws, project, ref, "down", 4))
        except PbzError:
            trees.append({"object": ref, "status": "NOT_FOUND"})
    return {"verb": "lineage", "from_source": {"table": table, "column": column},
            "columns": [{"table": r["table"], "column": r["column"], "origin": r.get("origin")} for r in rows],
            "trees": trees, "trees_total": len(rows), "trees_truncated": len(rows) > 5}


def impact(ws, project, source: str, mode: str, new_name: str | None = None) -> dict:
    rows = [r for r in _mapping(ws, project) if str(r.get("source", "")).lower() == source.lower()
            or source.lower() in str(r.get("origin", "")).lower()]
    objects = []
    for row in rows[:8]:
        ref = f"'{row['table']}'[{row['column']}]"
        dependents, visuals = [], []
        try:
            tree = unused.lineage(ws, project, ref, "down", 3)
        except PbzError:
            objects.append({"column": ref, "origin": row.get("origin"),
                            "dependents": [], "visuals": [], "lineage": "UNAVAILABLE",
                            "dependents_total": 0, "visuals_total": 0,
                            "dependents_truncated": False, "visuals_truncated": False,
                            "lineage_truncated": False})
            continue
        for node in (tree or {}).get("trees") or []:
            _dependents(node, dependents, visuals)
        objects.append({"column": ref, "origin": row.get("origin"),
                        "dependents": dependents[:12], "visuals": visuals[:12],
                        "dependents_total": len(dependents), "visuals_total": len(visuals),
                        "dependents_truncated": len(dependents) > 12, "visuals_truncated": len(visuals) > 12,
                        "lineage_truncated": bool((tree or {}).get("trees_truncated")
                                                   or (tree or {}).get("hits_truncated"))})
    steps = sorted({str(r.get("origin")) for r in rows if r.get("origin")})
    out = {"verb": "impact", "action": mode, "source_column": source, "columns": objects,
           "steps": steps[:20], "columns_total": len(rows), "columns_truncated": len(rows) > 8,
           "steps_total": len(steps), "steps_truncated": len(steps) > 20}
    if mode == "rename":
        out["to"] = new_name
    return out


def openlineage(ws, project, path: str) -> dict:
    if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", path or ""):
        raise PbzError("REFUSED", "OpenLineage output is a local file")
    rows = _mapping(ws, project)
    sql = native_sql(ws, project)
    inputs = []
    by_table: dict[str, list] = {}
    for row in rows:
        by_table.setdefault(row.get("table") or "", []).append(row.get("column"))
    for name, cols in sorted(by_table.items()):
        if not name:
            continue
        inputs.append({"namespace": "pbz", "name": name,
                       "facets": {"schema": {"fields": [{"name": c} for c in cols if c]}}})
    for query in sql["native_sql"]:
        if query.get("server"):
            inputs.append({"namespace": query["server"], "name": query.get("database", "OPAQUE"),
                           "facets": {"schema": {"fields": [{"name": c} for c in query.get("columns") or []]}}})
    event = {"eventType": "COMPLETE", "eventTime": "1970-01-01T00:00:00Z", "producer": "pbz",
             "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json",
             "run": {"runId": str(uuid.uuid4())},
             "job": {"namespace": "pbz", "name": project.name},
             "inputs": inputs, "outputs": [{"namespace": "pbz", "name": project.name}]}
    write_text(path, json.dumps(event) + "\n", root=_workspace_root(ws))
    return {"verb": "lineage", "format": "openlineage", "file": os.path.basename(path),
            "inputs": len(inputs)}
