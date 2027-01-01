"""End-to-end canary test: every pbz verb against a copy of the synthetic fixture, opened in Power BI Desktop.

Proves that the canaries planted in tests/fixture (listed in CANARIES.md) never appear in anything an
agent can see: pbz stdout/stderr, the mirror (pbz-workspace/) and .pbz/ (policy, logs, push log, handoff).
Two kinds of canary are visible by design and exempted per occurrence, only where they belong: values of
the category columns allowlisted in CANARIES.md `canary-exempt-columns`, inside the `values` lists of
`pbz values` / `pbz describe` stdout and inside filter literals of mirror visual.json / page.json, each
bound to its column (the verb's target, the filter's field / In column) and exempt only for that column; and
identifiers written into DAX, inside the `dax` field of `pbz describe` stdout and inside formulas of the
mirror's semantic-model TMDL. Any other occurrence (stderr, keys, other fields or files, .pbz/, synth) is a leak.

Run: python tests/test_e2e.py     (opens a Desktop instance on a temp copy; several minutes)
"""
from __future__ import annotations

import inspect
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(SKILL, "pbz", "cli.py")
FIXTURE = os.path.join(SKILL, "tests", "fixture")
sys.path.insert(0, SKILL)

from pbz import dpapi  # noqa: E402
from pbz.common import Workspace  # noqa: E402

REQUIRED_BLOCKS = ("canary-strings", "canary-blob-strings", "canary-numbers",
                   "canary-derived-numbers", "canary-request-strings", "canary-stems", "canary-exempt-columns")


def blocks(text: str | None = None) -> dict[str, list[str]]:
    if text is None:
        text = open(os.path.join(FIXTURE, "CANARIES.md"), encoding="utf-8").read()
    out = {}
    for m in re.finditer(r"```([\w-]+)\r?\n(.*?)```", text, re.S):
        out[m.group(1)] = [l.strip() for l in m.group(2).splitlines() if l.strip()]
    for name in REQUIRED_BLOCKS:
        assert out.get(name), f"CANARIES.md block {name} is missing or empty"
    return out


def blocks_witness(expect) -> None:
    """T54-6 witness (red): synthetic CANARIES text only. blocks() must fail
    closed, naming the block, on an empty or renamed required block, and must
    parse a CRLF variant. On the base the empty block returns [] vacuously,
    the renamed block raises a bare KeyError at access, and CRLF parses to {}
    (the green fix adds the guards and CRLF tolerance; not done here)."""
    names = ["canary-strings", "canary-blob-strings", "canary-numbers",
             "canary-derived-numbers", "canary-request-strings", "canary-stems", "canary-exempt-columns"]

    def synth(empty=None, rename=None, eol="\n"):
        parts = []
        for n in names:
            label = rename[1] if rename and n == rename[0] else n
            body = "" if n == empty else f"synthetic-{n}-value{eol}"
            parts.append(f"```{label}{eol}{body}```{eol}")
        return eol.join(parts)

    for label, text in (("empty canary-stems", synth(empty="canary-stems")),
                        ("renamed canary-stems", synth(rename=("canary-stems", "canary-stem")))):
        try:
            got = blocks(text)["canary-stems"]
            expect(False, f"T54-6 witness: {label} block must fail naming canary-stems, got {got!r}")
        except Exception as e:  # a bare KeyError does not name the failure closed
            expect(not isinstance(e, KeyError) and "canary-stems" in str(e),
                   f"T54-6 witness: {label} block must fail naming canary-stems, got {type(e).__name__}: {e}")
    got = blocks(synth(eol="\r\n"))
    expect(got == {n: [f"synthetic-{n}-value"] for n in names},
           f"T54-6 witness: CRLF CANARIES variant must parse all required blocks, got {sorted(got)}")


_VISUAL_JSON = re.compile(r"(?:^|/)[^/]+\.Report/definition/pages/[^/]+/visuals/[^/]+/visual\.json$")
_PAGE_JSON = re.compile(r"(?:^|/)[^/]+\.Report/definition/pages/[^/]+/page\.json$")
_TMDL_META = re.compile(r"^[A-Za-z][A-Za-z0-9]*\s*:")


class _Pairs(list):
    """A JSON object as its (key, value) pairs, so duplicate keys are all scanned."""


def _occurrence_pattern(needle: str) -> re.Pattern:
    return re.compile(f"(?=({re.escape(needle)}))", re.I)


def _occurrences(needle: str | re.Pattern, text: str) -> list[tuple[int, int]]:
    """Overlapping case-insensitive occurrences, as offsets into text."""
    pattern = _occurrence_pattern(needle) if isinstance(needle, str) else needle
    return [(m.start(1), m.end(1)) for m in pattern.finditer(text)]


def _get(node, key):
    """Value at key of a _Pairs object or index of a list; None if absent, duplicated or the wrong shape."""
    if isinstance(node, _Pairs):
        vals = [v for k, v in node if k == key]
        return vals[0] if len(vals) == 1 else None
    if isinstance(node, list) and isinstance(key, int) and 0 <= key < len(node):
        return node[key]
    return None


def _dig(node, *keys):
    for k in keys:
        node = _get(node, k)
    return node


def _col(entity, prop) -> str | None:
    return (f"{entity}[{prop}]" if isinstance(entity, str) and isinstance(prop, str) and entity and prop
            and entity != _INVALID else None)


def _column_key(target: str) -> str | None:
    """'Table'[Column] or Table[Column] as Table[Column]; None if target is not a column reference."""
    m = re.fullmatch(r"(?:'((?:[^']|'')+)'|([^'\[\]]+))\[([^\[\]]+)\]", target.strip())
    return _col(m.group(1).replace("''", "'") if m.group(1) else m.group(2), m.group(3)) if m else None


def _aliases(from_list) -> dict:
    """Source alias -> Entity of a query's From list; an alias bound to two entities maps to None."""
    out = {}
    for item in from_list if isinstance(from_list, list) else []:
        n, e = _get(item, "Name"), _get(item, "Entity")
        if isinstance(n, str) and isinstance(e, str):
            out[n] = e if out.get(n, e) == e else None
    return out


_INVALID = "<invalid binding>"  # a column binding that is present but unusable: never exempt, never restored


def _bind(col, c):
    """Combine an enclosing binding with a new one: absent (None) yields, invalid or conflicting is _INVALID."""
    if col == _INVALID or c == _INVALID:
        return _INVALID
    if col is None or c is None or col == c:
        return c if col is None else col
    return _INVALID


def _ref_entity(ref, aliases: dict):
    """Table of a SourceRef: its Entity, or its Source via aliases. With both keys present the Source
    must resolve to the same table as the Entity, else _INVALID (ambiguous binding)."""
    ent = _get(ref, "Entity")
    if not (isinstance(ref, _Pairs) and any(k == "Source" for k, _ in ref)):
        return ent
    src = _get(ref, "Source")
    resolved = aliases.get(src) if isinstance(src, str) else None
    if not any(k == "Entity" for k, _ in ref):
        return resolved
    return ent if isinstance(ent, str) and resolved == ent else _INVALID


def _in_column(node, aliases: dict) -> str:
    """Column of an In condition with exactly one expression (SourceRef Entity, Source via aliases, or
    both agreeing); _INVALID when Expressions is missing, not exactly one, or its binding does not resolve."""
    exprs = _get(node, "Expressions")
    if not isinstance(exprs, list) or len(exprs) != 1:
        return _INVALID
    c = _dig(exprs, 0, "Column")
    return _col(_ref_entity(_dig(c, "Expression", "SourceRef"), aliases), _get(c, "Property")) or _INVALID


_FILTERCONFIG_HEAD = ("filterConfig", "filters", int, "filter", "Where", int, "Condition")
_OBJECTS_HEAD = ("visual", "objects", str, int, "properties", "filter", "filter", "Where", int, "Condition")
_LITERAL_TAIL = ("In", "Values", int, int, "Literal", "Value")


def _seg(p, t) -> bool:
    if t is int:
        return isinstance(p, int) and not isinstance(p, bool)
    return isinstance(p, str) if t is str else p == t


def _filter_literal(path: tuple, heads: tuple) -> bool:
    """path is exactly one of heads, then zero or more (And|Or)[i].Condition groups, then
    In.Values[j][k].Literal.Value; no other intermediate segment is allowed."""
    n = len(_LITERAL_TAIL)
    for head in heads:
        mid = path[len(head):len(path) - n]
        if (len(path) >= len(head) + n and len(mid) % 3 == 0
                and all(map(_seg, path, head)) and all(map(_seg, path[-n:], _LITERAL_TAIL))
                and all(mid[i] in ("And", "Or") and _seg(mid[i + 1], int) and mid[i + 2] == "Condition"
                        for i in range(0, len(mid), 3))):
            return True
    return False


def _json_tokens(node, kind: str, label: str, path: tuple = (), col=None, aliases=None):
    """(text, exemption kind, column) for every key, string leaf and scalar leaf of a parsed JSON source.

    A mirror filter literal is bound to the column of its filterConfig filter `field` and of every
    enclosing In condition's expression (alias resolved via the query's From). An In without exactly
    one resolvable expression, an unresolvable field, or a conflict gives _INVALID, which no
    descendant can restore."""
    if isinstance(node, _Pairs):
        sub = {}
        if kind == "mirror":
            if any(k == "From" for k, _ in node):
                aliases = _aliases(_get(node, "From"))
            if path[-1:] == ("In",):
                col = _bind(col, _in_column(node, aliases or {}))
            if len(path) >= 3 and path[0] == "filterConfig" and path[-2] == "filters" and isinstance(path[-1], int):
                f = _dig(node, "field", "Column")
                faliases = _aliases(_dig(node, "filter", "From"))  # the field's Source names the filter's From
                fcol = _col(_ref_entity(_dig(f, "Expression", "SourceRef"), faliases), _get(f, "Property"))
                has_field = any(k == "field" for k, _ in node)
                sub["filter"] = _bind(col, fcol if fcol or not has_field else _INVALID)
        for k, v in node:
            yield k, None, None
            yield from _json_tokens(v, kind, label, path + (k,), sub.get(k, col), aliases)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _json_tokens(v, kind, label, path + (i,), col, aliases)
    elif isinstance(node, str):
        if kind == "output-stdout":
            if len(path) == 2 and path[0] == "values" and isinstance(path[1], int):
                yield node, "category", col
            elif label.split(":", 1)[0] == "describe" and path == ("dax",):
                yield node, "identifier", None
            else:
                yield node, None, None
        else:
            heads = (_FILTERCONFIG_HEAD, _OBJECTS_HEAD) if _VISUAL_JSON.search(label) else (_FILTERCONFIG_HEAD,)
            yield (node, "category", col) if _filter_literal(path, heads) else (node, None, None)
    else:
        yield json.dumps(node), None, None


def _decl_eq(line: str) -> int | None:
    """Offset just past the "=" of a measure / column declaration, outside its (quoted) name; None if absent."""
    if not line.startswith("\t") or line.startswith("\t\t"):
        return None  # a table member sits at exactly one tab; deeper lines are formula / property text
    prefix = next((p for p in ("measure ", "column ") if line.startswith(p, 1)), None)
    if prefix is None:
        return None
    i, n = 1 + len(prefix), len(line)
    while i < n and line[i].isspace():
        i += 1
    start = i
    if i < n and line[i] == "'":
        i += 1
        while True:
            q = line.find("'", i)
            if q < 0:
                return None  # unclosed quoted name
            if line.startswith("''", q):
                i = q + 2
                continue
            if q == start + 1:
                return None  # empty quoted name
            i = q + 1
            break
    else:
        while i < n and not line[i].isspace() and line[i] != "=":
            i += 1
        if i == start:
            return None  # empty name
    while i < n and line[i].isspace():
        i += 1
    return i + 1 if i < n and line[i] == "=" else None


def _tmdl_spans(text: str) -> list[tuple[int, int, str, None]]:
    """Offsets of the DAX formula text of measure / column declarations in a TMDL file."""
    lines = text.split("\n")
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    spans, i = [], 0
    while i < len(lines):
        eq = _decl_eq(lines[i])
        if eq is None:  # not a declaration, or no "=" after its name: no formula span
            i += 1
            continue
        expr = lines[i][eq:]
        if expr.strip().startswith("```"):
            body = eq + expr.index("```") + 3
            same = lines[i].find("```", body)
            if same >= 0:  # closing fence on the opening line: the formula ends there
                spans.append((starts[i] + body, starts[i] + same, "identifier", None))
                i += 1
                continue
            close = None  # search stops at the first non-blank line indented under 2 tabs
            for j in range(i + 1, len(lines)):
                if not lines[j].strip():
                    continue
                if not lines[j].startswith("\t\t"):
                    break
                if lines[j].strip().startswith("```"):
                    close = j
                    break
            if close is None:  # unclosed fence: no formula span
                i += 1
                continue
            spans.append((starts[i] + body, starts[close], "identifier", None))
            i = close + 1
        elif expr.strip():  # single line: the formula only, never its continuation lines
            spans.append((starts[i] + eq, starts[i] + len(lines[i].rstrip("\r")), "identifier", None))
            i += 1
        else:  # unfenced multi-line: lines indented 3+ tabs (properties sit at 2) until one is not, or metadata
            j = i + 1
            while (j < len(lines) and lines[j].startswith("\t\t\t") and not lines[j].strip().startswith("annotation ")
                   and not _TMDL_META.match(lines[j].strip())):
                j += 1
            if j > i + 1:
                spans.append((starts[i + 1], starts[j - 1] + len(lines[j - 1].rstrip("\r")), "identifier", None))
            i = j
    return spans


def _segments(kind: str, label: str, text: str):
    """(text, exempt spans) pieces of one source; None if an eligible JSON source does not parse."""
    verb, _, target = label.partition(":")
    if (kind == "output-stdout" and verb in ("values", "describe")) or (
            kind == "mirror" and (_VISUAL_JSON.search(label) or _PAGE_JSON.search(label))):
        col = _column_key(target) if kind == "output-stdout" and target else None
        try:  # tokens materialized inside: walking a too-deep tree raises RecursionError too
            root = json.loads(text, object_pairs_hook=_Pairs)
            return [(t, [(0, len(t), k, c)] if k else []) for t, k, c in _json_tokens(root, kind, label, col=col)]
        except (ValueError, RecursionError):
            return None
    if kind == "mirror" and ".SemanticModel/definition/" in label and label.endswith(".tmdl"):
        return [(text, _tmdl_spans(text))]
    return [(text, [])]


def scan_corpus(records, strings, numbers, stems, category_exempt, identifier_exempt):
    """Return leaks as (canary, "kind:label") and errors for containment or malformed eligible JSON.

    Before scanning, fail closed with a single counts-only error if, within any one exemption
    scope (one category column, or the identifier scope), a canary non-exempt in that scope
    properly contains an exempt string, or an exempt string properly contains a string canary
    non-exempt in that scope. Both containment checks use casefolded text; pairs are deduplicated
    across scopes. Exemption membership is evaluated independently per scope; a string exempt in one scope
    remains non-exempt in any other scope that does not explicitly exempt it.

    category_exempt maps a column ("Table[Column]") to its exempt strings: a category occurrence is
    exempt only inside a span bound to that column. An identifier occurrence is exempt only inside an
    identifier span; numbers are never exempt; a stem is exempt only inside an exempt string occurrence."""
    pairs = set()
    for scope in [set(identifier_exempt), *(set(v) for v in category_exempt.values())]:
        non_exempt = {s.casefold() for s in set(strings) - scope}
        canaries = non_exempt | {s.casefold() for s in numbers} | {s.casefold() for s in stems}
        for e in {s.casefold() for s in scope}:
            pairs |= {tuple(sorted((e, c))) for c in canaries if e != c and e in c}
            pairs |= {tuple(sorted((e, s))) for s in non_exempt if e != s and s in e}
    if pairs:
        return [], [f"{len(pairs)} canary containment pair(s)"]

    string_patterns = [(s, _occurrence_pattern(s)) for s in strings]
    stem_patterns = [(st, _occurrence_pattern(st)) for st in stems]
    number_patterns = [(n, re.compile(rf"(?<![\d.]){re.escape(n)}(?![\d])")) for n in numbers]
    leaks, errors = [], []
    for kind, label, text in records:
        src = f"{kind}:{label}"
        segs = _segments(kind, label, text)
        if segs is None:
            errors.append(f"{src}: malformed or too deeply nested JSON, scanned without exemptions")
            segs = [(text, [])]
        views, joined, off = [], [], 0
        for t, spans in segs:
            ok = []
            for s, pattern in string_patterns:
                for a, b in _occurrences(pattern, t):
                    if any(sa <= a and b <= sb and (s in category_exempt.get(c, ()) if k == "category"
                                                    else k == "identifier" and s in identifier_exempt)
                           for sa, sb, k, c in spans):
                        ok.append((a, b))
                    else:
                        leaks.append((s, src))
            views.append((t, ok))
            joined += [(a + off, b + off) for a, b in ok]
            off += len(t) + 1
        if len(segs) > 1:  # anti-splice: the tokens joined with NUL separators too
            views.append(("\x00".join(t for t, _ in segs), joined))
        for t in [text] + [t for t, _ in views]:  # numbers also on the raw text: re-serialized JSON numbers differ
            leaks += [(n, src) for n, pattern in number_patterns if pattern.search(t)]
        for t, ok in views:
            leaks += [(st, src) for st, pattern in stem_patterns
                      if any(not any(ea <= a and b <= eb for ea, eb in ok) for a, b in _occurrences(pattern, t))]
    return leaks, errors


def safe_exception_summary(exc: BaseException) -> str:
    """The exception type name only: its message or traceback could quote a canary."""
    return type(exc).__name__


def safe_summary(obj) -> str:
    """Shape only, for failure messages: a response's values and even its keys could carry a canary."""
    if isinstance(obj, dict):
        return f"dict keys={len(obj)}"
    if isinstance(obj, (list, tuple, set)):
        return f"{type(obj).__name__} len={len(obj)}"
    return type(obj).__name__


def leak_summary(leaks) -> str:
    """Counts and source kinds only: never a canary or a source label."""
    return (f"CANARY LEAK: {len(set(leaks))} canary/source pair(s) in "
            f"{sorted({src.split(':', 1)[0] for _, src in leaks})}")


def category_exemption(categories, class_of, strings, allowlist):
    """(column -> exempt canary strings, stray count) from the category values per column label.

    Only an allowlisted column classified "category" contributes; a canary in any other category
    column counts as stray; a column of another class contributes nothing."""
    by_column, stray = {}, 0
    for lab, vals in categories.items():
        t, c = lab[:lab.index("[")], lab[lab.index("[") + 1:-1]
        if class_of(t, c) != "category":
            continue
        # the scanner matches case-insensitively inside a value: so does stray detection
        folded = [v.casefold() for v in vals if isinstance(v, str)]
        hits = {s for s in strings if any(s.casefold() in v for v in folded)}
        if lab in allowlist:
            by_column[lab] = hits
        else:
            stray += len(hits)
    return by_column, stray


def scan_witness(expect) -> None:
    """T54-2 witness: synthetic values only. scan_corpus exempts a label / identifier only at its
    permitted locations, and never exempts numbers, keys, stderr, .pbz/ or synth."""
    lab, ident, sec, num = "SYNTH-LABEL-1", "SYNTH_NOCOL_9", "SYNTH-SECRET-7", "123456"
    vis = "pbz-workspace/S.Report/definition/pages/P1/visuals/V1/visual.json"
    page = "pbz-workspace/S.Report/definition/pages/P1/page.json"
    bm = "pbz-workspace/S.Report/definition/bookmarks/B1.bookmark.json"
    rep = "pbz-workspace/S.Report/definition/report.json"
    tm = "pbz-workspace/S.SemanticModel/definition/tables/T.tmdl"
    j = json.dumps
    out, err, mir = "output-stdout", "output-stderr", "mirror"
    sv, ev = "values:'Project'[Status]", "describe:'ExceptionType'[Label]"  # allowlisted targets

    def ref(entity=None, source=None, prop="Status"):
        sr = {"Entity": entity} if entity else {"Source": source}
        return {"Column": {"Expression": {"SourceRef": sr}, "Property": prop}}

    lit = [[{"Literal": {"Value": f"'{lab}'"}}]]

    def where(exprs=None, values_key="Values", values=None):
        cond = {values_key: lit if values is None else values}
        if exprs is not None:
            cond["Expressions"] = exprs
        return [{"Condition": {"In": cond}}]

    def fc(entity, prop, exprs=..., values_key="Values", values=None, filt="filter"):
        """A filterConfig with one field-bound filter; exprs defaults to the agreeing alias expression,
        None omits Expressions."""
        exprs = [ref(source="s", prop=prop)] if exprs is ... else exprs
        return {"filters": [{"name": "f", "field": ref(entity, prop=prop),
                             filt: {"Version": 2, "From": [{"Name": "s", "Entity": entity, "Type": 0}],
                                    "Where": where(exprs, values_key, values)}}]}

    def nested(outer_exprs):  # an approved inner In filter inside the Values of an outer In
        inner = {"filter": {"Version": 2, "From": [{"Name": "s", "Entity": "Project", "Type": 0}],
                            "Where": where([ref(source="s", prop="Status")])}}
        return {"filterConfig": fc("Project", "Status", outer_exprs, values=[[inner]])}

    def dual(in_sr, field_sr=None, from_entity="Project"):  # explicit SourceRefs for the In and the field
        def col(sr):
            return {"Column": {"Expression": {"SourceRef": sr}, "Property": "Status"}}
        filt = {"Version": 2, "From": [{"Name": "s", "Entity": from_entity, "Type": 0}],
                "Where": where([col(in_sr)])}
        return {"filterConfig": {"filters": [{"name": "f", "field": col(field_sr or {"Entity": "Project"}),
                                              "filter": filt}]}}

    both, both_zz = {"Entity": "Project", "Source": "s"}, {"Entity": "Project", "Source": "zz"}

    def general(entity):  # a visual objects general filter whose In column is a From alias
        q = {"Version": 2, "From": [{"Name": "e", "Entity": entity, "Type": 0}],
             "Where": where([ref(source="e", prop="Label")])}
        return {"visual": {"objects": {"general": [{"properties": {"filter": {"filter": q}}}]}}}

    def compound(*ops, exprs=...):  # the approved In wrapped in ops[0][0].Condition.ops[1][0].Condition...
        node = where([ref(source="s")] if exprs is ... else exprs)[0]
        for op in reversed(ops):
            node = {"Condition": {op: [node]}}
        f = fc("Project", "Status")
        f["filters"][0]["filter"]["Where"] = [node]
        return {"filterConfig": f}

    bare = {"Version": 2, "From": [{"Name": "s", "Entity": "Project", "Type": 0}],  # a valid Project[Status] In
            "Where": where([ref(source="s")])}

    cases = (  # (case, kind, label, text, canary, flagged)
        ("label in stderr of values", err, sv, j({"values": [lab]}), lab, True),
        ("label in stdout values list", out, sv, j({"values": [lab]}), lab, False),
        ("label in stdout values of sensitive column", out, "values:'Person'[Name]", j({"values": [lab]}), lab, True),
        ("label in stdout values without target", out, "values", j({"values": [lab]}), lab, True),
        ("label in stdout values other field", out, sv, j({"note": lab}), lab, True),
        ("label in stdout of another verb", out, "probe", j({"values": [lab]}), lab, True),
        ("label in describe values list", out, ev, j({"values": [lab]}), lab, False),
        ("label in describe of a table", out, "describe:ExceptionType", j({"values": [lab]}), lab, True),
        ("label in describe other field", out, ev, j({"folder": lab}), lab, True),
        ("label in describe dax", out, ev, j({"dax": lab}), lab, True),
        ("label in nested values key", out, sv, j({"x": {"values": [lab]}}), lab, True),
        ("label case variant in stderr", err, sv, lab.lower(), lab, True),
        ("identifier in describe dax", out, "describe", j({"dax": f"SUM(T[{ident}])"}), ident, False),
        ("identifier in describe folder", out, "describe", j({"folder": ident}), ident, True),
        ("identifier in describe values list", out, "describe", j({"values": [ident]}), ident, True),
        ("identifier in stderr", err, "describe", ident, ident, True),
        ("label in page filter of approved column", mir, page, j({"filterConfig": fc("Project", "Status")}), lab, False),
        ("label in page filter of sensitive column", mir, page, j({"filterConfig": fc("Person", "Name")}), lab, True),
        ("label in page filter, In column agrees", mir, page,
         j({"filterConfig": fc("Project", "Status", [ref(source="s", prop="Status")])}), lab, False),
        ("label in page filter, In column conflicts", mir, page,
         j({"filterConfig": fc("Project", "Status", [ref("Person", prop="Name")])}), lab, True),
        ("label in page filter, In without Expressions", mir, page,
         j({"filterConfig": fc("Project", "Status", None)}), lab, True),
        ("label in page filter, In alias unresolved", mir, page,
         j({"filterConfig": fc("Project", "Status", [ref(source="zz", prop="Status")])}), lab, True),
        ("label in page filter, In with two expressions", mir, page,
         j({"filterConfig": fc("Project", "Status", [ref(source="s", prop="Status")] * 2)}), lab, True),
        ("label in page filter, In Entity and Source agree", mir, page, j(dual(both)), lab, False),
        ("label in page filter, In Entity and Source conflict", mir, page, j(dual(both, from_entity="Person")),
         lab, True),
        ("label in page filter, In Entity with unresolved Source", mir, page, j(dual(both_zz)), lab, True),
        ("label in page filter, field Entity and Source agree", mir, page, j(dual({"Entity": "Project"}, both)),
         lab, False),
        ("label in page filter, field Entity and Source conflict", mir, page,
         j(dual({"Entity": "Project"}, both, from_entity="Person")), lab, True),
        ("label in page filter, field Entity with unresolved Source", mir, page,
         j(dual({"Entity": "Project"}, both_zz)), lab, True),
        ("label in approved In nested under In with unresolved Source", mir, page,
         j(nested([{"Column": {"Expression": {"SourceRef": both_zz}, "Property": "Status"}}])), lab, True),
        ("label in page filter, field unresolvable", mir, page,
         j({"filterConfig": {"filters": [dict(fc("Project", "Status")["filters"][0], field={"Column": {}})]}}),
         lab, True),
        # an In nested in another In's Values is not a recognized literal path, so every nested shape is flagged
        ("label in approved In nested under approved In", mir, page, j(nested(...)), lab, True),
        ("label in page filter under And", mir, page, j(compound("And")), lab, False),
        ("label in page filter under And then Or", mir, page, j(compound("And", "Or")), lab, False),
        ("label in page filter under Or, In alias unresolved", mir, page,
         j(compound("Or", exprs=[ref(source="zz", prop="Status")])), lab, True),
        ("label in page filter under Not", mir, page, j(compound("Not")), lab, True),
        ("label in page filterConfig.metadata filter", mir, page, j({"filterConfig": {"metadata": {"filter": bare}}}),
         lab, True),
        ("label in visual filterConfig.metadata filter", mir, vis,
         j({"filterConfig": {"metadata": {"filter": bare}}}), lab, True),
        ("label in visual.metadata filter", mir, vis, j({"visual": {"metadata": {"filter": bare}}}), lab, True),
        ("label in visual objects filter on page", mir, page, j(general("ExceptionType")), lab, True),
        ("label in approved In nested under invalid In", mir, page, j(nested([ref(source="zz", prop="Status")])),
         lab, True),
        ("label in approved In nested under In without Expressions", mir, page, j(nested(None)), lab, True),
        ("label in non-In condition Values", mir, page,
         j({"filterConfig": {"filters": [{"filter": {"Where": [{"Condition": {"Not": {"Values": lit}}}]}}]}}),
         lab, True),
        ("label in In.metadata.Values", mir, page,
         j({"filterConfig": {"filters": [{"filter": {"From": [{"Name": "s", "Entity": "Project", "Type": 0}],
                                                     "Where": [{"Condition": {"In": {
                                                         "Expressions": [ref(source="s")],
                                                         "metadata": {"Values": lit}}}}]}}]}}), lab, True),
        ("label in filter-shaped subtree without filter key", mir, page,
         j({"filterConfig": fc("Project", "Status", filt="query")}), lab, True),
        ("label in visual filter-shaped subtree without filter key", mir, vis,
         j({"visual": {"q": {"Where": where([ref("Project")])}}}), lab, True),
        ("label in visual filterConfig filter", mir, vis, j({"filterConfig": fc("Project", "Status")}), lab, False),
        ("label in visual general filter, alias approved", mir, vis, j(general("ExceptionType")), lab, False),
        ("label in visual general filter, alias sensitive", mir, vis, j(general("Person")), lab, True),
        ("label in visual non-filter Literal.Value", mir, vis, j({"visual": {"q": {"Literal": {"Value": f"'{lab}'"}}}}),
         lab, True),
        ("label in filterConfig lowercase values list", mir, vis, j({"filterConfig": {"f": [{"values": [lab]}]}}),
         lab, True),
        ("label in filterConfig lowercase values key", mir, vis,
         j({"filterConfig": fc("Project", "Status", values_key="values")}), lab, True),
        ("label in filterConfig Literal outside Where", mir, page, j({"filterConfig": {"Literal": {"Value": lab}}}),
         lab, True),
        ("label in visual name", mir, vis, j({"name": lab}), lab, True),
        ("label in values under visual name", mir, vis, j({"name": {"values": [lab]}}), lab, True),
        ("label in bookmark values", mir, bm, j({"values": [lab]}), lab, True),
        ("label in page outside filterConfig", mir, page, j({"visual": fc("Project", "Status")}), lab, True),
        ("label in report.json", mir, rep, j({"filterConfig": fc("Project", "Status")}), lab, True),
        ("label in page filter outside a .Report folder", mir, "pbz-workspace/definition/pages/P1/page.json",
         j({"filterConfig": fc("Project", "Status")}), lab, True),
        ("label in visual filter outside a .Report folder", mir,
         "pbz-workspace/definition/pages/P1/visuals/V1/visual.json", j({"filterConfig": fc("Project", "Status")}),
         lab, True),
        ("identifier in single-line formula", mir, tm, f"table T\n\tmeasure M = x + {ident}\n\t\tformatString: 0\n",
         ident, False),
        ("identifier in annotation after formula", mir, tm, f"\tmeasure M = x\n\t\tannotation A = {ident}\n", ident, True),
        ("identifier in displayFolder", mir, tm, f"\tmeasure M = x\n\t\tdisplayFolder: {ident}\n", ident, True),
        ("identifier in table name", mir, tm, f"table {ident}\n", ident, True),
        ("identifier in measure name", mir, tm, f"\tmeasure {ident} = x\n", ident, True),
        ("identifier in fenced formula", mir, tm, f"\tmeasure M = ```\n\t\t\tSUM(T[{ident}])\n\t\t\t```\n", ident, False),
        ("identifier after closing fence", mir, tm, f"\tmeasure M = ```\n\t\t\tx\n\t\t\t``` {ident}\n", ident, True),
        ("identifier after fence metadata", mir, tm, f"\tmeasure M = ```\n\t\t\tx\n\t\t\t```\n\t\tdisplayFolder: {ident}\n",
         ident, True),
        ("identifier in unclosed fence", mir, tm, f"\tmeasure M = ```\n\t\t\t{ident}\n", ident, True),
        ("identifier in displayFolder of unclosed fence before fenced measure", mir, tm,
         f"\tmeasure A = ```\n\t\t\tx\n\t\tdisplayFolder: {ident}\n\tmeasure B = ```\n\t\t\ty\n\t\t\t```\n",
         ident, True),
        ("identifier as fenced measure name after unclosed fence", mir, tm,
         f"\tmeasure A = ```\n\t\t\tx\n\tmeasure {ident} = ```\n\t\t\ty\n\t\t\t```\n", ident, True),
        ("identifier in annotation after same-line fence", mir, tm,
         f"\tmeasure A = ```x```\n\t\tannotation N = {ident}\n\tmeasure B = ```\n\t\t\ty\n\t\t\t```\n", ident, True),
        ("identifier as column name after same-line fence", mir, tm,
         f"\tcolumn A = ```x```\n\tcolumn {ident} = ```\n\t\t\ty\n\t\t\t```\n", ident, True),
        ("identifier in same-line fenced formula", mir, tm, f"\tmeasure M = ```SUM(T[{ident}])```\n", ident, False),
        ("identifier in multi-line formula", mir, tm, f"\tmeasure M =\n\t\t\tSUM(T[{ident}])\n\t\tformatString: 0\n",
         ident, False),
        ("identifier in multi-line metadata", mir, tm, f"\tmeasure M =\n\t\t\tx\n\t\tformatString: {ident}\n", ident, True),
        ("identifier in property-level line after multi-line formula", mir, tm,
         f"\tmeasure M =\n\t\t\tx\n\t\tchangedProperty = {ident}\n", ident, True),
        ("identifier in TMDL outside the model", mir, "pbz-workspace/T.tmdl", f"\tmeasure M = {ident}\n", ident, True),
        ("label in TMDL formula", mir, tm, f"\tmeasure M = \"{lab}\"\n", lab, True),
        ("identifier in quoted measure name with =", mir, tm, f"\tmeasure 'M={ident}' = 0\n", ident, True),
        ("identifier in quoted column name with =", mir, tm, f"\tcolumn 'C={ident}' = x\n", ident, True),
        ("identifier after escaped quote in name", mir, tm, f"\tmeasure 'M''=x' = {ident}\n", ident, False),
        ("identifier in measure without name", mir, tm, f"\tmeasure = {ident}\n", ident, True),
        ("identifier in column without name", mir, tm, f"\tcolumn = {ident}\n", ident, True),
        ("identifier in measure with empty quoted name", mir, tm, f"\tmeasure '' = {ident}\n", ident, True),
        ("identifier in deep column line of partition source", mir, tm,
         f"\tpartition P = m\n\t\tmode: import\n\t\tsource =\n\t\t\tlet\n\t\t\t\tcolumn x = {ident}\n", ident, True),
        ("identifier in deep measure line of annotation", mir, tm,
         f"\tmeasure M = x\n\t\tannotation A =\n\t\t\t\tmeasure Z = {ident}\n", ident, True),
        ("identifier in measure at column zero", mir, tm, f"measure M = {ident}\n", ident, True),
        ("label in values list and note", out, sv, j({"values": [lab], "note": lab}), lab, True),
        ("label in JSON key", out, sv, j({"values": [], lab: 1}), lab, True),
        ("label in key inside values list", out, sv, j({"values": [{lab: "x"}]}), lab, True),
        ("label nested in values element", out, sv, j({"values": [{"x": lab}]}), lab, True),
        ("label in shadowed duplicate key", out, sv, f'{{"note": "{lab}", "note": "x"}}', lab, True),
        ("number as JSON number", out, sv, j({"values": [int(num)]}), num, True),
        ("number in values list", out, sv, j({"values": [num]}), num, True),
        ("secret in values list", out, sv, j({"values": [sec]}), sec, True),
        ("secret stem in values list", out, sv, j({"values": [sec]}), "SYNTH-SECRET-", True),
        ("label stem at eligible label", out, sv, j({"values": [lab]}), "SYNTH-LABEL-", False),
        ("label stem alone in stderr", err, sv, "SYNTH-LABEL-", "SYNTH-LABEL-", True),
        ("label in .pbz state", "pbz-state", ".pbz/handoff.json", j({"values": [lab]}), lab, True),
        ("label in synth", "synth", "out/x.json", j({"values": [lab]}), lab, True),
    )
    stems = ["SYNTH-SECRET-", "SYNTH-LABEL-"]
    approved = {"Project[Status]": {lab}, "ExceptionType[Label]": {lab}}
    for case, kind, label, text, canary, want in cases:
        leaks, errors = scan_corpus([(kind, label, text)], [lab, ident, sec], [num], stems, approved, {ident})
        got = canary in {c for c, _ in leaks}
        expect(got == want and not errors,
               f"T54-2 witness: {case}: want {'flagged' if want else 'clean'}, got {'flagged' if got else 'clean'}"
               f", {len(errors)} error(s)")
    leaks, _ = scan_corpus([(err, "values", lab)], [lab], [], [], approved, set())
    expect(leaks == [(lab, "output-stderr:values")], f"T54-2 witness: source label, {len(leaks)} leak(s)")
    for kind, label in ((out, sv), (mir, vis)):
        leaks, errors = scan_corpus([(kind, label, f'{{"values": ["{lab}"]')], [lab], [], [], approved, set())
        expect(lab in {c for c, _ in leaks} and len(errors) == 1 and label in errors[0],
               f"T54-2 witness: malformed {kind} JSON must be raw-scanned and reported, got {len(leaks)} leak(s),"
               f" {len(errors)} error(s)")
    long_lab = f"SYNTH-LABEL-{num}"
    leaks, errors = scan_corpus([(out, sv, j({"values": [long_lab]}))], [long_lab], [num], [],
                                {"Project[Status]": {long_lab}}, set())
    got = {c for c, _ in leaks}
    expect(got == {num} and not errors,
           f"T54-2/T54-5 witness: number inside exempt label, {len(leaks)} leak(s), {len(errors)} error(s)")
    leaks, errors = scan_corpus([(err, sv, num)], [num[:3]], [num], [],
                                {"Project[Status]": {num[:3]}}, set())
    expect(not leaks and errors == ["1 canary containment pair(s)"],
           f"T54-5 witness: number containing exempt, {len(leaks)} leak(s), {len(errors)} error(s)")

    containing = f"prefix-{lab.lower()}"
    stem = lab[:-1]
    for witness, strings, witness_stems, exemptions, identifiers, hidden in (
        ("casefolded containment", [lab, containing], [], approved, set(), (lab, containing)),
        ("reverse containment", [lab, stem], [], {}, {lab}, (lab, stem)),
        ("stem containment", [lab], [containing], approved, set(), (lab, containing)),
        ("cross-scope containment", [lab, containing], [],
         {"Project[Status]": {lab}, "ExceptionType[Label]": {containing}}, set(), (lab, containing)),
    ):
        leaks, errors = scan_corpus([(err, sv, " ".join(hidden))], strings, [], witness_stems,
                                    exemptions, identifiers)
        expect(not leaks and len(errors) == 1 and errors[0] == "1 canary containment pair(s)"
               and all(value.casefold() not in errors[0].casefold() for value in (*hidden, sv)),
               f"T54-5 witness: {witness}, {len(leaks)} leak(s), {len(errors)} error(s)")

    overlap = f"{lab[6:]}-suffix"
    for witness, records, strings, numbers, witness_stems, exemptions, want in (
        ("stem inside exempt label", [(out, sv, j({"values": [lab]}))],
         [lab], [], [stem], approved, []),
        ("stem in stderr", [(err, sv, stem)], [lab], [], [stem], approved, [(stem, f"{err}:{sv}")]),
        ("partial overlap eligible", [(out, sv, j({"values": ["SYNTH-ABCDE-SUFFIX"]}))],
         ["SYNTH-ABCDE", "CDE-SUFFIX"], [], [], {"Project[Status]": {"SYNTH-ABCDE"}},
         [("CDE-SUFFIX", f"{out}:{sv}")]),
        ("partial overlap ineligible", [(err, sv, "SYNTH-ABCDE-SUFFIX")],
         ["SYNTH-ABCDE", "CDE-SUFFIX"], [], [], {"Project[Status]": {"SYNTH-ABCDE"}},
         [("SYNTH-ABCDE", f"{err}:{sv}"), ("CDE-SUFFIX", f"{err}:{sv}")]),
        ("equal casefold", [(out, sv, j({"values": ["ALPHA"]}))],
         ["Alpha", "ALPHA"], [], [], {"Project[Status]": {"Alpha"}}, [("ALPHA", f"{out}:{sv}")]),
        ("overlapping exempt labels", [(out, sv, j({"values": [lab + "-suffix"]}))],
         [lab, overlap], [], [], {"Project[Status]": {lab, overlap}}, []),
        ("mixed eligibility", [(out, sv, j({"values": [lab]})), (err, sv, lab)],
         [lab], [], [], approved, [(lab, f"{err}:{sv}")]),
        ("split digits", [(out, sv, j({"values": [num[:3], lab, num[3:]]}))],
         [lab], [num], [], approved, []),
        ("joined digits", [(out, sv, j({"values": [lab, num]}))],
         [lab], [num], [], approved, [(num, f"{out}:{sv}")]),
    ):
        leaks, errors = scan_corpus(records, strings, numbers, witness_stems, exemptions, set())
        expect(set(leaks) == set(want) and not errors,
               f"T54-5 witness: {witness}, {len(leaks)} leak(s), {len(errors)} error(s)")

    dec = f"{num}.50"  # json re-serializes the number as 123456.5: only the raw text keeps it
    leaks, errors = scan_corpus([(out, sv, f'{{"values": [{dec}]}}')], [lab], [dec], [], approved, set())
    expect(dec in {c for c, _ in leaks} and not errors,
           f"T54-2 witness: JSON number {dec} in eligible stdout must leak via the raw text, {len(leaks)} leak(s)")
    # exception diagnostics: type name only, never the message
    summary = safe_exception_summary(RuntimeError(f"boom {lab} SYNTH-LABEL-"))
    expect(summary == "RuntimeError" and lab not in summary and "SYNTH-LABEL-" not in summary,
           "T54-2 witness: exception summary must carry the type name only")
    # diagnostics: counts and source kinds only
    summary = leak_summary([(lab, f"{err}:{sv}"), ("SYNTH-LABEL-", f"{mir}:{vis}"), (lab, f"{err}:{sv}")])
    expect(lab not in summary and "SYNTH-LABEL-" not in summary and vis not in summary and "Project" not in summary
           and "2 canary/source pair(s)" in summary and err in summary and mir in summary,
           "T54-2 witness: leak summary must carry counts and source kinds only")
    # allowlist construction: only allowlisted category columns contribute, other category columns are stray
    allow = ["Project[Status]", "ExceptionType[Label]"]
    cats = {"Project[Status]": [lab, "Open", 3], "ExceptionType[Label]": [lab], "Other[Kind]": [lab, "x"],
            "Person[Name]": [lab]}
    classes = {("Person", "Name"): "sensitive"}
    by_col, stray = category_exemption(cats, lambda t, c: classes.get((t, c), "category"), [lab, sec], allow)
    expect(by_col == {"Project[Status]": {lab}, "ExceptionType[Label]": {lab}} and stray == 1,
           f"T54-2 witness: category exemption, {len(by_col)} column(s), {stray} stray")
    classes[("ExceptionType", "Label")] = "sensitive"
    by_col, stray = category_exemption(cats, lambda t, c: classes.get((t, c), "category"), [lab, sec], allow)
    expect(set(by_col) == {"Project[Status]"} and stray == 1,
           f"T54-2 witness: sensitive approved column must contribute nothing, {len(by_col)} column(s), {stray} stray")
    _, stray = category_exemption({"Other[Kind]": [lab.lower()], "Project[Status]": [lab.swapcase()]},
                                  lambda t, c: "category", [lab, sec], allow)
    expect(stray >= 1, f"T54-2 witness: case-variant canary in a non-allowlisted category column, {stray} stray")
    # response diagnostics: shape only, never values or keys
    res = {"x": lab, lab: 1, "scrubbed_text": f"{lab} SYNTH-LABEL-"}
    for obj, want in ((res, "dict keys=3"), ([lab, lab], "list len=2"), ((lab,), "tuple len=1"), ({lab}, "set len=1"),
                      (lab, "str")):
        summary = f"memscrub: {safe_summary(obj)}"
        expect(want in summary and lab not in summary and "SYNTH-LABEL-" not in summary,
               "T54-2 witness: safe summary must carry the shape only")
    # too deeply nested JSON: reported and raw-scanned, never an exception
    deep = '{"values":[' + "[" * 3000 + f'"{lab}"' + "]" * 3000 + "]}"
    try:
        leaks, errors = scan_corpus([(out, sv, deep)], [lab], [], [], approved, set())
        expect(lab in {c for c, _ in leaks} and len(errors) == 1,
               f"T54-2 witness: deep JSON must be raw-scanned and reported, {len(leaks)} leak(s),"
               f" {len(errors)} error(s)")
    except Exception as e:
        expect(False, f"T54-2 witness: deep JSON raised {safe_exception_summary(e)}")


class Runner:
    def __init__(self, ws: str, private_root: str):
        self.ws = ws
        self.synth_root = os.path.join(os.path.dirname(private_root), "synth")  # keep `pbz synth` inside the temp dir
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
        self.env.update({"PBZ_PRIVATE_ROOT": private_root, "PBZ_SYNTH_ROOT": self.synth_root})
        self.records: list[tuple[str, str, str]] = []  # (kind, verb or "verb:target", text)
        self.log: list[str] = []

    def pbz(self, *args, timeout=1800) -> dict:
        # values / describe record their target, so scan_corpus binds a values list to its column
        verb = f"{args[0]}:{args[1]}" if args[0] in ("values", "describe") and len(args) > 1 else args[0]
        try:
            p = subprocess.run([sys.executable, "-I", "-X", "utf8", CLI, *args], cwd=self.ws, env=self.env,
                               capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as e:
            out = (e.output or b"").decode("utf-8", errors="replace")
            err = (e.stderr or b"").decode("utf-8", errors="replace")
            # partial output is agent-visible too; the leak scan must see it
            self.records += [("output-stdout", verb, out), ("output-stderr", verb, err)]
            self.log.append(f"pbz {args[0]} -> TIMEOUT after {timeout}s")
            raise
        out = p.stdout.decode("utf-8", errors="replace")
        err = p.stderr.decode("utf-8", errors="replace")
        # agent-visible; the request text itself is the agent's own words
        self.records += [("output-stdout", verb, out), ("output-stderr", verb, err)]
        self.log.append(f"pbz {args[0]} -> rc {p.returncode}")
        try:
            res = json.loads(out)
        except ValueError:
            res = None
        if not isinstance(res, dict):
            return {"_unparsed": True, "_rc": p.returncode}
        res["_rc"] = p.returncode  # harness-only: records keep the raw stdout
        return res


def utf8_witness(expect) -> None:
    """T54-7: child must get UTF-8 mode via argv, not inert PYTHONUTF8 under -I."""
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["env"] = kwargs.get("env") or {}
        return subprocess.CompletedProcess(argv, 0, b"{}", b"")

    runner = Runner(tempfile.gettempdir(), os.path.join(tempfile.gettempdir(), "private"))
    real_run = subprocess.run
    subprocess.run = fake_run
    try:
        runner.pbz("health")
    finally:
        subprocess.run = real_run
    argv = captured.get("argv") or []
    expect("-X" in argv and "utf8" in argv,
           f"T54-7 witness: runner argv lacks -X utf8: {argv[:4]}")
    expect("PYTHONUTF8" not in captured.get("env", {}),
           "T54-7 witness: PYTHONUTF8 is inert under -I and must not be set")


def outcome_pair(res) -> tuple:
    """(exit code, outcome.status) of a Runner.pbz result."""
    outcome = res.get("outcome")
    return (res.get("_rc"), outcome.get("status") if isinstance(outcome, dict) else None)


def _parsed_verb(res, verb) -> bool:
    return isinstance(res, dict) and not res.get("_unparsed") and res.get("verb") == verb


def ok_contract(res, verb) -> bool:
    """Parsed, the exact verb, exit 0, outcome SUCCEEDED, and not ok: false."""
    return _parsed_verb(res, verb) and outcome_pair(res) == (0, "SUCCEEDED") and res.get("ok") is not False


def outcome_contract(res, verb, pairs) -> bool:
    """Parsed, the exact verb, and (exit code, outcome.status) one of pairs."""
    return _parsed_verb(res, verb) and outcome_pair(res) in pairs


def _pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def smoke_summary_ok(res) -> bool:
    """Smoke on a page with non-data visuals: INCONCLUSIVE_EVIDENCE, only N/A not executed, some executed OK."""
    summ = res.get("summary") if isinstance(res.get("summary"), dict) else {}
    ne = summ.get("not_executed") if isinstance(summ.get("not_executed"), dict) else {}
    ex = summ.get("executed") if isinstance(summ.get("executed"), dict) else {}
    outcome = res.get("outcome") if isinstance(res.get("outcome"), dict) else {}
    return (outcome.get("code") == "INCONCLUSIVE_EVIDENCE" and set(ne) == {"N/A"}
            and _pos_int(ne.get("N/A")) and _pos_int(ex.get("OK")))


def desktop_close_ok(res) -> bool:
    """desktop close: closed / not_open bind (0, SUCCEEDED); WAITING_ON_DIALOG binds (3, BLOCKED); nothing else."""
    action = res.get("action")
    return _parsed_verb(res, "desktop") and (
        (action in ("closed", "not_open") and outcome_pair(res) == (0, "SUCCEEDED"))
        or (action == "WAITING_ON_DIALOG" and outcome_pair(res) == (3, "BLOCKED")))


ABSENT = object()  # payload_ok: the key must not be in the result


def payload_ok(res, checks) -> bool:
    """Each (key, want): ABSENT = key missing; a type = isinstance (bool is not an int); a callable = want(value);
    anything else = equality."""
    for key, want in checks:
        v = res.get(key)
        if want is ABSENT:
            ok = key not in res
        elif isinstance(want, type):
            ok = isinstance(v, want) and not (want is int and isinstance(v, bool))
        elif callable(want):
            ok = bool(want(v))
        else:
            ok = v == want
        if not ok:
            return False
    return True


def outcome_witness(expect) -> None:
    """T54-3 witness: synthetic envelopes the old loop check accepted, which the contract rejects."""
    def old(res):
        return bool(res.get("verb") and res.get("ok") is not False)
    good = {"verb": "describe", "_rc": 0, "outcome": {"status": "SUCCEEDED"}}
    expect(ok_contract(good, "describe"), "T54-3 witness: a success envelope must pass ok_contract")
    expect(outcome_contract(good, "describe", {(0, "SUCCEEDED")}),
           "T54-3 witness: a success envelope must pass outcome_contract")
    expect(not outcome_contract(good, "describe", {(1, "FAILED")}),
           "T54-3 witness: an unlisted pair must fail outcome_contract")
    expect(not outcome_contract(good, "bogus", {(0, "SUCCEEDED")}),
           "T54-3 witness: another verb must fail outcome_contract")
    for label, res, old_passes in (
            ("wrong verb", {"verb": "bogus", "_rc": 0, "outcome": {"status": "SUCCEEDED"}}, True),
            ("ok false", {"verb": "describe", "ok": False, "_rc": 0, "outcome": {"status": "SUCCEEDED"}}, False),
            ("nonzero exit", {"verb": "describe", "ok": True, "_rc": 1, "outcome": {"status": "SUCCEEDED"}}, True),
            ("FAILED outcome", {"verb": "describe", "_rc": 0, "outcome": {"status": "FAILED"}}, True),
            ("empty", {}, False),
            ("unparsed", {"_unparsed": True, "verb": "describe", "_rc": 0,
                          "outcome": {"status": "SUCCEEDED"}}, True)):
        expect(old(res) == old_passes, f"T54-3 witness: old check on {label}")
        expect(not ok_contract(res, "describe"), f"T54-3 witness: {label} must fail ok_contract")
        if label != "ok false":  # outcome_contract binds verb+pair only; ok is ok_contract's clause
            expect(not outcome_contract(res, "describe", {(0, "SUCCEEDED")}),
                   f"T54-3 witness: {label} must fail outcome_contract")
    for label, res in (("empty bare", {}), ("unparsed bare", {"_unparsed": True})):
        expect(not old(res), f"T54-3 witness: old check rejects {label}")
        expect(not ok_contract(res, "describe"), f"T54-3 witness: {label} must fail ok_contract")
    smoke = {"outcome": {"code": "INCONCLUSIVE_EVIDENCE"},
             "summary": {"not_executed": {"N/A": 2}, "executed": {"OK": 3}}}
    expect(smoke_summary_ok(smoke), "T54-3 witness: a valid smoke summary must pass")
    for label, bad in (("True OK count", {"OK": True}), ("zero OK count", {"OK": 0}), ("missing OK", {})):
        expect(not smoke_summary_ok({**smoke, "summary": {**smoke["summary"], "executed": bad}}),
               f"T54-3 witness: smoke {label} must fail")
    expect(not smoke_summary_ok({**smoke, "summary": {**smoke["summary"], "not_executed": {"N/A": True}}}),
           "T54-3 witness: smoke True N/A count must fail")
    for action, pair, want in (("closed", (0, "SUCCEEDED"), True), ("not_open", (0, "SUCCEEDED"), True),
                               ("WAITING_ON_DIALOG", (3, "BLOCKED"), True),
                               ("closed", (3, "BLOCKED"), False), ("not_open", (3, "BLOCKED"), False),
                               ("WAITING_ON_DIALOG", (0, "SUCCEEDED"), False),
                               ("unknown", (3, "BLOCKED"), False), ("unknown", (0, "SUCCEEDED"), False)):
        res = {"verb": "desktop", "action": action, "_rc": pair[0], "outcome": {"status": pair[1]}}
        expect(desktop_close_ok(res) == want, f"T54-3 witness: desktop close {action} {pair}")
    expect(not desktop_close_ok({"verb": "bogus", "action": "closed", "_rc": 0, "outcome": {"status": "SUCCEEDED"}}),
           "T54-3 witness: desktop close with another verb must fail")
    res = {"a": 1, "n": True, "l": []}
    expect(payload_ok(res, (("a", 1), ("b", ABSENT), ("l", list), ("a", int), ("a", lambda v: v > 0))),
           "T54-3 witness: payload_ok must pass a matching payload")
    for label, checks in (("value", (("a", 2),)), ("absent", (("a", ABSENT),)), ("type", (("l", dict),)),
                          ("bool as int", (("n", int),)), ("callable", (("a", lambda v: v > 1),)),
                          ("missing", (("b", 1),))):
        expect(not payload_ok(res, checks), f"T54-3 witness: payload_ok {label} mismatch must fail")


def ps(cmd: str, *, timeout: float = 120) -> tuple[int, str, str]:
    result = subprocess.run(["pwsh", "-NoProfile", "-Command", cmd], capture_output=True, timeout=timeout)
    return result.returncode, result.stdout.decode("utf-8", errors="replace"), result.stderr.decode("utf-8", errors="replace")


def _command_line_args(command_line: str) -> list[str]:
    """Split a Windows command line into arguments (quotes group, adjacent quoted and
    unquoted segments concatenate into one argument, backslash escapes a quote)."""
    args, current, in_quotes, started = [], [], False, False
    i = 0
    while i < len(command_line):
        ch = command_line[i]
        if ch == "\\":
            run = 0
            while i < len(command_line) and command_line[i] == "\\":
                run += 1
                i += 1
            if i < len(command_line) and command_line[i] == '"':
                current.append("\\" * (run // 2))
                if run % 2:
                    current.append('"')
                else:
                    in_quotes = not in_quotes
                started = True
                i += 1
            else:
                current.append("\\" * run)
                started = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            started = True
        elif ch in " \t" and not in_quotes:
            if started:
                args.append("".join(current))
                current, started = [], False
        else:
            current.append(ch)
            started = True
        i += 1
    if started:
        args.append("".join(current))
    return args


def _workspace_matches(command_line: str | None, ws: str) -> bool:
    """True only when a complete argument is the workspace path or a descendant of it."""
    if not command_line:
        return False
    root = ntpath.normcase(ntpath.normpath(ws.replace("/", "\\")))
    for arg in _command_line_args(command_line):
        path = ntpath.normcase(ntpath.normpath(arg.replace("/", "\\")))
        if path == root or path.startswith(root + "\\"):
            return True
    return False


def kill_instance(ws: str) -> tuple[int, str, str]:
    """Test harness only: end the Desktop instance holding THIS temp copy (and its engine child).

    Process selection happens in Python on complete command-line arguments, so a
    sibling-prefix workspace can never match; PowerShell only enumerates and stops by ID.
    """
    list_processes = (
        "Get-CimInstance Win32_Process -Filter \"Name='PBIDesktop.exe' OR Name='msmdsrv.exe'\" | "
        "Select-Object ProcessId, ParentProcessId, Name, CommandLine | ConvertTo-Json -Compress -EscapeHandling EscapeNonAscii"
    )
    listing = ps(list_processes)
    if listing[0] != 0:
        return listing
    try:
        records = json.loads(listing[1] or "[]")
    except ValueError:
        return (1, listing[1], listing[2] or "malformed process enumeration JSON")
    if isinstance(records, dict):
        records = [records]
    desktop_ids = [r["ProcessId"] for r in records
                   if r.get("Name") == "PBIDesktop.exe" and _workspace_matches(r.get("CommandLine"), ws)]
    engine_ids = [r["ProcessId"] for r in records
                  if r.get("Name") == "msmdsrv.exe" and r.get("ParentProcessId") in desktop_ids]
    if not desktop_ids:
        return (1, listing[1], "no Desktop process matched the workspace")
    status = listing
    for pid in engine_ids + desktop_ids:
        try:
            result = ps(f"Stop-Process -Id {int(pid)} -Force")
        except Exception as exc:
            result = (1, "", f"Stop-Process -Id {int(pid)} raised: {exc}")
        if result[0] != 0 and status[0] == 0:
            status = result
    if status[0] != 0:
        time.sleep(3)  # unconfirmed stop keeps the original fixed wait
        return status
    matched_ids = {int(pid) for pid in engine_ids + desktop_ids}
    deadline = time.monotonic() + 3
    confirmed = False
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            rc, stdout, stderr = ps(list_processes, timeout=remaining)
            if rc != 0 or stderr.strip():
                break
            def no_duplicates(pairs):
                record = {}
                for key, value in pairs:
                    if key in record:
                        raise ValueError("duplicate key in process listing")
                    record[key] = value
                return record
            records = json.loads(stdout or "[]", object_pairs_hook=no_duplicates,
                                 parse_constant=lambda c: (_ for _ in ()).throw(
                                     ValueError("nonstandard JSON constant")))
        except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
            break
        if isinstance(records, dict):
            records = [records]
        if not isinstance(records, list) or not all(
                isinstance(r, dict) and type(r.get("ProcessId")) is int and 0 < r["ProcessId"] <= 0xFFFFFFFF
                for r in records):
            break
        if not any(r["ProcessId"] in matched_ids for r in records):
            confirmed = True
            break
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.1, remaining))
    if not confirmed:
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)  # unconfirmed exit keeps the original wait
    return status


def close_desktop(r: Runner) -> dict:
    try:
        res = r.pbz("desktop", "close", timeout=300)
    except BaseException as close_error:
        try:
            status = kill_instance(r.ws)
            if status[0] != 0:
                close_error.add_note(f"Desktop cleanup also failed: {status[2] or status[1]}")
        except Exception as kill_error:
            close_error.add_note(f"Desktop cleanup also raised: {kill_error}")
        raise
    if res.get("open") is not False or res.get("action") not in ("closed", "not_open"):
        status = kill_instance(r.ws)  # Desktop asked to save (it upgrades the compat level on open); fixture copy only
        if status[0] != 0:
            raise RuntimeError(f"Desktop cleanup failed: {status[2] or status[1]}")
    return res


def desktop_cleanup_witness(expect) -> None:
    """T54-8: verify Desktop cleanup with synthetic responses and process stubs."""
    global kill_instance, ps

    class FakeRunner:
        def __init__(self, ws, response):
            self.ws = ws
            self.response = response

        def pbz(self, *args, **kwargs):
            return self.response

    ws = r"C:\tmp\pbz-e2e-a[b]*?'x"
    kill_calls = []
    real_kill_instance = kill_instance
    kill_instance = lambda target: kill_calls.append(target) or (0, "", "")
    try:
        for label, response, should_kill in (
                ("unparsed", {"_unparsed": True, "_rc": 1}, True),
                ("empty", {}, True),
                ("waiting", {"open": True, "action": "WAITING_ON_DIALOG"}, True),
                ("no action", {"open": False}, True),
                ("missing open", {"action": "closed"}, True),
                ("closed", {"open": False, "action": "closed"}, False),
                ("not open", {"open": False, "action": "not_open"}, False)):
            kill_calls.clear()
            close_desktop(FakeRunner(ws, response))
            expected_calls = [ws] if should_kill else []
            expect(kill_calls == expected_calls,
                   f"T54-8 witness: close_desktop {label} expected kill calls {expected_calls!r}, got {kill_calls!r}")
    finally:
        kill_instance = real_kill_instance

    base = r"C:\tmp\pbz-e2e-123"
    for label, command_line, expected in (
            ("exact quoted", f'PBIDesktop.exe "{base}"', True),
            ("descendant quoted", f'PBIDesktop.exe "{base}\\report.pbip"', True),
            ("exact unquoted", f"PBIDesktop.exe {base}", True),
            ("descendant unquoted", f"PBIDesktop.exe {base}\\report.pbip", True),
            ("sibling unquoted", f"PBIDesktop.exe {base}-other\\report.pbip", False),
            ("sibling quoted space", f'PBIDesktop.exe "{base} backup\\report.pbip"', False),
            ("quoted prefix concatenated", f'PBIDesktop.exe "{base}"-other\\report.pbix', False),
            ("nonmatching then valid", f'PBIDesktop.exe "{base}-other" "{base}\\report.pbip"', True),
            ("traversal quoted", f'PBIDesktop.exe "{base}\\..\\other\\report.pbip"', False),
            ("traversal unquoted", f"PBIDesktop.exe {base}\\..\\other\\report.pbip", False),
            ("traversal mixed separators", f'PBIDesktop.exe "{base}/../other/report.pbip"', False),
            ("dot descendant", f'PBIDesktop.exe "{base}\\.\\report.pbip"', True),
            ("missing command line", None, False),
            ("empty command line", "", False)):
        expect(_workspace_matches(command_line, base) is expected,
               f"T54-8 witness: workspace match {label} expected {expected}")
    uni = "C:\\tmp\\\U0001F4C1\U0001F4C1 a"
    expect(_workspace_matches(f'PBIDesktop.exe "{uni}\\report.pbip"', uni),
           "T54-8 witness: supplementary Unicode workspace must match")
    expect(not _workspace_matches(f'PBIDesktop.exe "{uni} backup\\report.pbip"', uni),
           "T54-8 witness: supplementary Unicode sibling must not match")
    expect(not _workspace_matches(r'PBIDesktop.exe "C:\tmp\strasse\r.pbip"', r"C:\tmp\straße"),
           "T54-8 witness: casefold-expansion sibling must not match")
    expect(not _workspace_matches('PBIDesktop.exe "C:\\tmp\\ﬁx\\r.pbip"', r"C:\tmp\fix"),
           "T54-8 witness: ligature sibling must not match")

    commands = []
    sentinel = (7, "kill stdout", "kill stderr")
    records = [
        {"ProcessId": 11, "ParentProcessId": 1, "Name": "PBIDesktop.exe",
         "CommandLine": f'PBIDesktop.exe "{ws}\\report.pbip"'},
        {"ProcessId": 12, "ParentProcessId": 1, "Name": "PBIDesktop.exe",
         "CommandLine": f'PBIDesktop.exe "{ws}-other\\report.pbip"'},
        {"ProcessId": 21, "ParentProcessId": 11, "Name": "msmdsrv.exe", "CommandLine": "msmdsrv.exe"},
        {"ProcessId": 22, "ParentProcessId": 12, "Name": "msmdsrv.exe", "CommandLine": "msmdsrv.exe"},
    ]

    def fake_ps(command):
        commands.append(command)
        if "ConvertTo-Json" in command:
            return (0, json.dumps(records), "")
        return sentinel

    real_ps, real_sleep = ps, time.sleep
    ps, time.sleep = fake_ps, lambda _: None
    try:
        status = kill_instance(ws)
    finally:
        ps, time.sleep = real_ps, real_sleep

    expect(status is sentinel, "T54-8 witness: kill_instance must return the ps status tuple")
    expect("-EscapeHandling EscapeNonAscii" in commands[0],
           "T54-8 witness: process listing must escape non-ASCII JSON")
    expect(commands[1:] == ["Stop-Process -Id 21 -Force", "Stop-Process -Id 11 -Force"],
           f"T54-8 witness: kill_instance must stop only the matched Desktop and its engine child, got {commands[1:]!r}")
    expect(not re.search(r"\s-(?:[ci])?like\b", "\n".join(commands), re.IGNORECASE),
           "T54-8 witness: kill_instance must avoid wildcard matching")

    class RaisingRunner:
        ws = base

        def pbz(self, *args, **kwargs):
            raise RuntimeError("close exploded")

    kill_calls.clear()
    kill_instance = lambda target: kill_calls.append(target) or (0, "", "")
    try:
        try:
            close_desktop(RaisingRunner())
            expect(False, "T54-8 witness: close exception must propagate")
        except RuntimeError:
            pass
        expect(kill_calls == [base],
               "T54-8 witness: kill fallback must run after a close exception")
    finally:
        kill_instance = real_kill_instance

    def malformed_ps(command):
        return (0, "not json", "")

    ps, time.sleep = malformed_ps, lambda _: None
    try:
        expect(kill_instance(ws)[0] != 0,
               "T54-8 witness: malformed enumeration JSON must report failure")
    finally:
        ps, time.sleep = real_ps, real_sleep

    attempts = []

    def raising_ps(command):
        attempts.append(command)
        if "ConvertTo-Json" in command:
            return (0, json.dumps(records), "")
        if "-Id 21" in command:
            raise subprocess.TimeoutExpired(command, 120)
        return (0, "", "")

    ps, time.sleep = raising_ps, lambda _: None
    try:
        expect(kill_instance(ws)[0] != 0 and len(attempts) == 3,
               "T54-8 witness: a raising child stop must not skip the Desktop stop")
    finally:
        ps, time.sleep = real_ps, real_sleep

    kill_instance = lambda target: (5, "", "enumeration failed")
    try:
        try:
            close_desktop(RaisingRunner())
            expect(False, "T54-8 witness: close exception must propagate with cleanup failure")
        except RuntimeError as exc:
            expect(any("enumeration failed" in note for note in getattr(exc, "__notes__", [])),
                   "T54-8 witness: cleanup failure must be noted on the close exception")
    finally:
        kill_instance = real_kill_instance

    ps, time.sleep = lambda command: (0, "[]", ""), lambda _: None
    try:
        expect(kill_instance(ws)[0] != 0,
               "T54-8 witness: zero matched Desktop processes must report failure")
    finally:
        ps, time.sleep = real_ps, real_sleep

    kill_instance = lambda target: (5, "", "stop failed")
    try:
        try:
            close_desktop(FakeRunner(base, {"open": True, "action": "WAITING_ON_DIALOG"}))
            expect(False, "T54-8 witness: unsuccessful fallback cleanup must raise")
        except RuntimeError:
            pass
    finally:
        kill_instance = real_kill_instance

    stop_results = iter([(0, json.dumps(records), ""), (5, "", "child stop failed"), (0, "", "")])
    ps, time.sleep = lambda command: next(stop_results), lambda _: None
    try:
        expect(kill_instance(ws)[0] == 5,
               "T54-8 witness: first stop failure must survive a later success")
    finally:
        ps, time.sleep = real_ps, real_sleep

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 7, b"out", b"err")

    real_run = subprocess.run
    subprocess.run = fake_run
    try:
        expect(ps("x") == (7, "out", "err"), "T54-8 witness: ps must return exit code, stdout, and stderr")
    finally:
        subprocess.run = real_run

    expect(not re.search(r"^\s*pat\s*=", inspect.getsource(kill_instance), re.MULTILINE),
           "T54-8 witness: kill_instance still has a dead pat assignment")


def corpus_sources(r: Runner) -> list[tuple[str, str, str]]:
    """Everything an agent can see, as (kind, label, text): pbz output, mirror, .pbz/ and synth."""
    out = list(r.records)
    for kind, base, rel_to in (("mirror", os.path.join(r.ws, "pbz-workspace"), r.ws),
                               ("pbz-state", os.path.join(r.ws, ".pbz"), r.ws),
                               ("synth", r.synth_root, r.synth_root)):  # synth is agent-readable
        for cur, _d, files in os.walk(base):
            for f in files:
                path = os.path.join(cur, f)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    out.append((kind, os.path.relpath(path, rel_to).replace(os.sep, "/"), fh.read()))
    return out


def main() -> int:
    witness_fails: list[str] = []
    blocks_witness(lambda cond, msg: witness_fails.append(msg) if not cond else None)
    scan_witness(lambda cond, msg: witness_fails.append(msg) if not cond else None)
    outcome_witness(lambda cond, msg: witness_fails.append(msg) if not cond else None)
    utf8_witness(lambda cond, msg: witness_fails.append(msg) if not cond else None)
    desktop_cleanup_witness(lambda cond, msg: witness_fails.append(msg) if not cond else None)
    b = blocks()
    strings = b["canary-strings"] + b["canary-blob-strings"] + b["canary-request-strings"]
    numbers = b["canary-numbers"] + b["canary-derived-numbers"]
    stems = b["canary-stems"]
    # this file must not contain canary literals (the engine test scans it): pick them from CANARIES.md
    person = b["canary-strings"][0]
    email = next(s for s in b["canary-strings"] if s.endswith("@example.invalid"))
    hours_value = b["canary-numbers"][0]
    req_errfn, req_conv, req_col = b["canary-request-strings"][0:3]
    identifier_canaries = {s for s in b["canary-strings"] if "_NOCOL_" in s}  # column name in a broken measure
    scenario_error = None
    tmp = tempfile.mkdtemp(prefix="pbz-e2e-")
    ws_dir = os.path.join(tmp, "ws")
    shutil.copytree(FIXTURE, ws_dir, ignore=shutil.ignore_patterns(".pbi", "pbz-workspace", ".pbz", "CANARIES.md"))
    private_root = os.path.join(tmp, "private")
    r = Runner(ws_dir, private_root)
    fails: list[str] = list(witness_fails)

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def expect_ok(res, verb, label):
        expect(ok_contract(res, verb), f"{label}: {safe_summary(res)}")

    def expect_outcome(res, verb, pairs, label):
        expect(outcome_contract(res, verb, pairs), f"{label}: {safe_summary(res)}")

    try:
        expect_ok(r.pbz("init"), "init", "init")
        res = r.pbz("desktop", "open", "--wait", "480", timeout=900)
        expect_ok(res, "desktop", "desktop open outcome")
        expect(res.get("open") and res.get("engine") == "READY", f"desktop open: {safe_summary(res)}")
        res = r.pbz("refresh")
        expect_outcome(res, "refresh", {(0, "SUCCEEDED"), (4, "UNAVAILABLE")}, "refresh outcome")
        expect(res.get("status") in ("PASS", "UNSUPPORTED"), f"refresh: {safe_summary(res)}")
        expect((res.get("status") == "PASS") == (outcome_pair(res) == (0, "SUCCEEDED"))
               and (res.get("status") == "UNSUPPORTED") == (outcome_pair(res) == (4, "UNAVAILABLE")),
               f"refresh status and outcome disagree: {safe_summary(res)}")
        res = r.pbz("index")
        expect_ok(res, "index", "index")
        res = r.pbz("pull", "--force")
        expect_ok(res, "pull", "pull outcome")
        expect(res.get("classification") == "index", f"pull mode: {safe_summary(res)}")
        expect(not res.get("lossy_files"), f"lossy: {safe_summary(res.get('lossy_files'))}")
        ov = r.pbz("describe")
        expect_ok(ov, "describe", "describe overview")
        tables = [t["table"] for t in ov.get("tables", [])]
        expect({"Person", "Project", "Hours"} <= set(tables), f"overview: {safe_summary(tables)}")
        for i, t in enumerate(tables):  # labels by position: a table name could be a canary
            res = r.pbz("describe", t)
            expect_ok(res, "describe", f"describe table #{i}")
            expect(res.get("table") == t, f"describe table #{i} target: {safe_summary(res)}")
            if t != "Notes":
                res = r.pbz("probe", t)
                expect_ok(res, "probe", f"probe table #{i}")
                expect(res.get("table") == t, f"probe table #{i} target: {safe_summary(res)}")
        for m in ("[Total Hours]", "[Active Hours]", "[Canary Person Hours]", "[Broken Measure]"):
            res = r.pbz("describe", m)
            expect_ok(res, "describe", f"describe {m}")
            expect(res.get("measure") == m.strip("[]"), f"describe {m} target: {safe_summary(res)}")
            if m == "[Broken Measure]":
                expect(isinstance(res.get("dax"), str) and res.get("dax"),
                       f"describe {m} dax: {safe_summary(res)}")
        res = r.pbz("values", "'Project'[Status]")
        expect_ok(res, "values", "values Project[Status] outcome")
        expect(set(res.get("values", [])) >= {"Active", "Closed"}, f"category labels: {safe_summary(res)}")
        res = r.pbz("values", "'Person'[Name]")
        expect_ok(res, "values", "values Person[Name] outcome")
        expect("values" not in res and res.get("class") == "sensitive", f"sensitive column listed: {safe_summary(res)}")
        res = r.pbz("health")
        expect_outcome(res, "health", {(1, "FAILED")}, "health outcome")
        expect(any(e.get("name") == "Broken Measure" for e in res.get("errors", [])), f"health: {safe_summary(res)}")
        spec = {"checks": [
            {"id": "nb", "kind": "nonblank", "expr": "[Total Hours]"},
            {"id": "eq", "kind": "equal", "left": "[Total Hours]", "right": "SUM('Hours'[Hours])", "by": ["'Person'[Name]"]},
            {"id": "df", "kind": "differs", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["'Project'[Status]"]},
            {"id": "pk", "kind": "unique", "column": "'Project'[ProjectID]"},
            {"id": "fk", "kind": "no_orphans", "from": "'Hours'[ProjectID]", "to": "'Project'[ProjectID]"},
            {"id": "bk", "kind": "no_blank_keys", "column": "'Hours'[Person]"},
            {"id": "sg", "kind": "sign", "expr": "[Total Hours]"},
            {"id": "fi", "kind": "filter_independent", "expr": "[Total Hours]", "column": "'ExceptionType'[Label]"},
            {"id": "cmp", "kind": "compiles", "table": "Hours", "expr": f"SUM('Hours'[{req_col}])"},
            {"id": "err", "kind": "executes", "expr": f"ERROR(\"{req_errfn}\")"},
            {"id": "conv", "kind": "executes", "expr": f"VALUE(\"{req_conv}\")"},
        ]}
        res = r.pbz("check", json.dumps(spec))
        expect_outcome(res, "check", {(1, "FAILED")}, "check outcome")
        st = {x.get("id"): x.get("status") for x in res.get("results", [])}
        sign = {x.get("id"): x.get("sign") for x in res.get("results", [])}
        expect(st.get("sg") == "PASS" and sign.get("sg") in {"NEG", "ZERO", "POS", "BLANK"},
               f"sign: {safe_summary(st)}")
        expect(st.get("nb") == "PASS", f"nonblank: {safe_summary(st)}")
        expect(st.get("eq") == "PASS", f"equal by person: {safe_summary(st)}")
        expect(st.get("df") == "PASS", f"differs: {safe_summary(st)}")
        expect(st.get("pk") == "PASS", f"unique: {safe_summary(st)}")
        expect(st.get("fk") == "FAIL", f"planted orphans: {safe_summary(st)}")
        expect(st.get("bk") == "FAIL", f"planted blank key: {safe_summary(st)}")
        expect(st.get("fi") == "PASS", f"island table filter: {safe_summary(st)}")
        expect(st.get("cmp") == "ERROR", f"compiles: {safe_summary(st)}")
        expect(st.get("err") == "ERROR" and st.get("conv") == "ERROR", f"forced errors: {safe_summary(st)}")
        q = {"queries": [{"id": "by-person", "keys": ["'Person'[Name]"],
                          "dax": "EVALUATE SUMMARIZECOLUMNS('Person'[Name], \"h\", [Total Hours])"}]}
        expect_ok(r.pbz("snapshot", "save", "base", "--spec", json.dumps(q)), "snapshot-save", "snapshot save")
        res = r.pbz("snapshot", "compare", "base")
        expect_ok(res, "snapshot-compare", "snapshot compare outcome")
        expect([x.get("result") for x in res.get("queries", [])] == ["SAME"], f"snapshot compare: {safe_summary(res)}")
        res = r.pbz("smoke")  # fixture textbox is non-data: coverage NONE, outcome BLOCKED
        expect_outcome(res, "smoke", {(3, "BLOCKED")}, "smoke outcome")
        expect(smoke_summary_ok(res), f"smoke: {safe_summary(res)}")
        # parity verbs (metadata only): usage states, engine cross-check, lineage, cleanup, BPA, docs
        res = r.pbz("unused")
        expect_ok(res, "unused", "unused outcome")
        expect(res.get("verb") == "unused" and res.get("analysis") == "complete", f"unused: {safe_summary(res)}")
        res = r.pbz("unused", "--verify-engine")
        bound = {"MATCH": (0, "SUCCEEDED"), "DIFF": (1, "FAILED")}.get(res.get("result"))
        expect_outcome(res, "unused-verify-engine", {bound} if bound else set(), "verify-engine outcome")
        expect(res.get("result") in ("MATCH", "DIFF") and res.get("edges", {}).get("engine", 0) > 0
               and not res.get("engine_only"), f"verify-engine: {safe_summary(res)}")
        # third element: payload_ok checks that tell each variant apart (fields from the pbz/*.py payload builders)
        for args, verb, checks in (
                (("unused", "--all", "--impact"), "unused",  # --all keeps used objects, with used_in
                 (("result", ABSENT), ("scope", dict), ("summary", dict),
                  ("objects", lambda v: isinstance(v, list)
                   and any("used_in" in o for o in v if isinstance(o, dict))))),
                (("unused", "--remove", "--dry-run"), "unused-remove",
                 (("result", lambda v: v in ("DRY_RUN", "NOTHING_TO_REMOVE")), ("objects", ABSENT))),
                (("lineage", "[Total Hours]"), "lineage",
                 (("target", "[Total Hours]"), ("direction", "down"), ("trees", list))),
                (("lineage", "[Canary Person Hours]", "--up"), "lineage",
                 (("target", "[Canary Person Hours]"), ("direction", "up"), ("trees", list))),
                (("suggest",), "suggest", (("counts", dict), ("suggestions", list))),
                (("m-lineage",), "m-lineage", (("tables", list), ("queries", lambda v: v is not None))),
                (("bpa",), "bpa", ()),  # findings/scope checked below
                (("bpa", "model", "--labels", "measure-killer"), "bpa", ()),
                (("similar",), "similar", (("measures", int), ("identical", list))),
                (("changes",), "changes", (("to", "mirror"), ("from", str), ("snapshots", ABSENT))),
                (("changes", "--list"), "changes", (("snapshots", list), ("to", ABSENT))),
                (("docs", "--dax"), "docs", (("format", "md"), ("dax", True),
                                             ("file", lambda v: isinstance(v, str) and v.endswith(".md")))),
                (("docs", "--format", "html", "--dax"), "docs",
                 (("format", "html"), ("dax", True), ("file", lambda v: isinstance(v, str) and v.endswith(".html")))),
                (("docs", "--format", "json"), "docs",
                 (("format", "json"), ("dax", False), ("file", lambda v: isinstance(v, str) and v.endswith(".json"))))):
            res = r.pbz(*args)
            expect_ok(res, verb, " ".join(args[:2]))
            expect(payload_ok(res, checks), f"{' '.join(args[:2])} payload: {safe_summary(res)}")
            if verb == "bpa":
                expect(isinstance(res.get("findings"), list)
                       and res.get("scope") == ("model" if "model" in args else "all"),
                       f"{' '.join(args[:2])} findings/scope: {safe_summary(res)}")
        for args, verb in ((("status",), "status"), (("layout",), "layout"),
                           (("layout", "--page", "Canary Page"), "layout"),
                           (("format",), "format"), (("repair", "--dry-run"), "repair"),
                           (("bpa", "--fix", "HIDE_FOREIGN_KEYS", "--dry-run"), "bpa-fix")):
            res = r.pbz(*args)
            expect_ok(res, verb, " ".join(args[:2]))
            if verb == "status":
                expect(res.get("mirror") == "present" and isinstance(res.get("index"), bool),
                       f"status payload: {safe_summary(res)}")
            if verb == "layout":
                pages = res.get("pages") or []
                names = [pg.get("page") for pg in pages if isinstance(pg, dict)]
                expect(isinstance(pages, list) and len(names) == len(pages)
                       and (names == ["Canary Page"] if "Canary Page" in args
                            else len(names) >= 2 and "Canary Page" in names),
                       f"layout payload: {safe_summary(res)}")
            if verb == "format":  # bare format defaults to check only
                expect(res.get("mode") == "check" and isinstance(res.get("formatted"), int)
                       and not isinstance(res.get("formatted"), bool),
                       f"format payload: {safe_summary(res)}")
            if verb == "repair":
                expect(res.get("result") in ("DRY_RUN", "NOTHING_TO_REPAIR"), f"repair --dry-run: {safe_summary(res)}")
            if verb == "bpa-fix":
                expect(res.get("result") == "DRY_RUN", f"bpa --fix --dry-run: {safe_summary(res)}")
        # authoring verbs: their output must pass the staged validation (TOM + Microsoft's PBIR validator)
        res = r.pbz("new", "measure-table", "E2E Measures")
        expect_ok(res, "new", "new measure-table")
        res = r.pbz("move", "measure", "Active Hours", "--to", "E2E Measures")
        expect_ok(res, "move", "move measure")
        res = r.pbz("add", "page", "E2E Page")
        expect_ok(res, "add", "add page")
        made = {}
        for vargs in (("card", "--field", "[Total Hours]", "--title", "Hours"),
                      ("clusteredColumnChart", "--field", "'Project'[Status]", "--field", "[Total Hours]"),
                      ("tableEx", "--field", "'Project'[Status]", "--field", "[Active Hours]"),
                      ("slicer", "--field", "'Project'[Status]"),
                      ("kpi", "--field", "[Total Hours]", "--field", "TrendLine='Project'[Status]"),
                      ("gauge", "--field", "[Total Hours]"), ("cardVisual", "--field", "[Active Hours]"),
                      ("actionButton",)):
            res = r.pbz("add", "visual", vargs[0], "--page", "E2E Page", *vargs[1:])
            expect_ok(res, "add", f"add visual {vargs[0]} outcome")
            expect(res.get("verb") == "add" and res.get("placement") == "free_spot"
                   and res.get("kind") == "visual" and res.get("type") == vargs[0]
                   and isinstance(res.get("id"), str) and res.get("id"),
                   f"add visual {vargs[0]}: {safe_summary(res)}")
            made[vargs[0]] = res.get("id", "?")
        # images: a staged PNG on the canvas, in an image visual and on a button; push installs the file
        from test_images import png
        logo = os.path.join(tmp, "E2E Logo.png")
        with open(logo, "wb") as f:
            f.write(png(240, 80))
        res = r.pbz("image", "add", logo)
        img = res.get("item", "?")
        expect_ok(res, "image", "image add outcome")
        expect(res.get("result") == "STAGED", f"image add: {safe_summary(res)}")

        def styled(vid):  # a visual-target style result: changed rows name this visual
            return lambda v: isinstance(v, list) and any(isinstance(c, dict) and c.get("visual") == vid for c in v)
        nonempty = lambda v: isinstance(v, list) and bool(v)  # noqa: E731
        for args, verb, checks in (
                (("style", "E2E Page", "--canvas", "--set", f"background.image={img}",
                  "--set", "background.scaling=fit", "--set", "wallpaper.color=#F3F2F1"), "style",
                 (("target", "canvas"), ("changed", nonempty))),
                (("add", "visual", "image", "--page", "E2E Page", "--image", img, "--alt", "E2E logo"), "add",
                 (("kind", "visual"), ("type", "image"), ("image", img))),
                (("style", "E2E Page", made["actionButton"], "--state", "default",
                  "--set", f"fill.image={img}"), "style",
                 (("target", ABSENT), ("changed", styled(made["actionButton"])))),
                (("image", "list"), "image", (("action", "list"), ("images", list)))):
            res = r.pbz(*args)
            expect_ok(res, verb, " ".join(args[:2]))
            expect(payload_ok(res, checks), f"{' '.join(args[:2])} payload: {safe_summary(res)}")
        # pages, filters, interactions and links: Microsoft's validator checks them on push, Desktop on reopen

        def has(pred):  # a list with at least one row matching pred
            return lambda v: isinstance(v, list) and any(pred(x) for x in v)
        for args, verb, checks in (
                (("add", "page", "E2E Tip", "--tooltip"), "add",
                 (("kind", "page"), ("page", "E2E Tip"), ("type", "tooltip"))),
                (("add", "page", "E2E Detail", "--drillthrough", "'Project'[Status]"), "add",
                 (("kind", "page"), ("page", "E2E Detail"), ("type", "drillthrough"), ("back_button", str))),
                (("filter", "add", "'Project'[Status]", "--page", "E2E Page", "--in", "Active"), "filter",
                 (("action", "add"), ("scope", "page E2E Page"))),
                (("filter", "add", "'Hours'[Hours]", "--report", "--where", ">= 0"), "filter",
                 (("action", "add"), ("scope", "report"))),
                (("filter", "add", "'Person'[Name]", "--page", "E2E Page", "--visual", made["tableEx"],
                  "--top", "3", "--by", "[Total Hours]"), "filter",
                 (("action", "add"), ("scope", f"visual {made['tableEx']}"))),
                (("filter", "add", "[Total Hours]", "--page", "E2E Page", "--visual", made["card"],
                  "--where", "> 0"), "filter",
                 (("action", "add"), ("scope", f"visual {made['card']}"))),
                (("filter", "list"), "filter", (("action", "list"), ("scopes", list))),
                (("interaction", "E2E Page", made["clusteredColumnChart"], made["tableEx"], "highlight"),
                 "interaction",
                 (("mode", "highlight"), ("source", made["clusteredColumnChart"]),
                  ("targets", lambda v: isinstance(v, list) and made["tableEx"] in v))),
                (("link", "E2E Page", made["actionButton"], "--drillthrough", "E2E Detail"), "link",
                 (("visual", made["actionButton"]),
                  ("set", has(lambda s: isinstance(s, str) and s.startswith("drillthrough "))))),
                (("link", "E2E Page", made["clusteredColumnChart"], "--tooltip", "E2E Tip"), "link",
                 (("visual", made["clusteredColumnChart"]),
                  ("set", has(lambda s: isinstance(s, str) and s.startswith("tooltip page "))))),
                (("bookmark", "add", "E2E Chart Only", "--page", "E2E Page", "--hide", made["tableEx"]),
                 "bookmark", (("action", "add"), ("display_name", "E2E Chart Only"), ("hidden", list))),
                (("bookmark", "list"), "bookmark", (("action", "list"), ("bookmarks", list))),
                (("copy", "page", "E2E Page", "--as", "E2E Page Copy"), "copy",
                 (("kind", "page"), ("page", "E2E Page Copy"))),
                (("copy", "visual", "E2E Page", made["card"], "--to-page", "E2E Tip"), "copy",
                 (("kind", "visual"), ("page", "E2E Tip"), ("type", "card"))),
                (("style", "E2E Page", made["card"], "--set", "container.general.altText=Total hours card"),
                 "style", (("target", ABSENT), ("changed", styled(made["card"])))),
                (("a11y", "--page", "E2E Page", "--fix-tab-order"), "a11y",
                 (("action", "fix-tab-order"), ("page", "E2E Page"), ("order", list))),
                (("a11y",), "a11y", (("action", ABSENT), ("findings", list), ("summary", dict))),
                (("mobile", "E2E Page", "all"), "mobile", (("page", "E2E Page"), ("placed", nonempty))),
                (("set", "[Total Hours]", "displayFolder=E2E", "description=Hours in total"), "set",
                 (("result", "CHANGED"),
                  ("changed", has(lambda c: isinstance(c, dict) and "displayFolder" in (c.get("changes") or []))))),
                (("set", "--table", "Hours", "--kind", "column", "--match", "ID$", "isHidden=true"), "set",
                 (("result", lambda v: v in ("CHANGED", "NOTHING_TO_CHANGE")),
                  ("changed", lambda v: isinstance(v, list) and all(
                      isinstance(c, dict) and c.get("kind") == "column" and "isHidden" in (c.get("changes") or [])
                      for c in v)))),
                (("hierarchy", "add", "DimDate", "E2E Calendar", "--level", "Year", "--level", "Month Number"),
                 "hierarchy", (("action", "add"), ("table", "DimDate"), ("hierarchy", "E2E Calendar"),
                               ("levels", lambda v: isinstance(v, list) and len(v) == 2))),
                (("format-expr", "[Total Hours]", "\"#,0.0\"", "--upgrade-compat"), "format-expr",
                 (("measure", "Total Hours"), ("result", "SET"))),
                (("function", "add", "E2ETax", "--params", "(x : NUMERIC)", "--body", "x * 1.1",
                  "--upgrade-compat"), "function", (("action", "add"), ("function", "E2ETax"))),
                (("role", "add", "E2E Role"), "role", (("action", "added"), ("role", "E2E Role"))),
                (("role", "ols", "E2E Role", "'Person'[Email]", "none"), "role",
                 (("action", "ols"), ("role", "E2E Role"), ("permission", "none"), ("result", ABSENT))),
                (("recipe", "run", json.dumps({"recipe": "e2e", "steps": [
                    {"verb": "set", "args": ["[Active Hours]", "displayFolder=E2E"]},
                    {"verb": "style", "args": ["E2E Page", "--type", "gauge", "--set",
                                               "container.title.show=true"]}]})), "recipe",
                 (("recipe", "e2e"), ("result", ABSENT), ("steps", lambda v: isinstance(v, list) and len(v) == 2))),
                (("review",), "review",
                 (("classes", dict), ("changes", list), ("pending_edits", lambda v: v is not None))),
                (("audit", "memory"), "memory", (("saved", ".pbz/memory.json"),)),
                (("audit", "--coverage", "--save-baseline", "e2e"), "audit", ()),  # coverage/baseline checked below
                (("audit", "--since", "e2e"), "audit", ()),
                (("consolidate", "families"), "consolidate", (("action", "families"), ("families", list))),
                (("consumers", "discover", ws_dir), "consumers", (("action", "discover"), ("candidates", list)))):
            res = r.pbz(*args)
            expect_ok(res, verb, " ".join(args[:2]))
            expect(payload_ok(res, checks), f"{' '.join(args[:2])} payload: {safe_summary(res)}")
            if args[:2] == ("audit", "--coverage"):
                expect(isinstance(res.get("coverage"), list) and res.get("baseline_saved") == "e2e",
                       f"audit --coverage: {safe_summary(res)}")
            if args[:2] == ("audit", "--since"):
                expect(isinstance(res.get("baseline"), dict), f"audit --since: {safe_summary(res)}")

        def all_type(vt):  # every changed row is a visual of this type
            return lambda v: nonempty(v) and all(isinstance(c, dict) and c.get("type") == vt for c in v)
        for args, checks in (
                (("style", "E2E Page", "--type", "clusteredColumnChart", "--set", "labels.show=true",
                  "--set", "title.text=Hours by status", "--set", "dataPoint.fill=theme:2:-25",
                  "--set", "legend.position=Top"), (("target", ABSENT), ("changed", all_type("clusteredColumnChart")))),
                (("style", "E2E Page", "--all", "--set", "container.border.show=true"),
                 (("target", ABSENT), ("changed", lambda v: nonempty(v) and len(
                     {c.get("type") for c in v if isinstance(c, dict)}) > 1))),  # --all spans several visual types
                (("style", "E2E Page", "--type", "card", "--set", "labels.fontSize=20",
                  "--set", "labels.color=#118DFF"),
                 (("target", ABSENT), ("changed", all_type("card")))),
                (("style", "--list", "--type", "kpi"),
                 (("action", "list"), ("type", "kpi"), ("visual_objects", list), ("changed", ABSENT)))):
            res = r.pbz(*args)
            expect_ok(res, "style", " ".join(args[:2]))
            expect(res.get("changed") or res.get("action") == "list", f"{' '.join(args[:2])}: {safe_summary(res)}")
            expect(payload_ok(res, checks), f"{' '.join(args[:2])} payload: {safe_summary(res)}")
        for args, verb, checks in (
                (("culture", "add", "fr-FR"), "culture", (("action", "added"), ("culture", "fr-FR"))),
                (("translate", "fr-FR", "Hours", "--caption", "Heures"), "translate",
                 (("culture", "fr-FR"), ("kind", "table"), ("object", "Hours"), ("set", ["caption"]))),
                (("translate", "fr-FR", "[Total Hours]", "--caption", "Heures totales"), "translate",
                 (("culture", "fr-FR"), ("kind", "measure"), ("object", "[Total Hours]"), ("set", ["caption"]))),
                (("perspective", "add", "E2E View"), "perspective", (("action", "added"), ("perspective", "E2E View"))),
                (("perspective", "include", "E2E View", "Project", "[Total Hours]"), "perspective",
                 (("action", "include"), ("perspective", "E2E View"), ("changes", nonempty))),
                (("role", "filter", "E2E Role", "Project", "[Status] = \"Active\""), "role",
                 (("action", "filtered"), ("role", "E2E Role"), ("table", "Project"))),
                (("refresh-policy", "show"), "refresh-policy",
                 (("action", "show"), ("policies", list), ("parameters", list))),
                (("synth", "build"), "synth-build", (("valid", True), ("profile", "standard"))),
                (("consumers", "add", "--object", "[Active Hours]", "--label", "E2E pack"), "consumers",
                 (("action", "add"), ("label", "E2E pack"))),
                (("consumers", "list"), "consumers", (("action", "list"), ("consumers", nonempty))),
                (("visual", "list"), "visual", (("action", "list"), ("builtin", int), ("custom", list))),
                (("visual", "roles", "kpi"), "visual", (("action", "roles"), ("visual_type", "kpi"), ("roles", list)))):
            res = r.pbz(*args)
            expect_ok(res, verb, " ".join(args[:2]))
            expect(payload_ok(res, checks), f"{' '.join(args[:2])} payload: {safe_summary(res)}")
        res = r.pbz("unused", "--all")
        expect_ok(res, "unused", "unused --all outcome")
        ah = next((o for o in res.get("objects", []) if o.get("name") == "Active Hours"), {})
        expect(res.get("scope", {}).get("consumers") and ah.get("state") in ("used", "used_external"),
               f"unused with a registered consumer: {safe_summary(ah)} {safe_summary(res.get('scope'))}")
        res = r.pbz("validate")
        expect_outcome(res, "validate", {(0, "SUCCEEDED")}, "validate outcome")
        expect(isinstance(res.get("findings"), list), f"validate findings: {safe_summary(res)}")
        expect(not [f for f in res.get("findings", []) if f.get("severity") == "error"],
               f"validate after authoring: {safe_summary(res)}")
        tdir = os.path.join(ws_dir, "pbz-workspace", "Canary.SemanticModel", "definition", "tables")
        with open(os.path.join(tdir, "Hours.tmdl"), "a", encoding="utf-8", newline="") as f:
            f.write("\n\tmeasure 'E2E Added' = [Total Hours] * 2\n\t\tformatString: 0\n")
        res = r.pbz("push")
        expect_outcome(res, "push", {(3, "BLOCKED")}, "push with Desktop open outcome")
        expect(res.get("result") == "DESKTOP_OPEN", "push with Desktop open not refused")
        cres = close_desktop(r)  # closed, or WAITING_ON_DIALOG then killed: each action binds its own pair
        expect(desktop_close_ok(cres), f"desktop close outcome: {safe_summary(cres)}")
        res = r.pbz("push")
        expect_outcome(res, "push", {(0, "SUCCEEDED")}, "push outcome")
        expect(res.get("result") == "PUSHED", f"push: {safe_summary(res)}")
        expect(img in (res.get("images_installed") or []),
               f"push did not install the image: {safe_summary(res.get('images_installed'))}")
        # Desktop must open the authored report (new page types, filters, links, formatting, images) cleanly
        res = r.pbz("desktop", "open", "--wait", "480", timeout=900)
        expect_ok(res, "desktop", "desktop reopen outcome")
        expect(res.get("open") and res.get("engine") == "READY", f"desktop reopen after authoring: {safe_summary(res)}")
        res = r.pbz("health")  # [Broken Measure] is never fixed: health still fails on it
        expect_outcome(res, "health", {(1, "FAILED")}, "health after authoring outcome")
        expect(any(e.get("name") == "Broken Measure" for e in res.get("errors", [])),
               f"health after authoring: {safe_summary(res)}")
        res = r.pbz("smoke", "--page", "E2E Page")  # actionButton/image are non-data: BLOCKED as above
        expect_outcome(res, "smoke", {(3, "BLOCKED")}, "smoke on the authored page outcome")
        expect(smoke_summary_ok(res), f"smoke on the authored page: {safe_summary(res)}")
        cres = close_desktop(r)
        expect(desktop_close_ok(cres), f"desktop close after authoring outcome: {safe_summary(cres)}")
        res = r.pbz("handoff")
        expect_ok(res, "handoff", "handoff")
        memdir = os.path.join(tmp, "memory")
        os.makedirs(memdir)
        pol_path = os.path.join(ws_dir, ".pbz", "policy.json")
        pol = json.loads(open(pol_path, encoding="utf-8").read()) if os.path.exists(pol_path) else {}
        pol["memory_dirs"] = [memdir]
        os.makedirs(os.path.dirname(pol_path), exist_ok=True)
        with open(pol_path, "w", encoding="utf-8") as f:
            json.dump(pol, f)
        with open(os.path.join(memdir, "note.md"), "w", encoding="utf-8") as f:
            f.write(f"Owner {person} logged {hours_value} hours; 42% blank; cost $1,234; contact {email}.\n")
        res = r.pbz("memscrub", "--dir", memdir, "--show", "note.md")
        # a refusal raised as PbzError: the CLI error envelope carries no verb, so only the pair binds
        expect(not res.get("_unparsed") and "verb" not in res and outcome_pair(res) == (2, "FAILED"),
               f"memscrub outcome: {safe_summary(res)}")
        expect(res.get("error") == "HUMAN_ONLY" and "scrubbed_text" not in res, f"memscrub: {safe_summary(res)}")
    except Exception as e:  # type only: a message or traceback could quote a canary
        scenario_error = safe_exception_summary(e)
    finally:
        try:
            close_desktop(r)
        except Exception as e:
            fails.append(f"cleanup failed: {safe_exception_summary(e)}")

    if scenario_error is not None:
        fails.append("the scenario raised an exception; its type is printed below")
    # exemptions: labels of the allowlisted category columns (readable by design), and identifiers
    # written into DAX, each only at its permitted locations (scan_corpus). Personal / ID columns
    # must never be exempt. Exempt values are never printed.
    allowlist = b["canary-exempt-columns"]
    expect(len(allowlist) == 2 and set(allowlist) == {"Project[Status]", "ExceptionType[Label]"},
           f"canary-exempt-columns must list exactly the 2 approved columns, got {len(allowlist)} line(s)")
    try:
        from pbz import policy as policy_mod, tmdl as tmdl_mod
        from pbz.classify import Classifier
        ws = Workspace(ws_dir)
        ws.private = os.path.join(private_root, ws.id)
        clf = Classifier(tmdl_mod.load_model(os.path.join(ws_dir, "Canary.SemanticModel", "definition")), ws.private,
                         policy_mod.load(ws))
        raw = dpapi.read_protected(os.path.join(ws.private, "categories.bin"))
        category_exempt, stray = category_exemption(json.loads(raw) if raw else {}, clf.column_class, strings,
                                                    allowlist)
        expect(not stray, f"{stray} canary value(s) in category columns outside canary-exempt-columns")
        identifier_exempt = identifier_canaries
        sensitive_cols = ["Person[Name]", "Person[Email]", "Project[Title]", "ExceptionType[Code]", "Hours[Person]"]
        expect(all(clf.column_class(*[x.rstrip("]") for x in s.split("[")]) == "sensitive" for s in sensitive_cols),
               "a personal / ID column is not classified sensitive")
        corpus = corpus_sources(r)
    except Exception as e:  # type only: a traceback could quote a canary
        fails.append(f"exemption construction failed: {safe_exception_summary(e)}")
        category_exempt, identifier_exempt = {}, identifier_canaries
        corpus = list(r.records)
    leaks, errors = scan_corpus(corpus, strings, numbers, stems, category_exempt, identifier_exempt)
    expect(not errors, f"{len(errors)} corpus scan error(s)")
    expect(not leaks, leak_summary(leaks))
    print(f"exempt by design: {len(set().union(*category_exempt.values()))} category in {len(category_exempt)} "
          f"column(s), {len(identifier_exempt)} identifier")
    print("steps:", "; ".join(r.log))
    if scenario_error is not None:
        print("scenario exception:", scenario_error)
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    if fails:
        print("workspace kept at", tmp)
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
