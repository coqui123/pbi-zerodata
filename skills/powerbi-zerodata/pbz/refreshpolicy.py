"""`pbz refresh-policy set|remove|show`: configure incremental refresh on an import table in the mirror.
Adds the RangeStart / RangeEnd DateTime parameters, a folding-friendly filter step (>= start, < end) to
the table's query, and the refreshPolicy block (store / refresh windows, optional change detection).
Partitions are created by the service on publish; nothing here can prove refresh or folding."""
from __future__ import annotations

import datetime
import os
import re
import uuid

from . import lexers, mlineage, tmdl
from .common import PbzError, commit_bytes, read_definition_text, write_text
from .tokens import apply_edits

UNITS = ("day", "month", "quarter", "year")
FILTER_STEP = "pbz Incremental Filter"


def _unique_step_name(base: str, taken: set[str]) -> str:
    name = base
    suffix = 2
    while name in taken:
        name = f"{base} {suffix}"
        suffix += 1
    return name


def _outer_in(toks) -> int:
    """Index of the outer `in` token: the same let/in pairing walk split_steps
    performs (bracket depth plus nested-let depth), so an `in` that shares a line
    with a step or with the result is found structurally, never by line position."""
    depth, i = 0, 1
    while i < len(toks):
        t = toks[i]
        if depth == 0 and t.kind == "ident" and t.text == "in":
            return i
        if t.kind == "op" and t.text in "([{":
            depth += 1
        elif t.kind == "op" and t.text in ")]}":
            depth -= 1
        elif t.kind == "ident" and t.text == "let":
            depth += 1
        elif t.kind == "ident" and t.text == "in" and depth > 0:
            depth -= 1
        i += 1
    return -1


def _line_indent(src: str, pos: int) -> str:
    start = src.rfind("\n", 0, pos) + 1
    return re.match(r"[ \t]*", src[start:]).group(0).strip("\t")


def _polling_lines(new_src: str, dcol, name: str = "pbz Change Detection") -> list[str]:
    """The polling expression built from the parsed let/in structure only: the
    source head through the last step token, a comma, the original trivia (so a
    trailing comment can never swallow the comma), the change-detection step,
    and the outer `in` with the change-detection result. Layout-independent:
    one-line and shared-line queries build the same shape as the standard
    multi-line layout, whose emitted bytes are unchanged."""
    steps, result = mlineage.split_steps(new_src)
    if steps is None or result is None:
        raise PbzError("UNSUPPORTED", "the query is not a simple `let ... in <step>`")
    toks = lexers.significant(lexers.lex_m(new_src))
    at = _outer_in(toks)
    if at < 0 or at + 1 >= len(toks):
        raise PbzError("UNSUPPORTED", "the query is not a simple `let ... in <step>`")
    last_tok, in_tok = toks[at - 1], toks[at]
    result_ref = toks[at + 1].text
    step_indent = _line_indent(new_src, toks[1].start)
    if new_src.rfind("\n", 0, toks[1].start) == new_src.rfind("\n", 0, toks[0].start) or not step_indent:
        step_indent = "    "
    in_indent = _line_indent(new_src, toks[0].start)
    trivia = new_src[last_tok.end:in_tok.start]
    text = (new_src[:last_tok.end] + "," + trivia + ("" if trivia.endswith("\n") else "\n")
            + step_indent + f'#"{name}" = List.Max({result_ref}{_field(dcol.source_column)})'
            + "\n" + in_indent + "in"
            + "\n" + step_indent + f'#"{name}"')
    return [ln.strip("\t") for ln in text.splitlines() if ln.strip()]


def _model(project):
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    return mdef, tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))


def _write(mdef: str, rel: str, text: str) -> None:
    path = os.path.join(mdef, *rel.split("/"))
    bom = read_definition_text(path)[1] if os.path.exists(path) else b""
    write_text(path, text, bom)


def _m_name(s: str) -> str:
    return s if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s) else '#"' + s.replace('"', '""') + '"'


def _field(s: str) -> str:
    return "[" + s.replace("]", "]]") + "]" if re.fullmatch(r"[^\[\]#\"=,]+", s) else '[#"' + s.replace('"', '""') + '"]'


def _partition(model, t):
    parts = [p for p in t.partition_nodes if (p.decl_value.strip().lower() or "m") == "m"]
    if len(parts) != 1:
        raise PbzError("UNSUPPORTED", "incremental refresh needs a table with exactly one Power Query (M) partition")
    p = parts[0]
    reg = next((r for r in model.docs[p.file].regions if r.node is p and r.kind == "m"), None)
    if reg is None:
        raise PbzError("UNSUPPORTED", "the partition has no M expression")
    return p, reg


def _params(mdef: str, model) -> tuple[list[str], str | None]:
    """Plan RangeStart / RangeEnd parameters. Returns created names and the new file text, or None."""
    made = []
    path = os.path.join(mdef, "expressions.tmdl")
    text = read_definition_text(path)[0] if os.path.exists(path) else ""
    eol = "\r\n" if "\r\n" in text else "\n"
    for name, (y, mo) in (("RangeStart", (2024, 1)), ("RangeEnd", (2024, 2))):
        variant = next((e for e in model.expressions if e != name and e.lower() == name.lower()), None)
        if variant is not None:
            raise PbzError("UNSUPPORTED", f"expression {variant} conflicts with required parameter {name}")
        if name in model.expressions:
            node = model.expressions[name]
            expr = model.text_of(node.expr) if node.expr is not None else ""
            if not _compatible_datetime_param(expr):
                raise PbzError("UNSUPPORTED", f"{name} exists but is not a compatible DateTime parameter; fix or remove it")
            continue
        block = (f"expression {name} = #datetime({y}, {mo}, 1, 0, 0, 0) meta [IsParameterQuery=true, Type=\"DateTime\", "
                 f"IsParameterQueryRequired=true]{eol}\tlineageTag: {uuid.uuid4()}{eol}{eol}\tannotation PBI_ResultType = DateTime{eol}")
        text = (text.rstrip("\r\n") + eol + eol if text.strip() else "") + block
        made.append(name)
    return made, (text if made else None)


def _depths(toks):
    """Yield the depth before each token, treating lexed field accesses as leaves."""
    depth = 0
    for t in toks:
        yield depth
        if t.kind == "op" and t.text in "([{":
            depth += 1
        elif t.kind == "op" and t.text in ")]}":
            depth -= 1


def _parenthesized(toks) -> bool:
    """Check that the opening parenthesis closes at the end of the expression."""
    if len(toks) < 2 or (toks[0].kind, toks[0].text) != ("op", "(") or (toks[-1].kind, toks[-1].text) != ("op", ")"):
        return False
    depths = list(_depths(toks))
    return depths[-1] == 1 and all(depth > 0 for depth in depths[1:])


def _unwrap(toks):
    while _parenthesized(toks):
        toks = toks[1:-1]
    return toks


def _split_top(toks, kind, text):
    """Split only at separators outside nested expressions."""
    start = 0
    for i, (t, depth) in enumerate(zip(toks, _depths(toks))):
        if depth == 0 and (t.kind, t.text) == (kind, text):
            yield toks[start:i]
            start = i + 1
    yield toks[start:]


_INTRINSIC_ARITIES = {"binary": 1, "date": 3, "datetime": 6, "datetimezone": 8,
                     "duration": 4, "table": 2, "time": 3}
_VALUE_INTRINSICS = ("infinity", "nan", "sections", "shared")


def _metadata_value_end(toks, i: int) -> int | None:
    """Return the index after one metadata primary, or None on invalid syntax."""
    if i >= len(toks):
        return None
    kind, text = toks[i].kind, toks[i].text
    if kind in {"num", "str"} or (kind == "ident" and text in {"true", "false", "null"}):
        return i + 1
    if kind == "bracket" and not toks[i].value:
        return i + 1  # The lexer can fold a whitespace-only empty record.
    if kind == "op" and text in {"+", "-"}:
        return i + 2 if i + 1 < len(toks) and toks[i + 1].kind == "num" else None
    arity = None
    if (kind, text) == ("op", "#"):
        i += 1
        if i >= len(toks) or toks[i].kind != "ident" or toks[i - 1].end != toks[i].start:
            return None
        kind, text = toks[i].kind, toks[i].text
        if text in _VALUE_INTRINSICS:
            if i + 1 < len(toks) and (toks[i + 1].kind, toks[i + 1].text) == ("op", "("):
                return None
            return i + 1
        arity = _INTRINSIC_ARITIES.get(text)
        if arity is None:
            return None
    if kind == "ident":
        if text in {"and", "as", "each", "else", "error", "false", "if", "in", "is", "let",
                    "meta", "not", "null", "or", "otherwise", "section", "shared", "then", "true",
                    "try", "type"}:
            return None
        i += 1
        if i >= len(toks) or (toks[i].kind, toks[i].text) != ("op", "("):
            return None
        opener = "call"
    elif kind == "op" and text in {"{", "[", "("}:
        opener = text
    else:
        return None

    closer = {"{": "}", "[": "]", "(": ")", "call": ")"}[opener]
    i += 1
    if opener != "(" and i < len(toks) and (toks[i].kind, toks[i].text) == ("op", closer):
        return i + 1 if arity is None else None
    names = set()
    count = 0
    while i < len(toks):
        if opener == "[":
            if (i + 1 >= len(toks) or toks[i].kind not in {"ident", "qident"}
                    or (toks[i + 1].kind, toks[i + 1].text) != ("op", "=")):
                return None
            name = toks[i].text if toks[i].kind == "ident" else toks[i].value
            if name in names:
                return None
            names.add(name)
            i += 2
        end = _metadata_value_end(toks, i)
        if end is None or end >= len(toks) or toks[end].kind != "op":
            return None
        count += 1
        if toks[end].text == closer:
            return end + 1 if arity is None or count == arity else None
        if opener == "(" or toks[end].text != ",":
            return None
        i = end + 1
    return None


def _compatible_datetime_param(text: str) -> bool:
    toks = lexers.significant(lexers.lex_m(text))
    shape = [(t.kind, t.text) for t in toks]
    if (len(toks) < 18 or shape[:3] != [("op", "#"), ("ident", "datetime"), ("op", "(")]
            or toks[0].end != toks[1].start or shape[4:14:2] != [("op", ",")] * 5
            or shape[14:17] != [("op", ")"), ("ident", "meta"), ("op", "[")]
            or shape[-1] != ("op", "]")):
        return False
    args = toks[3:14:2]
    if any(t.kind != "num" or not re.fullmatch(r"[0-9]+", t.text) for t in args):
        return False
    try:
        datetime.datetime(*(int(t.text) for t in args))
    except (ValueError, OverflowError):
        return False

    body = toks[17:-1]
    closers = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for t in body:
        if t.kind == "op":
            if t.text in closers:
                stack.append(closers[t.text])
            elif t.text in closers.values() and (not stack or stack.pop() != t.text):
                return False
    if stack:
        return False

    # Commas in unparenthesized expressions can look like metadata field separators.
    if any(depth == 0 and (
            (t.kind == "ident" and t.text in {"let", "in", "if", "then", "else", "try", "otherwise"})
            or (t.kind == "op" and t.text in {"=>", "?"})) for t, depth in zip(body, _depths(body))):
        return False

    fields = {}
    for field in _split_top(body, "op", ","):
        if len(field) < 3 or field[0].kind != "ident" or (field[1].kind, field[1].text) != ("op", "="):
            return False
        name = field[0].text
        if name in fields:
            return False
        value = field[2:]
        try:
            end = _metadata_value_end(value, 0)
        except RecursionError:
            return False
        if end != len(value):
            return False
        fields[name] = [(t.kind, t.value if t.kind == "str" else t.text) for t in value]
    return (fields.get("IsParameterQuery") == [("ident", "true")]
            and fields.get("Type") == [("str", "DateTime")]
            and fields.get("IsParameterQueryRequired") == [("ident", "true")])


def _range_bound(toks, column):
    """Normalize a direct comparison with the row field on either side."""
    tokens = [(t.kind, t.value if t.kind in ("bracket", "qident") else t.text) for t in toks]
    if len(tokens) < 3:
        return None
    if tokens[0] in (("ident", "RangeStart"), ("ident", "RangeEnd")):
        param, op, *field = tokens
        op = {("op", "<="): ("op", ">="), ("op", ">"): ("op", "<")}.get(op)
    else:
        *field, op, param = tokens
    if field[:1] == [("ident", "_")]:
        field = field[1:]
    if field not in ([("bracket", column)], [("op", "["), ("qident", column), ("op", "]")]):
        return None
    if (param, op) in ((("ident", "RangeStart"), ("op", ">=")), (("ident", "RangeEnd"), ("op", "<"))):
        return param[1]
    return None


class _ConjunctParser:
    keywords = {"let", "in", "if", "then", "else", "try", "otherwise", "each",
                "error", "meta", "and", "or", "not", "is", "as", "section", "shared", "type"}
    primitive_types = {"logical", "number", "text", "date", "datetime", "datetimezone",
                       "time", "duration", "binary", "table", "record", "list",
                       "function", "any", "none"}

    def __init__(self, toks):
        self.toks = toks
        self.tokens = [(t.kind, t.text) for t in toks]
        self.i = 0

    def take(self, kind, *texts):
        if self.i < len(self.tokens) and self.tokens[self.i][0] == kind and (not texts or self.tokens[self.i][1] in texts):
            self.i += 1
            return True
        return False

    def arguments(self, closer, arity=None):
        if self.take("op", closer):
            return arity is None
        count = 0
        while self.expr():
            count += 1
            if self.take("op", closer):
                return arity is None or count == arity
            if not self.take("op", ","):
                break
        return False

    def identifier(self):
        return self.i < len(self.tokens) and self.tokens[self.i][1] not in self.keywords and self.take("ident")

    def field_or_record(self, allow_record):
        if self.take("bracket"):
            name = self.toks[self.i - 1].value
            if allow_record and not name:
                return True
            field = lexers.significant(lexers.lex_m(name))
            return len(field) == 1 and field[0].kind == "ident"
        if not self.take("op", "["):
            return False
        if allow_record and self.take("op", "]"):
            return True
        names = set()
        while self.take("ident") or self.take("qident") or self.take("str"):
            name = self.toks[self.i - 1].value
            if allow_record and not names and self.take("op", "]"):
                return True
            if not allow_record:
                return self.take("op", "]")
            if name in names or not self.take("op", "=") or not self.expr():
                return False
            names.add(name)
            if self.take("op", "]"):
                return True
            if not self.take("op", ","):
                break
        return False

    def primary(self):
        if self.take("num") or self.take("str") or self.take("ident", "true", "false", "null"):
            return True
        if self.take("ident", "not"):
            return self.primary()
        if self.take("op", "+", "-"):
            return self.take("num")
        if self.take("op", "("):
            return self.expr() and self.take("op", ")")
        if self.take("op", "{"):
            return self.arguments("}")
        if self.take("op", "#"):
            if self.i >= len(self.toks) or self.toks[self.i - 1].end != self.toks[self.i].start:
                return False
            if self.take("ident", *_VALUE_INTRINSICS):
                return self.tokens[self.i:self.i + 1] != [("op", "(")]
            if not self.take("ident", *_INTRINSIC_ARITIES):
                return False
            arity = _INTRINSIC_ARITIES[self.tokens[self.i - 1][1]]
            return self.take("op", "(") and self.arguments(")", arity)
        if self.identifier():
            if self.take("op", "("):
                return self.arguments(")")
            if self.i < len(self.tokens) and (self.tokens[self.i][0] == "bracket" or self.tokens[self.i] == ("op", "[")):
                return self.field_or_record(False)
            return True
        return self.field_or_record(True)

    def chain(self, operand, kind, *operators):
        if not operand():
            return False
        while self.take(kind, *operators):
            if not operand():
                return False
        return True

    def additive(self):
        return self.chain(self.primary, "op", "+", "-", "*", "/", "&")

    def record_type(self):
        if self.take("op", "]"):
            return True
        names = set()
        while self.take("ident") or self.take("qident"):
            field = self.toks[self.i - 1]
            name = field.text if field.kind == "ident" else field.value
            if name in names or not self.take("op", "=") or not self.type_expression():
                return False
            names.add(name)
            if self.take("op", "]"):
                return True
            if not self.take("op", ","):
                break
        return False

    def type_expression(self):
        self.take("ident", "nullable")
        if self.take("op", "{"):
            return self.type_expression() and self.take("op", "}")
        if self.take("op", "("):
            return self.type_expression() and self.take("op", ")")
        if self.take("op", "["):
            return self.record_type()
        if not self.take("ident", *self.primitive_types):
            return False
        if self.tokens[self.i - 1][1] == "table" and self.take("op", "["):
            return self.record_type()
        if self.tokens[self.i:self.i + 2] != [("op", "?"), ("op", "?")]:
            self.take("op", "?")
        return True

    def comparison(self):
        if not self.additive():
            return False
        if self.take("op", "=", "<>", "<", ">", "<=", ">="):
            return self.additive()
        if self.take("ident", "is", "as"):
            return self.type_expression()
        return True

    def coalesce(self):
        if not self.chain(self.comparison, "ident", "and"):
            return False
        while self.take("op", "?"):
            if not self.take("op", "?") or not self.chain(self.comparison, "ident", "and"):
                return False
        return True

    def expr(self):
        return self.chain(self.coalesce, "ident", "or")


def _valid_conjunct(toks) -> bool:
    """Parse the entire conjunct using the supported predicate grammar."""
    parser = _ConjunctParser(toks)
    try:
        return parser.expr() and parser.i == len(parser.tokens)
    except RecursionError:
        return False


def _has_range_filter(steps, result, column) -> bool:
    """Require both range bounds in the filter that produces the query result."""
    by_name = dict(steps)
    seen = set()
    while result in by_name and result not in seen:
        seen.add(result)
        toks = by_name[result]
        if len(toks) == 1 and toks[0].kind in ("ident", "qident"):
            result = toks[0].value or toks[0].text
        else:
            break
    else:
        return False
    if not toks or (toks[0].kind, toks[0].text) != ("ident", "Table.SelectRows") or not _parenthesized(toks[1:]):
        return False
    args = list(_split_top(toks[2:-1], "op", ","))
    if len(args) != 2 or not all(args) or (args[1][0].kind, args[1][0].text) != ("ident", "each"):
        return False
    if not _valid_conjunct(args[0]):
        return False
    predicate = _unwrap(args[1][1:])
    # These operators can make a top-level comparison conditional.
    if any(depth == 0 and (
            (t.kind == "ident" and t.text in {"or", "if", "then", "else", "try", "otherwise", "let", "in", "each", "error"})
            or (t.kind == "op" and t.text in {"=>", "?"})) for t, depth in zip(predicate, _depths(predicate))):
        return False
    bounds = set()
    for part in _split_top(predicate, "ident", "and"):
        if not _valid_conjunct(part):
            return False
        bounds.add(_range_bound(_unwrap(part), column))
    return {"RangeStart", "RangeEnd"} <= bounds


def set_policy(ws, project, table: str, date_col: str, store: int, store_unit: str, refresh: int, refresh_unit: str,
               detect: str | None = None, complete: bool = False, hybrid: bool = False) -> dict:
    if store_unit not in UNITS or refresh_unit not in UNITS or store < 1 or refresh < 1:
        raise PbzError("BAD_REQUEST", "windows are positive numbers of day, month, quarter or year")
    mdef, model = _model(project)
    t = model.table(table)
    if t is None or t.node is None:
        raise PbzError("NOT_FOUND", f"table {table}")
    if any(c.kind == "refreshPolicy" for c in t.node.children):
        raise PbzError("NAME_TAKEN", "the table already has a refresh policy (pbz refresh-policy remove first)")
    c = model.column(t.name, date_col.strip("[]'"))
    if c is None or not c.source_column:
        raise PbzError("NOT_FOUND", f"import column {date_col} of {t.name}")
    if not c.data_type.lower().startswith("date"):
        raise PbzError("UNSUPPORTED", "the filter column must be dateTime (convert integer date keys in Power Query first)")
    dcol = model.column(t.name, detect.strip("[]'")) if detect else None
    if detect and (dcol is None or not dcol.source_column):
        raise PbzError("NOT_FOUND", f"import column {detect} of {t.name}")
    p, reg = _partition(model, t)
    doc = model.docs[p.file]
    src = doc.text[reg.start:reg.end]
    steps, result = mlineage.split_steps(src)
    if steps is None or result is None:
        raise PbzError("UNSUPPORTED", "the query is not a simple `let ... in <step>`")
    for name, _ in steps:
        if name in ("RangeStart", "RangeEnd"):
            raise PbzError("UNSUPPORTED", f"{name} is a local query binding that shadows the refresh parameter")
        if name == "Table.SelectRows" or (dcol is not None and name == "List.Max"):
            raise PbzError("UNSUPPORTED", f"{name} is a local query binding that shadows the built-in function")
    made, expr = _params(mdef, model)
    taken = {name for name, _ in steps}
    # 1) filter step in the partition query
    if _has_range_filter(steps, result, c.source_column):
        new_src, filtered = src, "EXISTING"
    else:
        toks = lexers.significant(lexers.lex_m(src))
        in_tok = next(i for i in range(len(toks) - 1, -1, -1) if toks[i].kind == "ident" and toks[i].text == "in")
        last = toks[in_tok + 1]
        line_start = src.rfind("\n", 0, toks[1].start) + 1
        indent = re.match(r"[ \t]*", src[line_start:]).group(0)
        f = _field(c.source_column)
        name = _unique_step_name(FILTER_STEP, taken)
        taken.add(name)
        step = (f",\n{indent}#\"{name}\" = Table.SelectRows({last.text}, each {f} >= RangeStart and "
                f"{f} < RangeEnd)")
        prev_end = toks[in_tok - 1].end
        new_src = src[:prev_end] + step + src[prev_end:last.start] + f'#"{name}"' + src[last.end:]
        filtered = "ADDED"
    # 2) the refreshPolicy block (source expression = the filtered query)
    eol = "\r\n" if "\r\n" in doc.text else "\n"
    expr_lines = [ln.strip("\t") for ln in new_src.splitlines() if ln.strip()]
    base = "\t" * 4
    lines = ["\trefreshPolicy", "\t\tpolicyType: basic", f"\t\trollingWindowGranularity: {store_unit}",
             f"\t\trollingWindowPeriods: {store}", f"\t\tincrementalGranularity: {refresh_unit}",
             f"\t\tincrementalPeriods: {refresh}"]
    if complete:
        lines.append("\t\tincrementalPeriodsOffset: -1")
    if hybrid:
        lines.append("\t\tmode: hybrid")
    lines.append("\t\tsourceExpression =")
    lines += [base + ln for ln in expr_lines]
    if dcol is not None:
        detect_name = _unique_step_name("pbz Change Detection", taken)
        lines.append("\t\tpollingExpression =")
        lines += [base + ln for ln in _polling_lines(new_src, dcol, detect_name)]
    block = eol.join(lines) + eol + eol
    kids = [ch for ch in t.node.children if ch.kind not in ("annotation", "changedProperty")]
    at = tmdl.block_span(doc, kids[0])[0] if kids else tmdl.block_span(doc, t.node)[1]
    edits = [(reg.start, reg.end, new_src), (at, at, block)] if filtered == "ADDED" else [(at, at, block)]
    ops = []
    if expr is not None:
        epath = os.path.join(mdef, "expressions.tmdl")
        ebom = read_definition_text(epath)[1] if os.path.exists(epath) else b""
        ops.append(("write", epath, expr, ebom))
    ppath = os.path.join(mdef, *p.file.split("/"))
    _t, pbom = read_definition_text(ppath)
    ops.append(("write", ppath, apply_edits(doc.text, sorted(edits)), pbom))
    commit_bytes(ops)
    files = [f"{project.name}.SemanticModel/definition/{p.file}"] + (
        [f"{project.name}.SemanticModel/definition/expressions.tmdl"] if made else [])
    return {"verb": "refresh-policy", "action": "set", "table": t.name, "status": "CONFIGURED_NOT_REFRESH_VERIFIED",
            "store": f"{store} {store_unit}(s)", "refresh": f"{refresh} {refresh_unit}(s)", "filter_step": filtered,
            "parameters_created": made, "change_detection": bool(dcol), "files": files,
            "next": "pbz diff, pbz push; partitions are created when the service refreshes after publish. Keep the "
                    "RangeStart/RangeEnd window small in Desktop. Folding is not verified offline."}


def remove_policy(ws, project, table: str) -> dict:
    mdef, model = _model(project)
    t = model.table(table)
    if t is None or t.node is None:
        raise PbzError("NOT_FOUND", f"table {table}")
    rp = next((ch for ch in t.node.children if ch.kind == "refreshPolicy"), None)
    if rp is None:
        raise PbzError("NOT_FOUND", f"{t.name} has no refresh policy")
    doc = model.docs[rp.file]
    _write(mdef, rp.file, apply_edits(doc.text, [tmdl.block_span(doc, rp) + ("",)]))
    return {"verb": "refresh-policy", "action": "removed", "table": t.name,
            "note": "the RangeStart filter step and the parameters stay; remove them in Power Query if unwanted",
            "next": "pbz diff, pbz push"}


def show(ws, project, table: str | None = None) -> dict:
    _mdef, model = _model(project)
    out = []
    for t in model.tables.values():
        if table and t.name.lower() != table.lower():
            continue
        rp = next((ch for ch in (t.node.children if t.node else []) if ch.kind == "refreshPolicy"), None)
        if rp is None:
            continue
        out.append({"table": t.name, **{k: rp.props[k].strip() for k in ("policyType", "rollingWindowGranularity",
                    "rollingWindowPeriods", "incrementalGranularity", "incrementalPeriods", "incrementalPeriodsOffset",
                    "mode") if k in rp.props},
                    "change_detection": any(r.prop == "pollingExpression" for r in model.docs[rp.file].regions if r.node is rp)})
    params = sorted(e for e in model.expressions if e.lower() in ("rangestart", "rangeend"))
    return {"verb": "refresh-policy", "action": "show", "policies": out, "parameters": params}
