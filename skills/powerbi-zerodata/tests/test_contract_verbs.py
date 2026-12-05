"""Every engine dispatch verb has a schema entry and a CONTRACT.md heading.

Run: python tests/test_contract_verbs.py
"""
from __future__ import annotations

import json
import os
import re
import unicodedata
import unittest
import sys
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pbz import engine

ENGINE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "engine")


_IDENTIFIER_CATEGORIES = {"Lu", "Ll", "Lt", "Lm", "Lo", "Nl", "Nd", "Mn", "Mc", "Pc", "Cf"}


def _identifier_char(ch: str) -> bool:
    return ch == "_" or unicodedata.category(ch) in _IDENTIFIER_CATEGORIES


def _escape_continues_identifier(masked: str, pos: int) -> bool:
    if pos + 1 >= len(masked) or masked[pos] != "\\" or masked[pos + 1] not in "uU":
        return False
    count = 4 if masked[pos + 1] == "u" else 8
    digits = masked[pos + 2:pos + 2 + count]
    if len(digits) != count or any(c not in "0123456789abcdefABCDEF" for c in digits):
        return False
    return _identifier_char(chr(int(digits, 16)))


def _find_declaration(masked: str, phrase: str, start: int):
    i = masked.find(phrase, start)
    while i != -1:
        before = masked[i - 1] if i > 0 else ""
        after_at = i + len(phrase)
        after = masked[after_at] if after_at < len(masked) else ""
        if (not before or not _identifier_char(before)) and (
                not after or not _identifier_char(after)
                and not _escape_continues_identifier(masked, after_at)):
            return i
        i = masked.find(phrase, i + 1)
    return -1


def dispatch_verbs(text: str) -> list[str]:
    masked = _code_mask(text)
    opening = _find_declaration(masked, "static JsonObject Dispatch", 0)
    if opening == -1:
        raise ValueError("missing dispatch boundary: static JsonObject Dispatch")
    body_start = opening + len("static JsonObject Dispatch")
    closing = _find_declaration(masked, "static readonly JsonSerializerOptions", body_start)
    if closing == -1:
        raise ValueError("missing dispatch boundary: static readonly JsonSerializerOptions")
    return _body_verbs(text[body_start:closing])


def _is_raw_start(text, i):
    j = i
    while j < len(text) and text[j] == '$':
        j += 1
    return text.startswith('"""', j)


def _cs_literal_end(text, i):
    n = len(text)
    if _is_raw_start(text, i):
        return _cs_raw_end(text, i)
    if (text[i] == '@' and i + 1 < n and text[i + 1] == '"'
            or text[i] == '$' and i + 2 < n and text[i + 1] == '@' and text[i + 2] == '"'
            or text[i] == '@' and i + 2 < n and text[i + 1] == '$' and text[i + 2] == '"'):
        return _cs_verbatim_end(text, i)
    if text[i] == '$' and i + 1 < n and text[i + 1] == '"':
        return _cs_quoted_end(text, i + 1)
    if text[i] in '"\'':
        return _cs_quoted_end(text, i)
    return None


def _cs_hole_end(text, i):
    depth = 0
    n = len(text)
    while i < n:
        if text.startswith('//', i):
            end = text.find('\n', i)
            i = n if end == -1 else end
            continue
        if text.startswith('/*', i):
            end = text.find('*/', i + 2)
            i = n if end == -1 else end + 2
            continue
        ch = text[i]
        if ch == '{':
            depth += 1
            i += 1
            continue
        if ch == '}':
            depth -= 1
            i += 1
            if depth == 0:
                return i
            continue
        end = _cs_literal_end(text, i)
        if end is not None:
            i = end
            continue
        i += 1
    return i


def _cs_quoted_end(text, i):
    quote = text[i]
    interpolated = i > 0 and text[i - 1] == '$'
    n = len(text)
    i += 1
    while i < n:
        ch = text[i]
        if ch == '\\':
            i += 2
            continue
        if ch == quote:
            return i + 1
        if interpolated and ch == '{':
            if i + 1 < n and text[i + 1] == '{':
                i += 2
                continue
            i = _cs_hole_end(text, i)
            continue
        if interpolated and ch == '}' and i + 1 < n and text[i + 1] == '}':
            i += 2
            continue
        i += 1
    return i


def _cs_verbatim_end(text, i):
    q = text.index('"', i)
    interpolated = '$' in text[i:q]
    n = len(text)
    i = q + 1
    while i < n:
        ch = text[i]
        if ch == '"':
            if i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            return i + 1
        if interpolated and ch == '{':
            if i + 1 < n and text[i + 1] == '{':
                i += 2
                continue
            i = _cs_hole_end(text, i)
            continue
        if interpolated and ch == '}' and i + 1 < n and text[i + 1] == '}':
            i += 2
            continue
        i += 1
    return i


def _cs_raw_end(text, i):
    dollars = 0
    while i < len(text) and text[i] == '$':
        dollars += 1
        i += 1
    quotes = 0
    while i < len(text) and text[i] == '"':
        quotes += 1
        i += 1
    n = len(text)
    while i < n:
        if dollars and text.startswith('{' * dollars, i):
            i = _cs_raw_hole_end(text, i, dollars)
            continue
        if text[i] == '"':
            run = 0
            while i + run < n and text[i + run] == '"':
                run += 1
            if run >= quotes:
                return i + quotes
            i += run
            continue
        i += 1
    return i


def _cs_raw_hole_end(text, i, braces):
    expr = 0
    n = len(text)
    i += braces
    while i < n:
        if text.startswith('//', i):
            end = text.find('\n', i)
            i = n if end == -1 else end
            continue
        if text.startswith('/*', i):
            end = text.find('*/', i + 2)
            i = n if end == -1 else end + 2
            continue
        if expr == 0 and text.startswith('}' * braces, i):
            return i + braces
        end = _cs_literal_end(text, i)
        if end is not None:
            i = end
            continue
        if text[i] == '{':
            expr += 1
        elif text[i] == '}' and expr > 0:
            expr -= 1
        i += 1
    return i


def _cs_segments(text):
    i = 0
    n = len(text)
    code_start = 0
    while i < n:
        kind = None
        seg_end = None
        if text.startswith('//', i):
            end = text.find('\n', i)
            kind, seg_end = 'comment', (n if end == -1 else end)
        elif text.startswith('/*', i):
            end = text.find('*/', i + 2)
            kind, seg_end = 'comment', (n if end == -1 else end + 2)
        else:
            seg_end = _cs_literal_end(text, i)
            if seg_end is not None:
                if _is_raw_start(text, i):
                    kind = 'raw'
                elif text[i] in '@$' and '"' in text[i:i + 3] and not text.startswith('"""', i):
                    kind = 'verbatim' if text.startswith(('@"', '$@"', '@$"'), i) else 'string'
                else:
                    kind = 'string' if text[i] == '"' else 'char'
        if kind is None:
            i += 1
            continue
        if code_start < i:
            yield ('code', code_start, i)
        yield (kind, i, seg_end)
        i = seg_end
        code_start = i
    if code_start < n:
        yield ('code', code_start, n)


def _code_mask(text: str) -> str:
    out = []
    for kind, start, end in _cs_segments(text):
        seg = text[start:end]
        if kind == 'code':
            out.append(seg)
        else:
            out.append(''.join('\n' if ch == '\n' else ' ' for ch in seg))
    return ''.join(out)


_NONCONSTANT = object()


def _cs_hole_value(hole: str):
    hole = hole.strip()
    if not hole:
        return _NONCONSTANT
    segs = [seg for seg in _cs_segments(hole)
            if seg[0] != 'comment'
            and not (seg[0] == 'code' and hole[seg[1]:seg[2]].strip() == '')]
    if len(segs) != 1 or segs[0][0] not in ('string', 'char', 'verbatim', 'raw'):
        return _NONCONSTANT
    return _cs_literal_value(hole, segs[0][1], segs[0][2], segs[0][0])


def _cs_evaluate_string(inner: str, interpolated: bool, verbatim: bool):
    if not interpolated:
        return inner.replace('""', '"') if verbatim else _decode_cs_string(inner)
    out = []
    chunk = []

    def flush():
        if chunk:
            text = ''.join(chunk)
            out.append(text.replace('""', '"') if verbatim else _decode_cs_string(text))
            chunk.clear()

    i = 0
    while i < len(inner):
        ch = inner[i]
        if not verbatim and ch == '\\' and i + 1 < len(inner):
            chunk.append(inner[i:i + 2])
            i += 2
            continue
        if verbatim and ch == '"' and i + 1 < len(inner) and inner[i + 1] == '"':
            chunk.append('""')
            i += 2
            continue
        if ch == '{':
            if i + 1 < len(inner) and inner[i + 1] == '{':
                chunk.append('{')
                i += 2
                continue
            end = _cs_hole_end(inner, i)
            value = _cs_hole_value(inner[i + 1:end - 1])
            if value is _NONCONSTANT:
                return _NONCONSTANT
            flush()
            out.append(value)
            i = end
            continue
        if ch == '}' and i + 1 < len(inner) and inner[i + 1] == '}':
            chunk.append('}')
            i += 2
            continue
        chunk.append(ch)
        i += 1
    flush()
    return ''.join(out)


def _cs_literal_value(text, start, end, kind):
    seg = text[start:end]
    if kind == 'raw':
        body = seg.lstrip('$')
        dollars = len(seg) - len(body)
        quotes = 0
        while quotes < len(body) and body[quotes] == '"':
            quotes += 1
        inner = body[quotes:len(body) - quotes] if len(body) >= 2 * quotes else ''
        if inner.startswith('\r\n') or inner.startswith('\n'):
            lines = inner.replace('\r\n', '\n').split('\n')
            indent = lines[-1]
            if indent.strip() == '':
                lines = [line[len(indent):] if line.startswith(indent) else line
                         for line in lines[1:-1]]
                inner = '\n'.join(lines)
        if not dollars:
            return inner
        out = []
        i = 0
        while i < len(inner):
            if inner.startswith('{' * dollars, i):
                hole_end = _cs_raw_hole_end(inner, i, dollars)
                value = _cs_hole_value(inner[i + dollars:hole_end - dollars])
                if value is _NONCONSTANT:
                    return _NONCONSTANT
                out.append(value)
                i = hole_end
                continue
            out.append(inner[i])
            i += 1
        return ''.join(out)
    if kind == 'verbatim':
        first = seg.index('"')
        inner = seg[first + 1:seg.rindex('"')]
        return _cs_evaluate_string(inner, '$' in seg[:first], True)
    body = seg[1:] if seg.startswith('$') else seg
    inner = body[1:-1] if len(body) >= 2 else ''
    interpolated = seg.startswith('$') or (start > 0 and text[start - 1] == '$')
    return _cs_evaluate_string(inner, interpolated, False)


def _body_verbs(code: str) -> list[str]:
    tokens = []
    for kind, start, end in _cs_segments(code):
        if kind == 'code':
            tokens.append(('code', code[start:end]))
        elif kind == 'comment':
            tokens.append(('code', ' ' * (end - start)))
        else:
            value = _cs_literal_value(code, start, end, kind)
            if value is _NONCONSTANT:
                tokens.append(('char', ''))
            else:
                tokens.append(('str' if kind != 'char' else 'char', value))
    events: list[tuple[str, str]] = []
    for kind, text in tokens:
        if kind in ("str", "char"):
            events.append((kind, text))
            continue
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "{":
                events.append(("open", ch))
                i += 1
            elif ch == "}":
                events.append(("close", ch))
                i += 1
            elif text.startswith("=>", i):
                events.append(("arrow", "=>"))
                i += 2
            elif ch.isalpha() or ch == "_":
                j = i
                while j < len(text) and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                events.append(("word", text[i:j]))
                i = j
            elif ch.isspace():
                i += 1
            else:
                events.append(("other", ch))
                i += 1
    candidates: list[tuple[list[str], int]] = []
    pending: list[str] = []
    group_valid = False
    at_boundary = True
    depth = 0
    parens = 0
    parens_at_anchor = 0
    anchor = None
    pending_switch = False
    parens_seen = False
    switch_seen = False
    first_arrow_seen = False
    done = False
    for event_index, (kind, text) in enumerate(events):
        if done:
            break
        if kind == "str":
            if not pending:
                group_valid = at_boundary
            pending.append(text)
            at_boundary = False
        elif kind == "char":
            pending = []
            group_valid = False
            at_boundary = False
        elif kind == "open":
            depth += 1
            if pending_switch and anchor is None:
                anchor = depth
                parens_at_anchor = parens
                pending_switch = False
            at_boundary = anchor is None or depth == anchor
            pending = []
            group_valid = False
        elif kind == "close":
            depth -= 1
            pending = []
            group_valid = False
            at_boundary = False
            if anchor is not None and depth < anchor:
                look_depth = depth
                look_parens = parens
                min_parens = parens
                ops_at_min = False
                reanchor = False
                for look in range(event_index + 1, len(events)):
                    look_kind, look_text = events[look]
                    if look_kind == "open":
                        look_depth += 1
                    elif look_kind == "close":
                        look_depth -= 1
                        if look_depth < depth:
                            break
                    elif look_kind == "other" and look_text == "(":
                        look_parens += 1
                    elif look_kind == "other" and look_text == ")":
                        look_parens -= 1
                        if look_parens < min_parens:
                            min_parens = look_parens
                            ops_at_min = False
                    elif look_kind == "other" and look_text == ";" and (
                            look_parens == min_parens and look_depth == depth):
                        break
                    elif look_kind == "other" and look_text in "?|&+-*/%=<>!~^," and (
                            look_parens == min_parens and (min_parens < parens or parens == 0)):
                        ops_at_min = True
                    elif look_kind == "word" and look_text == "switch":
                        if look_parens == min_parens and look_depth == depth and (
                                min_parens < parens or parens == 0):
                            reanchor = not ops_at_min
                            break
                if reanchor:
                    candidates = []
                    anchor = None
                else:
                    done = True
        elif kind == "arrow":
            if not first_arrow_seen:
                first_arrow_seen = True
                if parens_seen and not switch_seen:
                    pending = []
                    group_valid = False
                    continue
            if anchor is None and parens == 0:
                anchor = depth
                parens_at_anchor = parens
            if pending and group_valid and depth == anchor:
                candidates.append((pending, depth))
            pending = []
            group_valid = False
            at_boundary = False
            pending_switch = False
        elif kind == "word":
            if text == "switch":
                switch_seen = True
                if anchor is None:
                    pending_switch = True
            if text == "or" and pending:
                pass
            else:
                pending = []
                group_valid = False
                at_boundary = False
        else:
            if text == "(":
                parens_seen = True
                parens += 1
            elif text == ")":
                parens -= 1
            if text == "," and anchor is not None and depth == anchor and parens == parens_at_anchor:
                at_boundary = True
            else:
                at_boundary = False
            pending = []
            group_valid = False
    if anchor is None:
        return []
    return [verb for group, depth in candidates if depth == anchor for verb in group]


_CS_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n",
               "r": "\r", "t": "\t", "v": "\v", "\\": "\\", '"': '"', "'": "'"}


def _decode_cs_string(raw: str) -> str:
    out = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "u" and i + 6 <= len(raw):
                try:
                    out.append(chr(int(raw[i + 2:i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            if nxt == "U" and i + 10 <= len(raw):
                try:
                    out.append(chr(int(raw[i + 2:i + 10], 16)))
                    i += 10
                    continue
                except ValueError:
                    pass
            if nxt == "x":
                j = i + 2
                while j < len(raw) and j < i + 6 and raw[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j > i + 2:
                    out.append(chr(int(raw[i + 2:j], 16)))
                    i = j
                    continue
            out.append(_CS_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def schema_verbs(doc: dict) -> tuple[set[str], set[str]]:
    enum = set(doc["$defs"]["verb"]["enum"])
    consts = set()

    def walk(node):
        if isinstance(node, dict):
            verb = node.get("verb")
            if isinstance(verb, dict) and isinstance(verb.get("const"), str):
                consts.add(verb["const"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(doc)
    return enum, consts


def headings(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("### ")]


def _contract_problems(program, schema, contract):
    try:
        dispatch = dispatch_verbs(program)
    except ValueError as exc:
        return [str(exc)]
    if not dispatch:
        return ["empty dispatch"]
    missing_core = {"probe", "health", "synth-query", "deps", "check"} - set(dispatch)
    if missing_core:
        return [f"dispatch missing core verbs: {', '.join(sorted(missing_core))}"]
    enum, consts = schema_verbs(schema)
    missing = []
    for verb in dispatch:
        if verb not in enum or verb not in consts:
            missing.append(f"schema:{verb}")
        if not any(f"`{verb}`" in line for line in headings(contract)):
            missing.append(f"contract:{verb}")
    return missing


class ContractVerbTests(unittest.TestCase):
    def test_probe_flags_flow_and_bad_siblings_are_rejected(self):
        req = {"table": "Sales", "columns": ["Amount", "Date"], "disclosure": "shape"}
        valid = {"column": "Amount", "type": "double", "has_blanks": False, "has_negatives": True,
                 "blank_bucket": "none", "card_bucket": "1-9"}
        for bad in ({"column": "Date", "type": "SECRET"},
                    {"column": "SECRET", "type": "dateTime"},
                    {"column": "Date", "type": "dateTime", "has_future_dates": [["raw"]]},
                    {"column": "Date", "type": "dateTime", "has_blanks": 1}):
            response = {"ok": True, "verb": "probe", "table": "Sales", "rows_bucket": "1-9",
                        "columns": [valid, bad]}
            with patch.object(engine, "ENGINE_EXE", __file__), patch.object(engine.subprocess, "run",
                    return_value=SimpleNamespace(stdout=json.dumps(response).encode())):
                out = engine.call("probe", req)
            self.assertEqual(out["columns"], [valid])
            strict = engine._project("probe", response, {**req, "disclosure": "strict"})
            self.assertTrue(strict["columns"][0]["has_negatives"])
            self.assertNotIn("_bucket", json.dumps(strict))
        self.assertFalse(engine._project("probe", {**response, "rows_bucket": {"rows": [["raw"]]}}, req)["ok"])

    def test_nested_known_types_and_unknown_keys(self):
        good = {"ok": True, "verb": "health", "objects": {"tables": 1, "columns": 1, "measures": 1,
                "relationships": 0}, "errors": [], "unprocessed_tables": []}
        self.assertEqual(engine._project("health", good), good)
        bad = {**good, "objects": {**good["objects"], "tables": {"rows": [["raw"]]}}}
        self.assertFalse(engine._project("health", bad)["ok"])
        projected = engine._project("health", {**good, "objects": {**good["objects"], "unknown": [["raw"]]}})
        self.assertEqual(projected, good)
        source = {"ok": True, "verb": "probe", "table": "T", "columns": [
            {"column": "C", "type": "string", "has_blanks": True, "extra": {"rows": [["raw"]]}}]}
        out = engine._project("probe", source, {"table": "T", "columns": ["C"]})
        self.assertEqual(out["columns"], [{"column": "C", "type": "string", "has_blanks": True}])

    def test_synth_query_rows_survive(self):
        response = {"ok": True, "verb": "synth-query", "verified": True, "columns": ["X"], "rows": [["synthetic"]], "truncated": False}
        self.assertEqual(engine._project("synth-query", response), response)

    def test_deps_truncated_projection(self):
        base = {"ok": True, "verb": "deps", "edges": [["MEASURE", "Sales", "Total", "COLUMN", "Sales", "Amount"]]}
        self.assertEqual(engine._project("deps", base), base)
        with_flag = {**base, "truncated": True}
        self.assertEqual(engine._project("deps", with_flag), with_flag)
        self.assertEqual(engine._project("deps", {**base, "truncated": "yes"}),
                         {"ok": False, "verb": "deps", "class": "ENGINE_UNAVAILABLE"})

    def test_group_key_single_shapes_and_mixed_union(self):
        def response(key):
            return {"ok": True, "verb": "check", "checks": [
                {"id": "fixture", "status": "FAIL", "groups": [{"Column": key}]}]}

        with open(os.path.join(ENGINE, "contract.schema.json"), encoding="utf-8") as handle:
            defs = json.load(handle)["$defs"]
        for key in ({"reveal": "label"}, {"hmac": "a" * 64}, {"blank": True}):
            with self.subTest(key=key):
                self.assertEqual(engine._closed(key, {"$ref": "#/$defs/groupKey"}, defs), key)
                self.assertEqual(engine._project("check", response(key)), response(key))
        mixed = {"reveal": "label", "blank": True}
        with self.assertRaisesRegex(ValueError, "union"):
            engine._closed(mixed, {"$ref": "#/$defs/groupKey"}, defs)
        self.assertEqual(engine._project("check", response(mixed)),
                         {"ok": False, "verb": "check", "class": "ENGINE_UNAVAILABLE"})

    def test_every_dispatch_verb_is_in_the_schema_and_the_contract(self):
        program = open(os.path.join(ENGINE, "Program.cs"), encoding="utf-8").read()
        schema = json.load(open(os.path.join(ENGINE, "contract.schema.json"), encoding="utf-8"))
        contract = open(os.path.join(ENGINE, "CONTRACT.md"), encoding="utf-8").read()
        self.assertEqual(_contract_problems(program, schema, contract), [])
        dispatch = dispatch_verbs(program)
        self.assertTrue(dispatch)
        verbs = set(dispatch)
        self.assertLessEqual({"probe", "health", "synth-query", "deps", "check"}, verbs)
        self.assertEqual(len(dispatch), len(verbs))
        enum, consts = schema_verbs(schema)
        self.assertEqual(verbs, enum)
        self.assertEqual(verbs, consts)
        heading_tokens = {token for line in headings(contract) for token in re.findall(r"`([^`]+)`", line)}
        self.assertLessEqual(verbs, heading_tokens)
        self.assertEqual(heading_tokens - verbs, {"message"})

    def test_contract_reports_empty_dispatch(self):
        program = "static JsonObject Dispatch {} static readonly JsonSerializerOptions"
        schema = {"$defs": {"verb": {"enum": []}}}
        self.assertTrue(_contract_problems(program, schema, ""), "Expected a problem for an empty dispatch")

    def test_contract_reports_missing_core_verbs(self):
        program = ('static JsonObject Dispatch { "probe" => a, "health" => b } '
                   'static readonly JsonSerializerOptions')
        self.assertEqual(dispatch_verbs(program), ["probe", "health"])
        schema = {"$defs": {"verb": {"enum": ["probe", "health"]}}}
        problems = _contract_problems(program, schema, "### `probe`\n### `health`")
        self.assertTrue(any("core verbs" in problem for problem in problems),
                        "Expected the guard to require the core verb set")

    def test_dispatch_boundaries_are_located_in_code(self):
        program = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                   ' "probe" => a, // static readonly JsonSerializerOptions\n'
                   ' "extra" => b,\n _ => fallback\n};\n'
                   'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(program), ["probe", "extra"])
        with self.assertRaisesRegex(ValueError, "missing dispatch boundary"):
            dispatch_verbs('static JsonObject Dispatch { "probe" => a } '
                            '// static readonly JsonSerializerOptions')
        preview = ('static JsonObject DispatchPreview(string v) => v switch { "probe" => a, _ => z };\n'
                   'static JsonObject Dispatch(string v) => v switch { "probe" => a, "extra" => b, _ => z };\n'
                   'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(preview), ["probe", "extra"])
        with self.assertRaisesRegex(ValueError, "missing dispatch boundary"):
            dispatch_verbs('static JsonObject DispatchPreview(string v) => v switch { "probe" => a };\n'
                            'static readonly JsonSerializerOptions o;')
        accented = ('static JsonObject Dispatché(string v) => v switch { "probe" => a, _ => z };\n'
                    'static JsonObject Dispatch(string v) => v switch { "probe" => a, "extra" => b, _ => z };\n'
                    'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(accented), ["probe", "extra"])
        with self.assertRaisesRegex(ValueError, "missing dispatch boundary"):
            dispatch_verbs('static JsonObject Dispatché(string v) => v switch { "probe" => a };\n'
                            'static readonly JsonSerializerOptions o;')
        raw_hole = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                    ' "probe" => Reply($"""{Format("""static readonly JsonSerializerOptions""")}"""),\n'
                    ' "extra" => b,\n _ => fallback\n};\n'
                    'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(raw_hole), ["probe", "extra"])
        escaped = ('static JsonObject Dispatch\\u0301(string v) => v switch { "decoy" => a, _ => z };\n'
                   'static JsonObject Dispatch(string v) => v switch { "probe" => a, "extra" => b, _ => z };\n'
                   'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(escaped), ["probe", "extra"])
        with self.assertRaisesRegex(ValueError, "missing dispatch boundary"):
            dispatch_verbs('static JsonObject Dispatch\\u0301(string v) => v switch { "decoy" => a };\n'
                            'static readonly JsonSerializerOptions o;')
        double_paren = ('static JsonObject Dispatch(string verb) =>\n'
                        '    ((verb switch { "legacy" => "probe", _ => verb }) switch {\n'
                        '        "probe" => a, _ => b\n    });\n'
                        'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(double_paren), ["probe"])
        preview_after = ('static JsonObject Dispatch(string verb) => verb switch { "probe" => a, _ => b };\n'
                         'static JsonObject Preview(string mode) => mode switch { "health" => b, _ => a };\n'
                         'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(preview_after), ["probe"])
        two_inputs = ('static JsonObject Dispatch(string verb) =>\n'
                      '    Normalize(verb switch { "legacy" => "probe", _ => verb },\n'
                      '              mode switch { "old" => "new", _ => mode }) switch {\n'
                      '        "probe" => a, "health" => b, _ => fallback\n    };\n'
                      'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(two_inputs), ["probe", "health"])
        mixed_sibling = ('static JsonObject Dispatch(string verb) =>\n'
                         '    (verb switch { "probe" => a, _ => null })\n'
                         '        ?? mode switch { "health" => b, _ => fallback };\n'
                         'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(mixed_sibling), ["probe"])
        call_operator = ('static JsonObject Dispatch(string verb) =>\n'
                         '    Normalize(verb switch { "legacy" => "probe", _ => verb } ?? "probe") switch {\n'
                         '        "probe" => a, "health" => b, _ => fallback\n    };\n'
                         'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(call_operator), ["probe", "health"])
        sibling = ('static JsonObject Dispatch(string verb) =>\n'
                   '    verb switch { "probe" => a, _ => null }\n'
                   '        ?? mode switch { "health" => b, _ => fallback };\n'
                   'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(sibling), ["probe"])
        nested_input = ('static JsonObject Dispatch(string verb) =>\n'
                        '    Normalize(verb switch { "legacy" => "probe", _ => verb }, mode) switch {\n'
                        '        "probe" => a, "health" => b, _ => fallback\n    };\n'
                        'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(nested_input), ["probe", "health"])
        chained = ('static JsonObject Dispatch(string verb) =>\n'
                   '    (verb switch { "legacy" => "probe", _ => verb }) switch {\n'
                   '        "probe" => a, "extra" => b, _ => fallback\n    };\n'
                   'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(chained), ["probe", "extra"])
        lambda_input = ('static JsonObject Dispatch(string verb) =>\n'
                        '    Normalize(verb, v => v.Trim()) switch {\n'
                        '        "probe" => a, "extra" => b, _ => fallback\n    };\n'
                        'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(lambda_input), ["probe", "extra"])
        triple = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                  ' "probe" => Reply($$$"""two open braces {{"""),\n'
                  ' "extra" => b,\n _ => fallback\n};\n'
                  'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(triple), ["probe", "extra"])
        combining = ('static JsonObject Dispatch́(string v) => v switch { "decoy" => a, _ => z };\n'
                     'static JsonObject Dispatch(string v) => v switch { "probe" => a, "extra" => b, _ => z };\n'
                     'static readonly JsonSerializerOptions o;')
        self.assertEqual(dispatch_verbs(combining), ["probe", "extra"])
        with self.assertRaisesRegex(ValueError, "missing dispatch boundary"):
            dispatch_verbs('static JsonObject Dispatch́(string v) => v switch { "decoy" => a };\n'
                            'static readonly JsonSerializerOptions o;')
        raw_braces = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                      ' "probe" => Reply($$"""{' + '{Format(new { X = new { Y = 1 }}) + Format("""static readonly JsonSerializerOptions""")}' + '}"""),\n'
                      ' "extra" => b,\n _ => fallback\n};\n'
                      'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(raw_braces), ["probe", "extra"])
        raw_hole_comment = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                            ' "probe" => Reply($"""{' + '\n // }\n' + ' Format("""static readonly JsonSerializerOptions""")' + '\n }"""),\n'
                            ' "extra" => b,\n _ => fallback\n};\n'
                            'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(raw_hole_comment), ["probe", "extra"])
        interpolated = ('static JsonObject Dispatch(string verb) => verb switch {\n'
                          ' "probe" => Reply($"{Format("static readonly JsonSerializerOptions")}"),\n'
                          ' "extra" => b,\n _ => fallback\n};\n'
                          'static readonly JsonSerializerOptions options;')
        self.assertEqual(dispatch_verbs(interpolated), ["probe", "extra"])

    def test_dispatch_ignores_commented_arms_and_result_strings(self):
        header = "static JsonObject Dispatch { "
        tail = " } static readonly JsonSerializerOptions"
        self.assertEqual(dispatch_verbs(header + '"probe" => a, // "health" => b\n' + tail),
                         ["probe"])
        self.assertEqual(dispatch_verbs(header + '"probe" => Reply("ok"), "health" => b' + tail),
                         ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => Reply("https://example.test"), "health" => b, // "fake" => c\n' + tail),
            ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => Reply("ok", " => "), "health" => b' + tail),
            ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => Reply("health"), _ => fallback' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => kind switch { "health" => ok, _ => fallback }, _ => fallback' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + 'null => kind switch { "health" => ok, _ => fallback }, "probe" => ok, _ => fallback' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => ok, /* "health" => b, */ _ => fallback' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { _ => kind switch { "probe" => a, "health" => b, _ => fallback } }' + tail),
            [])
        self.assertEqual(dispatch_verbs(
            'static JsonObject Dispatch(string verb, Req req) => verb switch '
            '{ "probe" => a, "health" => b } static readonly JsonSerializerOptions'),
            ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "probe" => a, not "health" => b, _ => fallback }' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "probe" => a, var v when v != "health" => b, _ => fallback }' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + '(verb switch { "probe" => a, _ => null }) ?? (kind switch { "health" => b, _ => fallback })' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + '"probe" => a, _ => Reply(\'}\', kind switch { "health" => b, _ => fallback })' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "probe" => Reply(\'"\'), // "health" => b\n "real" => c }' + tail),
            ["probe", "real"])
        self.assertEqual(dispatch_verbs(
            header + '(verb switch { "probe" => a, "health" => b, _ => fallback })' + tail),
            ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "probe" => a, "heal\\th" => b, _ => fallback }' + tail),
            ["probe", "heal\th"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "probe" => Reply(@"C:\\"), "health" => b, _ => fallback }' + tail),
            ["probe", "health"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "\\U00000068ealth" => b, _ => fallback }' + tail),
            ["health"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { "\\x68lth" => b, _ => fallback }' + tail),
            ["hlth"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $@"probe{"-preview"}" => ok, _ => fallback }' + tail),
            ["probe-preview"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $"probe{x}" => ok, "health" => b, _ => fallback }' + tail),
            ["health"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $"probe{"-preview"}" => ok, _ => fallback }' + tail),
            ["probe-preview"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $@"probe{"a\\"\\"b"}" => ok, _ => fallback }' + tail),
            ['probea""b'])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $"probe{@"\\t"}" => ok, _ => fallback }' + tail),
            ["probe\\t"])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch { $"@\\t" => ok, _ => fallback }' + tail),
            ["@\t"])
        self.assertEqual(dispatch_verbs(
            header + 'v switch { "probe" => a, $"probe{/* note */ "-preview"}" => b, _ => z }' + tail),
            ["probe", "probe-preview"])
        self.assertEqual(dispatch_verbs(
            header + 'v switch {\n"""\n    probe\n    """ => a,\n _ => z\n}' + tail),
            ["probe"])
        self.assertEqual(dispatch_verbs(
            'static JsonObject Dispatch(string verb) =>\n'
            '    (verb/* note */switch {\n'
            '        _ => kind switch { "health" => H(), _ => X() }\n'
            '    });\nstatic readonly JsonSerializerOptions Opt;'),
            [])
        self.assertEqual(dispatch_verbs(
            header + 'verb switch {\n "probe" => """example ", "health" => b, " text""".Length > 0 ? a : b,\n _ => fallback\n}' + tail),
            ["probe"])

    def test_contract_reports_missing_opening_boundary(self):
        program = "static readonly JsonSerializerOptions"
        schema = {"$defs": {"verb": {"enum": []}}}
        try:
            problems = _contract_problems(program, schema, "")
        except Exception as exc:
            self.fail(f"Expected a dispatch boundary diagnostic, got {type(exc).__name__}: {exc}")
        self.assertIsInstance(problems, list)
        self.assertTrue(any("boundary" in problem.lower() for problem in problems),
                        "Expected a diagnostic for the missing opening boundary")
        self.assertTrue(any("static JsonObject Dispatch" in problem for problem in problems),
                        "Expected the diagnostic to name the missing opening boundary")

    def test_contract_reports_missing_closing_boundary(self):
        program = 'static JsonObject Dispatch { "a" => result }'
        schema = {"$defs": {"verb": {"enum": ["a"]}, "arm": {"verb": {"const": "a"}}}}
        problems = _contract_problems(program, schema, "### `a`")
        self.assertTrue(any("boundary" in problem.lower() for problem in problems),
                        "Expected a diagnostic for the missing closing boundary")
        self.assertTrue(any("static readonly JsonSerializerOptions" in problem
                            for problem in problems),
                        "Expected the diagnostic to name the missing closing boundary")

    def test_dispatch_verbs_ignore_commented_arm(self):
        program = """static JsonObject Dispatch {
            // "ghost" => result,
        }
        static readonly JsonSerializerOptions"""
        self.assertNotIn("ghost", dispatch_verbs(program))

    def test_dispatch_verbs_include_both_alternatives(self):
        program = 'static JsonObject Dispatch { "a" or "b" => result } static readonly JsonSerializerOptions'
        self.assertLessEqual({"a", "b"}, set(dispatch_verbs(program)))


if __name__ == "__main__":
    unittest.main()
