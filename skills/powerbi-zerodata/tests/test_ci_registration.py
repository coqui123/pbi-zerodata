"""Registration, executed-set and shadow gate acceptance."""
from __future__ import annotations
import ast
import hashlib
import copy
import json
import re
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile
from textwrap import dedent
import contextlib
import io
import os
import types
from ci_equivalence import compare, rollout, serial_inventory, inventory
from ci_timing import measured, instrument
from ci_hosted_metrics import metrics
import unittest
from unittest.mock import patch
from ci_manifest import BASELINE, MANIFEST, allocate, controls, load, validate
import run_offline


def _workflow_blocks(lines, pattern):
    starts = [i for i, line in enumerate(lines) if re.match(pattern, line)]
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        yield lines[start].strip(), lines[start + 1:end]


def _workflow_jobs(text):
    workflow = _workflow_fields(text.splitlines(), 0)
    _, jobs = workflow.get('jobs', ('', []))
    yield from _workflow_fields(jobs, 2).items()


def _field_key_value(header):
    stripped = header.lstrip()
    if stripped[:1] in ('"', "'"):
        quote = stripped[0]
        k = 1
        while k < len(stripped):
            ch = stripped[k]
            if quote == '"' and ch == '\\':
                k += 2
                continue
            if ch == quote:
                if quote == "'" and stripped[k + 1:k + 2] == "'":
                    k += 2
                    continue
                break
            k += 1
        rest = stripped[k + 1:].lstrip()
        if k < len(stripped) and rest.startswith(':'):
            return _flow_scalar(stripped[:k + 1]), rest[1:].strip()
    key, _, value = header.partition(':')
    return key.strip(), value.strip()


def _is_property_only(line):
    return not _strip_properties(_flow_strip_comments(line.strip())).strip()


def _workflow_fields(lines, indent):
    prefix = ' ' * indent
    merged = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line[len(prefix):] if line.startswith(prefix) else None
        if stripped is not None and (stripped == '?' or stripped.startswith('? ')):
            key_text = _strip_properties(_strip_run_comment(stripped[1:])).strip()
            j = i + 1
            if not key_text:
                while j < len(lines) and (not lines[j].strip() or lines[j].lstrip().startswith('#')
                                          or _is_property_only(lines[j])):
                    j += 1
                if j < len(lines):
                    key_text = _strip_properties(_strip_run_comment(lines[j].strip())).strip()
                    j += 1
            if key_text[:1] in ('"', "'"):
                while j < len(lines):
                    quote = key_text[0]
                    scan = 1
                    closed = False
                    while scan < len(key_text):
                        ch = key_text[scan]
                        if quote == '"' and ch == '\\':
                            scan += 2
                            continue
                        if ch == quote:
                            if quote == "'" and key_text[scan + 1:scan + 2] == "'":
                                scan += 2
                                continue
                            closed = True
                            break
                        scan += 1
                    if closed:
                        key_text = _flow_scalar(key_text[:scan + 1])
                        break
                    key_text += '\n' + lines[j].strip()
                    j += 1
            if key_text and re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', key_text):
                indicator = key_text
                verbatim = []
                digit = next((ch for ch in indicator[1:] if ch in '123456789'), None)
                content_indent = indent + int(digit) if digit is not None else None
                k = j
                while k < len(lines):
                    nxt = lines[k]
                    nstripped = nxt[len(prefix):] if nxt.startswith(prefix) else None
                    if nstripped is not None and (nstripped == ':' or nstripped.startswith(': ')):
                        break
                    if nxt.strip():
                        line_indent = len(nxt) - len(nxt.lstrip())
                        if line_indent <= indent:
                            break
                        if content_indent is None:
                            content_indent = line_indent
                        elif line_indent < content_indent:
                            break
                    verbatim.append(nxt)
                    k += 1
                if k < len(lines):
                    raw = []
                    for entry in verbatim:
                        if not entry.strip():
                            raw.append(entry[content_indent:]
                                       if content_indent is not None and len(entry) >= content_indent else '')
                        elif content_indent is not None and entry.startswith(' ' * content_indent):
                            raw.append(entry[content_indent:])
                        else:
                            raw.append(entry.strip())
                    trailing = 0
                    while raw and raw[-1] == '':
                        raw.pop()
                        trailing += 1
                    if indicator.startswith('>'):
                        core_text = ''
                        blank_run = 0
                        for entry in raw:
                            if entry == '':
                                blank_run += 1
                                continue
                            if not core_text:
                                core_text = '\n' * blank_run + entry if blank_run else entry
                            elif blank_run:
                                core_text += '\n' * blank_run + entry
                            else:
                                core_text += ' ' + entry
                            blank_run = 0
                    else:
                        core_text = '\n'.join(raw)
                    if '-' in indicator:
                        key_text = core_text
                    elif '+' in indicator:
                        key_text = core_text + ('\n' * (trailing + 1) if core_text else '')
                    else:
                        key_text = core_text + ('\n' if core_text else '')
                    j = k
            k = j
            while k < len(lines) and (not lines[k].strip() or lines[k].lstrip().startswith('#')):
                k += 1
            if key_text and '\n' not in key_text and k < len(lines):
                nxt = lines[k]
                nstripped = nxt[len(prefix):] if nxt.startswith(prefix) else None
                if nstripped is not None and (nstripped == ':' or nstripped.startswith(': ')):
                    merged.append(prefix + json.dumps(key_text) + ': ' + nstripped[1:].strip())
                    i = k + 1
                    continue
        merged.append(line)
        i += 1
    cleaned = []
    for line in merged:
        if line.startswith(prefix):
            rest = line[len(prefix):]
            if rest[:1] in ('!', '&'):
                stripped_rest = _strip_properties(rest)
                if stripped_rest != rest:
                    line = prefix + stripped_rest
        cleaned.append(line)
    pattern = prefix + r'(?:[\w.-]+|"(?:\\.|[^"\\])*"|\'(?:\'\'|[^\'])*\')[ \t]*:'
    joined = []
    i = 0
    while i < len(cleaned):
        line = cleaned[i]
        if re.match(pattern, line):
            _, value = _field_key_value(line[len(prefix):])
            scan_value = _strip_properties(_flow_strip_comments(value)).strip()
            start = i
            if not scan_value:
                nxt = i + 1
                while nxt < len(cleaned) and (not cleaned[nxt].strip()
                                              or cleaned[nxt].lstrip().startswith('#')
                                              or _is_property_only(cleaned[nxt])):
                    nxt += 1
                if nxt < len(cleaned):
                    cand_line = cleaned[nxt]
                    cand_indent = len(cand_line) - len(cand_line.lstrip())
                    candidate = _strip_properties(cand_line.strip()).strip()
                    if cand_indent > indent and candidate[:1] in ('{', '['):
                        scan_value = candidate
                        start = nxt
                        line += '\n' + cand_line.strip()
                    elif cand_indent > indent and candidate[:1] in ('"', "'"):
                        probe = candidate
                        scan = 1
                        closed = False
                        while scan < len(probe):
                            ch = probe[scan]
                            if candidate[0] == '"' and ch == '\\':
                                scan += 2
                                continue
                            if ch == candidate[0]:
                                if candidate[0] == "'" and probe[scan + 1:scan + 2] == "'":
                                    scan += 2
                                    continue
                                closed = True
                                break
                            scan += 1
                        rest = probe[scan + 1:].lstrip(' \t') if closed else ''
                        if not closed or not rest.startswith(':'):
                            scan_value = candidate
                            start = nxt
                            line += '\n' + cand_line.strip()
            if scan_value[:1] in ('{', '['):
                probe = scan_value
                j = start
                while _flow_brace_depth(_flow_strip_comments(probe)) > 0 and j + 1 < len(cleaned):
                    j += 1
                    line += '\n' + cleaned[j].strip()
                    probe += '\n' + cleaned[j].strip()
                i = j
            if scan_value[:1] in ('"', "'"):
                quote = scan_value[0]
                probe = scan_value
                j = start
                while True:
                    scan = 1
                    closed = False
                    while scan < len(probe):
                        ch = probe[scan]
                        if quote == '"' and ch == '\\':
                            scan += 2
                            continue
                        if ch == quote:
                            if quote == "'" and probe[scan + 1:scan + 2] == "'":
                                scan += 2
                                continue
                            closed = True
                            break
                        scan += 1
                    if closed or j + 1 >= len(cleaned):
                        break
                    j += 1
                    line += '\n' + cleaned[j].strip()
                    probe += '\n' + cleaned[j].strip()
                i = j
        joined.append(line)
        i += 1
    fields = {}
    for header, body in _workflow_blocks(joined, pattern):
        key, value = _field_key_value(header)
        fields[key] = value, body
    return fields


def _workflow_env(fields, indent):
    value, lines = fields.get('env', ('', []))
    value = _strip_properties(_flow_strip_comments(value)).strip()
    if not value:
        start = next((idx for idx, line in enumerate(lines)
                      if line.strip() and not line.lstrip().startswith('#')
                      and not _is_property_only(line)), None)
        if start is not None and _strip_properties(lines[start].strip()).startswith('{'):
            value = _strip_properties(lines[start].strip())
            lines = lines[start + 1:]
    if value.startswith('{'):
        idx = 0
        while _flow_brace_depth(_flow_strip_comments(value)) > 0 and idx < len(lines):
            value += '\n' + lines[idx].strip()
            idx += 1
        return {key: _flow_scalar(val) for key, val
                in _flow_mapping(_flow_strip_comments(value)).items()}
    substantive = [len(line) - len(line.lstrip()) for line in lines
                   if line.strip() and not line.lstrip().startswith('#')
                   and not _is_property_only(line)]
    if substantive:
        indent = substantive[0]
    return {key: value for key, (value, _) in _workflow_fields(lines, indent).items()}


def _is_property_position(text, i):
    following = i
    j = i - 1
    while True:
        while j >= 0 and text[j] in ' \t\n\r':
            j -= 1
        if j < 0:
            return True
        ch = text[j]
        if ch in '{,[' or ch == '?':
            return True
        if ch == ':':
            if j + 1 < following:
                return True
            k = j - 1
            while k >= 0 and text[k] in ' \t':
                k -= 1
            return k < 0 or text[k] in '"\'}]'
        if ch == '>':
            lt = text.rfind('<', 0, j)
            if lt > 0 and text[lt - 1] == '!' and '>' not in text[lt + 1:j]:
                following = lt - 1
                j = lt - 2
                continue
            return False
        start = j
        while j >= 0 and text[j] not in ' \t\n\r{,[?':
            if text[j] == ':':
                k = j - 1
                while k >= 0 and text[k] in ' \t':
                    k -= 1
                if k < 0 or text[k] in '"\'}]':
                    break
            j -= 1
        if not text[j + 1:start + 1].startswith(('!', '&')):
            return False
        following = j + 1


def _flow_brace_depth(text):
    depth = 0
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_double:
            if ch == '\\' and i + 1 < len(text):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '!' and i + 1 < len(text) and text[i + 1] == '<' and _is_property_position(text, i):
            end = text.find('>', i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if ch == '"' and _quote_opens(text, i):
            in_double = True
        elif ch == "'" and _quote_opens(text, i):
            in_single = True
        elif ch in '{[':
            depth += 1
        elif ch in '}]':
            depth -= 1
        i += 1
    return depth


def _strip_properties(text):
    text = text.strip()
    while text[:1] in ('!', '&'):
        parts = text.split(None, 1)
        if len(parts) < 2:
            return '' if len(text) > 1 else text
        text = parts[1].lstrip()
    return text


def _flow_mapping(text):
    text = _strip_properties(text)
    if not (text.startswith('{') and text.endswith('}')):
        return {}
    inner = text[1:-1]
    parts = []
    depth = 0
    in_single = False
    in_double = False
    buf = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_double:
            buf.append(ch)
            if ch == '\\' and i + 1 < len(inner):
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'" and i + 1 < len(inner) and inner[i + 1] == "'":
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '!' and i + 1 < len(inner) and inner[i + 1] == '<' and _is_property_position(inner, i):
            end = inner.find('>', i + 2)
            end = len(inner) if end == -1 else end + 1
            buf.append(inner[i:end])
            i = end
            continue
        if ch == '"' and _quote_opens(inner, i):
            in_double = True
        elif ch == "'" and _quote_opens(inner, i):
            in_single = True
        elif ch in '{[':
            depth += 1
        elif ch in '}]':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(''.join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if in_single or in_double or depth != 0:
        raise ValueError(f'unsupported flow mapping form: {text[:60]}')
    if buf:
        parts.append(''.join(buf))
    pairs = {}
    for part in parts:
        split = _flow_entry_split(part)
        if split is None:
            continue
        key, value = split
        key = key.strip()
        if key.startswith('?') and len(key) > 1 and key[1] in ' \t\n\r"\'!&':
            key = key[1:].lstrip()
        while key[:1] in ('!', '&'):
            parts = key.split(None, 1)
            if len(parts) < 2:
                break
            key = parts[1].lstrip()
        pairs[_flow_scalar(key)] = value.strip()
    return pairs


def _flow_entry_split(part):
    text = part.strip()
    if not text:
        return None
    if text.startswith('?') and len(text) > 1 and text[1] in ' \t\n\r"\'!&':
        text = text[1:].lstrip()
        if not text:
            return None
    while text[:1] in ('!', '&'):
        parts = text.split(None, 1)
        if len(parts) < 2:
            break
        text = parts[1].lstrip()
    if text[0] in ('"', "'"):
        quote = text[0]
        i = 1
        while i < len(text):
            if quote == '"' and text[i] == '\\':
                i += 2
                continue
            if text[i] == quote:
                if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                break
            i += 1
        rest = text[i + 1:].lstrip()
        if rest.startswith(':'):
            return text[:i + 1], rest[1:]
        return None
    depth = 0
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_double:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '!' and i + 1 < len(text) and text[i + 1] == '<' and _is_property_position(text, i):
            end = text.find('>', i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if ch == '"' and _quote_opens(text, i):
            in_double = True
        elif ch == "'" and _quote_opens(text, i):
            in_single = True
        elif ch in '{[':
            depth += 1
        elif ch in '}]':
            depth -= 1
        elif ch == ':' and depth == 0:
            nxt = text[i + 1] if i + 1 < len(text) else ''
            if nxt == '' or nxt in ' \t\n,{}[]':
                return text[:i], text[i + 1:]
        i += 1
    return None


_YAML_DOUBLE_ESCAPES = {'0': '\0', 'a': '\a', 'b': '\b', 't': '\t', '\t': '\t',
                        'n': '\n', 'v': '\v', 'f': '\f', 'r': '\r', 'e': '\x1b',
                        '"': '"', '\\': '\\', '/': '/', ' ': ' ', 'N': '\x85',
                        '_': '\xa0', 'L': '\u2028', 'P': '\u2029'}


def _quote_opens(text, i):
    j = i - 1
    while j >= 0 and text[j] in ' \t\n\r':
        j -= 1
    if j < 0:
        return True
    if text[j] == ':' and j == i - 1:
        k = j - 1
        while k >= 0 and text[k] in ' \t':
            k -= 1
        return k < 0 or text[k] in '"\'}]'
    if text[j] in '{,[:?':
        return True
    while True:
        if text[j] == '>':
            lt = text.rfind('<', 0, j)
            if lt > 0 and text[lt - 1] == '!' and '>' not in text[lt + 1:j]:
                j = lt - 1
            else:
                return False
        else:
            start = j
            while j >= 0 and text[j] not in ' \t\n\r{,[?':
                if text[j] == ':':
                    k = j - 1
                    while k >= 0 and text[k] in ' \t':
                        k -= 1
                    if k < 0 or text[k] in '"\'}]':
                        break
                j -= 1
            if not text[j + 1:start + 1].startswith(('!', '&')):
                return False
        while j >= 0 and text[j] in ' \t\n\r':
            j -= 1
        if j < 0 or text[j] in '{,[:?':
            return True


def _flow_fold(inner, double_quoted):
    if double_quoted:
        inner = re.sub(r'\\\n[ \t]*', '', inner)
    if '\n' not in inner:
        return inner
    parts = []
    breaks = 0
    seen = False
    for line in inner.split('\n'):
        stripped = line.strip(' \t')
        if stripped == '':
            breaks += 1
            continue
        if seen or breaks:
            effective = breaks + (1 if seen else 0)
            parts.append('\n' * (effective - 1) if effective > 1 else ' ')
        parts.append(stripped)
        seen = True
        breaks = 0
    if breaks and seen:
        parts.append('\n' * (breaks - 1) if breaks > 1 else ' ')
    return ''.join(parts)


def _flow_scalar(value):
    value = value.strip()
    while value[:1] in ('!', '&'):
        parts = value.split(None, 1)
        if len(parts) < 2:
            break
        value = parts[1].lstrip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == "'":
            return _flow_fold(inner.replace("''", "'"), False)
        out = []
        last_literal_space = False

        def append_literal(ch):
            nonlocal last_literal_space
            out.append(ch)
            last_literal_space = ch == ' '

        def append_decoded(text):
            nonlocal last_literal_space
            out.extend(text)
            last_literal_space = False

        def flush_breaks():
            nonlocal breaks
            if breaks:
                append_decoded('\n' * (breaks - 1) if breaks > 1 else ' ')
                breaks = 0

        i = 0
        breaks = 0
        while i < len(inner):
            ch = inner[i]
            if ch == '\\' and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt == '\n':
                    flush_breaks()
                    i += 2
                    while i < len(inner) and inner[i] in ' \t':
                        i += 1
                    continue
                flush_breaks()
                if nxt in ('x', 'u', 'U'):
                    count = {'x': 2, 'u': 4, 'U': 8}[nxt]
                    digits = inner[i + 2:i + 2 + count]
                    if len(digits) == count and all(
                            c in '0123456789abcdefABCDEF' for c in digits):
                        append_decoded(chr(int(digits, 16)))
                        i += 2 + count
                        continue
                append_decoded(_YAML_DOUBLE_ESCAPES.get(nxt, nxt))
                i += 2
                continue
            if ch == '\n':
                if last_literal_space and out:
                    out.pop()
                last_literal_space = False
                breaks += 1
                i += 1
                while i < len(inner) and inner[i] in ' \t':
                    i += 1
                continue
            flush_breaks()
            append_literal(ch)
            i += 1
        flush_breaks()
        return ''.join(out)
    if '\n' in value:
        return _flow_fold(value, False)
    return value


def _flow_strip_comments(text):
    out = []
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_double:
            out.append(ch)
            if ch == '\\' and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'" and i + 1 < len(text) and text[i + 1] == "'":
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '!' and i + 1 < len(text) and text[i + 1] == '<' and _is_property_position(''.join(out), len(''.join(out))):
            end = text.find('>', i + 2)
            end = len(text) if end == -1 else end + 1
            out.append(text[i:end])
            i = end
            continue
        if ch == '#' and (i == 0 or text[i - 1] in ' \t\n,{}'):
            while i < len(text) and text[i] != '\n':
                i += 1
            continue
        if ch == '"' and _quote_opens(''.join(out), len(''.join(out))):
            in_double = True
        elif ch == "'" and _quote_opens(''.join(out), len(''.join(out))):
            in_single = True
        out.append(ch)
        i += 1
    return ''.join(out)


def _workflow_steps(text):
    steps = []
    workflow = _workflow_fields(text.splitlines(), 0)
    workflow_env = _workflow_env(workflow, 2)
    for job, (_, job_lines) in _workflow_jobs(text):
        fields = _workflow_fields(job_lines, 4)
        inherited = {**workflow_env, **_workflow_env(fields, 6)}
        env = {key: inherited[key] for key in ('PBZ_CI_CONTROLS',) if key in inherited}
        _, step_lines = fields.get('steps', ('', []))
        first_item = next((line for line in step_lines
                           if line.lstrip() == '-' or line.lstrip().startswith('- ')), None)
        if first_item is None:
            continue
        item_indent = len(first_item) - len(first_item.lstrip())
        field_indent = item_indent + 2
        for header, body in _workflow_blocks(step_lines, ' ' * item_indent + r'-(?: |$)'):
            flow = _flow_strip_comments(_strip_properties(header[2:])).strip()
            if not flow:
                while body:
                    candidate = _flow_strip_comments(_strip_properties(body[0])).strip()
                    if candidate.startswith('{'):
                        body.pop(0)
                        flow = candidate
                        break
                    if candidate.startswith('*'):
                        raise ValueError(f'unsupported alias step item: {candidate[:60]}')
                    if candidate:
                        break
                    body.pop(0)
            if flow.startswith('*'):
                raise ValueError(f'unsupported alias step item: {flow[:60]}')
            if flow.startswith('{'):
                while _flow_brace_depth(_flow_strip_comments(flow)) > 0 and body:
                    flow += '\n' + body.pop(0).strip()
                if _flow_brace_depth(_flow_strip_comments(flow)) != 0:
                    raise ValueError(f'unsupported flow step form: {flow[:60]}')
                pairs = _flow_mapping(_flow_strip_comments(flow))
                if not pairs:
                    raise ValueError(f'unsupported flow step form: {flow[:60]}')
                if '<<' in pairs:
                    raise ValueError(f'unsupported merge key in step mapping: {flow[:60]}')
                if any(key.startswith('*') for key in pairs):
                    raise ValueError(f'unsupported alias key in step mapping: {flow[:60]}')
                if 'run' in pairs:
                    flow_env = {}
                    if 'env' in pairs:
                        flow_env = {key: _flow_scalar(value) for key, value
                                    in _flow_mapping(pairs['env']).items()
                                    if key == 'PBZ_CI_CONTROLS'}
                    flow_run = _flow_scalar(pairs['run'])
                    if flow_run.startswith('*'):
                        raise ValueError(f'unsupported alias run value: {flow_run[:60]}')
                    steps.append(dict(job=job, env={**env, **flow_env}, run=flow_run))
                continue
            dash_content = header[1:].lstrip()
            step_indent = item_indent + len(header[1:]) - len(dash_content) + 1
            for raw_line in [dash_content] + [line.strip() for line in body]:
                node = _strip_properties(_flow_strip_comments(raw_line)).strip()
                if node.startswith('<<') and (node[2:3] == ':' or node[2:].lstrip(' \t').startswith(':')):
                    raise ValueError(f'unsupported merge key in step mapping: {node[:60]}')
            if not dash_content:
                substantive = next((line.strip() for line in body
                                    if line.strip() and not line.lstrip().startswith('#')), '')
                if substantive.startswith('*'):
                    raise ValueError(f'unsupported alias step item: {substantive[:60]}')
            step_fields = _workflow_fields([' ' * step_indent + dash_content, *body], step_indent)
            alias_indents = {step_indent}
            if 'run' not in step_fields:
                deeper = [len(line) - len(line.lstrip()) for line in body
                          if line.strip() and not line.lstrip().startswith('#')
                          and not _is_property_only(line)]
                if deeper and deeper[0] != step_indent:
                    actual = deeper[0]
                    alias_indents.add(actual)
                    retried = _workflow_fields([' ' * actual + header[2:], *body], actual)
                    if '<<' in retried:
                        raise ValueError('unsupported merge key in step mapping: <<')
                    if any(key.startswith('*') for key in retried):
                        raise ValueError('unsupported alias key in step mapping')
                    if 'run' in retried:
                        step_fields = retried
                        step_indent = actual
            if '<<' in step_fields:
                raise ValueError('unsupported merge key in step mapping: <<')
            if any(key.startswith('*') for key in step_fields):
                raise ValueError('unsupported alias key in step mapping')
            for line in body:
                if not line.strip() or len(line) - len(line.lstrip()) not in alias_indents:
                    continue
                node = _strip_properties(_flow_strip_comments(line.strip())).strip()
                if re.match(r'\*\S+\s*:', node):
                    raise ValueError(f'unsupported alias key in step mapping: {node[:60]}')
            if 'run' not in step_fields:
                continue
            run, run_lines = step_fields['run']
            run = _strip_properties(run)
            header = _strip_run_comment(run).strip()
            next_line_quoted = False
            scalar_lines = run_lines
            if not header:
                pool = run_lines
                start = next((idx for idx, line in enumerate(pool)
                              if line.strip() and not line.lstrip().startswith('#')
                              and not _is_property_only(line)), None)
                if start is None and '\n' in run:
                    pool = run.split('\n')
                    start = next((idx for idx, line in enumerate(pool)
                                  if line.strip() and not line.lstrip().startswith('#')
                                  and not _is_property_only(line)), None)
                if start is not None:
                    first = _strip_properties(_flow_strip_comments(pool[start]).strip())
                    if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', first):
                        header = first
                        scalar_lines = pool[start + 1:]
                    elif first[:1] in ('"', "'"):
                        joined = '\n'.join([first] + [line.strip() for line in pool[start + 1:]])
                        quote = joined[0]
                        k = 1
                        while k < len(joined):
                            ch = joined[k]
                            if quote == '"' and ch == '\\':
                                k += 2
                                continue
                            if ch == quote:
                                if quote == "'" and joined[k + 1:k + 2] == "'":
                                    k += 2
                                    continue
                                break
                            k += 1
                        if k < len(joined):
                            run = _flow_scalar(joined[:k + 1])
                            next_line_quoted = True
            if not next_line_quoted and header[:1] in ('"', "'"):
                candidate = '\n'.join([run] + [line.strip() for line in run_lines])
                quote = candidate[0]
                k = 1
                while k < len(candidate):
                    ch = candidate[k]
                    if quote == '"' and ch == '\\':
                        k += 2
                        continue
                    if ch == quote:
                        if quote == "'" and candidate[k + 1:k + 2] == "'":
                            k += 2
                            continue
                        break
                    k += 1
                if k < len(candidate):
                    run = _flow_scalar(candidate[:k + 1])
                    next_line_quoted = True
            if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', header):
                kept = [line for line in scalar_lines if not line.strip()
                        or len(line) - len(line.lstrip()) > step_indent]
                digit = next((ch for ch in header[1:] if ch in '123456789'), None)
                if digit is not None:
                    strip = step_indent + int(digit)
                    body_lines = [line[strip:] if line.startswith(' ' * strip)
                                  else ('' if not line.lstrip(' ') else line)
                                  for line in kept]
                else:
                    indent = None
                    for line in kept:
                        if line.lstrip(' '):
                            indent = len(line) - len(line.lstrip(' '))
                            break
                    body_lines = []
                    for line in kept:
                        if indent is not None and line.startswith(' ' * indent):
                            body_lines.append(line[indent:])
                        elif not line.lstrip(' '):
                            body_lines.append('')
                        else:
                            body_lines.append(line)
                if header.startswith('>'):
                    folded = ''
                    previous_more_indented = False
                    blank_run = 0
                    for line in body_lines:
                        if line == '':
                            blank_run += 1
                            continue
                        more_indented = line[:1] in (' ', '\t')
                        if not folded:
                            folded = line
                        elif blank_run:
                            folded += '\n' * (blank_run + (1 if (more_indented or previous_more_indented) else 0)) + line
                        elif more_indented or previous_more_indented:
                            folded += '\n' + line
                        else:
                            folded += ' ' + line
                        previous_more_indented = more_indented
                        blank_run = 0
                    run = folded.strip('\n')
                else:
                    run = '\n'.join(body_lines).strip('\n')
            elif not next_line_quoted and header[:1] not in ('"', "'"):
                run = header
                continuations = []
                for line in run_lines:
                    if line.lstrip().startswith('#'):
                        continue
                    if not line.strip():
                        continuations.append('')
                        continue
                    if _is_property_only(line):
                        continue
                    text_line = _strip_run_comment(line)
                    if not text_line.strip():
                        continue
                    if len(line) - len(line.lstrip()) > step_indent:
                        if not header and not any(continuations):
                            text_line = _strip_properties(text_line)
                        continuations.append(text_line.strip())
                    else:
                        break
                if any(continuations):
                    folded = header
                    blank_run = 0
                    for line in continuations:
                        if line == '':
                            blank_run += 1
                            continue
                        if folded:
                            folded += ('\n' * blank_run if blank_run else ' ') + line
                        else:
                            folded = line
                        blank_run = 0
                    run = folded
            if run:
                if run.startswith('*'):
                    raise ValueError(f'unsupported alias run value: {run[:60]}')
                steps.append(dict(job=job, env={**env, **_workflow_env(step_fields, step_indent + 2)}, run=run))
    return steps


def _command_segments(line):
    segments = []
    buf = []
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_double:
            buf.append(ch)
            if ch == '`' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '`' and i + 1 < len(line):
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch in ';|&':
            segments.append(''.join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    segments.append(''.join(buf))
    return segments


def _invocations(run):
    found = []
    for line in _command_lines(run):
        for segment in _command_segments(_strip_run_comment(line)):
            found.extend(_segment_invocations(segment))
    return found


def _segment_invocations(segment):
    found = []
    for line in [segment]:
        try:
            tokens = _run_tokens(_strip_run_comment(line))
        except ValueError:
            continue
        if len(tokens) < 2:
            continue
        executable = _unquote(tokens[0]).replace('\\', '/').rsplit('/', 1)[-1].lower()
        if executable not in ('python', 'python3', 'py', 'python.exe', 'python3.exe', 'py.exe'):
            continue
        script = _unquote(tokens[1]).replace('\\', '/')
        if script.startswith('./'):
            script = script[2:]
        args = []
        for tok in tokens[2:]:
            cut = _operator_cut(tok)
            head = tok[:cut]
            if len(head) >= 2 and head[0] == head[-1] and head[0] in ('"', "'"):
                head = head[1:-1]
            args.append(head)
            if cut < len(tok):
                break
        found.append((script, args))
    return found


_RUNNER_SCRIPTS = ('tests/run_offline.py', 'skills/powerbi-zerodata/tests/run_offline.py')
_EQUIVALENCE_SCRIPTS = ('tests/ci_equivalence.py',
                        'skills/powerbi-zerodata/tests/ci_equivalence.py')


def _is_runner(run):
    return any(script in _RUNNER_SCRIPTS for script, _ in _invocations(run))


def _is_executor(run):
    invocations = _invocations(run)
    if any(script in _RUNNER_SCRIPTS for script, _ in invocations):
        return True
    return any(script in _EQUIVALENCE_SCRIPTS and '--rollout' not in args
               for script, args in invocations)


def _executor_problems(text):
    problems = []
    executor_jobs = set()
    for step in _workflow_steps(text):
        job, run = step['job'], step['run']
        if _is_executor(run):
            executor_jobs.add(job)
        for line in _command_lines(run):
            for segment in _command_segments(_strip_run_comment(line)):
                seg_invocations = _segment_invocations(segment)
                seg_recognised = {script.rsplit('/', 1)[-1] for script, _ in seg_invocations
                                  if script in _RUNNER_SCRIPTS or script in _EQUIVALENCE_SCRIPTS}
                seg_unrecognised = {name for name in ('run_offline.py', 'ci_equivalence.py')
                                    if any(script.rsplit('/', 1)[-1].lower() == name
                                           and script not in _RUNNER_SCRIPTS
                                           and script not in _EQUIVALENCE_SCRIPTS
                                           for script, _ in seg_invocations)}
                seg_mentioned = {name for name in ('run_offline.py', 'ci_equivalence.py')
                                 if name in segment.lower()}
                for name in sorted((seg_mentioned - seg_recognised) | seg_unrecognised):
                    problem = f'{job}: unrecognised executor reference: {name}'
                    if problem not in problems:
                        problems.append(problem)
        # Vendor validator and opt-in Desktop jobs have separate live contracts.
        if job in ('vendor-validator', 'live-synth'):
            continue
        for line in run.splitlines():
            if re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py', line):
                problems.append(f'{job}: direct suite invocation: {line.strip()}')
    for job, _ in _workflow_jobs(text):
        if job in {'offline', 'serial', 'shard', 'reference', 'aggregate'} and job not in executor_jobs:
            problems.append(f'{job}: missing executor invocation')
    # Union pass: the parent raw line scan, retained verbatim, preserving
    # direct-suite diagnostics for forms the structural pass misses,
    # including commented block headers and commands on the following
    # line.
    job = None
    in_run = False
    for line in text.splitlines():
        if line.startswith('  ') and not line.startswith('   ') and line.endswith(':'):
            job = line.strip().rstrip(':')
        # Vendor validator and opt-in Desktop jobs have separate live contracts.
        if job in ('vendor-validator', 'live-synth'):
            continue
        if 'run:' in line:
            in_run = True
        elif line.strip() and len(line) - len(line.lstrip()) <= 8:
            in_run = False
        if in_run and re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py', line):
            problem = f'{job}: direct suite invocation: {line.strip()}'
            if problem not in problems:
                problems.append(problem)
    return problems


def _strip_run_comment(line):
    out = []
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_double:
            out.append(ch)
            if ch == '`' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '`' and i + 1 < len(line):
            out.append(ch)
            out.append(line[i + 1])
            i += 2
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            break
        out.append(ch)
        i += 1
    return ''.join(out)


def _run_tokens(line):
    tokens = []
    buf = []
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_double:
            buf.append(ch)
            if ch == '`' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch in ' \t':
            if buf:
                tokens.append(''.join(buf))
                buf = []
            i += 1
            continue
        if ch == '`' and i + 1 < len(line):
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append(''.join(buf))
    if in_single or in_double:
        raise ValueError('unbalanced quotes')
    return tokens


def _script_block_scan(raw, sb_block, in_single, in_double, here=None, depth=0):
    offset = 0
    if here is not None:
        if raw.startswith(here + '@'):
            raw = raw[2:]
            offset = 2
        else:
            return 0, sb_block, in_single, in_double, here, None
    delta = 0
    close_index = None
    i = 0
    while i < len(raw):
        if sb_block:
            open_at = raw.find('<#', i)
            close_at = raw.find('#>', i)
            if close_at == -1 and open_at == -1:
                i = len(raw)
            elif open_at != -1 and (close_at == -1 or open_at < close_at):
                sb_block += 1
                i = open_at + 2
            else:
                sb_block -= 1
                i = close_at + 2
            continue
        ch = raw[i]
        if in_double:
            if ch == '`' and i + 1 < len(raw):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if raw.startswith('<#', i):
            sb_block += 1
            i += 2
            continue
        if ch == '@' and i + 1 < len(raw) and raw[i + 1] in '"\'' and not raw[i + 2:].strip():
            return delta, sb_block, in_single, in_double, raw[i + 1], \
                None if close_index is None else close_index + offset
        if ch == '#' and (i == 0 or raw[i - 1] in ' \t'):
            break
        if ch == '`' and i + 1 < len(raw):
            i += 2
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == '{':
            delta += 1
        elif ch == '}':
            delta -= 1
            if depth > 0 and depth + delta == 0:
                return delta, sb_block, in_single, in_double, None, i + 1 + offset
        i += 1
    return delta, sb_block, in_single, in_double, None, \
        None if close_index is None else close_index + offset


def _last_significant(text):
    last = ''
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '`' and i + 1 < len(text):
            last = '\x00'
            i += 2
            continue
        if ch not in ' \t':
            last = ch
        i += 1
    return last


def _matching_open(text):
    stack = []
    match = None
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_double:
            if ch == '`' and i + 1 < len(text):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '`' and i + 1 < len(text):
            i += 2
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == '(':
            stack.append(i)
        elif ch == ')':
            match = stack.pop() if stack else None
        i += 1
    return match


def _header_scan(raw, depth, state):
    sb, in_single, in_double = state
    i = 0
    brace_at = None
    first_token = None
    while i < len(raw):
        if sb:
            open_at = raw.find('<#', i)
            close_at = raw.find('#>', i)
            if close_at == -1 and open_at == -1:
                i = len(raw)
            elif open_at != -1 and (close_at == -1 or open_at < close_at):
                sb += 1
                i = open_at + 2
            else:
                sb -= 1
                i = close_at + 2
            continue
        ch = raw[i]
        if in_double:
            if ch == '`' and i + 1 < len(raw):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if raw.startswith('<#', i):
            sb += 1
            i += 2
            continue
        if ch == '#' and (i == 0 or raw[i - 1] in ' \t'):
            break
        if ch == '`' and i + 1 < len(raw):
            i += 2
            continue
        if ch == '"':
            in_double = True
            if first_token is None:
                first_token = ch
        elif ch == "'":
            in_single = True
            if first_token is None:
                first_token = ch
        else:
            if first_token is None and ch not in ' \t':
                first_token = ch
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            elif ch == '{' and depth == 0 and brace_at is None:
                brace_at = i
        i += 1
    return depth, brace_at, first_token, (sb, in_single, in_double)


_CARRY_KEYS = ('block', 'here', 'script_block', 'in_single', 'in_double',
               'sb_block', 'sb_single', 'sb_double', 'sb_here',
               'pending_header', 'header_state', 'pending_assign', 'assign_state')


def _command_lines(text, _carry=None):
    emitted = []
    block = 0
    here = None
    script_block = 0
    in_single = False
    in_double = False
    sb_block = 0
    sb_single = False
    sb_double = False
    sb_here = None
    pending_header = None
    header_state = (0, False, False)
    pending_assign = False
    assign_state = (0, False, False)
    if _carry:
        block = _carry.get('block', block)
        here = _carry.get('here', here)
        script_block = _carry.get('script_block', script_block)
        in_single = _carry.get('in_single', in_single)
        in_double = _carry.get('in_double', in_double)
        sb_block = _carry.get('sb_block', sb_block)
        sb_single = _carry.get('sb_single', sb_single)
        sb_double = _carry.get('sb_double', sb_double)
        sb_here = _carry.get('sb_here', sb_here)
        pending_header = _carry.get('pending_header', pending_header)
        header_state = _carry.get('header_state', header_state)
        pending_assign = _carry.get('pending_assign', pending_assign)
        assign_state = _carry.get('assign_state', assign_state)
    for raw in text.splitlines():
        if script_block:
            delta, sb_block, sb_single, sb_double, sb_here, close_index = \
                _script_block_scan(raw, sb_block, sb_single, sb_double, sb_here,
                                   depth=script_block)
            script_block = max(0, script_block + delta)
            if script_block or close_index is None:
                continue
            raw = raw[close_index:]
        if here is not None:
            if raw.startswith(here + '@'):
                here = None
                raw = raw[2:]
            else:
                continue
        while block:
            open_at = raw.find('<#')
            close_at = raw.find('#>')
            if close_at == -1 and open_at == -1:
                raw = None
                break
            if open_at != -1 and (close_at == -1 or open_at < close_at):
                block += 1
                raw = raw[:open_at] + raw[open_at + 2:]
                continue
            block -= 1
            raw = raw[close_at + 2:]
            if not block:
                break
        if raw is None:
            continue
        if pending_assign and pending_header is None and here is None and block == 0:
            prev_block = assign_state[0]
            _, brace_at_a, first_a, assign_state = _header_scan(raw, 0, assign_state)
            if brace_at_a is not None and first_a == '{':
                delta, sb_block, sb_single, sb_double, sb_here, close_index = \
                    _script_block_scan(raw[brace_at_a + 1:], 0, False, False, depth=1)
                if 1 + delta > 0:
                    script_block = 1 + delta
                    block = 0
                    here = None
                    in_single = False
                    in_double = False
                    pending_assign = False
                    assign_state = (0, False, False)
                    continue
                pending_assign = False
                assign_state = (0, False, False)
                if close_index is None:
                    continue
                raw = raw[brace_at_a + 1 + close_index:]
            elif first_a is not None:
                pending_assign = False
                assign_state = (0, False, False)
                block = prev_block
            elif assign_state[0] > 0:
                continue
            elif assign_state[1] or assign_state[2]:
                pending_assign = False
                assign_state = (0, False, False)
                block = prev_block
            else:
                continue
        if pending_header is not None and here is None and block == 0:
            start_depth = pending_header if isinstance(pending_header, int) else 0
            prev_block_h = header_state[0]
            end_depth, brace_at, first_token, header_state = _header_scan(
                raw, start_depth, header_state)
            if brace_at is not None and (pending_header == 'brace' or end_depth == 0):
                delta, sb_block, sb_single, sb_double, sb_here, close_index = \
                    _script_block_scan(raw[brace_at + 1:], 0, False, False, depth=1)
                if 1 + delta > 0:
                    script_block = 1 + delta
                    block = 0
                    here = None
                    in_single = False
                    in_double = False
                    pending_header = None
                    header_state = (0, False, False)
                    continue
                pending_header = None
                header_state = (0, False, False)
                if close_index is None:
                    continue
                raw = raw[brace_at + 1 + close_index:]
            elif pending_header == 'brace':
                if first_token is not None and first_token != '{':
                    pending_header = None
                    header_state = (0, False, False)
                    block = prev_block_h
                else:
                    continue
            else:
                pending_header = end_depth if end_depth > 0 else 'brace'
                continue
        out = []
        start_in_quote = in_single or in_double
        commented = False
        opener_rest = None
        opener_cut = None
        opener_accepted = False
        opener_resume = None
        i = 0
        while i < len(raw):
            if block:
                open_at = raw.find('<#', i)
                close_at = raw.find('#>', i)
                if close_at == -1 and open_at == -1:
                    i = len(raw)
                elif open_at != -1 and (close_at == -1 or open_at < close_at):
                    block += 1
                    i = open_at + 2
                else:
                    block -= 1
                    i = close_at + 2
                continue
            ch = raw[i]
            if in_double:
                out.append(ch)
                if ch == '`' and i + 1 < len(raw):
                    out.append(raw[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
                i += 1
                continue
            if in_single:
                out.append(ch)
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if ch == '`' and i + 1 < len(raw):
                out.append(ch)
                out.append(raw[i + 1])
                i += 2
                continue
            if raw.startswith('<#', i):
                block += 1
                i += 2
                continue
            if ch == '@' and i + 1 < len(raw) and raw[i + 1] in '"\'' and not raw[i + 2:].strip():
                here = raw[i + 1]
                out.append("''")
                break
            if ch == '#' and (not out or out[-1] in ' \t'):
                commented = True
                break
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            if ch == '{' and opener_rest is None and not (
                    (i >= 1 and raw[i - 1] == '$')
                    or (i >= 2 and raw[i - 2:i] == '${')):
                prefix = ''.join(out)
                assign = re.search(r'(?<![=<>!])[+\-*/%]?=\s*$', prefix)
                if prefix.strip() == '' or prefix.rstrip()[-1] in ';{}':
                    opener_rest = raw[i + 1:]
                    opener_cut = len(out)
                elif assign:
                    opener_rest = raw[i + 1:]
                    opener_cut = len(out)
                elif re.search(r'\bfunction\s+(?:[A-Za-z_]\w*:)?[A-Za-z_][\w-]*\s*(\([^)]*\))?\s*$', prefix, re.IGNORECASE):
                    opener_rest = raw[i + 1:]
                    opener_cut = len(out)
                elif re.match(r'\s*function\s+(?:[A-Za-z_]\w*:)?[A-Za-z_][\w-]*', prefix, re.IGNORECASE) and (
                        _header_scan(prefix, 0, (0, False, False))[0] == 0):
                    opener_rest = raw[i + 1:]
                    opener_cut = len(out)
                else:
                    stripped = prefix.rstrip()
                    last_word = re.search(r'[\w-]+$', stripped)
                    control = {'if', 'elseif', 'else', 'while', 'do', 'until', 'for',
                               'foreach', 'switch', 'try', 'catch', 'finally',
                               'begin', 'process', 'end', 'trap'}
                    is_control = False
                    if last_word and last_word.group(0).lower() in control:
                        before_word = stripped[:last_word.start()].rstrip()
                        is_control = before_word == '' or _last_significant(before_word) in (';', '{', '}')
                    if stripped.endswith(')'):
                        open_at = _matching_open(stripped)
                        if open_at is not None:
                            head = stripped[:open_at].rstrip()
                            head_word = re.search(r'[\w-]+$', head)
                            condition = {'if', 'elseif', 'while', 'for', 'foreach',
                                         'switch', 'catch'}
                            if head_word and head_word.group(0).lower() in condition:
                                before_head = head[:head_word.start()].rstrip()
                                is_control = before_head == '' or _last_significant(before_head) in (';', '{', '}')
                    if not is_control:
                        stmt_start = 0
                        in_s = False
                        in_d = False
                        j = 0
                        while j < len(prefix):
                            cj = prefix[j]
                            if in_d:
                                if cj == '`' and j + 1 < len(prefix):
                                    j += 2
                                    continue
                                if cj == '"':
                                    in_d = False
                                j += 1
                                continue
                            if in_s:
                                if cj == "'":
                                    in_s = False
                                j += 1
                                continue
                            if cj == '`' and j + 1 < len(prefix):
                                j += 2
                                continue
                            if cj == '"':
                                in_d = True
                            elif cj == "'":
                                in_s = True
                            elif cj in ';{}':
                                stmt_start = j + 1
                            j += 1
                        statement = prefix[stmt_start:]
                        invoked = re.fullmatch(r'\s*[&.]\s*', statement) is not None
                        if not invoked:
                            opener_rest = raw[i + 1:]
                            opener_cut = len(out)
            out.append(ch)
            i += 1
        if not script_block and opener_rest is not None:
            opener_accepted = True
            delta, sb_block, sb_single, sb_double, sb_here, close_index = \
                _script_block_scan(opener_rest, 0, False, False, depth=1)
            if close_index is not None:
                opener_resume = opener_rest[close_index:]
            if 1 + delta > 0:
                script_block = 1 + delta
                block = 0
                here = None
                in_single = False
                in_double = False
        if not script_block and ''.join(out).strip():
            stripped_out = ''.join(out).strip()
            assign_end = re.search(r'(?<![=<>!])[+\-*/%]?=\s*$', stripped_out)
            pending_assign = bool(assign_end)
            header = ''.join(out).strip()
            if re.fullmatch(
                    r'function\s+(?:[A-Za-z_]\w*:)?[A-Za-z_][\w-]*\s*(\([^)]*\))?',
                    header, re.IGNORECASE):
                pending_header = 'brace'
            elif re.match(
                    r'function\s+(?:[A-Za-z_]\w*:)?[A-Za-z_][\w-]*\s*\(',
                    header, re.IGNORECASE):
                end_depth, _, _, header_state = _header_scan(
                    ''.join(out), 0, (0, False, False))
                pending_header = end_depth if end_depth > 0 else None
            else:
                pending_header = None
        clean_end = not in_single and not in_double and block == 0 and here is None
        raw_trailing = len(raw) - len(raw.rstrip('`'))
        line_text = ''.join(out)
        if opener_accepted and opener_cut is not None:
            if opener_resume:
                carry = {}
                resume = ' '.join(_command_lines(opener_resume, _carry=carry))
                block = carry.get('block', block)
                here = carry.get('here', here)
                script_block = carry.get('script_block', script_block)
                in_single = carry.get('in_single', in_single)
                in_double = carry.get('in_double', in_double)
                sb_block = carry.get('sb_block', sb_block)
                sb_single = carry.get('sb_single', sb_single)
                sb_double = carry.get('sb_double', sb_double)
                sb_here = carry.get('sb_here', sb_here)
                pending_header = carry.get('pending_header', pending_header)
                header_state = carry.get('header_state', header_state)
                pending_assign = carry.get('pending_assign', pending_assign)
                assign_state = carry.get('assign_state', assign_state)
            else:
                resume = ''
            line_text = line_text[:opener_cut] + '{' + resume
        emitted.append((line_text, clean_end, not (start_in_quote and not clean_end),
                        raw_trailing % 2 == 1 and not commented))
    lines = []
    buf = None
    continuing = False
    for line_text, clean_end, is_command, raw_continuation in emitted:
        if not is_command:
            continue
        if buf is None:
            buf = line_text
        elif continuing:
            buf = buf + line_text
        else:
            buf = buf + ' ' + line_text.strip()
        continuing = False
        stripped = buf.rstrip()
        if clean_end and raw_continuation:
            buf = stripped[:-1] if stripped.endswith('`') else stripped
            continuing = True
            continue
        if not clean_end:
            continue
        lines.append(buf)
        buf = None
    if buf is not None:
        lines.append(buf)
    if _carry is not None:
        _carry.update(block=block, here=here, script_block=script_block,
                      in_single=in_single, in_double=in_double,
                      sb_block=sb_block, sb_single=sb_single,
                      sb_double=sb_double, sb_here=sb_here,
                      pending_header=pending_header, header_state=header_state,
                      pending_assign=pending_assign, assign_state=assign_state)
    return lines


def _operator_cut(tok):
    in_single = False
    in_double = False
    i = 0
    while i < len(tok):
        ch = tok[i]
        if not in_single and not in_double and ch == '`':
            i += 2
            continue
        if in_double:
            if ch == '`':
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch in ';|><&':
            return i
        i += 1
    return len(tok)


def _unquote(tok):
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
        return tok[1:-1]
    return tok


def _equivalence_suffix_problems(text, job, expected):
    carried = {}
    for index, step in enumerate(_workflow_steps(text)):
        if step['job'] != job:
            continue
        for script, args in _invocations(step['run']):
            if script not in _EQUIVALENCE_SCRIPTS:
                continue
            if '--rollout' in args:
                continue
            for arg in args:
                if arg.startswith('--') and arg.endswith('-only'):
                    carried.setdefault(arg, set()).add(index)
    problems = []
    if set(carried) != expected:
        problems.append(f'ci_equivalence suffixes in job {job}: {sorted(carried)} '
                        f'(want {sorted(expected)})')
    for suffix, carriers in carried.items():
        if len(carriers) != 1:
            problems.append(f'ci_equivalence suffix {suffix} in job {job} is carried by '
                            f'{len(carriers)} steps (want exactly one)')
    if carried and len(set().union(*carried.values())) != sum(len(c) for c in carried.values()):
        problems.append(f'ci_equivalence suffixes in job {job} share a step '
                        f'(want a separate invocation per suffix)')
    return problems


class CiRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.entries = load()

    def test_checked_in_workflow_registers_offline_suites(self):
        self.assertCountEqual([{k: e[k] for k in ('id', 'argv')} for e in self.entries],
                         inventory())
        self.assertEqual({e['id'] for e in json.loads((BASELINE.parent / 'offline_additions.json').read_text())['suites']},
                         {'checks', 'rename_bindings', 'usage', 'evidence', 'skip_capture', 'rewrite_qualify', 'rewrite_scopes', 'dpapi_seam', 'similar_scope', 'formatstring_roundtrip', 'dax_binding_alignment', 'withheld_files', 'rebase_deletes', 'snapshot_store', 'ciout_junit', 'pre_push', 'watch', 'doctor_ci', 'ci_weights'})
        self.assertFalse({'checks', 'rename_bindings', 'usage', 'evidence'} &
                         {e['id'] for e in json.loads(BASELINE.read_text())['suites']})
        self.assertEqual(sum(e['argv'] == ['tests/test_engine.py', '--offline'] for e in self.entries), 1)

    def test_unregistered_offline_suite_fails_the_guard(self):
        with self.assertRaisesRegex(ValueError, 'omission'):
            validate([e for e in self.entries if e['id'] != 'ci_registration'])

    def test_engine_offline_invocation_is_registration(self):
        entries = copy.deepcopy(self.entries)
        next(e for e in entries if e['id'] == 'engine-offline')['argv'].pop()
        with self.assertRaisesRegex(ValueError, '--offline'):
            validate(entries)

    def test_duplicates_extra_nonexistent_e2e(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            validate(self.entries + [self.entries[0]])
        for script, reason in [('missing', 'nonexistent'), ('e2e', 'live-only')]:
            with self.subTest(script=script), self.assertRaisesRegex(ValueError, reason):
                validate(self.entries + [dict(id='extra', argv=[f'tests/test_{script}.py'], windows=True, engine=True)])
        entry = dict(self.entries[0], id='extra')
        with self.assertRaisesRegex(ValueError, 'multiplicity'):
            validate(self.entries + [entry])

    def test_commented_out_entry_is_not_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'manifest.json')
            lines = MANIFEST.read_text().splitlines()
            index = next(i for i, line in enumerate(lines) if '"id": "guard"' in line)
            lines[index] = '// ' + lines[index]
            path.write_text('\n'.join(lines))
            with self.assertRaises(json.JSONDecodeError):
                load(path)
            with self.assertRaisesRegex(ValueError, 'missing=.*test_guard.py'):
                validate([e for e in self.entries if e['id'] != 'guard'])

    def test_non_test_script_and_requirement_flags(self):
        with self.assertRaisesRegex(ValueError, 'non-test'):
            validate(self.entries + [dict(id='extra', argv=['tests/ci_manifest.py'], windows=False, engine=False)])
        for name, key, value, reason in [('guard', 'windows', 1, 'boolean'),
                                         ('guard', 'engine', 'true', 'boolean'),
                                         ('ci_registration', 'engine', True, 'engine-free'),
                                         ('plan_pure', 'engine', True, 'engine-free'),
                                         ('engine-offline', 'engine', False, 'engine and windows'),
                                         ('engine-offline', 'windows', False, 'engine and windows')]:
            entries = copy.deepcopy(self.entries)
            next(e for e in entries if e['id'] == name)[key] = value
            with self.subTest(name=name, key=key), self.assertRaisesRegex(ValueError, reason):
                validate(entries)
        registration = next(e for e in self.entries if e['id'] == 'ci_registration')
        self.assertFalse(registration['windows'])
        self.assertFalse(registration['engine'])
        self.assertFalse(next(e for e in self.entries if e['id'] == 'plan_pure')['engine'])

    def test_workflow_offline_jobs_use_only_executors(self):
        root = Path(__file__).resolve().parents[3]
        for name, runner_jobs, equivalence_job, expected_suffixes in (
            ('tests.yml', ('serial', 'shard'), 'offline', {'--shards-only', '--inventory-only'}),
            ('offline-shadow.yml', ('reference', 'shard'), 'aggregate', {'--serial-only', '--shards-only'}),
        ):
            text = (root / '.github/workflows' / name).read_text()
            self.assertEqual(_executor_problems(text), [], name)
            steps = _workflow_steps(text)
            for job in runner_jobs:
                self.assertEqual(sum(step['job'] == job and _is_runner(step['run'])
                                     for step in steps), 1, (name, job))
            self.assertEqual(_equivalence_suffix_problems(text, equivalence_job, expected_suffixes),
                             [], (name, equivalence_job))

    def test_executor_rejects_a_commented_runner_reference(self):
        run = 'Write-Output "ok" # note; python tests/run_offline.py'
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: Write-Output "ok" # note; python tests/run_offline.py
"""
        self.assertFalse(any('unrecognised executor reference' in problem
                             for problem in _executor_problems(text)))

    def test_executor_rejects_a_runner_inside_an_uninvoked_script_block(self):
        run = "$example = { 'preview'; python tests/run_offline.py; }"
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: |
          $example = { 'preview'; python tests/run_offline.py; }
"""
        self.assertTrue(any('missing executor invocation' in problem
                            for problem in _executor_problems(text)))

    def test_executor_rejects_a_runner_inside_a_nested_script_block(self):
        run = "$example = { 'preview'; python tests/run_offline.py; $nested = {} }"
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: |
          $example = { 'preview'; python tests/run_offline.py; $nested = {} }
"""
        self.assertTrue(any('missing executor invocation' in problem
                            for problem in _executor_problems(text)))

    def test_executor_discovers_a_runner_after_a_closed_script_block(self):
        for head in ("$example = { 'preview' }; ",
                     "$x = {}; ",
                     "$h = @{ a = 1 }; "):
            run = head + 'python tests/run_offline.py --controls ci/x.json'
            self.assertTrue(_is_runner(run), head)
            self.assertTrue(_is_executor(run), head)

    def test_executor_discovers_a_runner_after_a_multiline_block_closes(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: |
          $x = {
              'preview'
          }; python tests/run_offline.py --controls ci/x.json
"""
        steps = _workflow_steps(text)
        self.assertTrue(any(_is_runner(step['run']) for step in steps))

    def test_executor_rejects_a_runner_inside_a_second_same_line_block(self):
        run = "$first = {}; $second = { 'preview'; python tests/run_offline.py; }"
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: |
          $first = {}; $second = { 'preview'; python tests/run_offline.py; }
"""
        self.assertTrue(any('missing executor invocation' in problem
                            for problem in _executor_problems(text)))
        after = "$first = {}; $second = { 'preview' }; python tests/run_offline.py"
        self.assertTrue(_is_runner(after))

    def test_executor_rejects_a_runner_inside_a_multiline_second_block(self):
        run = "$first = {}; $second = {\n    'preview'; python tests/run_offline.py;\n}"
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: |
          $first = {}; $second = {
              'preview'; python tests/run_offline.py;
          }
"""
        self.assertTrue(any('missing executor invocation' in problem
                            for problem in _executor_problems(text)))
        after = "$first = {}; $second = {\n    'preview'\n}; python tests/run_offline.py"
        self.assertTrue(_is_runner(after))
        self.assertTrue(_is_executor(after))

    def test_executor_resumes_immediately_after_a_here_string_block_close(self):
        run = ("$x = {\n$msg = @'\ntext\n'@ }; python tests/run_offline.py")
        lines = _command_lines(run)
        self.assertTrue(any(line.startswith("; python tests/run_offline.py")
                            for line in lines), lines)
        self.assertTrue(_is_runner(run))

    def test_executor_discovers_a_runner_inside_an_if_with_a_github_expression(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - shell: pwsh
        run: |
          if (${{ inputs.run }}) {
              python tests/run_offline.py --controls ci/x.json
          }
"""
        steps = _workflow_steps(text)
        self.assertTrue(any(_is_runner(step['run']) for step in steps))

    def test_executor_discovers_a_runner_after_a_block_closes(self):
        for body in ("$x = { 'preview' }; if ($true) {\n"
                     "    python tests/run_offline.py --controls ci/x.json\n}",
                     "$x = {\n    'preview'\n}; if ($true) {\n"
                     "    python tests/run_offline.py --controls ci/x.json\n}",
                     "$x =\n{ 'preview' }; python tests/run_offline.py --controls ci/x.json",
                     "function f\n{ 'preview' }; python tests/run_offline.py --controls ci/x.json"):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: pwsh\n        run: |\n          "
                    + body.replace("\n", "\n          ") + "\n")
            steps = _workflow_steps(text)
            self.assertTrue(any(_is_runner(step['run']) for step in steps), body)

    def test_executor_keeps_suffixes_after_a_github_expression(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --dir ${{ github.workspace }}/e --shards-only evidence
      - run: python tests/ci_equivalence.py --inventory-only evidence
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])
        rollout = 'python tests/ci_equivalence.py --evidence ${{ github.workspace }}/e --rollout evidence.json'
        self.assertFalse(_is_executor(rollout))

    def test_executor_rejects_a_printed_runner_path(self):
        run = 'Write-Output "tests/run_offline.py"'
        self.assertFalse(_is_runner(run))
        self.assertFalse(_is_executor(run))

    def test_executor_counts_a_runner_with_a_commented_rollout_marker(self):
        run = 'python tests/run_offline.py # --rollout'
        self.assertTrue(_is_runner(run))
        self.assertTrue(_is_executor(run))
        self.assertTrue(_is_executor(
            'python tests/ci_equivalence.py --shards-only evidence # --rollout'))

    def test_executor_exempts_only_an_actual_rollout_invocation(self):
        self.assertFalse(_is_executor(
            'python tests/ci_equivalence.py --rollout .github/offline-rollout-evidence.json'))
        self.assertTrue(_is_executor(
            'python tests/ci_equivalence.py --shards-only evidence'))

    def test_executor_reports_an_unrecognised_runner_reference(self):
        compound = 'Write-Output start; python tests/run_offline.py --controls ci/x.json'
        self.assertTrue(_is_executor(compound),
                        'a compound step must be discovered through its second segment')
        wrong_path = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - run: python other/run_offline.py --controls ci/x.json
"""
        self.assertTrue(any('unrecognised executor reference' in problem
                            for problem in _executor_problems(wrong_path)))
        mixed_step = """jobs:
  rollout-gate:
    runs-on: windows-latest
    steps:
      - run: |
          python tests/ci_equivalence.py --rollout evidence.json
          python other/ci_equivalence.py --shards-only evidence --controls ci/x.json
"""
        self.assertTrue(any('unrecognised executor reference' in problem
                            for problem in _executor_problems(mixed_step)))
        masked = ('Write-Output start; python tests/ci_equivalence.py '
                  '--shards-only evidence --controls ci/x.json')
        self.assertTrue(_is_executor(masked),
                        'a masked invocation must be discovered through its segment')
        same_line = ('python tests/ci_equivalence.py --rollout evidence.json; '
                     'python tests/ci_equivalence.py --shards-only evidence '
                     '--controls ci/x.json')
        self.assertTrue(_is_executor(same_line),
                        'a second same-line invocation must be discovered')
        unparseable_same_line = """jobs:
  rollout-gate:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --rollout evidence.json; python -u tests/ci_equivalence.py --shards-only evidence --controls ci/x.json
"""
        self.assertTrue(any('unrecognised executor reference' in problem
                            for problem in _executor_problems(unparseable_same_line)))
        case_variant = """jobs:
  rollout-gate:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --rollout evidence.json; python -u tests/CI_EQUIVALENCE.py --shards-only evidence --controls ci/x.json
"""
        self.assertTrue(any('unrecognised executor reference: ci_equivalence.py' in problem
                            for problem in _executor_problems(case_variant)))

    def test_executor_rejects_a_folded_block_that_only_prints_the_runner(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - env:
          PBZ_CI_CONTROLS: fixture
        run: >-
          Write-Output
          python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        self.assertTrue(steps)
        self.assertFalse(any(_is_runner(step['run']) for step in steps))

    def test_executor_discovers_a_runner_on_a_more_indented_folded_line(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run: >-
          Write-Output status
            python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_executor_discovers_a_runner_in_an_explicit_indent_folded_block(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: >2-
            Write-Output status
            python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        self.assertTrue(any(_is_runner(step['run']) for step in steps))

    def test_workflow_steps_decodes_a_tab_commented_block_header(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n        env:\n"
                "          PBZ_CI_CONTROLS: fixture\n"
                "      - run: |\t# another runner\n"
                "          python tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_steps_preserves_breaks_around_blank_and_more_indented_lines(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: >-\n"
                "          Write-Output status\n"
                "\n"
                "            python tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'],
                         'Write-Output status\n\n  python tests/run_offline.py')
        reverse = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                   "      - run: >-\n"
                   "          Write-Output a\n"
                   "            Write-Output b\n"
                   "\n"
                   "          python tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(reverse)[0]['run'],
                         'Write-Output a\n  Write-Output b\n\npython tests/run_offline.py')

    def test_workflow_steps_keeps_whitespace_only_folded_lines_as_content(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: >-\n"
                "          Write-Output a\n"
                "          \u00a0\n"
                "          python tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], 'Write-Output a \u00a0 python tests/run_offline.py')
        self.assertFalse(_is_runner(steps[0]['run']))

    def test_workflow_steps_keeps_residual_whitespace_lines(self):
        folded = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                  "      - run: >-\n"
                  "          Write-Output a\n"
                  "            \n"
                  "          python tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(folded)[0]['run'],
                         'Write-Output a\n  \npython tests/run_offline.py')
        literal = folded.replace('run: >-', 'run: |-')
        self.assertEqual(_workflow_steps(literal)[0]['run'],
                         'Write-Output a\n  \npython tests/run_offline.py')
        explicit = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: >2-\n"
                    "          Write-Output a\n"
                    "        \n"
                    "          python tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(explicit)[0]['run'],
                         'Write-Output a\npython tests/run_offline.py')

    def test_workflow_steps_rejects_a_zero_indentation_indicator(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: >0-\n"
                "          python tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertFalse(any(_is_runner(step['run']) for step in steps))

    def test_executor_discovers_a_runner_under_a_commented_block_header(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run: | # another runner
          python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_executor_counts_a_compound_suffix_carrier(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only evidence
      - run: Write-Output start; python tests/ci_equivalence.py --inventory-only evidence
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])
        duplicate = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only evidence
      - run: python tests/ci_equivalence.py --inventory-only evidence
      - run: Write-Output start; python tests/ci_equivalence.py --inventory-only evidence
"""
        self.assertTrue(_equivalence_suffix_problems(
            duplicate, 'offline', {'--shards-only', '--inventory-only'}))

    def test_workflow_discovers_a_flow_mapping_step(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertEqual(runners[0]['env'].get('PBZ_CI_CONTROLS'), 'fixture')
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_quoted_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {"run": python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_discovers_a_multiline_flow_step_with_a_quoted_brace(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: "literal }",
         run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_discovers_a_flow_step_with_an_escaped_quote(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: "quote \\" here", run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)

    def test_workflow_discovers_a_flow_step_with_a_comment_and_an_escaped_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: offline, # run the suite
         run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))
        escaped = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {"\\u0072un": python tests/run_offline.py}
"""
        steps = _workflow_steps(escaped)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)

    def test_workflow_discovers_a_flow_step_with_a_standalone_comment_line(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: offline,
         # run the suite
         run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_discovers_a_flow_step_with_apostrophes_in_plain_scalars(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: team's checks, run: python tests/run_offline.py, working-directory: team's workspace}
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_decodes_a_multiline_flow_scalar(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - {run: \"python tests/run_\\\n"
                "           offline.py\"}\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], 'python tests/run_offline.py')
        self.assertTrue(_is_runner(steps[0]['run']))
        plain = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                 "      - {run: python\n"
                 "           tests/run_offline.py}\n")
        steps = _workflow_steps(plain)
        self.assertEqual(steps[0]['run'], 'python tests/run_offline.py')

    def test_workflow_decodes_an_escaped_newline_in_a_flow_scalar(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - {run: \"echo ok\\npython tests/run_offline.py\"}\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], 'echo ok\npython tests/run_offline.py')
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_discovers_a_flow_step_with_a_quoted_scalar_on_a_new_line(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name:
          "a # b", run: python tests/run_offline.py
        }
"""
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)
        self.assertTrue(any('PBZ_CI_CONTROLS' not in step['env']
                            for step in steps if _is_runner(step['run'])))

    def test_workflow_decodes_a_flow_scalar_with_a_leading_break(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - {run: \"\n"
                "           python tests/run_offline.py\"}\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], ' python tests/run_offline.py')
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_decodes_a_break_before_an_escaped_break(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - {run: \"python\n"
                "           \\\n"
                "           tests/run_offline.py\"}\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], 'python tests/run_offline.py')
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_discovers_a_flow_step_with_an_explicit_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: offline, ? run : python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_rejects_a_trailing_space_environment_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - {run: python tests/run_offline.py, env: {'PBZ_CI_CONTROLS ': fixture}}
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        exact = text.replace("'PBZ_CI_CONTROLS '", "'PBZ_CI_CONTROLS'")
        steps = _workflow_steps(exact)
        self.assertEqual(steps[0]['env'].get('PBZ_CI_CONTROLS'), 'fixture')

    def test_workflow_discovers_a_flow_step_with_a_multiline_explicit_key(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        env:\n"
                "          PBZ_CI_CONTROLS: fixture\n"
                "      - {?\n"
                "          run\n"
                "        : python tests/run_offline.py}\n")
        steps = _workflow_steps(text)
        self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2)

    def test_workflow_discovers_a_flow_step_with_a_quoted_key_after_an_explicit_indicator(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {? "a # b": 1,
         run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_rejects_folded_edge_whitespace_environment_keys(self):
        for spelling in ("'PBZ_CI_CONTROLS\\n  '", "'\\n  PBZ_CI_CONTROLS'"):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - {run: python tests/run_offline.py, env: {? " + spelling + " : fixture}}\n")
            steps = _workflow_steps(text)
            self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'], spelling)

    def test_workflow_decodes_an_interior_blank_line_in_a_flow_scalar(self):
        text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - {run: 'echo ok\n"
                "\n"
                "           python tests/run_offline.py'}\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0]['run'], 'echo ok\npython tests/run_offline.py')
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_keeps_colons_inside_plain_flow_values(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - {run: python tests/run_offline.py, env: {PBZ_CI_CONTROLS:extra: fixture}}
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[1]['env'])
        overwritten = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - {run: python tests/run_offline.py, run:extra: value}
"""
        steps = _workflow_steps(overwritten)
        self.assertTrue(any(_is_runner(step['run']) for step in steps))

    def test_workflow_discovers_a_flow_step_with_a_quoted_explicit_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {?"run": python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_quoted_explicit_key_without_space(self):
        for form in ('{name: offline, ?"run":"python tests/run_offline.py"}',
                     '{name: offline, ? "run":python tests/run_offline.py}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2, form)

    def test_workflow_keeps_a_literal_colon_quote_in_a_plain_scalar(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: a:"b, run: python tests/run_offline.py, note: "end"}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_key_property(self):
        for form in ('{name: offline, !!str run: python tests/run_offline.py}',
                     '{name: offline, &key run: python tests/run_offline.py}',
                     '{name: offline, !!str "run":python tests/run_offline.py}',
                     '{name: offline, &key "run":python tests/run_offline.py}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_property_before_a_quoted_key(self):
        for form in ('{name: offline, !!str "a # b": 1,\n         run: python tests/run_offline.py}',
                     '{name: offline, &k "a # b": 1,\n         run: python tests/run_offline.py}',
                     '{name: !!str "a # b",\n         run: python tests/run_offline.py}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            self.assertEqual(sum(1 for step in steps if _is_runner(step['run'])), 2, form)

    def test_workflow_discovers_a_flow_step_with_properties_on_keys_and_values(self):
        for form in ('{name: offline, ?!!str "run": python tests/run_offline.py}',
                     '{name: offline, ?&key "run": python tests/run_offline.py}',
                     '{name: offline, run: !!str "python tests/run_offline.py"}',
                     '{name: offline, run: &cmd python tests/run_offline.py}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_applies_an_environment_mapping_with_a_property(self):
        for form in ('&settings {PBZ_CI_CONTROLS: wrong}', '!!map {PBZ_CI_CONTROLS: wrong}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n"
                    "    env:\n"
                    "      PBZ_CI_CONTROLS: fixture\n"
                    "    steps:\n"
                    f"      - {{run: python tests/run_offline.py, env: {form}}}\n")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0]['env'].get('PBZ_CI_CONTROLS'), 'wrong', form)

    def test_workflow_discovers_a_flow_step_with_a_step_level_property(self):
        for form in ('&step {run: python tests/run_offline.py}',
                     '!!map {run: python tests/run_offline.py}',
                     '&step\n          {run: python tests/run_offline.py}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_commented_property_header(self):
        for form in ('&step # step anchor', '!!map # map tag'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n"
                    "          {run: python tests/run_offline.py}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_after_a_comment_between_header_and_mapping(self):
        for form in ('&step # step anchor', '!!map # map tag'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n"
                    "          # explanatory comment\n"
                    "          {run: python tests/run_offline.py}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_continued_properties(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - &step # anchor
          # explanatory comment
          !!map
          {run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_flow_step_with_a_property_on_the_mapping_line(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - &step # anchor
          !!map {run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_property_looking_word_inside_a_plain_scalar(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: say &word "hello, run: python tests/run_offline.py, note: end"}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_quoted_value_after_chained_properties(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {run: python tests/run_offline.py, name: &label !!str "hello, run: echo ok"}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_verbatim_tag_as_one_flow_token(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {run: python tests/run_offline.py, name: !<tag:yaml.org,2002:str> "hello, run: echo ok"}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_quoted_value_after_chained_verbatim_tag_properties(self):
        for form in ('{run: python tests/run_offline.py, name: &label !<tag:yaml.org,2002:str> "hello, run: echo ok"}',
                     '{run: python tests/run_offline.py, name: !<tag:yaml.org,2002:str> &label "hello, run: echo ok"}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_quoted_value_after_a_colon_adjacent_property(self):
        for form in ('{run: python tests/run_offline.py, "name":!!str "hello, run: echo ok"}',
                     '{run: python tests/run_offline.py, "name":&a "hello, run: echo ok"}',
                     '{run: python tests/run_offline.py, "name":!<tag:yaml.org,2002:str> "hello, run: echo ok"}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_tag_looking_word_inside_a_plain_scalar(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: say !<hello, run: python tests/run_offline.py, note: end>}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_tagged_run_value(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {run: &cmd !<tag:yaml.org,2002:str> "python tests/run_offline.py"}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_colon_tag_word_inside_a_plain_scalar(self):
        for form in ('{name: foo:!<hello, run: python tests/run_offline.py, note: end>}',
                     '{name: foo:&a !<hello, run: python tests/run_offline.py, note: end>}',
                     '{name: foo:!<x> !<hello, run: python tests/run_offline.py, note: end>}'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"      - {form}\n")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_verbatim_tag_after_a_comment_line(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: # comment
          !<tag:example.com,'a> "ok", # not a comment
          run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_strips_a_comment_after_a_tag_and_an_apostrophe(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - {name: !<tag:yaml.org,2002:str> ok, note: aaaaaaaateam's checks, # comment
         run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_step_with_a_quoted_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - "run": python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_step_with_a_quoted_key_on_a_body_line(self):
        for form in ('      - name: Run offline\n        "run": python tests/run_offline.py\n',
                     '      -\n        "run": python tests/run_offline.py\n',
                     '      - name: Run offline\n        "run" : python tests/run_offline.py\n',
                     '      - name: Run offline\n        run : python tests/run_offline.py\n',
                     '      -\n          "run": python tests/run_offline.py\n',
                     '      -\n        # a comment\n          "run": python tests/run_offline.py\n'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    f"{form}")
            steps = _workflow_steps(text)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_step_after_extra_dash_spacing(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      -   "run": python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_an_explicit_key_step(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env: {PBZ_CI_CONTROLS: fixture}
      - ? run
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertIn('PBZ_CI_CONTROLS', runners[0]['env'])
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_decodes_same_line_quoted_run_values(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run: "python tests/run_offline.py"
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])
        multiline = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            '      - run: "python tests/run_offline.py\n'
            '          --controls ci/alternate.json"\n'
            "        env:\n"
            "          PBZ_CI_CONTROLS: fixture\n")
        self.assertEqual(multiline[0]['run'],
                         'python tests/run_offline.py --controls ci/alternate.json')

    def test_workflow_decodes_a_commented_next_line_indicator(self):
        steps = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run:\n"
            "          |- # run registration then offline\n"
            "            echo registration\n"
            "            python tests/run_offline.py\n")
        self.assertEqual(steps[0]['run'],
                         'echo registration\npython tests/run_offline.py')

    def test_workflow_discovers_separated_explicit_key_steps(self):
        base = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        env:\n"
                "          PBZ_CI_CONTROLS: fixture\n")
        for form in ('      - ? run # explicit key\n        : python tests/run_offline.py\n',
                     '      - ? run\n        # value follows\n        : python tests/run_offline.py\n',
                     '      - ?\n          run\n        : python tests/run_offline.py\n'):
            steps = _workflow_steps(base + form)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_block_scalar_explicit_key_step(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ? |-
          run
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])
        commented = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run: python tests/run_offline.py\n"
            "        env:\n"
            "          PBZ_CI_CONTROLS: fixture\n"
            "      - ? |-\n"
            "          run\n"
            "        # comment before colon\n"
            "        : python tests/run_offline.py\n")
        commented_runners = [step for step in commented if _is_runner(step['run'])]
        self.assertEqual(len(commented_runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', commented_runners[1]['env'])

    def test_workflow_discovers_a_block_key_with_a_shallow_comment(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ? |-
          run
         # nine-space comment
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_block_scalar_key_identity(self):
        def env_of(indicator):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    f"          ? {indicator}\n"
                    "            PBZ_CI_CONTROLS\n"
                    "          : fixture\n")
            return _workflow_steps(text)[0]['env']
        self.assertEqual(env_of('|-').get('PBZ_CI_CONTROLS'), 'fixture')
        self.assertNotIn('PBZ_CI_CONTROLS', env_of('|'))

    def test_workflow_discovers_a_multiline_quoted_explicit_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ? "r\\
          un"
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_explicit_key_identity_exact(self):
        def env_of(key_lines):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n" + key_lines + "          : fixture\n")
            return _workflow_steps(text)[0]['env']
        for key_lines in ('          ? "PBZ_CI_CONTROLS "\n',
                          '          ? |-\n            PBZ_CI_CONTROLS \n',
                          '          ? |-\n            "PBZ_CI_CONTROLS"\n',
                          '          ? "PBZ_CI_CONTROLS:foo"\n',
                          '          ? >-\n\n            PBZ_CI_CONTROLS\n',
                          '          ? |2-\n              PBZ_CI_CONTROLS\n'):
            self.assertNotIn('PBZ_CI_CONTROLS', env_of(key_lines), key_lines)
        self.assertEqual(env_of('          ? PBZ_CI_CONTROLS\n').get('PBZ_CI_CONTROLS'),
                         'fixture')

    def test_workflow_keeps_a_content_column_comment_in_a_block_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ? |-
          run
          # ten-space comment
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 1)
        self.assertIn('PBZ_CI_CONTROLS', runners[0]['env'])

    def test_workflow_discovers_an_anchored_quoted_key_step(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - &label "run": python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_reads_env_keys_at_their_actual_indent(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
         NOTE: |-
          PBZ_CI_CONTROLS: fixture
      - run: python tests/run_offline.py
        env:
         PBZ_CI_CONTROLS: fixture
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        self.assertEqual(steps[1]['env'].get('PBZ_CI_CONTROLS'), 'fixture')

    def test_workflow_keeps_whitespace_only_block_key_lines(self):
        def env_of(key_lines):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n" + key_lines + "          : fixture\n")
            return _workflow_steps(text)[0]['env']
        spaced = env_of('          ? |-\n            PBZ_CI_CONTROLS\n              \n')
        self.assertNotIn('PBZ_CI_CONTROLS', spaced)
        flush = env_of('          ? |-\n            PBZ_CI_CONTROLS\n            \n')
        self.assertEqual(flush.get('PBZ_CI_CONTROLS'), 'fixture')
        plain = env_of('          ? |-\n            PBZ_CI_CONTROLS\n')
        self.assertEqual(plain.get('PBZ_CI_CONTROLS'), 'fixture')

    def test_workflow_discovers_property_bearing_explicit_keys(self):
        base = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        env:\n"
                "          PBZ_CI_CONTROLS: fixture\n")
        for form in ('      - ? &k run\n        : python tests/run_offline.py\n',
                     '      - ? !!str run\n        : python tests/run_offline.py\n',
                     '      - ? &k "run"\n        : python tests/run_offline.py\n'):
            steps = _workflow_steps(base + form)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_decodes_a_property_bearing_run_value(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run: &cmd "python tests/run_offline\\u002epy"
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_a_multiline_quoted_env_value_together(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          NOTE: "hello
          PBZ_CI_CONTROLS: fixture"
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_keeps_steps_after_an_unclosed_quote_comment(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      # note: "unclosed
      - run: python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_decodes_a_next_line_property_quoted_run(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run:
          &cmd "python tests/run_offline\\u002epy"
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_property_and_next_line_quoted_env_values_together(self):
        for form in ('          NOTE: &a "hello\n          PBZ_CI_CONTROLS: fixture"\n',
                     '          NOTE:\n           "hello\n          PBZ_CI_CONTROLS: fixture"\n'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    f"{form}")
            steps = _workflow_steps(text)
            self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'], form)
            self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_keeps_a_quoted_key_after_an_empty_value_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - name:
        "run": python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])
        quoted_job = _workflow_steps(
            "jobs:\n"
            '  "serial":\n'
            "    runs-on: windows-latest\n"
            "    steps:\n"
            "      - run: python tests/run_offline.py\n")
        self.assertEqual(len(quoted_job), 1)

    def test_workflow_keeps_quoted_env_forms_from_leaking(self):
        for form in ('          "NOTE": "hello\n          PBZ_CI_CONTROLS: fixture"\n',
                     '          NOTE: # comment\n           "hello\n          PBZ_CI_CONTROLS: fixture"\n',
                     '          NOTE:\n\n           "hello\n          PBZ_CI_CONTROLS: fixture"\n'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    f"{form}")
            steps = _workflow_steps(text)
            self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'], form)
            self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_decodes_an_escaped_quote_next_line_run(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - run: # comment
          "echo \\" # ; python tests/run_offline.py"
"""
        steps = _workflow_steps(text)
        self.assertEqual(steps[1]['run'], 'echo " # ; python tests/run_offline.py')

    def test_workflow_keeps_a_property_line_quoted_env_value_together(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          NOTE:
            &v
            "hello
          PBZ_CI_CONTROLS: fixture"
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_reads_an_anchored_flow_env_as_a_mapping(self):
        negative = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run: python tests/run_offline.py\n"
            '        env: &cfg {NOTE: "hello\n'
            '          PBZ_CI_CONTROLS: fixture"}\n')
        self.assertNotIn('PBZ_CI_CONTROLS', negative[0]['env'])
        positive = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run: python tests/run_offline.py\n"
            "        env: &cfg {PBZ_CI_CONTROLS: fixture}\n")
        self.assertEqual(positive[0]['env'].get('PBZ_CI_CONTROLS'), 'fixture')

    def test_workflow_discovers_a_property_separated_explicit_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ? &k
          run
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_rejects_an_alias_run_value(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: &cmd python tests/run_offline.py
        env: {PBZ_CI_CONTROLS: fixture}
      - run: *cmd
"""
        with self.assertRaises(ValueError):
            _workflow_steps(text)

    def test_workflow_rejects_an_alias_step_item(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - &runner
        run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - *runner
"""
        with self.assertRaises(ValueError):
            _workflow_steps(text)
        bare = text.replace('      - *runner\n', '      -\n        *runner\n')
        with self.assertRaises(ValueError):
            _workflow_steps(bare)
        commented = text.replace('      - *runner\n', '      - # reuse runner\n        *runner\n')
        with self.assertRaises(ValueError):
            _workflow_steps(commented)

    def test_workflow_keeps_a_property_line_flow_env_together(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          &cfg
          {NOTE: "hello
          PBZ_CI_CONTROLS: fixture"}
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_keeps_a_commented_property_line_env_value_together(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          NOTE:
            &v # anchor
            "hello
          PBZ_CI_CONTROLS: fixture"
"""
        steps = _workflow_steps(text)
        self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'])
        self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_decodes_a_property_line_run_value(self):
        base = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        env:\n"
                "          PBZ_CI_CONTROLS: fixture\n")
        for form in ('      - run:\n          &cmd\n          |-\n            python tests/run_offline.py\n',
                     '      - run:\n          &cmd\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(base + form)
            runners = [step for step in steps if _is_runner(step['run'])]
            self.assertEqual(len(runners), 2, form)
            self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_discovers_a_bare_question_property_key(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      - ?
          &k
          run
        : python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_keeps_multiline_flow_env_values_together(self):
        for form in ("          NOTE: {a: 1,\n          PBZ_CI_CONTROLS: fixture}\n",
                     "          NOTE:\n            {a: 1,\n            PBZ_CI_CONTROLS: fixture}\n",
                     "          NOTE: [a,\n          PBZ_CI_CONTROLS: fixture]\n"):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    f"{form}")
            steps = _workflow_steps(text)
            self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'], form)
            self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_rejects_a_merge_key_in_a_step(self):
        base = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - &base
        run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
"""
        for form in ('      - <<: *base\n        name: second\n',
                     '      - {<<: *base, name: second}\n',
                     '      - ? <<\n        : *base\n        name: second\n',
                     '      - ?\n          <<\n        : *base\n',
                     '      -\n          ? <<\n          : *base\n'):
            with self.assertRaises(ValueError, msg=form):
                _workflow_steps(base + form)

    def test_workflow_keeps_shallower_continuations_out_of_env(self):
        for form in ('          NOTE: {a: 1,\n         PBZ_CI_CONTROLS: fixture}\n',
                     '          NOTE: "hello\n         PBZ_CI_CONTROLS: fixture"\n'):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        env:\n"
                    f"{form}")
            steps = _workflow_steps(text)
            self.assertNotIn('PBZ_CI_CONTROLS', steps[0]['env'], form)
            self.assertIn('NOTE', steps[0]['env'])

    def test_workflow_discovers_a_deep_step_with_a_shallower_continuation(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - &r
        run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      -
          name: "hello
         world"
          run: python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_rejects_an_alias_key_in_a_step(self):
        base = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - name: &run_key run
        run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
"""
        for form in ('      - name: second\n        *run_key : python tests/run_offline.py\n',
                     '      - {*run_key : python tests/run_offline.py}\n',
                     '      - name: second\n        ? *run_key\n        : python tests/run_offline.py\n',
                     '      - name: second\n        ?\n          *run_key\n        : python tests/run_offline.py\n'):
            with self.assertRaises(ValueError, msg=form):
                _workflow_steps(base + form)

    def test_workflow_rejects_an_alias_key_in_a_deep_bare_dash_step(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - name: &run_key run
        run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      -
          name: second
          *run_key : python tests/run_offline.py
"""
        with self.assertRaises(ValueError):
            _workflow_steps(text)

    def test_workflow_reads_a_flow_env_on_the_next_line(self):
        for layout in ("        env:\n          {PBZ_CI_CONTROLS: fixture}\n",
                       "        env: {PBZ_CI_CONTROLS: fixture}\n",
                       "        env: # step env\n          {PBZ_CI_CONTROLS: fixture}\n"):
            text = ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    f"{layout}")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0]['env'].get('PBZ_CI_CONTROLS'), 'fixture', layout)

    def test_workflow_decodes_next_line_scalars(self):
        blank_quoted = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run:\n"
            '          "echo registration\n'
            "\n"
            '          python tests/run_offline.py"\n')
        self.assertEqual(blank_quoted[0]['run'],
                         'echo registration\npython tests/run_offline.py')
        joined_quoted = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run:\n"
            '          "echo registration\n'
            '          python tests/run_offline.py"\n')
        self.assertEqual(joined_quoted[0]['run'],
                         'echo registration python tests/run_offline.py')
        next_block = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run:\n"
            "          |-\n"
            "            echo registration\n"
            "            python tests/run_offline.py\n"
            "      - run: |-\n"
            "          echo registration\n"
            "          python tests/run_offline.py\n")
        self.assertEqual(next_block[0]['run'], next_block[1]['run'])
        self.assertEqual(next_block[0]['run'],
                         'echo registration\npython tests/run_offline.py')

    def test_workflow_discovers_a_flow_step_after_a_bare_dash(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
      -
        {run: python tests/run_offline.py}
"""
        steps = _workflow_steps(text)
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', runners[1]['env'])

    def test_workflow_checks_the_complete_plain_run_value(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
          --controls ci/alternate.json
        env:
          PBZ_CI_CONTROLS: fixture
      - run: python tests/run_offline.py
          --shards 2
      - run: python tests/run_offline.py
          --shards 2 # --controls is not used
      - run: # the offline suite
          python tests/run_offline.py
      - run:
          python tests/run_offline.py
      - run:
# a column-0 comment
          python tests/run_offline.py
"""
        steps = _workflow_steps(text)
        self.assertIn('--controls ci/alternate.json', steps[0]['run'])
        runners = [step for step in steps if _is_runner(step['run'])]
        self.assertEqual(len(runners), 6)
        quoted = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run: python tests/run_offline.py\n"
            "        env:\n"
            "          PBZ_CI_CONTROLS: fixture\n"
            '      - run:\n          "python tests/run_offline\\u002epy"\n')
        quoted_runners = [step for step in quoted if _is_runner(step['run'])]
        self.assertEqual(len(quoted_runners), 2)
        self.assertNotIn('PBZ_CI_CONTROLS', quoted_runners[1]['env'])
        commented = _workflow_steps(
            "jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
            "      - run: python tests/run_offline.py # no --controls here\n"
            "        env:\n"
            "          PBZ_CI_CONTROLS: fixture\n")
        self.assertEqual(commented[0]['run'], 'python tests/run_offline.py')
        self.assertEqual(runners[1]['run'], 'python tests/run_offline.py --shards 2')
        self.assertEqual(runners[2]['run'], 'python tests/run_offline.py --shards 2')
        self.assertEqual(runners[3]['run'], 'python tests/run_offline.py')
        self.assertEqual(runners[4]['run'], 'python tests/run_offline.py')
        self.assertEqual(runners[5]['run'], 'python tests/run_offline.py')

    def test_executor_rejects_a_rollout_suffix_carrier(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only evidence
      - run: python tests/ci_equivalence.py --rollout evidence.json --inventory-only evidence
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems),
                        problems)

    def test_executor_reports_suffix_carried_only_by_a_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only # --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_two_suffixes_on_one_step(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_suffix_after_a_command_boundary(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python tests/ci_equivalence.py evidence ; echo --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_suffix_inside_a_quoted_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python tests/ci_equivalence.py "sample --inventory-only file"
      - run: python tests/ci_equivalence.py "sample --inventory-only file # tag"
      - run: python tests/ci_equivalence.py evidence="sample --inventory-only file"
      - run: python tests/ci_equivalence.py evidence > --inventory-only
      - run: python tests/ci_equivalence.py evidence & echo --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_counts_suffix_after_a_quoted_operator(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only "sample&tag" --inventory-only
      - run: python tests/ci_equivalence.py --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_accepts_quoted_operator_as_argument_data(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py "sample&tag" --shards-only
      - run: python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_block_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          <#
          python tests/ci_equivalence.py --inventory-only
          #>
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_accepts_suffix_split_by_a_spaced_continuation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python tests/ci_equivalence.py `
          --inventory-only evidence
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_joined_by_a_continuation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python tests/ci_equivalence.py --inventory-only`
          -typo
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_from_a_literally_quoted_path(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: python "'tests/ci_equivalence.py'" --inventory-only
      - run: python "tests/ci_equivalence.py" --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_accepts_a_quoted_executor_path(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python "tests/ci_equivalence.py" --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_from_a_same_named_script_elsewhere(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python scratch/ci_equivalence.py --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_nested_block_comments(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          <# outer
          <# inner #>
          python tests/ci_equivalence.py --inventory-only
          #>
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_block_comment_after_an_apostrophe(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          # Don't run the example
          <#
          python tests/ci_equivalence.py --inventory-only
          #>
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_here_string(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output @"
          python tests/ci_equivalence.py --inventory-only
          "@
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_backtick_escaped_quotes(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: python tests/ci_equivalence.py "sample `" --inventory-only `" text"
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_an_escaped_space(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: python tests/ci_equivalence.py sample` --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_quoted_hash(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: python tests/ci_equivalence.py "sample `" # tag" --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_after_a_commented_backtick(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python tests/ci_equivalence.py evidence # note `
          Write-Output --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_a_backtick_escaped_space(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python tests/ci_equivalence.py sample`  # note
          Write-Output --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_an_escaped_backtick(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python tests/ci_equivalence.py sample``
          Write-Output --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_an_escaped_quote_boundary(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: python tests/ci_equivalence.py sample`"; Write-Output --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_continued_from_a_here_string_closing_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output @"
          first
          "@ `
          python tests/ci_equivalence.py --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_continued_from_a_block_comment_closing_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output <#
          first
          #> `
          python tests/ci_equivalence.py --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_a_here_string_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          python @'
          scratch.py
          '@ tests/ci_equivalence.py --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_an_uninvoked_script_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_with_a_commented_brace(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = {
              # }
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_with_a_block_commented_brace(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = {
              <#
              }
              #>
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_script_block_with_a_mid_token_hash(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = {
              Write-Output foo#bar }
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_script_block_opened_with_a_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { <# explanation
          }
          #>
          python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_opened_mid_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { Write-Output example
          python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_opened_with_a_string(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { "start
          }
          "
          python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_script_block_opened_with_a_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { <# explanation
          }
          #>
          python tests/ci_equivalence.py --inventory-only
          }
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_accepts_suffix_after_a_quoted_assignment_brace(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output "x = {"
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_script_block_with_a_nested_brace(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { if ($true) { <# note
          #>
          }
          python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_string_containing_an_assignment_brace(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output "first line
          x = {"
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_script_block_after_an_escaped_quote(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output `" ; $example = {
          python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_here_string_in_a_script_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = {
          $msg = @'
          '
          }
          python tests/ci_equivalence.py --inventory-only
          '@
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_script_block_with_a_here_string_opener(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $example = { $msg = @'
          '@
          }
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_an_uncalled_function(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_with_a_brace_on_the_next_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory
          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_scope_qualified_function(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function global:Invoke-Inventory {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_after_a_blank_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory

          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_after_a_comment_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function global:Invoke-Inventory
          # documentation
          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_mixed_case_function(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Function Invoke-Inventory {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_an_uppercase_scope_qualified_function(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          FUNCTION global:Invoke-Inventory

          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_with_multiline_parameters(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory(
              $Unused
          ) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_with_a_quoted_paren(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory($Unused = ")"
          ) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_with_a_commented_paren(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory(
              <#
              )
              #>
              $Unused
          ) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_function_with_a_quoted_paren_on_one_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory($Unused = ")") {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_function_with_a_quoted_paren(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory($Unused = ")") {
              python tests/ci_equivalence.py --inventory-only
          }
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_script_block_split_from_its_assignment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_split_assignment_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          {
              python tests/ci_equivalence.py --inventory-only
          }
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_inside_a_script_block_after_a_block_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          <#
          comment
          #>
          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_block_comment_after_an_assignment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          <#
          python tests/ci_equivalence.py --inventory-only
          #>
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_quoted_string_after_an_assignment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          "
          python tests/ci_equivalence.py --inventory-only
          "
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_opening_before_a_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          { <#
          comment
          #>
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_string_after_an_assignment_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory =
          <#
          comment
          #> "
          python tests/ci_equivalence.py --inventory-only
          "
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_string_after_a_function_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          function Invoke-Inventory
          <#
          comment
          #> "
          python tests/ci_equivalence.py --inventory-only
          "
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_commented_assignment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory = <#
          note
          #> {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_standalone_script_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_compound_assignment_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          $inventory += {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_statement(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output ok; {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_keyword_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output if {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_parenthesized_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output (1) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_quoted_fake_header(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output ("; if (" ) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_an_escaped_semicolon(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output `; if ($true) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_an_escaped_token(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output ok; `g`c`i if ($true) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_an_escaped_semicolon_only(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          `; if ($true) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_path_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output ./ {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_value_parameter(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Set-Variable sb -Value:{
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_after_a_dot_argument(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output . {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_script_block_argument_of_an_invoked_command(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          & Write-Output {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_inside_an_invoked_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          & {
              python tests/ci_equivalence.py --inventory-only
          }
          . {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_accepts_suffix_inside_a_control_block(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          if ($true) {
              python tests/ci_equivalence.py --inventory-only
          }
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_accepts_suffix_after_a_block_comment(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output <#
          first
          #>
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_accepts_suffix_after_a_here_string(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output @"
          first
          "@
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_continued_from_a_string_closing_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output "first
          second" `
          python tests/ci_equivalence.py --inventory-only
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_accepts_suffix_after_a_string_closing_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output "first
          second"
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}), [])

    def test_executor_reports_suffix_after_an_escaped_quote(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output `"
          Write-Output "Example:
          python tests/ci_equivalence.py --inventory-only
          "
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_inside_a_multiline_string(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output "Example:
          python tests/ci_equivalence.py --inventory-only
          "
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))

    def test_executor_reports_suffix_after_a_backtick_continuation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - shell: pwsh
        run: |
          Write-Output `
          python tests/ci_equivalence.py --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_suffix_after_an_attached_operator(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python tests/ci_equivalence.py evidence|echo --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_suffix_on_an_unrelated_command(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: |
          python tests/ci_equivalence.py evidence
          echo --inventory-only
      - run: echo python tests/ci_equivalence.py --inventory-only
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_commented_out_invocation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: |
          python tests/ci_equivalence.py --shards-only evidence
          # python tests/ci_equivalence.py --inventory-only evidence
"""
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'}))

    def test_executor_reports_eight_space_direct_suite_invocation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
    - run: python tests/run_offline.py
    - run: |
        python tests/test_engine.py
"""
        self.assertTrue(any('direct suite invocation' in problem and 'tests/test_engine.py' in problem
                            for problem in _executor_problems(text)),
                        'Expected a direct suite invocation diagnostic for the eight-space command')

    def test_executor_reports_missing_invocation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python --version
"""
        self.assertTrue(any('missing' in problem.lower() and 'executor' in problem.lower()
                            for problem in _executor_problems(text)),
                        'Expected a missing executor diagnostic')

    def test_executor_reports_indented_direct_suite_invocation(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - run: |
          python tests/test_engine.py
"""
        self.assertTrue(any('direct suite invocation' in problem and 'tests/test_engine.py' in problem
                            for problem in _executor_problems(text)))

    def test_executor_reports_direct_suite_invocation_under_stripped_block_scalar(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - run: |-
          python tests/test_engine.py
"""
        self.assertTrue(any('direct suite invocation' in problem and 'tests/test_engine.py' in problem
                            for problem in _executor_problems(text)),
                        'Expected a direct suite invocation diagnostic under a |- block scalar')

    def test_executor_reports_direct_suite_invocation_under_commented_block_header(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - run: | # pwsh block
          python tests/test_engine.py
"""
        self.assertTrue(any('direct suite invocation' in problem and 'tests/test_engine.py' in problem
                            for problem in _executor_problems(text)),
                        'Expected a direct suite invocation diagnostic under a commented block header')

    def test_executor_reports_direct_suite_invocation_on_following_line(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/run_offline.py
      - run:
          python tests/test_engine.py
"""
        self.assertTrue(any('direct suite invocation' in problem and 'tests/test_engine.py' in problem
                            for problem in _executor_problems(text)),
                        'Expected a direct suite invocation diagnostic for a command on the following line')

    def test_shards_cover_exact_inventory_once(self):
        groups = allocate(self.entries, 2)
        self.assertCountEqual([e['id'] for g in groups for e in g], [e['id'] for e in self.entries])

    def test_executed_set_is_emitted_even_on_failure(self):
        observed = []
        def child(argv, **kw):
            observed.append(argv)
            if 'nonexistent.py' in argv:
                raise FileNotFoundError('injected launch failure')
            kw['stdout'].write(b'ok\n')
            return subprocess.CompletedProcess(argv, 1 if 'tests/test_guard.py' in argv else 0)
        entries = [*self.entries, dict(id='launch-failure', argv=['nonexistent.py'], windows=False, engine=False)]
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), contextlib.redirect_stdout(io.StringIO()), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'):
            report = run_offline.execute(entries, output=tmp, run=child,
                                         scanner=lambda roots: {'completed': True, 'ok': True})
            self.assertEqual(list(Path(tmp).glob('*.log')), [])
        self.assertEqual([r['argv'] for r in report['executed']], [argv[2:] for argv in observed])
        self.assertEqual([r['id'] for r in report['executed']], [e['id'] for e in entries])
        for entry, row in zip(entries, report['executed']):
            self.assertEqual((row['windows'], row['engine']), (entry['windows'], entry['engine']))
        self.assertTrue(all(r['launched'] for r in report['executed'][:-1]))
        self.assertFalse(report['executed'][-1]['launched'])
        self.assertIsNotNone(report['executed'][-1]['error'])
        self.assertFalse(report['ok'])

    def test_setup_failures_finalize_and_output_errors_fail_verdict(self):
        for target in ('identity', 'sha', 'log-read'):
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), patch.object(run_offline, 'identity', side_effect=RuntimeError('setup') if target == 'identity' else None, return_value={}), patch.object(run_offline.subprocess, 'check_output', side_effect=RuntimeError('sha') if target == 'sha' else None, return_value='fixture'), patch.dict(os.environ, {}, clear=True):
                def child(argv, **kw):
                    kw['stdout'].write(b'ok')
                    return subprocess.CompletedProcess(argv, 0)
                scanner = unittest.mock.Mock(return_value={'completed': True, 'ok': True})
                with patch.object(Path, 'read_text', side_effect=OSError('log read') if target == 'log-read' else None):
                    report = run_offline.execute([self.entries[0]], output=tmp, run=child, scanner=scanner)
                scanner.assert_called_once()
                self.assertFalse(report['ok'])
                if target == 'log-read':
                    self.assertNotIn('error', report)
                    self.assertEqual(report['executed'][0]['exit_code'], 0)
                    self.assertIsNotNone(report['executed'][0]['error'])

    def test_hosted_run_binding_and_relative_controls(self):
        import ci_manifest
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2', GITHUB_WORKFLOW='tests'), patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'):
            report = run_offline.execute([], output=tmp, scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertEqual(report['run'], dict(id='123', attempt='2', workflow='tests'))
        records, expected = controls(self.entries, 'skills/powerbi-zerodata/tests/ci_controls.json')
        self.assertIn('injected-control', expected)

    def test_historical_revision_executes_old_script(self):
        import ci_manifest
        with tempfile.TemporaryDirectory() as tmp, patch.object(ci_manifest, 'ROOT', Path(tmp)):
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()
            git('init', '-q')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'fixture@example.test')
            path = root / 'suite.py'
            path.write_text("print('HISTORICAL_FAILURE')\nraise SystemExit(7)\n")
            git('add', '.')
            git('commit', '-qm', 'failing')
            revision = git('rev-parse', 'HEAD')
            path.write_text('raise SystemExit(0)\n')
            git('commit', '-qam', 'passing')
            record = dict(id='guard', purpose='historical', exit_code=7,
                          reason='HISTORICAL_FAILURE', revision=revision, script='suite.py')
            entries, expected = controls(self.entries, [record])
            with patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline, 'ROOT', root), contextlib.redirect_stdout(io.StringIO()):
                report = run_offline.execute([next(e for e in entries if e['id'] == 'guard')], output=root / 'output', expected_failures=expected,
                                             scanner=lambda roots: {'completed': True, 'ok': True})
            self.assertEqual(report['shard'], 'serial')
            self.assertEqual(report['executed'][0]['exit_code'], 7)
            self.assertEqual(report['executed'][0]['failure_reason'], 'HISTORICAL_FAILURE')
            self.assertFalse(report['ok'])
            self.assertEqual(report['executed'][0]['argv'], ['suite.py'])
            def child(argv, **kwargs):
                if Path(argv[2]).name == 'suite.py':
                    return subprocess.run(argv, **kwargs)
                return subprocess.CompletedProcess(argv, 0)
            fixed = {k: 'fixed' for k in ('python', 'os', 'image', 'dotnet', 'dependencies',
                                         'nuget', 'source', 'project', 'payload')}
            with patch.object(run_offline, 'identity', return_value=fixed), patch.object(run_offline, 'ROOT', root), contextlib.redirect_stdout(io.StringIO()):
                def execute(group, shard):
                    return run_offline.execute(group, shard=shard, output=root / str(shard), run=child,
                                              expected_failures=expected, scanner=lambda roots: {'completed': True, 'ok': True})
                with patch.dict(os.environ, GITHUB_RUN_ID='serial-fixture', GITHUB_RUN_ATTEMPT='1'):
                    reference = execute(entries, 'serial')
                with patch.dict(os.environ, GITHUB_RUN_ID='sharded-fixture', GITHUB_RUN_ATTEMPT='1'):
                    shards = [execute(group, i) for i, group in enumerate(allocate(entries, 2))]
                self.assertTrue(compare(reference, shards, control_path=[record]))
            source = next(row for row in reference['executed'] if row['id'] == 'guard')['source']
            self.assertEqual(source['revision'], revision)
            self.assertEqual(source['path'], 'suite.py')
            self.assertEqual(len(source['sha256']), 64)
            wrong_record = dict(record, sha256='0' * 64)
            agreeing = copy.deepcopy([reference, *shards])
            for report in agreeing:
                for row in report['executed']:
                    if row['id'] == 'guard':
                        row['source']['sha256'] = wrong_record['sha256']
            with self.assertRaisesRegex(ValueError, 'historical content identity mismatch'):
                controls(self.entries, [wrong_record], check_scripts=False)
            with self.assertRaisesRegex(ValueError, 'historical content identity mismatch'):
                compare(agreeing[0], agreeing[1:], control_path=[wrong_record])
            next(row for row in shards[0]['executed'] + shards[1]['executed'] if row['id'] == 'guard')['source']['sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'source identity'):
                compare(reference, shards, control_path=[record])

    def test_real_fresh_process_reports_exit_skip_and_scan(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), contextlib.redirect_stdout(io.StringIO()), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'):
            path = Path(tmp, 'suite.py')
            path.write_text("import unittest\nclass T(unittest.TestCase):\n def test_skip(self): self.skipTest('injected reason')\nunittest.main()\n", encoding='utf-8')
            report = run_offline.execute([{'id': 'control', 'argv': [str(path)]}], output=tmp,
                                         scanner=lambda roots: {'completed': True, 'ok': True})
            row = report['executed'][0]
            self.assertEqual(row['exit_code'], 0)
            self.assertEqual(len(row['skip_reasons']), 1)
            self.assertIn('injected reason', row['skip_reasons'][0])
            self.assertTrue(report['scan']['completed'])

    def test_default_scanner_roots_and_production_shard_aggregate(self):
        from canary_scan import CAN, redact
        groups = allocate(self.entries, 2)
        planted_shard = next(i for i, group in enumerate(groups)
                             if not any(e['id'] == 'engine-offline' for e in group))
        fixed = {k: 'fixed' for k in ('python', 'os', 'image', 'dotnet', 'dependencies',
                                     'nuget', 'source', 'project', 'payload')}
        def child(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0)
        for kind in (None, 'checkout', 'logs', 'output-root'):
            with self.subTest(root=kind), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                evidence = base / 'evidence'
                evidence.mkdir()
                planted_path = None
                for i, group in enumerate(groups):
                    roots = {name: base / str(i) / name for name in ('checkout', 'logs', 'output-root')}
                    for root in roots.values():
                        root.mkdir(parents=True)
                    failed = kind is not None and i == planted_shard
                    if failed:
                        planted_path = roots[kind] / 'planted.txt'
                        planted_path.write_text(CAN['canary-strings'][0], encoding='utf-8')
                    with patch.object(run_offline, 'ROOT', roots['checkout']), patch.object(run_offline, 'identity', return_value=fixed), patch.dict(os.environ, GITHUB_SHA='fixture', GITHUB_RUN_ID='sharded-fixture', GITHUB_RUN_ATTEMPT='1'), contextlib.redirect_stdout(io.StringIO()):
                        report = run_offline.execute(group, shard=i, output=roots['logs'],
                                                     roots=[roots['output-root']], run=child)
                    self.assertTrue(report['scan']['completed'])
                    self.assertEqual(report['scan']['ok'], not failed)
                    self.assertEqual(report['ok'], not failed)
                    self.assertEqual(report['scan']['failures'],
                                     [{'path': str(planted_path), 'reason': 'canary'}] if failed else [])
                    (evidence / f'shard-{i}.json').write_text(redact(json.dumps(report)), encoding='utf-8')
                aggregate = subprocess.run([sys.executable, str(BASELINE.parent / 'ci_equivalence.py'),
                                            '--shards-only', str(evidence)],
                                           env=dict(os.environ, PBZ_CI_CONTROLS=''), capture_output=True, text=True)
                if kind is None:
                    self.assertEqual(aggregate.returncode, 0, aggregate.stderr)
                    self.assertIn('shard aggregate passed', aggregate.stdout)
                else:
                    self.assertNotEqual(aggregate.returncode, 0)
                    # The synthesized reference inherits the first discovered scan.
                    self.assertRegex(aggregate.stderr,
                                     r'ValueError: (incomplete or failed scan|inconsistent final verdict)')
                    self.assertNotIn('shard aggregate passed', aggregate.stdout)
                    failed_report = json.loads((evidence / f'shard-{planted_shard}.json').read_text())
                    self.assertFalse(failed_report['ok'])
                    self.assertEqual(failed_report['scan']['failures'],
                                     [{'path': str(planted_path), 'reason': 'canary'}])

    def test_injected_control_records_specific_failure_reason(self):
        record = dict(id='injected-control', argv=['tests/test_ci_registration.py', '--injected-failure'], purpose='injected',
                      exit_code=91, reason='PBZ_INJECTED_FAILURE')
        entries, expected = controls(self.entries, [record])
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value={}), contextlib.redirect_stdout(io.StringIO()), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'):
            report = run_offline.execute([entries[-1]], output=tmp, expected_failures=expected,
                                         scanner=lambda roots: {'completed': True, 'ok': True})
        self.assertFalse(report['ok'])
        self.assertEqual(report['executed'][0]['exit_code'], 91)
        self.assertEqual(report['executed'][0]['failure_reason'], 'PBZ_INJECTED_FAILURE')

    def test_output_setup_and_scanner_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocked = Path(tmp, 'file')
            blocked.write_text('not a directory')
            scanner = unittest.mock.Mock(return_value={'completed': True, 'ok': True})
            report = run_offline.execute([], output=blocked, scanner=scanner)
            scanner.assert_called_once()
            self.assertFalse(report['ok'])
            self.assertEqual(report['error'], 'FileExistsError')
            def child(argv, **kwargs):
                kwargs['stdout'].write(b'raw private log')
                return subprocess.CompletedProcess(argv, 0)
            with patch.object(run_offline, 'identity', return_value={}), patch.object(run_offline.subprocess, 'check_output', return_value='sha'), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, 'scanner'):
                    run_offline.execute([self.entries[0]], output=tmp, run=child,
                                        scanner=unittest.mock.Mock(side_effect=RuntimeError('scanner')))
            self.assertEqual(list(Path(tmp).glob('*.log')), [])

    def test_controls_are_workflow_environment_data(self):
        root = Path(__file__).resolve().parents[3]
        for name in ('tests.yml', 'offline-shadow.yml'):
            for step in _workflow_steps((root / '.github/workflows' / name).read_text()):
                if not _is_executor(step['run']):
                    continue
                self.assertNotIn('--controls', step['run'])
                self.assertNotIn('PBZ_CI_CONTROLS', step['run'])
                self.assertIn('PBZ_CI_CONTROLS', step['env'])

    def test_workflow_discovers_multiline_run_with_env(self):
        text = """jobs:
  offline:
    steps:
      - env:
          PBZ_CI_CONTROLS: fixture
        run: |
          python tests/run_offline.py
          python --version
"""
        self.assertTrue(any(step['job'] == 'offline'
                            and step['env'].get('PBZ_CI_CONTROLS') == 'fixture'
                            and 'python tests/run_offline.py' in step['run']
                            and 'python --version' in step['run']
                            for step in _workflow_steps(text)),
                        'Expected the multiline run and its environment')

    def test_workflow_discovers_env_after_run(self):
        text = """jobs:
  offline:
    steps:
      - run: python tests/run_offline.py
        env:
          PBZ_CI_CONTROLS: fixture
"""
        self.assertTrue(any(step['job'] == 'offline'
                            and step['env'].get('PBZ_CI_CONTROLS') == 'fixture'
                            and 'python tests/run_offline.py' in step['run']
                            for step in _workflow_steps(text)),
                        'Expected the run and its following environment')

    def test_workflow_discovers_job_level_env(self):
        text = """jobs:
  offline:
    env:
      PBZ_CI_CONTROLS: fixture
    steps:
      - run: python tests/run_offline.py
"""
        self.assertTrue(any(step['job'] == 'offline'
                            and step['env'].get('PBZ_CI_CONTROLS') == 'fixture'
                            and 'python tests/run_offline.py' in step['run']
                            for step in _workflow_steps(text)),
                        'Expected the job-level environment to be inherited by the step')

    def test_workflow_discovers_workflow_level_env(self):
        text = """env:
  PBZ_CI_CONTROLS: fixture
jobs:
  offline:
    steps:
      - run: python tests/run_offline.py
"""
        self.assertTrue(any(step['job'] == 'offline'
                            and step['env'].get('PBZ_CI_CONTROLS') == 'fixture'
                            and 'python tests/run_offline.py' in step['run']
                            for step in _workflow_steps(text)),
                        'Expected the workflow-level environment to be inherited by the step')

    def test_workflow_step_without_controls_declaration(self):
        text = """jobs:
  offline:
    steps:
      - run: python tests/run_offline.py
"""
        steps = [step for step in _workflow_steps(text) if step['job'] == 'offline']
        self.assertTrue(steps and all('PBZ_CI_CONTROLS' not in step['env'] for step in steps),
                        'Expected the executor step to be discovered with no controls declaration')

    def test_staged_checker_isolates_absolute_outer_index(self):
        root = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
            env['GIT_INDEX_FILE'] = str(repo / 'alternate-index')
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=repo, env=env)
            git('init', '-q')
            tests = repo / 'skills/powerbi-zerodata/tests'
            tests.mkdir(parents=True)
            (repo / 'outer.txt').write_text('outer')
            (tests / 'run_offline.py').write_text('pass')
            (tests / 'test_plan_pure.py').write_text('pass')
            (tests / 'test_ci_registration.py').write_text("""import subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as tmp:
    def git(*args):
        subprocess.run(['git', *args], cwd=tmp, check=True, capture_output=True)
    git('init', '-q')
    git('config', 'user.name', 'Fixture')
    git('config', 'user.email', 'fixture@example.test')
    Path(tmp, 'suite.py').write_text('pass')
    git('add', '.')
    git('commit', '-qm', 'fixture')
""")
            git('add', 'outer.txt', 'skills')
            before = (repo / 'alternate-index').read_bytes()
            staged = git('ls-files', '--stage')
            result = subprocess.run([sys.executable, str(root / 'scripts/check_staged.py')], cwd=repo,
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((repo / 'alternate-index').read_bytes(), before)
            self.assertEqual(git('ls-files', '--stage'), staged)


class EquivalenceTests(unittest.TestCase):
    def setUp(self):
        import ci_manifest
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        def git(*args):
            return subprocess.check_output(['git', *args], cwd=root)
        git('init', '-q')
        git('config', 'user.name', 'Fixture')
        git('config', 'user.email', 'fixture@example.test')
        (root / 'tests').mkdir()
        (root / 'tests/test_guard.py').write_text('raise SystemExit(91)\n')
        git('add', '.')
        git('commit', '-qm', 'historical fixture')
        self.revision = git('rev-parse', 'HEAD').decode().strip()
        self.historical_digest = hashlib.sha256(git('show', f'{self.revision}:tests/test_guard.py')).hexdigest()
        patcher = patch.object(ci_manifest, 'ROOT', root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def reports(self):
        entries = json.loads(MANIFEST.read_text())
        rows = [dict(e, exit_code=0, skip_reasons=[], error=None) for e in entries]
        base = {'sha': 'same', 'identity': {k: 'fixed' for k in
                ('python', 'os', 'image', 'dotnet', 'dependencies', 'nuget', 'source', 'project', 'payload')},
                'ok': True, 'scan': {'completed': True, 'ok': True}}
        return dict(base, shard='serial', executed=copy.deepcopy(rows)), [
            dict(copy.deepcopy(base), shard=i, executed=copy.deepcopy([next(r for r in rows if r['id'] == e['id']) for e in group])) for i, group in enumerate(allocate(entries, 2))]

    def test_positive_control(self):
        ref, shards = self.reports()
        self.assertTrue(compare(ref, shards))

    def test_serial_aggregate_checks_actual_inventory(self):
        ref, _ = self.reports()
        self.assertTrue(serial_inventory(ref))
        ref['executed'].pop()
        with self.assertRaisesRegex(ValueError, 'membership'):
            serial_inventory(ref)

    def test_reject_missing_duplicate_cancelled_shards(self):
        for variant in ('missing', 'duplicate', 'cancelled'):
            ref, shards = self.reports()
            if variant == 'missing':
                shards.pop()
            elif variant == 'duplicate':
                shards[1]['shard'] = 0
            else:
                shards[1]['scan'] = {}
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, {'missing': 'missing, duplicate', 'duplicate': 'missing, duplicate', 'cancelled': 'scan', 'omission': 'allocation', 'extra': 'allocation', 'argv': 'wrong executed argv', 'identity': 'identity', 'skip': 'different skip_reasons', 'scan': 'scan', 'verdict': 'verdict', 'sha': 'different SHAs'}[variant]):
                compare(ref, shards)

    def test_reject_wrong_executed_inventory_and_argv(self):
        for variant in ('omission', 'duplicate', 'extra', 'argv'):
            ref, shards = self.reports()
            rows = shards[0]['executed']
            if variant == 'omission':
                rows.pop()
            elif variant == 'duplicate':
                rows.append(rows[0])
            elif variant == 'extra':
                rows.append(dict(rows[0], id='unknown'))
            else:
                rows[0]['argv'] = ['tests/test_engine.py']
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, {'missing': 'missing, duplicate', 'duplicate': 'allocation', 'cancelled': 'scan', 'omission': 'allocation', 'extra': 'allocation', 'argv': 'wrong executed argv', 'identity': 'identity', 'skip': 'different skip_reasons', 'scan': 'scan', 'verdict': 'verdict', 'sha': 'different SHAs'}[variant]):
                compare(ref, shards)

    def test_identity_skips_scans_verdict_sha(self):
        for variant in ('identity', 'skip', 'scan', 'verdict', 'sha'):
            ref, shards = self.reports()
            if variant == 'identity':
                shards[0]['identity']['dotnet'] = 'different'
            elif variant == 'skip':
                shards[0]['executed'][0]['skip_reasons'] = ['new skip']
            elif variant == 'scan':
                shards[0]['scan']['completed'] = False
            elif variant == 'sha':
                shards[0]['sha'] = 'different'
            else:
                shards[0]['ok'] = False
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, {'missing': 'missing, duplicate', 'duplicate': 'missing, duplicate', 'cancelled': 'scan', 'omission': 'allocation', 'extra': 'allocation', 'argv': 'wrong executed argv', 'identity': 'identity', 'skip': 'different skip_reasons', 'scan': 'scan', 'verdict': 'verdict', 'sha': 'different SHAs'}[variant]):
                compare(ref, shards)

    def test_red_agreement_requires_expected_suite_and_reason(self):
        ref, shards = self.reports()
        row = shards[0]['executed'][0]
        row.update(exit_code=9, failure_reason='injected-control')
        next(e for e in ref['executed'] if e['id'] == row['id']).update(exit_code=9, failure_reason='injected-control')
        ref['ok'] = shards[0]['ok'] = False
        with self.assertRaisesRegex(ValueError, 'unexpected suite failure'):
            compare(ref, shards)
        self.assertTrue(compare(ref, shards, expected_failures={row['id']: (9, 'injected-control')}))
        with self.assertRaisesRegex(ValueError, 'expected failure reason'):
            compare(ref, shards, expected_failures={row['id']: (9, 'wrong-reason')})

    def evidence(self):
        result = {'cancelled_attempts': [], 'pairs': [dict(pair_id=i, sha='same', equivalent=True, cold_cache=i == 0,
                              serial_run=f'serial-{i}', sharded_run=f'sharded-{i}', serial_attempt='1', sharded_attempt='1',
                              serial_seconds=400, sharded_seconds=250,
                              serial_billed_minutes=7, sharded_billed_minutes=9) for i in range(10)],
                **{k: {'verified': True, 'run_id': 'control', 'reason': 'expected specific failure'} for k in
                   ('historical_failure', 'injected_failure', 'canary_without_engine')}}
        for p in result['pairs']:
            p['reference'], p['shards'] = self.reports()
            p['reference']['run'] = {'id': p['serial_run'], 'attempt': '1'}
            for r in p['shards']: r['run'] = {'id': p['sharded_run'], 'attempt': '1'}
            for r in [p['reference'], *p['shards']]: r['cold_cache'] = p['cold_cache']
            for mode in ('serial', 'sharded'):
                p[mode + '_metrics'] = dict(run_id=p[mode + '_run'], attempt='1', sha=p['sha'], conclusion='success',
                                           elapsed_seconds=p[mode + '_seconds'], billed_minutes=p[mode + '_billed_minutes'])
        for key, purpose in (('historical_failure', 'historical'), ('injected_failure', 'injected')):
            ref, shards = self.reports()
            control = dict(id='guard' if purpose == 'historical' else 'injected-control',
                           argv=['tests/test_guard.py'] if purpose == 'historical' else ['tests/test_ci_registration.py', '--injected-failure'],
                           exit_code=91, reason='specific failure reason', purpose=purpose)
            if purpose == 'historical':
                control.update(revision=self.revision, script='tests/test_guard.py', sha256=self.historical_digest)
            if purpose == 'injected':
                row = dict(id=control['id'], argv=control['argv'], exit_code=91, error=None,
                           skip_reasons=[], failure_reason=control['reason'])
                ref['executed'].append(row)
                inventory, _ = controls(json.loads(MANIFEST.read_text()), [control], check_scripts=False)
                rows = {e['id']: e for e in ref['executed']}
                for shard, group in zip(shards, allocate(inventory, 2)):
                    shard['executed'] = copy.deepcopy([rows[e['id']] for e in group])
            else:
                for r in [ref, *shards]:
                    for row in r['executed']:
                        if row['id'] == control['id']:
                            row.update(exit_code=91, failure_reason=control['reason'],
                                       source=dict(revision=control['revision'], path=control['script'], sha256=control['sha256']))
            for r in [ref, *shards]:
                r['ok'] = all(e['exit_code'] == 0 for e in r['executed'])
            result[key] = dict(run_id='control-' + purpose, controls=[control], reference=ref, shards=shards,
                               historical_revision=self.revision)
        ref, shards = self.reports()
        planted = next(r for r in shards if not any(e['id'] == 'engine-offline' for e in r['executed']))
        planted['ok'] = False
        planted['scan'] = dict(completed=True, ok=False, failures=[{'reason': 'canary'}])
        result['canary_without_engine'] = dict(run_id='canary-control', aggregate_verdict='failure', reference=ref, shards=shards)
        for key in ('historical_failure', 'injected_failure', 'canary_without_engine'):
            control = result[key]
            control.update(reference_run_id=control['run_id'] + '-reference', reference_attempt='1', attempt='1')
            control['reference']['run'] = dict(id=control['reference_run_id'], attempt='1')
            for shard in control['shards']:
                shard['run'] = dict(id=control['run_id'], attempt='1')
        return result

    def test_rollout_positive_and_all_thresholds(self):
        self.assertTrue(rollout(self.evidence()))
        for variant in ('pairs', 'cold', 'median', 'maximum', 'cost', 'cancelled', 'control'):
            evidence = self.evidence()
            if variant == 'pairs':
                evidence['pairs'].pop()
            elif variant == 'cold':
                for p in evidence['pairs']: p['cold_cache'] = False
            elif variant == 'median':
                for p in evidence['pairs']: p['sharded_seconds'] = 300
            elif variant == 'maximum':
                evidence['pairs'][0]['sharded_seconds'] = 401
            elif variant == 'cost':
                for p in evidence['pairs']: p['sharded_billed_minutes'] = 11
            elif variant == 'cancelled':
                evidence['pairs'][0]['cancelled'] = True
            else:
                evidence.pop('historical_failure')
            for pair in evidence['pairs']:
                for mode in ('serial', 'sharded'):
                    pair[mode + '_metrics']['elapsed_seconds'] = pair[mode + '_seconds']
                    pair[mode + '_metrics']['billed_minutes'] = pair[mode + '_billed_minutes']
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, {'pairs': 'ten distinct', 'cold': 'cold-cache', 'median': 'median improvement', 'maximum': 'maximum elapsed', 'cost': 'runner-minute', 'cancelled': 'cancelled or unproven', 'control': 'missing expected-failure'}[variant]):
                rollout(evidence)

    def test_run_binding_allocation_and_agreeing_new_skip(self):
        for variant, reason in [('same-run', 'run binding'), ('split-run', 'run binding'),
                                ('partial-binding', 'run binding'), ('allocation', 'allocation'), ('agreeing-skip', 'unexpected skip')]:
            ref, shards = self.reports()
            ref['run'] = {'id': 'serial', 'attempt': '1'}
            for shard in shards: shard['run'] = {'id': 'shards', 'attempt': '1'}
            if variant == 'same-run':
                ref['run']['id'] = 'shards'
            elif variant == 'split-run':
                shards[0]['run']['id'] = 'different'
            elif variant == 'partial-binding':
                shards[0].pop('run')
            elif variant == 'allocation':
                shards[0]['executed'][0], shards[1]['executed'][0] = shards[1]['executed'][0], shards[0]['executed'][0]
            else:
                row = shards[0]['executed'][0]
                row['skip_reasons'] = ['new reason']
                next(e for e in ref['executed'] if e['id'] == row['id'])['skip_reasons'] = ['new reason']
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, reason):
                compare(ref, shards)

    def test_rollout_bindings_and_canary_evidence(self):
        for variant, reason in [('pair-binding', 'run binding'), ('cancelled-id', 'run binding'),
                                ('incomplete-canary', 'incomplete canary scan'),
                                ('peer-read-error', 'canary must fail'), ('planted-read-error', 'failed scan')]:
            evidence = self.evidence()
            if variant == 'pair-binding':
                evidence['pairs'][0]['reference']['run']['id'] = 'wrong'
            elif variant == 'cancelled-id':
                evidence['cancelled_attempts'] = [{'run_id': 'serial-0'}]
            else:
                shards = evidence['canary_without_engine']['shards']
                planted = next(r for r in shards if not r['scan']['ok'])
                if variant == 'incomplete-canary':
                    planted['scan']['completed'] = False
                elif variant == 'peer-read-error':
                    peer = next(r for r in shards if r['scan']['ok'])
                    peer['scan'] = dict(completed=True, ok=False, failures=[{'reason': 'read error'}])
                    peer['ok'] = False
                else:
                    planted['scan']['failures'].append({'reason': 'read error'})
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, reason):
                rollout(evidence)


    def test_unrecorded_manifest_addition_is_rejected(self):
        import ci_equivalence
        ref, shards = self.reports()
        entries = json.loads(MANIFEST.read_text()) + [dict(id='unrecorded', argv=['tests/test_unrecorded.py'])]
        row = dict(entries[-1], exit_code=0, skip_reasons=[], error=None)
        ref['executed'].append(row)
        rows = {r['id']: r for r in ref['executed']}
        for shard, group in zip(shards, allocate(entries, 2)):
            shard['executed'] = [rows[e['id']] for e in group]
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp, 'manifest.json')
            manifest.write_text(json.dumps(entries))
            with patch.object(ci_equivalence, 'MANIFEST', manifest), self.assertRaisesRegex(ValueError, 'membership'):
                compare(ref, shards)

    def test_windows_mcp_skip_inventory_matches_source(self):
        source = ast.parse((BASELINE.parent / 'test_mcp.py').read_text(encoding='utf-8'))
        expected = []
        for cls in (node for node in ast.walk(source) if isinstance(node, ast.ClassDef)):
            for method in cls.body:
                if not isinstance(method, ast.FunctionDef) or not method.name.startswith('test_'):
                    continue
                for decorator in method.decorator_list:
                    if (isinstance(decorator, ast.Call) and
                            ast.unparse(decorator.func) == 'unittest.skipIf' and
                            len(decorator.args) == 2 and
                            ast.unparse(decorator.args[0]) == "os.name == 'nt'"):
                        expected.append('PBZ_SKIP ' + json.dumps({
                            'test': f'__main__.{cls.name}.{method.name}',
                            'reason': ast.literal_eval(decorator.args[1])}))
        declared = json.loads((BASELINE.parent / 'offline_skips.json').read_text())['windows']['mcp']
        self.assertEqual(sorted(declared), sorted(expected))

    def test_run_identity_canonicalization(self):
        from ci_equivalence import run_id
        for value in (123, '123', '0123', '123 ', ' 00123 '):
            with self.subTest(value=value):
                self.assertEqual(run_id(value), '123')
        self.assertEqual(run_id(' canary-control '), 'canary-control')
        for value in ('', '   ', None, True):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'invalid run identity'):
                run_id(value)

    def test_platform_scoped_mcp_skips(self):
        allowed = json.loads((BASELINE.parent / 'offline_skips.json').read_text())['windows']['mcp']
        self.assertEqual(len(allowed), 7)
        for platform, extra, passes in [('Windows-2025', False, True), ('Windows-2025', True, False), ('Linux', False, False)]:
            ref, shards = self.reports()
            for report in [ref, *shards]:
                report['identity']['os'] = platform
                for row in report['executed']:
                    if row['id'] == 'mcp':
                        row['skip_reasons'] = allowed + (['undeclared'] if extra else [])
            if passes:
                self.assertTrue(compare(ref, shards))
            else:
                with self.assertRaisesRegex(ValueError, 'unexpected skip'):
                    compare(ref, shards)

    def test_rollout_requires_recorded_historical_revision(self):
        for revision in (None, '0' * 40):
            evidence = self.evidence()
            record = evidence['historical_failure']['controls'][0]
            if revision is None:
                for key in ('revision', 'script', 'sha256'):
                    record.pop(key)
            else:
                record['revision'] = revision
            with self.assertRaisesRegex(ValueError, 'revision record'):
                rollout(evidence)

    def test_canonical_run_attempt_and_control_bindings(self):
        for variant in ('mixed-duplicate', 'leading-zero-duplicate', 'whitespace-duplicate', 'shard-attempt', 'metric-attempt', 'missing-attempt',
                        'control-unbound', 'control-mismatch', 'control-attempt', 'control-cancelled', 'control-reused', 'canary-unbound'):
            evidence = self.evidence()
            pair = evidence['pairs'][0]
            if variant in ('mixed-duplicate', 'leading-zero-duplicate', 'whitespace-duplicate'):
                second_id = {'mixed-duplicate': '123', 'leading-zero-duplicate': '0123',
                             'whitespace-duplicate': '123 '}[variant]
                for duplicate, identity in zip(evidence['pairs'][:2], (123, second_id)):
                    duplicate['serial_run'] = identity
                    duplicate['reference']['run']['id'] = identity
                    duplicate['serial_metrics']['run_id'] = identity
            elif variant == 'shard-attempt':
                pair['shards'][0]['run']['attempt'] = '2'
            elif variant == 'metric-attempt':
                pair['serial_metrics']['attempt'] = '2'
            elif variant == 'missing-attempt':
                pair.pop('serial_attempt')
            elif variant == 'control-unbound':
                evidence['historical_failure']['reference'].pop('run')
            elif variant == 'control-mismatch':
                evidence['injected_failure']['run_id'] = 'wrong'
            elif variant == 'control-cancelled':
                evidence['cancelled_attempts'] = [evidence['injected_failure']['run_id']]
            elif variant == 'control-reused':
                evidence['injected_failure']['run_id'] = evidence['historical_failure']['run_id']
            elif variant == 'control-attempt':
                evidence['injected_failure']['shards'][0]['run']['attempt'] = '2'
            else:
                evidence['canary_without_engine']['run_id'] = 'wrong'
            reason = 'hosted runs reused across pairs' if variant.endswith('duplicate') else 'run binding|runs reused|metric identity'
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, reason):
                rollout(evidence)

    def test_hosted_metrics_include_setup_and_final_aggregate(self):
        run = dict(id='run', run_attempt=2, head_sha='same', status='completed', conclusion='success', created_at='2026-11-19T00:00:00Z')
        jobs = [dict(status='completed', conclusion='success', started_at='2026-11-19T00:00:10Z', completed_at='2026-11-19T00:01:11Z'),
                dict(status='completed', conclusion='success', started_at='2026-11-19T00:01:20Z', completed_at='2026-11-19T00:01:30Z')]
        result = metrics(run, jobs, 3)
        self.assertEqual(result['attempt'], 2)
        self.assertEqual(result['elapsed_seconds'], 90)
        self.assertEqual(result['rounded_job_minutes_estimate'], 3)
        self.assertEqual(result['billed_minutes'], 3)
        with self.assertRaisesRegex(ValueError, 'cancelled'):
            metrics(dict(run, conclusion='cancelled'), jobs, 3)

    def test_timing_preserves_real_calls_and_exceptions(self):
        totals = {}
        def real(verb):
            if verb == 'fail': raise RuntimeError('real error')
            return verb
        fn = measured(real, 'tom', totals)
        self.assertEqual(fn('ok'), 'ok')
        with self.assertRaises(RuntimeError):
            fn('fail')
        self.assertEqual(totals['tom']['calls'], 2)
        self.assertGreaterEqual(totals['tom']['seconds'], 0)

    def test_instrument_counts_real_verbs_and_emits_both_counters(self):
        desktop = types.SimpleNamespace(processes=lambda: 'discovered')
        validate_module = types.SimpleNamespace(engine_call=lambda verb: verb)
        pbz = types.ModuleType('pbz')
        pbz.desktop, pbz.validate = desktop, validate_module
        with patch.dict(sys.modules, pbz=pbz), patch('ci_timing.atexit.register') as register:
            totals = instrument()
            self.assertEqual(validate_module.engine_call('tmdl-validate'), 'tmdl-validate')
            self.assertEqual(totals['tom']['calls'], 1)
            self.assertEqual(totals['discovery']['calls'], 0)
            self.assertEqual(desktop.processes(), 'discovered')
            self.assertEqual(validate_module.engine_call('other'), 'other')
            self.assertEqual(totals['tom']['calls'], 1)
            self.assertEqual(totals['discovery']['calls'], 1)
            output = io.StringIO()
            with contextlib.redirect_stdout(output): register.call_args.args[0]()
            line = output.getvalue().strip()
            self.assertTrue(line.startswith('PBZ_TIMING '))
            emitted = json.loads(line.removeprefix('PBZ_TIMING '))
            self.assertEqual(emitted['tom']['calls'], 1)
            self.assertEqual(emitted['discovery']['calls'], 1)

    def test_r02_1_compare_binding_completeness_and_shape(self):
        # R02-1 (i)-(iv), (vii), (ix), (x), (xi), all (W). Base: True for (i)-(iv) and (x); TypeError for (vii)
        # and (ix) and KeyError for (xi), at line 102. (vi) (P) is the pre-existing test_positive_control.
        # Each row gives the 'run' of the reference, shard 0 and shard 1; None leaves that report unbound.
        serial = {'id': 'serial-fixture', 'attempt': '1'}
        sharded = {'id': 'sharded-fixture', 'attempt': '1'}
        for case, runs, named in [
                ('(i) reference attempt 0', [dict(serial, attempt='0'), sharded, sharded], None),
                ('(ii) unbound reference, shards on two runs', [None, sharded, dict(sharded, id='sharded-second')], None),
                ('(iii) unbound reference, one shard unbound', [None, sharded, None], None),
                ('(iv) bound reference, unbound shards', [serial, None, None], None),
                ('(vii) string shard run beside a mapping', [serial, sharded, 'sharded-fixture'], r'shard 1(?!\d)'),
                ('(ix) every run a string', ['sharded-fixture'] * 3, None),
                ('(x) unbound reference, string shard runs', [None, 'sharded-fixture', 'sharded-fixture'], r'shard [01](?!\d)'),
                ('(xi) shard mappings without id', [serial, {'attempt': '1'}, {'attempt': '1'}], None)]:
            ref, shards = self.reports()
            for report, run in zip([ref, *shards], runs):
                if run is not None:
                    report['run'] = copy.deepcopy(run)
            with self.subTest(case=case):
                with self.assertRaisesRegex(ValueError, 'run binding') as caught:
                    compare(ref, shards)
                if named:
                    self.assertRegex(str(caught.exception), named)

    def test_r02_1_bind_reports_rejects_non_mapping_binding(self):
        # R02-1 (viii) (W): a string or None 'run' on an otherwise matching report. Base: AttributeError at line 68.
        from ci_equivalence import bind_reports
        for target, intended in (('reference', 'serial-fixture'), ('shard 1', 'sharded-fixture')):
            for value in (intended, None):
                ref, shards = self.reports()
                ref['run'] = {'id': 'serial-fixture', 'attempt': '1'}
                for shard in shards: shard['run'] = {'id': 'sharded-fixture', 'attempt': '1'}
                (ref if target == 'reference' else shards[1])['run'] = value
                with self.subTest(target=target, run=value), self.assertRaisesRegex(ValueError, 'run binding'):
                    bind_reports(ref, shards, 'serial-fixture', 'sharded-fixture', '1', '1')

    def test_r02_1_shards_only_rejects_inconsistent_bindings(self):
        # R02-1 (v) (W), main-level over two shard reports with valid, available payloads. Base: line 278 strips
        # only the synthetic reference's binding, compare() never enters its binding branch, and every variant
        # prints 'shard aggregate passed'.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('second-run', 'partial-binding', 'mixed-attempts', 'invalid-shared-attempt',
                        'string-runs', 'string-beside-mapping', 'id-less-mappings'):
            _, shards = self.reports()
            for shard in shards: shard['run'] = {'id': 'sharded-fixture', 'attempt': '1'}
            if variant == 'second-run':
                shards[1]['run']['id'] = 'sharded-second'
            elif variant == 'partial-binding':
                shards[1].pop('run')
            elif variant == 'mixed-attempts':
                shards[1]['run']['attempt'] = '2'
            elif variant == 'invalid-shared-attempt':
                for shard in shards: shard['run']['attempt'] = '0'
            elif variant == 'string-runs':
                for shard in shards: shard['run'] = 'sharded-fixture'
            elif variant == 'string-beside-mapping':
                shards[0]['run'] = 'sharded-fixture'
            else:
                for shard in shards: shard['run'] = {'attempt': '1'}
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                for i, shard in enumerate(shards):
                    Path(tmp, f'shard-{i}.json').write_text(json.dumps(shard), encoding='utf-8')
                output = io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--shards-only', tmp]), contextlib.redirect_stdout(output), self.assertRaisesRegex(ValueError, 'run binding'):
                    ci_equivalence.main()
                self.assertNotIn('shard aggregate passed', output.getvalue())

    def test_r02_2_payload_must_be_available_and_match(self):
        # R02-2 (W): base checks the payload only for falsiness (lines 122-123) and returns True.
        for payload in ('unavailable', hashlib.sha256(b'another engine build').hexdigest()):
            ref, shards = self.reports()
            shards[0]['identity']['payload'] = payload
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, 'engine/environment identity: payload'):
                compare(ref, shards)

    def test_r02_2_falsy_payload_keeps_missing_identity_message(self):
        # R02-2 (P) control: passes on the base and after the change.
        for payload in (None, ''):
            ref, shards = self.reports()
            shards[0]['identity']['payload'] = payload
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, 'missing engine payload identity'):
                compare(ref, shards)

    def test_r02_3_invalid_measurements_name_pair_and_field(self):
        # R02-3 item 3 diagnostic; each case carries its matrix label. (W) base: rollout() returns True, or KeyError
        # for the missing key. (X) base: a threshold message for the sharded infinities, 'metric values differ from
        # collected evidence' for NaN and the single-location values, the bare 'invalid hosted measurements' for
        # False, zero and negative. Pair IDs become 'pair-<n>' so the pair check cannot match a stray digit.
        import re
        channels = [('serial_seconds', 'serial_metrics.elapsed_seconds'),
                    ('serial_billed_minutes', 'serial_metrics.billed_minutes'),
                    ('sharded_seconds', 'sharded_metrics.elapsed_seconds'),
                    ('sharded_billed_minutes', 'sharded_metrics.billed_minutes')]
        one, every, inf, nan = [3], range(10), float('inf'), float('nan')
        cases = [('W', 'synchronized infinity', one, channel, inf) for channel in channels[:2]]
        cases += [('W', 'synchronized True', one, channel, True) for channel in channels]
        cases += [('W', 'all-pairs infinite elapsed', every, channels[0] + channels[2], inf)]
        cases += [('X', 'synchronized infinity', one, channel, inf) for channel in channels[2:]]
        cases += [('X', 'all-pairs infinity', every, channel, inf) for channel in channels[2:]]
        cases += [('X', f'synchronized {value!r}', one, channel, value) for value in (nan, False, 0, -1) for channel in channels]
        cases += [('X', f'single-location {value!r}', one, (location,), value)
                  for value in (True, nan, inf) for channel in channels for location in channel]
        cases += [('W', 'missing key', one, ('sharded_billed_minutes',), None)]  # None removes the key
        for label, case, indices, locations, value in cases:
            evidence = self.evidence()
            for p in evidence['pairs']: p['pair_id'] = f'pair-{p["pair_id"]}'
            for i in indices:
                for location in locations:
                    block, _, key = location.rpartition('.')
                    target = evidence['pairs'][i][block] if block else evidence['pairs'][i]
                    if value is None:
                        target.pop(key)
                    else:
                        target[key] = value
            with self.subTest(label=label, case=case, locations=locations):
                with self.assertRaisesRegex(ValueError, 'invalid hosted measurements') as caught:
                    rollout(evidence)
                message = str(caught.exception)
                starts = [match.start() for match in re.finditer('invalid hosted measurements', message)]
                spans = [message[start:end] for start, end in zip(starts, starts[1:] + [len(message)])]
                field_pattern = '|'.join(rf'(?<![\w.]){re.escape(location)}(?!\w|\.\w)' for location in locations)
                for i in indices:
                    pair_pattern = rf'(?<![\w-])pair-{i}(?![\w-])'
                    self.assertTrue(
                        any(re.search(pair_pattern, span) and re.search(field_pattern, span) for span in spans),
                        f'pair-{i} has no diagnostic span naming any of {locations}: {message}',
                    )
                self.assertNotIn('metric values differ from collected evidence', message)

    def test_r02_3_cli_rollout_non_finite_literals(self):
        # R02-3 (W) CLI: the literal token at pair-3's serial_seconds and serial_metrics.elapsed_seconds. Base: the
        # default parser reads both tokens as infinity, rollout() returns True and the run passes.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for token, reason in (('Infinity', 'non-standard constant'), ('1e999', 'invalid hosted measurements')):
            evidence = self.evidence()
            for p in evidence['pairs']: p['pair_id'] = f'pair-{p["pair_id"]}'
            pair = evidence['pairs'][3]
            pair['serial_seconds'] = pair['serial_metrics']['elapsed_seconds'] = 'MEASUREMENT'
            with self.subTest(token=token), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, 'rollout.json')
                path.write_text(json.dumps(evidence).replace('"MEASUREMENT"', token), encoding='utf-8')
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--rollout', str(path)]), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, reason) as caught:
                    ci_equivalence.main()
                message = str(caught.exception)
                if token == 'Infinity':
                    self.assertIn('Infinity', message)
                else:
                    self.assertRegex(message, r'(?<![\w-])pair-3(?![\w-])')
                    self.assertRegex(message, r'(?<![\w.])serial_seconds(?!\w|\.\w)|(?<![\w.])serial_metrics\.elapsed_seconds(?!\w|\.\w)')

    def test_r02_3_thresholds_compare_exact_values(self):
        # R02-3 on all ten pairs, metrics synchronized, other values at the control's. (W) base: True for both
        # overflow cases and the subnormal case, 'median improvement below 30 percent' for 90/63 (0.7 * 90.0 is
        # 62.99999999999999). (X) base: OverflowError from the median over 400-digit integers.
        huge = 10 ** 399  # 400 digits
        for label, case, values, reason in [
                ('W', 'elapsed medians overflow', {'serial_seconds': 1e308, 'sharded_seconds': 1e308}, 'median improvement below 30 percent'),
                ('W', 'billed sums overflow', {'serial_billed_minutes': 2e307, 'sharded_billed_minutes': 4e307}, 'billed runner-minute ceiling exceeded'),
                ('X', '400-digit integers', {'serial_seconds': huge, 'sharded_seconds': huge}, 'median improvement below 30 percent'),
                ('W', 'exactly 30 percent', {'serial_seconds': 90, 'sharded_seconds': 63}, None),
                ('W', 'subnormal', {'serial_seconds': 5e-324, 'sharded_seconds': 5e-324}, 'median improvement below 30 percent')]:
            evidence = self.evidence()
            for pair in evidence['pairs']:
                pair.update(values)
                for mode in ('serial', 'sharded'):
                    pair[mode + '_metrics']['elapsed_seconds'] = pair[mode + '_seconds']
                    pair[mode + '_metrics']['billed_minutes'] = pair[mode + '_billed_minutes']
            with self.subTest(label=label, case=case):
                if reason is None:
                    self.assertTrue(rollout(evidence))
                else:
                    with self.assertRaisesRegex(ValueError, reason) as caught:
                        rollout(evidence)
                    if case == 'billed sums overflow':
                        self.assertNotIn('inf', str(caught.exception).lower())

    def test_r02_4_single_run_modes_name_their_validation(self):
        # R02-4 (W): neither mode compares independently executed runs. Base: both fall through to
        # print('equivalence gate passed') at line 302.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for flag, message in (('--serial-only', 'serial validation passed (single-run, synthetic shard construction)'),
                              ('--inventory-only', 'inventory validation passed')):
            ref, _ = self.reports()
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as tmp:
                Path(tmp, 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
                output = io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', flag, tmp]), contextlib.redirect_stdout(output):
                    ci_equivalence.main()
                self.assertIn(message, output.getvalue())
                self.assertNotIn('equivalence gate passed', output.getvalue())

    def test_r02_4_comparison_mode_success_strings_unchanged(self):
        # R02-4 (P) control: the ordinary comparison and --shards-only keep their strings, on the base and after.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for flags, message in (([], 'equivalence gate passed'), (['--shards-only'], 'shard aggregate passed')):
            ref, shards = self.reports()
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                for i, report in enumerate(shards if flags else [ref, *shards]):
                    Path(tmp, f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
                output = io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', *flags, tmp]), contextlib.redirect_stdout(output):
                    ci_equivalence.main()
                self.assertIn(message, output.getvalue())

    def test_r02_5_compare_reads_inventory_files_as_utf8(self):
        # R02-5 (W). Reads are recorded through Path.read_text and builtins open alike, and each file must be read
        # at least once (item 10's accounting rule), so the check cannot pass vacuously. Base: inventory() passes
        # UTF-8, but the PBZ_INVENTORY print re-reads both files with no encoding (lines 160-161).
        import builtins
        targets = {BASELINE.resolve(): 'baseline', (BASELINE.parent / 'offline_additions.json').resolve(): 'additions'}
        reads = []
        real_read_text, real_open = Path.read_text, builtins.open
        def read_text(path, *args, **kwargs):
            reads.append((path, kwargs.get('encoding', args[0] if args else None)))
            return real_read_text(path, *args, **kwargs)
        def recording_open(file, *args, **kwargs):
            if isinstance(file, (str, os.PathLike)):
                reads.append((Path(file), kwargs.get('encoding', args[2] if len(args) > 2 else None)))
            return real_open(file, *args, **kwargs)
        ref, shards = self.reports()
        with patch.object(Path, 'read_text', read_text), patch('builtins.open', recording_open), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(compare(ref, shards))
        recorded = [(targets[path.resolve()], encoding) for path, encoding in reads if path.resolve() in targets]
        self.assertEqual({name for name, _ in recorded}, {'baseline', 'additions'})
        self.assertEqual([(name, encoding) for name, encoding in recorded
                          if str(encoding).lower().replace('_', '-') not in ('utf-8', 'utf8')], [])

    def test_r02_6_directory_and_mode_flags_are_usage_errors(self):
        # R02-6 (W). Base: no directory raises TypeError from Path(None) (line 272); --serial-only with
        # --shards-only takes the --shards-only branch (line 273) and prints 'shard aggregate passed'; a directory
        # beside --rollout is ignored and the rollout passes.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'shards')
            directory.mkdir()
            for i, shard in enumerate(self.reports()[1]):
                (directory / f'shard-{i}.json').write_text(json.dumps(shard), encoding='utf-8')
            evidence = Path(tmp, 'rollout.json')
            evidence.write_text(json.dumps(self.evidence()), encoding='utf-8')
            for case, args in [('no directory', []), ('no directory, --shards-only', ['--shards-only']),
                               ('no directory, --serial-only', ['--serial-only']),
                               ('no directory, --inventory-only', ['--inventory-only']),
                               ('--serial-only with --shards-only', ['--serial-only', '--shards-only', str(directory)]),
                               ('directory beside --rollout', ['--rollout', str(evidence), str(directory)])]:
                output = io.StringIO()
                with self.subTest(case=case), patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', *args]), contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        ci_equivalence.main()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertNotIn('passed', output.getvalue())

    def test_r02_6_missing_or_non_directory_positional_names_the_path(self):
        # R02-6 (W). Base: no report is found, then 'missing shard reports' under --shards-only and 'exactly one
        # serial reference required' in the other directory modes, naming nothing. The distinctive final path
        # component is asserted, which survives any resolution of the temporary directory's prefix.
        import ci_equivalence
        import re
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp, 'absent-evidence-directory')
            regular = Path(tmp, 'evidence-file.txt')
            regular.write_text('not a directory', encoding='utf-8')
            for path in (missing, regular):
                for flags in ([], ['--shards-only'], ['--serial-only'], ['--inventory-only']):
                    with self.subTest(path=path.name, flags=flags), patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', *flags, str(path)]), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, re.escape(path.name)):
                        ci_equivalence.main()

    def test_r02_6_serial_only_rejects_duplicate_and_missing_executed_ids(self):
        # R02-6 (W). Base: the row lookup at line 293 collapses the duplicate, so only compare()'s generic
        # 'executed membership/multiplicity' surfaces; a missing allocated suite raises KeyError at lines 294-295.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        suite = 'formatstring_roundtrip'
        for variant in ('duplicate', 'missing'):
            ref, _ = self.reports()
            row = next(r for r in ref['executed'] if r['id'] == suite)
            if variant == 'duplicate':
                ref['executed'].append(copy.deepcopy(row))
            else:
                ref['executed'].remove(row)
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                Path(tmp, 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--serial-only', tmp]), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError) as caught:
                    ci_equivalence.main()
                if variant == 'duplicate':
                    self.assertRegex(str(caught.exception), '(?i)duplicat')
                    self.assertIn(suite, str(caught.exception))

    def test_r02_7_compare_failures_name_observed_values(self):
        # R02-7 (W). Base: the bare 'different SHAs', 'executed membership/multiplicity' and
        # 'engine/environment identity: dotnet', naming no value and no suite ID.
        import re
        for case in ('sha', 'membership', 'identity'):
            ref, shards = self.reports()
            if case == 'sha':
                shards[1]['sha'] = 'observed-shard-sha'
                texts = ('different SHAs', 'observed-shard-sha')
            elif case == 'membership':
                # The reference lacks one suite and carries an unknown one; the shards keep their allocation, so
                # the base passes the allocation check and reaches the membership check.
                ref['executed'] = [r for r in ref['executed'] if r['id'] != 'formatstring_roundtrip']
                ref['executed'].append(dict(ref['executed'][0], id='unregistered-suite'))
                texts = ('executed membership/multiplicity', 'formatstring_roundtrip', 'unregistered-suite')
            else:
                for report in (ref, shards[1]):
                    report['identity']['dotnet'] = 'expected-dotnet-value'
                shards[0]['identity']['dotnet'] = 'observed-dotnet-value'
                texts = ('engine/environment identity: dotnet', 'expected-dotnet-value', 'observed-dotnet-value')
            with self.subTest(case=case):
                with self.assertRaisesRegex(ValueError, re.escape(texts[0])) as caught:
                    compare(ref, shards)
                for text in texts[1:]:
                    self.assertIn(text, str(caught.exception))

    def test_r02_7_rollout_failures_name_pair_and_threshold(self):
        # R02-7 (W). Base: 'run binding: report run/attempt mismatch' naming no pair, and the bare threshold texts.
        # Exact thresholds: median 300 against 7/10 of 400 = 280; maximum 401 against 400; billed sum 110 against
        # 3/2 of 70 = 105. Pair IDs become 'pair-<n>' so the pair check cannot match a stray digit.
        import re
        from decimal import Decimal

        for case in ('binding', 'median', 'maximum', 'billed'):
            evidence = self.evidence()
            pairs = evidence['pairs']
            for p in pairs: p['pair_id'] = f'pair-{p["pair_id"]}'
            if case == 'binding':
                pairs[4]['reference']['run']['id'] = 'unexpected-run'
                texts = ('run binding', 'pair-4')
            elif case == 'median':
                for p in pairs: p['sharded_seconds'] = 300
                texts = ('median improvement below 30 percent', '300', '280')
            elif case == 'maximum':
                pairs[0]['sharded_seconds'] = 401
                texts = ('maximum elapsed regressed', '401', '400')
            else:
                for p in pairs: p['sharded_billed_minutes'] = 11
                texts = ('billed runner-minute ceiling exceeded', '110', '105')
            for p in pairs:
                for mode in ('serial', 'sharded'):
                    p[mode + '_metrics']['elapsed_seconds'] = p[mode + '_seconds']
                    p[mode + '_metrics']['billed_minutes'] = p[mode + '_billed_minutes']
            with self.subTest(case=case):
                with self.assertRaisesRegex(ValueError, re.escape(texts[0])) as caught:
                    rollout(evidence)
                message = str(caught.exception)
                if case == 'binding':
                    for text in texts[1:]:
                        if text.startswith('pair-'):
                            self.assertRegex(message, rf'(?<![\w-]){text}(?![\w-])')
                        else:
                            self.assertIn(text, message)
                else:
                    token = r'[+-]?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?(?![\d]|[.,]\d|\.[eE]|\s*/\s*\d)'
                    threshold_pattern = r'(?:limit|ceiling|bound|cap|maximum\s+allowed|allowed\s+maximum)(?:\s+of)?\s*[:=]?\s*(' + token + ')'

                    def role_value(role):
                        match = re.search(r'(?<![\w-])' + role + r'(?![\w-])(?:\s+(?:median|mean|maximum|minimum|average|elapsed|billed)(?:\s+(?:minutes|seconds))?)?\s*(?:value\s*)?[:=]?\s*(?:value\s+)?(?:of\s+)?(' + token + ')', message)
                        if match is None and role == 'observed':
                            observed_message = message
                            threshold_match = re.search(threshold_pattern, message)
                            if threshold_match:
                                start, end = threshold_match.span()
                                observed_message = message[:start] + ' ' * (end - start) + message[end:]
                            for fallback in re.finditer(r'(?:median|mean|maximum|minimum|average)(?!\s+allowed\b)(?:\s+elapsed)?\s*[:=]?\s*(' + token + ')', observed_message):
                                if 'expected' not in message[max(0, fallback.start() - 12):fallback.start()]:
                                    match = fallback
                                    break
                        if match is None and role == 'threshold':
                            match = re.search(threshold_pattern, message)
                        return Decimal(match.group(1).replace(',', '')) if match else None

                    self.assertEqual(role_value('observed'), Decimal(texts[1]))
                    self.assertEqual(role_value('threshold'), Decimal(texts[2]))

    def test_r02_7_main_report_failure_names_source_file(self):
        # R02-7 (W), main-level: a serial reference and two shards, so the base passes the shard-count check and
        # raises the bare 'different SHAs', naming neither the observed SHA nor the file.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, shards = self.reports()
        shards[1]['sha'] = 'observed-shard-sha'
        name = 'shard-with-distinct-sha.json'
        with tempfile.TemporaryDirectory() as tmp:
            for filename, report in (('serial.json', ref), ('shard-0.json', shards[0]), (name, shards[1])):
                Path(tmp, filename).write_text(json.dumps(report), encoding='utf-8')
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', tmp]), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, 'different SHAs') as caught:
                ci_equivalence.main()
        self.assertIn('observed-shard-sha', str(caught.exception))
        self.assertIn(name, str(caught.exception))

    def test_r02_7_rollout_control_failure_names_the_control(self):
        # R02-7 (W). Base: the historical control's compare() (line 239) raises the bare 'different SHAs'.
        evidence = self.evidence()
        evidence['historical_failure']['shards'][1]['sha'] = 'observed-control-sha'
        with self.assertRaisesRegex(ValueError, 'different SHAs') as caught:
            rollout(evidence)
        self.assertIn('historical_failure', str(caught.exception))
        self.assertIn('observed-control-sha', str(caught.exception))

    def test_r02_8_serial_only_allocates_expected_shards(self):
        # R02-8 (W). Base: SystemExit, '--expected-shards' is an unrecognized argument. A bare pass cannot show the
        # flag was honored (a two-shard reconstruction compared against the default would also pass), so wrappers
        # around the module-level allocate() and compare() that main() calls record the counts they receive.
        import ci_equivalence
        import inspect
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        real_allocate, real_compare = ci_equivalence.allocate, ci_equivalence.compare
        signature = inspect.signature(real_compare)
        counts, compared = [], []
        def recording_allocate(entries, count):
            counts.append(count)
            return real_allocate(entries, count)
        def recording_compare(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            compared.append((len(bound.arguments['shards']), bound.arguments['expected_shards']))
            return real_compare(*args, **kwargs)
        ref, _ = self.reports()
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--serial-only', '--expected-shards', '3', tmp]), patch.object(ci_equivalence, 'allocate', recording_allocate), patch.object(ci_equivalence, 'compare', recording_compare), contextlib.redirect_stdout(io.StringIO()):
                ci_equivalence.main()
        self.assertEqual(set(counts), {3})
        self.assertEqual(set(compared), {(3, 3)})

    def test_r02_8_expected_shards_must_be_a_positive_integer(self):
        # R02-8 (X): the base also exits SystemExit, but because '--expected-shards' is unrecognized, so this
        # fails on the base only at the new-behavior assertion that the value itself is the usage error. '0' is
        # the matrix case.
        import re
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, _ = self.reports()
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
            for value in ('0',):
                errors = io.StringIO()
                with self.subTest(value=value), patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--serial-only', '--expected-shards', value, tmp]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
                    with self.assertRaises(SystemExit) as caught:
                        ci_equivalence.main()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertNotIn('unrecognized arguments', errors.getvalue())
                    line = errors.getvalue().strip().splitlines()[-1]
                    low = line.lower()
                    without_parentheses = re.sub(r'\([^()]*\)', '', low)
                    combination = any(
                        phrase in low for phrase in (
                            'combination', 'conflicts', 'not allowed with', 'cannot be used with',
                            'mutually exclusive', 'incompatible', 'used without',
                        )
                    )
                    noun_after_constraint = re.search(
                        r'(positive|greater|at least|> 0|>= 1|non-positive|nonpositive)'
                        r'[^.;]*?(report|file|director|(?<!of )\bshards\b(?! count))', without_parentheses,
                    )
                    phrases = (
                        'positive' in low or ('invalid' in low and 'value' in low)
                        or 'greater' in low or 'at least' in low or '> 0' in low or '>= 1' in low
                    )
                    argparse_form = 'argument --expected-shards:' in line and phrases and not noun_after_constraint
                    governed = re.search(
                        r'--expected-shards(?::|\s+must\b|\s+should\b|\s+is\b|\s+requires\b)'
                        r'[^.;]*?(positive|greater than|\bgreater\b|at least|non-positive|nonpositive|> 0|>= 1)', low,
                    ) and not noun_after_constraint
                    value_named = (
                        re.search(r'--expected-shards[:=]?\s*(?:value\s*)?(?<!\d)0(?!\d)', line)
                        and any(phrase in low for phrase in ('outside', 'range', 'minimum', 'invalid', 'allowed'))
                        and not re.search(r'(report|file|director)', without_parentheses)
                    )
                    self.assertTrue(
                        not combination and not re.search(r'\bindex\b', low)
                        and (argparse_form or governed or value_named), line,
                    )

    def test_r02_8_comparison_modes_honor_expected_shards(self):
        # R02-8 (W). Base: SystemExit, '--expected-shards' is an unrecognized argument. Three shard reports fail the
        # default two-shard check, so a pass shows the count reached compare().
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, shards = self.reports()
        rows = {e['id']: e for e in ref['executed']}
        three = [dict(copy.deepcopy(shards[0]), shard=i, executed=copy.deepcopy([rows[e['id']] for e in group]))
                 for i, group in enumerate(allocate(json.loads(MANIFEST.read_text()), 3))]
        bound = copy.deepcopy(three)
        for shard in bound: shard['run'] = {'id': 'sharded-fixture', 'attempt': '1'}
        for flags, reports, message in (([], [ref, *three], 'equivalence gate passed'),
                                        (['--shards-only'], bound, 'shard aggregate passed')):
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                for i, report in enumerate(reports):
                    Path(tmp, f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
                output = io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', *flags, '--expected-shards', '3', tmp]), contextlib.redirect_stdout(output):
                    ci_equivalence.main()
                self.assertIn(message, output.getvalue())

    def test_r02_8_rollout_threads_expected_shards(self):
        # R02-8 (W). Base: SystemExit, '--expected-shards' is an unrecognized argument. Every pair, both
        # expected-failure controls and the canary are re-sharded into the three-way allocation compare() derives
        # for them, so the run passes only if the count reaches every compare() call rollout() makes.
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        def reshard(unit, control_path=None):
            allocation, _ = controls(json.loads(MANIFEST.read_text()), control_path, check_scripts=False)
            rows = {e['id']: e for e in unit['reference']['executed']}
            unit['shards'] = [dict(copy.deepcopy(unit['shards'][0]), shard=i, scan=dict(completed=True, ok=True),
                                   executed=copy.deepcopy([rows[e['id']] for e in group]),
                                   ok=all(rows[e['id']]['exit_code'] == 0 and not rows[e['id']].get('error') for e in group))
                              for i, group in enumerate(allocate(allocation, 3))]
        evidence = self.evidence()
        for pair in evidence['pairs']:
            reshard(pair)
        for key in ('historical_failure', 'injected_failure'):
            reshard(evidence[key], evidence[key]['controls'])
        canary = evidence['canary_without_engine']
        reshard(canary)
        # Exactly one planted shard, lacking engine-offline (lines 246-253).
        planted = next(r for r in canary['shards'] if not any(e['id'] == 'engine-offline' for e in r['executed']))
        planted['ok'] = False
        planted['scan'] = dict(completed=True, ok=False, failures=[{'reason': 'canary'}])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'rollout.json')
            path.write_text(json.dumps(evidence), encoding='utf-8')
            output = io.StringIO()
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', ['ci_equivalence.py', '--rollout', str(path), '--expected-shards', '3']), contextlib.redirect_stdout(output):
                ci_equivalence.main()
        self.assertIn('equivalence gate passed', output.getvalue())


    def test_r02_9_compare_collects_independent_violations(self):
        # R02-9 (i)-(iii) (W).
        for variant, first_message in (
            ('sha', 'different SHAs'),
            ('binding', 'run binding: mixed shard attempts'),
            ('membership', 'executed membership/multiplicity'),
        ):
            ref, shards = self.reports()
            shards[0]['identity']['dotnet'] = 'different'
            if variant == 'sha':
                shards[1]['sha'] = 'different'
            elif variant == 'binding':
                ref['run'] = dict(id='serial-fixture', attempt='1')
                shards[0]['run'] = dict(id='sharded-fixture', attempt='1')
                shards[1]['run'] = dict(id='sharded-fixture', attempt='2')
            else:
                ref['executed'].pop()
            with self.subTest(variant=variant):
                with self.assertRaisesRegex(ValueError, first_message) as caught:
                    compare(ref, shards)
                self.assertIn('engine/environment identity: dotnet', str(caught.exception))

    def test_r02_9_serial_inventory_collects_membership_and_argv(self):
        # R02-9 (iv) (W).
        ref, _ = self.reports()
        ref['executed'].pop()
        ref['executed'][0]['argv'] = ['wrong-argv']
        with self.assertRaisesRegex(ValueError, 'serial executed membership/multiplicity') as caught:
            serial_inventory(ref)
        self.assertIn('serial executed argv', str(caught.exception))

    def test_r02_9_rollout_collects_measurement_and_preflight_violations(self):
        # R02-9 (v), (vii), (viii), and (x) (W).
        import re

        for variant in ('two-measurements', 'cancelled-and-measurement', 'reuse', 'invalid-identity-and-reuse'):
            evidence = self.evidence()
            first, second = evidence['pairs'][:2]
            first['pair_id'], second['pair_id'] = 'pair-0', 'pair-1'
            if variant in ('two-measurements', 'cancelled-and-measurement'):
                pairs = (first, second) if variant == 'two-measurements' else (second,)
                for pair in pairs:
                    pair['serial_seconds'] = pair['serial_metrics']['elapsed_seconds'] = float('inf')
                diagnostic = 'invalid hosted measurements'
                if variant == 'cancelled-and-measurement':
                    evidence['cancelled_attempts'].append(first['serial_run'])
            else:
                first['sharded_run'] = second['sharded_run']
                first['sharded_metrics']['run_id'] = second['sharded_run']
                for shard in first['shards']:
                    shard['run']['id'] = second['sharded_run']
                diagnostic = 'hosted runs reused across pairs'
                if variant == 'invalid-identity-and-reuse':
                    first['serial_run'] = ''
            with self.subTest(variant=variant):
                with self.assertRaisesRegex(ValueError, diagnostic) as caught:
                    rollout(evidence)
                message = str(caught.exception)
                markers = ('run binding: counted run was cancelled', 'invalid hosted measurements',
                           'hosted runs reused across pairs', 'run binding: invalid run identity')
                starts = sorted({i for marker in markers for i in
                                 (j for j in range(len(message)) if message.startswith(marker, j))})
                spans = [message[start:(starts[n + 1] if n + 1 < len(starts) else len(message))]
                         for n, start in enumerate(starts)]

                def spans_for(marker):
                    return [span for span in spans if span.startswith(marker)]

                if variant == 'two-measurements':
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-0(?![\w-])', span) for span in spans_for('invalid hosted measurements')), variant)
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-1(?![\w-])', span) for span in spans_for('invalid hosted measurements')), variant)
                elif variant == 'cancelled-and-measurement':
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-0(?![\w-])', span) and first['serial_run'] in span
                                        for span in spans_for('run binding: counted run was cancelled')), variant)
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-1(?![\w-])', span)
                                        and re.search(r'(?<![\w.])serial_seconds(?!\w|\.\w)|(?<![\w.])serial_metrics\.elapsed_seconds(?!\w|\.\w)', span)
                                        for span in spans_for('invalid hosted measurements')), variant)
                else:
                    if variant == 'invalid-identity-and-reuse':
                        self.assertTrue(any(re.search(r'(?<![\w-])pair-0(?![\w-])', span)
                                            for span in spans_for('run binding: invalid run identity')), variant)
                    reuse_spans = spans_for('hosted runs reused across pairs')
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-0(?![\w-])', span)
                                        for span in reuse_spans), variant)
                    self.assertTrue(any(re.search(r'(?<![\w-])pair-1(?![\w-])', span)
                                        for span in reuse_spans), variant)

    def test_r02_9_failed_scan_preserves_message_with_missing_report_fields(self):
        # R02-9 (ix) (P). Pre-existing single-defect tests cover (vi).
        ref, shards = self.reports()
        shards[0]['scan'] = {}
        del shards[0]['sha'], shards[0]['identity']
        with self.assertRaisesRegex(ValueError, 'incomplete or failed scan'):
            compare(ref, shards)

    def test_r02_10_rollout_reads_each_inventory_file_once(self):
        # R02-10 (W), with the positive rollout (P) control.
        import builtins
        evidence = self.evidence()
        paths = (BASELINE, BASELINE.parent / 'offline_additions.json', MANIFEST)
        reads = Counter()
        read_text = Path.read_text
        open_file = builtins.open

        def record_read_text(path, *args, **kwargs):
            reads[path.resolve()] += 1
            return read_text(path, *args, **kwargs)

        def record_open(file, mode='r', *args, **kwargs):
            if isinstance(file, (str, os.PathLike)) and ('r' in mode or '+' in mode):
                reads[Path(file).resolve()] += 1
            return open_file(file, mode, *args, **kwargs)

        with patch.object(Path, 'read_text', record_read_text), patch.object(builtins, 'open', record_open):
            self.assertTrue(rollout(evidence))
        for path in paths:
            with self.subTest(path=path):
                self.assertGreaterEqual(reads[path.resolve()], 1)
                self.assertLessEqual(reads[path.resolve()], 1)

    def test_r02_11_cli_binding_flags(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, shards = self.reports()
        ref['run'] = dict(id='serial-fixture', attempt='1')
        for shard in shards:
            shard['run'] = dict(id='sharded-fixture', attempt='1')
        flags = ['--serial-run', 'serial-fixture', '--sharded-run', 'sharded-fixture',
                 '--serial-attempt', '1', '--sharded-attempt', '1']
        for variant, binding_args in (
            ('mismatched-run', ['--serial-run', 'unexpected-run', *flags[2:]]),
            ('matching', flags),
            ('partial', flags[:-2]),
            ('shards-only', ['--shards-only', *flags]),
        ):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                if variant != 'shards-only':
                    Path(tmp, 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
                for i, shard in enumerate(shards):
                    Path(tmp, f'shard-{i}.json').write_text(json.dumps(shard), encoding='utf-8')
                output = io.StringIO()
                argv = ['ci_equivalence.py', tmp, *binding_args]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
                    if variant == 'mismatched-run':
                        with self.assertRaisesRegex(ValueError, 'run binding'):
                            ci_equivalence.main()
                    elif variant == 'matching':
                        ci_equivalence.main()
                        self.assertIn('equivalence gate passed', output.getvalue())
                    else:
                        with self.assertRaises(SystemExit) as caught:
                            ci_equivalence.main()
                        self.assertEqual(caught.exception.code, 2)

    def test_result_record_bound_shard_aggregate(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        _, shards = self.reports()
        for shard in shards:
            shard['run'] = dict(id='sharded-fixture', attempt='1')
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            result = Path(tmp, 'result.json')
            for i, report in enumerate(shards):
                (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
            argv = ['ci_equivalence.py', '--shards-only', str(directory), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                ci_equivalence.main()
            record = json.loads(result.read_text(encoding='utf-8'))
            self.assertEqual(record['mode'], 'shard-aggregate')
            self.assertIs(record['synthetic'], True)
            self.assertEqual(record['bindings'], 'bound')
            self.assertIs(record['ok'], True)
            self.assertCountEqual(record['checks'], ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence'))
            self.assertEqual(record['checks_blocked'], [])

    def test_result_record_bound_serial_only(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, _ = self.reports()
        ref['run'] = dict(id='serial-fixture', attempt='1')
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            result = Path(tmp, 'result.json')
            (directory / 'serial.json').write_text(json.dumps(ref), encoding='utf-8')
            argv = ['ci_equivalence.py', '--serial-only', str(directory), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                ci_equivalence.main()
            record = json.loads(result.read_text(encoding='utf-8'))
            self.assertEqual(record['mode'], 'serial-only')
            self.assertIs(record['synthetic'], True)
            self.assertEqual(record['bindings'], 'bound')
            self.assertIs(record['ok'], True)
            self.assertCountEqual(record['checks'], ('allocation', 'scan', 'identity', 'verdict', 'equivalence'))
            self.assertEqual(record['checks_blocked'], [])

    def test_result_record_bound_ordinary(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, shards = self.reports()
        ref['run'] = dict(id='serial-fixture', attempt='1')
        for shard in shards:
            shard['run'] = dict(id='sharded-fixture', attempt='1')
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            result = Path(tmp, 'result.json')
            for i, report in enumerate([ref, *shards]):
                (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
            argv = ['ci_equivalence.py', str(directory), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                ci_equivalence.main()
            record = json.loads(result.read_text(encoding='utf-8'))
            self.assertEqual(record['mode'], 'equivalence')
            self.assertIs(record['synthetic'], False)
            self.assertEqual(record['bindings'], 'bound')
            self.assertIs(record['ok'], True)
            self.assertCountEqual(record['checks'], ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence'))
            self.assertEqual(record['checks_blocked'], [])

    def test_result_record_rollout(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp, 'rollout.json')
            evidence.write_text(json.dumps(self.evidence()), encoding='utf-8')
            result = Path(tmp, 'result.json')
            argv = ['ci_equivalence.py', '--rollout', str(evidence), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                ci_equivalence.main()
            record = json.loads(result.read_text(encoding='utf-8'))
            self.assertEqual(record['mode'], 'rollout')
            self.assertIs(record['synthetic'], False)
            self.assertEqual(record['bindings'], 'bound')
            self.assertIs(record['ok'], True)
            self.assertCountEqual(record['checks'], ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence', 'thresholds'))
            self.assertEqual(record['checks_blocked'], [])

    def test_result_record_collected_failure_blocked_check(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        ref, shards = copy.deepcopy(self.reports())
        ref['executed'].pop()
        shards[0]['identity']['dotnet'] = 'different'
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            result = Path(tmp, 'result.json')
            for i, report in enumerate([ref, *shards]):
                (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
            argv = ['ci_equivalence.py', str(directory), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'executed membership/multiplicity') as caught:
                    ci_equivalence.main()
            record = json.loads(result.read_text(encoding='utf-8'))
            self.assertIs(record['ok'], False)
            self.assertIn('identity', record['checks'])
            self.assertIn('equivalence', record['checks_blocked'])
            self.assertEqual(record['message'], str(caught.exception))
            self.assertIn('executed membership/multiplicity', record['message'])
            self.assertIn('engine/environment identity: dotnet', record['message'])

    def test_r02_12_unbound_records_and_lifecycle(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('ordinary', 'serial-only', 'failure-record-overwrites-success', 'repeat-invocation'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                ref, shards = self.reports()
                directory = Path(tmp, 'reports')
                directory.mkdir()
                result = Path(tmp, 'result.json')
                serial_only = variant == 'serial-only'
                reports = [ref] if serial_only else [ref, *shards]
                for i, report in enumerate(reports):
                    (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
                flags = ['--serial-only'] if serial_only else []
                argv = ['ci_equivalence.py', *flags, str(directory), '--result-json', str(result)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                    ci_equivalence.main()
                    record = json.loads(result.read_text(encoding='utf-8'))
                    self.assertEqual(record['mode'], 'serial-only' if serial_only else 'equivalence')
                    self.assertIs(record['synthetic'], serial_only)
                    self.assertEqual(record['bindings'], 'unbound')
                    self.assertIs(record['ok'], True)
                    checks = ['allocation', 'scan', 'identity', 'verdict', 'equivalence']
                    if not serial_only:
                        checks.append('binding')
                    self.assertCountEqual(record['checks'], checks)
                    self.assertEqual(record['checks_blocked'], [])
                    if variant == 'failure-record-overwrites-success':
                        broken = copy.deepcopy(shards[0])
                        broken['identity']['dotnet'] = 'different'
                        (directory / 'report-1.json').write_text(json.dumps(broken), encoding='utf-8')
                        with self.assertRaisesRegex(ValueError, 'engine/environment identity: dotnet') as caught:
                            ci_equivalence.main()
                        failure = json.loads(result.read_text(encoding='utf-8'))
                        self.assertIs(failure['ok'], False)
                        self.assertEqual(failure['message'], str(caught.exception))
                    elif variant == 'repeat-invocation':
                        second_output = io.StringIO()
                        real_writer = ci_equivalence._write_result
                        with patch.object(ci_equivalence, '_write_result', wraps=real_writer) as writer, contextlib.redirect_stdout(second_output):
                            ci_equivalence.main()
                        writer.assert_called_once()
                        self.assertIn('equivalence gate passed', second_output.getvalue())
                        self.assertEqual(json.loads(result.read_text(encoding='utf-8')), record)

    def test_r02_12_rejects_result_in_scanned_directory(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            result = Path(tmp, 'result.json')
            argv = ['ci_equivalence.py', tmp, '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    ci_equivalence.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertFalse(result.exists())

    def test_r02_12_rejects_rollout_aliases(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp, 'rollout.json')
            evidence.write_text(json.dumps(self.evidence()), encoding='utf-8')
            original = evidence.read_bytes()
            alias = Path(tmp, 'alias.json')
            for variant, result in (
                ('direct', str(evidence)),
                ('different-spelling', os.path.join(tmp, '.', evidence.name)),
                ('symlink', str(alias)),
            ):
                with self.subTest(variant=variant):
                    if variant == 'symlink':
                        os.symlink(evidence, alias)
                    argv = ['ci_equivalence.py', '--rollout', str(evidence), '--result-json', result]
                    with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as caught:
                            ci_equivalence.main()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertEqual(evidence.read_bytes(), original)
                    if variant == 'symlink':
                        self.assertTrue(alias.is_symlink())

    def test_r02_12_rejects_hard_link_aliases(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('report', 'rollout'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp, 'reports')
                directory.mkdir()
                if variant == 'report':
                    ref, shards = self.reports()
                    for i, report in enumerate([ref, *shards]):
                        (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
                    source = directory / 'report-0.json'
                    args = [str(directory)]
                else:
                    source = Path(tmp, 'rollout.json')
                    source.write_text(json.dumps(self.evidence()), encoding='utf-8')
                    args = ['--rollout', str(source)]
                result = Path(tmp, 'result.json')
                os.link(source, result)
                original = source.read_bytes()
                argv = ['ci_equivalence.py', *args, '--result-json', str(result)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        ci_equivalence.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertEqual(source.read_bytes(), original)
                self.assertTrue(os.path.samefile(source, result))

    def test_r02_12_rejects_controls_alias(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            ref, shards = self.reports()
            for i, report in enumerate([ref, *shards]):
                (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
            controls_path = Path(tmp, 'controls.json')
            original = b'[]\n'
            controls_path.write_bytes(original)
            args = ['--controls', str(controls_path)]
            argv = ['ci_equivalence.py', str(directory), *args, '--result-json', str(controls_path)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    ci_equivalence.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(controls_path.read_bytes(), original)

    def test_r02_12_rejects_gate_input_aliases(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            ref, shards = self.reports()
            for i, report in enumerate([ref, *shards]):
                (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
            sources = (BASELINE, MANIFEST, BASELINE.parent / 'offline_additions.json',
                       BASELINE.parent / 'offline_skips.json')
            originals = {Path(tmp, source.name): source.read_bytes() for source in sources}
            for path, content in originals.items():
                path.write_bytes(content)
            with patch.object(ci_equivalence, 'BASELINE', Path(tmp, BASELINE.name)), patch.object(ci_equivalence, 'MANIFEST', Path(tmp, MANIFEST.name)):
                for path in originals:
                    for result in (str(path), os.path.join(tmp, '.', path.name)):
                        with self.subTest(result=result):
                            argv = ['ci_equivalence.py', str(directory), '--result-json', result]
                            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                                with self.assertRaises(SystemExit) as caught:
                                    ci_equivalence.main()
                            self.assertEqual(caught.exception.code, 2)
                            for protected, content in originals.items():
                                self.assertEqual(protected.read_bytes(), content)

    def test_r02_12_validates_destination_before_import_time_input_reads(self):
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        driver = """
import sys
from pathlib import Path
import ci_manifest

ci_manifest.BASELINE = Path(sys.argv[1]) / 'offline_baseline.json'
import ci_equivalence

sys.argv = ['ci_equivalence.py', sys.argv[1], '--result-json', sys.argv[2]]
ci_equivalence.main()
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = Path(tmp, 'result.json')
            completed = subprocess.run(
                [sys.executable, '-c', driver, tmp, str(result)],
                cwd=Path(__file__).resolve().parent, env=env, capture_output=True, text=True,
            )
            self.assertEqual(completed.returncode, 2, completed.stderr)
            self.assertIn('usage:', completed.stderr)
            self.assertNotIn('FileNotFoundError', completed.stderr)
            self.assertFalse(result.exists())

    def test_r02_12_rejects_dangling_report_symlink(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp, 'reports')
            directory.mkdir()
            result = Path(tmp, 'result.json')
            os.symlink(result, directory / 'dangling.json')
            argv = ['ci_equivalence.py', str(directory), '--result-json', str(result)]
            with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    ci_equivalence.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertFalse(result.exists())

    def test_r02_12_success_write_errors_propagate(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('existing-directory', 'writer-sentinel'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp, 'reports')
                directory.mkdir()
                ref, shards = self.reports()
                for i, report in enumerate([ref, *shards]):
                    (directory / f'report-{i}.json').write_text(json.dumps(report), encoding='utf-8')
                result = Path(tmp, 'result.json')
                argv = ['ci_equivalence.py', str(directory), '--result-json', str(result)]
                output = io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
                    if variant == 'existing-directory':
                        result.mkdir()
                        marker = result / 'keep.txt'
                        marker.write_bytes(b'keep')
                        with self.assertRaises(OSError):
                            ci_equivalence.main()
                        self.assertTrue(result.is_dir())
                        self.assertEqual(list(result.iterdir()), [marker])
                        self.assertEqual(marker.read_bytes(), b'keep')
                    else:
                        sentinel = OSError('result writer sentinel')
                        with patch.object(ci_equivalence, '_write_result', side_effect=sentinel, create=True) as writer:
                            with self.assertRaisesRegex(OSError, 'result writer sentinel') as caught:
                                ci_equivalence.main()
                        self.assertIs(caught.exception, sentinel)
                        writer.assert_called_once()
                for marker in ('equivalence gate passed', 'shard aggregate passed',
                               'serial validation passed', 'inventory validation passed'):
                    self.assertNotIn(marker, output.getvalue())

    def test_r02_12_rollout_load_failure_overwrites_success(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('non-standard-constant', 'missing-evidence'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                evidence = self.evidence()
                path = Path(tmp, 'rollout.json')
                path.write_text(json.dumps(evidence), encoding='utf-8')
                result = Path(tmp, 'result.json')
                argv = ['ci_equivalence.py', '--rollout', str(path), '--result-json', str(result)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                    ci_equivalence.main()
                    self.assertIs(json.loads(result.read_text(encoding='utf-8'))['ok'], True)
                    if variant == 'non-standard-constant':
                        broken = copy.deepcopy(evidence)
                        broken['pairs'][0]['serial_seconds'] = 'MEASUREMENT'
                        path.write_text(json.dumps(broken).replace('"MEASUREMENT"', 'Infinity'), encoding='utf-8')
                        with self.assertRaises(ValueError) as caught:
                            ci_equivalence.main()
                        self.assertIn('non-standard constant', str(caught.exception))
                        self.assertIn('Infinity', str(caught.exception))
                    else:
                        path.unlink()
                        with self.assertRaises(FileNotFoundError) as caught:
                            ci_equivalence.main()
                record = json.loads(result.read_text(encoding='utf-8'))
                self.assertEqual(record['mode'], 'rollout')
                self.assertIs(record['synthetic'], False)
                self.assertIs(record['ok'], False)
                self.assertEqual(record['bindings'], 'unknown')
                self.assertEqual(record['checks'], [])
                self.assertCountEqual(record['checks_blocked'], ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence', 'thresholds'))
                self.assertEqual(record['message'], str(caught.exception))

    def test_r02_12_records_unknown_bindings_for_incomplete_evidence(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('missing-structure', 'empty-set'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                result = Path(tmp, 'result.json')
                blocked = ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence')
                if variant == 'missing-structure':
                    evidence = copy.deepcopy(self.evidence())
                    del evidence['pairs'][0]['reference']
                    path = Path(tmp, 'rollout.json')
                    path.write_text(json.dumps(evidence), encoding='utf-8')
                    args = ['--rollout', str(path)]
                    mode = 'rollout'
                    blocked += ('thresholds',)
                    diagnostic = 'executed reports and completed hosted metrics required'
                else:
                    directory = Path(tmp, 'reports')
                    directory.mkdir()
                    args = [str(directory)]
                    mode = 'equivalence'
                    diagnostic = 'exactly one serial reference required'
                argv = ['ci_equivalence.py', *args, '--result-json', str(result)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, diagnostic) as caught:
                        ci_equivalence.main()
                record = json.loads(result.read_text(encoding='utf-8'))
                self.assertEqual(record['mode'], mode)
                self.assertIs(record['synthetic'], False)
                self.assertIs(record['ok'], False)
                self.assertEqual(record['bindings'], 'unknown')
                self.assertEqual(record['checks'], [])
                self.assertCountEqual(record['checks_blocked'], blocked)
                self.assertEqual(record['message'], str(caught.exception))

    def test_r02_12_rollout_records_blocked_checks(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        for variant in ('blocked-thresholds', 'control-failure'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                evidence = copy.deepcopy(self.evidence())
                path = Path(tmp, 'rollout.json')
                result = Path(tmp, 'result.json')
                if variant == 'blocked-thresholds':
                    pair = evidence['pairs'][3]
                    pair['pair_id'] = 'pair-3'
                    pair['sharded_seconds'] = pair['sharded_metrics']['elapsed_seconds'] = 'MEASUREMENT'
                    text = json.dumps(evidence).replace('"MEASUREMENT"', '1e999')
                    diagnostic = 'invalid hosted measurements'
                else:
                    evidence['historical_failure']['controls'][0]['purpose'] = 'unmatched'
                    text = json.dumps(evidence)
                    diagnostic = 'wrong expected-failure control purpose: historical_failure'
                path.write_text(text, encoding='utf-8')
                argv = ['ci_equivalence.py', '--rollout', str(path), '--result-json', str(result)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, diagnostic) as caught:
                        ci_equivalence.main()
                record = json.loads(result.read_text(encoding='utf-8'))
                self.assertIs(record['ok'], False)
                self.assertEqual(record['bindings'], 'bound')
                self.assertEqual(record['message'], str(caught.exception))
                self.assertIn('binding', record['checks_blocked'])
                if variant == 'blocked-thresholds':
                    self.assertEqual(record['checks'], [])
                    self.assertIn('thresholds', record['checks_blocked'])
                    self.assertRegex(record['message'], r'(?<![\w-])pair-3(?![\w-])')
                    self.assertRegex(record['message'], r'(?<![\w.])sharded_seconds(?!\w|\.\w)')
                    self.assertNotIn('non-standard constant', record['message'])
                    self.assertNotIn('maximum elapsed regressed', record['message'])
                else:
                    self.assertIn('thresholds', record['checks'])
                    self.assertIn('verdict', record['checks_blocked'])

    def test_class_level_shard_aggregate_requires_equivalent_evidence(self):
        import ci_equivalence
        env = {k: v for k, v in os.environ.items() if k != 'PBZ_CI_CONTROLS'}
        checks = ('allocation', 'binding', 'scan', 'identity', 'verdict', 'equivalence')
        for leg, mixed_runs, unavailable_payload in (
            ('both-defects', True, True),
            ('mixed-runs-only', True, False),
            ('unavailable-payload-only', False, True),
        ):
            diagnostic = 'run binding' if mixed_runs else 'engine/environment identity: payload'
            for flagged in (False, True):
                with self.subTest(leg=leg, result_json=flagged), tempfile.TemporaryDirectory() as tmp:
                    _, shards = copy.deepcopy(self.reports())
                    directory = Path(tmp, 'reports')
                    directory.mkdir()
                    result = Path(tmp, 'result.json')
                    for i, shard in enumerate(shards):
                        shard['run'] = dict(id='second-run' if mixed_runs and i == 1 else 'first-run',
                                            attempt='1')
                        if unavailable_payload:
                            shard['identity']['payload'] = 'unavailable'
                        (directory / f'shard-{i}.json').write_text(json.dumps(shard), encoding='utf-8')
                    argv = ['ci_equivalence.py', '--shards-only', str(directory)]
                    if flagged:
                        argv += ['--result-json', str(result)]
                    output = io.StringIO()
                    with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            ci_equivalence.main()
                    for marker in ('equivalence gate passed', 'shard aggregate passed',
                                   'serial validation passed', 'inventory validation passed'):
                        self.assertNotIn(marker, output.getvalue())
                    if flagged:
                        record = json.loads(result.read_text(encoding='utf-8'))
                        self.assertIs(record['ok'], False)
                        if mixed_runs:
                            self.assertEqual(record['checks'], [])
                            self.assertCountEqual(record['checks_blocked'], checks)
                        else:
                            self.assertEqual(record['bindings'], 'bound')
                            self.assertCountEqual(record['checks'], checks)
                            self.assertEqual(record['checks_blocked'], [])
                            self.assertIn(diagnostic, record['message'])
                    else:
                        self.assertFalse(result.exists())


def posix_skip_ownership_problems(windows, json_tests, json_exceptions, runner_ids):
    """Return problems with POSIX ownership of approved Windows platform skips."""
    problems = []
    windows_ids = []
    for suite, records in windows.items():
        for record in records:
            payload = None
            if isinstance(record, str) and record.startswith('PBZ_SKIP '):
                try:
                    payload = json.loads(record[len('PBZ_SKIP '):])
                except (ValueError, RecursionError):
                    pass
            test = payload.get('test') if isinstance(payload, dict) else None
            if isinstance(test, str) and test.startswith('__main__.'):
                remainder = test[len('__main__.'):]
                class_name, _, method_name = remainder.partition('.')
                if class_name and method_name:
                    windows_ids.append(f'test_{suite}.{remainder}')
                    continue
            problems.append(f'malformed approved Windows skip in {suite}: {record!r}')

    inventory = Counter()
    if not isinstance(json_tests, list) or not all(isinstance(test, str) for test in json_tests):
        problems.append('POSIX inventory tests must be a list of strings')
    else:
        inventory = Counter(json_tests)
        runner = Counter(runner_ids)
        if inventory != runner:
            problems.append(
                f'POSIX inventory mismatch: posix_tests.json only: {list((inventory - runner).elements())!r}, '
                f'run_posix.py only: {list((runner - inventory).elements())!r}'
            )

    exception_ids = []
    if not isinstance(json_exceptions, list):
        problems.append('exceptions must be a list')
    else:
        for index, entry in enumerate(json_exceptions):
            if not isinstance(entry, dict):
                problems.append(f'exception {index} must be an object')
                continue
            for field in ('id', 'rationale', 'owner'):
                value = entry.get(field)
                if not isinstance(value, str) or not value.strip():
                    problems.append(f'exception {index} {field} must be a non-empty string')
            exception_id = entry.get('id')
            if isinstance(exception_id, str) and exception_id:
                exception_ids.append(exception_id)

    approved = Counter(windows_ids)
    exceptions = Counter(exception_ids)
    for exception_id, count in exceptions.items():
        if count > 1:
            problems.append(f'duplicate exception: {exception_id}')
        if exception_id not in approved:
            problems.append(f'stale exception: {exception_id}')
        if exception_id in inventory:
            problems.append(f'exception also in the POSIX inventory: {exception_id}')

    if inventory + exceptions != approved:
        deficit = approved - (inventory + exceptions)
        surplus = (inventory + exceptions) - approved
        if deficit:
            problems.append(
                f'approved Windows skips without an executing lane or exception: {sorted(deficit.elements())}'
            )
        if surplus:
            problems.append(
                'POSIX inventory or exceptions claim IDs that are not approved Windows skips: '
                f'{sorted(surplus.elements())}'
            )
    return problems


def _required_ids_from_runner(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == 'REQUIRED_IDS' for t in node.targets
        ):
            return list(ast.literal_eval(node.value))
    raise AssertionError('REQUIRED_IDS not found in run_posix.py')


class PosixSkipOwnershipTests(unittest.TestCase):
    def test_windows_platform_skips_have_an_executing_lane(self):
        windows = json.loads((BASELINE.parent / 'offline_skips.json').read_text(encoding='utf-8'))['windows']
        doc = json.loads((BASELINE.parent / 'posix_tests.json').read_text(encoding='utf-8'))
        runner_ids = _required_ids_from_runner(BASELINE.parent / 'run_posix.py')
        problems = posix_skip_ownership_problems(
            windows, doc['tests'], doc['exceptions'] if 'exceptions' in doc else [], runner_ids
        )
        self.assertEqual(problems, [], '\n'.join(problems))

    def setUp(self):
        self.windows = {
            'suite_a': ['PBZ_SKIP {"test": "__main__.SomeTests.test_one", "reason": "POSIX only"}'],
        }
        self.inventory = ['test_suite_a.SomeTests.test_one']
        self.exception = dict(id=self.inventory[0], rationale='POSIX only', owner='CI')

    def test_exceptions_must_be_a_list(self):
        problems = posix_skip_ownership_problems(self.windows, self.inventory, {}, self.inventory)
        self.assertIn('exceptions must be a list', problems)

    def test_exceptions_null_is_not_a_list(self):
        problems = posix_skip_ownership_problems(self.windows, self.inventory, None, self.inventory)
        self.assertIn('exceptions must be a list', problems)

    def test_exception_owner_must_not_be_empty(self):
        exceptions = [dict(self.exception, owner='')]
        problems = posix_skip_ownership_problems(self.windows, [], exceptions, [])
        self.assertIn('exception 0 owner must be a non-empty string', problems)

    def test_duplicate_exception_id(self):
        exceptions = [self.exception, self.exception.copy()]
        problems = posix_skip_ownership_problems(self.windows, [], exceptions, [])
        self.assertIn('duplicate exception: test_suite_a.SomeTests.test_one', problems)

    def test_stale_exception_id(self):
        exceptions = [dict(self.exception, id='test_suite_a.SomeTests.test_other')]
        problems = posix_skip_ownership_problems(self.windows, self.inventory, exceptions, self.inventory)
        self.assertIn('stale exception: test_suite_a.SomeTests.test_other', problems)

    def test_exception_id_also_in_posix_inventory(self):
        problems = posix_skip_ownership_problems(self.windows, self.inventory, [self.exception], self.inventory)
        self.assertIn('exception also in the POSIX inventory: test_suite_a.SomeTests.test_one', problems)


if __name__ == '__main__':
    if '--injected-failure' in sys.argv:
        print('PBZ_INJECTED_FAILURE')
        raise SystemExit(91)
    if sys.argv[1:] == ['.']:
        sys.argv.pop()
    unittest.main()
