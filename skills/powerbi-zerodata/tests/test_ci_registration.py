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
        yield lines[start], lines[start + 1:end]


def _compact_value(text, p):
    key_col = p
    i = _after_properties(text, p)
    if i >= len(text):
        return None
    if text[i] in '"\'':
        q = text[i]
        i += 1
        while i < len(text):
            if q == '"' and text[i] == '\\':
                i += 2
                continue
            if text[i] == q:
                if q == "'" and text[i + 1:i + 2] == "'":
                    i += 2
                    continue
                break
            i += 1
        i += 1
        while i < len(text) and text[i] in ' \t':
            i += 1
        if i >= len(text) or text[i] != ':':
            return None
        colon = i
    else:
        depth = 0
        colon = -1
        j = i
        _flow_key = text[i] in '{['
        _in_s = False
        _in_d = False
        _flow_plain = False
        _closed = set()
        while j < len(text):
            ch = text[j]
            if _in_d:
                if ch == '\\':
                    j += 2
                    continue
                if ch == '"':
                    _in_d = False
                    _closed.add(j)
                j += 1
                continue
            if _in_s:
                if ch == "'" and text[j + 1:j + 2] == "'":
                    j += 2
                    continue
                if ch == "'":
                    _in_s = False
                    _closed.add(j)
                j += 1
                continue
            if _flow_key and not _flow_plain and ch == '!' \
                    and text[j + 1:j + 2] == '<' \
                    and _is_property_position(text, j):
                end = text.find('>', j + 2)
                j = len(text) if end == -1 else end + 1
                continue
            if _flow_key and not _flow_plain and ch in '!&*' \
                    and _is_property_position(text, j) \
                    and not (ch == '!' and text[j + 1:j + 2] == '<'):
                while j < len(text) and text[j] not in ' \t[]{},:':
                    j += 1
                continue
            if _flow_key and not _flow_plain and ch == '"':
                _in_d = True
                j += 1
                continue
            if _flow_key and not _flow_plain and ch == "'":
                _in_s = True
                j += 1
                continue
            if ch == '#' and (j == 0 or text[j - 1] in ' \t'
                              or (j - 1) in _closed
                              or (_flow_key and text[j - 1] in ',{}[]')):
                break
            if _flow_key and ch in '{[':
                depth += 1
                _flow_plain = False
            elif _flow_key and ch in '}]':
                depth -= 1
                _flow_plain = False
            elif ch == ':' and depth == 0 \
                    and text[j + 1:j + 2] in ('', ' ', '\t'):
                colon = j
                break
            elif _flow_key and ch == ',' and depth == 0:
                break
            elif ch == ',':
                _flow_plain = False
            elif ch == ':' and (not _flow_plain
                                or text[j + 1:j + 2] in ('', ' ', '\t')):
                _flow_plain = False
            elif ch == '?' and not _flow_plain \
                    and text[j + 1:j + 2] in ('', ' ', '\t'):
                _flow_plain = False
            elif ch not in ' \t':
                _flow_plain = True
            j += 1
        if colon == -1:
            return None
    _vs = colon + 1
    while _vs < len(text) and text[_vs] in ' \t':
        _vs += 1
    _vs = _after_properties(text, _vs)
    value = _strip_properties(_flow_strip_comments(text[colon + 1:])).strip()
    if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', value):
        return ('block', key_col, None)
    if not value or value in ('!', '&'):
        return ('empty', key_col, None)
    if value[0] in '{[' or value[0] in '"\'':
        return ('flow', key_col, _vs)
    return ('plain', key_col, None)


def _boundary_state():
    return {'depth': 0, 'in_single': False, 'in_double': False,
            'block': None, 'plain': None, 'flow_plain': False, 'last': None}


def _boundary_open(state):
    return state['depth'] > 0 or state['in_single'] or state['in_double']


def _prefix_columns(text, is_header):
    p = 0
    last_dash = None
    m = re.match(r'(?:-\s+)*-(?=\s|$)', text)
    if m:
        last_dash = m.group(0).rfind('-')
        p = m.end()
        while p < len(text) and text[p] in ' \t':
            p += 1
    node = p
    qmark = False
    qpos = None
    q = _after_properties(text, p)
    if text[q:q + 1] == '?' and text[q + 1:q + 2] in ('', ' ', '\t'):
        qmark = True
        qpos = q
        node = q + 1
        while node < len(text) and text[node] in ' \t':
            node += 1
        q = _after_properties(text, q + 1)
        m = re.match(r'(?:-\s+)*-(?=\s|$)', text[q:])
        if m:
            last_dash = q + m.group(0).rfind('-')
            node = q + m.end()
            while node < len(text) and text[node] in ' \t':
                node += 1
    if last_dash is not None and (not qmark or last_dash > qpos):
        _drest = _strip_properties(
            _flow_strip_comments(text[last_dash + 1:])).strip()
        if _drest in ('', '!', '&'):
            node = last_dash
    elif qmark:
        _rest = _strip_properties(_flow_strip_comments(text[node:])).strip()
        if _rest in ('', '-', '!', '&'):
            node = qpos
    return node, last_dash, qmark, qpos


def _boundary_feed(state, line, item_indent, is_header):
    raw_indent = len(line) - len(line.lstrip()) if line.strip() else None
    text = line.strip()
    if state['block'] is not None:
        if raw_indent is None or raw_indent > state['block']:
            return
        state['block'] = None
    if state['plain'] is not None:
        if (raw_indent is None or raw_indent > state['plain']) \
                and not (state['in_single'] or state['in_double']):
            return
        state['plain'] = None
    if not text or (text.startswith('#')
                    and not (state['in_single'] or state['in_double'])):
        return
    _started_in_quote = state['in_single'] or state['in_double']
    _started_in_flow = state['depth'] > 0
    _vstarts = set()
    _plain_line = False
    _span_start = None
    _span_end = None
    _dm0 = re.match(r'(?:-\s+)+', text)
    if _dm0:
        _span_start = _dm0.end()
        _p = _dm0.end()
        while _p < len(text) and text[_p] in '!&':
            if text[_p] == '!' and text[_p + 1:_p + 2] == '<':
                _gt = text.find('>', _p + 2)
                _sp = len(text) if _gt == -1 else _gt + 1
            else:
                _sp = _p + 1
                while _sp < len(text) and text[_sp] not in ' \t':
                    _sp += 1
            _span_end = _sp
            _p = _sp
            while _p < len(text) and text[_p] in ' \t':
                _p += 1
    _prev_last = state['last']
    node_off, last_dash, qmark, qpos = _prefix_columns(text, is_header)
    _node_scalar = _after_properties(text, node_off)
    if not _started_in_quote and not _started_in_flow:
        _node = _strip_properties(_flow_strip_comments(text)).strip()
        if _node and _node not in ('!', '&'):
            state['last'] = raw_indent + node_off
    colon_seen = False
    _closed_quotes = set()
    i = 0
    while i < len(text):
        ch = text[i]
        if state['in_double']:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                state['in_double'] = False
                _closed_quotes.add(i)
            i += 1
            continue
        if state['in_single']:
            if ch == "'" and text[i + 1:i + 2] == "'":
                i += 2
                continue
            if ch == "'":
                state['in_single'] = False
                _closed_quotes.add(i)
            i += 1
            continue
        if ch == '!' and text[i + 1:i + 2] == '<' \
                and not (state['depth'] > 0 and state['flow_plain']) \
                and (_is_property_position(text, i)
                     or (_span_end is not None and _span_start <= i < _span_end)):
            end = text.find('>', i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if ch == '#' and (i == 0 or text[i - 1] in ' \t'
                          or (i - 1) in _closed_quotes
                          or (not _plain_line
                              and text[i - 1] in ',{}[]')):
            break
        if state['depth'] > 0:
            if not state['flow_plain'] and ch in '!&' \
                    and (_is_property_position(text, i)
                         or (_span_end is not None
                             and _span_start <= i < _span_end)):
                if ch == '!' and text[i + 1:i + 2] == '<':
                    end = text.find('>', i + 2)
                    i = len(text) if end == -1 else end + 1
                else:
                    while i < len(text) and text[i] not in ' \t[]{},:':
                        i += 1
                _j = i
                while _j < len(text) and text[_j] in ' \t':
                    _j += 1
                if _j < len(text) and text[_j] == ':':
                    _j += 1
                    while _j < len(text) and text[_j] in ' \t':
                        _j += 1
                    _vstarts.add(_j)
                continue
            if not state['flow_plain'] and ch == '*' \
                    and _is_property_position(text, i):
                while i < len(text) and text[i] not in ' \t[]{},:':
                    i += 1
                _j = i
                while _j < len(text) and text[_j] in ' \t':
                    _j += 1
                if _j < len(text) and text[_j] == ':':
                    _j += 1
                    while _j < len(text) and text[_j] in ' \t':
                        _j += 1
                    _vstarts.add(_j)
                continue
            if ch in '{[':
                state['depth'] += 1
                state['flow_plain'] = False
            elif ch in '}]':
                state['depth'] -= 1
                state['flow_plain'] = False
            elif ch in ',':
                state['flow_plain'] = False
            elif ch == ':' and (not state['flow_plain']
                                or text[i + 1:i + 2] in ('', ' ', '\t')):
                state['flow_plain'] = False
            elif ch == '?' and not state['flow_plain'] \
                    and text[i + 1:i + 2] in ('', ' ', '\t'):
                state['flow_plain'] = False
            elif ch in '"\'' and not state['flow_plain'] \
                    and (i in _vstarts or _quote_opens(text, i)):
                if ch == '"':
                    state['in_double'] = True
                else:
                    state['in_single'] = True
                state['flow_plain'] = False
            elif ch not in ' \t':
                state['flow_plain'] = True
            i += 1
            continue
        if not _plain_line and state['depth'] == 0 \
                and (i == _node_scalar or i in _vstarts) \
                and ch not in ' \t"\'{[]|>&!*#':
            _plain_line = True
        if ch in '"\'' and not _plain_line and (i == node_off
                                                or i == _node_scalar
                                                or i in _vstarts
                                                or _quote_opens(text, i)):
            if ch == '"':
                state['in_double'] = True
            else:
                state['in_single'] = True
            i += 1
            continue
        if ch in '{[' and (i == node_off or i == _node_scalar or colon_seen):
            state['depth'] += 1
            i += 1
            continue
        if ch == ':' and not colon_seen and text[i + 1:i + 2] in ('', ' ', '\t'):
            colon_seen = True
            _plain_line = False
            value = _strip_properties(_flow_strip_comments(text[i + 1:])).strip()
            if not value or value in ('!', '&'):
                i += 1
                continue
            if value[0] in '{[' or value[0] in '"\'':
                if i == _node_scalar:
                    _pre0 = i + 1
                    while _pre0 < len(text) and text[_pre0] in ' \t':
                        _pre0 += 1
                    _cm = _compact_value(text, _pre0)
                    if _cm is not None:
                        _kind, _col, _vs = _cm
                        if _kind == 'block':
                            state['block'] = raw_indent + _col
                            return
                        if _kind == 'plain':
                            state['plain'] = raw_indent + _col
                            return
                        if _kind == 'empty':
                            state['last'] = raw_indent + _col
                            return
                        state['last'] = raw_indent + _col
                        if _vs is not None:
                            _vstarts.add(_vs)
                            _plain_line = False
                            i = _vs
                        else:
                            i += 1
                        continue
                i += 1
                continue
            if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', value):
                state['block'] = raw_indent + node_off
                return
            _p = i + 1
            while _p < len(text) and text[_p] in ' \t':
                _p += 1
            _pre = _p
            _p = _after_properties(text, _p)
            _inner_dash = None
            _qpos2 = None
            _dm = re.match(r'(?:-\s+)*-(?=\s|$)', text[_p:])
            if _dm:
                _inner_dash = _p + _dm.group(0).rfind('-')
                _p += _dm.end()
                while _p < len(text) and text[_p] in ' \t':
                    _p += 1
                _pre = _p
                _p = _after_properties(text, _p)
            if text[_p:_p + 1] == '?' and text[_p + 1:_p + 2] in ('', ' ', '\t'):
                _qpos2 = _p
                _p += 1
                while _p < len(text) and text[_p] in ' \t':
                    _p += 1
                _pre = _p
                _p = _after_properties(text, _p)
                _dm = re.match(r'(?:-\s+)*-(?=\s|$)', text[_p:])
                if _dm:
                    _inner_dash = _p + _dm.group(0).rfind('-')
                    _p += _dm.end()
                    while _p < len(text) and text[_p] in ' \t':
                        _p += 1
                    _pre = _p
                    _p = _after_properties(text, _p)
            _walked = _inner_dash is not None or _qpos2 is not None
            if _walked:
                _vstarts.add(_p)
                _vnode = _strip_properties(
                    _flow_strip_comments(text[_p:])).strip()
                _parent = (_inner_dash if (_inner_dash is not None
                                           and (_qpos2 is None
                                                or _inner_dash > _qpos2))
                           else _qpos2)
                if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', _vnode):
                    state['block'] = raw_indent + _parent
                    return
            if _walked or i == _node_scalar:
                _cm = _compact_value(text, _pre)
                if _cm is not None:
                    _kind, _col, _vs = _cm
                    if _kind == 'block':
                        state['block'] = raw_indent + _col
                        return
                    if _kind == 'plain':
                        state['plain'] = raw_indent + _col
                        return
                    if _kind == 'empty':
                        state['last'] = raw_indent + _col
                        return
                    state['last'] = raw_indent + _col
                    if _vs is not None:
                        _vstarts.add(_vs)
                        _plain_line = False
                        i = _vs
                    else:
                        i += 1
                    continue
            if _walked:
                if _vnode and _vnode[0] not in '{[' and _vnode[0] not in '"\'':
                    state['plain'] = raw_indent + _parent
                    return
                if _vnode in ('', '!', '&'):
                    state['last'] = raw_indent + _parent
                i += 1
                continue
            state['plain'] = raw_indent + node_off
            return
        i += 1
    if state['depth'] == 0 and not (state['in_single'] or state['in_double']) \
            and not colon_seen and not _started_in_quote \
            and not _started_in_flow:
        node = _strip_properties(_flow_strip_comments(text)).strip()
        if re.fullmatch(r'(?:-\s+)*-\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                        r'(?:\?\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                        r'(?:(?:-\s+)*-\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*)?)?'
                        r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', node):
            if qmark and qpos is not None:
                _bbase = last_dash if last_dash is not None \
                    and last_dash > qpos else qpos
            else:
                _bbase = last_dash if last_dash is not None else node_off
            state['block'] = raw_indent + _bbase
            return
        if re.fullmatch(r'(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                        r'(?:\?\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                        r'(?:(?:-\s+)*-\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*)?)?'
                        r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', node):
            if last_dash is not None:
                state['block'] = raw_indent + last_dash
            elif qmark and qpos is not None:
                state['block'] = raw_indent + qpos
            else:
                state['block'] = _prev_last if _prev_last is not None \
                    else raw_indent + node_off
            return
        if qmark and qpos is not None:
            _qbase = last_dash if last_dash is not None \
                and last_dash > qpos else qpos
            _rest = _strip_properties(
                _flow_strip_comments(text[_qbase + 1:])).strip()
            if _rest and _rest not in ('-', '!', '&') \
                    and _rest[0] not in '{[' and _rest[0] not in '"\'':
                state['plain'] = raw_indent + _qbase
        if node and node[0] not in '{[' and node != '-' and not qmark \
                and not _is_property_only(text):
            if last_dash is not None:
                _drest = _strip_properties(
                    _flow_strip_comments(text[last_dash + 1:])).strip()
                if _drest and _drest not in ('-', '!', '&') \
                        and _drest[0] not in '{[' and _drest[0] not in '"\'':
                    state['plain'] = raw_indent + last_dash
            elif not is_header and _prev_last is not None:
                state['plain'] = _prev_last
            else:
                state['plain'] = raw_indent + node_off


def _quote_closed(text):
    if not text or text[0] not in '"\'':
        return False
    q = text[0]
    k = 1
    while k < len(text):
        if q == '"' and text[k] == '\\':
            k += 2
            continue
        if text[k] == q:
            if q == "'" and text[k + 1:k + 2] == "'":
                k += 2
                continue
            return True
        k += 1
    return False


def _root_indent(text):
    for line in text.split('\n'):
        if line.strip() and not line.lstrip().startswith('#') \
                and not line.lstrip().startswith('%') \
                and not _is_property_only(line):
            _marker = _flow_strip_comments(line).strip()
            if _marker == '---' or (_marker.startswith('--- ')
                                    and not _strip_properties(
                                        _marker[3:]).strip()):
                continue
            return len(line) - len(line.lstrip())
    return 0


def _root_fields(text):
    lines = text.split('\n')
    for line in lines:
        if line.strip() and not line.lstrip().startswith('#') \
                and not line.lstrip().startswith('%') \
                and not _is_property_only(line):
            _marker = _flow_strip_comments(line).strip()
            if _marker == '---' or (_marker.startswith('--- ')
                                    and not _strip_properties(
                                        _marker[3:]).strip()):
                continue
            _content = line.lstrip()
            if _content.startswith('---') and _content[3:4] in (' ', '\t'):
                _content = _content[3:].lstrip(' \t')
            _first = _strip_properties(_flow_strip_comments(_content)).strip()
            if _first.startswith('{'):
                _joined = _first
                _idx = lines.index(line) + 1
                while _flow_brace_depth(_flow_strip_comments(_joined)) > 0 \
                        and _idx < len(lines):
                    _joined += '\n' + lines[_idx].strip()
                    _idx += 1
                return {key: (val, []) for key, val in _flow_mapping(
                    _flow_strip_comments(_joined)).items()}
            break
    return _workflow_fields(lines, _root_indent(text))


def _run_key_matches(text):
    text = text.strip()
    if text.startswith('#'):
        text = text[1:].lstrip()
    if text.startswith('- '):
        text = text[2:].lstrip()
    if text.startswith('? '):
        text = text[2:].lstrip()
    text = _strip_properties(text)
    if text[:1] in ('"', "'"):
        return _field_key_value(text)[0] == 'run'
    return re.match(r'run\s*:(?=\s|$)', text) is not None


def _run_key_scope(line):
    if not line.strip().startswith('#') and _run_key_matches(line):
        return 'line'
    stripped = _flow_strip_comments(line)
    if len(stripped) < len(line) \
            and _run_key_matches(line[len(stripped):]):
        return 'comment'
    return None


def _is_run_key_line(line):
    return _run_key_scope(line) is not None


def _run_key_column(line):
    stripped = line.strip()
    base = len(line) - len(line.lstrip())
    text = stripped
    if text.startswith('#'):
        text = text[1:].lstrip()
    if text.startswith('- '):
        text = text[2:].lstrip()
    if text.startswith('? '):
        text = text[2:].lstrip()
    text = _strip_properties(text)
    return base + (len(stripped) - len(text))


def _is_mapping_key_line(line):
    text = line.strip()
    if not text or text.startswith('#'):
        return False
    if text.startswith('- '):
        text = text[2:].lstrip()
    text = _strip_properties(text)
    if text[:1] in ('{', '['):
        return True
    if text == '?' or text.startswith('? '):
        return True
    if text[:1] in ('"', "'"):
        return re.match(r'"(?:\\.|[^"\\])*"\s*:(?=\s|$)|\'(?:\'\'|[^\'])*\'\s*:(?=\s|$)',
                        text) is not None
    key, sep, rest = text.partition(':')
    return bool(sep) and re.fullmatch(r'[\w.-]+', key.strip()) is not None \
        and (not rest or rest[0] in ' \t')


def _workflow_jobs(text):
    text = text.removeprefix('\ufeff')
    workflow = _root_fields(text)
    jobs_value, jobs = workflow.get('jobs', ('', []))
    _jobs_value = _strip_properties(_flow_strip_comments(jobs_value)).strip()
    if _jobs_value.startswith('*'):
        raise ValueError(f'unsupported alias jobs value: {_jobs_value[:60]}')
    if not _jobs_value:
        for _line in jobs:
            if _line.strip() and not _line.lstrip().startswith('#') \
                    and not _is_property_only(_line):
                if _line.strip().startswith('*'):
                    raise ValueError(
                        f'unsupported alias jobs value: {_line.strip()[:60]}')
                break
    _flow_start = None
    if _jobs_value.startswith('{'):
        _flow_start = -1
    else:
        for _li, _line in enumerate(jobs):
            if _line.strip() and not _line.lstrip().startswith('#') \
                    and not _is_property_only(_line):
                if _strip_properties(_line.strip()).startswith('{'):
                    _flow_start = _li
                break
    if _flow_start is not None:
        if _flow_start == -1:
            _joined = _jobs_value
            _idx = 0
        else:
            _joined = _strip_properties(jobs[_flow_start].strip())
            _idx = _flow_start + 1
        while _flow_brace_depth(_flow_strip_comments(_joined)) > 0 \
                and _idx < len(jobs):
            _joined += '\n' + jobs[_idx].strip()
            _idx += 1
        for job, val in _flow_mapping(
                _flow_strip_comments(_joined)).items():
            if job.startswith('*'):
                raise ValueError(f'unsupported alias job key: {job}')
            yield job, (val, [])
        if any(line.strip() and not line.lstrip().startswith('#')
               for line in jobs[_idx:]):
            raise ValueError('unsupported content after flow jobs mapping')
        return
    _substantive = [line for line in jobs
                    if line.strip() and not line.lstrip().startswith('#')
                    and not _is_property_only(line)]
    _key_indent = 2
    if _substantive:
        _key_indent = len(_substantive[0]) - len(_substantive[0].lstrip())
        _state = _boundary_state()
        _pending_q = False
        for line in jobs:
            _indent = len(line) - len(line.lstrip()) if line.strip() else None
            _inside = _state['in_single'] or _state['in_double'] \
                or _state['depth'] > 0 \
                or (_state['block'] is not None
                    and (_indent is None or _indent > _state['block'])) \
                or (_state['plain'] is not None
                    and (_indent is None or _indent > _state['plain']))
            if not _inside and _indent == _key_indent \
                    and (re.match(r'\*[^ \t]*\s*:', line.strip())
                         or re.match(r'\?\s+\*[^ \t]*\s*(?:[:#].*)?$',
                                     line.strip())):
                raise ValueError(
                    f'unsupported alias job key: {line.strip()[:60]}')
            if not _inside and _pending_q and line.strip() \
                    and not line.lstrip().startswith('#'):
                if re.match(r'\*[^ \t:]*\s*(?:#.*)?$', line.strip()):
                    raise ValueError(
                        f'unsupported alias job key: {line.strip()[:60]}')
                _pending_q = False
            if not _inside and _indent == _key_indent \
                    and re.fullmatch(r'\?(\s+#.*)?', line.strip()):
                _pending_q = True
            _boundary_feed(_state, line, _key_indent, False)
    yield from _workflow_fields(jobs, _key_indent).items()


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
    return _strip_properties(_flow_strip_comments(line.strip())).strip() in ('', '!', '&')


def _after_properties(text, p):
    while True:
        while p < len(text) and text[p] in ' \t':
            p += 1
        if p >= len(text) or text[p] not in '!&':
            return p
        if text[p] == '!' and text[p + 1:p + 2] == '<':
            gt = text.find('>', p + 2)
            p = len(text) if gt == -1 else gt + 1
        else:
            while p < len(text) and text[p] not in ' \t':
                p += 1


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
                    _cand = lines[j].strip()
                    if not (_cand == '?' or _cand.startswith('? ')) \
                            and len(lines[j]) - len(lines[j].lstrip()) > indent:
                        key_text = _strip_properties(
                            _strip_run_comment(lines[j].strip())).strip()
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
                    key_text += '\n' + lines[j]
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
                        line += '\n' + cand_line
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
                            line += '\n' + cand_line
            if scan_value[:1] in ('{', '['):
                probe = scan_value
                j = start
                while _flow_brace_depth(_flow_strip_comments(probe)) > 0 and j + 1 < len(cleaned):
                    j += 1
                    line += '\n' + cleaned[j]
                    probe += '\n' + cleaned[j]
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
                    line += '\n' + cleaned[j]
                    probe += '\n' + cleaned[j]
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
        elif start is not None and _strip_properties(lines[start].strip()).startswith('*'):
            value = _strip_properties(lines[start].strip())
    if value.startswith('*'):
        raise ValueError(f'unsupported alias env value: {value[:60]}')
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


def _field_scalar(fields, name):
    value, lines = fields.get(name, ('', []))
    value = _strip_properties(_flow_strip_comments(value)).strip()
    body = [line.strip() for line in lines
            if line.strip() and not line.lstrip().startswith('#')
            and not _is_property_only(line)]
    if re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', value):
        return ' '.join(body)
    if (not value and body
            and re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?',
                             _strip_properties(
                                 _flow_strip_comments(body[0])).strip())):
        return ' '.join(body[1:])
    if not value and body:
        return body[0]
    return value


def _shell_family(value):
    word = _strip_properties(_flow_strip_comments(value)).strip() \
        .strip('"').strip("'").lower()
    if not word:
        return ''
    first = word.split()[0].replace('\\', '/').rsplit('/', 1)[-1]
    if first.endswith('.exe'):
        first = first[:-4]
    if first in ('bash', 'sh'):
        return 'bash'
    if first in ('pwsh', 'powershell'):
        return 'pwsh'
    return first


def _defaults_shell(fields):
    if 'defaults' not in fields:
        return ''
    value, lines = fields['defaults']
    value = _strip_properties(_flow_strip_comments(value)).strip()
    if value.startswith('{'):
        pairs = _flow_mapping(_flow_strip_comments(value))
        run_value = pairs.get('run', '').strip()
        if run_value.startswith('{'):
            inner = _flow_mapping(_flow_strip_comments(run_value))
            return _shell_family(inner.get('shell', ''))
        return ''
    substantive = [len(line) - len(line.lstrip()) for line in lines
                   if line.strip() and not line.lstrip().startswith('#')
                   and not _is_property_only(line)]
    if not substantive:
        return ''
    sub = _workflow_fields(lines, substantive[0])
    if 'run' not in sub:
        return ''
    run_value, run_lines = sub['run']
    run_value = _strip_properties(_flow_strip_comments(run_value)).strip()
    if run_value.startswith('{'):
        inner = _flow_mapping(_flow_strip_comments(run_value))
        return _shell_family(inner.get('shell', ''))
    sub_indents = [len(line) - len(line.lstrip()) for line in run_lines
                   if line.strip() and not line.lstrip().startswith('#')
                   and not _is_property_only(line)]
    if not sub_indents:
        return ''
    inner = _workflow_fields(run_lines, sub_indents[0])
    if 'shell' not in inner:
        return ''
    return _shell_family(_field_scalar(inner, 'shell'))


def _ends_quoted_key(raw):
    if not re.search(r'["\']\s*:\s*$', raw):
        return False
    start = 0
    in_single = False
    in_double = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_double:
            if ch == '\\':
                i += 1
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if raw[i + 1:i + 2] == "'":
                    i += 1
                else:
                    in_single = False
        elif ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == '\n':
            start = i + 1
        elif ch == '{' and _at_scalar_start(list(raw[:i]) + [ch]):
            start = i + 1
        i += 1
    token = raw[start:].lstrip(' \t')
    if token.startswith('- '):
        token = token[2:].lstrip(' \t')
    token = _strip_properties(token)
    if token[:1] not in ('"', "'"):
        return False
    return _quoted_key(token) is not None


def _ends_key_colon(text):
    if not text.endswith(':'):
        return False
    if _ends_quoted_key(text):
        return True
    head = text[:-1].rstrip()
    brace = head.find('{')
    if brace >= 0:
        lead = head[:brace].split()
        if lead and lead[0] == '-':
            lead = lead[1:]
        if all(token.startswith('&') or token.startswith('!')
               or token in ('{', '[') for token in lead):
            return True
    token = head[max(head.rfind('{'), head.rfind('['),
                     head.rfind(','), head.rfind('\n')) + 1:].strip()
    if token.startswith('- '):
        token = token[2:].strip()
    token = _strip_properties(token)
    if token[:1] in ('"', "'"):
        return _quoted_key(token + ':') is not None
    return re.match(r'^[^\s:"\']+$', token) is not None


def _at_scalar_start(buf):
    raw = ''.join(buf)
    prefix = raw.strip()
    if not prefix:
        return True
    if prefix == '-':
        return raw[-1:].isspace()
    if prefix[-1] in '{[':
        before = raw.rstrip()[:-1]
        if not before.strip() or _at_scalar_start(before):
            return True
        if before[-1].isspace():
            head = before.rstrip()
            if _at_scalar_start(head) or _ends_key_colon(head):
                return True
        if before[-1] == ':':
            head = before.rstrip()
            brace = head.find('{')
            if brace >= 0:
                lead = head[:brace].split()
                if lead and lead[0] == '-':
                    lead = lead[1:]
                if all(token.startswith('&') or token.startswith('!')
                       or token in ('{', '[') for token in lead):
                    return True
            if _ends_quoted_key(head):
                return True
    if re.search(r':\s+$', raw) is not None:
        return True
    if _ends_quoted_key(raw):
        return True
    if not raw[-1:].isspace():
        return False
    tokens = prefix.split()
    while tokens:
        if tokens[0] == '-':
            tokens = tokens[1:]
        elif tokens[0][:1] in ('{', '['):
            tokens[0] = tokens[0][1:]
            if not tokens[0]:
                tokens = tokens[1:]
        elif tokens[0].startswith('&') or tokens[0].startswith('!'):
            tokens = tokens[1:]
        else:
            break
    if not tokens:
        return True
    if all(token.startswith('&') or token.startswith('!')
           for token in tokens):
        return True
    stripped = 0
    attached_stripped = False
    while tokens:
        last = tokens[-1]
        if last.endswith((':', '"', "'")):
            break
        attached = re.search(r':(&[^:\s"\']+|![^:\s"\']+)$', last)
        if attached:
            tokens[-1] = last[:attached.start() + 1]
            stripped += 1
            attached_stripped = True
            continue
        if last.startswith('&') or last.startswith('!'):
            tokens = tokens[:-1]
            stripped += 1
            continue
        break
    if not stripped:
        return False
    if not tokens:
        return True
    head = ' '.join(tokens)
    if head == '-' or _at_scalar_start(head):
        return True
    if _ends_quoted_key(head):
        return True
    if attached_stripped:
        return False
    if head.endswith(':'):
        token = head[:-1].rstrip()
        token = token[max(token.rfind('{'), token.rfind('['),
                          token.rfind(','), token.rfind('\n')) + 1:].strip()
        if token.startswith('- '):
            token = token[2:].strip()
        token = _strip_properties(token)
        return re.match(r'^[^\s:"\']+$', token) is not None
    return False


def _label_items(text):
    items = []
    buf = []
    in_single = False
    in_double = False
    depth = 0
    item_start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if in_double:
            buf.append(ch)
            if ch == '\\' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 1
                else:
                    in_single = False
        elif ch == '"' and _at_scalar_start(buf):
            in_double = True
            buf.append(ch)
        elif ch == "'" and _at_scalar_start(buf):
            in_single = True
            buf.append(ch)
        elif ch == '\n':
            folded = depth > 0
            if folded:
                buf.append(' ')
            buf_text = ''.join(buf)
            indicator = re.search(
                r'[|>](?:[+-][1-9]?|[1-9][+-]?)?\s*$', buf_text)
            header = False
            bare_header = False
            if (indicator is not None
                    and (indicator.start() == 0
                         or buf_text[indicator.start() - 1].isspace())):
                head = buf_text[:indicator.start()].rstrip()
                lead = head.split()
                has_marker = bool(lead) and lead[0] == '-'
                if has_marker:
                    lead = lead[1:]
                key_head = head.split()
                attached_stripped = False
                while key_head:
                    last = key_head[-1]
                    if last.endswith((':', '"', "'")):
                        break
                    attached = re.search(
                        r':(&[^:\s"\']+|![^:\s"\']+)$', last)
                    if attached:
                        key_head[-1] = last[:attached.start() + 1]
                        attached_stripped = True
                    elif last.startswith('&') or last.startswith('!'):
                        key_head = key_head[:-1]
                    else:
                        break
                key_verified = (
                    _ends_quoted_key(' '.join(key_head))
                    if attached_stripped
                    else _ends_key_colon(' '.join(key_head)))
                if (not lead
                        or all(token.startswith('&')
                               or token.startswith('!')
                               for token in lead)
                        or key_verified):
                    header = True
                    bare_header = not has_marker and not key_verified
            block_done = False
            if header and depth == 0:
                items.append((''.join(buf), False))
                buf = []
                block_done = True
                line_begin = text.rfind('\n', 0, item_start) + 1
                seg_end = text.find('\n', line_begin)
                if seg_end < 0:
                    seg_end = len(text)
                seg = text[line_begin:seg_end]
                own_indent = len(seg) - len(seg.lstrip())
                threshold = own_indent if bare_header else own_indent + 1
                pos = i + 1
                body = []
                ends = []
                last_end = pos
                append_end = pos
                while pos <= len(text):
                    end = text.find('\n', pos)
                    if end < 0:
                        end = len(text)
                    line = text[pos:end]
                    if not line.strip(' '):
                        body.append(line)
                        ends.append(end)
                        pos = end + 1
                        append_end = pos
                        continue
                    if len(line) - len(line.lstrip(' ')) >= threshold:
                        body.append(line)
                        ends.append(end)
                        pos = end + 1
                        last_end = pos
                        append_end = pos
                        continue
                    break
                digit = re.search(r'[1-9]', indicator.group(0))
                first = next((raw for raw in body if raw.strip(' ')), None)
                if first is None:
                    structural = own_indent
                elif digit:
                    structural = own_indent + int(digit.group(0))
                else:
                    structural = len(first) - len(first.lstrip(' '))
                contents = []
                for raw_line in body:
                    if not raw_line.strip(' '):
                        if len(raw_line) > structural:
                            contents.append(' ' * (len(raw_line) - structural))
                        else:
                            contents.append('')
                        continue
                    line_indent = len(raw_line) - len(raw_line.lstrip(' '))
                    if line_indent >= structural:
                        contents.append(raw_line[structural:])
                    else:
                        contents.append(raw_line.lstrip(' '))
                while contents and not contents[-1]:
                    contents.pop()
                    ends.pop()
                if contents:
                    content_end = ends[-1]
                    if indicator.group(0).startswith('>'):
                        parts = []
                        pending = 0
                        started = False
                        prev_more = False
                        for entry in contents:
                            if not entry:
                                pending += 1
                                continue
                            more = entry.startswith((' ', '\t'))
                            if started:
                                if pending and (prev_more or more):
                                    parts.append('\n' * (pending + 1))
                                elif pending:
                                    parts.append('\n' * pending)
                                elif prev_more or more:
                                    parts.append('\n')
                                else:
                                    parts.append(' ')
                            else:
                                parts.append('\n' * pending)
                                started = True
                            parts.append(entry)
                            prev_more = more
                            pending = 0
                        value = ''.join(parts)
                    else:
                        value = '\n'.join(contents)
                    source_breaks = text[content_end:append_end].count('\n') \
                        if content_end is not None else 0
                    if '+' in indicator.group(0):
                        value += '\n' * source_breaks
                    elif '-' not in indicator.group(0):
                        value += '\n' if source_breaks else ''
                    items.append((value, True))
                    i = last_end - 1
                    item_start = last_end
                else:
                    item_start = i + 1
            if not block_done and depth == 0 and buf_text.strip() and not header:
                line_start = i + 1
                next_line = None
                stripped = ''
                while line_start <= len(text):
                    line_end = text.find('\n', line_start)
                    if line_end < 0:
                        line_end = len(text)
                    next_line = text[line_start:line_end]
                    stripped = next_line.lstrip()
                    if stripped or line_end == len(text):
                        break
                    line_start = line_end + 1
                candidate = _strip_properties(stripped)
                foldable = (stripped
                            and not (candidate[:1] in ('"', "'")
                                     and _quoted_key(candidate) is not None)
                            and re.match(r'^[^\s:\'"]+\s*:(\s|$)',
                                         candidate) is None)
                if stripped == '-' or stripped.startswith('- '):
                    line_begin = text.rfind('\n', 0, item_start) + 1
                    seg_end = text.find('\n', line_begin)
                    if seg_end < 0:
                        seg_end = len(text)
                    seg = text[line_begin:seg_end]
                    marker_match = re.match(r'^( *)-(?: |$)', seg)
                    cand_indent = len(next_line) - len(stripped)
                    if marker_match is not None:
                        foldable = (foldable
                                    and cand_indent
                                    > len(marker_match.group(1)))
                    else:
                        own_indent = len(seg) - len(seg.lstrip())
                        buf_content = _strip_properties(buf_text.lstrip())
                        while buf_content[:1] in ('{', '['):
                            buf_content = buf_content[1:].lstrip()
                        key_end = None
                        key_match = re.match(
                            r'^[^\s:\'"]+\s*:(?=\s|$)', buf_content)
                        if key_match is not None:
                            key_end = key_match.end()
                        elif (buf_content[:1] in ('"', "'")
                                and _quoted_key(buf_content) is not None):
                            quote = buf_content[0]
                            j = 1
                            while j < len(buf_content):
                                ch = buf_content[j]
                                if quote == '"' and ch == '\\':
                                    j += 2
                                    continue
                                if ch == quote:
                                    if (quote == "'"
                                            and buf_content[j + 1:j + 2]
                                            == "'"):
                                        j += 2
                                        continue
                                    break
                                j += 1
                            rest = buf_content[j + 1:].lstrip()
                            if rest.startswith(':'):
                                key_end = len(buf_content) - len(rest) + 1
                        if key_end is None:
                            foldable = (foldable and bool(buf_content)
                                        and cand_indent >= own_indent)
                        elif _strip_properties(
                                buf_content[key_end:].strip()):
                            foldable = (foldable
                                        and cand_indent > own_indent)
                        else:
                            foldable = False
                if foldable:
                    buf.append(' ')
                    i = (line_start + len(next_line)
                         - len(stripped) - 1)
                    folded = True
            if not block_done and not folded:
                items.append((''.join(buf), False))
                buf = []
                item_start = i + 1
        elif ch == '[' and _at_scalar_start(buf + [ch]):
            depth += 1
            items.append((''.join(buf), False))
            buf = []
            item_start = i + 1
        elif ch == ']' and depth > 0:
            depth -= 1
            items.append((''.join(buf), False))
            buf = []
            item_start = i + 1
        elif ch == ',' and depth > 0:
            items.append((''.join(buf), False))
            buf = []
            item_start = i + 1
        elif ch == '{' and _at_scalar_start(buf + [ch]):
            depth += 1
            buf.append(ch)
        elif ch == '}' and depth > 0:
            depth -= 1
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    items.append((''.join(buf), False))
    return items


def _quoted_key(item):
    quote = item[0]
    i = 1
    while i < len(item):
        ch = item[i]
        if quote == '"' and ch == '\\':
            i += 2
            continue
        if ch == quote:
            if quote == "'" and item[i + 1:i + 2] == "'":
                i += 2
                continue
            break
        i += 1
    else:
        return None
    rest = item[i + 1:].lstrip(' \t')
    if rest.startswith(':'):
        return item[1:i], rest[1:].strip()
    return None


_DOUBLE_QUOTED_ESCAPES = {
    '0': '\0', 'a': '\a', 'b': '\b', 't': '\t', 'n': '\n', 'v': '\v',
    'f': '\f', 'r': '\r', 'e': '\x1b', '"': '"', '/': '/', '\\': '\\',
    'N': '\x85', '_': '\xa0', 'L': '\u2028', 'P': '\u2029',
}


def _yaml_unquote(text):
    if len(text) < 2 or text[0] != text[-1] or text[0] not in ('"', "'"):
        return text
    body = text[1:-1]
    if text[0] == "'":
        return body.replace("''", "'")
    decoded = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != '\\' or index + 1 >= len(body):
            decoded.append(char)
            index += 1
            continue
        nxt = body[index + 1]
        if nxt in _DOUBLE_QUOTED_ESCAPES:
            decoded.append(_DOUBLE_QUOTED_ESCAPES[nxt])
            index += 2
            continue
        width = {'x': 2, 'u': 4, 'U': 8}.get(nxt)
        digits = body[index + 2:index + 2 + width] if width else ''
        if width and len(digits) == width \
                and all(c in '0123456789abcdefABCDEF' for c in digits) \
                and int(digits, 16) <= 0x10FFFF:
            decoded.append(chr(int(digits, 16)))
            index += 2 + width
            continue
        decoded.append(char)
        index += 1
    return ''.join(decoded)


def _runner_shell(fields):
    value, lines = fields.get('runs-on', ('', []))
    text = (_flow_strip_comments(value) + '\n'
            + '\n'.join(_flow_strip_comments(line) for line in lines))
    if '${{' in text:
        return ''
    labels = []
    scope = None
    body_bash = False
    body_pwsh = False
    flow_depth = 0

    def _structural(item):
        nonlocal flow_depth
        item = item.strip()
        while item.startswith('{'):
            flow_depth += 1
            item = item[1:].strip()
        while item.endswith('}') and flow_depth > 0:
            flow_depth -= 1
            item = item[:-1].strip()
        return item

    for item, opaque in _label_items(text):
        if opaque:
            item = item.lower()
            if scope is not None and scope != 'labels':
                continue
            if item.strip() == 'linux':
                body_bash = True
            elif 'ubuntu' in item or 'macos' in item:
                body_bash = True
            elif 'windows' in item:
                body_pwsh = True
            continue
        item = item.strip()
        if item.startswith('- '):
            item = item[2:].strip()
        item = _structural(item)
        item = _structural(_strip_properties(item))
        item = _strip_properties(item)
        if item.startswith(('"', "'")):
            quoted = _quoted_key(item)
            if quoted is not None:
                scope = _yaml_unquote(
                    item[0] + quoted[0] + item[0]).lower()
                if scope != 'labels':
                    continue
                item = quoted[1]
            elif scope is not None and scope != 'labels':
                continue
        else:
            key = re.match(r'^([^:\s]+)\s*:(?:\s+|$)', item)
            if key:
                scope = key.group(1).lower()
                if scope != 'labels':
                    continue
                item = item[key.end():]
            elif scope is not None and scope != 'labels':
                continue
        item = _strip_properties(item).strip()
        if len(item) >= 2 and item[0] == item[-1] and item[0] in ('"', "'"):
            item = _yaml_unquote(item)
        item = item.lower()
        if item:
            labels.append(item)
    if any(item == 'linux' or item == 'ubuntu' or item.startswith('ubuntu-')
           or item == 'macos' or item.startswith('macos-')
           for item in labels) or body_bash:
        return 'bash'
    if any(item == 'windows' or item.startswith('windows-')
           for item in labels) or body_pwsh:
        return 'pwsh'
    return ''


def _runner_family(fields):
    if _runner_shell(fields) == 'pwsh':
        return 'windows'
    value, lines = fields.get('runs-on', ('', []))
    kept = []
    body_indent = None
    for raw in (value + '\n' + '\n'.join(lines)).split('\n'):
        indent = len(raw) - len(raw.lstrip())
        if body_indent is not None:
            if not raw.strip() or indent > body_indent:
                kept.append(raw)
                continue
            body_indent = None
        line = _flow_strip_comments(raw)
        kept.append(line)
        indicator = re.search(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?\s*$', line)
        if indicator is not None and (indicator.start() == 0
                                      or line[indicator.start() - 1].isspace()):
            body_indent = indent
    text = '\n'.join(kept)
    exact_linux = False
    exact_macos = False
    prefix_linux = False
    prefix_macos = False

    def _classify(candidate):
        nonlocal exact_linux, exact_macos, prefix_linux, prefix_macos
        candidate = candidate.lower()
        if candidate in ('linux', 'ubuntu'):
            exact_linux = True
        elif candidate == 'macos':
            exact_macos = True
        elif candidate.startswith('ubuntu-'):
            prefix_linux = True
        elif candidate.startswith('macos-'):
            prefix_macos = True

    scope = None
    flow_depth = 0
    for item, opaque in _label_items(text):
        if opaque:
            if scope is not None and scope != 'labels':
                continue
            _classify(item)
            continue
        item = item.strip()
        if item.startswith('- '):
            item = item[2:].strip()
        item = _strip_properties(item).strip()
        while item.startswith('{'):
            flow_depth += 1
            item = item[1:].strip()
        while item.endswith('}') and flow_depth > 0:
            flow_depth -= 1
            item = item[:-1].strip()
        item = _strip_properties(item).strip()
        candidate = item
        keyed = False
        if item.startswith(('"', "'")):
            quoted = _quoted_key(item)
            if quoted is not None:
                keyed = True
                scope = _yaml_unquote(
                    item[0] + quoted[0] + item[0]).lower()
                if scope != 'labels':
                    continue
                candidate = quoted[1].strip()
        else:
            key = re.match(r'^([^:\s]+)\s*:\s+(\S.*)$', item)
            if key:
                keyed = True
                scope = key.group(1).lower()
                if scope != 'labels':
                    continue
                candidate = key.group(2).strip()
            else:
                bare = re.match(r'^([^:\s]+)\s*:\s*$', item)
                if bare:
                    scope = bare.group(1).lower()
                    continue
        if not keyed and scope is not None and scope != 'labels':
            continue
        candidate = candidate.strip().strip('{}[],').strip()
        candidate = _strip_properties(candidate).strip()
        if len(candidate) >= 2 and candidate[0] == candidate[-1] \
                and candidate[0] in ('"', "'"):
            candidate = _yaml_unquote(candidate)
        _classify(candidate)
    if exact_linux:
        return 'linux'
    if exact_macos:
        return 'macos'
    if prefix_linux:
        return 'linux'
    if prefix_macos:
        return 'macos'
    return ''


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
    flow_plain = False
    vstarts = set()
    vcolons = set()
    propspans = []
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
        if not flow_plain and ch in '!&*' and _is_property_position(text, i) \
                and not (ch == '!' and text[i + 1:i + 2] == '<'):
            j = i
            while j < len(text) and text[j] not in ' \t[]{},:':
                j += 1
            propspans.append((i, j))
            vstarts.add(_after_properties(text, j))
            if j < len(text) and text[j] == ':':
                vcolons.add(j)
                vstarts.add(_after_properties(text, j + 1))
        if ch == '"' and not flow_plain and (i in vstarts or _quote_opens(text, i)):
            in_double = True
            flow_plain = False
        elif ch == "'" and not flow_plain and (i in vstarts or _quote_opens(text, i)):
            in_single = True
            flow_plain = False
        elif ch in '{[':
            depth += 1
            flow_plain = False
        elif ch in '}]':
            depth -= 1
            flow_plain = False
        if ch == ',':
            flow_plain = False
        elif ch == ':' and (i in vcolons or not flow_plain
                            or text[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r')):
            flow_plain = False
        elif ch == '?' and not flow_plain \
                and text[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r'):
            flow_plain = False
        elif ch not in ' \t\n\r"\'[]{}' and not any(a <= i < b for a, b in propspans):
            flow_plain = True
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
    vstarts = set()
    vcolons = set()
    propspans = []
    flow_plain = False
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
        if not flow_plain and ch in '!&*' and _is_property_position(inner, i) \
                and not (ch == '!' and inner[i + 1:i + 2] == '<'):
            j = i
            while j < len(inner) and inner[j] not in ' \t[]{},:':
                j += 1
            propspans.append((i, j))
            vstarts.add(_after_properties(inner, j))
            if j < len(inner) and inner[j] == ':':
                vcolons.add(j)
                vstarts.add(_after_properties(inner, j + 1))
        if ch == '"' and not flow_plain and (i in vstarts or _quote_opens(inner, i)):
            in_double = True
            flow_plain = False
        elif ch == "'" and not flow_plain and (i in vstarts or _quote_opens(inner, i)):
            in_single = True
            flow_plain = False
        elif ch in '{[':
            depth += 1
            flow_plain = False
        elif ch in '}]':
            depth -= 1
            flow_plain = False
        if ch == ',':
            flow_plain = False
        elif ch == ':' and (i in vcolons or not flow_plain
                            or inner[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r')):
            flow_plain = False
        elif ch == '?' and not flow_plain \
                and inner[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r'):
            flow_plain = False
        elif ch not in ' \t\n\r"\'[]{}' and not any(a <= i < b for a, b in propspans):
            flow_plain = True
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
    _closed = set()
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
                _closed.add(i)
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
                _closed.add(i)
            i += 1
            continue
        if ch == '!' and i + 1 < len(text) and text[i + 1] == '<' and _is_property_position(''.join(out), len(''.join(out))):
            end = text.find('>', i + 2)
            end = len(text) if end == -1 else end + 1
            out.append(text[i:end])
            i = end
            continue
        if ch == '#' and (i == 0 or text[i - 1] in ' \t\n,{}[]'
                          or (i - 1) in _closed):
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


def _flow_sequence_items(value):
    inner = value[1:-1].strip()
    if not inner:
        return []
    items = []
    depth = 0
    in_single = False
    in_double = False
    vstarts = set()
    vcolons = set()
    propspans = []
    flow_plain = False
    start = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_double:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                if inner[i + 1:i + 2] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == '!' and i + 1 < len(inner) and inner[i + 1] == '<' and _is_property_position(inner, i):
            end = inner.find('>', i + 2)
            i = len(inner) if end == -1 else end + 1
            continue
        if not flow_plain and ch in '!&*' and _is_property_position(inner, i) \
                and not (ch == '!' and inner[i + 1:i + 2] == '<'):
            j = i
            while j < len(inner) and inner[j] not in ' \t[]{},:':
                j += 1
            propspans.append((i, j))
            vstarts.add(_after_properties(inner, j))
            if j < len(inner) and inner[j] == ':':
                vcolons.add(j)
                vstarts.add(_after_properties(inner, j + 1))
        if ch == '"' and not flow_plain and (i in vstarts or _quote_opens(inner, i)):
            in_double = True
            flow_plain = False
        elif ch == "'" and not flow_plain and (i in vstarts or _quote_opens(inner, i)):
            in_single = True
            flow_plain = False
        elif ch in '{[':
            depth += 1
            flow_plain = False
        elif ch in '}]':
            depth -= 1
            flow_plain = False
        elif ch == ',' and depth == 0:
            items.append(inner[start:i].strip())
            start = i + 1
        if ch == ',':
            flow_plain = False
        elif ch == ':' and (i in vcolons or not flow_plain
                            or inner[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r')):
            flow_plain = False
        elif ch == '?' and not flow_plain \
                and inner[i + 1:i + 2] in ('', ' ', '\t', '\n', '\r'):
            flow_plain = False
        elif ch not in ' \t\n\r"\'[]{}' and not any(a <= i < b for a, b in propspans):
            flow_plain = True
        i += 1
    _tail = inner[start:].strip()
    if _tail:
        items.append(_tail)
    return items


def _lines_content_tail(lines, tail):
    end = len(lines)
    while end > 0 and (not lines[end - 1].strip()
                       or lines[end - 1].lstrip().startswith('#')):
        end -= 1
    return end >= len(tail) and lines[end - len(tail):end] == list(tail)


def _workflow_steps(text):
    text = text.removeprefix('\ufeff')
    steps = []
    workflow = _root_fields(text)
    workflow_env = _workflow_env(workflow, _root_indent(text) + 2)
    _jobs = list(_workflow_jobs(text))
    _last_job = _jobs[-1][0] if _jobs else None
    for job, (job_value, job_lines) in _jobs:
        _field_indent = 4
        fields = {}
        _job_value = _strip_properties(
            _flow_strip_comments(job_value)).strip()
        if _job_value.startswith('*'):
            raise ValueError(f'unsupported alias job value: {job}')
        if not _job_value:
            for _line in job_lines:
                if _line.strip() and not _line.lstrip().startswith('#') \
                        and not _is_property_only(_line):
                    if re.match(r'\*[^ \t:]*\s*(?:#.*)?$', _line.strip()):
                        raise ValueError(
                            f'unsupported alias job value: {job}')
                    break
        _flow_start = None
        if _job_value.startswith('{'):
            _flow_start = -1
        else:
            for _li, _line in enumerate(job_lines):
                if _line.strip() and not _line.lstrip().startswith('#') \
                        and not _is_property_only(_line):
                    if _strip_properties(_line.strip()).startswith('{'):
                        _flow_start = _li
                    break
        if _flow_start is not None:
            if _flow_start == -1:
                _joined = _job_value
                _idx = 0
            else:
                _joined = _strip_properties(job_lines[_flow_start].strip())
                _idx = _flow_start + 1
            while _flow_brace_depth(_flow_strip_comments(_joined)) > 0 \
                    and _idx < len(job_lines):
                _joined += '\n' + job_lines[_idx].strip()
                _idx += 1
            fields = {key: (val, []) for key, val in _flow_mapping(
                _flow_strip_comments(_joined)).items()}
            if any(line.strip() and not line.lstrip().startswith('#')
                   for line in job_lines[_idx:]):
                raise ValueError(
                    f'unsupported content after flow job mapping: {job}')
        else:
            _field_lines = [line for line in job_lines
                            if line.strip() and not line.lstrip().startswith('#')
                            and not _is_property_only(line)]
            if _field_lines:
                _first = len(_field_lines[0]) - len(_field_lines[0].lstrip())
                fields = _workflow_fields(job_lines, _first)
                if fields:
                    _field_indent = _first
            if not fields:
                for _candidate in sorted({len(line) - len(line.lstrip()) for line in _field_lines}):
                    fields = _workflow_fields(job_lines, _candidate)
                    if fields:
                        _field_indent = _candidate
                        break
            _scan_indent = (len(_field_lines[0])
                            - len(_field_lines[0].lstrip())) \
                if _field_lines else _field_indent
            _state = _boundary_state()
            _pending_q = False
            for _line in job_lines:
                _ind = len(_line) - len(_line.lstrip()) if _line.strip() else None
                _inside = _state['in_single'] or _state['in_double'] \
                    or _state['depth'] > 0 \
                    or (_state['block'] is not None
                        and (_ind is None or _ind > _state['block'])) \
                    or (_state['plain'] is not None
                        and (_ind is None or _ind > _state['plain']))
                if not _inside and _ind == _scan_indent \
                        and (re.match(r'\*[^ \t]*\s*:', _line.strip())
                             or re.match(r'\?\s+\*[^ \t]*\s*(?:[:#].*)?$',
                                         _line.strip())):
                    raise ValueError(
                        f'unsupported alias field key: {_line.strip()[:60]}')
                if not _inside and _pending_q and _line.strip() \
                        and not _line.lstrip().startswith('#'):
                    if re.match(r'\*[^ \t:]*\s*(?:#.*)?$', _line.strip()):
                        raise ValueError(
                            f'unsupported alias field key: {_line.strip()[:60]}')
                    _pending_q = False
                if not _inside and _ind == _scan_indent \
                        and re.fullmatch(r'\?(\s+#.*)?', _line.strip()):
                    _pending_q = True
                _boundary_feed(_state, _line, _scan_indent, False)
        for _field_key in fields:
            if _field_key.startswith('*'):
                raise ValueError(
                    f'unsupported alias field key: {_field_key}')
        inherited = {**workflow_env, **_workflow_env(fields, _field_indent + 2)}
        env = {key: inherited[key] for key in ('PBZ_CI_CONTROLS',) if key in inherited}
        job_shell = _defaults_shell(fields) \
            or _defaults_shell(workflow) \
            or _runner_shell(fields)
        _family_fields = fields
        _ro_value, _ro_lines = fields.get('runs-on', ('', []))
        _ro_at_eof = False
        if _ro_lines and job == _last_job \
                and next(reversed(fields), None) == 'runs-on' \
                and next(reversed(workflow), None) == 'jobs':
            _jobs_lines = workflow.get('jobs', ('', []))[1]
            _ro_at_eof = _lines_content_tail(_jobs_lines, job_lines) \
                and _lines_content_tail(job_lines, _ro_lines)
        if _ro_lines and _ro_lines[-1] != '' and not (
                _ro_at_eof and not text.endswith('\n')):
            _family_fields = {
                **fields, 'runs-on': (_ro_value, [*_ro_lines, ''])}
        job_runner = _runner_family(_family_fields)
        steps_value, step_lines = fields.get('steps', ('', []))
        _flow_value = _strip_properties(_flow_strip_comments(steps_value)).strip()
        if _flow_value.startswith('['):
            steps_value = _flow_value
        else:
            steps_value = _strip_properties(_strip_run_comment(steps_value)).strip()
        if steps_value in ('!', '&'):
            steps_value = ''

        def _flow_step_item(flow, body):
            while _flow_brace_depth(_flow_strip_comments(flow)) > 0 and body:
                flow += '\n' + body.pop(0)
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
                    if pairs['env'].strip().startswith('*'):
                        raise ValueError(
                            f'unsupported alias env value: {pairs["env"][:60]}')
                    flow_env = {key: _flow_scalar(value) for key, value
                                in _flow_mapping(pairs['env']).items()
                                if key == 'PBZ_CI_CONTROLS'}
                flow_run = _flow_scalar(pairs['run'])
                if flow_run.startswith('*'):
                    raise ValueError(f'unsupported alias run value: {flow_run[:60]}')
                flow_shell = _shell_family(_flow_scalar(pairs['shell'])) \
                    if 'shell' in pairs else ''
                steps.append(dict(job=job, env={**env, **flow_env}, run=flow_run,
                                  shell=flow_shell or job_shell,
                                  runner=job_runner))

        if steps_value:
            if not (steps_value.startswith('[') and steps_value.endswith(']')):
                raise ValueError(f'unsupported steps value form: {steps_value[:60]}')
            for element in _flow_sequence_items(steps_value):
                _element = _strip_properties(element).strip()
                if not _element.startswith('{'):
                    if _element and _flow_mapping('{' + _element + '}'):
                        _element = '{' + _element + '}'
                    else:
                        raise ValueError(f'unsupported flow step form: {element[:60]}')
                _flow_step_item(_element, [])
            continue
        _substantive = [(len(line) - len(line.lstrip()), line.strip()) for line in step_lines
                        if line.strip() and not line.lstrip().startswith('#')]
        _decider = next((k for k, (_, _part) in enumerate(_substantive)
                         if not _is_property_only(_part)), None)
        if _decider is not None and not (_substantive[_decider][1] == '-' or _substantive[_decider][1].startswith('- ')):
            _seen = -1
            _start = 0
            for _idx, _line in enumerate(step_lines):
                if _line.strip() and not _line.lstrip().startswith('#'):
                    _seen += 1
                    if _seen == _decider:
                        _start = _idx
                        break
            _joined = _strip_properties(_flow_strip_comments(
                '\n'.join(step_lines[_start:]))).strip()
            if _substantive[_decider][0] > _field_indent and _joined.startswith('[') and _joined.endswith(']'):
                for element in _flow_sequence_items(_joined):
                    _element = _strip_properties(element).strip()
                    if not _element.startswith('{'):
                        if _element and _flow_mapping('{' + _element + '}'):
                            _element = '{' + _element + '}'
                        else:
                            raise ValueError(f'unsupported flow step form: {element[:60]}')
                    _flow_step_item(_element, [])
                continue
            raise ValueError(f'unsupported steps value form: {_substantive[_decider][1][:60]}')
        first_item = next((line for line in step_lines
                           if line.lstrip() == '-' or line.lstrip().startswith('- ')), None)
        if first_item is None:
            continue
        item_indent = len(first_item) - len(first_item.lstrip())
        field_indent = item_indent + 2
        _raw_blocks = list(_workflow_blocks(step_lines, ' ' * item_indent + r'-(?: |$)'))
        _blocks = []
        for _header, _body in _raw_blocks:
            if _blocks and _boundary_open(_blocks[-1][2]):
                _prev_header, _prev_body, _prev_state = _blocks[-1]
                _boundary_feed(_prev_state, _header, item_indent, True)
                for _line in _body:
                    _boundary_feed(_prev_state, _line, item_indent, False)
                _blocks[-1] = (_prev_header, [*_prev_body, _header, *_body], _prev_state)
            else:
                _state = _boundary_state()
                _boundary_feed(_state, _header, item_indent, True)
                for _line in _body:
                    _boundary_feed(_state, _line, item_indent, False)
                _blocks.append((_header, list(_body), _state))
        for header, body, _state in _blocks:
            _stripped_header = header.strip()
            flow = _flow_strip_comments(_strip_properties(_stripped_header[2:])).strip()
            _flow_from_body = False
            if not flow or flow in ('!', '&'):
                while body:
                    candidate = _flow_strip_comments(_strip_properties(body[0])).strip()
                    if candidate.startswith('{'):
                        flow = _flow_strip_comments(body.pop(0))
                        _flow_from_body = True
                        break
                    if candidate.startswith('*'):
                        raise ValueError(f'unsupported alias step item: {candidate[:60]}')
                    if candidate and candidate not in ('!', '&'):
                        break
                    body.pop(0)
            _flow_route = _strip_properties(flow).strip()
            if _flow_route.startswith('*'):
                raise ValueError(f'unsupported alias step item: {_flow_route[:60]}')
            if _flow_route.startswith('{'):
                if not _flow_from_body:
                    _raw = header.lstrip()
                    if _raw.startswith('-'):
                        flow = _flow_strip_comments(_raw[1:].lstrip())
                _flow_step_item(flow, body)
                continue
            dash_content = _stripped_header[1:].lstrip()
            if _strip_properties(_strip_run_comment(dash_content)).strip() not in ('', '!', '&'):
                step_indent = item_indent + len(_stripped_header[1:]) - len(dash_content) + 1
            else:
                _body_indents = [len(line) - len(line.lstrip()) for line in body
                                 if line.strip() and not line.lstrip().startswith('#')
                                 and not _is_property_only(line)]
                step_indent = _body_indents[0] if _body_indents else item_indent + 2
            _in_single = False
            _in_double = False
            _block_indent = None
            _plain_indent = None
            _flow_depth = 0
            _flow_plain = False
            _last_indent = None
            for _pos, _line in enumerate([dash_content] + list(body)):
                _text = _line.strip()
                _indent = len(_line) - len(_line.lstrip()) if _pos else step_indent
                _dash_prefix = re.match(r'(?:-\s+)+', _text) if _pos else None
                _key_indent = _indent + (_dash_prefix.end() if _dash_prefix else 0)
                _inner_dash = (_indent + _text[:_dash_prefix.end()].rfind('-')
                               if _dash_prefix else _indent)
                if _block_indent is not None:
                    if not _text or _indent > _block_indent:
                        continue
                    _block_indent = None
                if _plain_indent is not None and _flow_depth == 0:
                    if not _text or _indent > _plain_indent:
                        continue
                    _plain_indent = None
                _inside = _in_single or _in_double
                _in_flow = _flow_depth > 0
                _colon_idx = None
                _cstart = None
                _fstart = None
                _plain_line = False
                _lstart = _after_properties(_text, 0)
                _qstart = None
                _q_inner = None
                _q_node = None
                if _text[_lstart:_lstart + 1] == '?' \
                        and _text[_lstart + 1:_lstart + 2] in ('', ' ', '\t'):
                    _q_node = _lstart + 1
                    while _q_node < len(_text) and _text[_q_node] in ' \t':
                        _q_node += 1
                    _qstart = _after_properties(_text, _lstart + 1)
                    _qp = re.match(r'(?:-\s+)*-(?=\s|$)', _text[_qstart:])
                    if _qp:
                        _q_inner = _qstart + _qp.group(0).rfind('-')
                        _q_node = _qstart + _qp.end()
                        while _q_node < len(_text) and _text[_q_node] in ' \t':
                            _q_node += 1
                        _qstart = _after_properties(_text, _qstart + _qp.end())
                        if _strip_properties(
                                _flow_strip_comments(_text[_q_node:])).strip() in ('', '-', '!', '&'):
                            _q_node = _q_inner
                    elif _strip_properties(
                            _flow_strip_comments(_text[_lstart + 1:])).strip() in ('', '-', '!', '&'):
                        _q_node = _lstart
                _xstart = None
                _x_inner = None
                _x_node = None
                _x_qmark = False
                _x_qdash = False
                _xq_pos = None
                if _text[_lstart:_lstart + 1] == ':' \
                        and _text[_lstart + 1:_lstart + 2] in ('', ' ', '\t'):
                    _x_node = _lstart + 1
                    while _x_node < len(_text) and _text[_x_node] in ' \t':
                        _x_node += 1
                    _xp = _after_properties(_text, _lstart + 1)
                    _xd = re.match(r'(?:-\s+)*-(?=\s|$)', _text[_xp:])
                    if _xd:
                        _x_inner = _xp + _xd.group(0).rfind('-')
                        _x_node = _xp + _xd.end()
                        while _x_node < len(_text) and _text[_x_node] in ' \t':
                            _x_node += 1
                        _xp = _after_properties(_text, _xp + _xd.end())
                    elif _strip_properties(
                            _flow_strip_comments(_text[_x_node:])).strip() in ('', '-', '!', '&'):
                        _x_node = _lstart
                    if _xp < len(_text) and _text[_xp] == '?' \
                            and _text[_xp + 1:_xp + 2] in ('', ' ', '\t'):
                        _x_qmark = True
                        _xq_pos = _xp
                        _xp = _after_properties(_text, _xp + 1)
                        _x_node = _xq_pos + 1
                        while _x_node < len(_text) and _text[_x_node] in ' \t':
                            _x_node += 1
                        _xd2 = re.match(r'(?:-\s+)*-(?=\s|$)', _text[_xp:])
                        if _xd2:
                            _x_qdash = True
                            _x_inner = _xp + _xd2.group(0).rfind('-')
                            _x_node = _xp + _xd2.end()
                            while _x_node < len(_text) and _text[_x_node] in ' \t':
                                _x_node += 1
                            _xp = _after_properties(_text, _xp + _xd2.end())
                            if _strip_properties(
                                    _flow_strip_comments(_text[_x_node:])).strip() in ('', '-', '!', '&'):
                                _x_node = _x_inner
                        elif _strip_properties(
                                _flow_strip_comments(_text[_x_node:])).strip() in ('', '-', '!', '&'):
                            _x_node = _xq_pos
                    _xstart = _xp
                _vstart = None
                _dash_qmark = False
                _dash_node = None
                _dash_inner = None
                _prop_end = None
                if _dash_prefix:
                    _p = _dash_prefix.end()
                    while _p < len(_text) and _text[_p] in '!&':
                        if _text[_p] == '!' and _text[_p + 1:_p + 2] == '<':
                            _gt = _text.find('>', _p + 2)
                            _sp = len(_text) if _gt == -1 else _gt + 1
                        else:
                            _sp = _p + 1
                            while _sp < len(_text) and _text[_sp] not in ' \t':
                                _sp += 1
                        _prop_end = _sp
                        _p = _sp
                        while _p < len(_text) and _text[_p] in ' \t':
                            _p += 1
                    if _p < len(_text) and _text[_p] == '?' \
                            and _text[_p + 1:_p + 2] in ('', ' ', '\t'):
                        _qmark_pos = _p
                        _dash_node = _p + 1
                        while _dash_node < len(_text) and _text[_dash_node] in ' \t':
                            _dash_node += 1
                        _p = _after_properties(_text, _p + 1)
                        _dash_qmark = True
                        _qp2 = re.match(r'(?:-\s+)*-(?=\s|$)', _text[_p:])
                        if not _qp2 and _strip_properties(
                                _flow_strip_comments(_text[_qmark_pos + 1:])).strip() in ('', '-', '!', '&'):
                            _dash_node = _qmark_pos
                        if _qp2:
                            _dash_inner = _p + _qp2.group(0).rfind('-')
                            _dash_node = _p + _qp2.end()
                            while _dash_node < len(_text) and _text[_dash_node] in ' \t':
                                _dash_node += 1
                            _p = _after_properties(_text, _p + _qp2.end())
                            if _strip_properties(
                                    _flow_strip_comments(_text[_dash_node:])).strip() in ('', '-', '!', '&'):
                                _dash_node = _dash_inner
                    if _p < len(_text):
                        _vstart = _p
                _key_col = _key_indent
                if _dash_node is not None:
                    _key_col = _indent + _dash_node
                elif _x_node is not None:
                    _key_col = _indent + _x_node
                elif _q_node is not None:
                    _key_col = _indent + _q_node
                _i = 0
                _closed = set()
                while _i < len(_text):
                    _ch = _text[_i]
                    if _in_double:
                        if _ch == '\\':
                            _i += 2
                            continue
                        if _ch == '"':
                            _in_double = False
                            _closed.add(_i)
                        _i += 1
                        continue
                    if _in_single:
                        if _ch == "'" and _text[_i + 1:_i + 2] == "'":
                            _i += 2
                            continue
                        if _ch == "'":
                            _in_single = False
                            _closed.add(_i)
                        _i += 1
                        continue
                    if _ch == '!' and _text[_i + 1:_i + 2] == '<' and not (
                            _flow_depth > 0 and _flow_plain) and (
                            _is_property_position(_text, _i)
                            or (_prop_end is not None and _dash_prefix.end() <= _i < _prop_end)):
                        _end = _text.find('>', _i + 2)
                        _i = len(_text) if _end == -1 else _end + 1
                        continue
                    if _ch == '#' and (_i == 0 or _text[_i - 1] in ' \t'
                                       or (_i - 1) in _closed
                                       or (not _plain_line
                                           and _text[_i - 1] in ',{}[]')):
                        break
                    if not _plain_line and _flow_depth == 0 and (
                            _i == _vstart or _i == _xstart or _i == _qstart
                            or (_i == _cstart and _xstart is None)
                            or (_i == _lstart and not _dash_prefix and _qstart is None)):
                        if _ch not in '"\'{[]|>&!*#':
                            _plain_line = True
                    if _ch in '{[':
                        if _flow_depth > 0 or _i in (_vstart, _cstart, _lstart, _qstart, _fstart, _xstart):
                            _flow_depth += 1
                    elif _ch in '}]':
                        if _flow_depth > 0:
                            _flow_depth -= 1
                    elif _ch == ':' and _flow_depth == 0 \
                            and (_colon_idx is None
                                 or (_xstart is not None and _colon_idx == _lstart)) \
                            and _text[_i + 1:_i + 2] in ('', ' ', '\t'):
                        _colon_idx = _i
                        _cstart = _after_properties(_text, _i + 1)
                        _plain_line = False
                    if _flow_depth > 0 and not _flow_plain and _ch in '!&' \
                            and _text[_i + 1:_i + 2] != '<' \
                            and _is_property_position(_text, _i):
                        while _i < len(_text) and _text[_i] not in ' \t[]{},:':
                            _i += 1
                        if _text[_i:_i + 1] == ':':
                            _fstart = _after_properties(_text, _i + 1)
                        continue
                    if _flow_depth > 0 and not _flow_plain and _ch == '*' \
                            and _is_property_position(_text, _i):
                        while _i < len(_text) and _text[_i] not in ' \t[]{},:':
                            _i += 1
                        if _text[_i:_i + 1] == ':':
                            _fstart = _after_properties(_text, _i + 1)
                        continue
                    if _ch == '"' and not _plain_line and (
                            _i == _vstart or _i == _cstart or _i == _lstart or _i == _qstart
                            or _i == _fstart or _i == _xstart
                            or (_flow_depth > 0 and _quote_opens(_text, _i))) \
                            and not (_flow_depth > 0 and _flow_plain):
                        _in_double = True
                        _flow_plain = False
                    elif _ch == "'" and not _plain_line and (
                            _i == _vstart or _i == _cstart or _i == _lstart or _i == _qstart
                            or _i == _fstart or _i == _xstart
                            or (_flow_depth > 0 and _quote_opens(_text, _i))) \
                            and not (_flow_depth > 0 and _flow_plain):
                        _in_single = True
                        _flow_plain = False
                    elif _flow_depth > 0:
                        if _ch in '[]{},':
                            _flow_plain = False
                        elif _ch == ':' and (not _flow_plain
                                             or _text[_i + 1:_i + 2] in ('', ' ', '\t')):
                            _flow_plain = False
                        elif _ch == '?' and not _flow_plain \
                                and _text[_i + 1:_i + 2] in ('', ' ', '\t'):
                            _flow_plain = False
                        elif _ch not in ' \t':
                            _flow_plain = True
                    _i += 1
                if _inside:
                    continue
                if _in_flow:
                    continue
                node = _strip_properties(_text[:_i]).strip()
                if not (_in_single or _in_double) and _flow_depth == 0:
                    if _xstart is None and re.search(
                            r':\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                            r'[|>](?:[+-][1-9]?|[1-9][+-]?)?\s*$', node):
                        _block_indent = _key_col
                    elif re.fullmatch(r'(?:-\s+)*-\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                      r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', node):
                        _block_indent = _inner_dash
                    elif re.fullmatch(r'\?\s+(?:-\s+)*(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                      r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', node):
                        _block_indent = _indent + _q_inner if _q_inner is not None else _indent
                    elif _dash_prefix and re.fullmatch(
                            r'\?\s+(?:-\s+)*(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                            r'[|>](?:[+-][1-9]?|[1-9][+-]?)?',
                            _strip_properties(_text[_dash_prefix.end():_i]).strip()):
                        _dm = re.search(r'\?\s*((?:-\s+)+)', _text[_dash_prefix.end():_i])
                        _block_indent = (_key_indent + _dm.start(1) + _dm.group(1).rfind('-')
                                         if _dm else _key_indent)
                    if _block_indent is None and _xstart is not None:
                        _suffix = _strip_properties(_text[_lstart + 1:_i]).strip()
                        if re.search(r':\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                     r'[|>](?:[+-][1-9]?|[1-9][+-]?)?\s*$', _suffix):
                            _block_indent = _key_col
                        elif re.fullmatch(r'(?:-\s+)*\?\s+(?:-\s+)*(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                          r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', _suffix):
                            _block_indent = (_indent + _x_inner if _x_qdash
                                             else _indent + _xq_pos if _xq_pos is not None
                                             else _indent)
                        elif re.fullmatch(r'(?:-\s+)*-\s+(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                          r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', _suffix):
                            _block_indent = _indent + _x_inner if _x_inner is not None else _indent
                        elif re.fullmatch(r'(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                          r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', _suffix):
                            _block_indent = _indent
                    elif re.fullmatch(r'(?:&\S+\s+|!!?\S+\s+|!\s+|!<[^>]*>\s+)*'
                                      r'[|>](?:[+-][1-9]?|[1-9][+-]?)?', node):
                        _block_indent = _last_indent if _last_indent is not None else _indent
                _prev_indent = _last_indent
                if node and node not in ('!', '&'):
                    _rest = _text[_dash_prefix.end():] if _dash_prefix else ''
                    if _dash_prefix and (_is_property_only(_rest)
                                         or _strip_properties(
                                             _flow_strip_comments(_rest)).strip() in ('!', '&')):
                        _last_indent = _inner_dash
                    elif _x_inner is not None and (not _x_qmark or _x_qdash) \
                            and not _strip_properties(
                                _flow_strip_comments(_text[_xstart:])).strip():
                        _last_indent = _indent + _x_inner
                    else:
                        _last_indent = _key_col
                _plain_value = None
                if _xstart is not None and (_colon_idx is None or _colon_idx == _lstart):
                    _plain_value = _strip_properties(_text[_xstart:_i]).strip()
                    _plain_parent = (_indent + _x_inner if _x_qdash
                                     else _indent + _xq_pos if _x_qmark
                                     else _indent + _x_inner if _x_inner is not None else _indent)
                elif _colon_idx is not None:
                    _plain_value = _strip_properties(_text[_colon_idx + 1:_i]).strip()
                    _plain_parent = _key_col
                elif _dash_prefix:
                    _plain_value = _strip_properties(
                        _text[_vstart if _vstart is not None else _dash_prefix.end():_i]).strip()
                    _plain_parent = (_indent + _dash_inner if _dash_inner is not None
                                     else _key_indent if _dash_qmark else _inner_dash)
                elif _qstart is not None:
                    _plain_value = _strip_properties(_text[_qstart:_i]).strip()
                    _plain_parent = _indent + _q_inner if _q_inner is not None else _indent
                elif not _pos:
                    _plain_value = _strip_properties(_text[:_i]).strip()
                    _plain_parent = step_indent
                elif not _inside:
                    _plain_value = _strip_properties(_text[:_i]).strip()
                    _plain_parent = _prev_indent if _prev_indent is not None else _indent
                if _plain_value and _plain_value[0] not in '"\'{[]}]|>&!*#' \
                        and _plain_value != '-' and _plain_value != '?' \
                        and not _plain_value.startswith('? ') \
                        and _block_indent is None:
                    _plain_indent = _plain_parent
                if _pos and _indent != step_indent:
                    continue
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
            _state = _boundary_state()
            _boundary_feed(_state, ' ' * step_indent + dash_content,
                           step_indent, True)
            for line in body:
                _ind = len(line) - len(line.lstrip()) if line.strip() else None
                _inside = _state['in_single'] or _state['in_double'] \
                    or _state['depth'] > 0 \
                    or (_state['block'] is not None
                        and (_ind is None or _ind > _state['block'])) \
                    or (_state['plain'] is not None
                        and (_ind is None or _ind > _state['plain']))
                if not _inside and line.strip() and _ind in alias_indents:
                    node = _strip_properties(
                        _flow_strip_comments(line.strip())).strip()
                    if re.match(r'\*\S+\s*:', node):
                        raise ValueError(
                            f'unsupported alias key in step mapping: {node[:60]}')
                _boundary_feed(_state, line, step_indent, False)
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
                shell = ''
                if 'shell' in step_fields:
                    shell = _shell_family(_field_scalar(step_fields, 'shell'))
                steps.append(dict(job=job, env={**env, **_workflow_env(step_fields, step_indent + 2)}, run=run, shell=shell or job_shell, runner=job_runner))
    return steps


def _command_segments(line):
    segments = []
    buf = []
    in_single = False
    in_double = False
    in_ansi = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_ansi:
            buf.append(ch)
            if ch == '\\' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == "'":
                in_ansi = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '`' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == '\\' and i + 1 < len(line):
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
        if ch == '$' and i + 1 < len(line) and line[i + 1] == "'":
            in_ansi = True
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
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
        if ch == '\\' and i + 1 < len(line):
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch in ';|&':
            _prev_op = False
            if buf and buf[-1] in '><':
                _bs = 0
                _j = len(buf) - 2
                while _j >= 0 and buf[_j] == '\\':
                    _bs += 1
                    _j -= 1
                _prev_op = _bs % 2 == 0
            if ch == '&' and (_prev_op
                              or (i + 1 < len(line) and line[i + 1] == '>')):
                buf.append(ch)
                i += 1
                continue
            if ch == '|' and _prev_op and buf[-1] == '>':
                buf.append(ch)
                i += 1
                continue
            segments.append(''.join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    segments.append(''.join(buf))
    return segments


def _ends_continued(line):
    trailing = len(line) - len(line.rstrip('\\'))
    if trailing % 2 == 0:
        return False
    if _strip_run_comment(line) != line:
        return False
    try:
        _run_tokens(line)
    except ValueError:
        return False
    return True


def _logical_lines(run):
    lines = []
    for line in _command_lines(run):
        if lines and _ends_continued(lines[-1]):
            lines[-1] = lines[-1][:-1] + line
        else:
            lines.append(line)
    return lines


def _invocations(run, shell='', runner=''):
    found = []
    for line in _logical_lines(run):
        for segment in _command_segments(_strip_run_comment(line)):
            found.extend(_segment_invocations(segment, shell, runner))
    return found


_ANSI_ESCAPES = {'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b',
                 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t',
                 'v': '\v', '\\': '\\', "'": "'", '"': '"', '?': '?'}


def _ansi_escape(tok, i):
    esc = tok[i + 1]
    if esc in _ANSI_ESCAPES:
        return _ANSI_ESCAPES[esc], i + 2
    if esc == 'x':
        digits = ''
        j = i + 2
        while j < len(tok) and len(digits) < 2 \
                and tok[j] in '0123456789abcdefABCDEF':
            digits += tok[j]
            j += 1
        if digits:
            return chr(int(digits, 16)), j
        return '\\x', i + 2
    if esc in '01234567':
        digits = ''
        j = i + 1
        while j < len(tok) and len(digits) < 3 and tok[j] in '01234567':
            digits += tok[j]
            j += 1
        return chr(int(digits, 8) & 0xff), j
    if esc in ('u', 'U'):
        limit = 4 if esc == 'u' else 8
        digits = ''
        j = i + 2
        while j < len(tok) and len(digits) < limit \
                and tok[j] in '0123456789abcdefABCDEF':
            digits += tok[j]
            j += 1
        if digits:
            code = int(digits, 16)
            if code <= 0x10ffff:
                return chr(code), j
            return tok[i:j], j
        return '\\' + esc, i + 2
    if esc == 'c':
        if i + 2 >= len(tok) or tok[i + 2] == "'":
            return '\\c', i + 2
        if tok[i + 2] == '\\':
            if i + 3 < len(tok) and tok[i + 3] == '\\':
                return '\x1c', i + 4
            if i + 3 < len(tok) and tok[i + 3] == "'":
                return "\x1c'", i + 4
            return '\x1c', i + 3
        ctrl = tok[i + 2]
        if ctrl == '?':
            return '\x7f', i + 3
        raw = ctrl.encode('utf-8')
        first = raw[0]
        if 0x61 <= first <= 0x7a:
            first -= 0x20
        first &= 0x1f
        return (bytes([first]) + raw[1:]).decode('utf-8', 'surrogateescape'), i + 3
    return '\\' + esc, i + 2


def _shell_unquote(tok):
    out = []
    in_single = False
    in_double = False
    in_dollar = False
    i = 0
    while i < len(tok):
        ch = tok[i]
        if in_dollar:
            if ch == "'":
                in_dollar = False
                i += 1
                continue
            if ch == '\\' and i + 1 < len(tok):
                text, i = _ansi_escape(tok, i)
                if text.startswith('\x00'):
                    j = i
                    while j < len(tok):
                        if tok[j] == '\\':
                            j += 2
                            continue
                        if tok[j] == "'":
                            break
                        j += 1
                    i = j
                    continue
                out.append(text)
                continue
            out.append(ch)
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            else:
                out.append(ch)
            i += 1
            continue
        if in_double:
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == '\\' and i + 1 < len(tok) \
                    and tok[i + 1] in '$`"\\\n':
                if tok[i + 1] != '\n':
                    out.append(tok[i + 1])
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == '$' and i + 1 < len(tok) and tok[i + 1] == "'":
            in_dollar = True
            i += 2
            continue
        if ch == '$' and i + 1 < len(tok) and tok[i + 1] == '"':
            in_double = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == '\\' and i + 1 < len(tok):
            if tok[i + 1] != '\n':
                out.append(tok[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def _segment_invocations(segment, shell='', runner=''):
    found = []
    for line in [segment]:
        try:
            tokens = _run_tokens(_strip_run_comment(line))
        except ValueError:
            continue
        if len(tokens) < 2:
            continue
        first_parts = _token_parts(tokens[0])
        if not first_parts:
            continue
        expect_target = False
        if first_parts[0][0] != 'word':
            if not ('>' in first_parts[0][1] or '<' in first_parts[0][1]):
                continue
            if re.fullmatch(r'>(?:[0-9]+[+-]?|[+-])', tokens[0]):
                continue
            expect_target = True
        words = []
        pending = None
        stop = False
        parts_seq = [first_parts] + [_token_parts(tok) for tok in tokens[1:]]
        for parts in parts_seq:
            if stop:
                break
            for kind, part in parts:
                if kind == 'word':
                    if expect_target:
                        expect_target = False
                        continue
                    if pending is not None:
                        words.append(pending)
                    pending = part
                elif '>' in part or '<' in part:
                    drop = part[:1] in ('>', '<') and pending is not None \
                        and (_is_descriptor_word(pending) or pending == '{')
                    if pending is not None and not drop:
                        words.append(pending)
                    pending = None
                    expect_target = True
                else:
                    stop = True
                    break
            if pending is not None:
                words.append(pending)
                pending = None
        if len(words) < 2:
            continue
        if shell == 'bash' and runner == 'linux':
            executable = _shell_unquote(words[0]).rsplit('/', 1)[-1]
        elif shell == 'bash':
            executable = _shell_unquote(words[0]).rsplit('/', 1)[-1].lower()
        else:
            executable = _word_unquote(words[0], executable=True).replace('\\', '/').rsplit('/', 1)[-1].lower()
        if executable not in ('python', 'python3', 'py', 'python.exe', 'python3.exe', 'py.exe'):
            continue
        if shell == 'bash':
            script = _shell_unquote(words[1])
        else:
            script = _word_unquote(words[1]).replace('\\', '/')
        if script.startswith('./'):
            script = script[2:]
        args = [_shell_unquote(word) for word in words[2:]]
        found.append((script, args))
    return found


def _suite_candidates(script, args, runner=''):
    candidates = [script]
    if script.startswith('-'):
        sequence = [script, *args]
        index = 0
        while index < len(sequence):
            word = sequence[index]
            if word == '--':
                index += 1
                break
            if word in ('-X', '-W'):
                index += 2
                continue
            if word == '--check-hash-based-pycs':
                index += 2
                continue
            if word.startswith('--check-hash-based-pycs='):
                index += 1
                continue
            if re.fullmatch(r'-[uBbEsSOqvxIPdi]*[WX]', word):
                index += 2
                continue
            if word.startswith('-X') or word.startswith('-W') \
                    or re.fullmatch(r'-[uBbEsSOqvxIPdi]+', word) \
                    or re.fullmatch(r'-[uBbEsSOqvxIPdi]*[WX][\s\S]+', word):
                index += 1
                continue
            break
        if index < len(sequence):
            candidates.append(sequence[index])
    if runner == 'windows':
        dot_pairs = (('/./', '/'), ('\\.\\', '\\'),
                     ('/.\\', '/'), ('\\./', '\\'))
    else:
        dot_pairs = (('/./', '/'),)
    normalized = []
    for candidate in candidates:
        while any(pair in candidate for pair, _ in dot_pairs):
            for pair, separator in dot_pairs:
                candidate = candidate.replace(pair, separator)
        while '//' in candidate:
            candidate = candidate.replace('//', '/')
        if runner == 'windows':
            while '\\\\' in candidate:
                candidate = candidate.replace('\\\\', '\\')
        normalized.append(candidate)
    return normalized


def _is_descriptor_word(part):
    if part.isascii() and part.isdigit():
        return True
    if len(part) > 2 and part[0] == '{' and part[-1] == '}':
        name = part[1:-1]
        return all(c.isascii() and (c.isalnum() or c == '_') for c in name) \
            and not name[0].isdigit()
    return False


def _token_parts(tok):
    parts = []
    rest = tok
    while rest:
        cut = _operator_cut(rest)
        if cut:
            parts.append(('word', rest[:cut]))
        if cut < len(rest):
            j = cut
            while j < len(rest) and rest[j] in ';|><&':
                j += 1
            parts.append(('op', rest[cut:j]))
            rest = rest[j:]
        else:
            rest = ''
    return parts


_RUNNER_SCRIPTS = ('tests/run_offline.py', 'skills/powerbi-zerodata/tests/run_offline.py')
_EQUIVALENCE_SCRIPTS = ('tests/ci_equivalence.py',
                        'skills/powerbi-zerodata/tests/ci_equivalence.py')


def _is_runner(run, shell='', runner=''):
    return any(script in _RUNNER_SCRIPTS
               for script, _ in _invocations(run, shell, runner))


def _runner_count(steps, job):
    return sum(step['job'] == job and _is_runner(
        step['run'], step.get('shell', ''), step.get('runner', ''))
        for step in steps)


def _has_controls_arg(run, shell=''):
    return any(arg == '--controls' or arg.startswith('--controls=')
               for _script, args in _invocations(run, shell) for arg in args)


def _has_controls_reference(run, shell=''):
    return '--controls' in run or _has_controls_arg(run, shell)


def _has_rollout(args):
    return any(arg == '--rollout' or arg.startswith('--rollout=') for arg in args)


def _is_executor(run, shell='', runner=''):
    invocations = _invocations(run, shell, runner)
    if any(script in _RUNNER_SCRIPTS for script, _ in invocations):
        return True
    return any(script in _EQUIVALENCE_SCRIPTS and not _has_rollout(args)
               for script, args in invocations)


def _executor_problems(text):
    text = text.removeprefix('\ufeff')
    problems = []
    executor_jobs = set()
    for step in _workflow_steps(text):
        job, run = step['job'], step['run']
        shell = step.get('shell', '')
        runner = step.get('runner', '')
        if _is_executor(run, shell, runner):
            executor_jobs.add(job)
        for line in _logical_lines(run):
            for segment in _command_segments(_strip_run_comment(line)):
                seg_invocations = _segment_invocations(segment, shell, runner)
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
        seen_lines = set()
        for line in list(run.split('\n')) + _logical_lines(run):
            if line in seen_lines:
                continue
            seen_lines.add(line)
            if re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py', line):
                problems.append(f'{job}: direct suite invocation: {line.strip()}')
        for script, _args in _invocations(run, shell, runner):
            for candidate in _suite_candidates(script, _args, runner):
                if re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py', candidate,
                             re.IGNORECASE if runner == 'windows' else 0) \
                        and not any(problem.startswith(
                            f'{job}: direct suite invocation:')
                            and candidate in problem for problem in problems):
                    problems.append(
                        f'{job}: direct suite invocation: {candidate}')
    for job, _ in _workflow_jobs(text):
        if job in {'offline', 'serial', 'shard', 'reference', 'aggregate'} and job not in executor_jobs:
            problems.append(f'{job}: missing executor invocation')
    # Union pass: the parent raw line scan, retained verbatim, preserving
    # direct-suite diagnostics for forms the structural pass misses,
    # including commented block headers and commands on the following
    # line.
    _root = _root_indent(text)
    _jobs_lines = _root_fields(text).get('jobs', ('', []))[1]
    _job_names = {name for name, _ in _workflow_jobs(text)}
    _substantive = [line for line in _jobs_lines
                    if line.strip() and not line.lstrip().startswith('#')
                    and not _is_property_only(line)]
    _job_indent = (len(_substantive[0]) - len(_substantive[0].lstrip())) \
        if _substantive else _root + 2
    job = None
    in_run = False
    _run_indent = None
    _nest_container = None
    _comment_run = None
    _comment_container = None
    _comment_block = None
    _active_stack = []
    _in_jobs = False
    _jobs_flow = False
    _section_kind = None
    _deferred = []
    def _flush_deferred(owner):
        if owner not in ('vendor-validator', 'live-synth'):
            for _line_text in _deferred:
                _problem = f'{owner}: direct suite invocation: {_line_text}'
                if _problem not in problems:
                    problems.append(_problem)
        _deferred.clear()
    _pend_section = None
    _pend_section_name = False
    _pend_job = None
    _pend_job_name = False
    _pend_name_ind = None
    _pend_block = None
    _pend_quote = None
    _preamble = True
    _state = _boundary_state()
    for line in text.split('\n'):
        _stripped = line.strip()
        _ind = len(line) - len(line.lstrip()) if _stripped else None
        _job_before = job
        if _ind == 0 and _stripped \
                and (_stripped.startswith('%')
                     or _flow_strip_comments(line).strip() == '---'
                     or (_flow_strip_comments(line).strip().startswith('--- ')
                         and not _strip_properties(
                             _flow_strip_comments(line).strip()[3:]).strip())):
            continue
        if _preamble and _stripped and _is_property_only(line):
            continue
        if _stripped and not _stripped.startswith('#') \
                and not _is_property_only(line):
            _preamble = False
        _inside = _state['in_single'] or _state['in_double'] \
            or _state['depth'] > 0 \
            or (_state['block'] is not None
                and (_ind is None or _ind > _state['block'])) \
            or (_state['plain'] is not None
                and (_ind is None or _ind > _state['plain']))
        _explicit = False
        if _pend_block is not None:
            _level, _q_ind, _header, _content, _c_ind, _done = _pend_block
            if not _stripped:
                if not _done:
                    _content.append('')
            elif _stripped.startswith('#'):
                if _c_ind is not None and _ind is not None \
                        and _ind < _c_ind:
                    _pend_block[5] = True
                elif not _done and _ind is not None and _ind > _q_ind \
                        and (_c_ind is None or _ind >= _c_ind):
                    if _c_ind is None:
                        _pend_block[4] = _ind
                    _content.append(_stripped)
            elif not _done and _ind is not None and _ind > _q_ind:
                if _c_ind is None:
                    _pend_block[4] = _ind
                _content.append(_stripped)
            elif _ind == _q_ind and (_stripped == ':'
                                     or _stripped.startswith(': ')):
                if '+' not in _header:
                    while _content and _content[-1] == '':
                        _content.pop()
                if _header.startswith('|'):
                    _name = '\n'.join(_content)
                else:
                    _name = ' '.join(part for part in _content if part)
                if '-' not in _header and _content:
                    _name += '\n'
                if _level == 'section':
                    _in_jobs = _name == 'jobs'
                    if not _in_jobs:
                        _flush_deferred(None)
                    _jobs_flow = _in_jobs and _strip_properties(
                        _flow_strip_comments(
                            _stripped[1:])).strip().startswith('{')
                    job = None
                else:
                    job = _name
                    _flush_deferred(job)
                _pend_block = None
                _explicit = True
            else:
                if '+' not in _header:
                    while _content and _content[-1] == '':
                        _content.pop()
                if _header.startswith('|'):
                    _name = '\n'.join(_content)
                else:
                    _name = ' '.join(part for part in _content if part)
                if '-' not in _header and _content:
                    _name += '\n'
                _flush_deferred(_name if _level == 'job' else None)
                _pend_block = None
        if (_pend_section_name or _pend_job_name) and not _inside \
                and _stripped and not _stripped.startswith('#') \
                and not _is_property_only(line) \
                and _ind is not None and _pend_name_ind is not None \
                and _ind <= _pend_name_ind:
            _flush_deferred(None)
            _pend_section_name = False
            _pend_job_name = False
        if _pend_quote is not None and _stripped \
                and not _stripped.startswith('#'):
            _pend_quote[2] += '\n' + _stripped
            _acc = _pend_quote[2]
            _q = _pend_quote[1]
            _k = 1
            _closed_at = None
            while _k < len(_acc):
                if _q == '"' and _acc[_k] == '\\':
                    _k += 2
                    continue
                if _acc[_k] == _q:
                    if _q == "'" and _acc[_k + 1:_k + 2] == "'":
                        _k += 2
                        continue
                    _closed_at = _k
                    break
                _k += 1
            if _closed_at is not None:
                _raw = _acc[:_closed_at + 1]
                if _q == '"':
                    _raw = re.sub(r'\\\n[ \t]*', '', _raw)
                    _raw = re.sub(r'\n[ \t]*', ' ', _raw)
                else:
                    _raw = re.sub(r'\n[ \t]*', ' ', _raw)
                _name = _flow_scalar(_raw)
                _after = _flow_strip_comments(_acc[_closed_at + 1:])
                _lvl = _pend_quote[0]
                _pend_quote = None
                if ':' in _after:
                    if _lvl == 'section':
                        _in_jobs = _name == 'jobs'
                        _jobs_flow = False
                        if not _in_jobs:
                            _flush_deferred(None)
                        job = None
                    else:
                        job = _name
                        _flush_deferred(job)
                elif _lvl == 'section':
                    _pend_section = _name
                else:
                    _pend_job = _name
            _explicit = True
        if not _inside and _stripped and not _stripped.startswith('#') \
                and not _is_property_only(line):
            if (_pend_section_name or _pend_job_name) \
                    and _strip_properties(
                        _flow_strip_comments(_stripped))[:1] in ('"', "'") \
                    and not _quote_closed(
                        _strip_properties(
                            _flow_strip_comments(_stripped))):
                _pend_quote = ['section' if _pend_section_name else 'job',
                               _strip_properties(
                                   _flow_strip_comments(_stripped))[0],
                               _strip_properties(
                                   _flow_strip_comments(_stripped))]
                _pend_section_name = False
                _pend_job_name = False
                _explicit = True
            elif (_pend_section_name or _pend_job_name) and re.fullmatch(
                    r'[|>](?:[+-][1-9]?|[1-9][+-]?)?',
                    _strip_properties(_flow_strip_comments(_stripped))):
                _pend_block = ['section' if _pend_section_name else 'job',
                               _pend_name_ind,
                               _strip_properties(
                                   _flow_strip_comments(_stripped)),
                               [], None, False]
                _pend_section_name = False
                _pend_job_name = False
                _explicit = True
            elif _pend_section_name:
                _pend_section = _flow_scalar(
                    _strip_properties(_flow_strip_comments(_stripped)))
                _pend_section_name = False
            elif _pend_job_name and _in_jobs:
                _pend_job = _flow_scalar(
                    _strip_properties(_flow_strip_comments(_stripped)))
                _pend_job_name = False
            elif _stripped == ':' or _stripped.startswith(': '):
                if _ind == _root and _pend_section is not None:
                    _in_jobs = _pend_section == 'jobs'
                    if not _in_jobs:
                        _flush_deferred(None)
                    _jobs_flow = _in_jobs and _strip_properties(
                        _flow_strip_comments(
                            _stripped[1:])).strip().startswith('{')
                    job = None
                    _pend_section = None
                    _explicit = True
                elif _in_jobs and _ind == _job_indent \
                        and _pend_job is not None:
                    job = _pend_job
                    _pend_job = None
                    _flush_deferred(job)
                    _explicit = True
            else:
                if _pend_section is not None:
                    _flush_deferred(None)
                if _pend_job is not None:
                    _flush_deferred(_pend_job)
                _pend_section = None
                _pend_job = None
                if _stripped.startswith('?') and (
                        _ind == _root
                        or (_in_jobs and _ind == _job_indent)):
                    job = None
                    _rest = _strip_properties(
                        _flow_strip_comments(_stripped[1:])).strip()
                    _level = 'section' if _ind == _root else 'job'
                    if not _rest:
                        if _level == 'section':
                            _pend_section_name = True
                        else:
                            _pend_job_name = True
                        _pend_name_ind = _ind
                        _explicit = True
                    elif re.fullmatch(r'[|>](?:[+-][1-9]?|[1-9][+-]?)?',
                                      _rest):
                        _pend_block = [_level, _ind, _rest, [], None, False]
                        _explicit = True
                    elif _rest[:1] in ('"', "'") and not _quote_closed(_rest):
                        _pend_quote = [_level, _rest[0], _rest]
                        _explicit = True
                    else:
                        _name = _field_key_value(_rest)[0]
                        if ':' in _rest:
                            if _level == 'section':
                                _in_jobs = _name == 'jobs'
                                if not _in_jobs:
                                    _flush_deferred(None)
                                _jobs_flow = _in_jobs and _strip_properties(
                                    _flow_strip_comments(
                                        _rest.split(':', 1)[1])
                                ).strip().startswith('{')
                                job = None
                            else:
                                job = _name
                                _flush_deferred(job)
                            _explicit = True
                        elif _level == 'section':
                            _pend_section = _name
                            _explicit = True
                        else:
                            _pend_job = _name
                            _explicit = True
        if not _explicit and _ind == _root and _stripped \
                and not _stripped.startswith('#') and not _inside \
                and (':' in _stripped or _state['plain'] is None):
            _key, _value = _field_key_value(_strip_properties(line))
            _in_jobs = _key == 'jobs'
            _jobs_flow = _in_jobs and _strip_properties(
                _flow_strip_comments(_value)).strip().startswith('{')
            job = None
        if _in_jobs and not _jobs_flow and job is None \
                and not _inside \
                and _strip_properties(
                    _flow_strip_comments(_stripped)).strip().startswith('{'):
            _jobs_flow = True
        if _in_jobs and not _inside and _ind == _job_indent \
                and _stripped and not _stripped.startswith('#'):
            _key, _ = _field_key_value(_strip_properties(_stripped))
            if _key in _job_names:
                job = _key
        if _jobs_flow and _section_kind is None:
            _section_kind = 'flow'
            _deferred.clear()
        if _in_jobs and _section_kind is None and _stripped \
                and not _stripped.startswith('#') \
                and not _is_property_only(line) \
                and _ind is not None and _ind > _root:
            _section_kind = 'flow' if _jobs_flow else 'block'
            if _section_kind == 'block':
                _flush_deferred(_job_before)
        _boundary_feed(_state, line, _root, False)
        # Vendor validator and opt-in Desktop jobs have separate live contracts.
        if job in ('vendor-validator', 'live-synth'):
            continue
        _scope = _run_key_scope(line)
        _nested_key = False
        if not _inside and (_stripped == '-'
                            or _stripped.startswith('- ')
                            or _stripped.startswith('-\t')):
            _nest_container = None
            if _ind is not None:
                while _active_stack and _active_stack[-1][0] >= _ind + 2:
                    _active_stack.pop()
        if not _inside and _is_mapping_key_line(line):
            _ktext = _stripped
            _kbody = _ktext[2:].lstrip() \
                if _ktext.startswith('- ') else _ktext
            _keff = _ind + (len(_ktext) - len(_kbody)) \
                if _ind is not None else None
            if _ktext.startswith('- '):
                _nest_container = None
            if _nest_container is not None and _keff is not None \
                    and _keff <= _nest_container:
                _nest_container = None
            _nested_key = _nest_container is not None \
                and _keff is not None and _keff > _nest_container
            if _keff is not None and _ktext[:1] not in ('{', '['):
                _kkey, _kvalue = _field_key_value(_strip_properties(_kbody))
                while _active_stack and _active_stack[-1][0] >= _keff:
                    _active_stack.pop()
                if not _strip_properties(
                        _flow_strip_comments(_kvalue)).strip():
                    _active_stack.append((_keff, _kkey))
                if not _nested_key and not _strip_properties(
                        _flow_strip_comments(_kvalue)).strip():
                    _nest_container = _keff
        _comment_line = _stripped.startswith('#')
        _content_col = None
        _comment_nested = False
        _comment_scalar = False
        if _comment_line:
            _hash = line.index('#')
            _rest = line[_hash + 1:]
            _content_col = _hash + 1 + (len(_rest) - len(_rest.lstrip()))
            if _rest.strip():
                if _comment_run is not None \
                        and _content_col <= _comment_run[0]:
                    _comment_run = None
                if not _inside:
                    if _comment_block is not None \
                            and _content_col <= _comment_block:
                        _comment_block = None
                    _comment_scalar = _comment_block is not None
                    if not _comment_scalar:
                        _ctext0 = line[_content_col:]
                        _cdash = _ctext0.startswith('- ')
                        _cbody0 = _ctext0[2:].lstrip() if _cdash else _ctext0
                        _ckcol = _content_col + (len(_ctext0) - len(_cbody0))
                        if _flow_strip_comments(_ctext0).strip() == '-':
                            _comment_container = None
                        elif _cdash or _is_mapping_key_line(_ctext0):
                            if _cdash:
                                _comment_container = None
                            if _comment_container is not None \
                                    and _ckcol <= _comment_container:
                                _comment_container = None
                            _comment_nested = _comment_container is not None \
                                and _ckcol > _comment_container
                            if not _cdash and _ind is not None:
                                _eff_ind = _content_col - 2 if _ind > 0 \
                                    else _content_col - 1
                                for _acol, _akey in reversed(_active_stack):
                                    if _acol < _eff_ind:
                                        if _akey in ('env', 'with'):
                                            _comment_nested = True
                                        break
                            _cvalue0 = _strip_properties(
                                _flow_strip_comments(_field_key_value(
                                    _strip_properties(_cbody0))[1]))
                            if not _comment_nested \
                                    and _is_mapping_key_line(_ctext0) \
                                    and _cbody0[:1] not in ('{', '[') \
                                    and not _strip_properties(
                                        _flow_strip_comments(
                                            _cvalue0)).strip():
                                _comment_container = _ckcol
                            if _cvalue0[:1] in ('|', '>'):
                                _comment_block = _ckcol
        elif _stripped:
            _comment_run = None
            _comment_container = None
            _comment_block = None
        if _stripped.startswith('#') and _run_indent is not None \
                and _ind is not None and _ind <= _run_indent:
            in_run = False
            _run_indent = None
        if not _inside and _scope == 'line' and not _nested_key:
            in_run = True
            _run_indent = _run_key_column(line)
        elif not _inside and _is_mapping_key_line(line):
            in_run = False
            _run_indent = None
        _matched = False
        if in_run and re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py',
                                line if _comment_line
                                else _flow_strip_comments(line)):
            _matched = True
        elif not in_run and not _inside and _scope == 'comment' \
                and not _comment_nested and not _comment_scalar \
                and re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py',
                              line[len(_flow_strip_comments(line)):]):
            _matched = True
        elif not in_run and not _inside and _comment_line \
                and _comment_run is not None and _comment_run[1] == job \
                and _content_col is not None \
                and _content_col > _comment_run[0] \
                and re.search(r'tests[/\\]test_[A-Za-z0-9_]+\.py', line):
            _matched = True
        if _comment_line and not _inside and not _comment_scalar \
                and _scope == 'comment':
            _ctext = line[len(_flow_strip_comments(line)):].strip()
            if _ctext.startswith('#'):
                _ctext = _ctext[1:].lstrip()
            if _ctext.startswith('- '):
                _ctext = _ctext[2:].lstrip()
            if _ctext.startswith('? '):
                _ctext = _ctext[2:].lstrip()
            _ckey, _cvalue = _field_key_value(_strip_properties(_ctext))
            _cvalue = _strip_properties(_flow_strip_comments(_cvalue))
            if _ckey == 'run' and _cvalue[:1] in ('|', '>') \
                    and not _comment_nested and _content_col is not None:
                _craw = line[_content_col:]
                _adv = 0
                for _pfx in ('- ', '? '):
                    if _craw.startswith(_pfx):
                        _adv += 2
                        _craw = _craw[2:]
                        _adv += len(_craw) - len(_craw.lstrip())
                        _craw = _craw.lstrip()
                _adv += len(_craw) - len(_strip_properties(_craw))
                _comment_run = (_content_col + _adv, job)
        if _matched:
            problem = f'{job}: direct suite invocation: {line.strip()}'
            if (_in_jobs and _section_kind is None) \
                    or _pend_section is not None \
                    or _pend_section_name or _pend_job is not None \
                    or _pend_job_name or _pend_quote is not None \
                    or _pend_block is not None:
                if line.strip() not in _deferred:
                    _deferred.append(line.strip())
            elif not _jobs_flow and problem not in problems:
                problems.append(problem)
    _owner = job
    if _pend_job is not None:
        _owner = _pend_job
    elif _pend_block is not None and _pend_block[0] == 'job':
        _content = _pend_block[3]
        if '+' not in _pend_block[2]:
            while _content and _content[-1] == '':
                _content.pop()
        if _pend_block[2].startswith('|'):
            _owner = '\n'.join(_content)
        else:
            _owner = ' '.join(part for part in _content if part)
        if '-' not in _pend_block[2] and _content:
            _owner += '\n'
    _flush_deferred(_owner)
    return problems


def _strip_run_comment(line):
    out = []
    in_single = False
    in_double = False
    in_ansi = False
    at_word_start = True
    i = 0
    while i < len(line):
        ch = line[i]
        if in_ansi:
            out.append(ch)
            if ch == '\\' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == "'":
                in_ansi = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == '`' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == '\\' and i + 1 < len(line):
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
        if ch == '$' and i + 1 < len(line) and line[i + 1] == "'":
            in_ansi = True
            out.append(ch)
            out.append(line[i + 1])
            at_word_start = False
            i += 2
            continue
        if ch == '`' and i + 1 < len(line):
            out.append(ch)
            out.append(line[i + 1])
            at_word_start = False
            i += 2
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch == '\\' and i + 1 < len(line):
            out.append(ch)
            out.append(line[i + 1])
            at_word_start = False
            i += 2
            continue
        if ch == '#' and at_word_start:
            break
        out.append(ch)
        at_word_start = ch in ' \t'
        i += 1
    return ''.join(out)


def _run_tokens(line):
    tokens = []
    buf = []
    in_single = False
    in_double = False
    in_ansi = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_ansi:
            buf.append(ch)
            if ch == '\\' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == "'":
                in_ansi = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '`' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == '\\' and i + 1 < len(line):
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
        if ch == '$' and i + 1 < len(line) and line[i + 1] == "'":
            in_ansi = True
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
        if ch == '\\' and i + 1 < len(line):
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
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
    if in_single or in_double or in_ansi:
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
               'pending_header', 'header_state', 'pending_assign', 'assign_state',
               'bash_here', 'bash_pending', 'bash_word', 'in_ansi',
               'bash_arm', 'prev_continued', 'arith_depth', 'prev_split',
               'frames', 'arm_next', 'class_frames',
               'bash_pending_unescaped', 'bash_word_bt_depth',
               'bash_word_frame_depth')


def _utf8_classic(value):
    if value < 0x80:
        return bytes([value])
    if value < 0x800:
        return bytes([0xC0 | (value >> 6), 0x80 | (value & 0x3F)])
    if value < 0x10000:
        return bytes([0xE0 | (value >> 12), 0x80 | ((value >> 6) & 0x3F),
                      0x80 | (value & 0x3F)])
    if value < 0x200000:
        return bytes([0xF0 | (value >> 18), 0x80 | ((value >> 12) & 0x3F),
                      0x80 | ((value >> 6) & 0x3F), 0x80 | (value & 0x3F)])
    if value < 0x4000000:
        return bytes([0xF8 | (value >> 24), 0x80 | ((value >> 18) & 0x3F),
                      0x80 | ((value >> 12) & 0x3F), 0x80 | ((value >> 6) & 0x3F),
                      0x80 | (value & 0x3F)])
    if value <= 0x7FFFFFFF:
        return bytes([0xFC | (value >> 30), 0x80 | ((value >> 24) & 0x3F),
                      0x80 | ((value >> 18) & 0x3F), 0x80 | ((value >> 12) & 0x3F),
                      0x80 | ((value >> 6) & 0x3F), 0x80 | (value & 0x3F)])
    return b''


def _extract_span_in(text, j, kind):
    # Returns the index just past the matching closer for the span
    # starting at text[j] ('$' or a backtick), or -1 when unclosed.
    if kind == 'backtick':
        k = j + 1
        while k < len(text):
            if text[k] == '\\' and k + 1 < len(text):
                k += 2
                continue
            if text[k] == '`':
                return k + 1
            k += 1
        return -1
    opener = '(' if kind == 'paren' else '{'
    closer = ')' if kind == 'paren' else '}'
    depth = 0
    k = j + 1
    state = 'code'
    ansi = False
    in_word = False
    while k < len(text):
        ck = text[k]
        if state == 'sq':
            if ansi and ck == '\\' and k + 1 < len(text):
                k += 2
                continue
            if ck == "'":
                state = 'code'
                ansi = False
            k += 1
            continue
        if state == 'dquote':
            if ck == '\\' and k + 1 < len(text) and text[k + 1] in '$`"\\\n':
                k += 2
                continue
            if ck == '$' and k + 1 < len(text) and text[k + 1] in '({':
                sub = _extract_span_in(text, k, 'paren' if text[k + 1] == '(' else 'brace')
                if sub == -1:
                    return -1
                k = sub
                continue
            if ck == '`':
                sub = _extract_span_in(text, k, 'backtick')
                if sub == -1:
                    return -1
                k = sub
                continue
            if ck == '"':
                state = 'code'
            k += 1
            continue
        if ck == '#' and not in_word and kind != 'brace':
            while k < len(text) and text[k] != '\n':
                k += 1
            continue
        if ck == '\\' and k + 1 < len(text):
            if text[k + 1] != '\n':
                in_word = True
            k += 2
            continue
        if ck == "'":
            state = 'sq'
            ansi = k > 0 and text[k - 1] == '$' and not _is_escaped(text, k - 1)
            in_word = True
            k += 1
            continue
        if ck == '"':
            state = 'dquote'
            in_word = True
            k += 1
            continue
        if ck == '$' and k + 1 < len(text) and text[k + 1] in '({':
            sub = _extract_span_in(text, k, 'paren' if text[k + 1] == '(' else 'brace')
            if sub == -1:
                return -1
            in_word = True
            k = sub
            continue
        if ck == '`':
            sub = _extract_span_in(text, k, 'backtick')
            if sub == -1:
                return -1
            in_word = True
            k = sub
            continue
        if ck == opener:
            depth += 1
        elif ck == closer:
            depth -= 1
            if depth == 0:
                return k + 1
            in_word = True
        elif ck in ' \t;|&<>\n':
            in_word = False
        else:
            in_word = True
        k += 1
    return -1


def _bash_here_delimiter(raw, j, marker_done=False):
    op_end = j
    while j < len(raw) and raw[j] in ' \t':
        j += 1
    out = bytearray()
    mask = bytearray()
    quoted = False
    parsed = False

    def emit(data, is_quoted):
        out.extend(data)
        mask.extend(b'\x01' * len(data) if is_quoted else b'\x00' * len(data))

    def ansi_span(j):
        # raw[j] is the opening quote of an ANSI-C $'...' span; returns
        # (decoded_bytes, end, complete, nul_truncated).
        buf = bytearray()
        k = j + 1
        simple = {'a': 7, 'b': 8, 'e': 27, 'E': 27, 'f': 12,
                  'n': 10, 'r': 13, 't': 9, 'v': 11}
        while k < len(raw):
            if raw[k] == "'":
                nul = b'\x00' in buf
                if nul:
                    buf = buf[:buf.index(b'\x00')]
                return bytes(buf), k + 1, True, nul
            if raw[k] == '\\' and k + 1 < len(raw):
                esc = raw[k + 1]
                if esc in simple:
                    buf.append(simple[esc])
                    k += 2
                    continue
                if esc in '\\\'"?':
                    buf += esc.encode('utf-8')
                    k += 2
                    continue
                if esc == 'x':
                    digits = ''
                    m = k + 2
                    while m < len(raw) and len(digits) < 2 and raw[m] in '0123456789abcdefABCDEF':
                        digits += raw[m]
                        m += 1
                    if digits:
                        buf.append(int(digits, 16))
                        k = m
                        continue
                if esc in 'uU':
                    width = 4 if esc == 'u' else 8
                    digits = ''
                    m = k + 2
                    while m < len(raw) and len(digits) < width and raw[m] in '0123456789abcdefABCDEF':
                        digits += raw[m]
                        m += 1
                    if digits:
                        buf += _utf8_classic(int(digits, 16))
                        k = m
                        continue
                if esc in '01234567':
                    digits = ''
                    m = k + 1
                    while m < len(raw) and len(digits) < 3 and raw[m] in '01234567':
                        digits += raw[m]
                        m += 1
                    buf.append(int(digits, 8) % 256)
                    k = m
                    continue
                if esc == 'c':
                    if k + 2 >= len(raw):
                        return b'', k, False, False
                    operand = raw[k + 2]
                    if operand == "'":
                        buf += b'\\c'
                        k += 2
                        continue
                    if operand == '\\' and raw[k + 3:k + 4] == "'":
                        buf += b"\x1c'"
                        k += 4
                        continue
                    if operand == '\\' and raw[k + 3:k + 4] == '\\':
                        buf.append(0x1C)
                        k += 4
                        continue
                    if operand == '?':
                        buf.append(0x7F)
                    else:
                        operand_bytes = operand.encode('utf-8')
                        buf.append(operand_bytes[0] & 0x1F)
                        buf += operand_bytes[1:]
                    k += 3
                    continue
                buf += b'\\'
                buf += esc.encode('utf-8')
                k += 2
                continue
            buf += raw[k].encode('utf-8')
            k += 1
        return b'', k, False, False

    def extract_span(j, kind):
        return _extract_span_in(raw, j, kind)

    def removal_walk(k, end, state, top=False, in_brace=False, lex=None, spans=None):
        # Processes raw[k:end] under quote removal, starting in state;
        # returns (end, state) with the state at the end of the walk.
        in_word = False
        literal_quote = False
        if lex is None:
            lex = state
        if spans is None:
            spans = []
        while k < end:
            ck = raw[k]
            if state == 'sq':
                if ck == "'":
                    state = 'code'
                    if lex == 'sq':
                        lex = 'code'
                    elif lex == 'code':
                        lex = 'sq'
                else:
                    emit(ck.encode('utf-8'), True)
                k += 1
                continue
            if state == 'dquote':
                if ck == '#' and lex == 'code' and not in_word and spans and spans[-1] == 'paren' and 'backtick' not in spans:
                    while out and out[-1:] in (b' ', b'\t'):
                        out.pop()
                        mask.pop()
                    while k < end and raw[k] != '\n':
                        k += 1
                    continue
                if ck == '"':
                    state = 'code'
                    if lex == 'dquote':
                        lex = 'code'
                    elif lex == 'code':
                        lex = 'dquote'
                    k += 1
                    continue
                if ck == '\\' and k + 1 < end:
                    nxt = raw[k + 1]
                    if lex == 'sq' and nxt == "'":
                        # Inside a nested single-quoted segment the
                        # backslash is literal: emit it alone so the
                        # closing quote is processed next and ends
                        # the segment.
                        emit(b'\\', True)
                        k += 1
                        continue
                    if nxt in '$`"\\':
                        emit(nxt.encode('utf-8'), True)
                    elif nxt != '\n':
                        emit(b'\\', True)
                        emit(nxt.encode('utf-8'), True)
                    k += 2
                    continue
                if ck == '$' and k + 1 < end and raw[k + 1] == '"' and lex == 'code' and spans and spans[-1] in ('paren', 'brace') and 'backtick' not in spans and _ansi_dollar(raw, k + 1):
                    state = 'code'
                    lex = 'dquote'
                    in_word = True
                    k += 2
                    continue
                if ck == '$' and k + 1 < end and raw[k + 1] == "'" and lex == 'code' and spans and spans[-1] == 'paren' and 'backtick' not in spans and _ansi_dollar(raw, k + 1):
                    text, k2, complete, nul = ansi_span(k + 1)
                    if not complete or k2 > end:
                        return end, state, False
                    if b'\x01' in text or b'\x7f' in text:
                        raise ValueError('unsupported control byte in ANSI-C segment in here-document delimiter')
                    if nul:
                        raise ValueError('unsupported decoded NUL in ANSI-C segment in here-document delimiter')
                    if text == b"'":
                        emit(b"\\'", True)
                    else:
                        emit(b"'", True)
                        emit(text.replace(b"'", b"'\\''"), True)
                        emit(b"'", True)
                    in_word = True
                    k = k2
                    continue
                if ck == '$' and k + 1 < end and raw[k + 1] == "'" and lex == 'code' and spans and spans[-1] == 'brace' and 'backtick' not in spans and _ansi_dollar(raw, k + 1):
                    text, k2, complete, nul = ansi_span(k + 1)
                    if not complete or k2 > end:
                        return end, state, False
                    if b'\x01' in text or b'\x7f' in text:
                        raise ValueError('unsupported control byte in ANSI-C segment in here-document delimiter')
                    if nul:
                        raise ValueError('unsupported decoded NUL in ANSI-C segment in here-document delimiter')
                    if b'\\' in text or b'"' in text:
                        raise ValueError('unsupported decoded escape in ANSI-C segment in here-document delimiter')
                    emit(text, True)
                    in_word = True
                    k = k2
                    continue
                if ck == '$' and k + 1 < end and raw[k + 1] == '{' and spans and 'backtick' not in spans and not _ansi_dollar(raw, k + 1):
                    raise ValueError('unsupported dollar pair before a brace in here-document delimiter')
                if ck == '$' and k + 1 < end and raw[k + 1] in '({' and 'backtick' not in spans and lex != 'sq':
                    k, state, complete = consume_substitution_qr(
                        k, 'paren' if raw[k + 1] == '(' else 'brace', state, spans)
                    if not complete:
                        return end, state, False
                    continue
                if ck == '`' and lex != 'sq':
                    k, state, complete = consume_substitution_qr(k, 'backtick', state, spans)
                    if not complete:
                        return end, state, False
                    continue
                if ck == "'" and spans and spans[-1] in ('paren', 'brace') and 'backtick' not in spans:
                    if lex == 'code':
                        lex = 'sq'
                    elif lex == 'sq':
                        lex = 'code'
                emit(ck.encode('utf-8'), True)
                if ck in ' \t;|&<>\n':
                    in_word = False
                else:
                    in_word = True
                k += 1
                continue
            # code state
            if literal_quote and ck == "'":
                emit(b"'", True)
                literal_quote = False
                in_word = True
                k += 1
                continue
            if ck == '#' and not in_word and not in_brace and lex == 'code' and 'backtick' not in spans:
                while out and out[-1:] in (b' ', b'\t'):
                    out.pop()
                    mask.pop()
                while k < end and raw[k] != '\n':
                    k += 1
                continue
            if ck == '\\' and k + 1 < end:
                nxt = raw[k + 1]
                if nxt != '\n':
                    emit(nxt.encode('utf-8'), False)
                    in_word = True
                k += 2
                continue
            if ck == "'":
                state = 'sq'
                if lex == 'sq':
                    lex = 'code'
                elif lex == 'code':
                    lex = 'sq'
                in_word = True
                k += 1
                continue
            if ck == '"':
                state = 'dquote'
                if lex == 'dquote':
                    lex = 'code'
                elif lex == 'code':
                    lex = 'dquote'
                in_word = True
                k += 1
                continue
            if ck == '$' and k + 1 < end and raw[k + 1] == "'" and lex != 'code':
                emit(b'$', False)
                in_word = True
                k += 1
                continue
            if ck == '$' and k + 1 < end and raw[k + 1] == "'" and lex == 'code' and 'backtick' not in spans and _ansi_dollar(raw, k + 1):
                text, k2, complete, _nul = ansi_span(k + 1)
                if not complete or k2 > end:
                    return end, state, False
                if spans and (b'\x01' in text or b'\x7f' in text):
                    raise ValueError('unsupported control byte in ANSI-C segment in here-document delimiter')
                emit(text, True)
                in_word = True
                k = k2
                continue
            if ck == '$' and k + 1 < end and raw[k + 1] == '"' and lex == 'code' and 'backtick' not in spans and _ansi_dollar(raw, k + 1):
                state = 'dquote'
                lex = 'dquote'
                in_word = True
                k += 2
                continue
            if ck == '$' and k + 1 < end and raw[k + 1] == '{' and spans and 'backtick' not in spans and not _ansi_dollar(raw, k + 1):
                raise ValueError('unsupported dollar pair before a brace in here-document delimiter')
            if ck == '$' and k + 1 < end and raw[k + 1] in '({' and 'backtick' not in spans and lex != 'sq':
                k, state, complete = consume_substitution_qr(
                    k, 'paren' if raw[k + 1] == '(' else 'brace', state, spans)
                if not complete:
                    return end, state, False
                in_word = True
                continue
            if ck == '`' and lex != 'sq':
                k, state, complete = consume_substitution_qr(k, 'backtick', state, spans)
                if not complete:
                    return end, state, False
                in_word = True
                continue
            emit(ck.encode('utf-8'), True)
            if ck in ' \t;|&<>\n':
                in_word = False
            else:
                in_word = True
            k += 1
        return k, state, True

    def consume_substitution_qr(j, kind, state, spans=None):
        if spans is None:
            spans = []
        # Quote-removal processing for a substitution span in a word that
        # undergoes quote removal; the removal state flows into and out
        # of the interior. Returns (end, state) or (index, state) with
        # the end at the failure point when the span is unclosed.
        end = extract_span(j, kind)
        if kind == 'paren' and raw[j + 1:j + 3] != '((' and 'backtick' not in spans:
            if end != -1 and _span_has_subshell(raw, j + 2, end - 1):
                raise ValueError('unsupported subshell substitution in here-document delimiter')
            if end != -1 and _span_has_case(raw, j + 2, end - 1):
                raise ValueError('unsupported case substitution in here-document delimiter')
            raise ValueError('unsupported command substitution in here-document delimiter')
        if end == -1:
            return len(raw), state, False
        if kind == 'backtick':
            emit(b'`', True)
            inner_end = end - 1
            spans.append(kind)
            _, state, _complete = removal_walk(j + 1, inner_end, state, in_brace=kind == 'brace', lex='code', spans=spans)
            spans.pop()
            emit(b'`', True)
            return end, state, _complete
        emit(b'$', True)
        emit(raw[j + 1].encode('utf-8'), True)
        spans.append(kind)
        _, state, _complete = removal_walk(j + 2, end - 1, state, in_brace=kind == 'brace', lex='code', spans=spans)
        spans.pop()
        if not _complete:
            return end, state, False
        if kind == 'paren':
            while out and out[-1:] == b'\n':
                out.pop()
                mask.pop()
        emit(raw[end - 1].encode('utf-8'), True)
        return end, state, True

    def word_has_quoted_segment(j):
        depth = 0
        k = j
        in_bt = False
        t_single = False
        t_ansi = False
        t_double = False
        in_word = False
        stack = []
        while k < len(raw) and (raw[k] in ' \t' or raw[k:k + 2] == '\\\n'):
            k += 2 if raw[k] == '\\' else 1
        while k < len(raw):
            ch = raw[k]
            if in_bt:
                if ch == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                if ch == '`':
                    in_bt = False
                k += 1
                continue
            if t_single:
                if t_ansi and ch == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                if ch == "'":
                    t_single = False
                    t_ansi = False
                k += 1
                continue
            if t_double:
                if ch == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                if ch == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
                    sub = extract_span(k, 'paren' if raw[k + 1] == '(' else 'brace')
                    if sub == -1:
                        return False
                    k = sub
                    continue
                if ch == '`':
                    sub = extract_span(k, 'backtick')
                    if sub == -1:
                        return False
                    k = sub
                    continue
                if ch == '"':
                    t_double = False
                k += 1
                continue
            if ch == '\\' and k + 1 < len(raw):
                if raw[k + 1] == '\n' and k + 2 < len(raw) \
                        and raw[k + 2] in '\'"' and k > 0 \
                        and raw[k - 1] == '$' \
                        and _ansi_dollar(raw, k + 2):
                    raise ValueError(
                        'unsupported continued span opener in '
                        'here-document delimiter')
                if depth == 0 and raw[k + 1] != '\n':
                    return True
                if raw[k + 1] != '\n':
                    in_word = True
                k += 2
                continue
            if ch == '#' and not in_word and (not stack or stack[-1] != '{'):
                while k < len(raw) and raw[k] != '\n':
                    k += 1
                continue
            if ch == '`':
                in_bt = True
                in_word = True
                k += 1
                continue
            if ch == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
                if depth == 0 and raw[k + 1] == '{' \
                        and _pair_consumed(raw, k):
                    raise ValueError(
                        'unsupported dollar pair before a brace in '
                        'here-document delimiter')
                depth += 1
                stack.append(raw[k + 1])
                in_word = False
                k += 2
                continue
            if depth > 0 and ch == '}':
                if stack and stack[-1] == 'B':
                    raise ValueError(
                        'unsupported literal brace in '
                        'here-document delimiter')
                for frame in reversed(stack):
                    if frame == 'P':
                        raise ValueError(
                            'unsupported literal parenthesis in '
                            'here-document delimiter')
                    if frame == '{':
                        break
            if depth > 0 and ch in '({':
                depth += 1
                stack.append('P' if ch == '(' else 'B')
                in_word = True
                k += 1
                continue
            if depth > 0 and ch in ')}' and stack \
                    and (stack[-1] in ('(', 'P')) == (ch == ')'):
                depth -= 1
                stack.pop()
                in_word = True
                k += 1
                continue
            if ch == "'":
                if depth == 0:
                    return True
                t_single = True
                t_ansi = k > 0 and raw[k - 1] == '$' and _ansi_dollar(raw, k)
                in_word = True
                k += 1
                continue
            if ch == '"':
                if depth == 0:
                    return True
                t_double = True
                in_word = True
                k += 1
                continue
            if depth == 0 and ch in ' \t|&;<>()':
                break
            if ch in ' \t;|&<>\n':
                in_word = False
            else:
                in_word = True
            k += 1
        return False

    def consume_substitution(j, kind, remove_quotes=False, in_backtick=False, in_dquote=False):
        if kind == 'paren' and raw[j + 1:j + 3] != '((':
            span_end = extract_span(j, kind)
            if span_end != -1 and _span_has_subshell(raw, j + 2, span_end - 1):
                raise ValueError('unsupported subshell substitution in here-document delimiter')
            if span_end != -1 and _span_has_case(raw, j + 2, span_end - 1):
                raise ValueError('unsupported case substitution in here-document delimiter')
            if not in_backtick:
                raise ValueError('unsupported command substitution in here-document delimiter')
        # raw[j] is '$' (for 'paren' and 'brace') or a backtick (for
        # 'backtick'); appends the span text and returns (end, complete).
        # In remove_quotes mode (a double-quoted context), inner double
        # quotes are removed and every emitted byte counts as quoted for
        # CTLESC masking; otherwise the span text is verbatim and unquoted.
        qmask = True if remove_quotes else False
        if kind == 'backtick':
            emit(b'`', False)
            k = j + 1
            opener = closer = '`'
            depth = 1
        else:
            emit(b'$', qmask)
            k = j + 1
            opener = '(' if kind == 'paren' else '{'
            closer = ')' if kind == 'paren' else '}'
            depth = 0
        s_single = False
        s_ansi = False
        s_double = False
        in_word = False
        while k < len(raw):
            ck = raw[k]
            if not s_single and not s_double and ck == '#' and not in_word and kind not in ('brace', 'backtick') and not in_backtick:
                while out and out[-1:] in (b' ', b'\t'):
                    out.pop()
                    mask.pop()
                while k < len(raw) and raw[k] != '\n':
                    k += 1
                continue
            if s_double:
                if ck == '\\' and k + 1 < len(raw):
                    nxt = raw[k + 1]
                    if remove_quotes:
                        if nxt != '\n':
                            emit(nxt.encode('utf-8'), True)
                    elif nxt == '\n':
                        pass
                    else:
                        emit(b'\\', False)
                        if nxt in '$`"\\':
                            emit(nxt.encode('utf-8'), False)
                        else:
                            emit(nxt.encode('utf-8'), False)
                    k += 2
                    continue
                if ck == '"':
                    s_double = False
                    if not remove_quotes:
                        emit(b'"', False)
                    k += 1
                    continue
                if ck == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
                    if raw[k + 1] == '{' and not in_backtick and not _ansi_dollar(raw, k + 1):
                        raise ValueError('unsupported dollar pair before a brace in here-document delimiter')
                    k, complete = consume_substitution(
                        k, 'paren' if raw[k + 1] == '(' else 'brace', remove_quotes,
                        in_backtick or kind == 'backtick', True)
                    if not complete:
                        return k, False
                    continue
                if ck == '`':
                    k, complete = consume_substitution(
                        k, 'backtick', remove_quotes, in_backtick or kind == 'backtick', False)
                    if not complete:
                        return k, False
                    continue
                emit(ck.encode('utf-8'), qmask)
                k += 1
                continue
            if s_single:
                if s_ansi and ck == '\\' and k + 1 < len(raw):
                    emit(b'\\', qmask)
                    emit(raw[k + 1].encode('utf-8'), qmask)
                    k += 2
                    continue
                if ck == "'":
                    s_single = False
                    s_ansi = False
                    emit(b"'", qmask)
                    k += 1
                    continue
                emit(ck.encode('utf-8'), qmask)
                k += 1
                continue
            if ck == '\\' and k + 1 < len(raw):
                nxt = raw[k + 1]
                if remove_quotes:
                    if nxt in '$`"\\':
                        emit(nxt.encode('utf-8'), True)
                    elif nxt != '\n':
                        emit(b'\\', True)
                        emit(nxt.encode('utf-8'), True)
                elif nxt != '\n':
                    emit(b'\\', False)
                    emit(nxt.encode('utf-8'), False)
                if nxt != '\n':
                    in_word = True
                k += 2
                continue
            if ck == '"' and kind != 'backtick' and not in_backtick:
                s_double = True
                in_word = True
                if not remove_quotes:
                    emit(b'"', False)
                k += 1
                continue
            if ck == "'" and kind != 'backtick' and not in_backtick:
                s_single = True
                s_ansi = k > 0 and raw[k - 1] == '$' and _ansi_dollar(raw, k)
                in_word = True
                emit(b"'", qmask)
                k += 1
                continue
            if ck == '`':
                if kind == 'backtick':
                    emit(b'`', False)
                    return k + 1, True
                k, complete = consume_substitution(
                    k, 'backtick', remove_quotes, in_backtick or kind == 'backtick', False)
                if not complete:
                    return k, False
                in_word = True
                continue
            if kind == 'brace' and not in_backtick and ck == '$' and k + 1 < len(raw) and raw[k + 1] == '"' \
                    and _ansi_dollar(raw, k + 1):
                # A locale segment inside an unquoted parameter
                # expansion loses its '$' when Bash forms the
                # delimiter; its quotes stay as literal characters.
                in_word = True
                k += 1
                continue
            if kind == 'brace' and not in_backtick and ck == '$' and k + 1 < len(raw) and raw[k + 1] == "'" \
                    and _ansi_dollar(raw, k + 1):
                text, k2, complete, _nul = ansi_span(k + 1)
                if not complete:
                    return k, False
                if b'\x01' in text or b'\x7f' in text:
                    raise ValueError('unsupported control byte in ANSI-C segment in here-document delimiter')
                if in_dquote:
                    if _nul:
                        raise ValueError('unsupported decoded NUL in ANSI-C segment in here-document delimiter')
                    if b'\\' in text or b'"' in text:
                        raise ValueError('unsupported decoded escape in ANSI-C segment in here-document delimiter')
                    emit(text, True)
                elif text == b"'":
                    emit(b"\\'", True)
                else:
                    emit(b"'", True)
                    emit(text.replace(b"'", b"'\\''"), True)
                    emit(b"'", True)
                in_word = True
                k = k2
                continue
            if ck == '$' and k + 1 < len(raw) and raw[k + 1] in '({' and kind != 'backtick' and not in_backtick:
                if raw[k + 1] == '{' and not _ansi_dollar(raw, k + 1):
                    raise ValueError('unsupported dollar pair before a brace in here-document delimiter')
                k, complete = consume_substitution(
                    k, 'paren' if raw[k + 1] == '(' else 'brace', remove_quotes,
                    in_backtick or kind == 'backtick', in_dquote)
                if not complete:
                    return k, False
                in_word = True
                continue
            if kind != 'backtick' and ck == opener:
                depth += 1
                emit(ck.encode('utf-8'), qmask)
                k += 1
                continue
            if kind != 'backtick' and ck == closer:
                depth -= 1
                if depth == 0 and kind == 'paren' and not in_backtick:
                    while out and out[-1:] == b'\n':
                        out.pop()
                        mask.pop()
                emit(ck.encode('utf-8'), qmask)
                k += 1
                if depth == 0:
                    return k, True
                continue
            emit(ck.encode('utf-8'), qmask)
            if ck in ' \t;|&<>\n':
                in_word = False
            else:
                in_word = True
            k += 1
        return k, False

    def word_complete(j):
        state = 'code'
        ansi = False
        k = j
        while k < len(raw):
            ck = raw[k]
            if state == 'sq':
                if ansi and ck == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                if ck == "'":
                    state = 'code'
                    ansi = False
                k += 1
                continue
            if state == 'dquote':
                if ck == '\\' and k + 1 < len(raw) and raw[k + 1] in '$`"\\\n':
                    k += 2
                    continue
                if ck == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
                    sub = extract_span(k, 'paren' if raw[k + 1] == '(' else 'brace')
                    if sub == -1:
                        return False, k
                    k = sub
                    continue
                if ck == '`':
                    sub = extract_span(k, 'backtick')
                    if sub == -1:
                        return False, k
                    k = sub
                    continue
                if ck == '"':
                    state = 'code'
                k += 1
                continue
            if ck in ' \t|&;<>()':
                break
            if ck == '\\':
                if k + 1 >= len(raw):
                    return False, k
                k += 2
                continue
            if ck == "'":
                state = 'sq'
                ansi = k > 0 and raw[k - 1] == '$' and not _is_escaped(raw, k - 1)
                k += 1
                continue
            if ck == '"':
                state = 'dquote'
                k += 1
                continue
            if ck == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
                sub = extract_span(k, 'paren' if raw[k + 1] == '(' else 'brace')
                if sub == -1:
                    return False, k
                k = sub
                continue
            if ck == '`':
                sub = extract_span(k, 'backtick')
                if sub == -1:
                    return False, k
                k = sub
                continue
            k += 1
        return state == 'code', k

    _reject_continued_span_openers(raw, j)
    qr_word = word_has_quoted_segment(j)
    word_start = j
    while word_start < len(raw) and (raw[word_start] in ' \t' or raw[word_start:word_start + 2] == '\\\n'):
        word_start += 2 if raw[word_start] == '\\' else 1
    _marker = op_end
    while raw[_marker:_marker + 2] == '\\\n':
        _marker += 2
    if not marker_done and _marker > op_end and _marker == word_start \
            and raw[word_start] == '-':
        # '<<' and '-' separated only by continuations: the '-'
        # is the strip-tabs marker, not part of the word. A
        # blank before the continuation makes the '-' word
        # text instead, so the decision is taken from the
        # position immediately after '<<', not from the
        # blank-skipped word start.
        word_start += 1
        j = word_start
    _complete, _word_end = word_complete(word_start) if qr_word else (False, word_start)
    if qr_word and _complete and _word_end + 2 == len(raw) \
            and raw[_word_end] in '<>' and raw[_word_end + 1] == '\\':
        # The word stops at a '<' or '>' whose continuation
        # backslash is the last character of the text: the word
        # may continue as a process substitution on the next
        # line, so the fragment is carried instead of completed
        # (the plain walk's trailing check does not run on this
        # fast path).
        return None, True, False, _word_end
    if qr_word and _complete:
        walked_to, _word_state, walked = removal_walk(word_start, _word_end, 'code', top=True)
        if walked:
            encoded = bytearray()
            for byte, was_quoted in zip(bytes(out), bytes(mask)):
                if was_quoted and byte in (0x01, 0x7F):
                    encoded.append(0x01)
                encoded.append(byte)
            return bytes(encoded).decode('utf-8', 'surrogateescape'), True, True, walked_to
        out.clear()
        mask.clear()
    while j < len(raw):
        ch = raw[j]
        if ch in ' \t':
            if parsed:
                break
            j += 1
            continue
        if ch in '|&;<>()':
            if ch in '<>' and j + 2 == len(raw) and raw[j + 1] == '\\':
                # A '<' or '>' whose continuation backslash is the
                # last character of the text: the word may continue
                # as a process substitution on the next line, so
                # the fragment is carried instead of completed.
                return None, quoted, False, j
            break
        if ch == '\\' and j + 1 < len(raw) and raw[j + 1] == '\n' and not parsed:
            j += 2
            continue
        if ch == '$' and j + 1 < len(raw) and raw[j + 1] in '({':
            if qr_word:
                j, _qr_state, complete = consume_substitution_qr(j, 'paren' if raw[j + 1] == '(' else 'brace', 'code')
            else:
                j, complete = consume_substitution(j, 'paren' if raw[j + 1] == '(' else 'brace')
            if not complete:
                return None, quoted, False, j
            parsed = True
            continue
        if ch == '`':
            if qr_word:
                j, _qr_state, complete = consume_substitution_qr(j, 'backtick', 'code')
                if not complete:
                    return None, quoted, False, j
                parsed = True
                continue
            k = j + 1
            end = -1
            while k < len(raw):
                if raw[k] == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                if raw[k] == '`':
                    end = k
                    break
                k += 1
            if end == -1:
                return None, quoted, False, j
            seg = raw[j:end + 1]
            cleaned = []
            s = 0
            while s < len(seg):
                if seg[s] == '\\' and s + 1 < len(seg):
                    if seg[s + 1] != '\n':
                        cleaned.append(seg[s:s + 2])
                    s += 2
                    continue
                cleaned.append(seg[s])
                s += 1
            emit(''.join(cleaned).encode('utf-8'), False)
            parsed = True
            j = end + 1
            continue
        parsed = True
        ansi = False
        if ch == '$' and j + 1 < len(raw) and raw[j + 1] in '"\'' \
                and _ansi_dollar(raw, j + 1):
            quoted = True
            ansi = raw[j + 1] == "'"
            j += 1
            ch = raw[j]
        if ch == '\\':
            if j + 1 >= len(raw):
                return None, quoted, False, j
            if raw[j + 1] == '\n':
                j += 2
                continue
            quoted = True
            emit(raw[j + 1].encode('utf-8'), False)
            j += 2
            continue
        if ch == "'" and ansi:
            quoted = True
            span_start = len(out)
            j += 1
            closed = False
            simple = {'a': 7, 'b': 8, 'e': 27, 'E': 27, 'f': 12,
                      'n': 10, 'r': 13, 't': 9, 'v': 11}
            while j < len(raw):
                if raw[j] == "'":
                    closed = True
                    j += 1
                    break
                if raw[j] == '\\' and j + 1 < len(raw):
                    esc = raw[j + 1]
                    if esc in simple:
                        emit(bytes([simple[esc]]), True)
                        j += 2
                        continue
                    if esc in '\\\'"?':
                        emit(esc.encode('utf-8'), True)
                        j += 2
                        continue
                    if esc == 'x':
                        digits = ''
                        k = j + 2
                        while k < len(raw) and len(digits) < 2 and raw[k] in '0123456789abcdefABCDEF':
                            digits += raw[k]
                            k += 1
                        if digits:
                            emit(bytes([int(digits, 16)]), True)
                            j = k
                            continue
                    if esc in 'uU':
                        width = 4 if esc == 'u' else 8
                        digits = ''
                        k = j + 2
                        while k < len(raw) and len(digits) < width and raw[k] in '0123456789abcdefABCDEF':
                            digits += raw[k]
                            k += 1
                        if digits:
                            emit(_utf8_classic(int(digits, 16)), True)
                            j = k
                            continue
                    if esc in '01234567':
                        digits = ''
                        k = j + 1
                        while k < len(raw) and len(digits) < 3 and raw[k] in '01234567':
                            digits += raw[k]
                            k += 1
                        emit(bytes([int(digits, 8) % 256]), True)
                        j = k
                        continue
                    if esc == 'c':
                        if j + 2 >= len(raw):
                            return None, quoted, False, j
                        operand = raw[j + 2]
                        if operand == "'":
                            emit(b'\\c', True)
                            j += 2
                            continue
                        if operand == '\\' and raw[j + 3:j + 4] == "'":
                            emit(b"\x1c'", True)
                            j += 4
                            continue
                        if operand == '\\' and raw[j + 3:j + 4] == '\\':
                            emit(b'\x1c', True)
                            j += 4
                            continue
                        if operand == '?':
                            emit(b'\x7f', True)
                        else:
                            operand_bytes = operand.encode('utf-8')
                            emit(bytes([operand_bytes[0] & 0x1F]) + operand_bytes[1:], True)
                        j += 3
                        continue
                    emit(b'\\', True)
                    emit(esc.encode('utf-8'), True)
                    j += 2
                    continue
                emit(raw[j].encode('utf-8'), True)
                j += 1
            if not closed:
                return None, quoted, False, j
            segment = bytes(out[span_start:])
            if b'\x00' in segment:
                cut = span_start + segment.index(b'\x00')
                del out[cut:]
                del mask[cut:]
            continue
        if ch == "'":
            quoted = True
            end = raw.find("'", j + 1)
            if end == -1:
                return None, quoted, False, j
            emit(raw[j + 1:end].encode('utf-8'), True)
            j = end + 1
            continue
        if ch == '"':
            quoted = True
            j += 1
            segment_end = -1
            scan = j
            while scan < len(raw):
                if raw[scan] == '\\' and scan + 1 < len(raw):
                    scan += 2
                    continue
                if raw[scan] == '$' and scan + 1 < len(raw) and raw[scan + 1] in '({':
                    sub = extract_span(scan, 'paren' if raw[scan + 1] == '(' else 'brace')
                    if sub == -1:
                        break
                    scan = sub
                    continue
                if raw[scan] == '`':
                    sub = extract_span(scan, 'backtick')
                    if sub == -1:
                        break
                    scan = sub
                    continue
                if raw[scan] == '"':
                    segment_end = scan
                    break
                scan += 1
            if segment_end == -1:
                return None, quoted, False, j
            removal_walk(j, segment_end + 1, 'dquote')
            j = segment_end + 1
            continue
        emit(ch.encode('utf-8'), False)
        j += 1
    if not parsed:
        return None, False, True, j
    encoded = bytearray()
    for byte, was_quoted in zip(bytes(out), bytes(mask)):
        if was_quoted and byte in (0x01, 0x7F):
            encoded.append(0x01)
        encoded.append(byte)
    return bytes(encoded).decode('utf-8', 'surrogateescape'), quoted, True, j


def _span_has_subshell(text, start, end):
    k = start
    state = 'code'
    ansi = False
    word = ''
    prev_word = ''
    prev_char = ''
    reserved = {'if', 'then', 'else', 'elif', 'while', 'until', 'do',
                'for', 'time', '!', '{', '}'}
    while k < end:
        ch = text[k]
        if state == 'sq':
            if ansi and ch == '\\' and k + 1 < end:
                k += 2
                continue
            if ch == "'":
                state = 'code'
                ansi = False
            k += 1
            continue
        if state == 'dquote':
            if ch == '\\' and k + 1 < end and text[k + 1] in '$`"\\\n':
                k += 2
                continue
            if ch == '"':
                state = 'code'
            k += 1
            continue
        if ch == '\\' and k + 1 < end:
            if word:
                prev_word = word
                word = ''
            prev_char = text[k + 1]
            k += 2
            continue
        if ch == "'":
            state = 'sq'
            ansi = k > 0 and text[k - 1] == '$'
            if word:
                prev_word = word
                word = ''
            prev_char = "'"
            k += 1
            continue
        if ch == '"':
            state = 'dquote'
            if word:
                prev_word = word
                word = ''
            prev_char = '"'
            k += 1
            continue
        if ch == '$' and k + 1 < end and text[k + 1] in '({':
            sub = _extract_span_in(text, k, 'paren' if text[k + 1] == '(' else 'brace')
            if sub == -1:
                return False
            word = ''
            prev_word = ''
            prev_char = ')'
            k = sub
            continue
        if ch == '`':
            sub = _extract_span_in(text, k, 'backtick')
            if sub == -1:
                return False
            word = ''
            prev_word = ''
            prev_char = '`'
            k = sub
            continue
        if ch == '(' and text[k + 1:k + 2] != '(':
            if prev_char in ('', ';', '&', '|', '(', '\n', '{', '}', '!') or prev_word in reserved:
                return True
        if ch.isalnum() or ch == '_':
            word += ch
        elif ch == '-' and not word and (k == start or text[k - 1] in ' \t;|&('):
            word = '-'
        else:
            if word:
                if not (prev_word == 'time' and word.startswith('-')):
                    prev_word = word
                word = ''
            if ch not in ' \t':
                prev_char = ch
        k += 1
    return False


def _span_has_case(text, start, end):
    k = start
    state = 'code'
    ansi = False
    word = ''
    prev_word = ''
    prev_char = ''
    ctx_char = ''
    ctx_word = ''
    reserved = {'if', 'then', 'else', 'elif', 'while', 'until', 'do',
                'for', 'time', '!', '{', '}'}
    def at_boundary():
        return (ctx_word in reserved or ctx_char in (';', '&', '|', '(', '\n', '{', '}', '!')
                or (ctx_char == '' and ctx_word == ''))
    while k < end:
        ch = text[k]
        if state == 'sq':
            if ansi and ch == '\\' and k + 1 < end:
                k += 2
                continue
            if ch == "'":
                state = 'code'
                ansi = False
            k += 1
            continue
        if state == 'dquote':
            if ch == '\\' and k + 1 < end and text[k + 1] in '$`"\\\n':
                k += 2
                continue
            if ch == '"':
                state = 'code'
            k += 1
            continue
        if ch == '\\' and k + 1 < end:
            if word:
                prev_word = word
                word = ''
            prev_char = text[k + 1]
            k += 2
            continue
        if ch == "'":
            state = 'sq'
            ansi = k > 0 and text[k - 1] == '$'
            if word:
                prev_word = word
                word = ''
            prev_char = "'"
            k += 1
            continue
        if ch == '"':
            state = 'dquote'
            if word:
                prev_word = word
                word = ''
            prev_char = '"'
            k += 1
            continue
        if ch == '$' and k + 1 < end and text[k + 1] in '({':
            sub = _extract_span_in(text, k, 'paren' if text[k + 1] == '(' else 'brace')
            if sub == -1:
                return False
            word = ''
            prev_word = ''
            prev_char = ')'
            k = sub
            continue
        if ch == '`':
            sub = _extract_span_in(text, k, 'backtick')
            if sub == -1:
                return False
            word = ''
            prev_word = ''
            prev_char = '`'
            k = sub
            continue
        if ch.isalnum() or ch == '_':
            if not word:
                ctx_char = prev_char
                ctx_word = prev_word
            word += ch
        elif ch == '-' and not word and (k == start or text[k - 1] in ' \t;|&('):
            ctx_char = prev_char
            ctx_word = prev_word
            word = '-'
        else:
            if word == 'case' and at_boundary():
                return True
            if word:
                if not (prev_word == 'time' and word.startswith('-')):
                    prev_word = word
                word = ''
            if ch not in ' \t':
                prev_char = ch
        k += 1
    return word == 'case' and at_boundary()


def _is_escaped(text, pos):
    count = 0
    j = pos - 1
    while j >= 0 and text[j] == '\\':
        count += 1
        j -= 1
    return count % 2 == 1


def _ansi_dollar(text, k, live=None, literal=None):
    # True when the '$' at k - 1 opens an ANSI-C or locale span for the
    # quote at k: the run of unescaped '$' ending at k - 1 must be odd,
    # so a '$' consumed as the second half of a '$$' pair never opens
    # a span, while a lone or third '$' still does. A backslash-newline
    # pair is removed before the word is read, so it does not break
    # the run: a '$' before it and a '$' after it are adjacent.
    run = 0
    p = k - 1
    while p >= 0:
        if text[p] == '\n' and p - 1 >= 0 and text[p - 1] == '\\' \
                and not _is_escaped(text, p - 1):
            p -= 2
            continue
        if text[p] == '$':
            if literal is not None and p in literal:
                break
            if (live is not None and p in live) or not _is_escaped(text, p):
                run += 1
                p -= 1
                continue
        break
    return run % 2 == 1


def _pair_consumed(text, k, live=None, literal=None):
    # True when the '$' at k is consumed as the second half of a '$$'
    # pair: the run of unescaped '$' ending at k is even, so that '$'
    # opens nothing and a following '{' is literal text. The run is
    # counted over the logical line, as in _ansi_dollar.
    run = 0
    p = k
    while p >= 0:
        if text[p] == '\n' and p - 1 >= 0 and text[p - 1] == '\\' \
                and not _is_escaped(text, p - 1):
            p -= 2
            continue
        if text[p] == '$':
            if literal is not None and p in literal:
                break
            if (live is not None and p in live) or not _is_escaped(text, p):
                run += 1
                p -= 1
                continue
        break
    return run % 2 == 0


def _pattern_operator(raw, j):
    # j indexes the '$' of a '${' expansion; scan its parameter
    # part for the first operator and return True unless that
    # operator is reached cleanly, with a balanced typed
    # delimiter stack, and is unambiguously in the safe
    # default-value or substring family (:-, -, :=, =, :?, ?,
    # :+, +, or ':' alone), whose operands Bash serializes the
    # way the walk does. The scan skips continuations and quoted
    # segments (ANSI-C segments with escape awareness, plain
    # single quotes without); an unmatched closer or the end of
    # the text fails closed.
    pairs = {'(': ')', '{': '}', '[': ']'}
    k = j + 2
    stack = []
    while k < len(raw):
        if raw[k:k + 2] == '\\\n':
            k += 2
            continue
        ch = raw[k]
        if not stack and ch in '%#/^,@':
            return True
        if not stack and ch in ':-=?+':
            return False
        if not stack and ch == '}':
            return False
        if ch == '\\' and k + 1 < len(raw):
            k += 2
            continue
        if ch == "'":
            ansi = _ansi_dollar(raw, k)
            k += 1
            while k < len(raw) and raw[k] != "'":
                if ansi and raw[k] == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                k += 1
            k += 1
            continue
        if ch in '"`':
            quote = ch
            k += 1
            while k < len(raw) and raw[k] != quote:
                if raw[k] == '\\' and k + 1 < len(raw):
                    k += 2
                    continue
                k += 1
            k += 1
            continue
        if ch == '$' and k + 1 < len(raw) and raw[k + 1] in '({':
            stack.append(raw[k + 1])
            k += 2
            continue
        if ch in '({[':
            stack.append(ch)
            k += 1
            continue
        if ch in ')}]':
            if not stack or pairs[stack[-1]] != ch:
                return True
            stack.pop()
            k += 1
            continue
        k += 1
    return True


def _reject_continued_span_openers(raw, j):
    # Fail closed on an ANSI-C, locale, or expansion opener split by
    # one or more backslash-newline continuations: Bash removes the
    # continuations before recognizing the opener, but the delimiter
    # dispatch sites require the '$' and its opener to be physically
    # adjacent, so the continued form is modeled incorrectly. The scan
    # walks the whole word, so an earlier quoted segment cannot hide
    # a later continued opener. It tracks expansion nesting, so
    # whitespace inside an expansion span does not end the scan
    # early, and it tracks quote contexts, including expansions and
    # backtick segments nested inside double quotes: a continued
    # expansion opener is rejected in any unquoted or double-quoted
    # context, and a continued span opener is rejected wherever the
    # '$' would open the span, which inside double quotes means
    # inside an expansion span (elsewhere in double quotes the '$'
    # and the quote are literal text and the form stays modeled).
    # Single-quoted and backtick interiors are literal and skipped.
    # A '$' whose parity makes it part of a pair (see _ansi_dollar)
    # is not an opener and stays modeled.
    k = j
    while k < len(raw) and (raw[k] in ' \t' or (raw[k] == '\\'
                             and k + 1 < len(raw) and raw[k + 1] == '\n')):
        k += 2 if raw[k] == '\\' else 1
    # Quote contexts: ('sq', ansi), ('dq', expansion base), ('bt',).
    ctx = []
    # Expansion frames: (opener, quote-context depth at the opener).
    stack = []

    def in_dq_expansion():
        return bool(ctx) and ctx[-1][0] == 'dq' \
            and len(stack) > ctx[-1][1]

    def span_flags():
        for frame in reversed(stack):
            if frame[0] == '{' and frame[1] == len(ctx):
                return frame[3]
        return None

    while k < len(raw):
        ch = raw[k]
        top = ctx[-1][0] if ctx else None
        if top == 'sq':
            if ctx[-1][1] and ch == '\\' and k + 1 < len(raw):
                k += 2
                continue
            if len(ctx[-1]) > 2 and ctx[-1][2] is not None \
                    and not ctx[-1][1] and ch == '"':
                raise ValueError(
                    'unsupported mixed quotes in double-quoted '
                    'expansion in here-document delimiter')
            if len(ctx[-1]) > 2 and ch == '\\' and k + 1 < len(raw) \
                    and raw[k + 1] == '\n':
                # A continuation inside a single-quoted segment
                # nested in a double-quoted expansion: Bash keeps
                # the newline in the delimiter there, which the
                # quote-removal walk does not reproduce.
                raise ValueError(
                    'unsupported continued single-quoted segment '
                    'in double-quoted expansion in here-document '
                    'delimiter')
            if ch == "'":
                ctx.pop()
            k += 1
            continue
        if top == 'bt':
            if ch == '\\' and k + 1 < len(raw):
                k += 2
                continue
            if ch == '`':
                ctx.pop()
            k += 1
            continue
        if ch == '\\' and k + 1 < len(raw) and (
                top != 'dq' or raw[k + 1] in '"\\$`\n'
                or in_dq_expansion()):
            k += 2
            continue
        if ch == '$':
            q = k + 1
            while q + 1 < len(raw) and raw[q] == '\\' and raw[q + 1] == '\n':
                q += 2
            if q > k + 1 and q < len(raw) \
                    and not _pair_consumed(raw, k):
                if raw[q] in '{(':
                    raise ValueError(
                        'unsupported continued expansion opener in '
                        'here-document delimiter')
                if raw[q] in '\'"' and _ansi_dollar(raw, q) \
                        and (top != 'dq' or in_dq_expansion()):
                    raise ValueError(
                        'unsupported continued span opener in '
                        'here-document delimiter')
            if top == 'dq' and k + 1 < len(raw) \
                    and raw[k + 1] in '\'"' \
                    and _ansi_dollar(raw, k + 1):
                brace = None
                for frame in reversed(stack):
                    if frame[0] == '{' and frame[1] == len(ctx):
                        brace = frame
                        break
                if brace is not None \
                        and _pattern_operator(raw, brace[2]):
                    raise ValueError(
                        'unsupported quoted segment in pattern '
                        'operand in here-document delimiter')
            if q < len(raw) and raw[q] == '[' \
                    and not _pair_consumed(raw, k):
                raise ValueError(
                    'unsupported legacy arithmetic in '
                    'here-document delimiter')
            if k + 1 < len(raw) and raw[k + 1] in '\'"' \
                    and _ansi_dollar(raw, k + 1) \
                    and any(frame[0] == 'A' for frame in stack):
                # Bash drops the '$' of an ANSI-C or locale
                # segment inside an arithmetic span when
                # forming the delimiter; the span is modeled
                # as a verbatim unit, so the segment is
                # rejected instead.
                raise ValueError(
                    'unsupported quoted segment in arithmetic '
                    'span in here-document delimiter')
            if k + 1 < len(raw) and raw[k + 1] in '({':
                stack.append((raw[k + 1], len(ctx), k,
                              {} if top == 'dq' and raw[k + 1] == '{' else None))
                if raw[k + 1] == '(' and k + 2 < len(raw) \
                        and raw[k + 2] == '(':
                    stack.append(('A', len(ctx), k, None))
                    k += 3
                    continue
                k += 2
                continue
            k += 1
            continue
        if ch == '}' and stack and stack[-1][0] == 'B' \
                and (top != 'dq' or stack[-1][1] == len(ctx)):
            # A bare '{' inside an expansion does not nest: Bash
            # closes the expansion at this '}', so any framing
            # that treats the brace as an opener mis-models the
            # word (the quote classifier rejects the unquoted
            # form; a quoted word never reaches it).
            raise ValueError(
                'unsupported literal brace in here-document '
                'delimiter')
        if ch in '<>' and stack \
                and (top != 'dq' or stack[-1][1] == len(ctx)):
            # A process substitution inside an expansion span:
            # Bash normalizes its command text when forming the
            # delimiter, which the verbatim span model cannot
            # reproduce. Quoted and literal interiors are not
            # inspected (their contexts consume these characters
            # before this point, or fail the context test).
            q = k + 1
            while q + 1 < len(raw) and raw[q] == '\\' and raw[q + 1] == '\n':
                q += 2
            if q < len(raw) and raw[q] == '(':
                raise ValueError(
                    'unsupported process substitution in '
                    'here-document delimiter')
        if top == 'dq':
            if len(ctx[-1]) > 2 and ctx[-1][2] is not None \
                    and ch == "'":
                raise ValueError(
                    'unsupported mixed quotes in double-quoted '
                    'expansion in here-document delimiter')
            if ch == '"':
                if len(stack) <= ctx[-1][1]:
                    ctx.pop()
                else:
                    ctx.append(('dq', len(stack), span_flags()))
                k += 1
                continue
            if ch == '`':
                ctx.append(('bt',))
                k += 1
                continue
            if ch == "'" and len(stack) > ctx[-1][1]:
                ctx.append(('sq', _ansi_dollar(raw, k), span_flags()))
                k += 1
                continue
            if stack and stack[-1][1] == len(ctx) and ch in '({':
                stack.append(('P' if ch == '(' else 'B', len(ctx), k, None))
                k += 1
                continue
            if stack and stack[-1][1] == len(ctx) and ch in ')}' \
                    and (stack[-1][0] in ('(', 'P', 'A')) == (ch == ')'):
                stack.pop()
                k += 1
                continue
            k += 1
            continue
        if ch == "'":
            ctx.append(('sq', _ansi_dollar(raw, k)))
            k += 1
            continue
        if ch == '"':
            ctx.append(('dq', len(stack)))
            k += 1
            continue
        if ch == '`':
            ctx.append(('bt',))
            k += 1
            continue
        if stack and ch in '({':
            stack.append(('P' if ch == '(' else 'B', len(ctx), k, None))
            k += 1
            continue
        if stack and ch in ')}' \
                and (stack[-1][0] in ('(', 'P', 'A')) == (ch == ')'):
            stack.pop()
            k += 1
            continue
        if not stack and ch in ' \t;|&<>\n':
            if ch in '<>':
                q = k + 1
                while q + 1 < len(raw) and raw[q] == '\\' and raw[q + 1] == '\n':
                    q += 2
                if q < len(raw) and raw[q] == '(':
                    raise ValueError(
                        'unsupported process substitution in '
                        'here-document delimiter')
            break
        k += 1


def _bracket_closes(text, i):
    balance = 1
    parens = 0
    j = i + 1
    in_single = False
    in_ansi = False
    in_double = False
    while j < len(text):
        ch = text[j]
        if in_double:
            if ch == '\\' and j + 1 < len(text):
                j += 2
                continue
            if ch == '"':
                in_double = False
            j += 1
            continue
        if in_single:
            if in_ansi and ch == '\\' and j + 1 < len(text):
                j += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi = False
            j += 1
            continue
        if ch == '#' and (j == 0 or text[j - 1] in ' \t;|&()<>'):
            return -1
        if ch == '\\' and j + 1 < len(text):
            j += 2
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
            in_ansi = j > 0 and text[j - 1] == '$' and _ansi_dollar(text, j)
        elif ch == '[':
            balance += 1
        elif ch == ']':
            balance -= 1
            if balance == 0:
                return j if j > i + 1 else -1
        elif ch == '(':
            parens += 1
        elif ch == ')':
            if parens > 0:
                parens -= 1
        elif ch == ';' and parens == 0:
            return -1
        j += 1
    return -1


def _shell_words(text):
    words = []
    current = []
    in_single = False
    in_ansi = False
    in_double = False
    j = 0
    while j < len(text):
        ch = text[j]
        if in_double:
            current.append(ch)
            if ch == '\\' and j + 1 < len(text):
                current.append(text[j + 1])
                j += 2
                continue
            if ch == '"':
                in_double = False
            j += 1
            continue
        if in_single:
            current.append(ch)
            if in_ansi and ch == '\\' and j + 1 < len(text):
                current.append(text[j + 1])
                j += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi = False
            j += 1
            continue
        if ch == '\\' and j + 1 < len(text):
            current.append(ch)
            current.append(text[j + 1])
            j += 2
            continue
        if ch == '"':
            in_double = True
            current.append(ch)
        elif ch == "'":
            in_single = True
            in_ansi = j > 0 and text[j - 1] == '$' and _ansi_dollar(text, j)
            current.append(ch)
        elif ch in ' \t':
            if current:
                words.append(''.join(current))
                current = []
        else:
            current.append(ch)
        j += 1
    if current:
        words.append(''.join(current))
    return words


def _command_tail(text):
    in_single = False
    in_ansi = False
    in_double = False
    last = -1
    j = 0
    while j < len(text):
        ch = text[j]
        if in_double:
            if ch == '\\' and j + 1 < len(text):
                j += 2
                continue
            if ch == '"':
                in_double = False
            j += 1
            continue
        if in_single:
            if in_ansi and ch == '\\' and j + 1 < len(text):
                j += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi = False
            j += 1
            continue
        if ch == '\\' and j + 1 < len(text):
            if text[j + 1] == '`':
                last = j + 1
            j += 2
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
            in_ansi = j > 0 and text[j - 1] == '$' and _ansi_dollar(text, j)
        elif ch in ';&|()`':
            last = j
        j += 1
    return text[last + 1:]


def _subscript_context(text, i, close, depth, live=None, literal=None):
    if depth > 0:
        return True
    expansion = re.search(r'\$\{[!#]?[A-Za-z_][A-Za-z0-9_]*$', text[:i])
    if expansion is not None and not _is_escaped(text, expansion.start()) and not _pair_consumed(text, expansion.start(), live, literal):
        return True
    if text[close + 1:close + 2] != '=' and text[close + 1:close + 3] != '+=':
        return False
    anchored = re.search(r'(?:^|[\s;&|()`])([A-Za-z_][A-Za-z0-9_]*)$', text[:i])
    if anchored is None:
        return False
    prefix = text[:anchored.start(1)].rstrip()
    if not prefix:
        return True
    if prefix[-1] == '`' or (prefix[-1] in ';&|(`' and not _is_escaped(prefix, len(prefix) - 1)):
        return True
    words = _shell_words(_command_tail(prefix))
    introducers = {'if', 'while', 'until', 'then', 'do', 'else', 'elif',
                   'time', '!', '{', '}'}
    while words and words[0] in introducers:
        words.pop(0)
    return all(_is_assignment_word(word) for word in words)


def _subscript_context_open(text, i, depth, live=None, literal=None):
    # _subscript_context for a bracket whose closing bracket is not
    # on this text (a multiline subscript): the expansion form and
    # the anchored-assignment analysis apply, without the check on
    # what follows the closing bracket.
    if depth > 0:
        return True
    expansion = re.search(r'\$\{[!#]?[A-Za-z_][A-Za-z0-9_]*$', text[:i])
    if expansion is not None and not _is_escaped(text, expansion.start()) and not _pair_consumed(text, expansion.start(), live, literal):
        return True
    anchored = re.search(r'(?:^|[\s;&|()`])([A-Za-z_][A-Za-z0-9_]*)$', text[:i])
    if anchored is None:
        return False
    prefix = text[:anchored.start(1)].rstrip()
    if not prefix:
        return True
    if prefix[-1] == '`' or (prefix[-1] in ';&|(`' and not _is_escaped(prefix, len(prefix) - 1)):
        return True
    words = _shell_words(_command_tail(prefix))
    introducers = {'if', 'while', 'until', 'then', 'do', 'else', 'elif',
                   'time', '!', '{', '}'}
    while words and words[0] in introducers:
        words.pop(0)
    return all(_is_assignment_word(word) for word in words)


def _is_assignment_word(word):
    match = re.match(r'[A-Za-z_][A-Za-z0-9_]*', word)
    if match is None:
        return False
    pos = match.end()
    if pos < len(word) and word[pos] == '[':
        close = _bracket_closes(word, pos)
        if close == -1:
            return False
        pos = close + 1
    if pos < len(word) and word[pos] == '+':
        pos += 1
    return pos < len(word) and word[pos] == '='


def _backtick_run(text, i, layers):
    # Inside backtick frames, resolve the backslash run at
    # text[i] by applying Bash's backtick unescaping pass once
    # per open backtick frame (layers holds each open frame's
    # opened-from-double-quotes flag, outermost first): a pass
    # collapses backslash pairs, and removes a lone trailing
    # backslash before a character that is special for that
    # layer ($, `, \, plus " for a double-quoted layer).
    # Returns (end, action, layer) with action 'dollar-live'
    # or 'char-live' (end is the character's own index),
    # 'literal', 'quote-toggle', 'tick-toggle', or 'tick-close'
    # (layer says which open backtick frame, counting from the
    # outermost, the backtick terminates), or None when the run
    # is at the end of the text. The character is live in the
    # innermost command when the backslash count before it is
    # even after every pass.
    j = i
    while j < len(text) and text[j] == '\\':
        j += 1
    if j >= len(text):
        return None
    ch = text[j]
    bs = j - i
    if ch == '`':
        rest = bs
        for layer_idx in range(len(layers)):
            if rest % 2 == 0:
                return (j + 1, 'tick-close', layer_idx)
            rest //= 2
        return (j + 1, 'tick-toggle', None)
    for from_dq in layers:
        if ch in '$`\\' or (from_dq and ch == '"'):
            bs //= 2
        else:
            bs = (bs + 1) // 2
    if bs % 2 == 1:
        return (j + 1, 'literal', None)
    if ch == '$':
        return (j, 'dollar-live', None)
    if ch == '"':
        return (j + 1, 'quote-toggle', None)
    return (j, 'char-live', None)


def _backtick_comment_close(text, i, layers):
    # From a '#' inside a backtick body, find the backtick that
    # closes a substitution before the end of the text: returns
    # (end, layer, start) for a bare backtick (layer 0) or a
    # layer-closing escaped backtick, else None.
    j = i
    while j < len(text):
        if text[j] == '\\':
            _run = _backtick_run(text, j, layers)
            if _run is not None:
                _end, _action, _layer = _run
                if _action == 'tick-close':
                    return _end, _layer, j
                j = _end + 1 if _action in ('dollar-live', 'char-live') else _end
                continue
            j += 1
            continue
        if text[j] == '`':
            return j + 1, 0, j
        j += 1
    return None


def _backtick_unescape_slice(text, layers):
    # Apply the backtick unescaping pass once per layer to
    # text; returns (unescaped, mapping) where mapping[k] is
    # the raw index just after the raw character that produced
    # output character k.
    pairs = [(c, k + 1) for k, c in enumerate(text)]
    for from_dq in layers:
        new_pairs = []
        j = 0
        while j < len(pairs):
            if pairs[j][0] == '\\':
                run = 0
                while j + run < len(pairs) and pairs[j + run][0] == '\\':
                    run += 1
                if j + run >= len(pairs):
                    # A trailing run still collapses its pairs.
                    keep = (run + 1) // 2
                    kept = list(pairs[j:j + keep])
                    if kept:
                        kept[-1] = (kept[-1][0], pairs[j + run - 1][1])
                    new_pairs.extend(kept)
                    break
                ch = pairs[j + run][0]
                if ch in '$`\\' or (from_dq and ch == '"'):
                    keep = run // 2
                else:
                    keep = (run + 1) // 2
                kept = list(pairs[j:j + keep])
                if kept:
                    kept[-1] = (kept[-1][0], pairs[j + run - 1][1])
                new_pairs.extend(kept)
                new_pairs.append(pairs[j + run])
                j += run + 1
            else:
                new_pairs.append(pairs[j])
                j += 1
        pairs = new_pairs
    return ''.join(c for c, _ in pairs), [e for _, e in pairs]


def _delimiter_from_raw(raw_slice, layers, marker_done):
    # Parse a here-document delimiter word from a raw slice,
    # applying the backtick unescaping pass first when layers
    # are open: the substitution's closing backtick is located
    # on the raw slice (bare, or a layer-closing escaped run),
    # the slice is truncated there, unescaped, and parsed, and
    # the consumed end is mapped back to raw coordinates.
    if layers:
        _close = _backtick_comment_close(raw_slice, 0, layers)
        if _close is not None:
            raw_slice = raw_slice[:_close[2]]
        _slice, _map = _backtick_unescape_slice(raw_slice, layers)
        delimiter, quoted, complete, end = _bash_here_delimiter(_slice, 0, marker_done=marker_done)
        if complete and delimiter is not None:
            end = _map[end - 1] if end > 0 else 0
        return delimiter, quoted, complete, end
    return _bash_here_delimiter(raw_slice, 0, marker_done=marker_done)


def _in_arith_dq_cmdsub(text, limit, depth=0):
    # True when text[limit] sits inside a command substitution that
    # opened inside a double-quoted segment: the substitution
    # interior is a command context even though the surrounding
    # segment is quoted. depth is arithmetic depth carried from a
    # previous line.
    i = 0
    arith = depth
    cmd = 0
    case_depth = 0
    in_single = False
    in_ansi = False
    in_double = False
    dq_arith = False
    while i < limit:
        ch = text[i]
        if in_single:
            if in_ansi and ch == '\\' and i + 1 < len(text):
                i += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi = False
            i += 1
            continue
        if in_double:
            if ch == '\\' and i + 1 < len(text):
                i += 2
                continue
            if ch == '"':
                in_double = False
                dq_arith = False
                i += 1
                continue
            if cmd == 0 and ch == '$' and text.startswith('$((', i) and not _is_escaped(text, i) and not _pair_consumed(text, i):
                if _is_arith_parens(text, i + 1):
                    end = _extract_span_in(text, i, 'paren')
                    if end == -1:
                        arith += 2
                        in_double = False
                        i += 3
                        continue
                    i = end
                    continue
                cmd = 2
                in_double = False
                i += 3
                continue
            if cmd == 0 and ch == '$' and text.startswith('$(', i) \
                    and not text.startswith('$((', i) and not _is_escaped(text, i) and not _pair_consumed(text, i):
                cmd = 1
                in_double = False
                i += 2
                continue
            i += 1
            continue
        if ch == '\\' and i + 1 < len(text):
            i += 2
            continue
        if ch == "'":
            in_single = True
            in_ansi = i > 0 and text[i - 1] == '$' and _ansi_dollar(text, i)
            i += 1
            continue
        if ch == '"':
            in_double = True
            dq_arith = arith > 0 and cmd == 0
            i += 1
            continue
        if cmd > 0:
            _prev = i - 1
            while _prev >= 0 and text[_prev] in ' \t':
                _prev -= 1
            if ch in 'ce' and (_prev < 0 or text[_prev] in ';|&()'):
                if text.startswith('case', i) and text[i + 4:i + 5] in (' ', '\t', ''):
                    case_depth += 1
                elif text.startswith('esac', i) and text[i + 4:i + 5] in (' ', '\t', ';', ')', '|', '&', '<', '>', ''):
                    case_depth = max(0, case_depth - 1)
            if ch == '(':
                if case_depth == 0:
                    cmd += 1
            elif ch == ')':
                if case_depth == 0:
                    cmd -= 1
                    if cmd == 0:
                        in_double = True
            i += 1
            continue
        if ch == '(' and text.startswith('((', i) and (i == 0 or text[i - 1] in ' \t;|&('):
            arith += 2
            i += 2
            continue
        if ch == '$' and text.startswith('$((', i) and not _pair_consumed(text, i):
            if _is_arith_parens(text, i + 1):
                arith += 2
            else:
                cmd = 2
            i += 3
            continue
        if arith > 0:
            if ch == '(':
                arith += 1
            elif ch == ')':
                arith -= 1
            i += 1
            continue
        i += 1
    return cmd > 0 and not in_double and not in_single


def _is_arith_parens(text, i):
    # text[i] is the first '(' of a '((' pair; returns True when the
    # pair opens an arithmetic context rather than a command
    # substitution containing a subshell, per the balance scan:
    # a ')' that closes only one level without a second ')' right
    # after it, or a command separator at the outer level, means
    # the pair is not arithmetic.
    balance = 1
    j = i + 1
    arithmetic = True
    ls_single = False
    ls_ansi = False
    ls_double = False
    while j < len(text) and balance > 0:
        cj = text[j]
        if ls_double:
            if cj == '\\' and j + 1 < len(text):
                j += 2
                continue
            if cj == '"':
                ls_double = False
            j += 1
            continue
        if ls_single:
            if ls_ansi and cj == '\\' and j + 1 < len(text):
                j += 2
                continue
            if cj == "'":
                ls_single = False
                ls_ansi = False
            j += 1
            continue
        if cj == '#' and (j == 0 or text[j - 1] in ' \t;|&()<>'):
            break
        if cj == '\\' and j + 1 < len(text):
            j += 2
            continue
        if cj == '"':
            ls_double = True
        elif cj == "'":
            ls_single = True
            ls_ansi = j > 0 and text[j - 1] == '$' and _ansi_dollar(text, j)
        elif cj == '(':
            balance += 1
        elif cj == ')':
            balance -= 1
            if balance == 1 and text[j + 1:j + 2] != ')':
                arithmetic = False
                break
        elif balance == 1 and cj in ';|&':
            arithmetic = False
            break
        j += 1
    return arithmetic


def _in_arithmetic_walk(text, limit=None, quote=(False, False, False), stack=None):
    # Classifies the position at limit: returns the enclosing
    # arithmetic depth when the position is in an arithmetic
    # context, else 0. Contexts are tracked on a frame stack
    # aligned with _command_lines: each frame is
    # [kind, count, saved_single, saved_ansi, saved_double, case]
    # with kind 'arith', 'cmd', or 'param'; entering a frame
    # saves the current quote state and leaving restores it.
    if limit is None:
        limit = len(text)
    frames = [list(f) for f in stack] if stack else []
    in_single, in_ansi, in_double = quote
    live_dollars = set()
    literal_dollars = set()
    prev_significant = ''

    def arith_sum():
        return sum(f[1] for f in frames if f[0] == 'arith')

    def classification():
        if frames and frames[-1][0] in ('arith', 'sub'):
            return arith_sum() + sum(f[1] for f in frames if f[0] == 'sub')
        return 0

    def push(kind, count):
        frames.append([kind, count, in_single, in_ansi, in_double, 0])

    i = 0
    while i < limit:
        ch = text[i]
        if in_double:
            if ch == '`' and any(f[0] == 'backtick' for f in frames):
                _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                while len(frames) > _targets[0]:
                    _frame = frames.pop()
                in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                i += 1
                continue
            if any(f[0] == 'backtick' for f in frames) and ch == '\\':
                _run = _backtick_run(text, i, [f[4] for f in frames if f[0] == 'backtick'])
                if _run is not None:
                    _end, _action, _layer = _run
                    if _action == 'dollar-live':
                        live_dollars.add(_end)
                    elif _action == 'literal' and text[_end - 1] == '$':
                        literal_dollars.add(_end - 1)
                    elif _action == 'quote-toggle':
                        in_double = False
                    elif _action == 'tick-close':
                        _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                        while len(frames) > _targets[_layer]:
                            _frame = frames.pop()
                        in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    elif _action == 'tick-toggle':
                        push('backtick', 2)
                        in_single = in_ansi = in_double = False
                    i = _end
                    continue
            if ch == '\\' and i + 1 < len(text):
                i += 2
                continue
            if ch == '$' and (i in live_dollars or (not _pair_consumed(text, i, live_dollars, literal_dollars) and not _is_escaped(text, i))):
                if text.startswith('$((', i):
                    push('arith' if _is_arith_parens(text, i + 1) else 'cmd', 2)
                    in_single = in_ansi = in_double = False
                    i += 3
                    prev_significant = '('
                    continue
                if text.startswith('$(', i):
                    push('cmd', 1)
                    in_single = in_ansi = in_double = False
                    i += 2
                    prev_significant = '('
                    continue
                if text.startswith('${', i):
                    push('param', 1)
                    in_single = in_ansi = in_double = False
                    i += 2
                    prev_significant = '{'
                    continue
            if ch == '`' and not (frames and frames[-1][0] == 'backtick'):
                push('backtick', 1)
                in_single = in_ansi = in_double = False
                i += 1
                prev_significant = '('
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == '`' and any(f[0] == 'backtick' for f in frames):
                _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                while len(frames) > _targets[0]:
                    _frame = frames.pop()
                in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                i += 1
                continue
            if ch == '\\' and any(f[0] == 'backtick' for f in frames):
                _run = _backtick_run(text, i, [f[4] for f in frames if f[0] == 'backtick'])
                if _run is not None:
                    _end, _action, _layer = _run
                    if not in_ansi and _action in ('literal', 'char-live'):
                        _follow = _end if _action == 'char-live' else _end - 1
                        if text[_follow] == "'":
                            in_single = False
                            in_ansi = False
                            i = _follow + 1
                            continue
                    if _action == 'tick-close':
                        _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                        while len(frames) > _targets[_layer]:
                            _frame = frames.pop()
                        in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    elif _action == 'char-live' and text[_end] == "'":
                        in_single = False
                        in_ansi = False
                        i = _end + 1
                        continue
                    i = _end
                    continue
            if in_ansi and ch == '\\' and i + 1 < len(text):
                i += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi = False
            i += 1
            continue
        if ch == '#' and any(f[0] == 'backtick' for f in frames) \
                and (i == 0 or text[i - 1] in ' \t;|&()<>'):
            _close = _backtick_comment_close(text, i, [f[4] for f in frames if f[0] == 'backtick'])
            if _close is not None:
                _end, _layer, _start = _close
                _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                while len(frames) > _targets[_layer]:
                    _frame = frames.pop()
                in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                i = _end
                continue
        if ch == '#' and not (frames and frames[-1][0] in ('arith', 'param')) \
                and (i == 0 or text[i - 1] in ' \t;|&()<>'):
            return classification(), frames
        if ch == '\\' and any(f[0] == 'backtick' for f in frames):
            _run = _backtick_run(text, i, [f[4] for f in frames if f[0] == 'backtick'])
            if _run is not None:
                _end, _action, _layer = _run
                if _action == 'dollar-live':
                    live_dollars.add(_end)
                elif _action == 'literal' and text[_end - 1] == '$':
                    literal_dollars.add(_end - 1)
                elif _action == 'quote-toggle':
                    in_double = True
                elif _action == 'tick-close':
                    _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                    while len(frames) > _targets[_layer]:
                        _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                elif _action == 'tick-toggle':
                    push('backtick', 2)
                    in_single = in_ansi = in_double = False
                i = _end
                if _action == 'tick-toggle':
                    prev_significant = '('
                elif _action == 'literal':
                    prev_significant = text[_end - 1]
                elif _action == 'quote-toggle':
                    prev_significant = '"'
                continue
        if ch == '\\' and i + 1 < len(text):
            i += 2
            continue
        top = frames[-1] if frames else None
        if top is not None and top[0] == 'cmd' and ch in 'ce' \
                and (prev_significant in ('', ';', '&', '|', '{', '}', '(', ')')
                     or re.search(r'(?:^|[;&|{}\s])(?:if|while|until|then|do|else|elif|for|!)\s*$', text[:i])):
            if text.startswith('case', i) and text[i + 4:i + 5] in (' ', '\t', ''):
                top[5] += 1
            elif text.startswith('esac', i) and text[i + 4:i + 5] in (' ', '\t', ';', ')', '|', '&', '<', '>', ''):
                top[5] = max(0, top[5] - 1)
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
            in_ansi = i > 0 and text[i - 1] == '$' and (i - 1 in live_dollars or (i - 1 not in literal_dollars and _ansi_dollar(text, i, live_dollars, literal_dollars)))
        elif ch == '`' and any(f[0] == 'backtick' for f in frames):
            _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
            while len(frames) > _targets[0]:
                _frame = frames.pop()
            in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
            i += 1
            prev_significant = ')'
            continue
        elif ch == '`':
            push('backtick', 1)
            in_single = in_ansi = in_double = False
            i += 1
            prev_significant = '('
            continue
        elif ch == '$' and (i in live_dollars or (not _pair_consumed(text, i, live_dollars, literal_dollars) and not _is_escaped(text, i))):
            if text.startswith('$((', i):
                push('arith' if _is_arith_parens(text, i + 1) else 'cmd', 2)
                in_single = in_ansi = in_double = False
                i += 3
                prev_significant = '('
                continue
            if text.startswith('$(', i):
                push('cmd', 1)
                in_single = in_ansi = in_double = False
                i += 2
                prev_significant = '('
                continue
            if text.startswith('${', i):
                push('param', 1)
                in_single = in_ansi = in_double = False
                i += 2
                prev_significant = '{'
                continue
        elif ch == '[' and i > 0 and (text[i - 1].isalnum() or text[i - 1] in '_])'):
            close = _bracket_closes(text, i)
            _exp = re.search(r'\$\{[!#]?[A-Za-z_][A-Za-z0-9_]*$', text[:i])
            if _exp is not None and _exp.start() in live_dollars:
                push('sub', 1)
            elif close != -1 and _subscript_context(text, i, close, classification(), live_dollars, literal_dollars):
                push('sub', 1)
            elif close == -1 and _subscript_context_open(text, i, classification(), live_dollars, literal_dollars):
                push('sub', 1)
        elif ch == ']' and frames and frames[-1][0] == 'sub':
            _frame = frames.pop()
            in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
        elif ch == '(' and text.startswith('((', i) and not (frames and frames[-1][0] == 'param') and (
                prev_significant in ('', ';', '&', '|', '{', '}', '(', ')')
                or re.search(r'(?:^|[;&|{}\s])(?:if|while|until|then|do|else|elif|for|!)\s*$', text[:i])):
            if _is_arith_parens(text, i):
                push('arith', 2)
                i += 2
                prev_significant = '('
                continue
            if top is not None and top[0] in ('arith', 'cmd') and top[5] == 0:
                top[1] += 1
        elif top is not None and top[0] == 'backtick' and ch == '`':
            frames.pop()
            in_single, in_ansi, in_double = top[2], top[3], top[4]
        elif top is not None and top[0] == 'param' and ch == '}':
            frames.pop()
            in_single, in_ansi, in_double = top[2], top[3], top[4]
        elif top is not None and top[0] in ('arith', 'cmd'):
            if ch == '(':
                if top[5] == 0:
                    top[1] += 1
            elif ch == ')':
                if top[5] == 0:
                    top[1] -= 1
                    if top[1] == 0:
                        frames.pop()
                        in_single, in_ansi, in_double = top[2], top[3], top[4]
        if ch not in ' \t':
            prev_significant = ch
        i += 1
    return classification(), frames


def _in_arithmetic(text, limit=None, quote=(False, False, False), stack=None):
    return _in_arithmetic_walk(text, limit, quote, stack)[0]


def _double_quoted_continuation(buf):
    trailing = len(buf) - len(buf.rstrip('\\'))
    if trailing % 2 == 0:
        return False
    in_single = False
    in_double = False
    in_dollar = False
    i = 0
    while i < len(buf):
        ch = buf[i]
        if in_dollar:
            if ch == '\\' and i + 1 < len(buf):
                i += 2
                continue
            if ch == "'":
                in_dollar = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == '\\' and i + 1 < len(buf):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == '$' and i + 1 < len(buf) and buf[i + 1] == "'":
            in_dollar = True
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == '\\' and i + 1 < len(buf):
            i += 2
            continue
        i += 1
    return in_double


def _command_lines(text, _carry=None):
    emitted = []
    block = 0
    here = None
    script_block = 0
    in_single = False
    in_double = False
    in_ansi = False
    sb_block = 0
    sb_single = False
    sb_double = False
    sb_here = None
    pending_header = None
    header_state = (0, False, False)
    pending_assign = False
    assign_state = (0, False, False)
    bash_here = []
    bash_pending = ''
    bash_pending_unescaped = False
    bash_word = None
    bash_word_bt_depth = 0
    bash_word_frame_depth = 0
    word_start_len = None
    bash_arm = []
    arm_next = False
    frames = []
    class_frames = []
    prev_continued = False
    prev_split = False
    arith_depth = 0
    if _carry:
        bash_here = _carry.get('bash_here', bash_here)
        bash_pending = _carry.get('bash_pending', bash_pending)
        bash_pending_unescaped = _carry.get('bash_pending_unescaped', bash_pending_unescaped)
        bash_word = _carry.get('bash_word', bash_word)
        bash_word_bt_depth = _carry.get('bash_word_bt_depth', bash_word_bt_depth)
        bash_word_frame_depth = _carry.get('bash_word_frame_depth', bash_word_frame_depth)
        bash_arm = _carry.get('bash_arm', bash_arm)
        arm_next = _carry.get('arm_next', arm_next)
        frames = _carry.get('frames', frames)
        class_frames = _carry.get('class_frames', class_frames)
        prev_continued = _carry.get('prev_continued', prev_continued)
        prev_split = _carry.get('prev_split', prev_split)
        arith_depth = _carry.get('arith_depth', arith_depth)
        block = _carry.get('block', block)
        here = _carry.get('here', here)
        script_block = _carry.get('script_block', script_block)
        in_single = _carry.get('in_single', in_single)
        in_ansi = _carry.get('in_ansi', in_ansi)
        in_double = _carry.get('in_double', in_double)
        sb_block = _carry.get('sb_block', sb_block)
        sb_single = _carry.get('sb_single', sb_single)
        sb_double = _carry.get('sb_double', sb_double)
        sb_here = _carry.get('sb_here', sb_here)
        pending_header = _carry.get('pending_header', pending_header)
        header_state = _carry.get('header_state', header_state)
        pending_assign = _carry.get('pending_assign', pending_assign)
        assign_state = _carry.get('assign_state', assign_state)
    def _prune_pending():
        _surviving = sum(1 for f in frames if f[0] == 'backtick')
        line_heredocs[:] = [entry for entry in line_heredocs if entry[3] <= _surviving]
        bash_arm[:] = [entry for entry in bash_arm if entry[3] <= _surviving]

    for raw in text.split('\n'):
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
        if bash_arm and not prev_continued and not in_single and (not in_double or arm_next):
            _ready = [entry for entry in bash_arm if entry[4] == len(frames)]
            if _ready:
                bash_here.extend(_ready)
                bash_arm = [entry for entry in bash_arm if entry[4] != len(frames)]
        arm_next = False
        hash_comment = False
        bt_pair_closed = False
        live_dollars = set()
        literal_dollars = set()
        word_consumed = 0
        word_end_max = 0
        if bash_word is not None:
            fragment = bash_word + '\n' + raw
            j = 2
            while fragment[j:j + 2] == '\\\n':
                j += 2
            strip_tabs = fragment[j:j + 1] == '-'
            if strip_tabs:
                j += 1
            _layers = [f[4] for f in frames if f[0] == 'backtick'][:bash_word_bt_depth]
            word, word_quoted, complete, _end = _delimiter_from_raw(fragment[j:], _layers, True)
            _end = j + _end
            if complete:
                if word is not None:
                    bash_arm.append((word, strip_tabs, word_quoted, bash_word_bt_depth, bash_word_frame_depth))
                word_consumed = max(0, _end - (len(bash_word) + 1))
                bash_word = None
            else:
                bash_word = fragment
                continue
        elif bash_here:
            delimiter, strip_tabs, quoted, _doc_bt_depth, _doc_frame_depth = bash_here[0]
            logical = bash_pending + raw
            _bt_layers = [f[4] for f in frames if f[0] == 'backtick'] if _doc_bt_depth else []
            _pending_save = bash_pending
            _pending_unescaped_save = bash_pending_unescaped
            if bash_pending_unescaped:
                _logical_cmp = bash_pending + (_backtick_unescape_slice(raw, _bt_layers)[0] if _bt_layers else raw)
            elif _bt_layers:
                _logical_cmp = _backtick_unescape_slice(logical, _bt_layers)[0]
            else:
                _logical_cmp = logical
            _close_scan = None
            if _bt_layers:
                _j = 0
                while _j < len(raw):
                    if raw[_j] == '\\':
                        _run = _backtick_run(raw, _j, _bt_layers)
                        if _run is not None and _run[1] == 'tick-close':
                            _close_scan = (_run[0], _run[2], _j)
                            break
                        if _run is not None:
                            _j = _run[0] + 1 if _run[1] in ('dollar-live', 'char-live') else _run[0]
                        else:
                            _j += 1
                        continue
                    if raw[_j] == '`':
                        _close_scan = (_j + 1, 0, _j)
                        break
                    _j += 1
            if _close_scan is None and not quoted and (len(_logical_cmp) - len(_logical_cmp.rstrip('\\'))) % 2 == 1:
                if _bt_layers:
                    bash_pending = _logical_cmp[:-1]
                    bash_pending_unescaped = True
                else:
                    bash_pending = logical[:-1]
                continue
            bash_pending = ''
            bash_pending_unescaped = False
            if _bt_layers:
                # Inside a backtick body the inner shell
                # receives only the unescaped text, so the
                # raw line is never compared directly.
                _matched = _logical_cmp == delimiter or (strip_tabs and _logical_cmp.lstrip('\t') == delimiter)
            else:
                _matched = logical == delimiter or (strip_tabs and logical.lstrip('\t') == delimiter)
            _remainder = None
            if _close_scan is not None:
                _cend, _clayer, _cstart = _close_scan
                _bs = 0
                while _cstart - _bs > 0 and raw[_cstart - _bs - 1] == '\\':
                    _bs += 1
                _surv = _bs
                for _fdq in _bt_layers:
                    _surv //= 2
                _prefix = _backtick_unescape_slice(raw[:_cstart - _bs], _bt_layers)[0] + '\\' * _surv
                if _pending_save:
                    _prefix = (_pending_save if _pending_unescaped_save
                               else _backtick_unescape_slice(_pending_save, _bt_layers)[0]) + _prefix
                _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                while len(frames) > _targets[_clayer]:
                    _frame = frames.pop()
                in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                _prune_pending()
                _ctargets = [k for k, f in enumerate(class_frames) if f[0] == 'backtick']
                if _ctargets:
                    while len(class_frames) > _ctargets[_clayer]:
                        class_frames.pop()
                if (_prefix.lstrip('\t') if strip_tabs else _prefix) == delimiter:
                    _matched = True
                if _matched:
                    bash_here.pop(0)
                # Dispose of every remaining document owned by
                # the closed frames (documents of surviving
                # enclosing contexts are preserved).
                while bash_here and bash_here[0][3] > _clayer:
                    bash_here.pop(0)
                _remainder = raw[_cend:]
            elif _matched:
                bash_here.pop(0)
            if _remainder is None:
                continue
            raw = _remainder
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
        split_string = False
        if prev_split and arith_depth == 0 and bash_word is None and raw.startswith('<'):
            if raw.startswith('<<'):
                split_string = True
            else:
                j = 1
                strip_tabs = raw[j:j + 1] == '-'
                if strip_tabs:
                    j += 1
                _layers = [f[4] for f in frames if f[0] == 'backtick']
                word, word_quoted, complete, _end = _delimiter_from_raw(raw[j:], _layers, strip_tabs)
                _end = j + _end
                if not complete:
                    bash_word = '<' + raw
                    word_start_len = len(frames)
                elif word is not None:
                    bash_arm.append((word, strip_tabs, word_quoted, sum(1 for f in frames if f[0] == 'backtick'), len(frames)))
                    word_consumed = _end
            prev_split = False
        if word_consumed:
            in_single = False
            in_ansi = False
            in_double = False
        out = list(raw[:word_consumed])
        line_heredocs = []
        line_quote = (in_single, in_ansi, in_double)
        line_stack = [list(f) for f in class_frames]
        start_in_quote = in_single or in_double
        commented = False
        opener_rest = None
        opener_cut = None
        opener_accepted = False
        opener_resume = None
        i = word_consumed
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
                if ch == '`' and any(f[0] == 'backtick' for f in frames):
                    out.append(ch)
                    _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                    while len(frames) > _targets[0]:
                        _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    _prune_pending()
                    i += 1
                    continue
                if any(f[0] == 'backtick' for f in frames) and ch == '\\':
                    _run = _backtick_run(raw, i, [f[4] for f in frames if f[0] == 'backtick'])
                    if _run is not None:
                        _end, _action, _layer = _run
                        out.extend(raw[i:_end])
                        if _action == 'dollar-live':
                            live_dollars.add(_end)
                        elif _action == 'literal' and raw[_end - 1] == '$':
                            literal_dollars.add(_end - 1)
                        elif _action == 'quote-toggle':
                            in_double = False
                        elif _action == 'tick-close':
                            _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                            while len(frames) > _targets[_layer]:
                                _frame = frames.pop()
                            in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                            _prune_pending()
                        elif _action == 'tick-toggle':
                            frames.append(['backtick', 2, in_single, in_ansi, in_double, 0])
                            in_single = False
                            in_ansi = False
                            in_double = False
                        i = _end
                        continue
                if ch == '$' and not hash_comment and raw.startswith('$(', i) and (i in live_dollars or (not _pair_consumed(raw, i, live_dollars, literal_dollars) and not _is_escaped(raw, i))):
                    if raw.startswith('$((', i) and _is_arith_parens(raw, i + 1):
                        frames.append(['arith', 2, in_single, in_ansi, in_double, 0])
                        out.extend('$((')
                        i += 3
                    elif raw.startswith('$((', i):
                        frames.append(['cmd', 2, in_single, in_ansi, in_double, 0])
                        out.extend('$((')
                        i += 3
                    else:
                        frames.append(['cmd', 1, in_single, in_ansi, in_double, 0])
                        out.extend('$(')
                        i += 2
                    in_single = False
                    in_ansi = False
                    in_double = False
                    continue
                if ch == '$' and raw.startswith('${', i) and (i in live_dollars or (not _pair_consumed(raw, i, live_dollars, literal_dollars) and not _is_escaped(raw, i))):
                    frames.append(['param', 1, in_single, in_ansi, in_double, 0])
                    out.extend('${')
                    i += 2
                    in_single = False
                    in_ansi = False
                    in_double = False
                    continue
                if ch == '\\' and i + 1 < len(raw) and raw[i + 1] in '"\\`':
                    out.append(ch)
                    out.append(raw[i + 1])
                    i += 2
                    continue
                if ch == '`' and not (frames and frames[-1][0] == 'backtick'):
                    frames.append(['backtick', 1, in_single, in_ansi, in_double, 0])
                    out.append(ch)
                    in_single = False
                    in_ansi = False
                    in_double = False
                    i += 1
                    continue
                out.append(ch)
                if ch == '"':
                    in_double = False
                i += 1
                continue
            if in_single:
                if ch == '`' and any(f[0] == 'backtick' for f in frames):
                    out.append(ch)
                    _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                    while len(frames) > _targets[0]:
                        _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    _prune_pending()
                    i += 1
                    continue
                if ch == '\\' and any(f[0] == 'backtick' for f in frames):
                    _run = _backtick_run(raw, i, [f[4] for f in frames if f[0] == 'backtick'])
                    if _run is not None:
                        _end, _action, _layer = _run
                        out.extend(raw[i:_end])
                        if not in_ansi and _action in ('literal', 'char-live'):
                            _follow = _end if _action == 'char-live' else _end - 1
                            if raw[_follow] == "'":
                                # A plain single quote closes on
                                # any quote, escaped or not.
                                if _action == 'char-live':
                                    out.append(raw[_end])
                                    i = _end + 1
                                else:
                                    i = _end
                                in_single = False
                                in_ansi = False
                                continue
                        if _action == 'tick-close':
                            _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                            while len(frames) > _targets[_layer]:
                                _frame = frames.pop()
                            in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                            _prune_pending()
                        elif _action == 'char-live' and raw[_end] == "'":
                            out.append(raw[_end])
                            in_single = False
                            in_ansi = False
                            i = _end + 1
                            continue
                        i = _end
                        continue
                out.append(ch)
                if in_ansi and ch == '\\' and i + 1 < len(raw):
                    out.append(raw[i + 1])
                    i += 2
                    continue
                if ch == "'":
                    in_single = False
                    in_ansi = False
                i += 1
                continue
            if ch == '`' and any(f[0] == 'backtick' for f in frames):
                _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                while len(frames) > _targets[0]:
                    _frame = frames.pop()
                in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                bt_pair_closed = True
                _prune_pending()
                out.append(ch)
                i += 1
                continue
            if ch == '\\' and any(f[0] == 'backtick' for f in frames):
                _run = _backtick_run(raw, i, [f[4] for f in frames if f[0] == 'backtick'])
                if _run is not None:
                    _end, _action, _layer = _run
                    out.extend(raw[i:_end])
                    if _action == 'dollar-live':
                        live_dollars.add(_end)
                    elif _action == 'literal' and raw[_end - 1] == '$':
                        literal_dollars.add(_end - 1)
                    elif _action == 'quote-toggle':
                        in_double = True
                    elif _action == 'tick-close':
                        _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                        while len(frames) > _targets[_layer]:
                            _frame = frames.pop()
                        in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                        _prune_pending()
                    elif _action == 'tick-toggle':
                        frames.append(['backtick', 2, in_single, in_ansi, in_double, 0])
                        in_single = False
                        in_ansi = False
                        in_double = False
                    i = _end
                    continue
            if ch == '`' and not (i + 1 < len(raw) and raw[i + 1] in '"\''
                                  and (len(raw) - len(raw.rstrip('\\'))) % 2 == 0
                                  and not any(raw[k] == raw[i + 1] and not _is_escaped(raw, k)
                                              for k in range(i + 2, len(raw)))):
                # An unquoted backtick substitution. A backtick
                # before a quote that never closes on this line
                # is the PowerShell escape idiom and keeps the
                # pair consumption below.
                frames.append(['backtick', 1, in_single, in_ansi, in_double, 0])
                out.append(ch)
                in_single = False
                in_ansi = False
                in_double = False
                i += 1
                continue
            if ch == '`' and i + 1 < len(raw):
                out.append(ch)
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '\\' and i + 1 < len(raw):
                out.append(ch)
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '#' and any(f[0] == 'backtick' for f in frames) \
                    and (i == 0 or raw[i - 1] in ' \t;|&()<>'):
                _close = _backtick_comment_close(raw, i, [f[4] for f in frames if f[0] == 'backtick'])
                if _close is not None:
                    _end, _layer, _start = _close
                    out.extend(raw[i:_end])
                    _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                    while len(frames) > _targets[_layer]:
                        _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    _prune_pending()
                    i = _end
                    continue
            if ch == '#' and not (frames and frames[-1][0] == 'param') \
                    and (i == 0 or (raw[i - 1] in ' \t;|&()<>'
                                    and not _is_escaped(raw, i - 1))):
                # A comment after a separator: the rest of the
                # line is comment text, so no quote, frame, or
                # case state may change after this point.
                hash_comment = True
                commented = True
                break
            if ch == '$' and not hash_comment and raw.startswith('$(', i) and (i in live_dollars or (not _pair_consumed(raw, i, live_dollars, literal_dollars) and not _is_escaped(raw, i))):
                if raw.startswith('$((', i) and _is_arith_parens(raw, i + 1):
                    frames.append(['arith', 2, in_single, in_ansi, in_double, 0])
                    out.extend('$((')
                    i += 3
                elif raw.startswith('$((', i):
                    frames.append(['cmd', 2, in_single, in_ansi, in_double, 0])
                    out.extend('$((')
                    i += 3
                else:
                    frames.append(['cmd', 1, in_single, in_ansi, in_double, 0])
                    out.extend('$(')
                    i += 2
                in_single = False
                in_ansi = False
                in_double = False
                continue
            if ch == '$' and not hash_comment and raw.startswith('${', i) and (i in live_dollars or (not _pair_consumed(raw, i, live_dollars, literal_dollars) and not _is_escaped(raw, i))):
                frames.append(['param', 1, in_single, in_ansi, in_double, 0])
                out.extend('${')
                i += 2
                in_single = False
                in_ansi = False
                in_double = False
                continue
            if ch == '(' and not hash_comment and not (frames and frames[-1][0] == 'param') \
                    and raw.startswith('((', i) and not _is_escaped(raw, i) \
                    and _is_arith_parens(raw, i) and (
                    ''.join(out).rstrip() == '' or ''.join(out).rstrip()[-1] in ';&|({})'
                    or re.search(r'(?:^|[;&|{}\s])(?:if|while|until|then|do|else|elif|for|!)\s*$', ''.join(out))):
                frames.append(['arith', 2, in_single, in_ansi, in_double, 0])
                out.extend('((')
                i += 2
                continue
            if raw.startswith('<#', i):
                block += 1
                i += 2
                continue
            if ch == '<' and not hash_comment and not (frames and frames[-1][0] == 'param') \
                    and not _in_arithmetic(raw, i, quote=line_quote, stack=line_stack) and raw.startswith('<<', i) \
                    and not raw.startswith('<<<', i) \
                    and (i == 0 or raw[i - 1] != '<' or _is_escaped(raw, i - 1)) \
                    and not (split_string and i == 0):
                j = i + 2
                strip_tabs = j < len(raw) and raw[j] == '-'
                if strip_tabs:
                    j += 1
                _layers = [f[4] for f in frames if f[0] == 'backtick']
                delimiter, quoted, complete, end = _delimiter_from_raw(raw[j:], _layers, strip_tabs)
                end = j + end
                if not complete:
                    bash_word = raw[i:]
                    word_start_len = len(frames)
                    bash_word_bt_depth = sum(1 for f in frames if f[0] == 'backtick')
                    bash_word_frame_depth = len(frames)
                elif delimiter is not None:
                    line_heredocs.append((delimiter, strip_tabs, quoted, sum(1 for f in frames if f[0] == 'backtick'), len(frames)))
                    out.extend(raw[i:end])
                    word_end_max = max(word_end_max, end)
                    i = end
                    continue
            if ch == '@' and i + 1 < len(raw) and raw[i + 1] in '"\'' and not raw[i + 2:].strip():
                here = raw[i + 1]
                out.append("''")
                break
            if ch == '#' and any(f[0] == 'backtick' for f in frames) \
                    and (not out or out[-1] in ' \t'):
                _close = _backtick_comment_close(raw, i, [f[4] for f in frames if f[0] == 'backtick'])
                if _close is not None:
                    _end, _layer, _start = _close
                    out.extend(raw[i:_end])
                    _targets = [k for k, f in enumerate(frames) if f[0] == 'backtick']
                    while len(frames) > _targets[_layer]:
                        _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    _prune_pending()
                    i = _end
                    continue
            if ch == '#' and not (frames and frames[-1][0] == 'param') \
                    and (not out or (out[-1] in ' \t'
                                     and not _is_escaped(raw, i - 1))):
                commented = True
                break
            if frames and frames[-1][0] == 'cmd' and ch in 'ce' \
                    and (''.join(out).rstrip() == '' or ''.join(out).rstrip()[-1] in ';&|({})'
                         or re.search(r'(?:^|[;&|{}\s])(?:if|while|until|then|do|else|elif|for|!)\s*$', ''.join(out))):
                if raw.startswith('case', i) and raw[i + 4:i + 5] in (' ', '\t', ''):
                    frames[-1][5] += 1
                elif raw.startswith('esac', i) and raw[i + 4:i + 5] in (' ', '\t', ';', ')', '|', '&', '<', '>', ''):
                    frames[-1][5] = max(0, frames[-1][5] - 1)
            if frames and frames[-1][0] == 'param' and ch == '}':
                frames[-1][1] -= 1
                if frames[-1][1] == 0:
                    _frame = frames.pop()
                    in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                    _prune_pending()
            elif frames and frames[-1][0] in ('arith', 'cmd') and ch == '(':
                if frames[-1][5] == 0:
                    frames[-1][1] += 1
            elif frames and frames[-1][0] in ('arith', 'cmd') and ch == ')':
                if frames[-1][5] == 0:
                    frames[-1][1] -= 1
                    if frames[-1][1] == 0:
                        _frame = frames.pop()
                        in_single, in_ansi, in_double = _frame[2], _frame[3], _frame[4]
                        _prune_pending()
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
                in_ansi = i > 0 and raw[i - 1] == '$' and (i - 1 in live_dollars or (i - 1 not in literal_dollars and _ansi_dollar(raw, i, live_dollars, literal_dollars)))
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
        if bash_word is not None and word_start_len is not None:
            # The incomplete word's text was scanned by the
            # char loop on this line, pushing frames the
            # delimiter helper will re-parse on the
            # continuation line: discard them.
            del frames[word_start_len:]
            word_start_len = None
        bash_arm.extend(line_heredocs)
        _surviving_bt = sum(1 for f in frames if f[0] == 'backtick')
        # Documents owned by backtick frames that closed on
        # this line terminate with it instead of queueing for
        # a body.
        bash_arm = [entry for entry in bash_arm if entry[3] <= _surviving_bt]
        scanned = ''.join(out)
        if any(f[0] == 'backtick' for f in frames):
            scanned = _backtick_unescape_slice(scanned, [f[4] for f in frames if f[0] == 'backtick'])[0]
        trailing_bs = len(scanned) - len(scanned.rstrip('\\'))
        prev_continued = not in_single and not in_double and trailing_bs % 2 == 1
        arith_depth, class_frames = _in_arithmetic_walk(raw, len(raw), quote=line_quote, stack=line_stack)
        prev_split = (arith_depth == 0 and not in_single and not in_double
                      and bash_word is None
                      and ((scanned.endswith('<\\') and not _is_escaped(scanned, len(scanned) - 2))
                           or (prev_split and scanned.strip() in ('', '\\'))))
        clean_end = not in_single and not in_double and block == 0 and here is None
        raw_trailing = len(raw) - len(raw.rstrip('`'))
        if raw_trailing and len(raw) - raw_trailing < max(word_end_max, word_consumed):
            # The trailing backticks belong to a completed
            # here-document delimiter word on this line, not to
            # an unterminated backtick span.
            raw_trailing = 0
        if raw_trailing and (not any(f[0] == 'backtick' for f in frames) or bt_pair_closed):
            # The trailing backticks belong to substitutions
            # that closed on this line, not to an unterminated
            # backtick span; and when a pair already closed on
            # this line, a still-open frame is a fresh Bash
            # substitution whose interior lines are commands,
            # not a continuation of this statement.
            raw_trailing = 0
        line_text = ''.join(out)
        if opener_accepted and opener_cut is not None:
            if opener_resume:
                carry = {}
                resume = ' '.join(_command_lines(opener_resume, _carry=carry))
                block = carry.get('block', block)
                here = carry.get('here', here)
                script_block = carry.get('script_block', script_block)
                in_single = carry.get('in_single', in_single)
                in_ansi = carry.get('in_ansi', in_ansi)
                in_double = carry.get('in_double', in_double)
                sb_block = carry.get('sb_block', sb_block)
                sb_single = carry.get('sb_single', sb_single)
                sb_double = carry.get('sb_double', sb_double)
                sb_here = carry.get('sb_here', sb_here)
                pending_header = carry.get('pending_header', pending_header)
                header_state = carry.get('header_state', header_state)
                pending_assign = carry.get('pending_assign', pending_assign)
                assign_state = carry.get('assign_state', assign_state)
                bash_here = carry.get('bash_here', bash_here)
                bash_pending = carry.get('bash_pending', bash_pending)
                bash_pending_unescaped = carry.get('bash_pending_unescaped', bash_pending_unescaped)
                bash_word = carry.get('bash_word', bash_word)
                bash_word_bt_depth = carry.get('bash_word_bt_depth', bash_word_bt_depth)
                bash_word_frame_depth = carry.get('bash_word_frame_depth', bash_word_frame_depth)
                bash_arm = carry.get('bash_arm', bash_arm)
                arm_next = carry.get('arm_next', arm_next)
                frames = carry.get('frames', frames)
                class_frames = carry.get('class_frames', class_frames)
                prev_continued = carry.get('prev_continued', prev_continued)
                prev_split = carry.get('prev_split', prev_split)
                arith_depth = carry.get('arith_depth', arith_depth)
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
        elif _double_quoted_continuation(buf):
            buf = buf[:-1] + line_text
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
                      in_single=in_single, in_double=in_double, in_ansi=in_ansi,
                      sb_block=sb_block, sb_single=sb_single,
                      sb_double=sb_double, sb_here=sb_here,
                      pending_header=pending_header, header_state=header_state,
                      pending_assign=pending_assign, assign_state=assign_state,
                      bash_here=bash_here, bash_pending=bash_pending, bash_word=bash_word,
                      bash_pending_unescaped=bash_pending_unescaped,
                      bash_word_bt_depth=bash_word_bt_depth,
                      bash_word_frame_depth=bash_word_frame_depth,
                      bash_arm=bash_arm, prev_continued=prev_continued,
                      prev_split=prev_split, arith_depth=arith_depth,
                      frames=frames, arm_next=arm_next,
                      class_frames=class_frames)
    return lines


def _operator_cut(tok):
    in_single = False
    in_double = False
    in_ansi = False
    i = 0
    while i < len(tok):
        ch = tok[i]
        if not in_single and not in_double and not in_ansi and ch == '`':
            i += 2
            continue
        if in_ansi:
            if ch == '\\' and i + 1 < len(tok):
                i += 2
                continue
            if ch == "'":
                in_ansi = False
            i += 1
            continue
        if in_double:
            if ch == '`':
                i += 2
                continue
            if ch == '\\' and i + 1 < len(tok):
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
        if ch == '$' and i + 1 < len(tok) and tok[i + 1] == "'":
            in_ansi = True
            i += 2
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '\\' and i + 1 < len(tok):
            i += 2
            continue
        if ch in ';|><&':
            return i
        i += 1
    return len(tok)


def _unquote(tok):
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
        return tok[1:-1]
    return tok


def _word_unquote(tok, executable=False):
    if '"' in tok or "'" in tok:
        return _shell_unquote(tok)
    if '/' in tok and '\\' in tok:
        return _shell_unquote(tok)
    if executable and tok.count('\\') == 1 and ':' not in tok \
            and not tok.startswith('.'):
        return _shell_unquote(tok)
    return _unquote(tok)


def _equivalence_suffix_problems(text, job, expected):
    carried = {}
    for index, step in enumerate(_workflow_steps(text)):
        if step['job'] != job:
            continue
        for script, args in _invocations(step['run'], step.get('shell', ''),
                                         step.get('runner', '')):
            if script not in _EQUIVALENCE_SCRIPTS:
                continue
            if _has_rollout(args):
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
                self.assertEqual(_runner_count(steps, job), 1, (name, job))
            self.assertEqual(_equivalence_suffix_problems(text, equivalence_job, expected_suffixes),
                             [], (name, equivalence_job))
        for exempt in ('vendor-validator', 'live-synth'):
            text = ("jobs:\n    serial:\n        steps:\n"
                    "            - run: python tests/run_offline.py\n"
                    "    " + exempt + ":\n        steps:\n"
                    "            - run: python tests/test_example.py\n")
            self.assertEqual(_executor_problems(text), [], exempt)
        text = ("jobs:\n    serial:\n        steps:\n"
                "            - run: python tests/run_offline.py\n"
                "    other:\n        steps:\n"
                "            - run: python tests/test_example.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('other: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any(problem.startswith('None:')
                             for problem in problems), problems)
        text = ("jobs:\n  serial:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: PYTHON tests/\"run_\"offline.py\n"
                "      - run: python tests/ci_equivalence.py --serial-only\n")
        self.assertEqual(_executor_problems(text), [])
        for spelling, expected in (('PYTHON', 0), ('python', 1)):
            steps = _workflow_steps(text.replace('PYTHON', spelling))
            self.assertEqual(_runner_count(steps, 'serial'),
                             expected, spelling)
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python tests//test_props.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: '
            'tests/test_props.py' for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python TESTS/TEST_PROPS.PY\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem.startswith('offline: direct suite invocation:')
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python TESTS/TEST_PROPS.PY\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python tests\\\\test_props.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem.startswith('offline: direct suite invocation:')
            for problem in problems), problems)
        for spelling in ('tests/\\test_props.py', 'tests\\/test_props.py'):
            text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                    "    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "      - run: python " + spelling + "\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem.startswith('offline: direct suite invocation:')
                for problem in problems), (spelling, problems))
        escaped = ('jobs:\n  offline:\n    runs-on: "ubuntu\\x2dlatest"\n'
                   "    steps:\n      - run: PYTHON tests/run_offline.py\n")
        plain = escaped.replace('"ubuntu\\x2dlatest"', 'ubuntu-latest')
        self.assertEqual(_executor_problems(escaped),
                         _executor_problems(plain))
        self.assertTrue(_executor_problems(escaped))
        self.assertEqual(_workflow_steps(escaped),
                         _workflow_steps(plain))
        out_of_range = ('jobs:\n  offline:\n'
                        '    runs-on: "ubuntu\\U00110000latest"\n'
                        "    steps:\n"
                        "      - run: python tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(out_of_range)[0].get('runner'),
                         '')
        self.assertEqual(_executor_problems(out_of_range), [])
        for spelling in ('"ubuntu\\U0000002dlatest"',
                         '"\\x55buntu-latest"'):
            variant = escaped.replace('"ubuntu\\x2dlatest"', spelling)
            self.assertEqual(_executor_problems(variant),
                             _executor_problems(plain), spelling)
            self.assertEqual(_workflow_steps(variant),
                             _workflow_steps(plain), spelling)
        text = ("jobs:\n  serial:\n    runs-on:\n"
                "      \"labels\": \"ubuntu-latest\"\n"
                "    steps:\n      - run: PYTHON tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0].get('runner'), 'linux')
        self.assertEqual(_runner_count(steps, 'serial'), 0)
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'serial: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  serial:\n    runs-on:\n"
                "      \"labels\": ubuntu-latest\n"
                "    steps:\n      - run: PYTHON tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0].get('runner'), 'linux')
        self.assertEqual(_runner_count(steps, 'serial'), 0)
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'serial: missing executor invocation'
            for problem in problems), problems)
        key_problems = {}
        for key_spelling in ('"lab\\x65ls"', 'labels'):
            text = ('jobs:\n  offline:\n    runs-on:\n      '
                    + key_spelling + ': ubuntu-latest\n'
                    "    steps:\n"
                    "      - run: PYTHON tests/run_offline.py\n")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0].get('runner'), 'linux',
                             key_spelling)
            key_problems[key_spelling] = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in key_problems[key_spelling]),
                (key_spelling, key_problems[key_spelling]))
        self.assertEqual(key_problems['"lab\\x65ls"'],
                         key_problems['labels'])
        group_plain = ("jobs:\n  offline:\n    runs-on:\n"
                       "      labels: ubuntu-latest\n"
                       "      group: macos\n"
                       "    steps:\n"
                       "      - run: PYTHON tests/run_offline.py\n")
        group_block = group_plain.replace(
            'group: macos', 'group: |-\n        macos')
        self.assertEqual(_workflow_steps(group_block),
                         _workflow_steps(group_plain))
        self.assertEqual(_executor_problems(group_block),
                         _executor_problems(group_plain))
        self.assertEqual(
            _workflow_steps(group_plain)[0].get('runner'), 'linux')
        text = ("jobs:\n  offline:\n    runs-on:\n"
                "      labels: |-\n        ubuntu-latest\n"
                "    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0].get('runner'), 'linux')
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        block_text = ("jobs:\n  serial:\n    runs-on:\n"
                      "      labels: ubuntu-latest\n"
                      "    steps:\n"
                      "      - run: PYTHON tests/run_offline.py\n")
        block_problems = _executor_problems(block_text)
        for expected_problem in (
                'serial: unrecognised executor reference: '
                'run_offline.py',
                'serial: missing executor invocation'):
            self.assertIn(expected_problem, block_problems)
        for flow in ('{labels: ubuntu-latest}',
                     '{"labels": "ubuntu-latest"}'):
            text = ("jobs:\n  serial:\n    runs-on: " + flow + "\n"
                    "    steps:\n"
                    "      - run: PYTHON tests/run_offline.py\n")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0].get('runner'), 'linux', flow)
            self.assertEqual(_runner_count(steps, 'serial'), 0, flow)
            self.assertEqual(_executor_problems(text), block_problems,
                             flow)
            steps = _workflow_steps(text.replace('PYTHON', 'python'))
            self.assertEqual(_runner_count(steps, 'serial'), 1, flow)
            self.assertEqual(
                _executor_problems(text.replace('PYTHON', 'python')),
                [], flow)
        inline_group = ("jobs:\n  serial:\n    runs-on:\n"
                        "      labels: ubuntu-latest\n"
                        "      group: macos\n"
                        "    steps:\n"
                        "      - run: PYTHON tests/run_offline.py\n")
        inline_problems = _executor_problems(inline_group)
        self.assertEqual(
            _workflow_steps(inline_group)[0].get('runner'), 'linux')
        for variant in (
                'labels: ubuntu-latest\n      group:\n        macos',
                'labels: ubuntu-latest\n      group:\n        "macos"',
                'labels: ubuntu-latest\n      group:\n        - macos'):
            text = ("jobs:\n  serial:\n    runs-on:\n      "
                    + variant + "\n    steps:\n"
                    "      - run: PYTHON tests/run_offline.py\n")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0].get('runner'), 'linux', variant)
            self.assertEqual(_executor_problems(text), inline_problems,
                             variant)
        text = ("jobs:\n  serial:\n"
                "    runs-on: {labels: ubuntu-latest, group: [macos]}\n"
                "    steps:\n      - run: PYTHON tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0].get('runner'), 'linux')
        self.assertEqual(_executor_problems(text), inline_problems)
        plain_labels = ("jobs:\n  serial:\n    runs-on:\n"
                        "      labels: ubuntu-latest\n"
                        "    steps:\n"
                        "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(
            _workflow_steps(plain_labels)[0].get('runner'), 'linux')
        plain_problems = _executor_problems(plain_labels)
        for anchored in ('{&k labels: ubuntu-latest}',
                         '{labels: &v ubuntu-latest}',
                         '&k {labels: ubuntu-latest}'):
            text = ("jobs:\n  serial:\n    runs-on: " + anchored + "\n"
                    "    steps:\n"
                    "      - run: PYTHON tests/run_offline.py\n")
            steps = _workflow_steps(text)
            self.assertEqual(steps[0].get('runner'), 'linux', anchored)
            self.assertEqual(_executor_problems(text), plain_problems,
                             anchored)
        text = ("jobs:\n  serial:\n    runs-on:\n"
                "      labels: &v ubuntu-latest\n"
                "    steps:\n      - run: PYTHON tests/run_offline.py\n")
        steps = _workflow_steps(text)
        self.assertEqual(steps[0].get('runner'), 'linux')
        self.assertEqual(_executor_problems(text), plain_problems)
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python tests/./test_props.py\n")
        problems = _executor_problems(text)
        self.assertEqual(problems,
                         ['offline: direct suite invocation: tests/test_props.py'],
                         problems)
        self.assertEqual(
            _suite_candidates('tests/.\\test_props.py', [], 'windows'),
            ['tests/test_props.py'])
        self.assertEqual(
            _suite_candidates('tests/.\\test_props.py', [], 'linux'),
            ['tests/.\\test_props.py'])
        self.assertEqual(
            _suite_candidates('tests/.\\test_props.py', [], 'macos'),
            ['tests/.\\test_props.py'])
        self.assertTrue(_is_executor('PYTHON tests/run_offline.py', 'bash'))
        self.assertEqual(
            _suite_candidates('tests\\.\\test_props.py', [], 'linux'),
            ['tests\\.\\test_props.py'])
        self.assertEqual(
            _suite_candidates('tests\\.\\test_props.py', [], 'macos'),
            ['tests\\.\\test_props.py'])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python 'tests\\.\\test_props.py'\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "        shell: bash\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(
            _suite_candidates('tests\\.\\test_props.py', [], 'windows'),
            ['tests\\test_props.py'])
        self.assertEqual(
            _suite_candidates('tests\\./test_props.py', [], 'windows'),
            ['tests\\test_props.py'])
        self.assertEqual(
            _suite_candidates('tests\\./test_props.py', [], 'linux'),
            ['tests\\./test_props.py'])
        self.assertEqual(
            _suite_candidates('tests\\./test_props.py', [], 'macos'),
            ['tests\\./test_props.py'])
        text = ("jobs:\n  offline:\n"
                "    runs-on: [self-hosted, linux, macos-builder]\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n"
                "    runs-on: [self-hosted, macos, ubuntu-builder]\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n"
                "    runs-on: [self-hosted, macos, pool:linux]\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      labels: macos-latest\n"
                "    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_workflow_steps(text)[0].get('runner'), 'macos')
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n  builder') if opaque],
            ['macos builder'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- |-\n  macos\n  builder') if opaque],
            ['macos\nbuilder'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n    builder\n  tail') if opaque],
            ['macos\n  builder\ntail'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n\n    builder\n  tail') if opaque],
            ['macos\n\n  builder\ntail'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n    builder\n\n  tail') if opaque],
            ['macos\n  builder\n\ntail'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n  \tbuilder\n  tail') if opaque],
            ['macos\n\tbuilder\ntail'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n\n  \tbuilder\n  tail') if opaque],
            ['macos\n\n\tbuilder\ntail'])
        self.assertEqual(
            [item for item, opaque in _label_items(
                '\n- >-\n  macos\n  \tbuilder\n\n  tail') if opaque],
            ['macos\n\tbuilder\n\ntail'])
        text = ("jobs:\n  offline:\n    runs-on: |-\n      linux \n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), '')
        self.assertEqual(_executor_problems(text), [])
        for header in ('|', '|+', '>'):
            self.assertEqual(
                [item for item, opaque in _label_items(
                    '\n- ' + header + '\n  linux') if opaque],
                ['linux'], header)
            self.assertEqual(
                [item for item, opaque in _label_items(
                    '\n- ' + header + '\n  linux\n') if opaque],
                ['linux\n'], header)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), 'linux')
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        for header in ('|', '|+', '>', '>+', '|-', '>-'):
            self.assertEqual(
                [item for item, opaque in _label_items(
                    '\n- ' + header + '\n  linux\n    ') if opaque],
                ['linux\n  '], header)
            self.assertEqual(
                [item for item, opaque in _label_items(
                    '\n- ' + header + '\n  linux\n    \n') if opaque],
                ['linux\n  '] if header.endswith('-') else ['linux\n  \n'],
                header)
        text = ("jobs:\n  offline:\n    runs-on:\n      - ubuntu-builder\n"
                "      - |\n        macos\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), 'linux')
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux\n")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), '')
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux\n"
                "permissions: read-all")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), '')
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux\n"
                "description: |\n      linux")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), '')
        self.assertEqual(_executor_problems(text), [])
        text = ("description: |\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux\n"
                "jobs:\n  offline:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux")
        self.assertEqual(_workflow_steps(text)[0].get('runner'), 'linux')
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  first:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux\n"
                "  second:\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n"
                "    runs-on: |\n      linux")
        self.assertEqual(
            [step.get('runner') for step in _workflow_steps(text)],
            ['', 'linux'])
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'second: unrecognised executor reference: '
            'run_offline.py' for problem in problems), problems)
        self.assertFalse(any(
            problem.startswith('first:') for problem in problems),
            problems)
        for suffix in ('\n# eof', '\n   '):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: PYTHON tests/run_offline.py\n"
                    "    runs-on: |\n      linux") + suffix
            self.assertEqual(
                _workflow_steps(text)[0].get('runner'), '', suffix)
            self.assertEqual(_executor_problems(text), [], suffix)
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        linux \n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |2-\n          linux\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - \"labels: linux\"\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - |-\n        macos\n"
                "      - ubuntu-builder\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - |\n        macos\n"
                "      - ubuntu-builder\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        \tlinux\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n\n        linux\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        linux\n        \t\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        linux\n          \n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - |\n"
                "        ubuntu-latest\n      - macos-builder\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        \"linux\"\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - macos-latest\n"
                "      - |-\n        linux # pool\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on:\n      - |-\n        ubuntu\n"
                "      - macos-builder\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    runs-on: macos-latest\n    steps:\n"
                "      - run: PYTHON tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: macos-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python 'tests\\.\\test_props.py'\n")
        self.assertEqual(_executor_problems(text), [])
        for spelling, candidate in (
                ("python 'tests\\.\\test_props.py'", 'tests\\test_props.py'),
                ("python 'tests/.\\test_props.py'", 'tests/test_props.py'),
                ("python 'tests\\./test_props.py'", 'tests\\test_props.py')):
            text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "        shell: bash\n"
                    "      - run: " + spelling + "\n"
                    "        shell: bash\n")
            problems = _executor_problems(text)
            self.assertEqual(
                problems,
                ['offline: direct suite invocation: ' + candidate],
                (spelling, problems))
        for option_form in ("python -uWignore tests/te'st_probe'.py",
                            "python -uW ignore tests/te'st_probe'.py",
                            "python -uW'ignore:some message' tests/te'st_probe'.py",
                            "python --check-hash-based-pycs always tests/te'st_probe'.py"):
            text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "      - run: " + option_form + "\n")
            problems = _executor_problems(text)
            self.assertIn('offline: direct suite invocation: tests/test_probe.py',
                          problems, (option_form, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          run: tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          run: tests/test_engine.py\n"
                "        run: python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('offline: direct suite invocation')
                            for problem in problems), problems)
        for spelling in ("      # - run: |\n"
                         "          # python tests/test_engine.py\n",
                         "      # - run: |\n"
                         "      #     python tests/test_engine.py\n",
                         "#       - run: |\n"
                         "#           python tests/test_engine.py\n",
                         "      # - run: python tests/test_engine.py\n"):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    + spelling)
            problems = _executor_problems(text)
            self.assertTrue(any('tests/test_engine.py' in problem
                                for problem in problems), (spelling, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      # - run: |\n"
                "          # echo hello\n"
                "# python tests/test_engine.py mentioned in a comment\n"
                "          # python tests/test_other.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - env:\n"
                "          LABEL: |\n"
                "            -\n"
                "          run: tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        # - run: |\n"
                "        #     echo hello\n"
                "        #   name: tests/test_engine.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        # - run: |\n"
                "        #     python tests/test_engine.py\n"
                "        #   name: done\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      -\n"
                "        run: python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('run: python tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      -   env:\n"
                "            run: tests/test_alpha.py\n"
                "          run: python tests/test_beta.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('run: python tests/test_beta.py' in problem
                            for problem in problems), problems)
        self.assertFalse(any('test_alpha' in problem
                             for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      -   # step\n"
                "        run: python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('run: python tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "#       - run: |\n"
                "#\n"
                "#           python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        # env:\n"
                "        #   run: |\n"
                "        #     tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        # run: |\n"
                "        #     python tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      # - # step\n"
                "      #     run: |\n"
                "      #       python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - &first\n"
                "        run: python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('run: python tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env: &shared\n"
                "          run: tests/test_alpha.py\n"
                "        run: python tests/test_beta.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('run: python tests/test_beta.py' in problem
                            for problem in problems), problems)
        self.assertFalse(any('test_alpha' in problem
                             for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        # env: &shared\n"
                "        #   run: tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          KEEP: value\n"
                "          # run: |\n"
                "          #   python tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          KEEP: value\n"
                "        # run: |\n"
                "        #   python tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_alpha.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        # env:\n"
                "        #   LABEL: |\n"
                "        #     -\n"
                "        #   run: tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        for header in ("# - run: &command |\n", "# - run: !!str |\n"):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "      " + header +
                    "      #     python tests/test_engine.py\n")
            problems = _executor_problems(text)
            self.assertTrue(any('tests/test_engine.py' in problem
                                for problem in problems), (header, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        # env:\n"
                "        #   LABEL: &lbl |\n"
                "        #     -\n"
                "        #   run: tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          KEEP: value\n"
                "#         run: |\n"
                "#           python tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "# run: |\n"
                "#     python tests/test_alpha.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_alpha.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          KEEP: value\n"
                "        #   run: |\n"
                "        #     python tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Example\n"
                "        env:\n"
                "          KEEP: value\n"
                "        # run: |\n"
                "        #     python tests/test_alpha.py\n"
                "        run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_alpha.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py > out.txt --rollout\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py > out.txt\n")
        self.assertEqual(_executor_problems(text), [])
        for spelling in ('--rollout', '--roll"out"'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/ci_equivalence.py "
                    + spelling + "\n")
            problems = _executor_problems(text)
            self.assertTrue(any(problem == 'offline: missing executor invocation'
                                for problem in problems), (spelling, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      # - run: |\n"
                "\n"
                "      #     python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('tests/test_engine.py' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: echo ok # docs: tests/test_engine.py\n")
        self.assertEqual(_executor_problems(text), [])
        for redirect in ('>| /dev/null', '<& 0'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/ci_equivalence.py "
                    + redirect + " --rollout\n")
            problems = _executor_problems(text)
            self.assertTrue(any(problem == 'offline: missing executor invocation'
                                for problem in problems), (redirect, problems))
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/ci_equivalence.py "
                    + redirect + "\n")
            self.assertEqual(_executor_problems(text), [], redirect)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py >one> --rollout\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py >one>two --rollout\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertEqual(_invocations('python tests/ci_equivalence.py "2">out'),
                         [('tests/ci_equivalence.py', ['2'])])
        self.assertEqual(_invocations('python tests/ci_equivalence.py 2&>out'),
                         [('tests/ci_equivalence.py', ['2'])])
        self.assertEqual(_invocations('python tests/ci_equivalence.py 2>out'),
                         [('tests/ci_equivalence.py', [])])
        self.assertEqual(_shell_unquote('--roll\\\nout'), '--rollout')
        self.assertEqual(_shell_unquote('"--roll\\\nout"'), '--rollout')
        self.assertEqual(_shell_unquote("'--roll\\\nout'"), '--roll\\\nout')
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py --roll\\\n"
                "          out\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py --rollout\n"
                "          # note \\\n"
                "          python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertFalse(_ends_continued('# note \\'))
        self.assertFalse(_ends_continued('echo ok # note \\'))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: printf x\\>| python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py \"--roll\\\n"
                "          out\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py \"--roll\\\n"
                "           out\"\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_invocations('python tests/ci_equivalence.py ²>out'),
                         [('tests/ci_equivalence.py', ['²'])])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py> --rollout\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py>log --rollout\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --roll$'out'\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertEqual(_invocations("python tests/ci_equivalence.py '--roll$out'"),
                         [('tests/ci_equivalence.py', ['--roll$out'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\o'ut"),
                         [('tests/ci_equivalence.py', ['--roll\\out'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\?'ut"),
                         [('tests/ci_equivalence.py', ['--roll?ut'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\x6f'ut"),
                         [('tests/ci_equivalence.py', ['--rollout'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\157'ut"),
                         [('tests/ci_equivalence.py', ['--rollout'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\u006f'ut"),
                         [('tests/ci_equivalence.py', ['--rollout'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\557'ut"),
                         [('tests/ci_equivalence.py', ['--rollout'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py $'\\c'ut"),
                         [('tests/ci_equivalence.py', ['\\cut'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\c\\\\'ut"),
                         [('tests/ci_equivalence.py', ['--roll\x1cut'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\0extra'out"),
                         [('tests/ci_equivalence.py', ['--rollout'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py $'\\U00110000'"),
                         [('tests/ci_equivalence.py', ['\\U00110000'])])
        self.assertEqual(_invocations("python tests/ci_equivalence.py --roll$'\\c\\0extra'out"),
                         [('tests/ci_equivalence.py', ['--roll\x1c0extraout'])])
        self.assertEqual(_shell_unquote("$'\\c\\"), '\x1c')
        self.assertEqual(_shell_unquote("--roll$'\\cß'out"),
                         '--roll\x03\udc9fout')
        self.assertEqual(_shell_unquote("--roll$'\\cअextra'out"), '--rollout')
        self.assertNotEqual(_shell_unquote("--roll$'\\cĀ'out"), '--rollout')
        self.assertEqual(_invocations('python {logfd}>/dev/null tests/ci_equivalence.py'),
                         [('tests/ci_equivalence.py', [])])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python {>/dev/null tests/ci_equivalence.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertEqual(_invocations('python tests/ci_equivalence.py "{logfd}">out'),
                         [('tests/ci_equivalence.py', ['{logfd}'])])
        for spelling in ('python >/dev/null tests/ci_equivalence.py',
                         'python>/dev/null tests/ci_equivalence.py',
                         'python {logfd}>/dev/null tests/ci_equivalence.py'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: " + spelling + "\n")
            self.assertEqual(_executor_problems(text), [], spelling)
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: " + spelling + " --rollout\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (spelling, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --roll$\"out\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --shards-only evidence\\;v2 --rollout\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--shards-only'}))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python \\\n"
                "          tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python \\\n"
                "          other/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any('unrecognised executor reference' in problem
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python \\\n"
                "          other/run_off\\\n"
                "          line.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: unrecognised executor reference: run_offline.py'
            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/ci_equivalence.py\n"
                "      - run: |\n"
                "          python tests/test_en\\\n"
                "          gine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: python tests/test_engine.py'
            for problem in problems), problems)
        escaped_space = ("jobs:\n  offline:\n    steps:\n"
                         "      - run: python tests/ci_equivalence.py --evidence my\\ --inventory-only\n")
        self.assertTrue(_equivalence_suffix_problems(
            escaped_space, 'offline', {'--inventory-only'}))
        separate = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/ci_equivalence.py --evidence my --inventory-only\n")
        self.assertEqual(_equivalence_suffix_problems(
            separate, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py --inventory-only --evidence report\\ #1 --rollout\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py --inventory-only --evidence report # --rollout\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_invocations('python tests/"ci_equivalence.py" --inventory-only'),
                         [('tests/ci_equivalence.py', ['--inventory-only'])])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: py\"th\"on tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python tests/\"test_props.py\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: tests/test_props.py'
            for problem in problems), problems)
        self.assertFalse(any('missing executor' in problem
                             for problem in problems), problems)
        text = ("jobs:\n  serial:\n    steps:\n"
                "      - run: python tests/test_props.py\n"
                "  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python tests/\"test_props.py\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem.startswith('serial: direct suite invocation:')
            and 'tests/test_props.py' in problem
            for problem in problems), problems)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: tests/test_props.py'
            for problem in problems), problems)
        for spelling in ('python tests/ci_equivalence.py --inventory-only --evidence "report\\";v2" --rollout',
                         "python tests/ci_equivalence.py --inventory-only --evidence $'report\\';v2' --rollout"):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: " + spelling + "\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (spelling, problems))
            self.assertTrue(_equivalence_suffix_problems(
                text, 'offline', {'--inventory-only'}), spelling)
        for spelling in ('>out python tests/run_offline.py',
                         'python tests/run_offline.py >out',
                         '> out.log python tests/run_offline.py',
                         '< in.txt python tests/run_offline.py',
                         '>-1 python tests/run_offline.py'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: " + spelling + "\n")
            self.assertEqual(_executor_problems(text), [], spelling)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: > out.log python tests/\"test_engine.py\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: tests/test_engine.py'
            for problem in problems), problems)
        self.assertEqual(_invocations('python tests/run_offline.py --note "a\\" #b"'),
                         [('tests/run_offline.py', ['--note', 'a" #b'])])
        self.assertEqual(_invocations("python tests/run_offline.py --note $'a\\' #b'"),
                         [('tests/run_offline.py', ['--note', "a' #b"])])
        self.assertTrue(_has_controls_reference(
            'python tests/ci_equivalence.py --note "a\\" #b" --con"tro"ls'))
        self.assertEqual(_invocations('py\\thon tests/run_offline.py'),
                         [('tests/run_offline.py', [])])
        self.assertEqual(_invocations('python tests/run_off\\line.py'),
                         [('tests/run_offline.py', [])])
        self.assertEqual(_invocations('python tests\\ci_equivalence.py'),
                         [('tests/ci_equivalence.py', [])])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: py\\thon tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_off\\line.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"
                "        shell: bash\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"
                "        shell: pwsh\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for inherited in (
                "jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run:\n        shell: bash\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "defaults:\n  run:\n    shell: bash\n"
                "jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"
                "        shell: bash --noprofile --norc -e -o pipefail {0}\n",
                "jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(inherited)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (inherited, problems))
            self.assertTrue(_equivalence_suffix_problems(
                inherited, 'offline', {'--inventory-only'}), inherited)
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: windows-latest  # was ubuntu-latest\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: ${{ matrix.os }}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: ${{ matrix.ubuntu_runner }}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run:\n        shell: bash\n"
                "    steps: [{run: 'python tests\\ci_equivalence.py --inventory-only'}]\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults: {run: {shell: bash}}\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run: {shell: bash}\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for shell_form in ('sh', '/usr/bin/bash', 'bash.exe'):
            text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests\\ci_equivalence.py --inventory-only\n"
                    "        shell: " + shell_form + "\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (shell_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                text, 'offline', {'--inventory-only'}), shell_form)
        text = ("jobs:\n  offline:\n    runs-on: macos-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("defaults:\n  run:\n    shell: pwsh\n"
                "jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run:\n        shell: bash\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for shell_spelling in ('shell:\n          bash', 'shell: >-\n          bash'):
            text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                    "      - run: python tests\\ci_equivalence.py --inventory-only\n"
                    "        " + shell_spelling + "\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (shell_spelling, problems))
            self.assertTrue(_equivalence_suffix_problems(
                text, 'offline', {'--inventory-only'}), shell_spelling)
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run:\n        shell:\n          bash\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n"
                "    defaults:\n      run:\n        shell: >-\n          bash\n"
                "    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, linux, x64]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, linux, x64]\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, windows, linux-tools]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, windows, \"tools linux x64\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, windows, \"tools, linux, x64\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, windows, \"tools: linux\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, windows, tools:linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for group_form in (
                "jobs:\n  offline:\n    runs-on: {group: linux, labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      group: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(group_form), [], group_form)
            self.assertEqual(_equivalence_suffix_problems(
                group_form, 'offline', {'--inventory-only'}), [], group_form)
        for group_form in (
                "jobs:\n  offline:\n    runs-on:\n      group:\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      group: >-\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(group_form), [], group_form)
            self.assertEqual(_equivalence_suffix_problems(
                group_form, 'offline', {'--inventory-only'}), [], group_form)
        text = ("jobs:\n  offline:\n    runs-on: [bob's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, bob's-runner, windows]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [bob-'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [bob-'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: [self-hosted, bob-'s-runner, windows]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for block_list in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - \"tools, linux, x64\"\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels:\n        - windows\n        - \"tools, linux, x64\"\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(block_list), [], block_list)
            self.assertEqual(_equivalence_suffix_problems(
                block_list, 'offline', {'--inventory-only'}), [], block_list)
        text = ("jobs:\n  offline:\n    runs-on: [tools:'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: [tools:'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for quoted_key_form in (
                "jobs:\n  offline:\n    runs-on: {\"labels\": ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"labels\": ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(quoted_key_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (quoted_key_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                quoted_key_form, 'offline', {'--inventory-only'}),
                quoted_key_form)
        text = ("jobs:\n  offline:\n    runs-on: [\"foo\\\": bar\", ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: {\"labels\":\"ubuntu-latest\"}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for quoted_value_form in (
                "jobs:\n  offline:\n    runs-on: {\"group\":\"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"labels\":\"windows\", \"group\":\"a, labels: linux\"}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(quoted_value_form), [],
                             quoted_value_form)
            self.assertEqual(_equivalence_suffix_problems(
                quoted_value_form, 'offline', {'--inventory-only'}), [],
                quoted_value_form)
        for spaced_key_form in (
                "jobs:\n  offline:\n    runs-on: {\"labels\" : ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"labels\" : ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {labels : ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels : ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(spaced_key_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (spaced_key_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                spaced_key_form, 'offline', {'--inventory-only'}),
                spaced_key_form)
        for spaced_group_form in (
                "jobs:\n  offline:\n    runs-on:\n      group :\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"group\" :\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(spaced_group_form), [],
                             spaced_group_form)
            self.assertEqual(_equivalence_suffix_problems(
                spaced_group_form, 'offline', {'--inventory-only'}), [],
                spaced_group_form)
        for property_form in (
                "jobs:\n  offline:\n    runs-on: [windows, !!str \"tools, linux, x64\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [windows, &x \"tools, linux, x64\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(property_form), [],
                             property_form)
            self.assertEqual(_equivalence_suffix_problems(
                property_form, 'offline', {'--inventory-only'}), [],
                property_form)
        text = ("jobs:\n  offline:\n    runs-on: [tools\":'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for property_value_form in (
                "jobs:\n  offline:\n    runs-on: {group: &x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"group\": &x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"my,group\":\"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(property_value_form), [],
                             property_value_form)
            self.assertEqual(_equivalence_suffix_problems(
                property_value_form, 'offline', {'--inventory-only'}), [],
                property_value_form)
        for attached_property_form in (
                "jobs:\n  offline:\n    runs-on: {\"group\":&x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"group\":!!str \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(attached_property_form), [],
                             attached_property_form)
            self.assertEqual(_equivalence_suffix_problems(
                attached_property_form, 'offline', {'--inventory-only'}), [],
                attached_property_form)
        for prefixed_key_form in (
                "jobs:\n  offline:\n    runs-on: {&k labels: ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: !!str \"labels\": ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(prefixed_key_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (prefixed_key_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                prefixed_key_form, 'offline', {'--inventory-only'}),
                prefixed_key_form)
        for prefixed_group_form in (
                "jobs:\n  offline:\n    runs-on:\n      &k group:\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      &k \"group\":\n        linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(prefixed_group_form), [],
                             prefixed_group_form)
            self.assertEqual(_equivalence_suffix_problems(
                prefixed_group_form, 'offline', {'--inventory-only'}), [],
                prefixed_group_form)
        for brace_property_form in (
                "jobs:\n  offline:\n    runs-on: {&k \"linux, a\": x, labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {&k \"my,group\":\"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {&k group: &x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      &k group: &x \"a, labels: linux\"\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(brace_property_form), [],
                             brace_property_form)
            self.assertEqual(_equivalence_suffix_problems(
                brace_property_form, 'offline', {'--inventory-only'}), [],
                brace_property_form)
        for prefixed_mapping_form in (
                "jobs:\n  offline:\n    runs-on: &x {labels: ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: !!map {labels: ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(prefixed_mapping_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (prefixed_mapping_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                prefixed_mapping_form, 'offline', {'--inventory-only'}),
                prefixed_mapping_form)
        text = ("jobs:\n  offline:\n    runs-on: &x {labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for combined_property_form in (
                "jobs:\n  offline:\n    runs-on: &x {&k \"linux, a\": x, labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: !!map {&k \"linux, a\": x, labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(combined_property_form), [],
                             combined_property_form)
            self.assertEqual(_equivalence_suffix_problems(
                combined_property_form, 'offline', {'--inventory-only'}), [],
                combined_property_form)
        for colon_apos_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools:'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels:\n        - tools:'s-runner\n        - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [&x tools:'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(colon_apos_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (colon_apos_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                colon_apos_form, 'offline', {'--inventory-only'}),
                colon_apos_form)
        for attached_scalar_form in (
                "jobs:\n  offline:\n    runs-on: [tools:&x 's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [tools:!x 's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [tools:&x's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [tools:!x's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [tools:&x !!str 's-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(attached_scalar_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (attached_scalar_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                attached_scalar_form, 'offline', {'--inventory-only'}),
                attached_scalar_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - tools{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for glued_brace_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools-{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools:{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(glued_brace_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (glued_brace_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                glued_brace_form, 'offline', {'--inventory-only'}),
                glued_brace_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - tools{:{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on:\n      - tools {'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for embedded_brace_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools{{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools{ {'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(embedded_brace_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (embedded_brace_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                embedded_brace_form, 'offline', {'--inventory-only'}),
                embedded_brace_form)
        for brace_property_apos_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools{ &x 's-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools{ !!str 's-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(brace_property_apos_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (brace_property_apos_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                brace_property_apos_form, 'offline', {'--inventory-only'}),
                brace_property_apos_form)
        text = ("jobs:\n  offline:\n    runs-on: [-'s-runner, ubuntu-latest]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for embedded_flow_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools['s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools]'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools,'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(embedded_flow_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (embedded_flow_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                embedded_flow_form, 'offline', {'--inventory-only'}),
                embedded_flow_form)
        for block_plain_form in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools, linux, x64\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools[linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(block_plain_form), [],
                             block_plain_form)
            self.assertEqual(_equivalence_suffix_problems(
                block_plain_form, 'offline', {'--inventory-only'}), [],
                block_plain_form)
        for embedded_qkey_flow_form in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools, \"foo\":[linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools[ \"foo\":[linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools{ \"foo\":[linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(embedded_qkey_flow_form),
                             [], embedded_qkey_flow_form)
            self.assertEqual(_equivalence_suffix_problems(
                embedded_qkey_flow_form, 'offline', {'--inventory-only'}),
                [], embedded_qkey_flow_form)
        for embedded_qkey_apos_form in (
                "jobs:\n  offline:\n    runs-on:\n      - tools, \"foo\":'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools[\"foo\":'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools{\"foo\":'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools, \"foo\":{'s-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - tools, \"foo\":&x 's-runner\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(embedded_qkey_apos_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (embedded_qkey_apos_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                embedded_qkey_apos_form, 'offline', {'--inventory-only'}),
                embedded_qkey_apos_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools\n"
                "        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    runs-on: |-\n      ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on:\n      labels: |-\n        ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on:\n      - |-\n        ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on:\n      - >-\n        windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for follow_on_key_form in (
                "jobs:\n  offline:\n    runs-on:\n      group: linux\n      &k labels: ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      group: linux\n      !!str labels: ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      group: linux\n      &k \"labels\": ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(follow_on_key_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (follow_on_key_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                follow_on_key_form, 'offline', {'--inventory-only'}),
                follow_on_key_form)
        for follow_on_group_form in (
                "jobs:\n  offline:\n    runs-on:\n      labels: windows\n      &k group: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: windows\n      !!str group: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(follow_on_group_form), [],
                             follow_on_group_form)
            self.assertEqual(_equivalence_suffix_problems(
                follow_on_group_form, 'offline', {'--inventory-only'}), [],
                follow_on_group_form)
        for indicator_scalar_form in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools>\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools|\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(indicator_scalar_form), [],
                             indicator_scalar_form)
            self.assertEqual(_equivalence_suffix_problems(
                indicator_scalar_form, 'offline', {'--inventory-only'}), [],
                indicator_scalar_form)
        for property_header_form in (
                "jobs:\n  offline:\n    runs-on:\n      labels: &x >-\n        ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: !!str >-\n        ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(property_header_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (property_header_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                property_header_form, 'offline', {'--inventory-only'}),
                property_header_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools\n\n"
                "        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for colon_indicator_form in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools:>\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools:|\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools:&x >\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools:!x >\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(colon_indicator_form), [],
                             colon_indicator_form)
            self.assertEqual(_equivalence_suffix_problems(
                colon_indicator_form, 'offline', {'--inventory-only'}), [],
                colon_indicator_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - windows\n      - tools\n"
                "        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        for nonmarker_owner_form in (
                "jobs:\n  offline:\n    runs-on: windows-latest\n      - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      windows-latest\n      - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: windows-latest\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels:\n        windows-latest\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        tools\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: >-\n        windows-latest\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(nonmarker_owner_form), [],
                             nonmarker_owner_form)
            self.assertEqual(_equivalence_suffix_problems(
                nonmarker_owner_form, 'offline', {'--inventory-only'}), [],
                nonmarker_owner_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        tools\n"
                "      - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for property_only_form in (
                "jobs:\n  offline:\n    runs-on: &x\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: !!seq\n      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: &x\n        - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: !!seq\n        - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(property_only_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (property_only_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                property_only_form, 'offline', {'--inventory-only'}),
                property_only_form)
        for colon_scalar_form in (
                "jobs:\n  offline:\n    runs-on:\n      windows-latest:x\n      - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        tools:foo\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: >-\n        windows-latest:foo\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(colon_scalar_form), [],
                             colon_scalar_form)
            self.assertEqual(_equivalence_suffix_problems(
                colon_scalar_form, 'offline', {'--inventory-only'}), [],
                colon_scalar_form)
        for opaque_body_form in (
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        tools\n        labels: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - >-\n        labels: foo\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      labels: >-\n        windows-latest: foo\n        - linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - |-\n        [linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - windows\n      - |-\n        {labels: linux}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(opaque_body_form), [],
                             opaque_body_form)
            self.assertEqual(_equivalence_suffix_problems(
                opaque_body_form, 'offline', {'--inventory-only'}), [],
                opaque_body_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      - |-\n        \"unclosed\n"
                "      - ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for bare_header_form in (
                "jobs:\n  offline:\n    runs-on:\n      >-\n      windows-latest\n      labels: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      |-\n      windows-latest\n      {labels: linux}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      &x >-\n      windows-latest\n      labels: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      >-\n      - linux\n      windows-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(bare_header_form), [],
                             bare_header_form)
            self.assertEqual(_equivalence_suffix_problems(
                bare_header_form, 'offline', {'--inventory-only'}), [],
                bare_header_form)
        for exact_linux_body_form in (
                "jobs:\n  offline:\n    runs-on:\n      labels: >-\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      >-\n      linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      - >-\n        linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(exact_linux_body_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (exact_linux_body_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                exact_linux_body_form, 'offline', {'--inventory-only'}),
                exact_linux_body_form)
        for quoted_header_form in (
                "jobs:\n  offline:\n    runs-on:\n      \"my,group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"my[group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"my{group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      'my,group': |-\n        {labels: linux}\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"my &group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(quoted_header_form), [],
                             quoted_header_form)
            self.assertEqual(_equivalence_suffix_problems(
                quoted_header_form, 'offline', {'--inventory-only'}), [],
                quoted_header_form)
        for guarded_key_form in (
                "jobs:\n  offline:\n    runs-on:\n      \"my:&group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"my:!group\": >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      'my:&group': |-\n        {labels: linux}\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on:\n      \"a &b\":&x >-\n        labels: linux\n      labels: windows\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"my &group\": &x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"my:&group\": &x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {\"a &b\":&x \"a, labels: linux\", labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(guarded_key_form), [],
                             guarded_key_form)
            self.assertEqual(_equivalence_suffix_problems(
                guarded_key_form, 'offline', {'--inventory-only'}), [],
                guarded_key_form)
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - shell:\n          >-\n            bash\n"
                "        run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    defaults:\n"
                "      run:\n        shell:\n          >-\n            bash\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for literal_cleanup_form in (
                "jobs:\n  offline:\n    runs-on:\n      - self-hosted\n      - windows\n      - linux}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [self-hosted, windows, \"'linux'\"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [self-hosted, windows, tools\n        linux]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(literal_cleanup_form), [],
                             literal_cleanup_form)
            self.assertEqual(_equivalence_suffix_problems(
                literal_cleanup_form, 'offline', {'--inventory-only'}), [],
                literal_cleanup_form)
        for spaced_label_form in (
                "jobs:\n  offline:\n    runs-on: [self-hosted, windows, \" linux \"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [self-hosted, windows, ' linux ']\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: [self-hosted, windows, \"linux \"]\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(spaced_label_form), [],
                             spaced_label_form)
            self.assertEqual(_equivalence_suffix_problems(
                spaced_label_form, 'offline', {'--inventory-only'}), [],
                spaced_label_form)
        for nextline_indicator_form in (
                "jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - shell:\n          >- # comment\n            bash\n"
                "        run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - shell:\n          &x >-\n            bash\n"
                "        run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(nextline_indicator_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (nextline_indicator_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                nextline_indicator_form, 'offline', {'--inventory-only'}),
                nextline_indicator_form)
        for escaped_key_form in (
                "jobs:\n  offline:\n    runs-on: {\"my\\\"group\": [linux], labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {'bob''s': [linux], labels: windows}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            self.assertEqual(_executor_problems(escaped_key_form), [],
                             escaped_key_form)
            self.assertEqual(_equivalence_suffix_problems(
                escaped_key_form, 'offline', {'--inventory-only'}), [],
                escaped_key_form)
        text = ("jobs:\n  offline:\n    runs-on:\n      labels: linux\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: missing executor invocation'
            for problem in problems), problems)
        self.assertTrue(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}))
        for mapping_form in (
                "jobs:\n  offline:\n    runs-on:\n      labels: ubuntu-latest\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n",
                "jobs:\n  offline:\n    runs-on: {labels: ubuntu-latest}\n    steps:\n"
                "      - run: python tests\\ci_equivalence.py --inventory-only\n"):
            problems = _executor_problems(mapping_form)
            self.assertTrue(any(
                problem == 'offline: missing executor invocation'
                for problem in problems), (mapping_form, problems))
            self.assertTrue(_equivalence_suffix_problems(
                mapping_form, 'offline', {'--inventory-only'}), mapping_form)
        for flag_form in ('-bb', '-d'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "      - run: python " + flag_form + " tests/\"test_engine.py\"\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: direct suite invocation: tests/test_engine.py'
                for problem in problems), (flag_form, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python -V tests/\"test_engine.py\"\n")
        problems = _executor_problems(text)
        self.assertFalse(any('test_engine.py' in problem
                             for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - run: python -u tests/\"test_engine.py\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(
            problem == 'offline: direct suite invocation: tests/test_engine.py'
            for problem in problems), problems)
        self.assertFalse(any('missing executor' in problem
                             for problem in problems), problems)
        for option_form in ('-X dev', '-W ignore'):
            text = ("jobs:\n  offline:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n"
                    "      - run: python " + option_form + " tests/\"test_engine.py\"\n")
            problems = _executor_problems(text)
            self.assertTrue(any(
                problem == 'offline: direct suite invocation: tests/test_engine.py'
                for problem in problems), (option_form, problems))
            self.assertFalse(any('missing executor' in problem
                                 for problem in problems),
                             (option_form, problems))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python -u tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/\"ci_equivalence.py\" --inventory-only\n")
        self.assertEqual(_executor_problems(text), [])
        self.assertEqual(_equivalence_suffix_problems(
            text, 'offline', {'--inventory-only'}), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: |\n"
                "          python tests/ci_equivalence.py $'\\'' \"--roll\\\n"
                "          out\"\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem == 'offline: missing executor invocation'
                            for problem in problems), problems)
        text = ("jobs:\n    serial:\n        steps:\n"
                "            - run: python tests/run_offline.py\n"
                "# Live jobs\n"
                "    vendor-validator:\n        steps:\n"
                "            - run: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "  vendor-validator:\n    steps:\n"
                "      - name: \"two line\n"
                "name\"\n"
                "        run: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "  vendor-validator:\n"
                "    needs: [serial,\n"
                "serial]\n"
                "    steps:\n"
                "      - run: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  vendor-validator:\n    steps:\n"
                "      - name: \"two line\n"
                "name\"\n"
                "        # - run: python tests/test_example.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("&section jobs:\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "  vendor-validator:\n    steps:\n"
                "      # - run: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("&section jobs:\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "  other:\n    steps:\n"
                "      # - run: python tests/test_example.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('other: direct suite invocation')
                            for problem in problems), problems)
        text = ("jobs:\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "  &vv vendor-validator:\n    steps:\n"
                "      # - run: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n"
                "  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_example.py\n"
                "  &other other:\n    steps:\n"
                "      # - run: python tests/test_example.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('other: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any('vendor-validator' in problem
                             for problem in problems), problems)
        base = ("jobs:\n  offline:\n    steps:\n"
                "      - run: echo ok\n")
        indented = '\n'.join(('  ' + line) if line.strip() else line
                             for line in base.split('\n'))
        self.assertEqual(_executor_problems(base),
                         ['offline: missing executor invocation'])
        self.assertEqual(_executor_problems(indented),
                         ['offline: missing executor invocation'])
        for spelling in ("  ? vendor-validator\n  :\n",
                         "  ?\n    vendor-validator\n  :\n"):
            text = ("jobs:\n" + spelling +
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            self.assertEqual(_executor_problems(text), [], spelling)
        text = ("jobs:\n  ?\n    build\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any(problem.startswith('None:')
                             for problem in problems), problems)
        for prefix in ('---\n', '%YAML 1.2\n---\n'):
            text = (prefix + "  jobs:\n    offline:\n      steps:\n"
                    "        - run: echo ok\n")
            self.assertEqual(_executor_problems(text),
                             ['offline: missing executor invocation'], prefix)
        text = ("  jobs:\n    other:\n      steps:\n"
                "        - run: echo ok\n"
                "          name: python tests/test_example.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ?\n    vendor-validator # exempt\n  :\n"
                "    steps:\n"
                "      # - run: python tests/test_example.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("--- # workflow\n  jobs:\n    offline:\n      steps:\n"
                "        - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        text = ("--- &workflow\n  jobs:\n    offline:\n      steps:\n"
                "        - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        text = ("--- &workflow\n  jobs:\n    vendor-validator:\n      steps:\n"
                "        # - run: python tests/test_example.py\n"
                "    serial:\n      steps:\n"
                "        - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        for jobname in ('vendor-validator', 'build'):
            text = ("jobs:\n  ?\n    !!str\n    " + jobname + "\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(any(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
                self.assertFalse(any(problem.startswith('None:')
                                     for problem in problems), problems)
        text = ("---\n&workflow\n  jobs:\n    offline:\n      steps:\n"
                "        - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        text = ("---\n&workflow\n  jobs:\n    vendor-validator:\n      steps:\n"
                "        - run: python tests/test_engine.py\n"
                "    serial:\n      steps:\n"
                "        - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        for jobname in ('vendor-validator', 'build'):
            text = ("jobs:\n  ? |-\n    " + jobname + "\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(any(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
                self.assertFalse(any(problem.startswith('None:')
                                     for problem in problems), problems)
        text = ("---\n# comment\n&workflow\n  jobs:\n"
                "    vendor-validator:\n      steps:\n"
                "        - run: python tests/test_engine.py\n"
                "    serial:\n      steps:\n"
                "        - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("? |-\n  jobs\n"
                ": {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ? |-\n    vendor-validator\n\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ? |-\n    vendor-validator\n  # comment\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ? |-\n      vendor-validator\n"
                "    # first comment ends the scalar\n"
                "      # second comment\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        for jobname, quoted in (('vendor-validator', '"vendor-\\\n      validator"'),
                                ('build', '"bu\\\n      ild"')):
            text = ("jobs:\n  ? " + quoted + "\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(problems, problems)
                self.assertTrue(all(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
        text = ("\ufeff  jobs:\n    offline:\n      steps:\n"
                "        - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        for jobname, quoted in (('vendor-validator', '"vendor-\\\n      validator"'),
                                ('build', '"bu\\\n      ild"')):
            text = ("jobs:\n  ?\n    " + quoted + "\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(problems, problems)
                self.assertTrue(all(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
        text = ('? "jo\\\n  bs" # note: section\n'
                ": {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs: # run: python tests/test_engine.py\n"
                "  {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs: # run: python tests/test_engine.py\n"
                "  other:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        text = ("jobs:\n  ?\n    vendor-validator # run: python tests/test_engine.py\n  :\n"
                "    steps:\n"
                "      - run: echo ok\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ?\n    build # run: python tests/test_engine.py\n  :\n"
                "    steps:\n"
                "      - run: echo ok\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(problems, problems)
        self.assertTrue(all(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        for command in ('echo hello', 'python tests/run_offline.py'):
            expected = ['offline: missing executor invocation'] \
                if command == 'echo hello' else []
            for text in ("{name: example, 'on': push, jobs: {offline: "
                         "{runs-on: ubuntu-latest, steps: [{run: '" + command + "'}]}}}\n",
                         "--- {name: example, 'on': push, jobs: {offline: "
                         "{runs-on: ubuntu-latest, steps: [{run: '" + command + "'}]}}}\n",
                         "jobs:\n  offline:\n    runs-on: ubuntu-latest\n"
                         "    steps:\n      - run: " + command + "\n"):
                self.assertEqual(_executor_problems(text), expected,
                                 (command, text[:12]))
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: 'Dry run: inspect tests/test_engine.py'\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: 'Dry run of the thing'\n"
                "        run: python tests/test_engine.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'offline: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - name: |-\n"
                "          run: inspect tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - name: |-\n"
                "          inspect the thing\n"
                "        run: |\n"
                "          python tests/test_engine.py\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'offline: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: 'Inspect tests/test_engine.py' # run: echo hello\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: Inspect # run: python tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'offline: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  other:\n    steps:\n"
                "      # run:book tests/test_engine.py\n"
                "      - run: python tests/run_offline.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "        - run: python tests/run_offline.py\n"
                "          name: Inspect tests/test_engine.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  other:\n    steps:\n"
                "      - run: python\n"
                "          tests/test_example.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'other: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: | # run: echo hello\n"
                "          Inspect tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - name: 'Inspect' # run: echo hello\n"
                "        # see tests/test_engine.py\n"
                "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  other:\n    steps:\n"
                "      - run: echo start\n"
                "          https://example.com\n"
                "          # python tests/test_example.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'other: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - {name: 'Inspect tests/test_engine.py', uses: 'actions/checkout@v4'}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      # run: echo hello\n"
                "      # see tests/test_engine.py\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  other:\n    steps:\n"
                "      # run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith(
            'other: direct suite invocation') for problem in problems),
            problems)
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - &inspect {name: 'Inspect tests/test_engine.py', uses: 'actions/checkout@v4'}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      - ? name\n"
                "        : Inspect tests/test_engine.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "      # The next step displays results from tests/test_engine.py\n"
                "      - name: Show results\n"
                "        run: echo done\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python tests/run_offline.py\n"
                "        # Note: tests/test_engine.py is covered by the offline runner\n"
                "      - name: Show results\n"
                "        run: echo done\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_example.py\n"
                "  ?\n    build # run: python tests/test_engine.py\n  :\n"
                "    steps:\n"
                "      - run: echo ok\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        text = ("name: ci # run: python tests/test_example.py\n"
                "jobs: {vendor-validator: {steps: [{run: python tests/test_engine.py}]}}\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        text = ("? name # run: python tests/test_example.py\n"
                ": ci\n"
                "jobs: {vendor-validator: {steps: [{run: python tests/test_engine.py}]}}\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        text = ("? name # run: python tests/test_example.py\n"
                "jobs: {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        text = ("jobs:\n  ? vendor-validator # run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ? build # run: python tests/test_engine.py\n"
                "  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_example.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any('vendor-validator' in problem
                             for problem in problems), problems)
        text = "jobs:\n  ? vendor-validator # run: python tests/test_engine.py\n"
        self.assertEqual(_executor_problems(text), [])
        text = "jobs:\n  ? build # run: python tests/test_engine.py\n"
        problems = _executor_problems(text)
        self.assertEqual(problems, [
            'build: direct suite invocation: ? build # run: python tests/test_engine.py'
        ])
        text = ("jobs:\n  ? |- # run: python tests/test_engine.py\n"
                "    vendor-validator\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("? # run: python tests/test_example.py\n"
                "jobs: {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any('jobs:' in problem for problem in problems),
                         problems)
        text = ("jobs:\n  ?\n  ? vendor-validator\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ? # run: python tests/test_example.py\n"
                "  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(problems, problems)
        self.assertTrue(all(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        text = ("?\njobs:\n  offline:\n    steps:\n"
                "      - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        text = ("jobs:\n  ?\n  offline:\n    steps:\n"
                "      - run: echo ok\n")
        self.assertEqual(_executor_problems(text),
                         ['offline: missing executor invocation'])
        text = ("? jobs # run: python tests/test_engine.py\n"
                ": {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("? jobs # run: python tests/test_engine.py\n"
                ":\n  other:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('None: direct suite invocation')
                            for problem in problems), problems)
        for jobname, quoted in (('vendor-validator', '!!str "vendor-\\\n      validator"'),
                                ('build', '!!str "bu\\\n      ild"')):
            text = ("jobs:\n  ?\n    " + quoted + "\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(problems, problems)
                self.assertTrue(all(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
        text = ('?\n  !!str "jo\\\n  bs"\n'
                ":\n  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs:\n  ?\n    |-\n      vendor-validator\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("?\n  |-\n    jobs\n"
                ":\n  vendor-validator:\n    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(text), [])
        for jobname in ('vendor-validator', 'build'):
            text = ("jobs:\n  ? |-\n      " + jobname + "\n"
                    "    # Between the completed key and its value\n  :\n"
                    "    steps:\n"
                    "      - run: python tests/test_engine.py\n"
                    "  serial:\n    steps:\n"
                    "      - run: python tests/run_offline.py\n")
            problems = _executor_problems(text)
            if jobname == 'vendor-validator':
                self.assertEqual(problems, [], jobname)
            else:
                self.assertTrue(any(problem.startswith(
                    'build: direct suite invocation')
                    for problem in problems), problems)
                self.assertFalse(any(problem.startswith('None:')
                                     for problem in problems), problems)
        text = ("jobs:\n  ? build\n  :\n"
                "    steps:\n"
                "      - run: python tests/test_engine.py\n"
                "  serial:\n    steps:\n"
                "      - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any(problem.startswith('None:')
                             for problem in problems), problems)
        text = ("jobs: {vendor-validator: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        self.assertEqual(_executor_problems(text), [])
        text = ("jobs: {build: {steps: [{run: python tests/test_engine.py}]}, "
                "serial: {steps: [{run: python tests/run_offline.py}]}}\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('build: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any(problem.startswith('None:')
                             for problem in problems), problems)
        text = ("jobs:\n    vendor-validator:\n        steps:\n"
                "            - run: python tests/test_example.py\n"
                "# Live jobs\n"
                "    other:\n        steps:\n"
                "            # - run: python tests/test_example.py\n"
                "    serial:\n        steps:\n"
                "            - run: python tests/run_offline.py\n")
        problems = _executor_problems(text)
        self.assertTrue(any(problem.startswith('other: direct suite invocation')
                            for problem in problems), problems)
        self.assertFalse(any('vendor-validator' in problem
                             for problem in problems), problems)
        self.assertFalse(any(problem.startswith('None:')
                             for problem in problems), problems)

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

    def test_executor_rejects_an_attached_rollout_suffix_carrier(self):
        text = """jobs:
  offline:
    runs-on: windows-latest
    steps:
      - run: python tests/ci_equivalence.py --shards-only
      - run: python tests/ci_equivalence.py --rollout=evidence.json --inventory-only ev
"""
        problems = _equivalence_suffix_problems(
            text, 'offline', {'--shards-only', '--inventory-only'})
        self.assertTrue(any("['--shards-only']" in problem for problem in problems))
        self.assertFalse(_is_executor(
            'python tests/ci_equivalence.py --rollout=evidence.json'))
        self.assertFalse(_is_executor(
            'python tests/ci_equivalence.py --rollout evidence.json'))
        self.assertTrue(_is_executor(
            'python tests/ci_equivalence.py --shards-only'))

    def test_workflow_does_not_count_a_bash_here_document_as_a_runner(self):
        text = """jobs:
  serial:
    runs-on: windows-latest
    steps:
      - shell: bash
        env:
          PBZ_CI_CONTROLS: fixture
        run: |
          cat <<'NOTE'
          python tests/run_offline.py
          NOTE
"""
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        genuine = text.replace(
            "        run: |\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
            "        run: python tests/run_offline.py\n")
        self.assertEqual(_executor_problems(genuine), [])

    def test_workflow_here_document_delimiter_forms(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        here_string = fixture("          cat <<<'EOF'\n          python tests/run_offline.py\n")
        self.assertTrue(_is_runner(_workflow_steps(here_string)[0]['run']))
        for script in ("          cat <<'NOTE'\n            NOTE\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<\\NOTE\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<'END-NOTE'\n          python tests/run_offline.py\n          END-NOTE\n"):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)
        tabbed = fixture("          cat <<-'NOTE'\n          \tNOTE\n          python tests/run_offline.py\n")
        self.assertTrue(_is_runner(_workflow_steps(tabbed)[0]['run']))

    def test_workflow_here_document_word_and_closing_rules(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<''\n          python tests/run_offline.py\n\n",
                       '          cat <<"END\\$"\n          END\\$\n          python tests/run_offline.py\n          END$\n',
                       "          cat <<END\n          prefix\\\n          END\n          python tests/run_offline.py\n          END\n"):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)
        for script in ("          cat <<'END'\n          prefix\\\n          END\n          python tests/run_offline.py\n",
                       "          n=$((1 << 2))\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_escape_and_arithmetic_rules(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"END\\a"\n          ENDa\n          python tests/run_offline.py\n          END\\a\n',
                       '          echo "(("; cat <<\'NOTE\'\n          python tests/run_offline.py\n          NOTE\n'):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)
        steps = _workflow_steps(fixture(
            '          echo "))"; n=$((1 << 2))\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_arithmetic_and_word_forms(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          (( n = 1 << 2 ))\n          python tests/run_offline.py\n",
                       "          n=$(( ((1)) << 2 ))\n          python tests/run_offline.py\n",
                       "          cat <<-'NOTE'\n          \tNOTE\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        for script in ("          cat <<$'END'\n          $END\n          python tests/run_offline.py\n          END\n",
                       '          cat <<"EN\\\n          D"\n          python tests/run_offline.py\n          END\n',
                       "          cat <<-END\n          E\\\n          \tND\n          python tests/run_offline.py\n          END\n"):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_multiline_and_ansi_words(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"EN\\\n          D"\n          END\n          python tests/run_offline.py\n',
                       "          cat <<$'END\\'X'\n          END'X\n          python tests/run_offline.py\n",
                       '          echo "\\""; n=$((1 << 2))\n          python tests/run_offline.py\n',
                       "          for ((i=0; i < (1 << 2); i++)); do :; done\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        for script in ("          cat <<\\\n          END\n          python tests/run_offline.py\n          END\n",
                       "          cat <<$'\\x45ND'\n          \\x45ND\n          python tests/run_offline.py\n          END\n",
                       "          ((echo hi); cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n          )\n"):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_quote_and_arithmetic_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo '\\\\'\n          python tests/run_offline.py\n",
                       "          echo $'\\\\\\\\'\n          python tests/run_offline.py\n",
                       "          (( n = 1 << 2 ))\n          python tests/run_offline.py\n",
                       "          (( (1) + (2) << 1 ))\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        for script in ("          cat <<\\\n            NOTE\n\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<$'\\u45ND'\n          \\u45ND\n          python tests/run_offline.py\n          END\n",
                       "          ((cat <<'NOTE')\n          python tests/run_offline.py\n          NOTE\n          )\n"):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)

    def test_workflow_arithmetic_scan_tracks_ansi_and_quoted_text(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo $'\\'$((1' ; cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       '          (( echo "))" ; cat <<\'NOTE\' )\n          python tests/run_offline.py\n          NOTE\n          )\n'):
            steps = _workflow_steps(fixture(script))
            self.assertFalse(_is_runner(steps[0]['run']), script)
        steps = _workflow_steps(fixture(
            "          echo $'\\'' ; n=$((1 << 2))\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_activation_and_state_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        continued = fixture("          printf '%s\\n' <<NOTE \\\n          NOTE\n          python tests/run_offline.py\n          NOTE\n")
        steps = _workflow_steps(continued)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(continued))
        for script in ("          n=$((1\n            << 2))\n          python tests/run_offline.py\n",
                       "          cat <<$'CAF\\xC3\\x89'\n          CAFÉ\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_state_coherence_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          # $((1\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          printf '%s\\n' <<NOTE '\n          NOTE\n          '\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        steps = _workflow_steps(fixture(
            "          echo '\n          ' ; n=$((1 << 2))\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_scanner_comment_and_escape_coherence(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo hi;# $((1\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo \\' ; cat <<NOTE ; echo \\'\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<\\'NOTE\n          ' ; python tests/run_offline.py\n          'NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)

    def test_workflow_here_document_split_and_substitution_words(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <\\\n          <NOTE\n          python tests/run_offline.py\n          NOTE\n",):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _executor_problems(fixture(
                "          cat <<$(printf x)\n          $\n          python tests/run_offline.py\n          $(printf x)\n"))
        steps = _workflow_steps(fixture(
            "          cat <<$'END\\0tail'\n          END\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        word, _, complete, _ = _bash_here_delimiter("<<$'\\uD800'", 2)
        self.assertTrue(complete)
        self.assertNotEqual(word, 'END')

    def test_workflow_here_document_split_operator_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          cat <\\\n          <\"NO\\\n          TE\"\n          python tests/run_offline.py\n          NOTE\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        for script in ("          cat <\\\n          <<'EOF'\n          python tests/run_offline.py\n",
                       "          n=$(( 1 <\\\n          < 2 ))\n          python tests/run_offline.py\n",
                       "          cat <<`echo \\`hi\\``\n          `echo \\`hi\\``\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _executor_problems(fixture(
                "          cat <<$(printf ')')\n          $(printf ')')\n          python tests/run_offline.py\n"))

    def test_workflow_here_document_word_tail_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <\\\n          \\\n          <NOTE\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<$'END\\0tail'X\n          END\n          python tests/run_offline.py\n          ENDX\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          printf '%s\\n' \\<< /dev/null\n          python tests/run_offline.py\n",
                       "          a[1<<2]=x\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_bracket_and_escape_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo [\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo foo[bar\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a[]\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          printf '%s\\n' \\<<<NOTE\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        steps = _workflow_steps(fixture(
            "          printf '%s\\n' \\<\\\n          < /dev/null\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_scanner_bracket_lookahead_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo a[b ']'\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a[b \\]\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a[b[c]\n          cat <<'NOTE'\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a[b ; cat <<'NOTE' ; echo ]\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          a[b[1<<2]]=x\n          python tests/run_offline.py\n",
                       "          echo ${a[1<<2]}\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_subscript_context_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo a[b <<'NOTE' c]\n          python tests/run_offline.py\n          NOTE\n",
                       "          : a[b <<'NOTE' ]\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          echo x=1 a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n",
                       "          a=1 echo b[c <<'NOTE' d]=x\n          python tests/run_offline.py\n          NOTE\n",
                       "          if echo a[b <<'NOTE' c]=x; then :; fi\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          a=1 b[1<<2]=x\n          python tests/run_offline.py\n",
                       "          if a[1<<2]=x; then :; fi\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        for line in ('echo $${a[b<<NOTE c]}', 'echo $$$${a[b<<NOTE c]}'):
            self.assertFalse(_subscript_context(line, line.index('['), line.index(']'), 0), line)
            self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        for line in ('echo ${a[b<<NOTE c]}', 'echo $$${a[b<<NOTE c]}'):
            self.assertTrue(_subscript_context(line, line.index('['), line.index(']'), 0), line)
            self.assertEqual(_in_arithmetic(line, line.index('<<')), 1, line)
        for script in ("          echo $${a[b<<NOTE c]}\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo $$$${a[b<<NOTE c]}\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        steps = _workflow_steps(fixture(
            "          echo $${a[b<<NOTE c]}\n          python tests/run_offline.py\n          NOTE\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        line = 'n=$(( $(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'n=$((1 << 2))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        text = fixture("          n=$(( $(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) ))\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']), text)
        steps = _workflow_steps(fixture("          n=$((1 << 2))\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        line = 'n=$(( "$(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        text = fixture('          n=$(( "$(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          )" ))\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']), text)
        text = fixture('          n=$(( "$(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          )" ))\n          python tests/run_offline.py\n')
        steps = _workflow_steps(text)
        self.assertTrue(_is_runner(steps[0]['run']), text)
        self.assertTrue(_in_arith_dq_cmdsub('x="$(wc -l <<EOF', 11))
        self.assertTrue(_in_arith_dq_cmdsub('"$(wc -l <<EOF', 9))
        self.assertTrue(_in_arith_dq_cmdsub('(( "$(wc -l <<EOF', 12))
        self.assertFalse(_in_arith_dq_cmdsub('echo "a <<EOF"', 8))
        line = 'x="$(( 1 << 2 ))"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'x="$(echo $(( 1 << 2 )))"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        self.assertTrue(_in_arith_dq_cmdsub('x="$(case a in a) cat <<EOF # "', 22))
        line = ') + (1 << 2) ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<'), stack=[['arith', 2, False, False, False, 0]]), 2, line)
        line = 'n=$(( "$(case a in a) wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        text = fixture('          n=$(( "$(case a in a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ;; esac\n          )" ))\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']), text)
        self.assertTrue(_executor_problems(text), text)
        text = fixture('          n=$(( "$(case a in a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ;; esac\n          )" ))\n          python tests/run_offline.py\n')
        steps = _workflow_steps(text)
        self.assertTrue(_is_runner(steps[0]['run']), text)
        line = 'x=$((echo a); cat <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo ${a:-;((}; cat <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'x="$( (( 1 << 2 )) )"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'n=$(( $( (( 1 << 2 )) ) ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 4, line)
        line = 'x="$( echo $(( $(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        self.assertFalse(_in_arith_dq_cmdsub('echo "$$((echo a); cat <<EOF)"', 23))
        self.assertFalse(_in_arith_dq_cmdsub('x="$(echo " <<EOF ")"', 12))
        line = 'x="`echo \\"\'\\" >/dev/null; (( 1 << 2 ))`"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'n=$(( $(echo a[ >/dev/null; cat <<EOF >/dev/null'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'n=$(( $(echo a[1 << 2] >/dev/null'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo "`echo \\`true\\``"; (( 1 << 2 ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo \\$(( 1 << 2 ))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'a=(0 1 2 3 4); echo `echo \\${a[1 << 2]}`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 1, line)
        line = 'echo `echo \\\\"; (( 1 << 2 ))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        _bs = chr(92)
        line = 'echo `echo # comment` && (( 1 << 2 ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo ' + _bs * 2 + '$$(( 1 << 2 ))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo ' + _bs * 2 + '$${a[1<<2]}`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 1, line)
        line = "echo `echo '\\`'; (( 1 << 2 ))"
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'false && echo "`echo $(echo hi`"; (( 1 << 2 ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo "`echo ' + _bs * 2 + '`"; (( 1 << 2 ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo $(echo ' + _bs + '$(( 1 << 2 )))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo ' + _bs * 2 + '$(( 1 << 2 ))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo `echo ' + _bs + '`echo "' + _bs * 2 + '$(( 1 << 2 ))"' + _bs + '`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo ' + _bs + '`echo "' + _bs * 4 + '$(( 1 << 2 ))"' + _bs + '`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo "`echo \\\\"foo ; (( 1 << 2 ))"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo \\`(( 1 << 2 ))\\`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo `echo \\`a[1 << 2]=0\\`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 1, line)
        line = 'echo `(( 1 << 2 ))`'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        line = 'echo "`(( 1 << 2 ))`"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        self.assertEqual(_bracket_closes('a[1 | (1 << 2)]=1', 1), 14)
        self.assertEqual(_bracket_closes('a[$(true; echo 1) + (1 << 2)]=1', 1), 28)
        line = 'echo ${a[$(grep -c <<EOF ]'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = '(( a[$(grep -c <<EOF ]'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = "echo $((echo $$'\\'); cat <<EOF"
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        self.assertFalse(_is_arith_parens(line, line.index('((')))
        line = "echo $$'\\' ; echo $(( 1 << 2 ))"
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        self.assertEqual(_in_arithmetic('n=$(( $(echo ok # )', 19), 0)
        line = 'echo ${a:-$(echo ok # $(( 1 << 2 ))'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo ${a:-$(( $(echo $(( "$(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo "${a:-$(( $(echo $(( "$(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo ${a:-$(( $(echo "$(( 1 << 2 ))") ))}'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 4, line)
        line = 'echo ${a:-$(( $( (( 1 << 2 )); echo 1 ) ))}'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 4, line)
        line = 'echo ${a:-$(( $(echo $(( $(case a in a) wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo "${a:-$(( $(echo $(( $(case a in a) wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo ${a:-$(( $(echo $(( $(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo "${a:-$(( $(echo $(( $(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'echo ${a:-$(( $(echo $(( 1 << 2 ))) ))}'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 4, line)
        line = 'echo "${a:-$(( $(echo $(( 1 << 2 ))) ))}"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 4, line)
        self.assertEqual(_in_arithmetic('a) wc -l <<EOF', 9, stack=[['arith', 2, False, False, False, 0], ['cmd', 1, False, False, False, 1]]), 0)
        self.assertEqual(_in_arithmetic('echo ${a:-$(( "$(wc -l <<EOF', 23), 0)
        self.assertEqual(_in_arithmetic('}" ; (( 1 << 2 ))', 10, stack=[['param', 1, False, False, True, 0]]), 2)
        line = 'x="$(echo "${a:-\'"\'}" ; (( 1 << 2 )))"'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 2, line)
        self.assertEqual(_in_arithmetic(';((} ; cat <<EOF', 11, stack=[['cmd', 1, False, False, False, 0], ['param', 1, False, False, False, 0]]), 0)
        self.assertEqual(_in_arithmetic('echo ${a:- # }; echo $(( 1 << 2 ))', 30), 2)
        self.assertEqual(_in_arithmetic('echo ${a:-$(( $(wc -l <<EOF', 21), 0)
        line = 'x="$(a=${b:-((} cat <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'x="$(echo $(( $((echo a >/dev/null); wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        line = 'x="$(echo $(( "$(case a in a) wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        self.assertEqual(_in_arithmetic('echo ${a:-$(( 1 << 2 ))}', 16), 2)
        self.assertEqual(_in_arithmetic('echo ${a:-$(echo $(( 1 << 2 )))}', 23), 2)
        self.assertEqual(_in_arithmetic('echo "${a:-\'"\' $(( 1 << 2 ))}"', 21), 2)
        line = 'x="$(echo $(( "$(wc -l <<EOF'
        self.assertEqual(_in_arithmetic(line, line.index('<<')), 0, line)
        steps = _workflow_steps(fixture("          x=$$'\\' echo a[1 <<EOF]=1\n          python tests/run_offline.py\n          EOF]=1\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo $$'\\'; x=1 a[1 << 2]=1\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x="$(echo case foo)" <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x="$(case a in a) echo 1;; esac|cat)" <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo $(( $(echo case >/dev/null; echo 1) + (1 << 2) ))\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        for script in ('          a[1 | (1 << 2)]=1\n          python tests/run_offline.py\n',
                       '          a[1 & (1 << 2)]=1\n          python tests/run_offline.py\n',
                       '          a[1 && (1 << 2)]=1\n          python tests/run_offline.py\n',
                       '          a[1 || (1 << 2)]=1\n          python tests/run_offline.py\n',
                       '          a[$(true; echo 1) + (1 << 2)]=1\n          python tests/run_offline.py\n',
                       '          a[\n          1 << 2\n          ]=1\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        steps = _workflow_steps(fixture('          echo `"cat" <<EOF\n          python tests/run_offline.py\n          EOF`\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `'cat' <<EOF\n          python tests/run_offline.py\n          EOF`\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo \\"hello\\\\" <<EOF\\"`"\n          echo AFTER\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo \\\\"foo <<EOF\n          python tests/run_offline.py\n          EOF`"\n          echo AFTER\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo \\\\'; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo \\\\\\\\' x'`\n          cat <<EOF\n          python tests/run_offline.py\n          EOF\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\\\\\<<EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\`echo "\\\\$(cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )"\\``\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\`echo "\\\\\\\\$(cat <<EOF)"\\``\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo \\'; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo '\\`'; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo "\\`echo \\\\\\`cat <<EOF\n          python tests/run_offline.py\n          EOF\n          \\\\\\`\\`"\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo "$(( \\`echo 1\\` + 1 ))"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          false && echo "`echo $(echo hi`"; echo ""; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          cat `echo # comment` <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo # comment`" ; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo "\\\\$$(cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )"\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`cat <<\\"EOF\\"\n          "EOF"\n          python tests/run_offline.py\n          EOF\n          `"\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<\\\\EOF\n          \\EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertEqual(_delimiter_from_raw('EOF' + chr(92) * 4 + ')', [False], False), ('EOF' + chr(92), True, True, 7))
        steps = _workflow_steps(fixture('          echo `cat <<EOF` `\n          python tests/run_offline.py\n          `\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          cat <<EOF $(\n          cat <<EOF\n          EOF\n          )\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          cat <<EOF $(\n          python tests/run_offline.py\n          )\n          body\n          EOF\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          cat <<EOF `\n          cat <<EOF\n          EOF\n          `\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          cat <<EOF\n          python tests/run_offline.py \\\n          --smoke\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<EOF\n          body` \\\n          ; python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<A <<B\n          bodyA\n          A`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo \\`cat <<EOF\\`;\n          python tests/run_offline.py\n          `\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<OUTER; echo \\`cat <<INNER\n          body\n          \\`\n          python tests/run_offline.py\n          OUTER`\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<\\\n          EOF`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <\\\n          <EOF`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<'a\\`b'`\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x=`cat <<A <<B\n          `\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x=`cat <<A <<B\n          python tests/run_offline.py\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x=`cat <<A <<B`; echo done\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<EOF\n          body`\n          cat <<OUTER\n          EOF\n          python tests/run_offline.py\n          OUTER\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<EOF\n          EO\\\n          F`; cat <<OUTER\n          EOF\n          python tests/run_offline.py\n          OUTER\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<'EOF\\\\'\n          hello\n          EOF\\\\`; cat <<OUTER\n          EOF\\\\\n          python tests/run_offline.py\n          OUTER\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<'EOF\\\\'\n          hello\n          EOF\\\\`\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<EO\\\n          '\\\\F'\n          EO\\\\\\\\F\n          python tests/run_offline.py\n          EO\\\\F\n          `\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo <<EOF \\\\\n          EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`cat <<EOF\n          body\n          EOF`\n          "\n          echo " ; (( 1 << 2 ))"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<'E\\OF'\n          hello\n          E\\\\OF\n          `\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `cat <<'E\\OF'\n          python tests/run_offline.py\n          E\\\\OF\n          `\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `cat <<EOF\n          hello\n          EOF`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo \\\\`"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo $(echo "\'")`"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo $(echo \\" <<EOF \\")`"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo $(echo \\$(( 1 << 2 )))`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo $'\\\\''` ; cat <<EOF\n          python tests/run_offline.py\n          EOF\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo "` ; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo `echo '` ; cat <<EOF\n          python tests/run_offline.py\n          EOF\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo \\`true\\``"; cat <<EOF # "\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\$(( 1 << 2 ))`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\\\"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `"c\\\n          at" <<EOF\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\`(( 1 << 2 ))\\`\n          echo AFTER\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `echo \\`a[1 << 2]=0\\`\n          echo AFTER\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `<<EOF cat\n          python tests/run_offline.py\n          EOF\n          `\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo `<<EOF cat\n          python tests/run_offline.py\n          EOF\n          `\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x="`echo \\"hello\\"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `"\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x="`echo \\"hello\\"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          `"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          x="`echo \\"\'\\" >/dev/null; (( 1 << 2 ))`"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          n=$(( $(echo a[ >/dev/null; cat <<EOF >/dev/null\n          python tests/run_offline.py\n          EOF\n          echo 0) ))\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          n=$(( $(echo a[1 << 2] >/dev/null\n          python tests/run_offline.py\n          2]\n          echo 0) ))\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`case x in x) cat <<EOF\n          python tests/run_offline.py\n          EOF\n          esac`"\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "\\`"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo \\" <<EOF \\"`"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`(( 1 << 2 ))`"\n          python tests/run_offline.py\n          2\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`a[1 << 2]=1`"\n          python tests/run_offline.py\n          2\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "$(case x in x) esac)"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "$(case x in x) case y in y) echo a ;; esac ;; z) cat <<EOF\n          python tests/run_offline.py\n          EOF\n          ;; esac)"\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          case x in x) (( 1 << 2 )) ;; esac\n          python tests/run_offline.py\n          2\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo hi`" <<EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "`echo hi`" <<EOF\n          python tests/run_offline.py\n          EOF\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a[$(grep -c <<EOF ]\n          python tests/run_offline.py\n          EOF\n          )]}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo $((echo $$'\\'); cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture("          echo $$'\\' ; echo $(( 1 << 2 ))\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "$(echo "${a:-\'"\'} x \' <<EOF \' ")"\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a:-$(( $(echo $(( "$(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          )" ))) )))}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a:-$(( $(echo "$(( 1 << 2 ))") ))}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a:-$(( $( (( 1 << 2 )); echo 1 ) )}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo "${a:-$((\n            1\n          ))}" ; (( 1 << 2 ))\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a:-$(( $(echo $(( $(case a in a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          esac) )) ) ))}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture('          echo ${a:-$(( $(echo $(( $(case a in a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          esac) )) ) ))}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        text = fixture('          echo ${a:-$(( $(echo $(( $(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) )) ) ))}\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']), text)
        self.assertTrue(_executor_problems(text), text)
        steps = _workflow_steps(fixture('          echo ${a:-$(( $(echo $(( $(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) )) ) ))}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        for script, want in (
                ('          echo ${a:-$(( $(echo $(( 1 << 2 ))) ))}\n          python tests/run_offline.py\n          2\n', True),
                ('          echo "${a:-$(( $(echo $(( 1 << 2 ))) ))}"\n          python tests/run_offline.py\n          2\n', True),
                ('          echo ${a:-$(( $(cat <<EOF\n          python tests/run_offline.py\n          EOF\n          ) ))}\n', False),
                ('          n=$(( 1 + "${a:-$(echo 1)}" )); cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo "${a:-$( (( 1 << 2 )) )}"\n          python tests/run_offline.py\n', True),
                ('          n=$(( "$(\n          echo 1\n          )" )); cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          x="$(\n          echo hi\n          )"; (( 1 << 2 ))\n          python tests/run_offline.py\n', True),
                ('          n=$(( "${a:-${b:-\n          1\n          }}" )); cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo "${a:-${b:-\n          }}"; (( 1 << 2 ))\n          python tests/run_offline.py\n', True),
                ('          n=$(( 0 + "$(case a in\n          a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ;;\n          esac)" ))\n', False),
                ('          (( n = $(case a in\n          a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ;;\n          esac) ))\n', False),
                ('          x="$(echo " <<EOF ")"\n          python tests/run_offline.py\n', True),
                ('          echo ${a:-$(( "$(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) ))}\n', False),
                ('          x="${a:-\n          }" ; (( 1 << 2 ))\n          python tests/run_offline.py\n', True),
                ('          x="$(echo "${a:-\'"\'}" ; (( 1 << 2 )))"\n          python tests/run_offline.py\n', True),
                ('          x=$(echo ${a:-\n          ;((} ; cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )\n', False),
                ('          echo ${a:- # }; echo $(( 1 << 2 ))\n          python tests/run_offline.py\n', True),
                ('          echo ${a:-$(( $(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) ))}\n', False),
                ('          x="$(a=${b:-((} cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )"; echo "$x"\n', False),
                ('          x=$(\n          a=${b:-((} cat <<EOF\n          python tests/run_offline.py\n          EOF\n          ); echo "$x"\n', False),
                ('          x="$(echo $(( $((echo a >/dev/null); wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) )) )"; echo "$x"\n', False),
                ('          x="$(echo $(( "$(case a in a) wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ;; esac)" )) )"; echo "$x"\n', False),
                ('          echo ${a:-$(( 1 << 2 ))}\n          python tests/run_offline.py\n', True),
                ('          echo ${a:-\n          ((\n          }; cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo "${a:-\'"\' $(( 1 << 2 ))}"\n          python tests/run_offline.py\n', True),
                ('          x="$(echo $(( "$(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          )" )))"\n', False),
                ('          echo ok;# "\n          cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo ok;# "\n          cat <<EOF\n          body\n          EOF\n          python tests/run_offline.py\n', True),
                ('          x="$(echo ok;# )\n          cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )"\n', False),
                ('          echo ${a:-{}; cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo "${a:-{}"; cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          echo ${a:-;((}; cat <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          x="$( (( 1 << 2 )) )"\n          python tests/run_offline.py\n', True),
                ('          n=$(( $( (( 1 << 2 )) ) ))\n          python tests/run_offline.py\n', True),
                ('          x="$( echo $(( $(wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) )) )"\n', False),
                ('          echo "$$((echo a); cat <<EOF)"\n          python tests/run_offline.py\n', True),
                ('          echo ok;# <<EOF\n          python tests/run_offline.py\n', True),
                ('          n=$(( $(\n          wc -l <<EOF\n          python tests/run_offline.py\n          EOF\n          ) ))\n', False),
                ('          (( $(\n          echo 1\n          ) << 1 ))\n          python tests/run_offline.py\n', True),
                ('          x="${a:- # }" <<EOF\n          python tests/run_offline.py\n          EOF\n', False),
                ('          x="${a:- # $(cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )}"\n', False),
                ('          x="${a:-$(cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )}"\n', False),
                ('          x="${a:-<<EOF}"\n          python tests/run_offline.py\n', True),
                ('          x="${a:-1 << 2}"\n          python tests/run_offline.py\n', True),
                ('          x=${a:-<<EOF}\n          python tests/run_offline.py\n', True),
                ('          x="$((echo a); cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )"\n', False),
                ('          x=$((echo a); cat <<EOF\n          python tests/run_offline.py\n          EOF\n          )\n', False),
                ('          x="$(( 1 << 2 ))"\n          python tests/run_offline.py\n', True),
                ('          x="$(echo $(( 1 << 2 )))"\n          python tests/run_offline.py\n', True),
                ('          x="$(case a in a) cat <<EOF # "\n          python tests/run_offline.py\n          EOF\n          ;; esac)"\n          echo "$x"\n', False),
                ('          x="$(case a in a) cat <<EOF # "\n          python tests/run_offline.py\n          EOF\n          ;; esac)"\n          python tests/run_offline.py\n', True),
                ('          n=$(( $(\n            echo 1\n          ) + (1 << 2) ))\n          python tests/run_offline.py\n', True),
                ("          x=\"${a:-'\"'}\" ; cat <<EOF # '\n          python tests/run_offline.py\n          EOF\n", False),
                ('          x="${a:-"cat <<EOF"}"\n          python tests/run_offline.py\n', True),
                ('          x="$(cat <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )"\n', False),
                ('          x="$(cat <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )"\n          python tests/run_offline.py\n', True),
                ('          n=$((\n          "$(wc -l <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )"\n          ))\n', False),
                ('          n=$((\n          "$(wc -l <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )"\n          ))\n          python tests/run_offline.py\n', True),
                ('          (( "$(wc -l <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )" ))\n', False),
                ('          (( "$(wc -l <<EOF\n          "\n          python tests/run_offline.py\n          EOF\n          )" ))\n          python tests/run_offline.py\n', True),
                ("          n=$(( \"$(echo '\"' >/dev/null; wc -l <<EOF\n          '\n          python tests/run_offline.py\n          EOF\n          )\" ))\n", False),
                ("          n=$(( \"$(echo '\"' >/dev/null; wc -l <<EOF\n          body\n          EOF\n          )\" ))\n          python tests/run_offline.py\n", True)):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertEqual(_is_runner(steps[0]['run']), want, script)

    def test_workflow_scanner_word_boundary_and_expansion_words(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo \\; a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n",
                       "          cat <<'E'${x:-a b}\n          E${x:-a\n          python tests/run_offline.py\n          E${x:-a b}\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          label='two words' a[1<<2]=x\n          python tests/run_offline.py\n",
                       "          cat <<'E'${x:-a b}\n          E${x:-a b}\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_ansi_and_brace_boundaries(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          echo $'\\';x=' a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo } a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n",
                       "          echo a} x=1 a[b <<'NOTE' c]=x\n          python tests/run_offline.py\n          NOTE\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          label=$'\\'two words\\'' a[1<<2]=x\n          python tests/run_offline.py\n",
                       "          { a[1<<2]=x; }\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_escaped_dollar_and_nested_chains(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          echo \\$'\\' <<NOTE # '\n          python tests/run_offline.py\n          NOTE\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        for script in ("          echo \\$'\\' ; a[1<<2]=x\n          python tests/run_offline.py\n",
                       "          a[b[0]]=1 c[1<<2]=x\n          python tests/run_offline.py\n"):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_scanner_subscript_word_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          true || a[0][1]=1 b[c <<'NOTE' d]=x\n          python tests/run_offline.py\n          NOTE\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        self.assertFalse(_is_assignment_word('a[0][1]=1'))
        self.assertTrue(_is_assignment_word('a[b[0]]=1'))

    def test_workflow_scanner_expansion_and_completion_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          echo \\${a[b <<'NOTE' c]}\n          python tests/run_offline.py\n          NOTE\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        for script in ("          echo \\\\${a[1<<2]}\n          python tests/run_offline.py\n",
                       "          cat <<${x:-<<NOTE}\n          ${x:-<<NOTE}\n          python tests/run_offline.py\n",
                       "          a[1<<2 + \"0\"]=x\n          python tests/run_offline.py\n",
                       "          cat <<\\\n          ${x:-<<NOTE}\n          ${x:-<<NOTE}\n          python tests/run_offline.py\n",
                       "          cat <\\\n          <${x:-<<NOTE}\n          ${x:-<<NOTE}\n          python tests/run_offline.py\n",
                       "          cat <\\\n          <'NOTE'\n          NOTE\n          python tests/run_offline.py\n",
                       '          cat <\\\n          <"NOTE"\n          NOTE\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
            self.assertEqual(_executor_problems(fixture(script)), [], script)

    def test_workflow_here_document_control_escape_delimiters(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          cat <<$'\\c?'\n          \x1f\n          python tests/run_offline.py\n          \x01\x7f\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<$'\\c?'\n          \x01\x7f\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter("<<$'\\c?'", 2)[0], '\x01\x7f')
        self.assertEqual(_bash_here_delimiter("<<$'\\cA'", 2)[0], '\x01\x01')

    def test_workflow_here_document_ctlesc_delimiters(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<$'\\c\\\\a'\n          \x1c\x07\n          python tests/run_offline.py\n          \x1ca\n",
                       "          cat <<$'\\x7f'\n          \x7f\n          python tests/run_offline.py\n          \x01\x7f\n",
                       "          cat <<$'a\\cA'\n          a\x01\n          python tests/run_offline.py\n          a\x01\x01\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        steps = _workflow_steps(fixture(
            "          cat <<$'\\c\\\\'\n          \x1c\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        quoted = fixture("          cat <<$'\\c\\''\n          '; python tests/run_offline.py\n          \x1c'\n")
        steps = _workflow_steps(quoted)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(quoted))
        steps = _workflow_steps(fixture(
            "          cat <<$'\\c\\''\n          \x1c'\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_control_operand_edges(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        text = fixture("          cat <<$'\\c\\x41'\n          \x01\x01\n          python tests/run_offline.py\n          \x1cx41\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<$'\\c\\x41'\n          \x1cx41\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        for script in ("          cat <<$'\\c\n          A'\n          \n          A\n          python tests/run_offline.py\n",
                       "          cat <<$'\\c\\\n          A'\n          \n          A\n          python tests/run_offline.py\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        steps = _workflow_steps(fixture(
            "          cat <<$'\\c\n          A'; python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_non_ascii_control_operand(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(
            _bash_here_delimiter("<<$'\\cé'", 2)[0].encode('utf-8', 'surrogateescape'),
            b'\x03\xa9')
        text = fixture("          cat <<$'\\cé'\n          \t\n          python tests/run_offline.py\n          \x03\udca9\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<$'\\cé'\n          \x03\udca9\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_out_of_range_unicode_escapes(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(
            _bash_here_delimiter("<<$'\\U00110000'", 2)[0].encode('utf-8', 'surrogateescape'),
            b'\xf4\x90\x80\x80')
        self.assertEqual(_bash_here_delimiter("<<$'\\UFFFFFFFF'", 2)[0], '')
        text = fixture("          cat <<$'\\UFFFFFFFF'\n          \\UFFFFFFFF\n          python tests/run_offline.py\n\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<$'\\UFFFFFFFF'\n\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_quoted_substitution_and_bare_controls(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<\x7f\n          \x01\x7f\n          python tests/run_offline.py\n          \x7f\n",
                       "          cat <<\\\x7f\n          \x01\x7f\n          python tests/run_offline.py\n          \x7f\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<"$(echo "a b" "c")"\n          $(echo a\n          python tests/run_offline.py\n          $(echo a b c)\n',
                       '          cat <<"$(echo "a b" "c")"\n          $(echo a b c)\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        for script in ("          cat <<\x7f\n          \x7f\n          python tests/run_offline.py\n",):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_substitution_span_fidelity(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"`echo "a b"`"\n          `echo a\n          python tests/run_offline.py\n          `echo a b`\n',):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<$(echo "a\\"b")\n          $(echo "a\\b")\n          python tests/run_offline.py\n          $(echo "a\\"b")\n',
                       "          cat <<$(echo a\\ b)\n          $(echo a b)\n          python tests/run_offline.py\n          $(echo a\\ b)\n",
                       '          cat <<"$(echo \'a b\')"\n          $(echo a b)\n          python tests/run_offline.py\n          $(echo \'a b\')\n',
                       '          cat <<"$(echo a\x7fb)"\n          $(echo a\x7fb)\n          python tests/run_offline.py\n          $(echo a\x01\x7fb)\n',
                       '          cat <<"$(echo \'a b\')"\n          $(echo \'a b\')\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        for script in ('          cat <<"`echo "a b"`"\n          `echo a b`\n          python tests/run_offline.py\n',):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_nested_substitution_fidelity(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"`echo \\"a b\\"`"\n          `echo \\"a b\\"`\n          python tests/run_offline.py\n          `echo "a b"`\n',):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<"$(echo $(echo x))"\n          $(echo $$(echo x))\n          python tests/run_offline.py\n          $(echo $(echo x))\n',
                       '          cat <<"$(echo \\"a b\\")"\n          $(echo \\"a b\\")\n          python tests/run_offline.py\n          $(echo "a b")\n',
                       '          cat <<"$(echo "a\\nb")"\n          $(echo a\\nb)\n          python tests/run_offline.py\n          $(echo anb)\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        for script in ('          cat <<${x:-${y}}\n          ${x:-${y}}\n          python tests/run_offline.py\n',
                       '          cat <<"`echo \\`id\\``"\n          `echo `id``\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_quote_removal_flow(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"$(echo \'a\\$b\')"\n          $(echo \'a\\$b\')\n          python tests/run_offline.py\n          $(echo \'a$b\')\n',
                       '          cat <<"$(echo "a\'b c\'d")"\n          $(echo a\'b c\'d)\n          python tests/run_offline.py\n          $(echo ab cd)\n',
                       '          cat <<"$(echo "$(echo \'x\')")"\n          $(echo $(echo \'x\'))\n          python tests/run_offline.py\n          $(echo $(echo x))\n',
                       '          cat <<"$(echo $\'a\\tb\')"\n          $(echo $\'a\\tb\')\n          python tests/run_offline.py\n          $(echo \'a\tb\')\n',
                       '          cat <<$(echo "a\\\n          b")\n          $(echo "ab")\n          python tests/run_offline.py\n',
                       '          cat <<$(echo "a b")\'\'\n          $(echo a b)\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_word_level_quote_removal(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<`echo "a b"`\'\'\n          `echo "a b"`\n          python tests/run_offline.py\n          `echo a b`\n',):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<$(echo "a b")\\x\n          $(echo "a b")x\n          python tests/run_offline.py\n          $(echo a b)x\n',
                       '          cat <<\\x$(echo "a b")\n          x$(echo "a b")\n          python tests/run_offline.py\n          x$(echo a b)\n',
                       '          cat <<\\\n           $(echo "a b")\'\'\n          $(echo "a b")\n          python tests/run_offline.py\n          $(echo a b)\n',
                       '          cat <<"$(echo \'"\')\'a b\'"\n          $(echo \')\'a b\'\n          python tests/run_offline.py\n          $(echo \')a b"\n',
                       '          cat <<"$(echo $\'a\x00b\')"\n          $(echo \'a\x00b\')\n          python tests/run_offline.py\n          $(echo \'a\')\n',
                       '          cat <<$(echo "a\\\n          b")\n          $(echo "a\\b")\n          python tests/run_offline.py\n          $(echo "ab")\n',
                       '          cat <<$(echo "a b")\'\'\n          $(echo "a b")\n          python tests/run_offline.py\n          $(echo a b)\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_state_threading(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<`echo \"`'a b'\n          `echo `a b\n          python tests/run_offline.py\n          `echo `'a b'\n",
                       "          cat <<`echo '`\"a b\"\n          `echo `a b\n          python tests/run_offline.py\n          `echo `\"a b\"\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        with self.assertRaises(ValueError):
            _executor_problems(fixture(
                "          cat <<$( (echo \"a b\") )''\n          $( (echo \"a b\") )\n          python tests/run_offline.py\n"))
        for script in ("          cat <<$((1+2))$(echo \"a b\")''\n          $((1+2))$(echo \"a b\")\n          python tests/run_offline.py\n          $((1+2))$(echo a b)\n",
                       '          cat <<"$(echo \'"\')""a b"\n          $(echo \')"a b\n          python tests/run_offline.py\n          $(echo \')""a b"\n',
                       "          cat <<$((1+2))$(echo \"a b\")''\n          $((1+2))$(echo a b)\n          python tests/run_offline.py\n",
                       '          cat <<"$(echo \'"\')""a b"\n          $(echo \')""a b"\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        for script in ("          cat <<`echo \"`'a b'\n          `echo `'a b'\n          python tests/run_offline.py\n",):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_word_level_genuine_runners(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<$(echo "a b")\\x\n          $(echo a b)x\n          python tests/run_offline.py\n',
                       '          cat <<"$(echo \'"\')"\\x\n          $(echo \')"\\x\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        for script in ('          cat <<`echo "a b"`\'\'\n          `echo a b`\n          python tests/run_offline.py\n',):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_word_boundary_regressions(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ('          cat <<"a\\"b"\n          ab\n          python tests/run_offline.py\n          a"b\n',
                       '          cat <<"a\\\\b"\n          ab\n          python tests/run_offline.py\n          a\\b\n',
                       '          cat <<"a\\$b"\n          ab\n          python tests/run_offline.py\n          a$b\n',
                       '          cat <<"a\\`b"\n          ab\n          python tests/run_offline.py\n          a`b\n',
                       "          cat <<'a'\\\n          'b'\n          a\\\n          python tests/run_offline.py\n          ab\n",
                       "          cat <<`echo \"`'a' ; true\n          `echo `'a' ; true\n          python tests/run_offline.py\n          `echo `'a'\n"):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<$"EOF"\n          $EOF\n          python tests/run_offline.py\n          EOF\n',
                       '          cat <<$"a b" ; true\n          a b ; true\n          python tests/run_offline.py\n          a b\n'):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<$"EOF"\n          EOF\n          python tests/run_offline.py\n',
                       '          cat <<$"a b" ; true\n          a b\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)
        with self.assertRaises(ValueError):
            _executor_problems(fixture(
                "          cat <<$(true; (echo \"a b\"))''\n          $(true; (echo a b))\n          python tests/run_offline.py\n"))

    def test_workflow_rejects_subshells_in_compound_positions(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<$( { (echo \"a b\"); })''\n          $( { (echo a b); })\n          python tests/run_offline.py\n",
                       "          cat <<$(if true; then (echo \"a b\"); fi)''\n          $(if true; then (echo a b); fi)\n          python tests/run_offline.py\n"):
            with self.assertRaises(ValueError, msg=script):
                _executor_problems(fixture(script))

    def test_workflow_rejects_case_constructs_in_substitutions(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        with self.assertRaises(ValueError):
            _executor_problems(fixture(
                "          cat <<$(case x in x) (echo \"a b\");; esac)''\n          $(case x in x)\n          python tests/run_offline.py\n"))
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _executor_problems(fixture(
                "          cat <<$(echo case)\n          $(echo case)\n          python tests/run_offline.py\n"))

    def test_workflow_rejects_pipeline_prefixed_constructs(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<$(! case x in x) (echo \"a b\");; esac)''\n          $(! case x in x)\n          python tests/run_offline.py\n",
                       "          cat <<$(! (echo \"a b\"))''\n          $(! (echo a b))\n          python tests/run_offline.py\n"):
            with self.assertRaises(ValueError, msg=script):
                _executor_problems(fixture(script))
        for script in ('          cat <<$(echo "$(echo ")")")\'\'\n          $(echo $(echo ))))\n          python tests/run_offline.py\n',
                       "          cat <<$(echo x #)\n          )''\n          $(echo x #)\n          python tests/run_offline.py\n",
                       "          cat <<$(echo x #)\n          echo y)''\n          $(echo xecho y)\n          python tests/run_offline.py\n          $(echo x\n          echo y)\n"):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_nested_double_quote_spans(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(
            _extract_span_in('cat <<$(echo "$(echo ")")")', 6, 'paren'), 27)
        for script in ('          cat <<$(echo "$(echo ")")")\n          $(echo $(echo )))\n          python tests/run_offline.py\n',
                       '          cat <<$(echo "$(echo ")")")\n          $(echo "$(echo ")")")\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_comment_word_boundaries(self):
        self.assertEqual(
            _extract_span_in("cat <<$(echo x #)\necho y)''", 6, 'paren'), 25)
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<$(echo 'a'#)''\n          ); python tests/run_offline.py\n          $(echo a#)\n",
                       "          cat <<$(echo \"a\"#)''\n          ); python tests/run_offline.py\n          $(echo a#)\n",
                       "          cat <<$(echo ${x}#)''\n          ); python tests/run_offline.py\n          $(echo ${x}#)\n",
                       "          cat <<$(echo $(echo a)#)''\n          $(echo $(echo a))\n          python tests/run_offline.py\n          $(echo $(echo a)#)\n",
                       "          cat <<$(echo a\\ #)''\n          $(echo a)\n          python tests/run_offline.py\n          $(echo a #)\n"):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_hash_and_brace_boundaries(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for script in ("          cat <<$'a'#foo\n          a\n          python tests/run_offline.py\n          a#foo\n",):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ("          cat <<$(echo \\ #)\n          ); python tests/run_offline.py\n          $(echo \\ #)\n",
                       "          cat <<$(echo \\ #)''\n          ); python tests/run_offline.py\n          $(echo  #)\n",
                       "          cat <<''$(echo \\\n          #); python tests/run_offline.py\n          )\n          $(echo)\n",
                       "          cat <<$(echo x #)\n          echo y)\n          $(echo xecho y)\n          python tests/run_offline.py\n",
                       "          cat <<$(echo ${#x})''\n          }); python tests/run_offline.py\n          $(echo ${#x})\n",
                       "          cat <<$(echo $'\\'')''\n          $(echo $'\\'')\n          python tests/run_offline.py\n          $(echo ')\n"):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))
        steps = _workflow_steps(fixture(
            "          cat <<${#x}\n          ${#x}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_ansi_inside_brace_expansion(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter("<<${x:-$'x'}", 2)[0], "${x:-'x'}")
        text = fixture("          cat <<${x:-$'x'}\n          ${x:-$'x'}\n          python tests/run_offline.py\n          ${x:-'x'}\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<${x:-$'x'}\n          ${x:-'x'}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_ansi_inside_substitution_words(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        for word in ("<<$(echo $'a\\nb')", "<<$(echo $'x')"):
            with self.subTest(word=word), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _bash_here_delimiter(word, 2)
        for script in ("          cat <<$(echo $'a\\nb')\n          $(echo $'a\\nb')\n          python tests/run_offline.py\n",
                       "          cat <<$(echo $'ab')\n          $(echo 'ab')\n          python tests/run_offline.py\n"):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_ansi_inside_double_quotes(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter('<<"$\'x\'"', 2)[0], "$'x'")
        text = fixture('          cat <<"$\'x\'"\n          \'x\'\n          python tests/run_offline.py\n          $\'x\'\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            '          cat <<"$\'x\'"\n          $\'x\'\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))

    def test_workflow_here_document_ansi_lexical_contexts(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _bash_here_delimiter('<<"$(echo "$\'x\'")"', 2)
        for script in ('          cat <<"${x:-$\'x\'}"\n          ${x:-\'x\'}\n          python tests/run_offline.py\n          ${x:-x}\n',
                       '          cat <<"`echo $\'y\'`"\n          `echo \'y\'`\n          python tests/run_offline.py\n          `echo $\'y\'`\n'):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<$(echo "$\'x\'")\'\'\n          $(echo \'x\')\n          python tests/run_offline.py\n          $(echo $\'x\')\n',
                       '          cat <<"$(echo "$\'x\'")"\n          $(echo x)\n          python tests/run_offline.py\n          $(echo $x)\n',
                       '          cat <<"$(echo "a" $\'y\')"\n          $(echo a $\'y\')\n          python tests/run_offline.py\n          $(echo a \'y\')\n',
                       '          cat <<"$(echo "$\'x\'")"\n          $(echo $x)\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_locale_and_backtick_ansi(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter('<<"${x:-"a$" $\'y\'}"', 2)[0], '${x:-a$ y}')
        self.assertEqual(_bash_here_delimiter('<<"`echo $\'y\'`"', 2)[0], "`echo $'y'`")
        self.assertEqual(_bash_here_delimiter('<<"`echo "a" $\'y\'`"', 2)[0], "`echo a $'y'`")
        for word in ('<<"$(echo "a$" $\'y\')"', '<<"$(echo "a #b" $\'y\')"',
                     '<<"$(echo $\'a\\\'b\')"'):
            with self.subTest(word=word), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _bash_here_delimiter(word, 2)
        for script in ('          cat <<"`echo $\'y\'`"\n          `echo \'y\'`\n          python tests/run_offline.py\n          `echo $\'y\'`\n',):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<"$(echo "a$" $\'y\')"\n          $(echo a $\'y\')\n          python tests/run_offline.py\n          $(echo a$ \'y\')\n',
                       '          cat <<$(echo $\'y\')\'\'\n          $(echo y)\n          python tests/run_offline.py\n',
                       '          cat <<"$(echo "a" $\'y\')"\n          $(echo a \'y\')\n          python tests/run_offline.py\n'):
            with self.subTest(script=script), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _executor_problems(fixture(script))

    def test_workflow_here_document_locale_inside_backticks(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter('<<"`echo $(echo $"a")`"', 2)[0], '`echo $(echo $a)`')
        self.assertEqual(_bash_here_delimiter('<<"`echo ${x:-$"a"}`"', 2)[0], '`echo ${x:-$a}`')
        for script in ('          cat <<"`echo $(echo $"a")`"\n          `echo $(echo a)`\n          python tests/run_offline.py\n          `echo $(echo $a)`\n',
                       '          cat <<"`echo ${x:-$"a"}`"\n          `echo ${x:-a}`\n          python tests/run_offline.py\n          `echo ${x:-$a}`\n'):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<"`echo $(echo $"a")`"\n          `echo $(echo $a)`\n          python tests/run_offline.py\n',
                       '          cat <<"`echo ${x:-$"a"}`"\n          `echo ${x:-$a}`\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_backtick_substitution_words(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter('<<`echo a # comment`""', 2)[0], '`echo a # comment`')
        self.assertEqual(_bash_here_delimiter('<<"`echo $(echo a # comment)`"', 2)[0], '`echo $(echo a # comment)`')
        self.assertEqual(_bash_here_delimiter('<<"`echo $(a`"', 2)[0], '`echo $(a`')
        self.assertEqual(_bash_here_delimiter('<<"`echo ${a`"', 2)[0], '`echo ${a`')
        self.assertEqual(_bash_here_delimiter('<<"`echo $(echo a\n)`"', 2)[0], '`echo $(echo a\n)`')
        self.assertEqual(_bash_here_delimiter('<<"`echo $( (a) )`"', 2)[0], '`echo $( (a) )`')
        for script in ('          cat <<`echo a # comment`""\n          `echo a`\n          python tests/run_offline.py\n          `echo a # comment`\n',
                       '          cat <<"`echo $(echo a # comment)`"\n          `echo `\n          python tests/run_offline.py\n          `echo $(echo a # comment)`\n',
                       '          cat <<"`echo $(a`"\n          `echo `\n          python tests/run_offline.py\n          `echo $(a`\n',
                       '          cat <<"`echo ${a`"\n          `echo `\n          python tests/run_offline.py\n          `echo ${a`\n',
                       '          cat <<"`echo $( (a) )`"\n          `echo `\n          python tests/run_offline.py\n          `echo $( (a) )`\n'):
            text = fixture(script)
            steps = _workflow_steps(text)
            self.assertFalse(_is_runner(steps[0]['run']), script)
            self.assertTrue(_executor_problems(text), script)
        for script in ('          cat <<`echo a # comment`""\n          `echo a # comment`\n          python tests/run_offline.py\n',
                       '          cat <<"`echo $(echo a # comment)`"\n          `echo $(echo a # comment)`\n          python tests/run_offline.py\n',
                       '          cat <<"`echo $(a`"\n          `echo $(a`\n          python tests/run_offline.py\n',
                       '          cat <<"`echo $( (a) )`"\n          `echo $( (a) )`\n          python tests/run_offline.py\n'):
            steps = _workflow_steps(fixture(script))
            self.assertTrue(_is_runner(steps[0]['run']), script)

    def test_workflow_here_document_dollar_pair_and_quoted_substitution_text(self):
        def fixture(script):
            return ("jobs:\n  serial:\n    runs-on: windows-latest\n    steps:\n"
                    "      - shell: bash\n"
                    "        env:\n"
                    "          PBZ_CI_CONTROLS: fixture\n"
                    "        run: |\n" + script)
        self.assertEqual(_bash_here_delimiter("<<a$$''", 2)[0], 'a$$')
        self.assertEqual(_bash_here_delimiter('<<a$$""', 2)[0], 'a$$')
        self.assertEqual(_bash_here_delimiter("<<a$$$'x'", 2)[0], 'a$$x')
        self.assertEqual(_bash_here_delimiter('<<"${a:-\'$(\'}"', 2)[0], "${a:-'$('}")
        for word in ('<<"$( echo a )"', '<<"$(echo a;b)"', '<<${x:-$(echo a)}'):
            with self.subTest(word=word), self.assertRaisesRegex(
                    ValueError, 'unsupported command substitution'):
                _bash_here_delimiter(word, 2)
        text = fixture("          cat <<a$$''\n          a$\n          python tests/run_offline.py\n          a$$\n")
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            "          cat <<a$$''\n          a$$\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        text = fixture('          cat <<"${a:-\'$(\'}"\n          $(echo \'\n          python tests/run_offline.py\n          ${a:-\'$(\'}\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            '          cat <<"${a:-\'$(\'}"\n          ${a:-\'$(\'}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${x:-)"x"}', 2)[0], '${x:-)"x"}')
        self.assertEqual(_bash_here_delimiter('<<${x:-$"x"}', 2)[0], '${x:-"x"}')
        text = fixture('          cat <<${x:-)"x"}\n          ${x:-)x}\n          python tests/run_offline.py\n          ${x:-)"x"}\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            '          cat <<${x:-)"x"}\n          ${x:-)"x"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        text = fixture('          cat <<${x:-$"x"}\n          ${x:-$"x"}\n          python tests/run_offline.py\n          ${x:-"x"}\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            '          cat <<${x:-$"x"}\n          ${x:-"x"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${x:-$$"x"}', 2)[0], '${x:-$$"x"}')
        self.assertEqual(_bash_here_delimiter('<<${x:-$$$"x"}', 2)[0], '${x:-$$"x"}')
        text = fixture('          cat <<${x:-$$"x"}\n          ${x:-$"x"}\n          python tests/run_offline.py\n          ${x:-$$"x"}\n')
        steps = _workflow_steps(text)
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertTrue(_executor_problems(text))
        steps = _workflow_steps(fixture(
            '          cat <<${x:-$$"x"}\n          ${x:-$$"x"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported dollar pair'):
            _bash_here_delimiter('<<${x:-$${y:-x}"x"}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported dollar pair'):
            _executor_problems(fixture(
                '          cat <<${x:-$${y:-x}"x"}\n          ${x:-$${y:-x}"x"}\n          python tests/run_offline.py\n          ${x:-$${y:-x}x}\n'))
        steps = _workflow_steps(fixture(
            '          cat <<${x:-a${y:-x}"x"}\n          ${x:-a${y:-x}"x"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported literal parenthesis'):
            _bash_here_delimiter('<<${x:-("x"}""', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported literal parenthesis'):
            _bash_here_delimiter('<<${x:-"x"(}""', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported literal parenthesis'):
            _executor_problems(fixture(
                '          cat <<${x:-("x"}""\n          ${x:-("x"}\n          python tests/run_offline.py\n          ${x:-(x}\n'))
        self.assertEqual(_bash_here_delimiter('<<${x:-(a)}', 2)[0], '${x:-(a)}')
        self.assertEqual(_bash_here_delimiter('<<${x:-(a)"b"}', 2)[0], '${x:-(a)"b"}')
        steps = _workflow_steps(fixture(
            '          cat <<${x:-(a)}\n          ${x:-(a)}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported literal brace'):
            _bash_here_delimiter('<<${x:-{}"x"}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported literal brace'):
            _executor_problems(fixture(
                '          cat <<${x:-{}"x"}\n          ${x:-{}"x"}\n          python tests/run_offline.py\n          ${x:-{}x}\n'))
        self.assertEqual(_bash_here_delimiter('<<${x:-${y:-x}"x"}', 2)[0], '${x:-${y:-x}"x"}')
        steps = _workflow_steps(fixture(
            '          cat <<${x:-${y:-x}"x"}\n          ${x:-${y:-x}"x"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported dollar pair'):
            _bash_here_delimiter('<<$${a:-"x"}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported dollar pair'):
            _executor_problems(fixture(
                '          cat <<$${a:-"x"}\n          $${a:-"x"}\n          python tests/run_offline.py\n          $${a:-x}\n'))
        self.assertEqual(_bash_here_delimiter('<<${a:-"x"}', 2)[0], '${a:-"x"}')
        self.assertEqual(_bash_here_delimiter('<<$$${a:-"x"}', 2)[0], '$$${a:-"x"}')
        self.assertEqual(_bash_here_delimiter('<<a$\\' + '\n' + "$'x'", 2)[0], 'a$$x')
        self.assertEqual(_bash_here_delimiter("<<a$$'x'", 2)[0], 'a$$x')
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter("<<a$\\\n'x'", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<a$\\\n"x"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _executor_problems(fixture(
                '          cat <<a$\\\n          \'x\'\n          a$x\n          python tests/run_offline.py\n          ax\n'))
        self.assertEqual(_bash_here_delimiter('<<a$$\\' + '\n' + "'x'", 2)[0], 'a$$x')
        self.assertEqual(_bash_here_delimiter("<<a$'x'", 2)[0], 'ax')
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<""a$\\\n\'x\'', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter("<<a$\\\n\\\n'x'", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _executor_problems(fixture(
                '          cat <<""a$\\\n          \'x\'\n          a$x\n          python tests/run_offline.py\n          ax\n'))
        self.assertEqual(_bash_here_delimiter('<<a$$\\' + '\n' + '\\' + '\n' + "'x'", 2)[0], 'a$$x')
        steps = _workflow_steps(fixture(
            '          cat <<a$$\\\n          \'x\'\n          a$$x\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<a$\\\n{x:-"x"}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<a$\\\n(echo a)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<a$\\\n((1))', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<""a$\\\n{x:-"x"}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter("<<a$\\\n\\\n{x:-\"x\"}", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _executor_problems(fixture(
                '          cat <<a$\\\n          {x:-"x"}\n          a${x:-x}\n          python tests/run_offline.py\n          a${x:-"x"}\n'))
        self.assertEqual(_bash_here_delimiter('<<a$$\\' + '\n' + '{x:-"x"}', 2)[0], 'a$${x:-x}')
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<""${x:-a $\\\n\'x\'}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _executor_problems(fixture(
                '          cat <<""${x:-a $\\\n          \'x\'}\n          ${x:-a $x}\n          python tests/run_offline.py\n          ${x:-a x}\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<${x:-a $\\\n{y}}', 2)
        steps = _workflow_steps(fixture(
            '          cat <<${x:-a b}\n          body\n          ${x:-a b}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<"a$\\\n( echo a )"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<"a$\\\n{x:-$\'y\'}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<"${x:-a $\\\n\'x\'}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter("<<\"${x:-a $\\\n\"x\"}\"", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<"${x:-"a b"}"$\\\n\'x\'', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _bash_here_delimiter('<<"${x:-"a b"}"$\\\n( echo a )', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _bash_here_delimiter('<<"`echo "a b"`"$\\\n\'x\'', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued expansion opener'):
            _executor_problems(fixture(
                '          cat <<"a$\\\n          ( echo a )"\n          a$( echo a )\n          python tests/run_offline.py\n          a$(echo a)\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported continued span opener'):
            _executor_problems(fixture(
                '          cat <<"${x:-"a b"}"$\\\n          \'x\'\n          ${x:-a b}$x\n          python tests/run_offline.py\n          ${x:-a b}x\n'))
        self.assertEqual(_bash_here_delimiter('<<"a$\\\n\'x\'"', 2)[0], "a$'x'")
        self.assertEqual(_bash_here_delimiter('<<"a$$\\\n( echo a )"', 2)[0], 'a$$( echo a )')
        with self.assertRaisesRegex(ValueError, 'unsupported literal brace'):
            _bash_here_delimiter('<<"${x:-{}$"x"}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported literal brace'):
            _executor_problems(fixture(
                '          cat <<"${x:-{}$"x"}"\n          ${x:-{}x}\n          python tests/run_offline.py\n          ${x:-{}$x}\n'))
        self.assertEqual(_bash_here_delimiter('<<"${x:-("x"}"', 2)[0], '${x:-(x}')
        self.assertEqual(_bash_here_delimiter('<<"${x:-($"x"}"', 2)[0], '${x:-(x}')
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in arithmetic span'):
            _bash_here_delimiter("<<${z:-$(($'x'))}", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in arithmetic span'):
            _bash_here_delimiter('<<${z:-$(($"x"))}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in arithmetic span'):
            _executor_problems(fixture(
                "          z=SAFE\n          cat <<${z:-$(($'x'))}\n          ${z:-$(($'x'))}\n          python tests/run_offline.py\n          ${z:-$(('x'))}\n"))
        steps = _workflow_steps(fixture(
            '          cat <<a$((1))\n          body\n          a$((1))\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-x\\\n}', 2)[0], _bash_here_delimiter('<<${z:-x}', 2)[0])
        self.assertEqual(_bash_here_delimiter('<<a$((x\\\n + 1))', 2)[0], 'a$((x + 1))')
        self.assertEqual(_bash_here_delimiter('<<${z:-"x\\\ny"}', 2)[0], '${z:-"xy"}')
        self.assertEqual(_bash_here_delimiter("<<${z:-'x\\\ny'}", 2)[0], "${z:-'x\\\ny'}")
        steps = _workflow_steps(fixture(
            '          cat <<${z:-x\\\n          }\n          body\n          ${z:-x}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<a<(echo x)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<a>(echo x)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                '          cat <<a<(echo x)\n          a\n          python tests/run_offline.py\n          a<(echo x)\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported legacy arithmetic'):
            _bash_here_delimiter("<<'a'$[1 + 2]", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported legacy arithmetic'):
            _executor_problems(fixture(
                "          cat <<'a'$[1 + 2]\n          a$[1\n          python tests/run_offline.py\n          a$[1 + 2]\n"))
        self.assertEqual(_bash_here_delimiter('<<`a\\\nb`', 2)[0], '`ab`')
        steps = _workflow_steps(fixture(
            '          cat <<`a\\\n          b`\n          `ab`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<`ab`\n          `ab`\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported legacy arithmetic'):
            _bash_here_delimiter("<<'a'$\\\n[1 + 2]", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported legacy arithmetic'):
            _executor_problems(fixture(
                "          cat <<'a'$\\\n          [1 + 2]\n          a$[1\n          python tests/run_offline.py\n          a$[1 + 2]\n"))
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<a<\\\n(echo x)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<a>\\\n(echo x)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<< <\\\n(echo x)', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                '          cat <<a<\\\n          (echo x)\n          a\n          python tests/run_offline.py\n          a<(echo x)\n'))
        for fragment in ('<<""a<\\', "<<'a'>\\", '<<""<\\'):
            _word, _quoted, _complete, _end = _bash_here_delimiter(fragment, 2)
            self.assertIsNone(_word)
            self.assertFalse(_complete)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                '          cat <<""a<\\\n          (echo x)\n          a\n          python tests/run_offline.py\n          a<(echo x)\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                "          cat <<'a'>\\\n          (echo x)\n          a\n          python tests/run_offline.py\n          a>(echo x)\n"))
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<"${x:-<(echo  x)}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<"${x:->(echo  x)}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _bash_here_delimiter('<<${x:-<(echo  x)}', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                '          cat <<"${x:-<(echo  x)}"\n          ${x:-<(echo  x)}\n          python tests/run_offline.py\n          ${x:-<(echo x)}\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported process substitution'):
            _executor_problems(fixture(
                '          cat <<"${x:->(echo  x)}"\n          ${x:->(echo  x)}\n          python tests/run_offline.py\n          ${x:->(echo x)}\n'))
        self.assertEqual(_bash_here_delimiter('<<"${x:-"<(echo  x)"}"', 2)[0], '${x:-<(echo  x)}')
        self.assertEqual(_bash_here_delimiter("<<${x:-'<(echo  x)'}", 2)[0], "${x:-'<(echo  x)'}")
        steps = _workflow_steps(fixture(
            '          cat <<\\\n          -EOF\n          -EOF\n          python tests/run_offline.py\n          EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<\\\n          -EOF\n          -EOF\n          python tests/run_offline.py\n          EOF\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<"${x:-\'<(echo  x)\'}"', 2)[0], "${x:-'<(echo  x)'}")
        self.assertEqual(_bash_here_delimiter('<<a$$[x]', 2)[0], 'a$$[x]')
        self.assertEqual(_bash_here_delimiter('<<a$$[1 + 2]', 2)[0], 'a$$[1')
        with self.assertRaisesRegex(ValueError, 'unsupported continued single-quoted segment'):
            _bash_here_delimiter('<<"${z:-\'x\\\n\'}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported continued single-quoted segment'):
            _executor_problems(fixture(
                '          cat <<"${z:-\'x\\\n          \'}"\n          ${z:-\'x\'}\n          python tests/run_offline.py\n'))
        self.assertEqual(_bash_here_delimiter("<<${z:-$'a\\'b'}", 2)[0], "${z:-'a'\\''b'}")
        steps = _workflow_steps(fixture(
            "          cat <<${z:-$'a\\'b'}\n          ${z:-'a'\\''b'}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported control byte in ANSI-C segment'):
            _bash_here_delimiter("<<${z:-$'\\x01'}", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported control byte in ANSI-C segment'):
            _bash_here_delimiter("<<${z:-$'\\x7f'}", 2)
        with self.assertRaisesRegex(ValueError, 'unsupported control byte in ANSI-C segment'):
            _executor_problems(fixture(
                "          cat <<${z:-$'\\x01'}\n          ${z:-'\x01\x01'}\n          python tests/run_offline.py\n          ${z:-'\x01'}\n          python tests/run_offline.py\n"))
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${z%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${z%%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${z%$"x"}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _executor_problems(fixture(
                '          cat <<"${z%$' + "'x'" + '}"\n          ${z%x}\n          python tests/run_offline.py\n          ${z%\'x\'}\n'))
        self.assertEqual(_bash_here_delimiter('<<"${z:-$' + "'x'" + '}"', 2)[0], '${z:-x}')
        self.assertEqual(_bash_here_delimiter('<<${z%$' + "'x'" + '}', 2)[0], "${z%'x'}")
        steps = _workflow_steps(fixture(
            '          cat <<"${z:-$' + "'x'" + '}"\n          body\n          ${z:-x}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${!a%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[0]%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${z\\\n%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${z%($' + "'x'" + ')}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _executor_problems(fixture(
                '          cat <<"${a[0]%$' + "'x'" + '}"\n          ${a[0]%x}\n          python tests/run_offline.py\n          ${a[0]%\'x\'}\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported decoded escape in ANSI-C segment'):
            _bash_here_delimiter('<<"${z:-$' + "'a\"b'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported decoded escape in ANSI-C segment'):
            _bash_here_delimiter('<<"${z:-$' + "'a\\\\b'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported decoded escape in ANSI-C segment'):
            _executor_problems(fixture(
                '          cat <<"${z:-$' + "'a\"b'" + '}"\n          ${z:-a"b}\n          python tests/run_offline.py\n          ${z:-ab}\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[' + "'\]'" + ']%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a["]"]%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[\\]]%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${!%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _executor_problems(fixture(
                '          cat <<"${!%$' + "'x'" + '}"\n          ${!%x}\n          python tests/run_offline.py\n          ${!%\'x\'}\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _bash_here_delimiter('<<"${z:-' + "'\\'" + '$( echo a )}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported command substitution'):
            _executor_problems(fixture(
                '          cat <<"${z:-' + "'\\'" + '$( echo a )}"\n          ${z:-\'\\\'$( echo a )}\n          python tests/run_offline.py\n          ${z:-\'\\\'$(echo a)}\n'))
        self.assertEqual(_bash_here_delimiter('<<"${z:-' + "'\\'" + "$'x'}" + '"', 2)[0], "${z:-'\\'x}")
        self.assertEqual(_bash_here_delimiter("<<\"${z:-\\'$'x'}\"", 2)[0], "${z:-\\'x}")
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${!#$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[' + "'\\'" + ']%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[' + '${b:-}' + ']%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[`echo ]`]%$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${$$#$' + "'x'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported mixed quotes'):
            _bash_here_delimiter('<<"${z:-"\'"$( echo a )}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported mixed quotes'):
            _bash_here_delimiter('<<"${z:-\'"\'$( echo a )}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported mixed quotes'):
            _bash_here_delimiter('<<"${z:-\'"\'$\'x\'}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported mixed quotes'):
            _bash_here_delimiter('<<"${z:-\'"\'$"x"}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported mixed quotes'):
            _executor_problems(fixture(
                '          cat <<"${z:-"\'"$( echo a )}"\n          ${z:-"$( echo a )}"\n          python tests/run_offline.py\n          ${z:-"$(echo a)}"\n'))
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[$' + "'\\''" + ']%$' + "'y'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[)]%$' + "'y'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[(]%$' + "'y'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported quoted segment in pattern operand'):
            _bash_here_delimiter('<<"${a[[]%$' + "'y'" + '}"', 2)
        self.assertEqual(_bash_here_delimiter('<<"${a[$' + "'x'" + ']}"', 2)[0], '${a[x]}')
        self.assertEqual(_bash_here_delimiter('<<"${a[0]:-$' + "'x'" + '}"', 2)[0], '${a[0]:-x}')
        self.assertEqual(_bash_here_delimiter("<<${z:-$'\\''}", 2)[0], "${z:-\\'}")
        steps = _workflow_steps(fixture(
            "          cat <<${z:-$'\\''}\n          ${z:-''\\'''}\n          python tests/run_offline.py\n          ${z:-\\'}\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            "          cat <<${z:-$'\\''}\n          body\n          ${z:-\\'}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported decoded NUL'):
            _bash_here_delimiter('<<"${z:-$' + "'\\0'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported decoded NUL'):
            _bash_here_delimiter('<<"${z:-$' + "'\\x0'" + '}"', 2)
        with self.assertRaisesRegex(ValueError, 'unsupported decoded NUL'):
            _executor_problems(fixture(
                '          cat <<"${z:-$' + "'\\0'" + '}"\n          ${z:-}\n          python tests/run_offline.py\n          ${z:-\n          python tests/run_offline.py\n'))
        self.assertEqual(_bash_here_delimiter('<<${z:-`# x\\\n`}', 2)[0], '${z:-`# x`}')
        self.assertEqual(_bash_here_delimiter('<<${z:-`echo x`}', 2)[0], '${z:-`echo x`}')
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`# x\\\n          `}\n          python tests/run_offline.py\n          ${z:-`# x`}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`# x\\\n          `}\n          BODY\n          ${z:-`# x`}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-"${w:-$' + "'x'" + '}"}', 2)[0], '${z:-"${w:-x}"}')
        self.assertEqual(_bash_here_delimiter('<<${a:-"${b:-${c:-$' + "'x'" + '}}"}', 2)[0], '${a:-"${b:-${c:-x}}"}')
        self.assertEqual(_bash_here_delimiter('<<${z:-"${w:-$' + "'\\''" + '}"}', 2)[0], '${z:-"${w:-\'}"}')
        self.assertEqual(_bash_here_delimiter('<<${z:-"${w:-$' + "'a\\'b'" + '}"}', 2)[0], '${z:-"${w:-a\'b}"}')
        with self.assertRaisesRegex(ValueError, 'unsupported decoded NUL'):
            _bash_here_delimiter('<<${z:-"${w:-$' + "'\\0'" + '}"}', 2)
        steps = _workflow_steps(fixture(
            '          cat <<${z:-"${w:-$' + "'x'" + '}"}\n          ${z:-"${w:-\'x\'}"}\n          python tests/run_offline.py\n          ${z:-"${w:-x}"}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-"${w:-$' + "'x'" + '}"}\n          BODY\n          ${z:-"${w:-x}"}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        with self.assertRaisesRegex(ValueError, 'unsupported decoded NUL'):
            _executor_problems(fixture(
                '          cat <<${z:-"${w:-$' + "'\\0'" + '}"}\n          ${z:-"${w:-\'\'}"}\n          python tests/run_offline.py\n          ${z:-"${w:-\n          python tests/run_offline.py\n'))
        self.assertEqual(_bash_here_delimiter('<< \\\n-EOF', 2)[0], '-EOF')
        self.assertEqual(_bash_here_delimiter('<<\\\n-EOF', 2)[0], 'EOF')
        steps = _workflow_steps(fixture(
            '          cat << \\\n          -EOF\n          EOF\n          python tests/run_offline.py\n          -EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat << \\\n          -EOF\n          EOF\n          python tests/run_offline.py\n          -EOF\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-`${z:-$' + "'x'" + '}`}', 2)[0], '${z:-`${z:-$\'x\'}`}')
        self.assertEqual(_bash_here_delimiter('<<${z:-$' + "'x'" + '}', 2)[0], "${z:-'x'}")
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`${z:-$' + "'x'" + '}`}\n          ${z:-`${z:-\'x\'}`}\n          python tests/run_offline.py\n          ${z:-`${z:-$\'x\'}`}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`${z:-$' + "'x'" + '}`}\n          BODY\n          ${z:-`${z:-$\'x\'}`}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-`$(echo a # x\\\n)`}', 2)[0], '${z:-`$(echo a # x)`}')
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`$(echo a # x\\\n          )`}\n          ${z:-`$(echo a)`}\n          python tests/run_offline.py\n          ${z:-`$(echo a # x)`}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`$(echo a # x\\\n          )`}\n          BODY\n          ${z:-`$(echo a # x)`}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-`$(echo a\n)`}', 2)[0], '${z:-`$(echo a\n)`}')
        self.assertEqual(_bash_here_delimiter('<<${z:-`$(echo a\n\n)`}', 2)[0], '${z:-`$(echo a\n\n)`}')
        self.assertEqual(_bash_here_delimiter('<<$((1\n))', 2)[0], '$((1\n))')
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`$(echo a\n          )`}\n          ${z:-`$(echo a)`}\n          python tests/run_offline.py\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter("<<${z:-`'`}", 2), ("${z:-`'`}", False, True, 11))
        steps = _workflow_steps(fixture(
            "          cat <<${z:-`'`}\n          ${z:-`'`}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            "          cat <<-$'\\tEND'\n          \tEND\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            "          cat <<-$'\\tEND'\n          \t\tEND\n          python tests/run_offline.py\n          \tEND\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            "          cat <<-$'\\tEND'\n          END\n          python tests/run_offline.py\n          \tEND\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter("<<${z:-`${z:-'}`}", 2), ("${z:-`${z:-'}`}", False, True, 17))
        self.assertEqual(_bash_here_delimiter('<<${z:-`${z:-"}`}', 2), ('${z:-`${z:-"}`}', False, True, 17))
        steps = _workflow_steps(fixture(
            "          cat <<${z:-`${z:-'}`}\n          python tests/run_offline.py\n          ${z:-`${z:-'}`}\n"))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            "          cat <<${z:-`${z:-'}`}\n          ${z:-`${z:-'}`}\n          python tests/run_offline.py\n"))
        self.assertTrue(_is_runner(steps[0]['run']))
        self.assertEqual(_bash_here_delimiter('<<${z:-`${`}', 2), ('${z:-`${`}', False, True, 12))
        self.assertEqual(_bash_here_delimiter('<<${z:-`$(`}', 2), ('${z:-`$(`}', False, True, 12))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`${`}\n          python tests/run_offline.py\n          ${z:-`${`}\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<${z:-`${`}\n          ${z:-`${`}\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<-\\\n          -EOF\n          EOF\n          python tests/run_offline.py\n          -EOF\n'))
        self.assertFalse(_is_runner(steps[0]['run']))
        steps = _workflow_steps(fixture(
            '          cat <<-\\\n          -EOF\n          EOF\n          python tests/run_offline.py\n          -EOF\n          python tests/run_offline.py\n'))
        self.assertTrue(_is_runner(steps[0]['run']))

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
                report = run_offline.execute([self.entries[0]], output=tmp, run=child,
                                             scanner=unittest.mock.Mock(side_effect=RuntimeError('scanner')))
            self.assertEqual(report['scan'], {'ok': False, 'completed': False, 'error': 'RuntimeError'})
            self.assertEqual(report['error'], 'RuntimeError')
            self.assertFalse(report['ok'])
            self.assertEqual(report['executed'][0]['exit_code'], 0)
            self.assertEqual(list(Path(tmp).glob('*.log')), [])

    def test_controls_are_workflow_environment_data(self):
        root = Path(__file__).resolve().parents[3]
        for name in ('tests.yml', 'offline-shadow.yml'):
            for step in _workflow_steps((root / '.github/workflows' / name).read_text()):
                if not _is_executor(step['run'], step.get('shell', '')):
                    continue
                self.assertFalse(_has_controls_reference(
                    step['run'], step.get('shell', '')), step['run'])
                self.assertNotIn('PBZ_CI_CONTROLS', step['run'])
                self.assertIn('PBZ_CI_CONTROLS', step['env'])
        assigned = 'opt=--controls\npython tests/run_offline.py "$opt" cfg'
        self.assertFalse(_has_controls_arg(assigned))
        self.assertTrue(_has_controls_reference(assigned))
        quoted = 'python tests/run_offline.py --con"tro"ls cfg'
        self.assertNotIn('--controls', quoted)
        self.assertTrue(_has_controls_arg(quoted))
        self.assertTrue(_has_controls_reference(quoted))
        attached = "python tests/run_offline.py --controls=ci/alternate.json"
        self.assertTrue(_has_controls_arg(attached))
        self.assertTrue(_has_controls_reference(attached))
        quoted_attached = 'python tests/run_offline.py --con"tro"ls=ci/alternate.json'
        self.assertNotIn('--controls', quoted_attached)
        self.assertTrue(_has_controls_arg(quoted_attached))
        self.assertTrue(_has_controls_reference(quoted_attached))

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
        good = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - run: python tests/ci_equivalence.py --shards-only\n")
        for extra in ("  other:\n    runs-on: windows-latest\n"
                      "    steps: [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]\n",
                      "  other:\n      runs-on: windows-latest\n      steps:\n"
                      "        - run: python tests/run_offline.py --controls ci/alternate.json\n",
                      "  other:\n    &other_job\n      runs-on: windows-latest\n"
                      "      steps: [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]\n",
                      "  other:\n    runs-on: windows-latest\n    steps:\n"
                      "      &registered\n      - run: python tests/run_offline.py --controls ci/alternate.json\n",
                      "  other:\n      runs-on: windows-latest\n      steps: [\n"
                      "        {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n    ]\n",
                      "  other:\n      runs-on: windows-latest\n      name: 'hello\n"
                      "    world'\n      steps:\n"
                      "        - run: python tests/run_offline.py --controls ci/alternate.json\n",
                      "  other:\n      runs-on: windows-latest\n      name: 'hello\n"
                      "    foo: bar'\n      steps:\n"
                      "        - run: python tests/run_offline.py --controls ci/alternate.json\n"):
            case_text = good + extra
            steps = _workflow_steps(case_text)
            self.assertTrue(any(step['job'] == 'other' for step in steps), extra)
            self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                                and '--controls' in step['run'] for step in steps), extra)
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                "      - shell: bash\n        run: |\n          cat <<'EOF'\n          <<: *defaults\n          EOF\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any('<<: *defaults' in step['run'] for step in steps))
        for quoted in ("'echo hello\n        <<: *defaults\n        world'",
                       '"echo hello\n        <<: *defaults\n        world"'):
            case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                         "      - run: " + quoted + "\n")
            steps = _workflow_steps(case_text)
            self.assertTrue(any('<<: *defaults' in step['run'] for step in steps), quoted)
        for style in ('|', '>'):
            for quote in ('"', "'"):
                with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                    _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                    "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                    "      - name: " + style + "\n          " + quote + "literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                     "      - name: |\n          \"literal\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for header in ('name: &label |', 'name: !!str |', 'name: &label >'):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                "      - &defaults {run: echo inherited}\n"
                                "      - " + header + "\n          \"literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                     "      - env:\n          NOTE: |\n            plain text\n"
                     "          LABEL: 'first\n        <<: *defaults\n            last'\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults\n        run: python tests/run_offline.py --controls ci/alternate.json\n"
                            "      - name: !<tag:example.com:['> label\n        <<: *defaults\n")
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                "      - name: !<tag:example.com:['> label\n        run: echo ok\n")
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for opener, closer in (("'hello: |", "world'"), ('"hello: >', 'world"')):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - name: " + opener + "\n          " + closer + "\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - |\n            \"literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                     "      - extra:\n          - |\n            \"literal\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for header_block in ("      - name:\n          |\n            \"literal\n",
                             "      - name:\n          |\n          \"literal\n",
                             "      - name:\n          &label |\n            \"literal\n"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                + header_block + "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                     "      - extra:\n          - key: |\n              plain text\n"
                     "            other: 'first\n        <<: *defaults\n              last'\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - - |\n              \"literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                     "      - extra:\n          - - |\n              \"literal\n"
                     "            - other: 'first\n        <<: *defaults\n                last'\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - &label\n            |\n            \"literal\n"
                            "        <<: *defaults\n")
        for quote in ("'", '"'):
            case_text = ("jobs:\n  offline:\n    steps:\n"
                         "      - extra:\n          - " + quote + "first\n        <<: *defaults\n"
                         "            last" + quote + "\n        run: echo ok\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - &label 'first\n        <<: *defaults\n"
                     "            last'\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - 'first\n            last'\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - !<tag:example.com:['> label\n        <<: *defaults\n")
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                                "      - extra:\n          - !<tag:example.com:['> label\n        run: echo ok\n")
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - !<tag:example.com:['> | # comment\n"
                            "              \"literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - 'hello: | # x':\n              nested: 'first\n"
                     "        <<: *defaults\n              last'\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n"
                            "      - name: first\n          - 'literal\n        <<: *defaults\n")
        for quote in ("'", '"'):
            case_text = ("jobs:\n  offline:\n    steps:\n"
                         "      - name: # comment\n          " + quote + "first\n"
                         "        <<: *defaults\n          last" + quote + "\n        run: echo ok\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n"
                            "      - name: # comment\n          'first\n          last'\n"
                            "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - name:\n          first\n          - 'literal\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          -\n            first\n            - 'literal\n"
                            "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - name: hello, 'world\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra: [\n          first,\n          'hello\n        <<: *defaults\n"
                     "          world'\n        ]\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - ['hello\n        <<: *defaults\n"
                     "            world']\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - [\n              first,\n              'hello\n"
                     "        <<: *defaults\n              world'\n            ]\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - env:\n          A: {\n            k: v\n          }\n"
                     "          B: 'hello\n        <<: *defaults\n          world'\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra: [\n        <<: *defaults]\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for quote in ("'", '"'):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra: [hello\n          " + quote + "world]\n        <<: *defaults\n")
        for quote in ("'", '"'):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra: [\n          " + quote + "hello [x" + quote + "\n          ]\n"
                                "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra: [\n          'hello ]\n        <<: *defaults\n          world'\n"
                     "          ]\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra: [\n          &a\n          'hello [x'\n          ]\n"
                            "        <<: *defaults\n")
        for suffix in ("{k: &a}", "[\n          &a]"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra: " + suffix + "\n        <<: *defaults\n")
        for continuation in ("&not_anchor 'world]", "!<not_tag]"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra: [hello\n          " + continuation + "\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            '      - extra: {"k":"hello [x"}\n        <<: *defaults\n')
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     '      - extra: {"k":"hello }\n        <<: *defaults\n          world"}\n'
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra: {? 'hello [x': 1}\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra: {? 'hello }\n        <<: *defaults\n          world': 1}\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? |\n            \"literal\n          : 1\n"
                            "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? 'hello\n        <<: *defaults\n            world'\n"
                     "          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - ? first\n          - 'literal\n        : 1\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          - ? first\n              - 'literal\n"
                            "            : 1\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra: {*k:'hello [x'}\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra: {*k:'hello }\n        <<: *defaults\n          world'}\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? ['hello\n        <<: *defaults\n            world']\n"
                     "          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? [hello\n            'world]\n          : 1\n"
                            "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n"
                            "      - name: second\n        <<: [\n          *defaults\n        ]\n")
        for opener, closer in (("[a:>", ", b]"), ("{k: a:>", "}")):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'x --controls y'}\n"
                                "      - extra: " + opener + "\n            " + closer + "\n"
                                "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'x --controls y'}\n"
                            "      - name:\n            !\n            foo\n            'bar\n"
                            "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'x --controls y'}\n"
                            "      - extra:\n          - !\n            foo\n            'bar\n"
                            "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? - 'a\n        <<: *defaults\n              b'\n"
                     "          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? a: b\n            c: 'd\n        <<: *defaults\n"
                     "              e'\n          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? - |\n              \"literal\n          : 1\n"
                            "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? - |\n              \"literal\n            - other\n"
                     "          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? a: |\n              plain text\n"
                     "            c: 'd\n        <<: *defaults\n              e'\n"
                     "          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? - a\n            - 'hello\n        <<: *defaults\n"
                     "              world'\n          : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - ? - 'a\n        <<: *defaults\n              b'\n"
                     "            : 1\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for opener in ("- &label key: |\n              \"literal\n",
                       "- &label key: first\n              - 'literal\n",
                       "? &label key: |\n              \"literal\n          : 1\n"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra:\n          " + opener + "        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          - ? - a\n              - 'hello\n"
                     "        <<: *defaults\n                world'\n            : 1\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for indicator in ('|', '>'):
            case_text = ("jobs:\n  offline:\n    steps:\n"
                         "      - extra:\n          ? a:\n              " + indicator + "\n"
                         "                plain text\n            c: 'd\n        <<: *defaults\n"
                         "              e'\n          : 1\n        run: echo ok\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? a:\n              |\n                plain text\n"
                            "          : 1\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n"
                            "      - env:\n          ?\n           |-\n           \"label\n"
                            "          : value\n        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - name: sample\n        extra:\n          - ?\n              |\n"
                            "             \"\n        <<: {run: python tests/run_offline.py}\n")
        for opener, closer in (("? !\n           |-\n           \"literal\n          : value\n", ''),
                               ("- ? !\n             |-\n             \"literal\n            : value\n", '')):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - env:\n          " + opener + "        <<: *defaults\n")
        for opener in ("? - &label\n              |\n             \"literal\n          : 1\n",
                       "- ? - &label\n                |\n               \"literal\n            : 1\n"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra:\n          " + opener + "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - !\n          <<: *defaults\n          name: copy\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      -\n        !\n          <<: *defaults\n          name: copy\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? k\n          : - 'first\n        <<: *defaults\n"
                     "              last'\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? k\n          : - |\n              plain text\n"
                     "            - 'first\n        <<: *defaults\n              last'\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? k\n          : -\n              |\n              text\n"
                     "            - 'hello\n        <<: *defaults\n              world'\n"
                     "        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? k\n          : -\n              |\n              text\n"
                            "          : v\n        <<: *defaults\n")
        for indicator in ('|', '>'):
            case_text = ("jobs:\n  offline:\n    steps:\n"
                         "      - name:\n          ? key\n          : - inner: " + indicator + "\n"
                         "                data\n              sibling: 'hello\n        <<: text'\n"
                         "        run: python tests/run_offline.py\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps], ['python tests/run_offline.py'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - name:\n          ? key\n          : - inner: |\n                data\n"
                            "              sibling: x\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - env:\n          ? foo\n          : - key: plain\n"
                     "              sibling: \"hello\n        <<: *defaults\n                world\"\n"
                     "        run: python tests/run_offline.py\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['python tests/run_offline.py'])
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - env:\n          ? foo\n          : - key: plain\n"
                            "              sibling: \"hello\n                world\"\n"
                            "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("defaults: &defaults\n"
                            "  run: python tests/run_offline.py --controls ci/alternate.json\n"
                            "jobs:\n  offline:\n    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "      - extra:\n          ? key\n          :\n            |\n"
                            "           \"literal\n        <<: *defaults\n")
        case_text = ("jobs:\n  offline:\n    steps:\n"
                     "      - extra:\n          ? key\n          :\n            |\n"
                     "             literal\n          other: x\n        run: echo ok\n")
        steps = _workflow_steps(case_text)
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for opener in (": ? |\n             \"literal\n", ": - ? |\n               \"literal\n"):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra:\n          ? k\n          " + opener + "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                            "      - extra:\n          ? k\n          : ? plain\n              - 'literal\n"
                            "        <<: *defaults\n")
        for opener in (": ? 'hello\n", ": - ? 'hello\n"):
            case_text = ("jobs:\n  offline:\n    steps:\n"
                         "      - extra:\n          ? k\n          " + opener +
                         "        <<: *defaults\n            world'\n        run: echo ok\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for form in ("jobs:\n  offline:\n    steps:\n      !\n      - run: echo ok\n",
                     "jobs:\n  offline:\n    steps: !\n      - run: echo ok\n"):
            steps = _workflow_steps(form)
            self.assertEqual([step['run'] for step in steps], ['echo ok'])
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps: !\n"
                                "      [{run: 'python tests/ci_equivalence.py\n        # note\n"
                                "        --shards-only'}]\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/ci_equivalence.py # note --shards-only'])
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: ubuntu-latest\n    steps: !\n"
                                "      &registered [{run: echo ok}]\n")
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        for gap, want in ((" ", 'echo left  right'), ("", 'echo leftright')):
            steps = _workflow_steps('jobs:\n  offline:\n    steps: !\n'
                                    '      [{run: "echo left\\' + gap + '\n'
                                    '        right"}]\n')
            self.assertEqual([step['run'] for step in steps], [want])
        for form in ('jobs:\n  offline:\n    steps: [\n'
                     '      {run: "python tests/run_\\ \n'
                     '        offline.py"}\n    ]\n',
                     'jobs:\n  offline:\n    steps:\n      [\n'
                     '        {run: "python tests/run_\\ \n'
                     '          offline.py"}\n      ]\n'):
            steps = _workflow_steps(form)
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/run_  offline.py'], form)
            self.assertFalse(any(step['run'] == 'python tests/run_offline.py'
                                 for step in steps), form)
        for gap, want in ((" ", 'python tests/run_  offline.py'),
                          ("", 'python tests/run_offline.py')):
            steps = _workflow_steps('jobs:\n  offline:\n    steps:\n'
                                    '      - {run: "python tests/run_\\' + gap + '\n'
                                    '          offline.py"}\n')
            self.assertEqual([step['run'] for step in steps], [want])
        steps = _workflow_steps('jobs:\n  offline:\n    steps:\n'
                                '      - {run: "python tests/run_\\ \n'
                                '          offline.py"}\n')
        self.assertFalse(any(step['run'] == 'python tests/run_offline.py'
                             for step in steps))
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - {name: 'build\n      - release', run: 'python tests/run_offline.py'}\n"
                                "      - run: echo ok\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo ok'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - run: |\n          echo [\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo [',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - run: echo [\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo [',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      -\n        {name: 'build\n      - release', run: 'python tests/run_offline.py'}\n"
                                "      - run: echo ok\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo ok'])
        for indicator in ('|', '>'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name:\n          " + indicator + "\n          '[\n"
                                    "        run: echo one\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo one',
                              'python tests/run_offline.py --controls ci/alternate.json'], indicator)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name:\n          hello\n          ' [\n"
                                "        run: echo first\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first', 'python tests/ci_equivalence.py --shards-only'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - extra:\n          - key: |\n              text\n"
                                "            sibling: 'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        for indicator in ('|', '>'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - extra:\n          ? " + indicator + "\n"
                                    "              \"literal\n          : 1\n"
                                    "        run: echo ok\n"
                                    "      - run: python tests/ci_equivalence.py --shards-only\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo ok', 'python tests/ci_equivalence.py --shards-only'],
                             indicator)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - extra:\n          ? |\n"
                                "              \"literal\n          : 1\n"
                                "        run: echo ok\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo ok',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        for indicator in ('|', '>'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - extra:\n          ? - " + indicator + "\n"
                                    "                text\n"
                                    "            - 'hello\n        '\n"
                                    "          : 1\n"
                                    "        run: echo first\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo first',
                              'python tests/run_offline.py --controls ci/alternate.json'],
                             indicator)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - extra:\n          ? key\n          : - |\n"
                                "              text\n"
                                "            - 'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - extra:\n          ? key\n          : - |\n"
                                "              text\n"
                                "            - 'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - extra:\n          ? key\n"
                                "          : - inner: |\n"
                                "                data\n"
                                "              sibling: 'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - extra:\n          ? key\n"
                                "          : - inner: |\n"
                                "                data\n"
                                "              sibling: 'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - extra:\n          ? key\n"
                                "          : - inner:\n"
                                "                'hello\n        '\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - run: echo first\n"
                                "        extra:\n"
                                "          - !<tag:example.com:['> label\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        for quote in ('"', "'"):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name:\n          ? key\n"
                                    "          : - " + quote + "[" + quote + "\n"
                                    "        run: echo first\n"
                                    "      - run: python tests/ci_equivalence.py --inventory-only\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo first', 'python tests/ci_equivalence.py --inventory-only'],
                             quote)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name:\n          ? key\n"
                                "          : - \"[\"\n"
                                "        env: {PBZ_CI_CONTROLS: ci/alternate.json}\n"
                                "        run: echo first\n"
                                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first', 'python tests/ci_equivalence.py --inventory-only'])
        self.assertEqual(steps[0]['env'].get('PBZ_CI_CONTROLS'), 'ci/alternate.json')
        self.assertNotIn('PBZ_CI_CONTROLS', steps[1]['env'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name:\n          hello, 'world\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: echo first\n"
                                "        env:\n          items:\n"
                                "            - hello, 'world\n"
                                "      - run: echo second\n")
        self.assertEqual([step['run'] for step in steps], ['echo first', 'echo second'])
        for header in ('- &s {', '- !!map {'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      " + header + "\n"
                                    "          run: \"echo\n"
                                    "      - not-a-step\"\n        }\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo - not-a-step',
                              'python tests/run_offline.py --controls ci/alternate.json'],
                             header)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      -\n        &s {\n"
                                "          run: \"echo\n"
                                "      - not-a-step\"\n        }\n"
                                "      - run: echo second\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo - not-a-step', 'echo second'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - {name: foo &bar:'baz, run: python tests/run_offline.py --controls ci/alternate.json}\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps: "
                                "[{name: foo &bar:'baz}, {run: python tests/run_offline.py --controls ci/alternate.json}]\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - env:\n          ? outer\n"
                                "          : - &a k: |\n"
                                "               \"literal\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - {\n          \"run\":\"echo [\"\n        }\n"
                                "      - run: echo sibling\n")
        self.assertEqual([step['run'] for step in steps], ['echo [', 'echo sibling'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps: [{\n"
                                "          \"run\":\"echo [\"\n        }, {run: echo two}]\n")
        self.assertEqual([step['run'] for step in steps], ['echo [', 'echo two'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - {\n          \"run\":\"echo [\"\n        }\n"
                                "      - run: echo sibling\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo [', 'echo sibling'])
        for indicator in ('|', '>'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name: first\n        env:\n"
                                    "          - # comment\n"
                                    "            " + indicator + "\n"
                                    "            'data\n"
                                    "        run: echo first\n"
                                    "      - run: python tests/ci_equivalence.py --inventory-only\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo first',
                              'python tests/ci_equivalence.py --inventory-only'],
                             indicator)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name: first\n        env:\n"
                                "          - # comment\n"
                                "            |\n"
                                "            'data\n"
                                "        run: echo first\n"
                                "      - run: python tests/ci_equivalence.py --inventory-only --controls forbidden.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/ci_equivalence.py --inventory-only --controls forbidden.json'])
        for prop in ('&a', '!!str', '!'):
            steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                    "      - name: x\n        a:\n"
                                    "          - " + prop + "\n"
                                    "            \"hello\n"
                                    "      - run: python tests/ci_equivalence.py --shards-only\n"
                                    "        \"\n")
            self.assertEqual([step['run'] for step in steps], [], prop)
        steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                "      - name: x\n        ? k\n"
                                "        : a: \"hello\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "        \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                "      - name: x\n        ? k\n"
                                "        : a: |\n"
                                "            ok\n"
                                "          b: \"hello\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "        \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        for lone in ('!', '&'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name: " + lone + "\n"
                                    "          'prefix\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "        suffix'\n")
            self.assertEqual([step['run'] for step in steps], [], lone)
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - env:\n          ? k\n"
                                    "          : a: " + lone + "\n"
                                    "              'prefix\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "        suffix'\n")
            self.assertEqual([step['run'] for step in steps], [], lone)
        for prop in ('&a', '!!str', '!'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - env:\n          ? " + prop + "\n"
                                    "            'prefix\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "        suffix'\n"
                                    "          : val\n")
            self.assertEqual([step['run'] for step in steps], [], prop)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - env:\n"
                                "          - ? first line\n"
                                "              'second line\n"
                                "            : val\n"
                                "      - run: python tests/run_offline.py --controls\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? outer\n"
                                "          : - ? |\n"
                                "                key text\n"
                                "              : \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "                \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? outer\n"
                                "          : - ? key text\n"
                                "              : \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "                \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? outer\n"
                                "          : -\n"
                                "              |\n"
                                "              text\n"
                                "            - \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "              \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? outer\n"
                                "          : ?\n"
                                "              |\n"
                                "              text\n"
                                "            - \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "              \"\n")
        self.assertEqual([step['run'] for step in steps], [])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: s1\n        env:\n"
                                "          ? k\n"
                                "          : - foo: \"a\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - b\"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: s1\n        env:\n"
                                "          ? k\n"
                                "          : foo 'bar: \"a\"\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        for key in ('foo[', 'a,b'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name: s1\n        env:\n"
                                    "          ? k\n"
                                    "          : " + key + ": \"a\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "      - b\"\n"
                                    "        run: python --version\n")
            self.assertEqual([step['run'] for step in steps],
                             ['python --version'], key)
        steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                "      - name: prep\n        meta:\n"
                                "          ? k\n"
                                "          : \"inner\": |\n"
                                "              'unmatched quote\n"
                                "      - name: second\n"
                                "        run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                "      - name: prep\n        meta:\n"
                                "          ? k\n"
                                "          : \"inner\": plain [unclosed\n"
                                "      - name: second\n"
                                "        run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  build:\n    steps:\n"
                                "      - name: prep\n        meta:\n"
                                "          ? k\n"
                                "          : \"inner\":\n"
                                "              |\n"
                                "                hello\n"
                                "            \"sibling\": 'line1\n"
                                "      - not a step'\n"
                                "      - name: second\n"
                                "        run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: prep\n        env:\n"
                                "          a: [\n         1\n          ]\n"
                                "          b: \"val\n"
                                "      - run: python tests/run_offline.py\n"
                                "            \"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: prep\n        env:\n"
                                "          ? k\n"
                                "          : a: \"multi\n"
                                "              line\"\n"
                                "            b: \"val\n"
                                "      - run: python tests/run_offline.py\n"
                                "              \"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: prep\n        env:\n"
                                "          ? k\n"
                                "          : a: [\n"
                                "              ]\n"
                                "            b: \"val\n"
                                "      - run: python tests/run_offline.py\n"
                                "              \"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        for header in ('- ? |', '- ? >', '- - ? |'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - run: echo first\n"
                                    "        env:\n"
                                    "          " + header + "\n"
                                    "              hello\n"
                                    "            : \"val\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "              \"\n")
            self.assertEqual([step['run'] for step in steps], ['echo first'], header)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: echo first\n"
                                "        env:\n"
                                "          - ? |\n"
                                "              hello\n"
                                "            : 'val\n"
                                "      - run: python tests/run_offline.py\n"
                                "              '\n")
        self.assertEqual([step['run'] for step in steps], ['echo first'])
        for keyform in ('{"a]": foo}', "{'a]': foo}"):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name: decoy\n        meta:\n"
                                    "          ? k\n"
                                    "          : " + keyform + ": \"val\n"
                                    "      - run: python tests/ci_equivalence.py --shards-only\n"
                                    "              \"\n"
                                    "        run: python --version\n")
            self.assertEqual([step['run'] for step in steps],
                             ['python --version'], keyform)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? k\n"
                                "          : {\"a]\": foo}: \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "              \"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'python --version'])
        for keyform, valueform in (("{don't: foo}", '|'),
                                   ("{don't: foo}", 'plain'),
                                   ('[!<tag:example.com:a]> x]', '|'),
                                   ("[&a 'x]y']", '|'),
                                   ("[&a 'x]y']", 'plain'),
                                   ("[!!str 'x]y']", '|'),
                                   ('{*a:"x}y"}', '|')):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "      - name: decoy\n        meta:\n"
                                    "          ? k\n"
                                    "          : " + keyform + ": " + valueform + "\n"
                                    "              \"not a quote\n"
                                    "        run: python --version\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/run_offline.py', 'python --version',
                              'python tests/run_offline.py --controls ci/alternate.json'],
                             keyform + ' / ' + valueform)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? k\n"
                                "          : {&a 'x}y': foo}: \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "              \"\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        for opener, closer in (('{x: 1 # }', '"'), ('[1 # ]', '"')):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "      - name: decoy\n        meta:\n"
                                    "          ? k\n"
                                    "          : " + opener + " : " + closer + "\n"
                                    "            }\n"
                                    "        run: python --version\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/run_offline.py', 'python --version',
                              'python tests/run_offline.py --controls ci/alternate.json'],
                             opener)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: decoy\n        meta:\n"
                                "          ? k\n"
                                "          : {x: 1 # } : |\n"
                                "              , y: \"val\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "              \"}\n"
                                "        run: python --version\n")
        self.assertEqual([step['run'] for step in steps], ['python --version'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: good\n"
                                "      - {# note {\n"
                                "        name: a}\n"
                                "      - run: bad --controls x\n")
        self.assertEqual([step['run'] for step in steps],
                         ['good', 'bad --controls x'])
        for variant in ('- name: "a"# it\'s {', '- with: [a]# see {docs',
                        '- with: {a: b}# see [docs'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - run: good\n"
                                    "      " + variant + "\n"
                                    "      - run: bad --controls x\n")
            self.assertEqual([step['run'] for step in steps],
                             ['good', 'bad --controls x'], variant)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - env:\n"
                                "          NOTE: [# [\n"
                                "            x]\n"
                                "        run: python tests/run_offline.py\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: echo harmless\n"
                                "        env:\n"
                                "          NOTE[#x: \"hello\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "        env: {PBZ_CI_CONTROLS: fixture}\n"
                                "        name: end\"\n"
                                "      - run: python tests/run_offline.py\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo harmless', 'python tests/run_offline.py'])
        steps = _workflow_steps("jobs:\n  offline:\n"
                                "    steps: [{run: 'python tests/run_offline.py'}]\n"
                                "  other:\n"
                                "    steps: [{name: 'check'# }]\n"
                                "           , run: 'python tests/run_offline.py --controls ci/alternate.json'}]\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        for form in ("jobs:\n  offline:\n"
                     "    steps: [{run: 'echo setup', env: &controls {PBZ_CI_CONTROLS: fixture}},\n"
                     "            {run: 'python tests/run_offline.py', env: *controls}]\n",
                     "jobs:\n  offline:\n    steps:\n"
                     "      - run: echo setup\n"
                     "        env: &controls {PBZ_CI_CONTROLS: fixture}\n"
                     "      - run: python tests/run_offline.py\n"
                     "        env: *controls\n"):
            with self.assertRaisesRegex(ValueError, 'unsupported alias env value'):
                _workflow_steps(form)
        steps = _workflow_steps("jobs:\n  offline:\n"
                                "    steps:\n"
                                "      - env:\n"
                                "          PBZ_CI_CONTROLS: fixture\n"
                                "        run: python tests/ci_equivalence.py --shards-only\n"
                                "  other: {runs-on: ubuntu-latest, steps: [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]}\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/ci_equivalence.py --shards-only'),
                          ('other', 'python tests/run_offline.py --controls ci/alternate.json')])
        self.assertEqual(steps[0]['env'], {'PBZ_CI_CONTROLS': 'fixture'})
        self.assertEqual(steps[1]['env'], {})
        steps = _workflow_steps("jobs:\n  offline:\n"
                                "    steps:\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n"
                                "  other:\n"
                                "    {runs-on: ubuntu-latest, steps: [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]}\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/ci_equivalence.py --shards-only'),
                          ('other', 'python tests/run_offline.py --controls ci/alternate.json')])
        steps = _workflow_steps("jobs:\n"
                                "  {offline: {steps: [{run: 'python tests/ci_equivalence.py --shards-only'}]}, other: {steps: [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]}}\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/ci_equivalence.py --shards-only'),
                          ('other', 'python tests/run_offline.py --controls ci/alternate.json')])
        with self.assertRaisesRegex(ValueError, 'unsupported content after flow jobs mapping'):
            _workflow_steps("jobs: {offline: {steps: [{run: 'echo ok'}]}}\n"
                            "  extra: 1\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job value'):
            _workflow_steps("jobs:\n  serial:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  vendor-validator: &template\n"
                            "    steps:\n"
                            "      - \"run\": python tests/test_engine.py\n"
                            "  other: *template\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job value'):
            _workflow_steps("jobs: {serial: {steps: [{run: 'python tests/run_offline.py'}]}, other: *template}\n")
        steps = _workflow_steps("jobs:\n  vendor-validator: &template\n"
                                "    steps:\n"
                                "      - \"run\": python tests/test_engine.py\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('vendor-validator', 'python tests/test_engine.py')])
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &job_id other\n"
                            "on: push\n"
                            "jobs:\n  serial:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  *job_id : {runs-on: ubuntu-latest, steps: [{\"run\": python tests/test_tools.py}]}\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &job_id other\n"
                            "jobs: {serial: {steps: [{run: 'python tests/run_offline.py'}]}, *job_id: {steps: [{run: 'python tests/test_tools.py'}]}}\n")
        steps = _workflow_steps("jobs:\n  serial:\n"
                                "    name: \"hello\n"
                                "  *job_id : world\"\n"
                                "    steps:\n"
                                "      - run: python tests/run_offline.py\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('serial', 'python tests/run_offline.py')])
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &job_id other\n"
                            "jobs:\n"
                            " &jobs_anchor\n"
                            "  serial:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  *job_id : {steps: [{run: python tests/test_tools.py}]}\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &id serial\n"
                            "jobs:\n  offline:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  ? *id\n"
                            "  :\n"
                            "    steps:\n"
                            "      - run: echo hello\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("name: &field steps\n"
                            "jobs:\n  offline:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  other:\n"
                            "    *field : [{\"run\": \"python tests/test_example.py\"}]\n")
        steps = _workflow_steps("jobs:\n    offline:\n"
                                "        steps:\n"
                                "            - run: python tests/run_offline.py\n"
                                "    other:\n"
                                "        steps:\n"
                                "            - run: python tests/test_tools.py\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/run_offline.py'),
                          ('other', 'python tests/test_tools.py')])
        with self.assertRaisesRegex(ValueError, 'unsupported alias job value'):
            _workflow_steps("jobs:\n  other:\n    *job_def # reuse\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &id serial\n"
                            "jobs:\n  offline:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  ? *id # comment\n"
                            "  :\n"
                            "    steps:\n"
                            "      - run: echo hello\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("name: &field steps\n"
                            "jobs:\n  other:\n"
                            "    ? *field # comment\n"
                            "    : [{run: 'python tests/test_example.py'}]\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &id other\n"
                            "jobs:\n"
                            "  ?\n"
                            "    *id\n"
                            "  :\n"
                            "    steps: []\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("name: &field steps\n"
                            "jobs:\n  other:\n"
                            "    ? # key follows\n"
                            "      *field\n"
                            "    : [{run: 'python tests/test_example.py'}]\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("name: &field steps\n"
                            "jobs:\n  offline:\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  other:\n"
                            "    *field :\n"
                            "      - name: suite\n"
                            "        \"run\": python tests/test_example.py\n")
        steps = _workflow_steps("name: &field steps\n"
                                "jobs:\n  offline:\n"
                                "    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "  other:\n"
                                "    steps:\n"
                                "      - name: suite\n"
                                "        \"run\": python tests/test_example.py\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/run_offline.py'),
                          ('other', 'python tests/test_example.py')])
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("jobs:\n  offline: {steps: [{run: 'python tests/run_offline.py'}]}\n"
                            "  other: {*field : [{\"run\": \"python tests/test_example.py\"}]}\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias field key'):
            _workflow_steps("jobs:\n  other: {? *field : [{run: python tests/test_example.py}]}\n")
        steps = _workflow_steps("jobs:\n  other:\n"
                                "    ?\n"
                                "      'steps'\n"
                                "    :\n"
                                "      - run: echo ok\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('other', 'echo ok')])
        steps = _workflow_steps("jobs:\n  other:\n"
                                "    ?\n"
                                "      steps\n"
                                "    :\n"
                                "      - run: echo ok\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('other', 'echo ok')])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: 'check\n"
                                "        *run_key : literal text'\n"
                                "        run: echo ok\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'echo ok')])
        with self.assertRaisesRegex(ValueError, 'unsupported alias key in step mapping: \\*run_key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - name: check\n"
                            "        *run_key : python tests/test_example.py\n")
        with self.assertRaisesRegex(ValueError, 'unsupported alias job key'):
            _workflow_steps("name: &job_id other\n"
                            "on: push\n"
                            "jobs:\n  serial:\n"
                            "    name: \"hello\n"
                            " world\"\n"
                            "    steps:\n"
                            "      - run: python tests/run_offline.py\n"
                            "  *job_id : {runs-on: ubuntu-latest, steps: [{\"run\": python tests/test_tools.py}]}\n")
        steps = _workflow_steps("jobs:\n  other: {steps: [{run: 'python tests/run_offline.py'}]}\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('other', 'python tests/run_offline.py')])
        steps = _workflow_steps("jobs: {offline: {steps: [{run: 'python tests/run_offline.py'}]}}\n")
        self.assertEqual([(step['job'], step['run']) for step in steps],
                         [('offline', 'python tests/run_offline.py')])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: &label label\n"
                                "        run: echo first\n"
                                "        env: {*label:\"[\"}\n"
                                "      - run: python tests/ci_equivalence.py --inventory-only\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first', 'python tests/ci_equivalence.py --inventory-only'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name: &label label\n"
                                "        run: echo first\n"
                                "        env: {*label:\"[\"}\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - {run: echo first, env: {*label:'['}}\n"
                                "      - run: echo two\n")
        self.assertEqual([step['run'] for step in steps], ['echo first', 'echo two'])
        for indicator in ('|', '>'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - name: first\n        with:\n          ?\n"
                                    "           " + indicator + "\n           '\n"
                                    "          : value\n        run: echo first\n"
                                    "      - run: echo second\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo first', 'echo second'], indicator)
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name: first\n        with:\n          ?\n"
                                "           |\n           '\n"
                                "          : value\n        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name:\n          hello\n          ' [\n"
                                "        run: echo first\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - name: \"first\n        line\"\n"
                                "        run: |\n          echo [\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo [',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - name: demo\n"
                                "        run: \"echo\n      - ; python tests/run_offline.py --controls ci/alternate.json\"\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo - ; python tests/run_offline.py --controls ci/alternate.json'])
        for form in ("jobs:\n  offline:\n    steps:\n      - !\n"
                     "        {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n",
                     "jobs:\n  offline:\n    steps:\n      -\n        !\n"
                     "        {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"):
            steps = _workflow_steps(form)
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/run_offline.py --controls ci/alternate.json'], form)
        for quote in ('"', "'"):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - run: python tests/run_offline.py\n"
                                    "        name: " + quote + "hello\n        # closed" + quote + "\n"
                                    "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/run_offline.py',
                              'python tests/run_offline.py --controls ci/alternate.json'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - {\"name\":\"label[\", run: echo first}\n"
                                "      - run: python tests/ci_equivalence.py --shards-only\n")
        self.assertEqual([step['run'] for step in steps],
                         ['echo first', 'python tests/ci_equivalence.py --shards-only'])
        steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - run: python tests/run_offline.py\n"
                                "      - {\"name\":\"label[\", run: echo first}\n"
                                "      - run: python tests/run_offline.py --controls ci/alternate.json\n")
        self.assertEqual([step['run'] for step in steps],
                         ['python tests/run_offline.py', 'echo first',
                          'python tests/run_offline.py --controls ci/alternate.json'])
        for prop in ('!!str', '&a'):
            steps = _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                    "      - {name: " + prop + " \"[\", run: echo first}\n"
                                    "      - run: python tests/ci_equivalence.py --shards-only\n")
            self.assertEqual([step['run'] for step in steps],
                             ['echo first', 'python tests/ci_equivalence.py --shards-only'], prop)
        for opener in ("|\n                  hello", "hello"):
            case_text = ("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                         "      - name: test\n        env:\n          ? outer\n          : - ?\n"
                         "                " + opener + "\n              : 'not a merge key\n"
                         "        <<: world'\n        run: python tests/ci_equivalence.py --shards-only\n")
            steps = _workflow_steps(case_text)
            self.assertEqual([step['run'] for step in steps],
                             ['python tests/ci_equivalence.py --shards-only'])
        for header in (': |', ':foo: |'):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - extra:\n          " + header + "\n           \"literal\n"
                                "        <<: *defaults\n")
        for scalar in ('foo:|', '-|', '?|'):
            with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
                _workflow_steps("jobs:\n  offline:\n    steps:\n"
                                "      - &defaults {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n"
                                "      - name:\n            " + scalar + "\n           - 'literal\n"
                                "        <<: *defaults\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - <<: *defaults\n        run: python tests/run_offline.py\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - shell: bash\n        <<: *defaults\n        run: python tests/run_offline.py\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      -\n        <<: *defaults\n        run: python tests/run_offline.py\n")
        with self.assertRaisesRegex(ValueError, 'unsupported steps value form'):
            _workflow_steps(good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                                    "    [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]\n"))
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                            "      [{run: 'python tests/run_offline.py --controls ci/alternate.json'}]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        case_text = good + ("  other:\n    runs-on: windows-latest\n"
                            "    steps: [{name: Owner's build, uses: actions/checkout@v4}, "
                            "{run: python tests/run_offline.py --controls ci/alternate.json}]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      -   # note\n        <<: *defaults\n        run: python tests/run_offline.py\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n      - &copy\n"
                            "          <<: *defaults\n          name: copy\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n      -\n"
                            "        &copy\n          <<: *defaults\n          name: copy\n")
        with self.assertRaisesRegex(ValueError, 'unsupported merge key'):
            _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n    steps:\n"
                            "      - &defaults {run: echo inherited}\n      -\n"
                            "          name: 'hello\n        world'\n          <<: *defaults\n")
        steps = _workflow_steps("jobs:\n  offline:\n    steps: [&s {run: echo one}]\n")
        self.assertEqual([step['run'] for step in steps], ['echo one'])
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps: &s [\n"
                            "      {uses: actions/checkout@v4} # {\n"
                            "      , {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n    ]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                            "      &s [\n        {uses: actions/checkout@v4} # {\n"
                            "        , {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n      ]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        for header in ("steps: # comment\n", "steps: &s # comment\n"):
            case_text = good + ("  other:\n    runs-on: windows-latest\n    " + header +
                                "      [\n        {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n      ]\n")
            steps = _workflow_steps(case_text)
            self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                                and '--controls' in step['run'] for step in steps), header)
        steps = _workflow_steps("jobs:\n  offline:\n    steps: [run: echo one]\n")
        self.assertEqual([step['run'] for step in steps], ['echo one'])
        for form in ("jobs:\n  offline:\n    steps:\n      &registered\n      - run: echo ok\n",
                     "jobs:\n  offline:\n    steps: &registered\n      - run: echo ok\n"):
            steps = _workflow_steps(form)
            self.assertEqual([step['run'] for step in steps], ['echo ok'], form)
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                            "      [\n        {name: 'a\n        # b', run: 'python tests/run_offline.py --controls ci/alternate.json'},\n"
                            "        {uses: actions/checkout@v4, name: Owner's}\n      ]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n"
                                "    steps: [{run: 'echo #x'}]\n")
        self.assertEqual([step['run'] for step in steps], ['echo #x'])
        for tag in ('!<tag:example.com:foo[>', '!<tag:example.com:a,b>'):
            case_text = good + ("  other:\n    runs-on: windows-latest\n"
                                "    steps: [" + tag + " {uses: actions/checkout@v4}, "
                                "{run: python tests/run_offline.py --controls ci/alternate.json}]\n")
            steps = _workflow_steps(case_text)
            self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                                and '--controls' in step['run'] for step in steps), tag)
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n"
                                "    steps: &s [{run: 'echo ok'}]\n")
        self.assertEqual([step['run'] for step in steps], ['echo ok'])
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                            "      [\n        {uses: actions/checkout@v4} # {\n"
                            "        , {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n      ]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        case_text = good + ("  other:\n    runs-on: windows-latest\n    steps:\n"
                            "      [\n        {name: 'build\n          - release',\n"
                            "         uses: actions/checkout@v4},\n"
                            "        {run: 'python tests/run_offline.py --controls ci/alternate.json'}\n      ]\n")
        steps = _workflow_steps(case_text)
        self.assertTrue(any(step['job'] == 'other' and _is_executor(step['run'])
                            and '--controls' in step['run'] for step in steps))
        with self.assertRaisesRegex(ValueError, 'unsupported flow step form'):
            _workflow_steps("jobs:\n  offline:\n    steps: [echo one]\n")
        steps = _workflow_steps("jobs:\n  offline:\n    runs-on: windows-latest\n"
                                "    steps: [{run: 'echo ok'},]\n")
        self.assertEqual(len([step for step in steps if step['job'] == 'offline']), 1)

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
