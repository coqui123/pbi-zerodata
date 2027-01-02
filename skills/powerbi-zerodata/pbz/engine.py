"""Thin wrapper around pbz-engine.exe, the only component allowed to touch a live model.

call(verb, request) sends one JSON request on stdin and returns the engine's single JSON response.
The response is already a closed vocabulary (see engine/CONTRACT.md); this wrapper never adds engine
text of its own. Failures to run the engine collapse to a fixed envelope:

  missing exe / unparseable output -> {"ok": False, "verb": verb, "class": "ENGINE_UNAVAILABLE"}
  nonzero exit status              -> {"ok": False, "verb": verb, "class": "ENGINE_UNAVAILABLE"}
  wall-clock timeout               -> {"ok": False, "verb": verb, "class": "TIMEOUT"}
  request not JSON-serializable    -> {"ok": False, "verb": verb, "class": "BAD_REQUEST"}

Callers pass private_dir (and port for live verbs) in every request themselves.
"""
from __future__ import annotations

import ctypes
import json
import math
import re
import subprocess
from pathlib import Path

if __package__ in (None, ""):  # loaded as a top-level module by engine tests
    import os as _os

    def child_env(base=None, **updates):
        source = _os.environ if base is None else base
        env = {k: v for k, v in source.items()
               if k != "PBZ_UNSAFE" and (_os.name != "nt" or k.upper() != "PBZ_UNSAFE")}
        for k, v in updates.items():
            if k == "PBZ_UNSAFE" or (_os.name == "nt" and k.upper() == "PBZ_UNSAFE"):
                continue
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
        return env
else:
    from .common import child_env

ENGINE_EXE = Path(__file__).resolve().parent.parent / "engine" / "bin" / "pbz-engine.exe"

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_CREATE_SUSPENDED = getattr(subprocess, "CREATE_SUSPENDED", 0x00000004)


def _fail(verb: str, cls: str) -> dict:
    return {"ok": False, "verb": verb, "class": cls}


def _matches(value, schema, defs):
    try:
        _closed(value, schema, defs)
        return True
    except ValueError:
        return False


# S01-6: response-independent schema-support check. The contract schema is
# validated as a whole (document root and every $defs node, referenced or
# not) before any projection, against the context-transition table below.
# Anything outside the supported subset is refused (ENGINE_UNAVAILABLE)
# instead of being silently ignored by the evaluator.
#
# Contexts: PROJECTION (root, $defs values, properties values in projection,
# additionalProperties schema, items, prefixItems elements, union options in
# projection), CONDITION (if and not subtrees), BRANCH (then, else, union
# rest). Transitions: if/not enter CONDITION from any context; then/else
# enter BRANCH from any context; union options inherit the current context
# (BRANCH anyOf options stay BRANCH, BRANCH oneOf is rejected); properties
# values, additionalProperties schema, items and prefixItems enter
# PROJECTION and are only accepted in PROJECTION, except properties in
# CONDITION whose values are CONDITION matchers.
_PROJECTION = "PROJECTION"
_CONDITION = "CONDITION"
_BRANCH = "BRANCH"
_ANNOTATIONS = {"description", "title"}
_ROOT_META = {"$schema", "$id", "$defs"}
_ALLOWED = {
    _PROJECTION: {"$ref", "anyOf", "oneOf", "not", "if", "then", "else", "type",
                  "const", "enum", "minLength", "maxLength", "pattern", "minimum",
                  "maximum", "minProperties", "maxProperties", "required",
                  "properties", "additionalProperties", "minItems", "maxItems",
                  "prefixItems", "items"},
    _CONDITION: {"properties", "required", "const", "enum", "type", "not",
                 "anyOf", "oneOf", "if", "then", "else", "minProperties",
                 "maxProperties"},
    _BRANCH: {"not", "required", "minProperties", "maxProperties", "if",
              "then", "else", "anyOf"},
}
_SCHEMA_TYPES = {"object", "array", "string", "integer", "boolean", "null", "number"}
_REF_RX = re.compile(r"\A#/\$defs/([^/]+)\Z")


def _unsupported():
    raise ValueError("unsupported")


def _json_equal(a, b) -> bool:
    """Recursive JSON equality: numeric equivalence without lossy float
    conversion (Python int/float comparison is exact), bool distinct from
    number at any depth."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if type(a) in (int, float) and type(b) in (int, float):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _valid_json_value(value) -> bool:
    if value is None or isinstance(value, (bool, str, int)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_valid_json_value(v) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _valid_json_value(v)
                   for k, v in value.items())
    return False


def _ref_name(ref, defs) -> str:
    if not isinstance(ref, str):
        _unsupported()
    m = _REF_RX.match(ref)
    if not m or m.group(1) not in defs:
        _unsupported()
    return m.group(1)


def _check_schema(schema, context, defs, visited, root=False):
    if not isinstance(schema, dict):
        _unsupported()
    # Retain strong references: synthesized union-rest dicts are temporaries,
    # and id() reuse after freeing would let a later rest skip validation.
    if any(s is schema and c == context and r == root for s, c, r in visited):
        return
    visited.append((schema, context, root))
    allowed = _ALLOWED[context] | _ANNOTATIONS | (_ROOT_META if root else set())
    if any(k not in allowed for k in schema):
        _unsupported()
    if "anyOf" in schema and "oneOf" in schema:
        _unsupported()
    if ("then" in schema or "else" in schema) and "if" not in schema:
        _unsupported()
    meta = _ROOT_META if root else set()
    if "$ref" in schema:
        if set(schema) - {"$ref"} - _ANNOTATIONS - meta:
            _unsupported()
        _check_schema(defs[_ref_name(schema["$ref"], defs)], _PROJECTION,
                      defs, visited)
        return
    union = "anyOf" if "anyOf" in schema else "oneOf" if "oneOf" in schema else None
    if union is not None:
        options = schema[union]
        if not isinstance(options, list) or not options:
            _unsupported()
        for option in options:
            _check_schema(option, context, defs, visited)
        # Union rest (siblings other than the union key, annotations and, at
        # the document root, metadata) is a BRANCH matcher against the
        # original value; projection-bearing rest is refused here.
        rest = {k: v for k, v in schema.items()
                if k != union and k not in _ANNOTATIONS and k not in meta}
        if rest:
            _check_schema(rest, _BRANCH, defs, visited)
        return
    for kw, val in schema.items():
        if kw in _ANNOTATIONS or kw in meta:
            continue
        if kw == "type":
            types = [val] if isinstance(val, str) else val
            if (not isinstance(types, list) or not types
                    or any(not isinstance(t, str) or t not in _SCHEMA_TYPES for t in types)
                    or len(set(types)) != len(types)):
                _unsupported()
        elif kw == "required":
            if (not isinstance(val, list)
                    or any(not isinstance(r, str) for r in val)
                    or len(set(val)) != len(val)):
                _unsupported()
        elif kw == "const":
            if not _valid_json_value(val):
                _unsupported()
        elif kw == "enum":
            if not isinstance(val, list) or not val:
                _unsupported()
            if any(not _valid_json_value(v) for v in val):
                _unsupported()
            for i in range(len(val)):
                if any(_json_equal(val[i], val[j]) for j in range(i + 1, len(val))):
                    _unsupported()
        elif kw in ("minimum", "maximum"):
            if isinstance(val, bool) or type(val) not in (int, float):
                _unsupported()
            if isinstance(val, float) and not math.isfinite(val):
                _unsupported()
        elif kw in ("minLength", "maxLength", "minItems", "maxItems",
                    "minProperties", "maxProperties"):
            if type(val) is not int or val < 0:
                _unsupported()
        elif kw == "pattern":
            if not isinstance(val, str):
                _unsupported()
            try:
                re.compile(val)
            except (re.error, OverflowError):
                _unsupported()
        elif kw == "properties":
            if not isinstance(val, dict):
                _unsupported()
            child = _CONDITION if context == _CONDITION else _PROJECTION
            for sub in val.values():
                _check_schema(sub, child, defs, visited)
        elif kw == "additionalProperties":
            if isinstance(val, bool):
                pass
            elif isinstance(val, dict):
                _check_schema(val, _PROJECTION, defs, visited)
            else:
                _unsupported()
        elif kw == "items":
            _check_schema(val, _PROJECTION, defs, visited)
        elif kw == "prefixItems":
            if not isinstance(val, list) or not val:
                _unsupported()
            for sub in val:
                _check_schema(sub, _PROJECTION, defs, visited)
        elif kw in ("if", "not"):
            _check_schema(val, _CONDITION, defs, visited)
        elif kw in ("then", "else"):
            _check_schema(val, _BRANCH, defs, visited)
        else:  # pragma: no cover - allowed-key check above is exhaustive
            _unsupported()


def _ref_targets(schema, context, defs, out):
    """$ref targets reachable without passing a consuming location
    (properties value in PROJECTION, additionalProperties schema, items,
    prefixItems). Non-consuming locations are $ref itself, if/not/then/else,
    union options and union rest."""
    if not isinstance(schema, dict):
        return
    if "$ref" in schema:
        out.add(_ref_name(schema["$ref"], defs))
        return
    union = "anyOf" if "anyOf" in schema else "oneOf" if "oneOf" in schema else None
    if union is not None:
        for option in schema.get(union) or []:
            _ref_targets(option, context, defs, out)
        rest = {k: v for k, v in schema.items()
                if k != union and k not in _ANNOTATIONS and k not in _ROOT_META}
        if rest:
            _ref_targets(rest, _BRANCH, defs, out)
        return
    for kw, val in schema.items():
        if kw in ("if", "not"):
            _ref_targets(val, _CONDITION, defs, out)
        elif kw in ("then", "else"):
            _ref_targets(val, _BRANCH, defs, out)
        elif kw == "properties" and context == _CONDITION and isinstance(val, dict):
            for sub in val.values():
                _ref_targets(sub, _CONDITION, defs, out)
        # properties in PROJECTION, additionalProperties, items and
        # prefixItems consume a level of the value: cycles through them
        # terminate on finite responses and are accepted.


def _check_document(schema):
    if not isinstance(schema, dict):
        _unsupported()
    defs = schema.get("$defs")
    if not isinstance(defs, dict) or any(not isinstance(n, dict) for n in defs.values()):
        _unsupported()
    for kw in ("$schema", "$id"):
        if kw in schema and not isinstance(schema[kw], str):
            _unsupported()
    visited = []
    _check_schema(schema, _PROJECTION, defs, visited, root=True)
    for node in defs.values():
        _check_schema(node, _PROJECTION, defs, visited)
    # A $ref cycle that never passes a consuming location can never
    # terminate; reject it with a 3-colour DFS over the def graph, separate
    # from the memoized structure check so a def first reached through a
    # consuming edge cannot mask a non-consuming cycle.
    edges = {}
    for name, node in defs.items():
        targets = set()
        _ref_targets(node, _PROJECTION, defs, targets)
        edges[name] = targets
    color = {}  # absent white, 1 grey (on stack), 2 black (done)
    for start in edges:
        if color.get(start):
            continue
        stack = [(start, iter(sorted(edges[start])))]
        color[start] = 1
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if color.get(nxt) == 1:
                    _unsupported()
                if not color.get(nxt):
                    color[nxt] = 1
                    stack.append((nxt, iter(sorted(edges.get(nxt, ())))))
                    advanced = True
                    break
            if not advanced:
                color[node] = 2
                stack.pop()
    return defs


def _resolve(schema, defs):
    seen = set()
    while isinstance(schema, dict) and "$ref" in schema:
        if id(schema) in seen:
            raise ValueError("union")
        seen.add(id(schema))
        schema = defs[_ref_name(schema["$ref"], defs)]
    return schema


def _closed(value, schema, defs):
    """Project unknown keys recursively; reject wrong types on known keys.
    The schema has passed _check_document; anything unexpected still
    refuses closed."""
    if not isinstance(schema, dict):
        raise ValueError("unsupported")
    if type(value) is float and not math.isfinite(value):
        raise ValueError("number")
    if any(k not in _ALLOWED[_PROJECTION] | _ANNOTATIONS | _ROOT_META for k in schema):
        raise ValueError("unsupported")
    if "$ref" in schema:
        return _closed(value, defs[_ref_name(schema["$ref"], defs)], defs)
    if "anyOf" in schema and "oneOf" in schema:
        raise ValueError("unsupported")
    union = "anyOf" if "anyOf" in schema else "oneOf" if "oneOf" in schema else None
    if union is not None:
        rest = {k: v for k, v in schema.items()
                if k != union and k not in _ANNOTATIONS and k not in _ROOT_META}
        if rest:
            _closed(value, rest, defs)  # BRANCH matcher on the original value
        matched = []
        for option in schema[union]:
            if union == "oneOf" and isinstance(value, dict):
                # Exactness sees through $ref options: a closed option does
                # not match a value carrying keys it does not declare.
                resolved = _resolve(option, defs)
                if isinstance(resolved, dict):
                    if (resolved.get("additionalProperties") is False
                            and "properties" in resolved
                            and any(k not in resolved["properties"] for k in value)):
                        continue
                    if any(k not in value for k in resolved.get("required", [])):
                        continue
            try:
                matched.append(_closed(value, option, defs))
            except ValueError:
                pass
            if union == "anyOf" and matched:
                break  # anyOf keeps first-success evaluation, as before
        if union == "oneOf" and len(matched) != 1:
            raise ValueError("union")
        if not matched:
            raise ValueError("union")
        return matched[0]
    if "not" in schema and _matches(value, schema["not"], defs):
        raise ValueError("not")
    if "if" in schema:
        branch = "then" if _matches(value, schema["if"], defs) else "else"
        if branch in schema:
            _closed(value, schema[branch], defs)
    elif "then" in schema or "else" in schema:
        raise ValueError("unsupported")
    typ = schema.get("type")
    if typ is not None:
        types = [typ] if isinstance(typ, str) else typ
        if not any(_type_matches(value, t) for t in types):
            raise ValueError("type")
    if "const" in schema and not _json_equal(value, schema["const"]):
        raise ValueError("const")
    if "enum" in schema and not any(_json_equal(value, v) for v in schema["enum"]):
        raise ValueError("enum")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
            raise ValueError("length")
        if "pattern" in schema:
            try:
                matched = re.fullmatch(schema["pattern"], value)
            except (re.error, OverflowError):
                raise ValueError("pattern") from None
            if not matched:
                raise ValueError("pattern")
    if type(value) in (int, float):
        # Integer-safe: int bounds and values compare exactly, never via float.
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError("range")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValueError("range")
    if isinstance(value, dict):
        # Cardinality counts every key of the original value, declared or not.
        if len(value) < schema.get("minProperties", 0) \
                or len(value) > schema.get("maxProperties", len(value)):
            raise ValueError("properties")
        if any(k not in value for k in schema.get("required", [])):
            raise ValueError("required")
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", False)
        return {k: _closed(v, properties[k] if k in properties else extra, defs)
                for k, v in value.items() if k in properties or isinstance(extra, dict)}
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
            raise ValueError("items")
        prefix = schema.get("prefixItems", [])
        return [_closed(v, prefix[i] if i < len(prefix) else schema.get("items", {}), defs)
                for i, v in enumerate(value)]
    return value


def _type_matches(value, typ) -> bool:
    if typ == "object":
        return isinstance(value, dict)
    if typ == "array":
        return isinstance(value, list)
    if typ == "string":
        return isinstance(value, str)
    if typ == "integer":
        return type(value) is int
    if typ == "boolean":
        return type(value) is bool
    if typ == "null":
        return value is None
    if typ == "number":
        return type(value) in (int, float) and (
            type(value) is int or math.isfinite(value))
    raise ValueError("unsupported")


_contract_cache = None
_MISSING_VERB = object()


def _contract_defs(*, include_index=False):
    global _contract_cache
    path = (Path(__file__).resolve().parent.parent / "engine" / "contract.schema.json").resolve()
    stamp = path.stat()
    key = (path, stamp.st_mtime_ns, stamp.st_size)
    reader = Path.read_text
    cached = _contract_cache
    # A replacement reader can provide a different document for the same file.
    if cached is not None and cached[0] == key and cached[1] is reader:
        # Access can change without changing the cache key.
        with path.open():
            return cached[2:] if include_index else cached[2]
    defs = _check_document(json.loads(reader(path)))
    by_verb = {}
    for node in defs.values():
        const = node.get("properties", {}).get("verb", {}).get("const")
        if not isinstance(const, (dict, list)):
            by_verb.setdefault(const, node)
    _contract_cache = (key, reader, defs, by_verb)
    return (defs, by_verb) if include_index else defs


def _contract_entry():
    return _contract_defs(include_index=True)


def _contract_project(verb, response):
    defs, by_verb = _contract_entry()
    if not isinstance(response, dict):
        raise ValueError("response")
    if response.get("ok") is False:
        if isinstance(response.get("verb"), str) and response["verb"] != verb:
            raise ValueError("verb")
        failure = defs.get("failure")
        if failure is None:
            raise ValueError("definitions")
        return _closed(response, failure, defs)
    try:
        node = by_verb.get(verb, _MISSING_VERB)
    except TypeError:
        raise ValueError("verb") from None
    if node is _MISSING_VERB:
        raise ValueError("verb")
    return _closed(response, node, defs)


_TYPES = {"string", "int64", "double", "dateTime", "decimal", "boolean", "binary", "variant", "unknown"}
_COUNTS = {"0", "1-9", "10-99", "100-999", "1k-9k", "10k+"}
_SHARES = {"none", "<1%", "1-10%", "10-50%", ">50%"}
_YEAR_SPANS = {"none", "1", "2-5", "6-10", "11-25", "26-50", "51+"}


def _probe(response, request):
    """Project probe fields. The effective tier arrives in request.disclosure,
    supplied by checks.probe from the workspace policy.
    """
    if request is None:
        request = {}
    if not isinstance(request, dict) or not isinstance(response, dict):
        return _fail("probe", "ENGINE_UNAVAILABLE")
    strict = request.get("disclosure", "shape") != "shape"
    if response.get("verb") != "probe":
        return _fail("probe", "ENGINE_UNAVAILABLE")
    table = request.get("table")
    names = request.get("columns", [])
    if (not isinstance(table, str) or type(response.get("table")) is not str
            or response["table"].casefold() != table.casefold() or not isinstance(names, list)):
        return _fail("probe", "ENGINE_UNAVAILABLE")
    # Requests may use bare names or fully qualified DAX column references.
    allowed = set()
    for name in names:
        if isinstance(name, str):
            ref = re.fullmatch(r"(?:'((?:[^']|'')+)'|([^\[\]]+))\[((?:[^\]]|\]\])+)\]", name)
            if ref:
                owner = (ref[1].replace("''", "'") if ref[1] else ref[2]).strip()
                if owner.casefold() != table.casefold():
                    continue
                name = ref[3].replace("]]", "]")
            allowed.add(name.casefold())
    out = {"ok": True, "verb": "probe", "table": table, "columns": []}
    if type(response.get("columns")) is not list:
        return _fail("probe", "ENGINE_UNAVAILABLE")
    if "rows_bucket" in response:
        if type(response["rows_bucket"]) is not str or response["rows_bucket"] not in _COUNTS:
            return _fail("probe", "ENGINE_UNAVAILABLE")
        if not strict:
            out["rows_bucket"] = response["rows_bucket"]
    for col in response["columns"]:
        if not isinstance(col, dict):
            return _fail("probe", "ENGINE_UNAVAILABLE")
        if type(col.get("column")) is not str or col["column"].casefold() not in allowed:
            continue
        if type(col.get("type")) is not str or col["type"] not in _TYPES:
            continue
        clean = {"column": col["column"], "type": col["type"]}
        valid = True
        for key in ("has_blanks", "has_negatives", "has_future_dates", "blank_bucket", "card_bucket"):
            if key not in col:
                continue
            value = col[key]
            choices = _SHARES if key == "blank_bucket" else _COUNTS
            if (type(value) is not bool if key.startswith("has_") else
                    type(value) is not str or value not in choices):
                valid = False
                break
            if not strict or not key.endswith("_bucket"):
                clean[key] = value
        if valid and "year_span_bucket" in col:
            bucket = col["year_span_bucket"]
            if col["type"] != "dateTime" or type(bucket) is not str or bucket not in _YEAR_SPANS:
                continue
            if not strict:
                clean["year_span_bucket"] = bucket
        if valid:
            out["columns"].append(clean)
    return out


def _project(verb: str, response: dict, request: dict | None = None) -> dict:
    """Select the requested verb schema, drop unknown keys, and reject malformed known values."""
    try:
        if verb == "probe" and isinstance(response, dict) and response.get("ok") is True:
            _contract_defs()
            return _probe(response, request)
        return _contract_project(verb, response)
    except (ValueError, TypeError, RecursionError, OSError, KeyError, AttributeError):
        return _fail(verb, "ENGINE_UNAVAILABLE")


_CLEANUP_WAIT = 5


def create_kill_on_close_job():
    from ctypes import wintypes as w
    from .common import PbzError

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
            ("flags", w.DWORD), ("min_working_set", ctypes.c_size_t),
            ("max_working_set", ctypes.c_size_t), ("active_processes", w.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", w.DWORD),
            ("scheduling", w.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("basic", BasicLimits), ("io_counters", ctypes.c_uint64 * 6),
            ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
            ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateJobObjectW
    create.argtypes = [ctypes.c_void_p, w.LPCWSTR]
    create.restype = w.HANDLE
    job = create(None, None)
    if not job:
        raise PbzError("ENGINE_UNAVAILABLE")
    limits = ExtendedLimits()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    configure = kernel.SetInformationJobObject
    configure.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    configure.restype = w.BOOL
    try:
        if not configure(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise PbzError("ENGINE_UNAVAILABLE")
    except BaseException:
        kernel.CloseHandle(ctypes.c_void_p(job))
        raise
    return job


def _terminate_and_wait(child):
    for _ in range(2):
        try:
            child.kill()
            child.wait(timeout=_CLEANUP_WAIT)
            return True
        except Exception:
            pass
    return False


def _run_inheriting(argv, payload, timeout, options, pass_fds, handles, job):
    child = None
    phase = "setup"
    try:
        if handles or job is not None:
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        if handles:
            startup = subprocess.STARTUPINFO()
            startup.lpAttributeList = {"handle_list": list(handles)}
            options.update(startupinfo=startup, close_fds=True)
            get_flags = kernel.GetHandleInformation
            get_flags.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
            get_flags.restype = ctypes.c_int
            toggle = kernel.SetHandleInformation
            toggle.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
            toggle.restype = ctypes.c_int

            recorded_flags = []
            for handle in startup.lpAttributeList["handle_list"]:
                flags = ctypes.c_ulong()
                if not get_flags(handle, ctypes.byref(flags)):
                    raise ctypes.WinError(ctypes.get_last_error())
                recorded_flags.append((handle, flags.value))

            def restore_inherit_flags():
                first_error = None
                for handle, flags in recorded_flags:
                    try:
                        if not toggle(handle, 1, flags & 1):
                            raise ctypes.WinError(ctypes.get_last_error())
                    except Exception as error:
                        if first_error is None:
                            first_error = error
                if first_error is not None:
                    raise first_error
        elif pass_fds:
            options["pass_fds"] = pass_fds

        if job is not None:
            options["creationflags"] = options.get("creationflags", 0) | _CREATE_SUSPENDED

        try:
            if handles:
                for handle, _ in recorded_flags:
                    if not toggle(handle, 1, 1):
                        raise ctypes.WinError(ctypes.get_last_error())
            phase = "spawn"
            child = subprocess.Popen(argv, stdin=subprocess.PIPE, **options)
        finally:
            if handles:
                previous_phase = phase
                phase = "clear"
                restore_inherit_flags()
                phase = previous_phase

        phase = "assign"
        if job is not None:
            assign = kernel.AssignProcessToJobObject
            assign.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            assign.restype = ctypes.c_int
            if not assign(job, int(child._handle)):
                raise ctypes.WinError(ctypes.get_last_error())
            ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
            resume = ntdll.NtResumeProcess
            resume.argtypes = [ctypes.c_void_p]
            resume.restype = ctypes.c_long
            status = resume(ctypes.c_void_p(int(child._handle)))
            if isinstance(status, int) and status < 0:
                raise OSError(f"NtResumeProcess failed with status {status}")
        phase = "communicate"
        stdout, _ = child.communicate(payload, timeout=timeout)
        # S01-8: the engine exits 0 whenever it emits (ok true or false), so
        # a nonzero exit overrides any parsed envelope; payload_state is
        # preserved for the caller.
        if isinstance(child.returncode, int) and child.returncode != 0:
            return None, "ENGINE_UNAVAILABLE", "may_have_been_sent"
        return stdout, None, "may_have_been_sent"
    except BaseException as error:
        confirmed = True
        if child is not None:
            try:
                confirmed = _terminate_and_wait(child)
            finally:
                if child.stdin is not None:
                    try:
                        child.stdin.close()
                    except OSError:
                        pass
                # S01-5: closing stdout while a communicate reader thread
                # may still be blocked on the pipe (unconfirmed child)
                # can itself block; only close when no reader can be
                # active or termination is confirmed.
                if child.stdout is not None and (confirmed or phase != "communicate"):
                    try:
                        child.stdout.close()
                    except OSError:
                        pass
                if phase == "clear":
                    try:
                        restore_inherit_flags()
                    except Exception:
                        pass
        if not isinstance(error, Exception):
            raise
        if phase in ("setup", "clear"):
            cls = "OTHER"
        elif isinstance(error, subprocess.TimeoutExpired):
            cls = "TIMEOUT"
        elif isinstance(error, OSError) or phase == "assign":
            cls = "ENGINE_UNAVAILABLE"
        elif confirmed:
            raise
        else:
            cls = "OTHER"
        state = "may_have_been_sent" if phase == "communicate" else "not_sent"
        return None, cls, state if confirmed else "unconfirmed"


def call(verb: str, request: dict, timeout: float = 120, *,
         pass_fds=(), inherit_handles=(), kill_on_close_job=None) -> dict:
    """Run the engine with a JSON request and project its response."""
    inheriting = bool(pass_fds or inherit_handles or kill_on_close_job is not None)
    state = "not_sent"

    def finish(result):
        if inheriting:
            result["payload_state"] = state
        return result

    # S01-7: request shape precedes exe availability. None is {} (supported);
    # any other non-dict is BAD_REQUEST before the exe check and any launch.
    if request is None:
        request = {}
    elif not isinstance(request, dict):
        return finish(_fail(verb, "BAD_REQUEST"))
    exe = Path(ENGINE_EXE)
    if not exe.is_file():
        return finish(_fail(verb, "ENGINE_UNAVAILABLE"))
    try:
        payload = json.dumps(request, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        # S01-2: deeply nested requests raise RecursionError from dumps.
        # Serialization stays after the exe check, as before.
        return finish(_fail(verb, "BAD_REQUEST"))
    argv = [str(exe), verb]
    options = dict(stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                   cwd=str(exe.parent), creationflags=_CREATE_NO_WINDOW, env=child_env())
    if inheriting:
        stdout, failure, state = _run_inheriting(
            argv, payload, timeout, options, pass_fds, inherit_handles, kill_on_close_job)
        if failure:
            return finish(_fail(verb, failure))
    else:
        try:
            completed = subprocess.run(argv, input=payload, timeout=timeout, **options)
            # S01-8: nonzero exit overrides any parsed envelope, ok true or false.
            if isinstance(completed.returncode, int) and completed.returncode != 0:
                return _fail(verb, "ENGINE_UNAVAILABLE")
            stdout = completed.stdout
        except subprocess.TimeoutExpired:
            return _fail(verb, "TIMEOUT")
        except OSError:
            return _fail(verb, "ENGINE_UNAVAILABLE")
    try:
        response = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return finish(_fail(verb, "ENGINE_UNAVAILABLE"))
    if not isinstance(response, dict) or not isinstance(response.get("ok"), bool):
        return finish(_fail(verb, "ENGINE_UNAVAILABLE"))
    return finish(_project(verb, response, request))
