"""Round 18 Item 1: mirror readers go through open_mirror_file_readonly.
Run: python tests/test_mirror_reader_links.py
"""
from __future__ import annotations

import ast
import collections
import errno
import io
import json
import os
import sys
import tempfile
import textwrap
import tokenize
import types
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz.common import PbzError, _contained, open_mirror_file_readonly, read_checked  # noqa: E402

_HARDLINK_CAPABILITY_ERRNOS = {errno.EPERM, errno.EXDEV, errno.EMLINK, errno.ENOSYS, errno.EOPNOTSUPP}


def _hardlink(tc, src, dst):
    """Create a hardlink, skipping only when the filesystem cannot hardlink at all.

    A missing source or an occupied destination is a fixture failure and
    propagates; only capability errors (or no os.link at all) skip.
    """
    try:
        os.link(src, dst)
    except NotImplementedError:
        tc.skipTest("hardlinks unavailable")
    except OSError as exc:
        if exc.errno in _HARDLINK_CAPABILITY_ERRNOS:
            tc.skipTest("hardlinks unavailable")
        raise

# Committed inventory of mirror readers. Every entry names a GATED or SCANNED_EXTRA module; GATED call sites
# must use the helper. pbz modules with no mirror file read are listed in NON_READER_MODULES instead.
READER_INVENTORY = [
    "pbz/interactiontest.py:_load_json",
    "pbz/preview.py:_read",
    "pbz/validate.py:field_refs",
    "pbz/describe.py:field_usage",
    "pbz/describe.py:overview",
    "pbz/docs.py:_report.load",
    "pbz/handoff.py:page.json via read_checked",
    "pbz/recipes.py:read_checked",
    "pbz/evidence.py:read_checked",
    "pbz/mirror.py:rebase mine read_text_checked",
    "pbz/synth.py:ownership marker read_text_checked",
    "pbz/freshness.py:compare loads a spec, not mirror JSON",
    "pbz/filters.py:_load_page",
    "pbz/layout.py:_load",
    "pbz/style.py:page and visual JSON",
    "pbz/a11y.py:_require_json",
    "pbz/author.py:page and visual JSON",
    "pbz/smoke.py:_read_pbir",
    "pbz/images.py:_load",
    "pbz/repair.py:_load",
    "pbz/components.py:_load",
    "pbz/pbircheck.py:_load",
    "pbz/visuals.py:visual.json",
    "pbz/bookmarks.py:bookmark JSON",
    "pbz/suggest.py:report files",
    "pbz/usage.py:_report",
    "pbz/consolidate.py:_implicit_visuals",
    "pbz/bpa.py:_load_report read_text_checked",
    "pbz/calendars.py:add_calendar/set_kpi",
    "pbz/daxfmt.py:run",
    "pbz/fix.py:run",
    "pbz/governance.py:culture and perspective reads",
    "pbz/modeling.py:compat and function reads",
    "pbz/move.py:plan_pbir/move_measure",
    "pbz/pa.py:_visuals open_mirror_file_readonly",
    "pbz/props.py:run",
    "pbz/refreshpolicy.py:set_policy",
    "pbz/rewrite.py:_write_expr",
    "pbz/scaffold.py:date_table",
    "pbz/scripts.py:apply",
    "pbz/synthtest.py:model_hash",
    "pbz/unused.py:mirror rereads",
]
GATED = {
    "interactiontest.py": "open_mirror_file_readonly",
    "preview.py": "open_mirror_file_readonly",
    "validate.py": "open_mirror_file_readonly",
    "describe.py": "read_text_checked",
    "docs.py": "read_text_checked",
    "filters.py": "read_text_checked",
    "layout.py": "read_definition_text",
    "style.py": "read_definition_text",
    "a11y.py": "read_definition_text",
    "author.py": "read_definition_text",
    "smoke.py": "read_definition_text",
    "images.py": "read_definition_text",
    "repair.py": "read_definition_text",
    "components.py": "read_definition_text",
    "pbircheck.py": "read_definition_text",
    "visuals.py": "read_definition_text",
    "bookmarks.py": "read_definition_text",
    "suggest.py": "read_definition_text",
    "usage.py": "read_definition_text",
    "consolidate.py": "read_definition_text",
    "bpa.py": "read_text_checked",
    "calendars.py": "read_definition_text",
    "daxfmt.py": "read_definition_text",
    "fix.py": "read_definition_text",
    "governance.py": "read_definition_text",
    "modeling.py": "read_definition_text",
    "move.py": "read_definition_text",
    "pa.py": "open_mirror_file_readonly",
    "props.py": "read_definition_text",
    "refreshpolicy.py": "read_definition_text",
    "rewrite.py": "read_definition_text",
    "scaffold.py": "read_definition_text",
    "scripts.py": "read_definition_text",
    "synthtest.py": "read_definition_text",
    "unused.py": "read_definition_text",
}
# Scanned whole-file too (41 scanned modules total with GATED). freshness has no checked-helper call to pin.
SCANNED_EXTRA = {
    "evidence.py": "read_checked",
    "handoff.py": "read_checked",
    "mirror.py": "read_text_checked",
    "recipes.py": "read_checked",
    "synth.py": "read_text_checked",
    "freshness.py": None,
}
# Every other pbz module: no mirror file read. Scanned whole-file with no helper needle, so any new reader hit
# must be added to READER_EXEMPTIONS or the module moved to GATED. filename -> reason
NON_READER_MODULES = {
    "__init__.py": "package marker, no reads",
    "audit.py": "model audit over checked loads, no direct file read",
    "capabilities.py": "closed capability matrix, no file read",
    "changes.py": "snapshot diff over checked loads, no direct file read",
    "checks.py": "private snapshot state and locks only, exact-site exemptions",
    "ciout.py": "CI report formatting, no file read",
    "classify.py": "sensitivity classification, dictionary file exempted",
    "cli.py": "command dispatch, private log and home settings exempted",
    "common.py": "checked reader primitives and generic helpers, exact-site exemptions",
    "consent.py": "user consent source identity-verified, archive member exempted",
    "consumers.py": "registered external consumer files and private registry, exact-site exemptions",
    "control.py": "user spec identity-verified read exempted",
    "daxcatalog.py": "offline DAX catalog in code, no file read",
    "deps.py": "dependency resolution over loaded model, false-positive flag exempted",
    "desktop.py": "Desktop control, engine port file exempted",
    "doctor.py": "diagnostics over private evidence and packaged manifests, exact-site exemptions",
    "dpapi.py": "private key and protected records, link refused first",
    "engdeps.py": "engine dependency compare over checked loads, no direct file read",
    "engine.py": "engine wrapper, packaged contract schema exempted",
    "expand.py": "measure expansion over loaded model, no file read",
    "findreplace.py": "find replace over checked mirror loads, no direct file read",
    "guard.py": "hook guard, policy and script reads exact-site exempted",
    "identity.py": "workspace identity anchors, directory fd exempted",
    "index_store.py": "category index generations via checked paths, no direct flagged read",
    "lexers.py": "DAX and M lexers over supplied text, no file read",
    "lint.py": "model lint over loaded model, no file read",
    "mcp.py": "MCP stdio server, false-positive counters exempted",
    "memory.py": "VertiPaq memory report over engine data, no file read",
    "memscrub.py": "memory note scrub, approved-root identity-verified read exempted",
    "mirror_txn.py": "private transaction journals and locks, exact-site exemptions",
    "mlineage.py": "M lineage over checked mirror loads, no direct file read",
    "outcomes.py": "closed outcome vocabulary, no file read",
    "pathedit.py": "generic mirror visual editing via checked helpers, no flagged read",
    "pbir.py": "PBIR parsing over supplied text, no file read",
    "perf.py": "performance bands, private baseline hash exempted",
    "policy.py": "workspace policy via checked paths, no direct flagged read",
    "relate.py": "relationship edits over checked loads, no direct flagged read",
    "rename.py": "structured rename over checked loads, no direct flagged read",
    "requirements.py": "requirement coverage over private state via checked paths, no flagged read",
    "ruleset.py": "BPA rules subset, user rules file exempted",
    "scan.py": "real workspace inventory, mirror trees pruned, exact-site exemption",
    "schemaversions.py": "schema version inventory in code, no file read",
    "similar.py": "duplicate measure detection over loaded model, no file read",
    "sourceline.py": "source lineage over loaded model, no file read",
    "tmdl.py": "TMDL parser, root=None real model branch exact-site exempted",
    "tokens.py": "tokenization, private locks and directory fd exempted",
    "watch.py": "validation rerun orchestration, no direct file read",
    "zipdash.py": "zip archive builder, self-created temp hash exempted",
}


_FLAGGED_NAMES = frozenset({"open", "fdopen", "read_text", "read_bytes"})
_FLAGGED_ATTRS = frozenset({"open", "fdopen", "read_text", "read_bytes"})
_CHECKED = frozenset({"read_text_checked", "read_definition_text", "read_checked", "open_mirror_file_readonly"})
_WRITE_MODES = frozenset({"w", "wb", "a", "ab", "x", "xb"})
_MODE_CHARS = frozenset("rwxab+t")
_MODULE_RECEIVERS = frozenset({"builtins", "codecs", "io", "os"})
_PATH_CTORS = frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"})


def _new_scope(kind, chain=()):
    return {"kind": kind, "imports": {}, "bound": set(), "modules": set(), "paths": set(), "pathmods": set(), "invalidated": set(),
            "globals": set(), "nonlocals": set(), "chain": tuple(chain)}


def _apply_imports(scope, node):
    """Record import bindings; a flagged mapping is never downgraded to clean."""
    if isinstance(node, ast.ImportFrom):
        for alias in node.names:
            if alias.name == "*":
                for flagged in _FLAGGED_NAMES:
                    scope["imports"][flagged] = flagged
                for local, original in list(scope["imports"].items()):
                    if original is None:
                        scope["imports"][local] = local
                scope["paths"].clear()
                scope["pathmods"].clear()
                continue
            local = alias.asname or alias.name
            scope["paths"].discard(local)
            scope["pathmods"].discard(local)
            if node.module == "pathlib" and node.level == 0 and alias.name in _PATH_CTORS:
                scope["paths"].add(local)
                scope["bound"].add(local)
            elif alias.name in _FLAGGED_NAMES:
                scope["imports"][local] = alias.name
            elif alias.name in _CHECKED:
                if scope["imports"].get(local) == "<deleted-seed>":
                    scope["imports"][local] = None
                else:
                    scope["imports"].setdefault(local, None)
            else:
                scope["bound"].add(local)
                if scope["imports"].get(local, "<absent>") is None:
                    scope["imports"][local] = local
    elif isinstance(node, ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            scope["paths"].discard(local)
            scope["pathmods"].discard(local)
            scope["modules"].add(local)
            scope["bound"].add(local)
            if scope["imports"].get(local, "<absent>") is None:
                scope["imports"][local] = local
            if alias.name == "pathlib":
                scope["pathmods"].add(local)



def _pattern_names(node):
    names = []
    for n in ast.walk(node):
        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            names.append(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            names.append(n.rest)
    return names

def _collect_function_scope(node):
    """Static bindings of a function scope (Python locals are scope-wide)."""
    scope = _new_scope("function")
    args = node.args
    for arg in args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]:
        if arg is not None:
            scope["bound"].add(arg.arg); scope.setdefault("shadowed", set()).add(arg.arg)
    stack = list(node.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope["bound"].add(n.name)
            scope.setdefault("shadowed", set()).add(n.name)
            continue
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            _apply_imports(scope, n)
            for alias in n.names:
                local = alias.asname or alias.name.split(".")[0]
                trusted = (isinstance(n, ast.ImportFrom) and n.module == "pathlib" and n.level == 0
                           and alias.name in _PATH_CTORS) or (isinstance(n, ast.Import) and alias.name == "pathlib")
                if not trusted and alias.name not in _CHECKED:
                    scope.setdefault("shadowed", set()).add(local)
        elif isinstance(n, ast.Global):
            scope["globals"].update(n.names)
        elif isinstance(n, ast.Nonlocal):
            scope["nonlocals"].update(n.names)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            scope["bound"].add(n.id)
            scope.setdefault("shadowed", set()).add(n.id)
            if isinstance(n.ctx, ast.Store):
                scope.setdefault("stored", set()).add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            scope["bound"].add(n.name)
            scope.setdefault("shadowed", set()).add(n.name)
        for pname in _pattern_names(n) if isinstance(n, ast.Match) else ():
            scope["bound"].add(pname)
            scope.setdefault("shadowed", set()).add(pname)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(n))
    for name in scope.get("shadowed", ()):
        if scope["imports"].get(name, "<absent>") is None:
            scope["imports"][name] = name
    scope["paths"] -= scope.get("shadowed", set())
    scope["pathmods"] -= scope.get("shadowed", set())
    for name in scope["globals"] | scope["nonlocals"]:
        if scope["imports"].get(name, "<absent>") is None:
            del scope["imports"][name]
    return scope


def _resolve(name, scopes):
    """Flagged original a name refers to at this point, or None."""
    if any(name in sc.get("invalidated", ()) for sc in scopes):
        return name
    skip_to_module = False
    skip_local = False
    for depth, scope in enumerate(reversed(scopes)):
        if scope["kind"] == "class" and depth:
            continue
        if skip_to_module and scope["kind"] != "module":
            continue
        if skip_local and scope["kind"] == "function" and depth == 0:
            continue
        if name in scope["globals"] or name in scope["nonlocals"]:
            if scope["imports"].get(name) is not None:
                return scope["imports"][name]
            if name in scope["globals"]:
                skip_to_module = True
            else:
                skip_local = True
            continue
        if name in scope["imports"]:
            value = scope["imports"][name]
            if value in ("<deleted>", "<deleted-seed>"):
                if scope["kind"] == "module":
                    return name if name in _FLAGGED_NAMES else None
                continue
            return value
        if name in scope["bound"]:
            if name in _FLAGGED_NAMES or (name in _CHECKED and scope["kind"] == "function") or any(
                    sc["imports"].get(name, "<absent>") is None for sc in scopes):
                return name
            return None
    return name if name in _FLAGGED_NAMES else None


def _receiver_root(node):
    """Root Name id of an Attribute chain, or None if it bottoms out elsewhere."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_module_receiver(name, scopes):
    return name in _MODULE_RECEIVERS or any(name in s["modules"] for s in scopes)


def _mode_flagged(call, index):
    if any(isinstance(a, ast.Starred) for a in call.args[:index + 1]):
        return True
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > index:
        mode = call.args[index]
    if mode is None:
        return True
    return not (isinstance(mode, ast.Constant) and mode.value in _WRITE_MODES)


def _looks_like_mode(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(node.value)
            and set(node.value) <= _MODE_CHARS)


def _provenance(name, scopes, key):
    if any(name in scope.get("invalidated", ()) for scope in scopes):
        return False
    for depth, scope in enumerate(reversed(scopes)):
        if scope["kind"] == "class" and depth:
            continue
        if name in scope.get("invalidated", ()):
            return False
        if name in scope[key]:
            return True
        if name in scope["bound"] or name in scope["imports"]:
            return False
    return False


def _call_callee(call, scopes):
    """Callee label if this call is a flaggable read, else None."""
    func = call.func
    if isinstance(func, ast.Name):
        original = _resolve(func.id, scopes)
        if original is None:
            return None
        if original in ("open", "fdopen") and not _mode_flagged(call, 1):
            return None
        return func.id
    if not isinstance(func, ast.Attribute):
        return None
    if func.attr in _CHECKED:
        root = _receiver_root(func.value)
        if root is None or any(func.attr in sc.get("invalidated", ()) or root in sc.get("stored", ())
                               or root in sc.get("invalidated", ()) for sc in scopes):
            return f"{root or ''}.{func.attr}"
        return None
    if func.attr not in _FLAGGED_ATTRS:
        if any(func.attr in sc.get("invalidated", ()) for sc in scopes):
            receiver = func.value.id if isinstance(func.value, ast.Name) else ""
            return f"{receiver}.{func.attr}"
        return None
    receiver = func.value.id if isinstance(func.value, ast.Name) else ""
    callee = f"{receiver}.{func.attr}"
    if func.attr in ("read_text", "read_bytes") or (func.attr == "open" and receiver == "os"):
        return callee
    if func.attr == "fdopen" or _is_module_receiver(receiver, scopes):
        index = 1
    elif isinstance(func.value, ast.Call) and (
            (isinstance(func.value.func, ast.Name)
             and _provenance(func.value.func.id, scopes, "paths"))
            or (isinstance(func.value.func, ast.Attribute)
                and func.value.func.attr in _PATH_CTORS
                and isinstance(func.value.func.value, ast.Name)
                and _provenance(func.value.func.value.id, scopes, "pathmods"))):
        index = 0 if call.args and _looks_like_mode(call.args[0]) else 1
    else:
        index = 1
    return callee if _mode_flagged(call, index) else None


def _reader_hits(text: str) -> list[tuple]:
    """(qualified_function, callee, discriminator, lineno, marker_exempted) per unchecked read.

    Trust contract: a checked attribute is trusted only on an untainted Name
    or a dotted chain rooted at an untainted Name; a bare checked name is
    trusted when imported as a checked helper and not shadowed, and an
    unresolved bare checked spelling is also accepted by the scanner
    (helper presence in gated modules is asserted separately by
    _calls_helper). Reflection, dynamic access (getattr, globals mutation),
    and reader primitives outside the flagged name set are out of scope for
    this scanner.
    """
    text = textwrap.dedent(text)
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [("<module>", "<syntax-error>", "<no-args>", 0, False)]
    markers = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT and "pbz-allow-open" in tok.string:
                markers.add(tok.start[0])
    except (tokenize.TokenError, SyntaxError):
        markers = set()
    skip = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            skip.add(id(n.func))
        if (isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                and (n.attr in _FLAGGED_ATTRS or n.attr in _CHECKED)):
            skip.add(id(n.value))
    raw = []

    def snapshot(scopes):
        return [{**s, "imports": dict(s["imports"]), "bound": set(s["bound"]),
                 "modules": set(s["modules"]), "paths": set(s["paths"]), "pathmods": set(s["pathmods"])} for s in scopes]

    def apply_bindings(scope, stmt):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope["bound"].add(stmt.name)
            scope["paths"].discard(stmt.name)
            scope["pathmods"].discard(stmt.name)
            if scope["imports"].get(stmt.name, "<absent>") is None:
                scope["imports"][stmt.name] = stmt.name
            return
        if isinstance(stmt, (ast.If, ast.Try, ast.TryStar, ast.Match, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            return  # branch bindings already merged conservatively in visit
        stack = [stmt]
        while stack:
            n = stack.pop()
            if n is not stmt and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                ast.ClassDef, ast.Lambda, ast.ListComp,
                                                ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    scope["bound"].add(n.name)
                continue
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                _apply_imports(scope, n)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del):
                if scope["imports"].get(n.id, "<absent>") is None:
                    scope["imports"][n.id] = "<deleted>"
                scope["bound"].discard(n.id)
                scope["paths"].discard(n.id)
                scope["pathmods"].discard(n.id)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                scope["bound"].add(n.id)
                scope["paths"].discard(n.id)
                scope["pathmods"].discard(n.id)
                if scope["imports"].get(n.id, "<absent>") is None:
                    scope["imports"][n.id] = n.id
            stack.extend(ast.iter_child_nodes(n))

    def merge_routed(scopes):
        for scope in scopes:
            if scope["kind"] == "module":
                for local, original in module_final.items():
                    if original is not None:
                        scope["imports"][local] = original
                    elif scope["imports"].get(local, "<absent>") is None and local in _FLAGGED_NAMES:
                        pass
            if scope["kind"] == "function":
                for local, original in nonlocal_routed.get(scope["chain"], {}).items():
                    scope["imports"][local] = original

    def visit_body(stmts, scopes, chain):
        """Module/class bodies execute in order: bindings apply after their statement."""
        for stmt in stmts:
            visit(stmt, scopes, chain)
            apply_bindings(scopes[-1], stmt)

    def visit(node, scopes, chain):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            header = (node.decorator_list + args.defaults + [d for d in args.kw_defaults if d]
                      + [a.annotation for a in args.posonlyargs + args.args + args.kwonlyargs
                         + [args.vararg, args.kwarg] if a is not None and a.annotation]
                      + ([node.returns] if node.returns else []))
            for expr in header:
                visit(expr, scopes, chain)
            for param in getattr(node, "type_params", []):
                for expr in (getattr(param, "bound", None), getattr(param, "default_value", None)):
                    if expr:
                        visit(expr, scopes, chain)
            inner = snapshot(scopes)
            merge_routed(inner)
            own = _collect_function_scope(node)
            own["chain"] = (scopes[-1]["chain"] if scopes else ()) + ((node.name, id(node)),)
            own["imports"].update(nonlocal_routed.get(own["chain"], {}))
            own["invalidated"].update(nonlocal_invalidated.get(own["chain"], ()))
            inner.append(own)
            for stmt in node.body:
                visit(stmt, inner, chain + [node.name])
            return
        if isinstance(node, ast.ClassDef):
            for expr in node.decorator_list + node.bases + [k.value for k in node.keywords]:
                visit(expr, scopes, chain)
            for param in getattr(node, "type_params", []):
                for expr in (getattr(param, "bound", None), getattr(param, "default_value", None)):
                    if expr:
                        visit(expr, scopes, chain)
            class_scope = _new_scope("class", (scopes[-1]["chain"] if scopes else ()) + ((node.name, id(node)),))
            stack = list(node.body)
            while stack:
                n = stack.pop()
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                if isinstance(n, ast.Global):
                    class_scope["globals"].update(n.names)
                elif isinstance(n, ast.Nonlocal):
                    class_scope["nonlocals"].update(n.names)
                stack.extend(ast.iter_child_nodes(n))
            visit_body(node.body, snapshot(scopes) + [class_scope], chain + [node.name])
            return
        if isinstance(node, ast.Lambda):
            for expr in node.args.defaults + [d for d in node.args.kw_defaults if d]:
                visit(expr, scopes, chain)
            args = node.args
            bound = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs
                     + [args.vararg, args.kwarg] if a is not None}
            scope = _new_scope("function")
            scope["bound"] = bound
            inner = snapshot(scopes)
            merge_routed(inner)
            visit(node.body, inner + [scope], chain)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            scope = _new_scope("function")
            inner = snapshot(scopes) + [scope]
            for index, gen in enumerate(node.generators):
                visit(gen.iter, scopes if index == 0 else inner, chain)
                visit(gen.target, inner, chain)
                scope["bound"] |= {t.id for t in ast.walk(gen.target)
                                    if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)}
                for cond in gen.ifs:
                    visit(cond, inner, chain)
            if isinstance(node, ast.DictComp):
                visit(node.key, inner, chain)
                visit(node.value, inner, chain)
            else:
                visit(node.elt, inner, chain)
            return
        if scopes[-1]["kind"] in ("module", "class") and isinstance(
                node, (ast.If, ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor,
                       ast.While, ast.Match)):
            if isinstance(node, (ast.If, ast.Try, ast.TryStar, ast.Match, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                if isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        visit(item.context_expr, scopes, chain)
                        if item.optional_vars:
                            visit(item.optional_vars, scopes, chain)
                            apply_bindings(scopes[-1], item.optional_vars)
                    parts = [node.body, []]
                elif isinstance(node, ast.If):
                    visit(node.test, scopes, chain)
                    parts = [node.body, node.orelse]
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    visit(node.iter, scopes, chain)
                    visit(node.target, scopes, chain)
                    parts = [node.body, node.orelse, []]
                elif isinstance(node, ast.While):
                    visit(node.test, scopes, chain)
                    seeded = snapshot(scopes)
                    seed = _new_scope("module")
                    stack = list(node.body)
                    while stack:
                        n = stack.pop()
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                          ast.ClassDef, ast.Lambda)):
                            continue
                        if isinstance(n, (ast.Import, ast.ImportFrom)):
                            _apply_imports(seed, n)
                        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del):
                            seed.setdefault("deleted", set()).add(n.id)
                        stack.extend(ast.iter_child_nodes(n))
                    for local, original in seed["imports"].items():
                        if original is not None:
                            seeded[-1]["imports"][local] = original
                    for local in seed.get("deleted", ()):
                        if seeded[-1]["imports"].get(local, "<absent>") is None:
                            seeded[-1]["imports"][local] = "<deleted>"
                    visit(node.test, seeded, chain)
                    parts = [node.body, node.orelse, []]
                elif isinstance(node, (ast.Try, ast.TryStar)):
                    seeded = snapshot(scopes)
                    seed = _new_scope("module")
                    stack = list(node.body)
                    while stack:
                        n = stack.pop()
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                          ast.ClassDef, ast.Lambda)):
                            continue
                        if isinstance(n, (ast.Import, ast.ImportFrom)):
                            _apply_imports(seed, n)
                        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del):
                            seed.setdefault("deleted", set()).add(n.id)
                        stack.extend(ast.iter_child_nodes(n))
                    for local, original in seed["imports"].items():
                        if original is not None:
                            seeded[-1]["imports"][local] = original
                    for local in seed.get("deleted", ()):
                        if seeded[-1]["imports"].get(local, "<absent>") is None:
                            seeded[-1]["imports"][local] = "<deleted>"
                    for handler in node.handlers:
                        if handler.type:
                            visit(handler.type, scopes, chain)
                            visit(handler.type, seeded, chain)
                    parts = [node.body] + [h.body for h in node.handlers] + [node.orelse]
                    handler_names = {id(h.body): h.name for h in node.handlers if h.name}
                else:
                    visit(node.subject, scopes, chain)
                    for case in node.cases:
                        visit(case.pattern, scopes, chain)
                        if case.guard:
                            visit(case.guard, scopes, chain)
                    parts = [case.body for case in node.cases] + [[]]
                branches = []
                handler_names = locals().get("handler_names", {}) if isinstance(node, (ast.Try, ast.TryStar)) else {}
                for part in parts:
                    branch_scopes = snapshot(scopes)
                    if (isinstance(node, (ast.For, ast.AsyncFor, ast.While)) and part in (node.body, node.orelse)) or (isinstance(node, (ast.Try, ast.TryStar)) and part is not node.body):
                        seed = _new_scope("module")
                        stack = list(node.body)
                        while stack:
                            n = stack.pop()
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                              ast.ClassDef, ast.Lambda)):
                                continue
                            if isinstance(n, (ast.Import, ast.ImportFrom)):
                                _apply_imports(seed, n)
                            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del):
                                seed.setdefault("deleted", set()).add(n.id)
                            stack.extend(ast.iter_child_nodes(n))
                        for local, original in seed["imports"].items():
                            if original is not None:
                                branch_scopes[-1]["imports"][local] = original
                        for local in seed.get("deleted", ()):
                            if branch_scopes[-1]["imports"].get(local, "<absent>") is None:
                                branch_scopes[-1]["imports"][local] = "<deleted>"
                    if isinstance(node, (ast.For, ast.AsyncFor)) and part is node.body:
                        apply_bindings(branch_scopes[-1], node.target)
                    visit_body(part, branch_scopes, chain)
                    if isinstance(node, (ast.Try, ast.TryStar)) and id(part) in handler_names:
                        name = handler_names[id(part)]
                        if branch_scopes[-1]["imports"].get(name, "<absent>") is None:
                            branch_scopes[-1]["imports"][name] = "<deleted>"
                    branches.append(branch_scopes[-1])
                incoming = scopes[-1]["imports"]
                names = set(incoming)
                for branch in branches:
                    names |= set(branch["imports"])
                for local in names:
                    values = [branch["imports"].get(local, incoming.get(local, "<absent>"))
                              for branch in branches]
                    flagged = [v for v in values if v not in (None, "<absent>", "<deleted>")]
                    if "<deleted>" in values and not flagged:
                        scopes[-1]["imports"][local] = "<deleted>"
                    elif flagged:
                        scopes[-1]["imports"][local] = flagged[0]
                    elif all(v is None for v in values):
                        scopes[-1]["imports"][local] = None
                    elif local in incoming:
                        scopes[-1]["imports"][local] = incoming[local]
                    else:
                        scopes[-1]["imports"].pop(local, None)
                for key in ("paths", "pathmods"):
                    scopes[-1][key] = set.intersection(*(branch[key] for branch in branches)) if branches else scopes[-1][key]
                if branches:
                    common = set.intersection(*(branch["bound"] for branch in branches))
                    scopes[-1]["bound"] |= common
                for branch in branches:
                    scopes[-1]["modules"] |= branch["modules"]
                if isinstance(node, (ast.Try, ast.TryStar)) and node.finalbody:
                    visit_body(node.finalbody, scopes, chain)
                return
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    visit(child, scopes, chain)
                elif isinstance(child, ast.withitem):
                    visit(child.context_expr, scopes, chain)
                    if child.optional_vars:
                        visit(child.optional_vars, scopes, chain)
                        apply_bindings(scopes[-1], child.optional_vars)
                elif isinstance(child, ast.ExceptHandler):
                    if child.type:
                        visit(child.type, scopes, chain)
                    visit_body(child.body, scopes, chain)
                elif isinstance(child, ast.match_case):
                    visit(child.pattern, scopes, chain)
                    if child.guard:
                        visit(child.guard, scopes, chain)
                    visit_body(child.body, scopes, chain)
                elif isinstance(child, ast.stmt):
                    visit_body([child], scopes, chain)
            return
        qualified = ".".join(chain) or "<module>"
        if isinstance(node, ast.Call):
            callee = _call_callee(node, scopes)
            if callee is not None:
                segment = ast.get_source_segment(text, node.args[0]) if node.args else None
                discriminator = " ".join(segment.split()) if segment else "<no-args>"
                raw.append((qualified, callee, discriminator, node.lineno, id(node)))
        elif (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and id(node) not in skip
              and _resolve(node.id, scopes)):
            raw.append((qualified, node.id, "<bare-reference>", node.lineno, id(node)))
        elif (isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and id(node) not in skip
              and (node.attr in _FLAGGED_ATTRS
                   or any(node.attr in sc.get("invalidated", ()) for sc in scopes)
                   or (node.attr in _CHECKED and (_receiver_root(node.value) is None or any(
                       _receiver_root(node.value) in sc.get("invalidated", ()) for sc in scopes))))):
            receiver = node.value.id if isinstance(node.value, ast.Name) else ""
            raw.append((qualified, f"{receiver}.{node.attr}", "<bare-reference>", node.lineno, id(node)))
        for child in ast.iter_child_nodes(node):
            visit(child, scopes, chain)

    module_scope = _new_scope("module")
    stack = list(tree.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            _apply_imports(module_scope, n)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del):
            module_scope.setdefault("deleted", set()).add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            module_scope.setdefault("deleted", set()).add(n.name)
        stack.extend(ast.iter_child_nodes(n))
    for local in module_scope.get("deleted", ()):
        if module_scope["imports"].get(local, "<absent>") is None:
            module_scope["imports"][local] = "<deleted-seed>"
    module_final = dict(module_scope["imports"])
    nonlocal_routed = {}
    fn_chains = {}
    def _chains(node, chain):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                fn_chains[id(child)] = chain + ((child.name, id(child)),)
                _chains(child, chain + ((child.name, id(child)),))
            else:
                _chains(child, chain)
    _chains(tree, ())
    fn_bound = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = _collect_function_scope(fn)
            fn_bound[fn_chains.get(id(fn), ())] = (scope["bound"] | set(scope["imports"])) - scope["globals"] - scope["nonlocals"]
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        declared_global, declared_nonlocal, fn_scope = set(), set(), _new_scope("function")
        stack = list(fn.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, ast.Global):
                declared_global.update(n.names)
            elif isinstance(n, ast.Nonlocal):
                declared_nonlocal.update(n.names)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                _apply_imports(fn_scope, n)
            stack.extend(ast.iter_child_nodes(n))
        for local in declared_global:
            stack = list(fn.body)
            while stack:
                n = stack.pop()
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del) and n.id == local:
                    if module_final.get(local, "<absent>") in (None, "<deleted-seed>"):
                        module_final[local] = "<deleted>"
                if isinstance(n, ast.ExceptHandler) and n.name == local:
                    if module_final.get(local, "<absent>") in (None, "<deleted-seed>"):
                        module_final[local] = "<deleted>"
                stack.extend(ast.iter_child_nodes(n))
        for local, original in fn_scope["imports"].items():
            if original is None:
                continue
            if local in declared_global:
                module_final[local] = original
            if local in declared_nonlocal:
                chain = fn_chains.get(id(fn), ())
                owner = chain[:-1]
                for depth in range(len(chain) - 1, 0, -1):
                    candidate = chain[:depth]
                    if local in fn_bound.get(candidate, set()):
                        owner = candidate
                        break
                nonlocal_routed.setdefault(owner, {})[local] = original
    for cls in ast.walk(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        declared, declared_nonlocal, cls_scope = set(), set(), _new_scope("class")
        stack = list(cls.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, ast.Global):
                declared.update(n.names)
            elif isinstance(n, ast.Nonlocal):
                declared_nonlocal.update(n.names)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                _apply_imports(cls_scope, n)
            stack.extend(ast.iter_child_nodes(n))
        for local, original in cls_scope["imports"].items():
            if original is not None and local in declared:
                module_final[local] = original
            if original is not None and local in declared_nonlocal:
                chain = fn_chains.get(id(cls), ())
                owner = chain[:-1]
                for depth in range(len(chain) - 1, 0, -1):
                    candidate = chain[:depth]
                    if local in fn_bound.get(candidate, set()):
                        owner = candidate
                        break
                nonlocal_routed.setdefault(owner, {})[local] = original
        for local in declared:
            stack = list(cls.body)
            while stack:
                n = stack.pop()
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del) and n.id == local:
                    if module_final.get(local, "<absent>") in (None, "<deleted-seed>"):
                        module_final[local] = "<deleted>"
                if isinstance(n, ast.ExceptHandler) and n.name == local:
                    if module_final.get(local, "<absent>") in (None, "<deleted-seed>"):
                        module_final[local] = "<deleted>"
                stack.extend(ast.iter_child_nodes(n))
    invalidated = set()
    nonlocal_invalidated = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        declared, declared_nonlocal = set(), set()
        before_invalidated = set(invalidated)
        stack = list(fn.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, ast.Global):
                declared.update(n.names)
            elif isinstance(n, ast.Nonlocal):
                declared_nonlocal.update(n.names)
            stack.extend(ast.iter_child_nodes(n))
        declared |= declared_nonlocal
        if not declared:
            continue
        stack = list(fn.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if n.name in declared:
                    invalidated.add(n.name)
                continue
            if isinstance(n, ast.Lambda):
                continue
            if isinstance(n, ast.ExceptHandler) and n.name in declared:
                invalidated.add(n.name)
            if isinstance(n, ast.Match):
                invalidated.update(p for p in _pattern_names(n) if p in declared)
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for alias in n.names:
                    local = alias.asname or alias.name.split(".")[0]
                    trusted = (isinstance(n, ast.ImportFrom) and n.module == "pathlib" and n.level == 0
                               and alias.name in _PATH_CTORS) or (isinstance(n, ast.Import) and alias.name == "pathlib")
                    if local in declared and not trusted:
                        invalidated.add(local)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id in declared:
                invalidated.add(n.id)
            stack.extend(ast.iter_child_nodes(n))
        for local in declared_nonlocal & (invalidated - before_invalidated):
            chain = fn_chains.get(id(fn), ())
            owner = chain[:-1]
            for depth in range(len(chain) - 1, 0, -1):
                candidate = chain[:depth]
                if local in fn_bound.get(candidate, set()):
                    owner = candidate
                    break
            nonlocal_invalidated.setdefault(owner, set()).add(local)
            invalidated.discard(local)
    trusted_names, untrusted_names = set(), set()
    stack = list(tree.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                untrusted_names.add(n.name)
            continue
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for alias in n.names:
                local = alias.asname or alias.name.split(".")[0]
                trusted = (isinstance(n, ast.ImportFrom) and n.module == "pathlib" and n.level == 0
                           and alias.name in _PATH_CTORS) or (isinstance(n, ast.Import) and alias.name == "pathlib")
                if trusted:
                    trusted_names.add(local)
                elif alias.name not in _CHECKED:
                    untrusted_names.add(local)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            untrusted_names.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            untrusted_names.add(n.name)
        if isinstance(n, ast.Match):
            untrusted_names.update(_pattern_names(n))
        stack.extend(ast.iter_child_nodes(n))
    invalidated |= trusted_names & untrusted_names
    checked_names = {local for local, original in module_scope["imports"].items() if original is None}
    invalidated |= checked_names & untrusted_names
    for n in ast.walk(tree):
        if isinstance(n, ast.Match):
            invalidated.update(_pattern_names(n))
        elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            invalidated.add(n.target.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            invalidated.add(n.name)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in _FLAGGED_NAMES:
            invalidated.add(n.id)
        elif isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and isinstance(n.value, ast.Name):
            invalidated.add(n.value.id)
    all_checked = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            for alias in n.names:
                if alias.name in _CHECKED:
                    all_checked.add(alias.asname or alias.name)
    sensitive = all_checked | set(_CHECKED) | set(_PATH_CTORS) | {"pathlib"}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "pathlib" and n.level == 0:
            for alias in n.names:
                if alias.name in _PATH_CTORS:
                    sensitive.add(alias.asname or alias.name)
        elif isinstance(n, ast.Import):
            for alias in n.names:
                if alias.name == "pathlib":
                    sensitive.add(alias.asname or alias.name)
    stack = list(tree.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if n.name in sensitive:
                invalidated.add(n.name)
            continue
        if isinstance(n, ast.ClassDef) and n.name in sensitive:
            invalidated.add(n.name)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in sensitive:
            invalidated.add(n.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for alias in n.names:
                if alias.name == "*":
                    invalidated.update(sensitive)
                    continue
                local = alias.asname or alias.name.split(".")[0]
                trusted = (isinstance(n, ast.ImportFrom) and n.module == "pathlib" and n.level == 0
                           and alias.name in _PATH_CTORS) or (isinstance(n, ast.Import) and alias.name == "pathlib")
                if local in sensitive and not trusted and alias.name not in _CHECKED:
                    invalidated.add(local)
        stack.extend(ast.iter_child_nodes(n))
    for cls in ast.walk(tree):
        if isinstance(cls, ast.ClassDef):
            for n in ast.walk(cls):
                if isinstance(n, ast.ImportFrom):
                    for alias in n.names:
                        if alias.name in _FLAGGED_NAMES:
                            invalidated.add(alias.asname or alias.name)
                            sensitive.add(alias.asname or alias.name)
    checked_receivers = {_receiver_root(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                         and n.attr in _CHECKED} - {None}
    # Simple aliases (other = pkg / other = pkg.helpers / third = other) map to the checked roots they reach.
    alias_binds = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            target, value = n.targets[0].id, n.value
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            target, value = n.target.id, n.value
        elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            target, value = n.target.id, n.value
        else:
            continue
        if isinstance(value, (ast.Name, ast.Attribute)) and _receiver_root(value) is not None:
            alias_binds.append((target, _receiver_root(value)))
    receiver_aliases = {r: {r} for r in checked_receivers}
    # Intermediate attribute names on each checked call chain (pkg.helpers.backend.read_checked -> {helpers, backend});
    # a store/delete of any of them through any receiver may swap the chain, so it taints that root.
    chain_attrs = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and n.attr in _CHECKED and _receiver_root(n.value) is not None:
            attrs = chain_attrs.setdefault(_receiver_root(n.value), set())
            link = n.value
            while isinstance(link, ast.Attribute):
                attrs.add(link.attr)
                link = link.value
    changed = True
    while changed:
        changed = False
        for target, source in alias_binds:
            roots = receiver_aliases.get(source, set()) - receiver_aliases.get(target, set())
            if roots:
                receiver_aliases.setdefault(target, set()).update(roots)
                changed = True
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id in checked_receivers:
            invalidated.add(n.id)
            sensitive.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name in checked_receivers:
            invalidated.add(n.name)
            sensitive.add(n.name)
        elif isinstance(n, ast.ExceptHandler) and n.name in checked_receivers:
            invalidated.add(n.name)
            sensitive.add(n.name)
        elif isinstance(n, ast.Match):
            for pname in _pattern_names(n):
                if pname in checked_receivers:
                    invalidated.add(pname)
                    sensitive.add(pname)
        elif isinstance(n, ast.arg) and n.arg in checked_receivers:
            invalidated.add(n.arg)
            sensitive.add(n.arg)
        elif (isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
              and _receiver_root(n) in receiver_aliases):
            invalidated.update(receiver_aliases[_receiver_root(n)])
            sensitive.update(receiver_aliases[_receiver_root(n)])
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)):
            for root, attrs in chain_attrs.items():
                if n.attr in attrs:
                    invalidated.add(root)
                    sensitive.add(root)
    receiver_imports = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for alias in n.names:
                local = alias.asname or alias.name.split(".")[0]
                if local in checked_receivers:
                    receiver_imports[local] = receiver_imports.get(local, 0) + 1
    for local, count in receiver_imports.items():
        if count > 1:
            invalidated.add(local)
            sensitive.add(local)
    if any(isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.attr in _PATH_CTORS | _FLAGGED_ATTRS | _CHECKED for n in ast.walk(tree)):
        invalidated.update(sensitive)
    initial = _new_scope("module")
    initial["invalidated"] = invalidated & (sensitive | trusted_names | set(_FLAGGED_NAMES))
    initial["imports"] = {k: v for k, v in module_final.items() if v is not None}
    visit_body(tree.body, [initial], [])
    seen, unique = set(), []
    for hit in raw:
        if hit[4] not in seen:
            seen.add(hit[4])
            unique.append(hit[:4])
    per_line = collections.Counter(hit[3] for hit in unique)
    return [hit + (hit[3] in markers and per_line[hit[3]] == 1,) for hit in unique]


def _reader_bypasses(text: str) -> list[str]:
    """Unchecked reads not exempted by a sole-hit pbz-allow-open marker."""
    return [f"{callee}@{lineno}" for _, callee, _, lineno, exempted in _reader_hits(text) if not exempted]


def _calls_helper(text: str, needle: str) -> bool:
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call):
            func = n.func
            if (isinstance(func, ast.Name) and func.id == needle) or (
                    isinstance(func, ast.Attribute) and func.attr == needle):
                return True
    return False


# Every scanner hit in any pbz module (GATED, SCANNED_EXTRA or NON_READER_MODULES, marker-exempted ones too)
# must be listed here.
# (filename, qualified_function, callee, discriminator) -> (expected_count, reason)
READER_EXEMPTIONS = {
    ("style.py", "catalog", "open", "path"): (1, "packaged rules file, not mirror content"),
    ("images.py", "_sha", "open", "path"): (1, "image binary resource hash/sniff, not definition JSON"),
    ("images.py", "_facts", "open", "path"): (1, "image binary resource hash/sniff, not definition JSON"),
    ("images.py", "add", "open", "src"): (1, "user-supplied external image file"),
    ("images.py", "install", "open", "dst"):
        (1, "real-report image resources after _preflight link checks, not definition JSON"),
    ("images.py", "install", "open", "src"):
        (1, "real-report image resources after _preflight link checks, not definition JSON"),
    ("images.py", "delete", "open", "p"):
        (1, "real-report image resource backup read after _preflight, not definition JSON"),
    ("visuals.py", "core", "open", "path"):
        (1, "packaged rules file / custom-visual contract store, not mirror content"),
    ("visuals.py", "contracts", "open", "os.path.join(d, f)"):
        (1, "packaged rules file / custom-visual contract store, not mirror content"),
    ("visuals.py", "_read_file", "open", "path"):
        (1, "custom-visual package file after containment check, not mirror definition"),
    ("visuals.py", "read_pbiviz", "open", "path"): (1, "user-supplied custom-visual package file"),
    ("evidence.py", "_refresh_state", "read_text", "report_json"):
        (1, "real-side project report.json, not mirror content"),
    ("mirror.py", "load_manifest", "open", "path"): (1, "private manifest, link refused before open"),
    ("mirror.py", "_read_prepared", "read_text", "path"):
        (1, "pull capture of real project files and private mirror-base reads, callers link-check first"),
    ("mirror.py", "pull", "os.open", "lock"): (1, "private commit lock creation, write only"),
    ("mirror.py", "pending_recovery", "open", "path"): (1, "private transaction journal, link refused before open"),
    ("mirror.py", "_copy_atomic", "open", "source"): (1, "staged resource copy from private stage tree"),
    ("mirror.py", "_begin_transaction", "open", "target"):
        (1, "before-image backup read after containment check on workspace or private target"),
    ("mirror.py", "_install_before_image", "os.open", "temp"): (1, "exclusive write-only before-image install temp"),
    ("mirror.py", "_restore_transaction", "open", 'os.path.join(directory, "before", entry["backup"])'):
        (2, "private transaction before-image, sha validated before restore"),
    ("mirror.py", "_restore_transaction", "open", "quarantine"):
        (1, "renamed current target captured during restore"),
    ("mirror.py", "recover", "os.open", "guard"): (1, "private recovery guard lock"),
    ("mirror.py", "recover", "os.open", "lock"): (2, "private commit lock creation, write only"),
    ("mirror.py", "_recover", "open", "lock"): (1, "private commit lock owner read, link refused before open"),
    ("mirror.py", "_recover", "open", "journal_path"): (1, "private transaction journal, link refused before open"),
    ("mirror.py", "_push", "read_text", "srj"): (1, "staged report.json in private stage tree"),
    ("mirror.py", "_push", "read_text", "real_rj"): (1, "real-side project report.json"),
    ("mirror.py", "_push", "read_text", "bpath"): (2, "private mirror-base authored text"),
    ("mirror.py", "_push", "open", "real"): (1, "real-side file backup read after containment check"),
    ("mirror.py", "push", "os.open", "lock"): (1, "private commit lock creation, write only"),
    ("mirror.py", "snapshot", "open", "snap_path"): (1, "private history snapshot index, link refused before open"),
    ("mirror.py", "history_list", "open", "snap_path"):
        (1, "private history snapshot index, link refused before open"),
    ("synth.py", "_is_synthetic_root", "open", 'os.path.join(root, ".pbz", "policy.json")'):
        (1, "private synth marker"),
    ("synth.py", "_verified_owned", "open", 'os.path.join(root, ".pbz", "synth.json")'):
        (1, "private synth marker, marker comment on the line"),
    ("synth.py", "_capture_source", "open", "path"):
        (1, "inventoried source capture, opened handle identity and single-link checked before read"),
    ("synth.py", "_publish_candidate", "open", "path"): (1, "staged candidate tree in private synth staging"),
    ("synth.py", "build_info", "open", 'os.path.join(root, ".pbz", "synth.json")'): (1, "private synth marker"),
    ("synth.py", "status", "open", 'os.path.join(root, ".pbz", "synth.json")'): (1, "private synth marker"),
    ('bpa.py', '_overlay', 'open', 'rules_path'): (1, 'user-supplied rules overlay file'),
    ('bpa.py', 'catalog', 'open', 'os.path.join(RULES_DIR, f"{name}.json")'): (1, 'packaged BPA rules catalog, fixed names'),
    ('checks.py', '_SnapshotPair.read_journal', 'open', 'self.journal'): (1, 'private snapshot journal under ws.private'),
    ('checks.py', '_SnapshotPair.staged_bytes', '.read_bytes', '<no-args>'): (1, 'private staged snapshot spec, hash matched to journal'),
    ('checks.py', '_StateLock.__enter__', 'os.open', 'self.path'): (1, 'private state lock file, link checks around open'),
    ('checks.py', '_ensure_project_namespace_inner', 'os.open', 'guard'): (1, 'private snapshot guard lock creation'),
    ('checks.py', '_load_pair_doc', 'open', 'path'): (1, 'private snapshot pair doc, link refused before open'),
    ('checks.py', '_save_state', 'os.open', 'directory'): (1, 'private state directory fd for fsync'),
    ('checks.py', '_snapshot_hash', 'open', 'path'): (1, 'private snapshot file hash only, compared to journal'),
    ('checks.py', '_snapshot_open_lock', 'os.open', 'path'): (3, 'private snapshot lock/guard fd, flock only'),
    ('checks.py', '_snapshot_sync_dir', 'os.open', 'directory'): (1, 'private snapshot directory fd for fsync'),
    ('classify.py', 'common_english', 'open', 'path'): (1, 'local Hunspell dictionary file'),
    ('cli.py', '_admin_log_lines', 'open', 'path'): (1, 'private engine log under ws.private, caller admin refuses links first'),
    ('cli.py', 'cmd_status', 'open', 'settings'): (1, 'fixed home Claude settings file'),
    ('common.py', '_append_existing', 'os.open', 'path'): (1, 'checked append primitive, single-link verified'),
    ('common.py', 'append_checked', 'os.open', 'path'): (2, 'checked append primitive, preflight and containment verified'),
    ('common.py', 'commit_bytes', 'read_checked', 'path'): (1, 'checked commit primitive reads via read_checked'),
    ('common.py', 'file_sha', 'open', 'path'): (1, 'hash-only helper, caller set pinned in scan, compare-then-refuse callers'),
    ('common.py', 'open_mirror_file_readonly', 'read_checked', 'target'): (1, 'checked reader primitive delegating to read_checked'),
    ('common.py', 'read_checked', 'open', 'path'): (1, 'core checked reader, link containment identity verified before read'),
    ('common.py', 'read_definition_text', 'read_text_checked', 'path'): (1, 'checked definition reader primitive'),
    ('common.py', 'read_text', 'open', 'path'): (1, 'unchecked generic helper, mirror callers scanned or exempted exact-site'),
    ('common.py', 'read_text_checked', 'open_mirror_file_readonly', 'path'): (1, 'checked text reader primitive'),
    ('consent.py', '_bytes', 'os.fdopen', 'fd'): (1, 'user consent source, O_NOFOLLOW identity verified'),
    ('consent.py', '_bytes', 'os.open', 'str(canonical)'): (1, 'user consent source, O_NOFOLLOW identity verified'),
    ('consent.py', '_xml', 'archive.open', 'name'): (1, 'xlsx archive member from consent-checked bytes'),
    ('consumers.py', '_binding_only', 'read_text', 'os.path.join(path, "definition.pbir")'): (1, 'external consumer report under user discover folder, walk link-checked'),
    ('consumers.py', '_open_member', 'z.open', 'name'): (1, 'external archive member, decompressed size budget checked'),
    ('consumers.py', '_parse_pbir', 'read_text', 'legacy'): (1, 'registered external consumer report, mirror rejected at add'),
    ('consumers.py', '_parse_pbir', 'read_text', 'os.path.join(rdir, "definition.pbir")'): (1, 'registered external consumer report, mirror rejected at add'),
    ('consumers.py', '_parse_pbir', 'read_text', 'path'): (1, 'registered external consumer report, mirror rejected at add'),
    ('consumers.py', '_read_any', 'open', 'path'): (1, 'registered external consumer file, size capped'),
    ('consumers.py', 'detect_kind', 'open', 'p'): (1, 'user-supplied consumer path sniff, mirror paths rejected'),
    ('consumers.py', 'evaluate', 'open', 'cpath'): (1, 'private consumers cache, link refused first'),
    ('consumers.py', 'load_registry', 'open', 'path'): (1, 'private consumers registry, link refused first'),
    ('control.py', '_read_spec', 'os.open', 'path'): (1, 'user spec file, link containment identity verified, O_NOFOLLOW'),
    ('deps.py', 'm_bindings', 'uncertain', '<bare-reference>'): (2, 'local bool flag, not a file read'),
    ('deps.py', 'dax_bindings.row_tables', 'cached_row_tables', '<bare-reference>'): (1, 'local row-context cache, not a file read'),
    ('deps.py', 'dax_bindings.row_tables', 'row_tables_version', '<bare-reference>'): (1, 'local cache version, not a file read'),
    ('deps.py', 'dax_bindings.row_tables', 'stack_version', '<bare-reference>'): (2, 'local cache version, not a file read'),
    ('desktop.py', 'engine_port', 'open', 'pf'): (1, 'Desktop engine port file, numeric content only'),
    ('doctor.py', '_api_get_bytes', 'opener.open', 'req'): (1, 'HTTPS GitHub API opener, not a file read'),
    ('doctor.py', '_graft_lines', 'graft_file.read_text', '<no-args>'): (1, 'repo git info/grafts file'),
    ('doctor.py', '_posix_lane_report', '.read_text', '<no-args>'): (2, 'packaged posix manifest and private evidence report'),
    ('doctor.py', '_read_hosted_serial', 'archive.open', 'reports[0]'): (1, 'hosted artifact zip member, traversal checked'),
    ('doctor.py', '_serial_skip_status', 'path.read_text', '<no-args>'): (1, 'private evidence sidecar'),
    ('doctor.py', 'get_desktop_evidence', 'log_file.read_text', '<no-args>'): (1, 'private evidence log'),
    ('doctor.py', 'get_hook_mode', 'hook_file.read_bytes', '<no-args>'): (1, 'repo git hook files, resolved paths'),
    ('doctor.py', 'get_hook_mode', 'target_file.read_bytes', '<no-args>'): (1, 'repo git hook files, resolved paths'),
    ('doctor.py', 'get_skips_status', 'f.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('doctor.py', 'get_skips_status', 'manifest_path.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('doctor.py', 'get_skips_status', 'prov_file.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('doctor.py', 'get_skips_status', 'prov_file_serial.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('doctor.py', 'get_skips_status', 'serial_file.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('doctor.py', 'get_skips_status', 'suites_path.read_text', '<no-args>'): (1, 'private evidence files and packaged skip/suite manifests'),
    ('dpapi.py', '_read_key_file', 'open', 'path'): (1, 'private key file, link refused first'),
    ('dpapi.py', 'read_protected', 'open', 'path'): (1, 'private protected record, link refused first'),
    ('engine.py', '_contract_defs', 'Path.read_text', '<bare-reference>'): (1, 'packaged engine contract schema'),
    ('engine.py', '_contract_defs', 'path.open', '<no-args>'): (1, 'packaged engine contract schema access check'),
    ('guard.py', 'check_shell', 'open', 'p'): (1, 'interpreter script named in shell command, classify checked'),
    ('guard.py', 'edited_text', 'open', 'path'): (1, 'workspace policy file, checked load first'),
    ('guard.py', 'read_policy_file', 'open', 'path'): (1, 'workspace policy file, link single-link identity verified'),
    ('guard.py', 'log', 'os.open', 'path'): (1, 'guard log append, link refused, regular single-link identity verified'),
    ('identity.py', '_durable_replace', 'os.open', 'parent'): (1, 'parent directory fd for fsync after contained replace'),
    ('mcp.py', '_bounded_output.read.account', 'decoded_total', '<bare-reference>'): (1, 'local output counters, not a file read'),
    ('mcp.py', '_bounded_output.read.account', 'pending', '<bare-reference>'): (1, 'local output counters, not a file read'),
    ('mcp.py', '_bounded_output.read.account', 'started', '<bare-reference>'): (2, 'local output counters, not a file read'),
    ('mcp.py', '_bounded_output.read.account', 'wire_text', '<bare-reference>'): (1, 'local output counters, not a file read'),
    ('memscrub.py', '_read_checked', 'open', 'path'): (1, 'approved external memory note, link containment identity verified'),
    ('mirror_txn.py', '_install_no_clobber', 'os.open', 'path'): (1, 'exclusive write-only install, containment verified'),
    ('mirror_txn.py', '_load_journal', 'open', 'os.path.join(directory, "journal.json")'): (1, 'private transaction journal'),
    ('mirror_txn.py', '_save', 'open', 'path'): (1, 'private journal fsync fd and directory fd'),
    ('mirror_txn.py', '_save', 'os.open', 'directory'): (1, 'private journal fsync fd and directory fd'),
    ('mirror_txn.py', 'transaction', 'open', 'os.path.join(directory, "journal.json")'): (1, 'private transaction journal and commit lock'),
    ('mirror_txn.py', 'transaction', 'os.open', 'lock'): (1, 'private transaction journal and commit lock'),
    ('pa.py', 'load', 'open', 'path'): (1, 'user-supplied Performance Analyzer export'),
    ('perf.py', '_baseline_file_state', 'open', 'path'): (1, 'private perf baseline file, hash only'),
    ('ruleset.py', 'load_path', 'open', 'path'): (1, 'user-supplied BPA rules file'),
    ('scan.py', 'scan', 'open', 'p'): (1, 'real workspace inventory, mirror and definition trees pruned'),
    ('tmdl.py', 'load_model', 'open', 'p'): (1, 'root=None real/external model branch, tree link-checked, mirror callers pass root'),
    ('tmdl.py', 'parse', 'unclosed_fence', '<bare-reference>'): (1, 'local parser flag, not a file read'),
    ('tokens.py', 'TokenMap.save', 'os.open', 'directory'): (1, 'private token directory fd for fsync'),
    ('tokens.py', 'WorkspaceLock.__enter__', 'os.open', 'path'): (1, 'private workspace lock, link identity verified'),
    ('tokens.py', '_note_tighten_blocked', 'os.open', 'os.path.join(hold, "blocked-" + str(os.getpid()))'): (1, 'env-gated test seam marker, write only'),
    ('unused.py', 'restore', 'read_text', 'bpath'): (1, 'private trash backup, manifest checked and sha verified'),
    ('zipdash.py', '_sha256_of', 'open', 'path'): (1, 'self-created temp zip, identity verified after read'),
}


def _discovered_pbz_modules(root):
    found = set()
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if name.endswith(".py"):
                found.add(os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return found


def _file_sha_callers(text):
    tree = ast.parse(text)
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    callers = collections.Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Name) and node.func.id == "file_sha")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "file_sha")):
            chain = []
            cur = node
            while cur in parent:
                cur = parent[cur]
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    chain.append(cur.name)
            callers[".".join(reversed(chain)) or "<module>"] += 1
    return callers


def _unrooted_load_calls(text):
    """Qualified enclosing name of each unrooted load_model call and each bare load_model reference, in source order.

    Names: "<module>" at module level, else the enclosing def and class names joined by dots ("outer.inner", "C.m";
    code directly in the body of class C is "C"). A lambda body adds "<lambda>" ("f.<lambda>", or "<lambda>" at
    module level); comprehensions add nothing. Decorators, defaults, annotations and type parameters of a def,
    defaults of a lambda, and decorators, bases, keywords and type parameters of a class resolve in and are named
    after the enclosing scope.

    Bindings: from .tmdl import load_model [as x] and from pbz.tmdl import load_model [as x] bind the function;
    from . import tmdl [as t], from pbz import tmdl [as t] and import pbz.tmdl as t bind the module; import pbz.tmdl,
    import pbz and import pbz.<sub> bind pbz to the package, as import pbz as p binds p, and .tmdl.load_model on a
    package name resolves (pbz.tmdl.load_model). Star imports bind nothing. Each module, class, def, lambda and
    comprehension scope is collected before it is visited, so a binding anywhere in a scope holds for the whole
    scope. Any other binding of a name shadows it in that scope and wins over an import of it there: def and lambda
    parameters; assignment, annotated assignment, augmented assignment, for, with, except, walrus and comprehension
    targets; match captures; other imports; def and class names. A global or nonlocal declaration unbinds alias
    tracking for the name in that scope, conservatively flagging any load_model spelling through it. A walrus inside
    a comprehension binds in the nearest enclosing non-comprehension scope. Lookup runs from the innermost scope
    outward and skips enclosing class scopes.

    Matches: a call whose callee is a name bound to the function, .load_model on a name bound to the module, or
    .tmdl.load_model on a name bound to the package. The same expression anywhere else in Load context is a bare
    reference and counts once; a callee never also counts as a bare reference, and t.load_model.x counts only its
    inner t.load_model. A call is unrooted unless it passes texts (a second positional argument or texts=) or root=;
    any *args or **kwargs makes it unrooted even beside texts= or root=. One ast.NodeVisitor pass walks the tree;
    scope bindings come from a local scan of each scope, and hits are ordered by (line, column).
    """
    FUNCTION, MODULE, PACKAGE, OTHER, DECLARED = "function", "module", "package", "other", "declared"

    def params(args):
        return args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]

    def header(node):
        """Expressions of a def, lambda or class that run in the enclosing scope."""
        if isinstance(node, ast.ClassDef):
            exprs = node.decorator_list + node.bases + [k.value for k in node.keywords]
        else:
            exprs = node.args.defaults + [d for d in node.args.kw_defaults if d is not None]
            if not isinstance(node, ast.Lambda):
                exprs += node.decorator_list + [a.annotation for a in params(node.args) if a.annotation]
                exprs += [node.returns] if node.returns else []
        return exprs + list(getattr(node, "type_params", ()))

    def comprehension_inner(node):
        """Comprehension parts that run in its own scope, except the targets."""
        gens = node.generators
        return ([g.iter for g in gens[1:]] + [c for g in gens for c in g.ifs]
                + ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]))

    def import_binding(node, alias):
        """(local name, kind) that one import alias binds."""
        if isinstance(node, ast.Import):
            if alias.asname:
                return alias.asname, {"pbz.tmdl": MODULE, "pbz": PACKAGE}.get(alias.name, OTHER)
            top = alias.name.split(".")[0]
            return top, PACKAGE if top == "pbz" else OTHER
        source = (node.level, node.module)
        if alias.name == "load_model" and source in ((1, "tmdl"), (0, "pbz.tmdl")):
            kind = FUNCTION
        elif alias.name == "tmdl" and source in ((1, None), (0, "pbz")):
            kind = MODULE
        else:
            kind = OTHER
        return alias.asname or alias.name, kind

    def collect(roots, names=()):
        """{name: kinds} one scope binds; nested def, class and lambda bodies and comprehension targets excluded."""
        bound = {}

        def bind(name, kind):
            bound.setdefault(name, set()).add(kind)

        for name in names:
            bind(name, OTHER)
        stack = list(roots)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if not isinstance(n, ast.Lambda):
                    bind(n.name, OTHER)
                stack.extend(header(n))
                continue
            if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                stack.extend([n.generators[0].iter] + comprehension_inner(n))
                continue
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for alias in n.names:
                    if alias.name != "*":
                        bind(*import_binding(n, alias))
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                # Conservative: alias tracking is unbound for the name, so any load_model
                # spelling through it flags rather than resolving to the outer binding.
                for name in n.names:
                    bind(name, DECLARED)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                bind(n.id, OTHER)
            elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
                bind(n.name, OTHER)
            elif isinstance(n, ast.MatchMapping) and n.rest:
                bind(n.rest, OTHER)
            stack.extend(ast.iter_child_nodes(n))
        return bound

    class Matcher(ast.NodeVisitor):
        def __init__(self, tree):
            self.scopes = [(False, collect(tree.body))]  # (is class scope, bindings), innermost last
            self.names = []
            self.hits = []

        def kinds(self, name):
            """Kinds name resolves to here; empty when unbound or shadowed."""
            for depth, (is_class, bound) in enumerate(reversed(self.scopes)):
                if is_class and depth:
                    continue
                if name in bound:
                    kinds = bound[name]
                    if DECLARED in kinds:
                        # global/nonlocal declaration: conservative matching cannot be
                        # suppressed by an assignment or unrelated import of the name, but
                        # only for a load_model spelling or a name bound to a tracked
                        # import in this or an enclosing scope; other declared names never match.
                        outer = [b for _, b in self.scopes[:len(self.scopes) - depth]]
                        if name in ("load_model", "tmdl", "pbz") or any(
                                b.get(name, set()) & {FUNCTION, MODULE, PACKAGE} for b in outer):
                            return {FUNCTION, MODULE, PACKAGE}
                        return ()
                    return () if OTHER in kinds else kinds
            return ()

        def is_load_model(self, node):
            if isinstance(node, ast.Name):
                return FUNCTION in self.kinds(node.id)
            if not (isinstance(node, ast.Attribute) and node.attr == "load_model"):
                return False
            if isinstance(node.value, ast.Name):
                return MODULE in self.kinds(node.value.id)
            return (isinstance(node.value, ast.Attribute) and node.value.attr == "tmdl"
                    and isinstance(node.value.value, ast.Name) and PACKAGE in self.kinds(node.value.value.id))

        def hit(self, node):
            self.hits.append((node.lineno, node.col_offset, ".".join(self.names) or "<module>"))

        def enter(self, label, is_class, bound, children):
            self.scopes.append((is_class, bound))
            if label:
                self.names.append(label)
            for child in children:
                self.visit(child)
            if label:
                self.names.pop()
            self.scopes.pop()

        def visit_FunctionDef(self, node):
            for expr in header(node):
                self.visit(expr)
            self.enter(node.name, False, collect(node.body, [a.arg for a in params(node.args)]), node.body)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Lambda(self, node):
            for expr in header(node):
                self.visit(expr)
            self.enter("<lambda>", False, collect([node.body], [a.arg for a in params(node.args)]), [node.body])

        def visit_ClassDef(self, node):
            for expr in header(node):
                self.visit(expr)
            self.enter(node.name, True, collect(node.body), node.body)

        def visit_ListComp(self, node):
            self.visit(node.generators[0].iter)
            targets = [g.target for g in node.generators]
            self.enter(None, False, collect(targets), targets + comprehension_inner(node))

        visit_SetComp = visit_GeneratorExp = visit_DictComp = visit_ListComp

        def visit_Call(self, node):
            if self.is_load_model(node.func):
                spread = (any(isinstance(a, ast.Starred) for a in node.args)
                          or any(k.arg is None for k in node.keywords))
                supplied = len(node.args) > 1 or any(k.arg in ("texts", "root") for k in node.keywords)
                if spread or not supplied:
                    self.hit(node)
                # Matched callee counts once; its constituent names are not revisited.
            else:
                self.visit(node.func)
            for child in node.args + node.keywords:
                self.visit(child)

        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and self.is_load_model(node):
                self.hit(node)

        def visit_Attribute(self, node):
            if isinstance(node.ctx, ast.Load) and self.is_load_model(node):
                self.hit(node)
                return
            self.visit(node.value)

    tree = ast.parse(text)
    matcher = Matcher(tree)
    matcher.visit(tree)
    return [name for _, _, name in sorted(matcher.hits, key=lambda hit: hit[:2])]


def _recorded_count_mismatches(found_counts, allowed_counts):
    """{(file, function): (allowed, found)} for every key in either mapping whose counts differ; missing counts 0."""
    return {key: (allowed_counts.get(key, 0), found_counts.get(key, 0))
            for key in set(found_counts) | set(allowed_counts)
            if allowed_counts.get(key, 0) != found_counts.get(key, 0)}


class MirrorReaderLinks(unittest.TestCase):
    def test_inventory_is_committed(self):
        from pbz import pbir
        scanned = set(GATED) | set(SCANNED_EXTRA)
        inventory_files = set()
        for entry in READER_INVENTORY:
            rel = entry.split(":", 1)[0]
            self.assertTrue(rel.startswith("pbz/"), entry)
            self.assertTrue(os.path.isfile(os.path.join(SKILL, *rel.split("/"))), entry)
            inventory_files.add(rel[len("pbz/"):])
        self.assertEqual(inventory_files, scanned)
        discovered = _discovered_pbz_modules(os.path.join(SKILL, "pbz"))
        self.assertEqual(set(GATED) & set(SCANNED_EXTRA), set())
        self.assertEqual(scanned & set(NON_READER_MODULES), set())
        self.assertEqual(discovered, scanned | set(NON_READER_MODULES))
        for name, reason in NON_READER_MODULES.items():
            self.assertTrue(isinstance(reason, str) and reason.strip(), name)
        for key, (count, reason) in READER_EXEMPTIONS.items():
            self.assertTrue(isinstance(count, int) and count > 0, key)
            self.assertTrue(isinstance(reason, str) and reason.strip(), key)
        # Readers skip unreadable files with except (OSError, UnicodeError, ValueError / JsonError); a link
        # refusal must not be swallowed by those handlers.
        for base in (OSError, UnicodeError, ValueError, pbir.JsonError):
            self.assertFalse(issubclass(PbzError, base), base)

    def test_discovery_is_recursive(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_bytes(os.path.join(tmp, "a.py"), b"")
            self._write_bytes(os.path.join(tmp, "sub", "deep", "b.py"), b"")
            self._write_bytes(os.path.join(tmp, "sub", "note.txt"), b"")
            self.assertEqual(_discovered_pbz_modules(tmp), {"a.py", "sub/deep/b.py"})

    def test_file_sha_caller_pin_is_qualified(self):
        approved = "def restore():\n    return file_sha(p)\n"
        moved = "def other():\n    return file_sha(p)\n"
        self.assertEqual(_file_sha_callers(approved), {"restore": 1})
        self.assertNotEqual(_file_sha_callers(moved), {"restore": 1})

    def test_regular_file_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page.json")
            with open(path, "wb") as handle:
                handle.write(b'{"id":"p"}')
            self.assertEqual(open_mirror_file_readonly(path, mirror_root=tmp), b'{"id":"p"}')

    def test_hardlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "a.json")
            link = os.path.join(tmp, "b.json")
            with open(src, "wb") as handle:
                handle.write(b"PBZ_CANARY_LINK")
            _hardlink(self, src, link)
            with self.assertRaises(PbzError) as caught:
                open_mirror_file_readonly(link, mirror_root=tmp)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_LINK", str(caught.exception))

    def test_toctou_swap_refused(self):
        from unittest.mock import patch
        from pbz import common
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page.json")
            replacement = os.path.join(tmp, "replacement.json")
            held = os.path.join(tmp, "page.held")
            with open(path, "wb") as handle:
                handle.write(b'{"id":"p"}')
            with open(replacement, "wb") as handle:
                handle.write(b"PBZ_CANARY_SWAP")
            original_inode = os.stat(path).st_ino
            self.assertNotEqual(original_inode, os.stat(replacement).st_ino)
            swapped = False

            def swap(checked_path):
                nonlocal swapped
                os.rename(checked_path, held)
                os.rename(replacement, checked_path)
                swapped = True

            with patch.object(common, "_read_checked_hook", swap):
                with self.assertRaises(PbzError) as caught:
                    open_mirror_file_readonly(path, mirror_root=tmp)
            self.assertTrue(swapped, "swap hook did not complete")
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_SWAP", str(caught.exception))

    def test_post_open_path_swap_refused(self):
        import builtins
        from unittest.mock import patch
        from pbz import common
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page.json")
            sibling = os.path.join(tmp, "replacement.json")
            with open(path, "wb") as handle:
                handle.write(b"original")
            with open(sibling, "wb") as handle:
                handle.write(b"POST_OPEN_SWAP")
            self.assertNotEqual(os.lstat(path).st_ino, os.lstat(sibling).st_ino)
            real_open, real_lstat = builtins.open, os.lstat
            opened, swapped = False, False
            def track_open(name, *args, **kwargs):
                nonlocal opened
                handle = real_open(name, *args, **kwargs)
                if name == path:
                    opened = True
                return handle
            def swap_after_open(name, *args, **kwargs):
                nonlocal swapped
                if name == path and opened and not swapped:
                    swapped = True
                    return real_lstat(sibling, *args, **kwargs)
                return real_lstat(name, *args, **kwargs)
            with patch.object(builtins, "open", track_open), patch.object(os, "lstat", swap_after_open):
                with self.assertRaises(PbzError) as caught:
                    common.read_checked(path, root=tmp)
            self.assertTrue(swapped)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("POST_OPEN_SWAP", str(caught.exception))
            self.assertNotIn("POST_OPEN_SWAP", caught.exception.detail)

    def test_gated_sources_do_not_raw_open_mirror_json(self):
        root = os.path.join(SKILL, "pbz")
        problems = []
        scanned_files = {**GATED, **SCANNED_EXTRA, **{name: None for name in NON_READER_MODULES}}
        for name, needle in scanned_files.items():
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                text = handle.read()
            if needle is not None and not _calls_helper(text, needle):
                problems.append(f"{name}: checked helper {needle} not called")
            if name == "bpa.py":
                load = next((n for n in ast.walk(ast.parse(text))
                             if isinstance(n, ast.FunctionDef) and n.name == "_load_report"), None)
                if load is None:
                    problems.append("bpa._load_report not found")
                    calls = []
                else:
                    calls = [n for n in ast.walk(load) if isinstance(n, ast.Call) and (
                        (isinstance(n.func, ast.Name) and n.func.id == "read_text_checked")
                        or (isinstance(n.func, ast.Attribute) and n.func.attr == "read_text_checked"))]
                if not calls:
                    problems.append("bpa._load_report must call read_text_checked")
                for call in calls:
                    root_kw = next((k.value for k in call.keywords if k.arg == "root"), None)
                    if not (isinstance(root_kw, ast.Name) and root_kw.id == "rdir"):
                        problems.append("bpa._load_report read_text_checked root must be rdir")
            found = collections.Counter((name,) + hit[:3] for hit in _reader_hits(text))
            expected = {key: count for key, (count, _) in READER_EXEMPTIONS.items() if key[0] == name}
            for key, count in found.items():
                if key not in expected:
                    problems.append(f"{name}: unlisted reader hit {key} x{count}")
                elif count != expected[key]:
                    problems.append(f"{name}: {key} found {count}, expected {expected[key]}")
            for key in expected:
                if key not in found:
                    problems.append(f"{name}: stale READER_EXEMPTIONS entry {key}")
        for key in READER_EXEMPTIONS:
            if key[0] not in scanned_files:
                problems.append(f"READER_EXEMPTIONS entry for unscanned file {key}")
        # file_sha is an unchecked read; its qualified callers are pinned so a new mirror caller cannot slip in.
        sha_callers = {}
        for name in sorted(scanned_files):
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                callers = _file_sha_callers(handle.read())
            if callers:
                sha_callers[name] = dict(callers)
        expected_sha = {
            "mirror.py": {"_begin_transaction": 1, "_pull_body": 2, "_push": 6,
                          "_restore_transaction": 10, "_restore_transaction.target_restored": 1,
                          "_staged_inventory": 1},
            "evidence.py": {"_refresh_state": 1},
            "cli.py": {"cmd_status": 1},
            "unused.py": {"restore": 1},
        }
        if sha_callers != expected_sha:
            problems.append(f"file_sha callers {sha_callers}")
        self.assertEqual(problems, [], "\n".join(problems))
        import inspect
        from pbz import consolidate, evidence, handoff, mirror, recipes, synth, usage
        scanned = [
            usage._report,
            consolidate._implicit_visuals,
            mirror._read_mine,
            synth._verified_owned,
            handoff._checked_text,
            recipes._snapshot,
            evidence._read_log,
        ]
        for fn in scanned:
            source = inspect.getsource(fn)
            self.assertFalse(_reader_bypasses(source), fn.__name__)
            broken = source
            for helper in ("read_definition_text(", "read_text_checked(", "read_checked("):
                if helper in source:
                    broken = source.replace(helper, "read_text(")
                    break
            self.assertNotEqual(broken, source, fn.__name__)
            self.assertTrue(_reader_bypasses(broken), fn.__name__)

    def test_bound_reports_refuses_hardlinked_definition_pbir(self):
        from pbz import usage
        from pbz.common import Project, Workspace
        pbir_text = json.dumps({"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}})
        with tempfile.TemporaryDirectory() as tmp:
            ws = Workspace(tmp)
            project = Project(ws, "Mini")
            outside = os.path.join(tmp, "outside.pbir")
            with open(outside, "w", encoding="utf-8") as handle:
                handle.write(pbir_text)
            linked = os.path.join(ws.mirror, "Other.Report")
            bound = os.path.join(ws.mirror, "Bound.Report")
            os.makedirs(linked)
            os.makedirs(bound)
            _hardlink(self, outside, os.path.join(linked, "definition.pbir"))
            with open(os.path.join(bound, "definition.pbir"), "w", encoding="utf-8") as handle:
                handle.write(pbir_text)
            graph = types.SimpleNamespace(incomplete=False, warnings=[])
            out = usage.bound_reports(ws, project, graph)
            self.assertEqual([name for name, _ in out], ["Bound"])
            self.assertTrue(graph.incomplete)
            self.assertTrue(any(w.get("code") == "UNREADABLE_REPORT_FILE" and w.get("report") == "Other"
                                for w in graph.warnings), graph.warnings)

    def test_write_ops_refuses_hardlinked_mirror_file(self):
        from pbz import consolidate
        with tempfile.TemporaryDirectory() as tmp:
            tables = os.path.join(tmp, "pbz-workspace", "Mini.SemanticModel", "definition", "tables")
            os.makedirs(tables)
            outside = os.path.join(tmp, "outside.tmdl")
            with open(outside, "wb") as handle:
                handle.write(b"\xef\xbb\xbftable Sales\n")
            path = os.path.join(tables, "Sales.tmdl")
            _hardlink(self, outside, path)
            with self.assertRaises(PbzError) as caught:
                consolidate._write_ops([(path, "new text")])
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            regular = os.path.join(tables, "Other.tmdl")
            with open(regular, "wb") as handle:
                handle.write(b"\xef\xbb\xbftable Other\n")
            self.assertEqual(consolidate._write_ops([(regular, "new text")]),
                             [("write", regular, "new text", b"\xef\xbb\xbf")])

    def test_merge_refuses_hardlinked_report_file(self):
        from pbz import consolidate
        from pbz.common import Project, Workspace
        visual = {
            "name": "PBZ_CANARY_MERGE",
            "visual": {"query": {"queryState": {"Y": {"projections": [
                {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Copy"}},
                 "queryRef": "Sales.Copy"}
            ]}}}},
        }

        def write(path, text):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Workspace(tmp)
            ws.private = os.path.join(tmp, "private")
            os.makedirs(ws.private)
            write(os.path.join(tmp, "Mini.pbip"), "{}")
            project = Project(ws, "Mini")
            mdef = os.path.join(project.mirror_model, "definition")
            write(os.path.join(mdef, "tables", "Sales.tmdl"), "table Sales\n\n\tmeasure Keep = 1\n\n\tmeasure Copy = 1\n\n")
            write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
            write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1400\n")
            outside = os.path.join(tmp, "outside-visual.json")
            write(outside, json.dumps(visual))
            vdir = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals", "v1")
            os.makedirs(vdir)
            _hardlink(self, outside, os.path.join(vdir, "visual.json"))
            os.makedirs(project.model_dir, exist_ok=True)
            with self.assertRaises(PbzError) as caught:
                consolidate.merge(ws, project, "Copy", "Keep", dry_run=True)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertIn("visual.json", caught.exception.detail)
            self.assertNotIn("PBZ_CANARY_MERGE", str(caught.exception))
            self.assertNotIn("PBZ_CANARY_MERGE", caught.exception.detail)

    def test_declared_schema_refuses_hardlinked_report_json(self):
        from pbz import validate
        report = json.dumps({"$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/"
                                        "definition/report/3.4.0/schema.json"}).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside-report.json")
            with open(outside, "wb") as handle:
                handle.write(report)
            linked, regular, bom = (os.path.join(tmp, name) for name in ("X.Report", "Y.Report", "Z.Report"))
            for rdir in (linked, regular, bom):
                os.makedirs(os.path.join(rdir, "definition"))
            _hardlink(self, outside, os.path.join(linked, "definition", "report.json"))
            with open(os.path.join(regular, "definition", "report.json"), "wb") as handle:
                handle.write(report)
            with open(os.path.join(bom, "definition", "report.json"), "wb") as handle:
                handle.write(b"\xef\xbb\xbf" + report)
            self.assertIsNone(validate._declared_unpublished_report_schema(linked))
            self.assertEqual(validate._declared_unpublished_report_schema(regular), "3.4.0")
            self.assertEqual(validate._declared_unpublished_report_schema(bom), "3.4.0")

    @staticmethod
    def _write_bytes(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)

    def _pa_project(self, tmp):
        mirror = os.path.join(tmp, "pbz-workspace")
        return types.SimpleNamespace(name="Mini", ws=types.SimpleNamespace(mirror=mirror),
                                     mirror_report=os.path.join(mirror, "Mini.Report"),
                                     mirror_model=os.path.join(mirror, "Mini.SemanticModel"))

    def _pa_visual(self, project, page, visual):
        return os.path.join(project.mirror_report, "definition", "pages", page, "visuals", visual, "visual.json")

    def test_pa_visuals_refuses_hardlinked_visual(self):
        from pbz import pa
        with tempfile.TemporaryDirectory() as tmp:
            project = self._pa_project(tmp)
            self._write_bytes(self._pa_visual(project, "p", "v"), b'{"name":"v1"}')
            outside = os.path.join(tmp, "outside-visual.json")
            self._write_bytes(outside, b'{"name":"PBZ_CANARY_PA"}')
            linked = self._pa_visual(project, "p", "w")
            os.makedirs(os.path.dirname(linked))
            _hardlink(self, outside, linked)
            with self.assertRaises(PbzError) as caught:
                pa._visuals(project)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_PA", str(caught.exception))

    def test_pa_visuals_skips_bom_and_malformed(self):
        from pbz import pa
        with tempfile.TemporaryDirectory() as tmp:
            project = self._pa_project(tmp)
            self._write_bytes(self._pa_visual(project, "p", "bom"), b'\xef\xbb\xbf{"name":"bom1"}')
            self._write_bytes(self._pa_visual(project, "p", "bad"), b'{"name":')
            self.assertEqual(pa._visuals(project), {})

    def test_pa_visuals_finds_valid_visual(self):
        from pbz import pa
        with tempfile.TemporaryDirectory() as tmp:
            project = self._pa_project(tmp)
            path = self._pa_visual(project, "p", "v")
            self._write_bytes(path, b'{"name":"v1"}')
            # The mapped value is the basename of the visual folder's parent (pa._visuals contract).
            self.assertEqual(pa._visuals(project), {"v1": "visuals"})

    def _bpa_report(self, rdir):
        ddir = os.path.join(rdir, "definition")
        self._write_bytes(os.path.join(ddir, "report.json"), b"{}")
        self._write_bytes(os.path.join(ddir, "pages", "p1", "page.json"),
                          json.dumps({"name": "p1", "displayName": "Page One"}).encode("utf-8"))
        return ddir

    def test_bpa_load_report_refuses_hardlinked_definition_json(self):
        from pbz import bpa
        with tempfile.TemporaryDirectory() as tmp:
            rdir = os.path.join(tmp, "X.Report")
            ddir = self._bpa_report(rdir)
            outside = os.path.join(tmp, "outside-visual.json")
            self._write_bytes(outside, json.dumps({"name": "PBZ_CANARY_BPA"}).encode("utf-8"))
            linked = os.path.join(ddir, "pages", "p1", "visuals", "v1", "visual.json")
            os.makedirs(os.path.dirname(linked))
            _hardlink(self, outside, linked)
            with self.assertRaises(PbzError) as caught:
                bpa._load_report("X", rdir, None)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_BPA", str(caught.exception))

    def test_bpa_load_report_plain_dir_and_skips_unreadable(self):
        from pbz import bpa
        with tempfile.TemporaryDirectory() as tmp:
            # No .Report suffix: the trust root is the report dir itself, not definition_root.
            rdir = os.path.join(tmp, "plain")
            ddir = self._bpa_report(rdir)
            self._write_bytes(os.path.join(ddir, "pages", "p2", "page.json"), b'{"name":')
            self._write_bytes(os.path.join(ddir, "pages", "p3", "page.json"), b'{"name":"\xff"}')
            rep = bpa._load_report("plain", rdir, None)
            self.assertIsInstance(rep, dict)
            self.assertIsNotNone(rep["report"])
            self.assertEqual(sorted(rep["pages"]), ["p1"])
            self.assertEqual(rep["pages"]["p1"].name, "Page One")

    def test_bpa_load_report_extra_plain_dir_hardlink_refused(self):
        from pbz import bpa
        with tempfile.TemporaryDirectory() as tmp:
            rdir = os.path.join(tmp, "plain")
            ddir = self._bpa_report(rdir)
            outside = os.path.join(tmp, "outside-visual.json")
            self._write_bytes(outside, json.dumps({"name": "PBZ_CANARY_BPA"}).encode("utf-8"))
            linked = os.path.join(ddir, "pages", "p1", "visuals", "v1", "visual.json")
            os.makedirs(os.path.dirname(linked))
            _hardlink(self, outside, linked)
            with self.assertRaises(PbzError) as caught:
                bpa._load_report("plain", rdir, None)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_BPA", str(caught.exception))

    def test_bpa_load_report_linked_root_refused(self):
        from pbz import bpa
        with tempfile.TemporaryDirectory() as tmp:
            real = os.path.join(tmp, "real")
            self._bpa_report(real)
            link_root = os.path.join(tmp, "linkroot")
            try:
                os.symlink(real, link_root, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(PbzError) as caught:
                bpa._load_report("linkroot", link_root, None)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def _fix_run_case(self, tmp, rel, hardlink):
        import contextlib
        from unittest import mock
        from pbz import fix
        mirror_model = os.path.join(tmp, "pbz-workspace", "Proj.SemanticModel")
        mdef = os.path.join(mirror_model, "definition")
        os.makedirs(os.path.join(mdef, "tables"), exist_ok=True)
        if hardlink:
            outside = os.path.join(tmp, "outside.tmdl")
            self._write_bytes(outside, b"table T\n")
            _hardlink(self, outside, os.path.join(mdef, *rel.split("/")))
        project = types.SimpleNamespace(name="Proj", mirror_model=mirror_model)
        node = types.SimpleNamespace(file=rel)
        hit = types.SimpleNamespace(node=node, obj="T")
        doc = types.SimpleNamespace(text="table T\n")
        model = types.SimpleNamespace(docs={rel: doc})
        cx = types.SimpleNamespace(model=model)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(fix.usage, "build", return_value=object()))
            stack.enter_context(mock.patch.object(fix.bpa, "Cx", return_value=cx))
            stack.enter_context(mock.patch.object(fix.bpa, "catalog", return_value=[{"id": "HIDE_FOREIGN_KEYS"}]))
            stack.enter_context(mock.patch.dict(fix.bpa.CHECKS, {"HIDE_FOREIGN_KEYS": lambda c, r: (1, [hit])}))
            stack.enter_context(mock.patch.object(fix.bpa, "ignored_on", return_value=set()))
            stack.enter_context(mock.patch.object(fix.tmdl, "prop_edit", return_value=[(0, 0, "isHidden\n")]))
            return fix.run(object(), project, ["HIDE_FOREIGN_KEYS"], dry_run=True)

    def test_fix_run_unsafe_propagates(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PbzError) as caught:
                self._fix_run_case(tmp, "tables/T.tmdl", hardlink=True)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_fix_run_missing_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PbzError) as caught:
                self._fix_run_case(tmp, "tables/Missing.tmdl", hardlink=False)
            self.assertEqual(caught.exception.code, "REFUSED")

    def _mdef(self, tmp):
        return os.path.join(tmp, "pbz-workspace", "Proj.SemanticModel", "definition")

    def test_modeling_compat_level_refuses_hardlinked_database(self):
        from pbz import modeling
        with tempfile.TemporaryDirectory() as tmp:
            mdef = self._mdef(tmp)
            os.makedirs(mdef)
            outside = os.path.join(tmp, "outside.tmdl")
            self._write_bytes(outside, b"database\n\tcompatibilityLevel: 1600\n")
            _hardlink(self, outside, os.path.join(mdef, "database.tmdl"))
            with self.assertRaises(PbzError) as caught:
                modeling.compat_level(mdef)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_modeling_compat_level_and_upgrade_keep_bom(self):
        from pbz import modeling
        with tempfile.TemporaryDirectory() as tmp:
            mdef = self._mdef(tmp)
            path = os.path.join(mdef, "database.tmdl")
            self._write_bytes(path, b"database\n\tcompatibilityLevel: 1600\n")
            self.assertEqual(modeling.compat_level(mdef), (1600, path))
            self._write_bytes(path, b"\xef\xbb\xbfdatabase\n\tcompatibilityLevel: 1400\n")
            self.assertEqual(modeling.compat_upgrade_text(mdef, "function"),
                             (path, "database\n\tcompatibilityLevel: 1702\n", b"\xef\xbb\xbf"))
            self.assertIsNone(modeling.compat_upgrade_text(mdef, "ols"))

    def test_governance_write_op_refuses_hardlink(self):
        from pbz import governance
        with tempfile.TemporaryDirectory() as tmp:
            mdef = self._mdef(tmp)
            outside = os.path.join(tmp, "outside.tmdl")
            self._write_bytes(outside, b"\xef\xbb\xbfculture de-DE\n")
            os.makedirs(os.path.join(mdef, "cultures"))
            _hardlink(self, outside, os.path.join(mdef, "cultures", "de-DE.tmdl"))
            with self.assertRaises(PbzError) as caught:
                governance._write_op(mdef, "cultures/de-DE.tmdl", "new")
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_governance_write_op_keeps_bom(self):
        from pbz import governance
        with tempfile.TemporaryDirectory() as tmp:
            mdef = self._mdef(tmp)
            bom_path = os.path.join(mdef, "cultures", "fr-FR.tmdl")
            plain_path = os.path.join(mdef, "cultures", "it-IT.tmdl")
            self._write_bytes(bom_path, b"\xef\xbb\xbfculture fr-FR\n")
            self._write_bytes(plain_path, b"culture it-IT\n")
            self.assertEqual(governance._write_op(mdef, "cultures/fr-FR.tmdl", "new"),
                             ("write", bom_path, "new", b"\xef\xbb\xbf"))
            self.assertEqual(governance._write_op(mdef, "cultures/it-IT.tmdl", "new"),
                             ("write", plain_path, "new", b""))
            self.assertEqual(governance._write_op(mdef, "cultures/es-ES.tmdl", "new"),
                             ("write", os.path.join(mdef, "cultures", "es-ES.tmdl"), "new", b""))

    def test_scan_rejects_unchecked_reads(self):
        self.assertTrue(_reader_bypasses("read_text(path)"))
        self.assertTrue(_reader_bypasses("path.read_text()"))
        self.assertTrue(_reader_bypasses("path.read_bytes()"))
        self.assertTrue(_reader_bypasses("open(path, encoding='utf-8')"))
        self.assertFalse(_reader_bypasses("read_definition_text(path)"))
        self.assertFalse(_reader_bypasses("read_text_checked(path, root=root)"))
        self.assertTrue(_reader_bypasses("open(path, 'rb')"))
        self.assertFalse(_reader_bypasses("open(path, encoding='utf-8')  # pbz-allow-open: packaged rules file"))

    def test_scan_is_structural(self):
        # T26-2: These fixtures assert the AST scanner flags each listed form,
        # including forms the substring scanner already flagged and forms that evaded it or were misjudged by it.
        flagged = [
            "open(path, 'rb')",
            "open(path,\n     encoding='utf-8')",
            "s = 'pbz-allow-open: x'; open(path, encoding='utf-8')",
            "a = open(p1, encoding='utf-8'); b = open(p2, encoding='utf-8')  # pbz-allow-open: packaged rules file",
            "from .common import read_text as rt\nrt(path)",
            "f = open",
            "f = os.open",
            "from os import fdopen as reader\nreader(fd)",
            "from os import fdopen\ng = fdopen",
            "open.__call__(path)",
            "from .common import read_text as read_checked\nread_checked(path)",
            "from builtins import open as reader\ndef load(reader=reader(path)):\n    pass",
            "from builtins import open as reader\nitems = [reader for reader in reader(path)]",
            "from builtins import open as reader\nclass C(reader(path)):\n    reader = None",
            "def load(value: open(path)):\n    pass",
            "def load() -> open(path):\n    pass",
            "from builtins import open as reader\nload = lambda x=reader(path): x",
            "import builtins\nbuiltins.open('w', 'r')",
            "from common import read_definition_text as reader\nfrom builtins import open as reader\nreader(path)",
            "from builtins import open as reader\nclass C:\n    data = reader(path)\n    reader = None",
            "from builtins import open as reader\ndef load():\n    global reader\n    reader(path)",
            "open(path)\nfrom safe_helpers import read_definition_text as open",
            "try:\n    from .common import read_checked as rd\nexcept ImportError:\n    from builtins import open as rd\nrd(path)",
            "if True:\n    from builtins import open as reader\n    reader(path)",
            "if True:\n    def helper():\n        from safe_helpers import read_definition_text as open\nopen(path)",
            "def load():\n    reader(path)\nfrom builtins import open as reader\nload()",
            "from safe_helpers import read_definition_text as reader\ndef load():\n    global reader\n    from builtins import open as reader\n    return reader(path)",
            "def load():\n    return open(path)\nload()\nfrom safe_helpers import read_definition_text as open",
            "load = lambda: reader(path)\nfrom builtins import open as reader\nload()",
            "from safe_helpers import read_checked as reader\ndef install():\n    global reader\n    from builtins import open as reader\ninstall()\nreader(path)",
            "if condition:\n    from safe_helpers import read_checked as open\nelse:\n    open(path)",
            "from builtins import open as reader\ndef load():\n    global reader\n    reader(path)\n    from safe_helpers import read_definition_text as reader",
            "try:\n    from safe_helpers import read_checked as open\nexcept ImportError:\n    open(path)",
            "match value:\n    case 1:\n        from safe_helpers import read_checked as open\n    case _:\n        open(path)",
            "if condition:\n    from safe_helpers import read_checked as open\nopen(path)",
            "def outer():\n    from safe_helpers import read_checked as reader\n    def install():\n        nonlocal reader\n        from builtins import open as reader\n    install()\n    reader(path)",
            "match value:\n    case 1:\n        from safe_helpers import read_checked as open\nopen(path)",
            "try:\n    pass\nexcept factory(open(path)):\n    pass",
            "match value:\n    case x if open(path):\n        pass",
            "def outer():\n    from safe_helpers import read_checked as reader\n    def middle():\n        def install():\n            nonlocal reader\n            from builtins import open as reader\n        install()\n    middle()\n    reader(path)",
            "for _ in []:\n    from safe_helpers import read_checked as open\nopen(path)",
            "while False:\n    from safe_helpers import read_checked as open\nopen(path)",
            "for _ in []:\n    from safe_helpers import read_checked as open\nelse:\n    open(path)",
            "class C:\n    from safe_helpers import read_checked as reader\n    for _ in range(2):\n        reader(path)\n        from builtins import open as reader",
            "class C:\n    from safe_helpers import read_checked as reader\n    for _ in range(1):\n        from builtins import open as reader\n    else:\n        reader(path)",
            "class C:\n    from safe_helpers import read_checked as reader\n    while reader(path):\n        from builtins import open as reader",
            "open(p); open(p)  # pbz-allow-open: packaged rules file",
            "class C:\n    from safe_helpers import read_checked as reader\n    try:\n        from builtins import open as reader\n    except ImportError:\n        pass\n    else:\n        reader(path)",
            "class C:\n    from safe_helpers import read_checked as reader\n    try:\n        from builtins import open as reader\n        raise ValueError\n    except ValueError:\n        reader(path)",
            "class C:\n    from safe_helpers import read_checked as reader\n    try:\n        from builtins import open as reader\n        raise ValueError\n    except factory(reader(path)):\n        pass",
            "class C:\n    from safe_helpers import read_checked as reader\n    try:\n        from builtins import open as reader\n        raise ExceptionGroup('e', [ValueError()])\n    except* ValueError:\n        reader(path)",
            "from safe_helpers import read_checked as open\ndel open\nopen(path)",
            "with ctx:\n    if cond:\n        from safe_helpers import read_checked as open\nopen(path)",
            "for open(path).name in ['x']:\n    pass",
            "with manager() as open(path).name:\n    pass",
            "from safe_helpers import read_checked as reader\nclass C:\n    global reader\n    from builtins import open as reader\nreader(path)",
            "items = [None for open(path).name in ['x']]",
            "from safe_helpers import read_checked as open\nif condition:\n    del open\nopen(path)",
            "from safe_helpers import read_checked as open\nif outer:\n    if inner:\n        del open\nopen(path)",
            "from safe_helpers import read_checked as open\ntry:\n    del open\nexcept Exception:\n    pass\nelse:\n    open(path)",
            "from safe_helpers import read_checked as open\ndef load(path):\n    global open\n    del open\n    return open(path)\nload(path)",
            "from safe_helpers import read_checked as open\nwhile open(path):\n    del open",
            "from safe_helpers import read_checked as open\ndef load(path):\n    return open(path)\ndel open\nload(path)",
            "from safe_helpers import read_checked as open\ntry:\n    raise ValueError()\nexcept ValueError as open:\n    pass\nopen(path)",
            "from safe_helpers import read_checked as open\nfrom builtins import *\nopen(path)",
            "with suppress(ImportError):\n    from safe_helpers import read_checked as open\nopen(path)",
            "from builtins import open as reader\nclass C:\n    if cond:\n        reader = safe\n    data = reader(path)",
            "open(*(path, 'r', -1, 'utf-8'), 'w')",
            "__import__('builtins').open('w', 'r')",
            "import builtins\nb = builtins\nb.open('w', 'r')",
            "import importlib\nimportlib.import_module('io').open('w', 'r')",
            "def get_module():\n    return builtins\nget_module().open('w', 'r')",
            "def getPath():\n    return builtins\ngetPath().open('w', 'r')",
            "def Path():\n    return builtins\nPath().open('w', 'r')",
            "factory.Path().open('w', 'r')",
            "from pathlib import Path\ndef load():\n    def Path(_):\n        return builtins\n    return Path('x').open('w', 'r')",
            "pathlib = Fake()\npathlib.Path().open('w', 'r')",
            "def load():\n    from pathlib import Path\n    def Path():\n        return builtins\n    return Path().open('w', 'r')",
            "Path = factory\nif condition:\n    from pathlib import Path\nelse:\n    Path().open('w', 'r')",
            "from pathlib import Path\nif condition:\n    Path = factory\nPath().open('w', 'r')",
            "import pathlib\nif condition:\n    pathlib = factory\npathlib.Path().open('w', 'r')",
            "from pathlib import Path\ndef Path():\n    return builtins\nPath().open('w', 'r')",
            "from pathlib import Path\nfrom custom import factory as Path\nPath().open('w', 'r')",
            "def Path():\n    return builtins\nclass C:\n    from pathlib import Path\n    def load(self):\n        return Path().open('w', 'r')",
            "def load():\n    from pathlib import Path\n    from custom import factory as Path\n    return Path().open('w', 'r')",
            "from pathlib import Path\ndef install():\n    global Path\n    from custom import factory as Path\ndef load():\n    return Path().open('w', 'r')",
            "def outer():\n    from pathlib import Path\n    def install():\n        nonlocal Path\n        from custom import factory as Path\n    install()\n    return Path().open('w', 'r')",
            "from pathlib import Path\ndef load():\n    return Path().open('w', 'r')\nfrom custom import factory as Path\nload()",
            "from .pathlib import Path\nPath().open('w', 'r')",
            "from pathlib import Path\ndef install():\n    global Path\n    def Path():\n        return builtins\nPath().open('w', 'r')",
            "from pathlib import Path\ntry:\n    raise ValueError()\nexcept ValueError as Path:\n    Path().open('w', 'r')",
            "from pathlib import Path\nmatch factory:\n    case Path:\n        Path().open('w', 'r')",
            "class C:\n    from pathlib import Path\n    match factory:\n        case Path:\n            Path().open('w', 'r')",
            "from safe_helpers import read_checked as open\nopen = factory()\nopen(path)",
            "import pathlib\npathlib.Path = factory\npathlib.Path().open('w', 'r')",
            "from safe_helpers import read_checked as reader\nreader = factory()\nreader(path)",
            "def load(path, replacement):\n    from safe_helpers import read_checked as reader\n    reader = replacement\n    return reader(path)",
            "from safe_helpers import read_checked as reader\ndef install(replacement):\n    global reader\n    reader = replacement\nreader(path)",
            "from safe_helpers import read_checked as reader\ndef reader(path):\n    return path\nreader(path)",
            "def load(path):\n    from safe_helpers import read_checked as reader\n    def reader(path):\n        return path\n    return reader(path)",
            "def load(path):\n    from safe_helpers import read_checked as reader\n    from custom import unchecked as reader\n    return reader(path)",
            "from safe_helpers import read_checked as reader\ndef load(path):\n    return reader(path)\nreader = replacement\nload(path)",
            "from safe_helpers import read_checked as reader\nload = lambda reader, path: reader(path)",
            "def load(path):\n    return reader(path)\nfrom safe_helpers import read_checked as reader\nreader = replacement\nload(path)",
            "class C:\n    from safe_helpers import read_checked as reader\n    for _ in range(2):\n        data = reader(path)\n        reader = replacement",
            "class C:\n    from pathlib import Path\n    for _ in range(2):\n        Path().open('w', 'r')\n        def Path():\n            return builtins",
            "class C:\n    from pathlib import Path as P\n    for _ in range(2):\n        P().open('w', 'r')\n        def P():\n            return builtins",
            "from safe_helpers import read_checked as reader\nfrom custom import *\nreader(path)",
            "from pathlib import Path\nfrom custom import *\nPath().open('w', 'r')",
            "from safe_helpers import read_checked as reader\ndef load(path):\n    return reader(path)\nfrom custom import *\nload(path)",
            "from safe_helpers import read_checked as reader\nfor _ in range(2):\n    reader(path)\n    from custom import *",
            "import pathlib\np = pathlib\np.Path = factory\npathlib.Path().open('w', 'r')",
            "import pathlib as pl\np = pl\np.Path = factory\npl.Path().open('w', 'r')",
            "import safe_helpers\nsafe_helpers.read_checked = factory\nfrom safe_helpers import read_checked as reader\nreader(path)",
            "import safe_helpers\nsafe_helpers.read_checked = factory\nsafe_helpers.read_checked(path)",
            "import safe_helpers\nsafe_helpers.read_checked = factory\nf = safe_helpers.read_checked\nf(path)",
            "import safe_helpers\nsafe_helpers = replacement\nsafe_helpers.read_checked(path)",
            "class C:\n    from builtins import open as reader\nC.reader(path)",
            "import safe_helpers\nsafe_helpers = replacement\nf = safe_helpers.read_checked\nf(path)",
            "import safe_helpers\nimport other_helpers as safe_helpers\nsafe_helpers.read_checked(path)",
            "def load(safe_helpers, path):\n    return safe_helpers.read_checked(path)",
            "import safe_helpers\nclass safe_helpers:\n    pass\nsafe_helpers.read_checked(path)",
            "import safe_helpers\ntry:\n    raise ValueError()\nexcept ValueError as safe_helpers:\n    safe_helpers.read_checked(path)",
            "import safe_helpers\nmatch replacement:\n    case safe_helpers:\n        safe_helpers.read_checked(path)",
            "factory().read_checked(path)",
            "import importlib\nimportlib.import_module('evil').read_checked(path)",
            "__import__('evil').read_checked(path)",
            "f = factory().read_checked\nf(path)",
            "import pkg.safe_helpers\npkg = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\npkg = evil\nf = pkg.safe_helpers.read_checked\nf(path)",
            "import pkg.safe_helpers\npkg.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\npkg.safe_helpers = evil\nf = pkg.safe_helpers.read_checked\nf(path)",
            "import pkg.safe_helpers\ndel pkg.safe_helpers\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\npkg.safe_helpers.reader = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\ndef install():\n    pkg.safe_helpers = evil\ninstall()\npkg.safe_helpers.read_checked(path)",
            "import pkg.helpers\npkg.helpers.backend = evil\npkg.helpers.backend.read_checked(path)",
            "import pkg.safe_helpers\nother = pkg\nother.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.helpers\nother = pkg.helpers\nother.backend = evil\npkg.helpers.backend.read_checked(path)",
            "import pkg.safe_helpers\nother = pkg\nother.safe_helpers = evil\nf = pkg.safe_helpers.read_checked\nf(path)",
            "import pkg.safe_helpers\nother = pkg\ndel other.safe_helpers\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nother = pkg\ndef install():\n    other.safe_helpers = evil\ninstall()\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nother = pkg\nthird = other\nthird.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nimport pkg as other\nother.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.helpers\nfrom pkg import helpers as other\nother.backend = evil\npkg.helpers.backend.read_checked(path)",
            "import pkg.safe_helpers\na = b = pkg\na.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nother = third = pkg\nthird.safe_helpers = evil\nf = pkg.safe_helpers.read_checked",
            "import pkg.safe_helpers\nother, _ = pkg, 1\nother.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\ndef poison(other):\n    other.safe_helpers = evil\npoison(pkg)\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nfor other in [pkg]:\n    other.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nmatch pkg:\n    case other:\n        other.safe_helpers = evil\npkg.safe_helpers.read_checked(path)",
            "import pkg.safe_helpers\nfrom pkg import safe_helpers as other\nother.backend = evil\npkg.safe_helpers.backend.read_checked(path)",
            "import pkg.safe_helpers\ndel pkg\npkg.safe_helpers.read_checked(path)",
            "import safe_helpers\ndel safe_helpers\nsafe_helpers.read_checked(path)",
            "def load(pkg, path):\n    return pkg.helpers.read_checked(path)",
            "import pkg\ntry:\n    raise ValueError()\nexcept ValueError as pkg:\n    pkg.helpers.read_checked(path)",
            "import pkg\nmatch replacement:\n    case pkg:\n        pkg.helpers.read_checked(path)",
            "import pkg\npkg = evil\npkg.helpers.read_checked(path)",
            "import safe_helpers\nsafe_helpers = evil\n(safe_helpers or x).read_checked(path)",
            "class C:\n    from builtins import open as reader\nf = C.reader\nf(path)",
            "import safe_helpers\nfrom custom import *\nsafe_helpers.read_checked(path)",
            "import safe_helpers\nfrom custom import *\nf = safe_helpers.read_checked\nf(path)",
            "def f(read_checked, path):\n    return read_checked(path)",
            "def f():\n    read_checked = evil\n    return read_checked(path)",
            "f = lambda read_checked, p: read_checked(p)",
            "from safe_helpers import read_checked as open\nclass C:\n    global open\n    del open\nopen(path)",
            "from safe_helpers import read_checked as open\ndef reset():\n    global open\n    del open\nreset()\nopen(path)",
            "from builtins import open as reader\nclass C:\n    from safe_helpers import read_checked as reader\n    del reader\n    data = reader(path)",
            "from builtins import open as reader\nclass C:\n    for reader in []:\n        pass\n    data = reader(path)",
            "from builtins import open as reader\nclass C:\n    from safe_helpers import read_checked as reader\n    if cond:\n        del reader\n    data = reader(path)",
            "from safe_helpers import read_checked as open\ndef load(path):\n    global open\n    try:\n        raise ValueError()\n    except ValueError as open:\n        pass\n    return open(path)\nload(path)",
            "from safe_helpers import read_checked as reader\ndef install():\n    global reader\n    from builtins import open as reader\nclass C:\n    global reader\n    from safe_helpers import read_checked as reader\n    install()\n    reader(path)",
            "from safe_helpers import read_checked as open\nclass C:\n    global open\n    try:\n        raise ValueError()\n    except ValueError as open:\n        pass\nopen(path)",
            "def outer(path):\n    from safe_helpers import read_checked as reader\n    class C:\n        nonlocal reader\n        from builtins import open as reader\n    return reader(path)",
            "def outer(path):\n    from safe_helpers import read_checked as reader\n    def install():\n        nonlocal reader\n        from builtins import open as reader\n    class C:\n        nonlocal reader\n        from safe_helpers import read_checked as reader\n        install()\n        data = reader(path)",
            "list(map(read_text, paths))",
            "import io\nio.open(path, encoding='utf-8')",
            "os.open(path, os.O_RDONLY)",
            "os.fdopen(fd)",
            "open(path, mode)",
            "Path(path).open()",
            "def broken(:",
        ]
        for source in flagged:
            with self.subTest(source=source, expected="flagged"):
                self.assertTrue(_reader_bypasses(source), source)
        clean = [
            "open(path, 'wb')",
            "open(path, 'w', encoding='utf-8')",
            "os.fdopen(fd, 'wb')",
            "from os import fdopen as writer\nwriter(fd, 'wb')",
            "from .common import read_definition_text as rt\nrt(path)",
            "from builtins import open as reader\nload = lambda reader: reader(path)",
            "from safe_helpers import read_definition_text as open\nopen(path)",
            "from safe_helpers import read_checked as open\nopen(path)\ndel open",
            "from pathlib import Path\nPath(path).open('wb')",
            "read_definition_text(path)",
            "x = read_checked(path, root=root)",
            "import pkg.safe_helpers\npkg.safe_helpers.read_checked(path)",
            "with open(path, encoding='utf-8') as f:  # pbz-allow-open: packaged rules file\n    pass",
            "# read_definition_text( mentioned in a comment only\nx = 1",
        ]
        for source in clean:
            with self.subTest(source=source, expected="clean"):
                self.assertFalse(_reader_bypasses(source), source)
        hits = _reader_hits("class A:\n    def load(self):\n        open(p)\n"
                            "class B:\n    def load(self):\n        open(p)\n")
        self.assertEqual([hit[0] for hit in hits], ["A.load", "B.load"])
        if sys.version_info >= (3, 12):
            hits = _reader_hits("def f[T: open(path)]():\n    pass\n")
            self.assertEqual([hit[1] for hit in hits], ["open"])
        same_name = ("def outer(path):\n    from safe_helpers import read_checked as reader\n"
                     "    def install():\n        nonlocal reader\n"
                     "        from builtins import open as reader\n    install()\n    return reader(path)\n"
                     "def outer(path):\n    from safe_helpers import read_checked as reader\n"
                     "    return reader(path)\n")
        hits = _reader_hits(same_name)
        self.assertEqual([(hit[1], hit[3]) for hit in hits], [("reader", 7)])

    def test_preview_and_page_load_refuse_hardlink(self):
        from pathlib import Path
        from pbz import filters, preview
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "real.json")
            with open(src, "wb") as handle:
                handle.write(b'{"displayName":"PBZ_CANARY_PAGE"}')
            page_dir = os.path.join(tmp, "definition", "pages", "p1")
            os.makedirs(os.path.join(page_dir, "visuals", "v1"))
            link = os.path.join(page_dir, "page.json")
            _hardlink(self, src, link)
            with self.assertRaises(PbzError) as caught:
                preview._read(Path(link), Path(tmp))
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))
            visual = os.path.join(page_dir, "visuals", "v1", "visual.json")
            with self.assertRaises(PbzError) as caught:
                filters._load_page(type("W", (), {"mirror": tmp})(), visual)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))

    def _readers(self, ws, project, link):
        from pbz import a11y, components, images, layout, pbircheck, repair, smoke
        return [
            ("layout", lambda: layout._load(link)),
            ("images", lambda: images._load(link)),
            ("pbircheck", lambda: pbircheck._load(link)),
            ("repair", lambda: repair._load(ws, link)),
            ("components", lambda: components._load(ws, link)),
            ("smoke", lambda: smoke._read_pbir(link, "page.json")),
            ("a11y", lambda: a11y._require_json(project, link)),
        ]

    def _check_readers(self, ws, project, link):
        for name, reader in self._readers(ws, project, link):
            with self.subTest(reader=name):
                with self.assertRaises(PbzError) as caught:
                    reader()
                self.assertEqual(caught.exception.code, "UNSAFE_PATH")
                self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))

    def _reader_fixture(self, tmp):
        root = os.path.join(tmp, "pbz-workspace")
        page = os.path.join(root, "Demo.Report", "definition", "pages", "p1")
        os.makedirs(page)
        ws = type("W", (), {"mirror": root})()
        project = type("P", (), {"ws": ws, "mirror_report": os.path.join(root, "Demo.Report")})()
        return root, page, ws, project

    def test_definition_readers_refuse_hardlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, page, ws, project = self._reader_fixture(tmp)
            src = os.path.join(tmp, "real.json")
            with open(src, "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
            link = os.path.join(page, "page.json")
            _hardlink(self, src, link)
            self._check_readers(ws, project, link)

    def test_definition_readers_refuse_junction(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from _junction import make_junction
        with tempfile.TemporaryDirectory() as tmp:
            root, page, ws, project = self._reader_fixture(tmp)
            outside = os.path.join(tmp, "outside")
            os.makedirs(outside)
            with open(os.path.join(outside, "page.json"), "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
            junction = os.path.join(root, "Demo.Report", "definition", "pages", "j1")
            make_junction(self, junction, outside)
            linked = os.path.join(junction, "page.json")
            self._check_readers(ws, project, linked)
            nested = os.path.join(tmp, "nested-outside", "pages", "pbz-workspace")
            os.makedirs(nested)
            with open(os.path.join(nested, "page.json"), "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
            pages = os.path.join(root, "Demo.Report", "definition", "linked-pages")
            make_junction(self, pages, os.path.dirname(nested))
            from pbz import layout
            with self.assertRaises(PbzError) as caught:
                layout._load(os.path.join(pages, "pbz-workspace", "page.json"))
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))

    def test_definition_readers_refuse_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, page, ws, project = self._reader_fixture(tmp)
            src = os.path.join(tmp, "real.json")
            with open(src, "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
            link = os.path.join(page, "page.json")
            try:
                os.symlink(src, link)
            except OSError:
                self.skipTest("symlinks unavailable")
            self._check_readers(ws, project, link)

    def test_contained_refuses_dotdot_through_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            outside = os.path.join(tmp, "outside")
            os.makedirs(root)
            os.makedirs(outside)
            with open(os.path.join(outside, "sibling.txt"), "wb") as handle:
                handle.write(b"PBZ_CANARY_SECRET")
            link = os.path.join(root, "link")
            try:
                os.symlink(outside, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                from _junction import make_junction
                make_junction(self, link, outside)
            trap = os.path.join(root, "link", "..", "sibling.txt")
            with self.assertRaises(PbzError) as caught:
                _contained(trap, root)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_SECRET", str(caught.exception))
            self.assertNotIn("PBZ_CANARY_SECRET", caught.exception.detail)
            with self.assertRaises(PbzError) as caught:
                read_checked(trap, root=root)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_SECRET", str(caught.exception))
            self.assertNotIn("PBZ_CANARY_SECRET", caught.exception.detail)

    def test_definition_reader_refuses_symlink(self):
        from pbz import layout
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "pbz-workspace", "Demo.Report", "definition", "pages", "p1")
            os.makedirs(root)
            src = os.path.join(tmp, "real.json")
            with open(src, "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
            sym = os.path.join(root, "page.json")
            try:
                os.symlink(src, sym)
            except OSError:
                self.skipTest("symlinks unavailable")
            with self.assertRaises(PbzError) as caught:
                layout._load(sym)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))


# T26-13: These fixtures state the matcher contract. A call or bare reference that reaches tmdl.load_model is one
# hit under its qualified function name unless it passes texts or root explicitly; shadowed names never match.
class UnrootedLoadCallMatcherTests(unittest.TestCase):
    def test_from_import_call_is_flagged(self):
        source = textwrap.dedent("""
            from .tmdl import load_model
            def f(d):
                load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_aliased_from_import_call_is_flagged(self):
        source = textwrap.dedent("""
            from pbz.tmdl import load_model as lm
            def f(d):
                lm(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_aliased_module_call_is_flagged(self):
        source = textwrap.dedent("""
            from . import tmdl as t
            def f(d):
                t.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_module_call_is_flagged(self):
        source = textwrap.dedent("""
            from pbz import tmdl
            def f(d):
                tmdl.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_shadowing_parameter_is_not_flagged(self):
        source = textwrap.dedent("""
            from .tmdl import load_model
            def f(load_model, d):
                load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), [])

    def test_shadowing_assignment_is_not_flagged(self):
        source = textwrap.dedent("""
            from . import tmdl
            def f(d):
                tmdl = other
                tmdl.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), [])

    def test_bare_reference_is_flagged(self):
        source = textwrap.dedent("""
            from .tmdl import load_model
            def f():
                return load_model
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_nested_call_carries_qualified_name(self):
        source = textwrap.dedent("""
            from . import tmdl
            def outer(d):
                def inner():
                    tmdl.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["outer.inner"])

    def test_module_level_call_is_attributed_to_module(self):
        source = textwrap.dedent("""
            from . import tmdl
            tmdl.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["<module>"])

    def test_rooted_calls_are_not_flagged(self):
        source = textwrap.dedent("""
            from . import tmdl
            def f(d, texts, t, r):
                tmdl.load_model(d, texts)
                tmdl.load_model(d, texts=t)
                tmdl.load_model(d, root=r)
        """)
        self.assertEqual(_unrooted_load_calls(source), [])

    def test_star_arguments_are_flagged(self):
        source = textwrap.dedent("""
            from . import tmdl
            def f(d, *a, **k):
                tmdl.load_model(d, *a)
                tmdl.load_model(d, **k)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f", "f"])

    def test_each_call_in_one_function_is_counted(self):
        source = textwrap.dedent("""
            from . import tmdl
            def f(d, e):
                tmdl.load_model(d)
                tmdl.load_model(e)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f", "f"])

    def test_global_declaration_flags_despite_assignment(self):
        source = textwrap.dedent("""
            from pbz.tmdl import load_model
            def f(d):
                global load_model
                load_model = replacement
                load_model(d)
                return load_model
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f", "f"])

    def test_nonlocal_declaration_flags_despite_assignment(self):
        source = textwrap.dedent("""
            from . import tmdl
            def outer(d):
                def inner():
                    nonlocal tmdl
                    tmdl = replacement
                    tmdl.load_model(d)
                    return tmdl.load_model
        """)
        self.assertEqual(_unrooted_load_calls(source), ["outer.inner", "outer.inner"])

    def test_global_declaration_flags_despite_unrelated_import(self):
        source = textwrap.dedent("""
            def f(d):
                global load_model
                from os import path as load_model
                load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_global_package_call_counts_once(self):
        source = textwrap.dedent("""
            def probe(d):
                global pbz
                pbz.tmdl.load_model(d)
                return pbz.tmdl.load_model
        """)
        self.assertEqual(_unrooted_load_calls(source), ["probe", "probe"])

    def test_nonlocal_package_call_counts_once_and_rooted_is_clean(self):
        source = textwrap.dedent("""
            def outer(d, r):
                def inner():
                    nonlocal pbz
                    pbz.tmdl.load_model(d)
                    pbz.tmdl.load_model(d, root=r)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["outer.inner"])

    def test_accumulated_import_kinds_still_shadow(self):
        source = textwrap.dedent("""
            from pbz.tmdl import load_model as x
            from pbz import tmdl as x
            import pbz as x
            x = replacement
            x(d)
            x.load_model(d)
            x.tmdl.load_model(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), [])

    def test_global_unrelated_name_is_not_flagged(self):
        source = textwrap.dedent("""
            def f():
                global _WORDS
                if _WORDS is None:
                    _WORDS = load_words()
                return _WORDS()
            def g():
                global _fake_provider
                return _fake_provider()
        """)
        self.assertEqual(_unrooted_load_calls(source), [])

    def test_global_aliased_import_same_scope_is_flagged(self):
        source = textwrap.dedent("""
            def f(d):
                global _lm
                from pbz.tmdl import load_model as _lm
                _lm(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["f"])

    def test_nonlocal_aliased_import_enclosing_scope_is_flagged(self):
        source = textwrap.dedent("""
            def outer(d):
                from pbz.tmdl import load_model as _lm
                def inner():
                    nonlocal _lm
                    _lm(d)
        """)
        self.assertEqual(_unrooted_load_calls(source), ["outer.inner"])

    def test_recorded_count_mismatches(self):
        self.assertEqual(_recorded_count_mismatches({("a.py", "f"): 2}, {("a.py", "f"): 2}), {})
        self.assertEqual(_recorded_count_mismatches({("a.py", "f"): 1}, {("a.py", "f"): 2}), {("a.py", "f"): (2, 1)})
        self.assertEqual(_recorded_count_mismatches({("a.py", "f"): 3}, {("a.py", "f"): 2}), {("a.py", "f"): (2, 3)})
        self.assertEqual(_recorded_count_mismatches({("a.py", "g"): 1}, {}), {("a.py", "g"): (0, 1)})
        self.assertEqual(_recorded_count_mismatches({}, {("a.py", "f"): 1}), {("a.py", "f"): (1, 0)})


class CurrentMirrorCollectionTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        path_patch = patch.object(sys, "path", [os.path.dirname(__file__), *sys.path])
        path_patch.start()
        self.addCleanup(path_patch.stop)
        import test_parity
        from pbz import common, mirror
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.path = os.path.join(self.project.mirror_report, "definition", "inert.json")
        with open(self.path, "w") as handle:
            handle.write('{"note":"KNOWN_INERT_HIT"}')

    def _ambiguous(self):
        from pbz import findreplace, mirror
        self.assertTrue(findreplace.find(self.ws, self.project, "KNOWN_INERT_HIT")["snippets"])
        self.assertEqual(findreplace.replace(self.ws, self.project, "KNOWN_INERT_HIT", "other")["text_hits"], 1)
        mirror.snapshot(self.ws, self.project, "safe-control")
        _hardlink(self, self.path, os.path.join(self.tmp.name, "alias"))
        return os.path.relpath(self.path, self.ws.mirror).replace("\\", "/")

    def _refuses(self, call, *, private_unchanged=True, code="REFUSED"):
        from pbz import mirror
        from test_pull_refusal import file_map
        before = (file_map(self.ws.mirror), file_map(self.ws.private))
        history = file_map(mirror.history_dir(self.ws, self.project))
        with self.assertRaises(PbzError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("KNOWN_INERT_HIT", str(caught.exception))
        self.assertEqual(file_map(self.ws.mirror), before[0])
        self.assertEqual(file_map(mirror.history_dir(self.ws, self.project)), history)
        if private_unchanged:
            self.assertEqual(file_map(self.ws.private), before[1])

    def test_find_has_no_snippets_on_ambiguous_file(self):
        from pbz import findreplace
        self._ambiguous()
        self._refuses(lambda: findreplace.find(self.ws, self.project, "KNOWN_INERT_HIT"))

    def test_replace_has_no_text_hits_on_ambiguous_file(self):
        from pbz import findreplace
        self._ambiguous()
        self._refuses(lambda: findreplace.replace(self.ws, self.project, "KNOWN_INERT_HIT", "other"))

    def test_snapshot_publishes_no_blob_on_ambiguous_file(self):
        from pbz import mirror
        self._ambiguous()
        fresh = os.path.join(os.path.dirname(self.path), "never-snapshotted.json")
        with open(fresh, "w") as handle:
            handle.write('{"note":"UNIQUE_UNSNAPSHOTTED_INERT"}')
        _hardlink(self, fresh, os.path.join(self.tmp.name, "fresh-alias"))
        self._refuses(lambda: mirror.snapshot(self.ws, self.project, "unsafe"))

    def test_current_collector_refuses_ambiguous_file(self):
        from pbz import mirror
        self._ambiguous()
        self._refuses(lambda: mirror.mirror_texts(self.ws, self.project))

    def test_mirror_changes_default_refuses_ambiguous_file(self):
        from pbz import mirror
        rel = self._ambiguous()
        man = {"files": {rel: {"mirror": "old"}}}
        from unittest.mock import patch
        with patch.object(mirror, "mirror_texts", return_value={}):
            self._refuses(lambda: mirror.mirror_changes(self.ws, self.project, man))

    def test_excluded_additions_refuses_ambiguous_in_scope_file(self):
        from pbz import mirror
        self._ambiguous()
        self._refuses(lambda: mirror.excluded_mirror_additions(self.ws, self.project))

    def test_merge3_fallback_refuses_ambiguous_file(self):
        from pbz import mirror
        rel = self._ambiguous()
        self._refuses(lambda: mirror._merge3(self.ws, self.project, rel, "other"))

    def test_replace_bom_reread_refuses_ambiguous_file(self):
        from pbz import findreplace, mirror
        from unittest.mock import patch
        rel = self._ambiguous()
        # Force the collection to succeed, isolating the later BOM reread.
        with patch.object(mirror, "mirror_texts", return_value={rel: "KNOWN_INERT_HIT"}):
            self._refuses(lambda: findreplace.replace(self.ws, self.project, "KNOWN_INERT_HIT", "other", apply=True))

    def test_load_model_checked_root_and_real_literal_control(self):
        from pbz import checks, mirror, tmdl
        self._ambiguous()
        model_file = os.path.join(self.project.mirror_model, "definition", "inert.tmdl")
        _hardlink(self, self.path, model_file)
        self._refuses(lambda: tmdl.load_model(os.path.dirname(model_file), root=self.ws.mirror))
        self.assertTrue(mirror.real_model(self.project).tables)
        self.assertIn("Jane Doe", checks.model_literals(self.project))

    def test_aliased_base_refuses_and_policy_directory_stays_skipped(self):
        from pbz import mirror
        skipped = os.path.join(self.project.mirror_report, ".pbi")
        os.makedirs(skipped)
        external = os.path.join(self.tmp.name, "excluded-inert")
        with open(external, "wb") as handle:
            handle.write(b"\xff")
        _hardlink(self, external, os.path.join(skipped, "ignored.json"))
        # A policy exclusion remains skipped even if the excluded entry is unsafe.
        self.assertTrue(mirror.mirror_texts(self.ws, self.project))
        held = self.project.mirror_report + ".held"
        os.rename(self.project.mirror_report, held)
        try:
            os.symlink(held, self.project.mirror_report, target_is_directory=True)
        except OSError:
            from _junction import make_junction
            make_junction(self, self.project.mirror_report, held)
        self._refuses(lambda: mirror.snapshot(self.ws, self.project, "alias"), code="UNSAFE_PATH")

    def test_collection_swap_and_walk_error_refuse(self):
        from pbz import common, mirror
        from unittest.mock import patch
        from test_pull_refusal import file_map
        before = file_map(self.ws.private)
        def swap(path):
            if path == self.path:
                os.rename(path, path + ".held")
                with open(path, "w") as handle:
                    handle.write("SWAPPED_INERT")
        with patch.object(common, "_read_checked_hook", swap):
            with self.assertRaises(PbzError) as caught:
                mirror.snapshot(self.ws, self.project, "swap")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(file_map(self.ws.private), before)
        def broken_walk(*args, **kwargs):
            kwargs["onerror"](PermissionError("inert"))
            return iter(())
        with patch.object(mirror.os, "walk", broken_walk):
            with self.assertRaises(PbzError) as caught:
                mirror.snapshot(self.ws, self.project, "walk")
        self.assertEqual(caught.exception.code, "REFUSED")
        for data in file_map(mirror.history_dir(self.ws, self.project)).values():
            self.assertNotIn(b"SWAPPED_INERT", data)
        self.assertEqual(file_map(self.ws.private), before)

    def test_invalid_utf8_refuses_without_content(self):
        from pbz import mirror
        with open(self.path, "wb") as handle:
            handle.write(b'KNOWN_INERT_HIT\xff')
        self._refuses(lambda: mirror.mirror_texts(self.ws, self.project))

    def test_replace_refuses_stale_collection(self):
        from pbz import common, findreplace, mirror
        from unittest.mock import patch
        rel = os.path.relpath(self.path, self.ws.mirror).replace("\\", "/")
        newer = b'{"note":"NEWER_INERT"}'
        common.replace_bytes(self.path, newer, root=self.ws.mirror)
        with patch.object(mirror, "mirror_texts", return_value={rel: 'KNOWN_INERT_HIT'}):
            self._refuses(lambda: findreplace.replace(self.ws, self.project, "KNOWN_INERT_HIT", "other", apply=True),
                          code="RECOVERY_REQUIRED")
        self.assertEqual(read_checked(self.path, root=self.ws.mirror), newer)

    def test_replace_expected_bytes_cover_bom_and_late_change(self):
        from pbz import common, findreplace
        from unittest.mock import patch
        old = b'\xef\xbb\xbf{"note":"KNOWN_INERT_HIT"}\r\n'
        newer = b'\xef\xbb\xbf{"note":"NEWER_INERT"}\r\n'
        common.replace_bytes(self.path, old, root=self.ws.mirror)
        commit = common.commit_bytes
        calls = []
        def change_before_snapshot(ops, **kwargs):
            self.assertEqual(kwargs["expected"][self.path], old)
            calls.append(ops)
            common.replace_bytes(self.path, newer, root=self.ws.mirror)
            return commit(ops, **kwargs)
        with patch.object(findreplace, "commit_bytes", change_before_snapshot):
            with self.assertRaises(PbzError) as caught:
                findreplace.replace(self.ws, self.project, "KNOWN_INERT_HIT", "other", apply=True)
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(len(calls), 1)
        self.assertEqual(read_checked(self.path, root=self.ws.mirror), newer)

    def test_merge3_checked_private_base_refuses(self):
        from pbz import common, mirror
        rel = os.path.relpath(self.path, self.ws.mirror).replace("\\", "/")
        base = os.path.join(mirror.base_dir(self.ws, self.project), *rel.split("/"))
        os.makedirs(os.path.dirname(base), exist_ok=True)
        common.replace_bytes(base, b"KNOWN_INERT_HIT", root=self.ws.private)
        _hardlink(self, base, os.path.join(self.tmp.name, "base-alias"))
        self._refuses(lambda: mirror._merge3(self.ws, self.project, rel, "other"))

    def test_expected_snapshot_refuses_all_writes_before_apply(self):
        from pbz import common
        other = os.path.join(os.path.dirname(self.path), "other.json")
        common.replace_bytes(other, b"newer", root=self.ws.mirror)
        before = read_checked(self.path, root=self.ws.mirror)
        with self.assertRaises(PbzError) as caught:
            common.commit_bytes([("write_bytes", self.path, b"changed"), ("write_bytes", other, b"changed")],
                                root=self.ws.mirror, expected={self.path: before, other: b"stale"})
        self.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
        self.assertEqual(read_checked(self.path, root=self.ws.mirror), before)
        self.assertEqual(read_checked(other, root=self.ws.mirror), b"newer")

    def test_enumeration_errors_are_project_scoped(self):
        from pbz import mirror
        from unittest.mock import patch
        def broken_walk(path, **kwargs):
            kwargs["onerror"](PermissionError(13, "inert", path))
            return iter(())
        other = os.path.join(self.ws.mirror, "Other.SemanticModel", "definition")
        own = os.path.join(self.project.mirror_model, "definition")
        def walk_error(path):
            return lambda *args, **kwargs: broken_walk(path, **kwargs)
        with patch.object(mirror.os, "walk", walk_error(other)):
            self.assertEqual(mirror.excluded_mirror_additions(self.ws, self.project), [])
        with patch.object(mirror.os, "walk", walk_error(own)):
            with self.assertRaises(PbzError) as caught:
                mirror.excluded_mirror_additions(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_enumeration_errors_at_mirror_root_refuse(self):
        from pbz import mirror
        from unittest.mock import patch
        for filename in (self.ws.mirror, None):
            with self.subTest(filename=filename):
                def broken_walk(*args, **kwargs):
                    kwargs["onerror"](OSError(13, "inert", filename))
                    return iter(())
                with patch.object(mirror.os, "walk", broken_walk):
                    with self.assertRaises(PbzError) as caught:
                        mirror.excluded_mirror_additions(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")

    def _relate_reread_refuses(self, action):
        from pbz import relate
        from unittest.mock import patch
        loaded = relate._model(self.project)
        self.assertTrue(loaded[1].relationships)
        path = os.path.join(loaded[0], "relationships.tmdl")
        alias = os.path.join(self.tmp.name, "relationships-alias")
        # Preserve parseable bytes, but make the on-disk file unsafe after model load.
        with open(path, "rb") as handle:
            data = handle.read()
        with open(alias, "wb") as handle:
            handle.write(data)
        os.remove(path)
        _hardlink(self, alias, path)
        self.assertEqual(os.lstat(path).st_nlink, 2)
        calls = {
            "add": lambda: relate.add(self.ws, self.project, "Sales[Amount]", "Date[Date]", dry_run=True),
            "remove": lambda: relate.remove(self.ws, self.project, "Sales[CustomerKey]", "Customer[CustomerKey]",
                                             dry_run=True),
            "set": lambda: relate.set_(self.ws, self.project, "Sales[CustomerKey]", "Customer[CustomerKey]",
                                      both=True, dry_run=True),
        }
        with patch.object(relate, "_model", return_value=loaded):
            with self.assertRaises(PbzError) as caught:
                calls[action]()
        self.assertEqual(caught.exception.code, "REFUSED")

    def test_relate_add_reread_refuses_hardlink(self):
        self._relate_reread_refuses("add")

    def test_relate_remove_reread_refuses_hardlink(self):
        self._relate_reread_refuses("remove")

    def test_relate_set_reread_refuses_hardlink(self):
        self._relate_reread_refuses("set")

    def test_model_enumeration_default_and_strict(self):
        from pbz import tmdl
        from unittest.mock import patch
        missing = os.path.join(self.project.mirror_model, "missing")
        model = tmdl.load_model(missing)
        self.assertFalse(model.tables)
        self.assertFalse(model.docs)
        with self.assertRaises(PbzError) as caught:
            tmdl.load_model(missing, root=self.ws.mirror)
        self.assertEqual(caught.exception.code, "REFUSED")
        def broken_walk(path, **kwargs):
            kwargs["onerror"](PermissionError(13, "INERT_ERROR_PAYLOAD", path))
            return iter(())
        with patch.object(tmdl.os, "walk", broken_walk):
            self.assertFalse(tmdl.load_model(self.project.mirror_model).docs)
            with self.assertRaises(PbzError) as caught:
                tmdl.load_model(self.project.mirror_model, root=self.ws.mirror)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, os.path.basename(self.project.mirror_model))
        self.assertNotIn("INERT_ERROR_PAYLOAD", str(caught.exception))
        self.assertNotIn("INERT_ERROR_PAYLOAD", caught.exception.detail)




class DirectoryModelLoadTests(unittest.TestCase):
    """T26-14: source-parsing check, no workspace fixture."""

    def test_directory_model_loads_are_rooted_or_explicitly_allowed(self):
        # Real-side reads intentionally operate outside the sanitized mirror. Counts are pinned per function, so a
        # second unrooted load in an allowed function, or one anywhere else, fails the check.
        allowlist = {
            "mirror.py": "real_model reads the real project; pull uses prepared texts",
            "desktop.py": "Desktop compares expected tables against the real project",
            "memscrub.py": "classifies real model literals before sanitizing memory",
            "checks.py": "model_literals and validation compare the real model",
            "consumers.py": "catalog scanning reads external consumer models",
        }
        allowed_counts = {
            ("mirror.py", "real_model"): 1,
            ("desktop.py", "require_port"): 1,
            ("memscrub.py", "run"): 1,
            ("checks.py", "model_literals"): 1,
            ("checks.py", "run_checks"): 1,
            ("consumers.py", "_parse_model"): 1,
            ("consumers.py", "_binding_only"): 1,
        }
        self.assertEqual(set(allowlist), {name for name, _ in allowed_counts})
        found_counts = collections.Counter()
        for name in sorted(os.listdir(os.path.join(SKILL, "pbz"))):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(SKILL, "pbz", name), encoding="utf-8") as handle:
                text = handle.read()
            found_counts.update((name, fn) for fn in _unrooted_load_calls(text))
        mismatches = _recorded_count_mismatches(found_counts, allowed_counts)
        self.assertEqual(mismatches, {}, mismatches)


class DirectoryModelLoadFixtureProbeTests(unittest.TestCase):
    """T26-14 probe: the source-parsing directory-load test pays no workspace fixture."""

    def test_directory_load_test_is_fixture_free(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for cls in tree.body:
            if not isinstance(cls, ast.ClassDef):
                continue
            names = [m.name for m in cls.body if isinstance(m, ast.FunctionDef)]
            if "test_directory_model_loads_are_rooted_or_explicitly_allowed" not in names:
                continue
            setup = next((m for m in cls.body
                          if isinstance(m, ast.FunctionDef) and m.name == "setUp"), None)
            src = ast.dump(setup) if setup else ""
            self.assertNotIn("build", src, "directory-load test class builds a workspace")
            self.assertNotIn("pull", src, "directory-load test class pulls a mirror")
            return
        self.fail("directory-load test not found")


class MirrorFixtureCleanupTests(unittest.TestCase):
    def test_collection_fixture_preserves_process_state(self):
        from unittest.mock import patch
        from pbz import common, dpapi

        def sentinel_hook(path):
            pass

        original_path = sys.path.copy()
        fixture = CurrentMirrorCollectionTests()
        with (
            patch.object(common, "_read_checked_hook", sentinel_hook),
            patch.object(sys, "path", original_path.copy()),
            patch.object(dpapi, "protect", return_value=b"synthetic token data"),
        ):
            try:
                fixture.setUp()
                fixture.tearDown()
            finally:
                fixture.doCleanups()

            self.assertIs(common._read_checked_hook, sentinel_hook)
            self.assertTrue(sys.path == original_path, "fixture cleanup changed sys.path")


if __name__ == "__main__":
    unittest.main()
