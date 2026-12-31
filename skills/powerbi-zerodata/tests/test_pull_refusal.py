"""Pull refuses a late decode before any write. Run: python tests/test_pull_refusal.py
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, mirror  # noqa: E402


def file_map(root):
    out = {}
    if not os.path.isdir(root):
        return out
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


def no_tmp(root):
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if name.endswith(".pbz-tmp"):
                return False
    return True


_TOKENIZE = "tokenize_pbir"


def _docstring_nodes(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                out.add(id(body[0].value))
    return out


def _import_kind(node, alias):
    """Classify one import alias: "module", "func", "bad" (tokenize_pbir from elsewhere) or "other"."""
    if isinstance(node, ast.ImportFrom):
        if alias.name == "tokens" and ((node.level == 1 and node.module is None)
                                       or (node.level == 0 and node.module == "pbz")):
            return "module"
        if alias.name == _TOKENIZE:
            if ((node.level == 1 and node.module == "tokens")
                    or (node.level == 0 and node.module == "pbz.tokens")):
                return "func"
            return "bad"
    return "other"


def _definition_time(node):
    """Return the parts of a nested def/class/lambda evaluated in the enclosing scope when defined."""
    if isinstance(node, ast.ClassDef):
        return node.decorator_list + node.bases + [kw.value for kw in node.keywords]
    args = node.args
    out = args.defaults + [d for d in args.kw_defaults if d is not None]
    if isinstance(node, ast.Lambda):
        return out
    params = args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]
    out += [p.annotation for p in params if p is not None and p.annotation is not None]
    return node.decorator_list + out + ([node.returns] if node.returns is not None else [])


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _own_scope(nodes, definition_time=True):
    """Yield ``(node, shadow)`` for nodes evaluated in the scope owning ``nodes``.

    Nested def/class/lambda bodies are not entered; their definition-time parts
    (decorators, defaults, annotations, class bases and keywords) are, unless
    ``definition_time`` is false. Comprehensions are entered: ``shadow`` is the
    set of names bound by the targets of the comprehensions enclosing the node,
    which hide the owning scope's bindings there. A comprehension's first
    iterable is evaluated in the enclosing scope and keeps the outer ``shadow``.
    """
    stack = [(node, frozenset()) for node in nodes]
    while stack:
        node, shadow = stack.pop()
        yield node, shadow
        if isinstance(node, _COMPREHENSIONS):
            inner = shadow | {n.id for gen in node.generators for n in ast.walk(gen.target)
                              if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
            first = node.generators[0]
            stack.append((first.iter, shadow))
            for child in ast.iter_child_nodes(node):
                if child is first:
                    stack.extend((part, inner) for part in [first.target, *first.ifs])
                else:
                    stack.append((child, inner))
        elif not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            stack.extend((child, shadow) for child in ast.iter_child_nodes(node))
        elif definition_time:
            stack.extend((part, shadow) for part in _definition_time(node))


def _scope_bindings(nodes):
    """Map each name bound in the scope owning ``nodes`` to the list of its binding kinds.

    Comprehension targets bind in the comprehension, not here; a walrus inside
    a comprehension binds here.
    """
    out = {}
    for node, shadow in _own_scope(nodes):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                out.setdefault(bound, []).append(_import_kind(node, alias))
            continue
        names = []
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and node.id not in shadow:
            names = [node.id]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names = node.names
        elif type(node).__name__ in ("ExceptHandler", "MatchAs", "MatchStar"):
            names = [node.name] if node.name else []
        elif type(node).__name__ == "MatchMapping":
            names = [node.rest] if node.rest else []
        for bound in names:
            out.setdefault(bound, []).append("other")
    return out


def _tokenize_boundary_problems(sources):
    """Return problems for tokenize_pbir uses outside the one call in mirror._tokenize.

    Closed recognized forms: ``tokens.tokenize_pbir(...)`` where ``tokens`` is
    bound by ``from . import tokens`` or ``from pbz import tokens`` (alias
    allowed), and a name bound by ``from .tokens import tokenize_pbir`` or
    ``from pbz.tokens import tokenize_pbir`` (alias allowed). The binding must
    be the only binding of that name in the scope the call resolves to:
    _tokenize's own scope (parameters, assignments, imports) if it binds the
    name there, else module scope. Exactly one binding, so a repeated
    identical import is rejected too. Bindings made by the definition-time
    parts of a nested def, class or lambda (decorators, defaults,
    annotations, class bases and keywords) belong to the enclosing scope.
    Comprehension targets bind only inside their comprehension: they do not
    bind the enclosing scope, and a call inside a comprehension whose name is
    such a target resolves to it and does not count. A walrus inside a
    comprehension binds the enclosing scope. A ``nonlocal`` declaration of a
    name in any function nested in _tokenize counts as one more binding of
    that name in _tokenize. Imports in other functions do not count, and calls inside functions,
    classes or lambdas nested in _tokenize, including their definition-time
    parts, do not count. mirror.py must bind _tokenize exactly once, as one top-level def.
    Any other Name, Attribute or non-docstring string reference is a problem.
    """
    problems = []
    for name in sorted(sources):
        try:
            tree = ast.parse(sources[name], filename=name)
        except SyntaxError as err:
            problems.append(f"{name}:{err.lineno}: syntax error")
            continue
        funcs = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            for alias in node.names:
                kind = _import_kind(node, alias)
                if kind == "func":
                    funcs.add(alias.asname or alias.name)
                elif kind == "bad":
                    problems.append(f"{name}:{node.lineno}: unrecognized import of {_TOKENIZE}")

        allowed = set()
        if name == "mirror.py":
            module_scope = _scope_bindings(tree.body)
            rebound = {n for node in ast.walk(tree) if isinstance(node, ast.Global) for n in node.names}
            wrappers = [top for top in tree.body
                        if isinstance(top, ast.FunctionDef) and top.name == "_tokenize"]
            if (len(wrappers) != 1 or len(module_scope["_tokenize"]) != 1
                    or "_tokenize" in rebound):
                problems.append(f"{name}: expected exactly one top-level _tokenize binding")
                wrappers = []
            for top in wrappers:
                local = _scope_bindings(top.body)
                args = top.args
                for arg in args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]:
                    if arg is not None:
                        local.setdefault(arg.arg, []).append("other")
                for node in ast.walk(top):
                    if isinstance(node, ast.Nonlocal):
                        for ident in node.names:
                            if ident in local:
                                local[ident].append("other")

                def resolve(ident, shadow, local=local):
                    if ident in shadow:
                        return None
                    if ident in local:
                        kinds = local[ident]
                    elif ident in rebound or "*" in module_scope:
                        return None
                    else:
                        kinds = module_scope.get(ident, [])
                    return kinds[0] if len(kinds) == 1 else None

                for node, shadow in _own_scope(top.body, definition_time=False):
                    if not isinstance(node, ast.Call):
                        continue
                    func = node.func
                    if ((isinstance(func, ast.Attribute) and func.attr == _TOKENIZE
                         and isinstance(func.value, ast.Name)
                         and resolve(func.value.id, shadow) == "module")
                            or (isinstance(func, ast.Name) and resolve(func.id, shadow) == "func")):
                        allowed.add(id(func))
            if len(allowed) != 1:
                problems.append(f"{name}: expected exactly one {_TOKENIZE} call in _tokenize, "
                                f"found {len(allowed)}")
                allowed.clear()
        docstrings = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if id(node) in allowed:
                continue
            if isinstance(node, ast.Attribute) and node.attr == _TOKENIZE:
                problems.append(f"{name}:{node.lineno}: {_TOKENIZE} attribute reference")
            elif isinstance(node, ast.Name) and (node.id in funcs or node.id == _TOKENIZE):
                problems.append(f"{name}:{node.lineno}: {_TOKENIZE} name reference {node.id}")
            elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
                  and _TOKENIZE in node.value and id(node) not in docstrings):
                problems.append(f"{name}:{node.lineno}: {_TOKENIZE} string constant")
    return problems


# Green2 contract: _tokenize_boundary_problems(sources) takes a mapping of
# module filenames to Python source and returns a list of problem strings.
# Only mirror.py may call tokenize_pbir, exactly once inside _tokenize.
class TokenizeBoundaryTests(unittest.TestCase):
    def test_recognized_calls_are_confined_to_mirror(self):
        for binding, call in (("from . import tokens", "tokens.tokenize_pbir"),
                              ("from pbz import tokens as tok", "tok.tokenize_pbir"),
                              ("from .tokens import tokenize_pbir as tp", "tp")):
            with self.subTest(binding=binding):
                source = f"{binding}\ndef _tokenize(x):\n    return {call}(x)\n"
                self.assertEqual(_tokenize_boundary_problems({"mirror.py": source}), [])
                self.assertTrue(_tokenize_boundary_problems(
                    {"mirror.py": source, "other.py": source}))

    def test_stray_references_and_docstrings(self):
        mirror = "from . import tokens\ndef _tokenize(x):\n    return tokens.tokenize_pbir(x)\n"
        for source, flagged in (("from . import tokens\nf = tokens.tokenize_pbir", True),
                                ("from . import tokens\ngetattr(tokens, 'tokenize_pbir')(x)", True),
                                ("name = 'tokenize_pbir'", True),
                                ('"""See tokens.tokenize_pbir."""', False)):
            with self.subTest(source=source):
                problems = _tokenize_boundary_problems({"mirror.py": mirror, "other.py": source})
                self.assertEqual(bool(problems), flagged)

    def test_binding_scope_and_wrapper_are_exact(self):
        call = "    return tokens.tokenize_pbir(x)\n"
        imp = "from . import tokens\n"
        wrapper = "def _tokenize(x):\n" + call
        accepted = (
            imp + wrapper,
            "from pbz import tokens\n" + wrapper,
            "def _tokenize(x):\n    from . import tokens\n" + call,
            "def _tokenize(x):\n    from .tokens import tokenize_pbir as tp\n    return tp(x)\n",
            "from pbz.tokens import tokenize_pbir\ndef _tokenize(x):\n    return tokenize_pbir(x)\n",
            imp + "names = [tokens for tokens in ()]\n" + wrapper,
            imp + "def _tokenize(x):\n    names = {tokens: 1 for tokens in ()}\n" + call,
            imp + "def _tokenize(x):\n    return [tokens.tokenize_pbir(y) for y in (x,)][0]\n",
            imp + "def _tokenize(x, helper=lambda tokens: tokens):\n" + call,
            imp + "def _tokenize(x: (lambda tokens: tokens)):\n" + call,
            imp + "def _tokenize(x=(lambda tokens: tokens)):\n" + call,
        )
        rejected = {
            "no import": wrapper,
            "parameter shadow": imp + "def _tokenize(tokens):\n" + call.replace("(x)", "(tokens)"),
            "keyword-only shadow": imp + "def _tokenize(x, *, tokens=None):\n" + call,
            "local rebinding": imp + "def _tokenize(x):\n    tokens = x\n" + call,
            "module rebinding": imp + "tokens = None\n" + wrapper,
            "global rebinding": imp + wrapper + "def reset():\n    global tokens\n    tokens = None\n",
            "unrelated local import": "def helper():\n    from . import tokens\n" + wrapper,
            "unrecognized import": "import tokens\n" + wrapper,
            "nested function": imp + "def _tokenize(x):\n    def inner():\n    "
                                     + call + "    return inner()\n",
            "nested lambda": imp + "def _tokenize(x):\n    return (lambda: tokens.tokenize_pbir(x))()\n",
            "nested class": imp + "def _tokenize(x):\n    class C:\n        y = tokens.tokenize_pbir(x)\n"
                                  "    return C.y\n",
            "two calls": imp + "def _tokenize(x):\n    tokens.tokenize_pbir(x)\n" + call,
            "duplicate wrapper": imp + wrapper + "def _tokenize(x):\n    return x\n",
            "duplicate wrapper first": imp + "def _tokenize(x):\n    return x\n" + wrapper,
            "wrapper rebound": imp + wrapper + "_tokenize = None\n",
            "wrapper not top-level": imp + "if True:\n    def _tokenize(x):\n    " + call,
            "async wrapper": imp + "async def _tokenize(x):\n" + call,
            "duplicate module import": imp + imp + wrapper,
            "duplicate local import": "def _tokenize(x):\n    from . import tokens\n"
                                      "    from . import tokens\n" + call,
            "duplicate direct alias": "def _tokenize(x):\n"
                                      + "    from .tokens import tokenize_pbir as tp\n" * 2
                                      + "    return tp(x)\n",
            "nested default rebinding": imp + "def _tokenize(x):\n"
                                        "    def inner(y=(tokens := None)):\n        return y\n" + call,
            "nested lambda default rebinding": imp + "def _tokenize(x):\n"
                                               "    (lambda y=(tokens := None): y)()\n" + call,
            "nested decorator rebinding": imp + "def _tokenize(x):\n"
                                          "    @(tokens := staticmethod)\n"
                                          "    def inner():\n        pass\n" + call,
            "nested class base rebinding": imp + "def _tokenize(x):\n"
                                           "    class C((tokens := object)):\n        pass\n" + call,
            "nested class keyword rebinding": imp + "def _tokenize(x):\n"
                                              "    class C(metaclass=(tokens := type)):\n"
                                              "        pass\n" + call,
            "module default rebinding": imp + "def helper(y=(tokens := None)):\n    return y\n"
                                        + wrapper,
            "wrapper default rebinding": imp + "def _tokenize(x, y=(tokens := None)):\n" + call,
            "module class base rebinding": imp + "class C((tokens := object)):\n    pass\n" + wrapper,
            "nested default call": imp + "def _tokenize(x):\n"
                                   "    def inner(y=tokens.tokenize_pbir(x)):\n        return y\n"
                                   "    return inner()\n",
            "call resolves comprehension shadow": imp + "def _tokenize(x):\n"
                                                  "    return [tokens.tokenize_pbir(x)"
                                                  " for tokens in (tokens,)][0]\n",
            "call resolves later comprehension shadow": imp + "def _tokenize(x):\n"
                                                        "    return [tokens.tokenize_pbir(x) for y in (x,)"
                                                        " for tokens in (y,)][0]\n",
            "comprehension walrus rebinding": imp + "def _tokenize(x):\n"
                                              "    [(tokens := y) for y in (x,)]\n" + call,
            "nested nonlocal rebinding": "def _tokenize(x):\n    from . import tokens\n"
                                         "    def reset():\n        nonlocal tokens\n"
                                         "        tokens = None\n" + call,
            "deep nested nonlocal rebinding": "def _tokenize(x):\n    from . import tokens\n"
                                              "    def outer():\n        def reset():\n"
                                              "            nonlocal tokens\n"
                                              "            tokens = None\n" + call,
        }
        for source in accepted:
            with self.subTest(source=source):
                self.assertEqual(_tokenize_boundary_problems({"mirror.py": source}), [])
        for label, source in rejected.items():
            with self.subTest(label=label):
                compile(source, "mirror.py", "exec")
                self.assertTrue(_tokenize_boundary_problems({"mirror.py": source}))



def register_junction_cleanup(case, junction, held=None):
    def cleanup():
        # Once restored, the original directory must survive repeated cleanup.
        if held is not None and not os.path.lexists(held):
            return
        try:
            os.rmdir(junction)
        except FileNotFoundError:
            pass
        if held is not None:
            os.rename(held, junction)

    case.addCleanup(cleanup)


def assert_t27_2_junction_cleanup(
    witness, method_name, operation, *, replaces_directory=False, rebase_probe=False,
    before_rebase_pull=False,
):
    target_test = type(witness)(method_name)
    operation_owner = target_test if before_rebase_pull else mirror
    original_operation = getattr(operation_owner, operation)
    original_cleanup = tempfile.TemporaryDirectory.cleanup
    original_open = open
    created = []
    at_destruction = []
    failure_message = "T27-2 injected failure after junction creation"

    def directory_identity(path):
        if not path.exists():
            return None
        info = path.stat()
        return info.st_dev, info.st_ino

    def make_directory(command, *, capture_output):
        *prefix, link_name, target_name = command
        witness.assertEqual(prefix, ["cmd", "/c", "mklink", "/J"])
        link, target = Path(link_name), Path(target_name)
        held = link.with_name(link.name + ".held")
        original_identity = directory_identity(held)
        witness.assertEqual(original_identity is not None, replaces_directory)
        canary = next(target.iterdir(), target / "CANARY-T27-2.bin")
        if not canary.exists():
            canary.write_bytes(b"CANARY-T27-2")
        link.mkdir()
        witness.assertEqual(list(link.iterdir()), [])
        created.append((link, held, canary, original_identity, canary.read_bytes()))
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    def open_rebase_probe(path, *args, **kwargs):
        # Preserve the target test's canary probe while leaving the stand-in empty.
        if rebase_probe and created:
            link, _, canary, _, _ = created[0]
            if path == os.fspath(link / canary.name):
                path = canary
        return original_open(path, *args, **kwargs)

    def fail_after_creation(*args, **kwargs):
        if not created:
            return original_operation(*args, **kwargs)
        raise AssertionError(failure_message)

    def snapshot_then_cleanup(directory):
        try:
            if directory is getattr(target_test, "tmp", None) and created:
                link, held, canary, _, _ = created[0]
                at_destruction.append({
                    "junction path exists": os.path.lexists(link),
                    "original directory identity": directory_identity(link),
                    ".held exists": os.path.lexists(held),
                    "target canary": canary.read_bytes() if canary.exists() else None,
                })
        finally:
            original_cleanup(directory)

    with (
        patch("subprocess.run", side_effect=make_directory),
        patch("builtins.open", side_effect=open_rebase_probe),
        patch.object(operation_owner, operation, side_effect=fail_after_creation),
        patch.object(tempfile.TemporaryDirectory, "cleanup", snapshot_then_cleanup),
    ):
        result = target_test.run()

    witness.assertEqual(len(created), 1, result.errors + result.failures + result.skipped)
    witness.assertEqual(result.errors + result.skipped, [])
    witness.assertEqual(len(result.failures), 1, result.failures)
    witness.assertIn(f"AssertionError: {failure_message}", result.failures[0][1])
    _, _, _, original_identity, canary_contents = created[0]
    witness.assertEqual(at_destruction, [{
        "junction path exists": replaces_directory,
        "original directory identity": original_identity,
        ".held exists": False,
        "target canary": canary_contents,
    }])


class PullRefusalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)

    def _refusal_snapshot(self):
        """Every pull-published state a refusal must leave as it was."""
        mirror_files = file_map(self.ws.mirror)
        private_files = file_map(self.ws.private)
        private = Path(self.ws.private).absolute()

        def snapshot_view(root):
            path = Path(root).absolute()
            if (".." in path.parts or not path.is_relative_to(private) or not path.is_dir()
                    or any(common._reparse_link(part) for part in (path, *path.parents))):
                return file_map(root)
            if path == private:
                return private_files.copy()
            prefix = path.relative_to(private).as_posix() + "/"
            normalized_prefix = os.path.normcase(prefix)
            return {
                name[len(prefix):]: data
                for name, data in private_files.items()
                if os.path.normcase(name).startswith(normalized_prefix)
            }

        return {
            "mirror": mirror_files,
            "base": snapshot_view(mirror.base_dir(self.ws, self.project)),
            "manifest": snapshot_view(os.path.dirname(mirror.manifest_path(self.ws, self.project))),
            # TokenMap stores tokens.bin directly in the private root.
            "token_map": snapshot_view(self.ws.private),
            "private": private_files,
        }

    def _assert_refusal_unchanged(self, before):
        after = self._refusal_snapshot()
        for key, value in before.items():
            self.assertEqual(after[key], value, key)
        self.assertTrue(no_tmp(self.ws.root))
        self.assertTrue(no_tmp(self.ws.private))

    def _earlier_pending_edit(self, later_rel):
        """Give a distinct source file that pull enumerates before `later_rel` a real edit.

        Order is taken from `project_files(project, ws)`, the list `_pull_body` captures in.
        """
        order = [rel for rel, _real in mirror.project_files(self.project, self.ws)]
        rel, real = next((r, p) for r, p in mirror.project_files(self.project)
                         if r != later_rel and r.lower().endswith(".tmdl")
                         and os.path.isfile(os.path.join(self.ws.mirror, *r.split("/"))))
        self.assertLess(order.index(rel), order.index(later_rel))
        with open(real, "ab") as f:
            f.write(b"\n")
        mirror_path = os.path.join(self.ws.mirror, *rel.split("/"))
        base_path = os.path.join(mirror.base_dir(self.ws, self.project), *rel.split("/"))
        with open(mirror_path, "rb") as f, open(base_path, "rb") as g:
            published = (f.read(), g.read())
        return rel, mirror_path, base_path, published

    def _assert_earlier_edit_unpublished_then_publishes(self, earlier, restore):
        # The earlier edit is absent after the refusal, and is a real change: once the
        # late fault is repaired, a forced pull publishes it.
        _rel, mirror_path, base_path, published = earlier
        with open(mirror_path, "rb") as f, open(base_path, "rb") as g:
            self.assertEqual((f.read(), g.read()), published)
        restore()
        self.assertEqual(mirror.pull(self.ws, self.project, force=True)["result"], "PULLED")
        with open(mirror_path, "rb") as f:
            self.assertNotEqual(f.read(), published[0])

    def _enumeration_refusal(self, root_error):
        from unittest.mock import patch
        from pbz import tokens
        before = (file_map(self.ws.mirror), file_map(self.ws.private))
        target = self.project.model_dir
        original_walk, original_stat = os.walk, os.stat
        if root_error:
            def broken_stat(path, *args, **kwargs):
                if os.fspath(path) == target:
                    raise PermissionError("INERT-ROOT")
                return original_stat(path, *args, **kwargs)
            fault = patch.object(mirror.os, "stat", broken_stat)
        else:
            subtree = os.path.join(target, "definition", "tables")
            self.assertTrue(file_map(subtree))
            self.assertTrue(file_map(os.path.join(self.project.mirror_model, "definition", "tables")))
            def broken_walk(path, *args, **kwargs):
                if path == target:
                    for cur, dirs, files in original_walk(path, *args, **kwargs):
                        if cur == subtree:
                            kwargs["onerror"](PermissionError("INERT-SUBTREE"))
                            return
                        yield cur, dirs, files
                else:
                    yield from original_walk(path, *args, **kwargs)
            fault = patch.object(mirror.os, "walk", broken_walk)
        with fault:
            with self.assertRaises(common.PbzError) as caught:
                mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("INERT", str(caught.exception))
        self.assertEqual((file_map(self.ws.mirror), file_map(self.ws.private)), before)
        self.assertTrue(os.path.isfile(tokens.TokenMap(self.ws.private).path))

    def test_subtree_enumeration_error_keeps_prior_capture(self):
        self._enumeration_refusal(False)

    def test_root_inspection_error_keeps_prior_capture(self):
        self._enumeration_refusal(True)

    def test_absent_optional_root_succeeds(self):
        import shutil
        shutil.rmtree(self.project.report_dir)
        self.assertEqual(mirror.pull(self.ws, self.project, force=True)["result"], "PULLED")

    def test_bad_utf8_later_file_changes_nothing(self):
        files = mirror.project_files(self.project)
        rel, real = files[-1]
        earlier = self._earlier_pending_edit(rel)
        with open(real, "rb") as f:
            good = f.read()
        with open(real, "wb") as f:
            f.write(b"\xff\xfe not utf-8")
        before_m = file_map(self.ws.mirror)
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn(rel, caught.exception.detail)
        self.assertNotIn("utf", caught.exception.detail.lower())
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertTrue(no_tmp(self.ws.root))
        self.assertTrue(no_tmp(self.ws.private))
        self._assert_refusal_unchanged(before)

        def restore():
            with open(real, "wb") as f:
                f.write(good)
        self._assert_earlier_edit_unpublished_then_publishes(earlier, restore)

    def test_late_rebase_base_decode_is_closed(self):
        files = mirror.project_files(self.project)
        rel, real = files[-1]
        mirror_path = os.path.join(self.ws.mirror, *rel.split("/"))
        base = os.path.join(mirror.base_dir(self.ws, self.project), *rel.split("/"))
        earlier = self._earlier_pending_edit(rel)
        with open(mirror_path, "ab") as f:
            f.write(b"\n")
        text, _bom = common.read_text(real)
        with open(real, "wb") as f:
            f.write(text.encode("utf-8") + b"\n")
        with open(base, "rb") as f:
            good_base = f.read()
        with open(base, "wb") as f:
            f.write(b"\xff rebase-secret")
        before = (file_map(self.ws.mirror), file_map(mirror.base_dir(self.ws, self.project)),
                  file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))))
        before_state = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, rebase=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, rel)
        self.assertNotIn("rebase-secret", str(caught.exception))
        self.assertEqual((file_map(self.ws.mirror), file_map(mirror.base_dir(self.ws, self.project)),
                          file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))), before)
        self.assertTrue(no_tmp(self.ws.root))
        self.assertTrue(no_tmp(self.ws.private))
        self._assert_refusal_unchanged(before_state)

        def restore():
            with open(base, "wb") as f:
                f.write(good_base)
        self._assert_earlier_edit_unpublished_then_publishes(earlier, restore)

    def test_malformed_pbir_refuses_before_publish(self):
        from pbz import tokens
        files = mirror.project_files(self.project)
        rel, real = next((rel, real) for rel, real in files if rel.lower().endswith("/visual.json"))
        with open(real, "w", encoding="utf-8", newline="\n") as f:
            f.write('{"name": "CANARY-SECRET",}')
        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before_tm = file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path))
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, rel)
        self.assertNotIn("CANARY-SECRET", str(caught.exception))
        after_m = file_map(self.ws.mirror)
        self.assertEqual(after_m, before_m)
        self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertEqual(file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path)), before_tm)
        self._assert_refusal_unchanged(before)
        blob = b"".join(after_m.values())
        self.assertNotIn(b"CANARY-SECRET", blob)

    def test_malformed_visual_cli_envelope_is_refused(self):
        import io
        import json
        from contextlib import redirect_stdout
        from pbz import cli
        files = mirror.project_files(self.project)
        rel, real = next((rel, real) for rel, real in files if rel.lower().endswith("/visual.json"))
        with open(real, "w", encoding="utf-8", newline="\n") as f:
            f.write('{"name": "CANARY-SECRET",}')
        buf = io.StringIO()
        private = os.path.join(self.tmp.name, "cli-private")
        os.makedirs(private, exist_ok=True)
        with redirect_stdout(buf):
            old = os.environ.get("PBZ_PRIVATE_ROOT")
            os.environ["PBZ_PRIVATE_ROOT"] = private
            try:
                rc = cli.main(["--workspace", self.ws.root, "pull", "--force"])
            finally:
                if old is None:
                    os.environ.pop("PBZ_PRIVATE_ROOT", None)
                else:
                    os.environ["PBZ_PRIVATE_ROOT"] = old
        text = buf.getvalue()
        body = json.loads(text)
        self.assertEqual(rc, 2)
        self.assertEqual(body["error"], "REFUSED")
        self.assertEqual(body["detail"], rel)
        self.assertNotEqual(body["error"], "INTERNAL_ERROR")
        self.assertNotEqual(body.get("result"), "PULLED")
        self.assertNotIn("CANARY-SECRET", text)

    def test_deep_nesting_refuses_without_echo(self):
        files = mirror.project_files(self.project)
        rel, real = next((rel, real) for rel, real in files if rel.lower().endswith("/page.json"))
        text = '{"a":' * 200 + '"CANARY-NEST"' + "}" * 200
        with open(real, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        before_m = file_map(self.ws.mirror)
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("CANARY-NEST", str(caught.exception))
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self._assert_refusal_unchanged(before)

    def test_non_object_pbir_root_is_refused(self):
        from pbz import tokens
        files = mirror.project_files(self.project)
        rel, real = next(pair for pair in files if pair[0].lower().endswith(("/report.json", "/page.json", "/visual.json")))
        with open(real, "w", encoding="utf-8", newline="\n") as f:
            f.write("[918273, true]")
        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before_tm = file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path))
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, rel)
        self.assertNotIn("918273", str(caught.exception))
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertEqual(file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path)), before_tm)
        self._assert_refusal_unchanged(before)

    def test_t27_2_parent_junction_cleanup_on_pull_failure(self):
        assert_t27_2_junction_cleanup(
            self, "test_parent_junction_under_mirror_refuses_publish", "pull",
            replaces_directory=True,
        )

    def test_t27_2_rebase_junction_cleanup_on_pull_failure(self):
        method = "test_rebase_input_under_junction_is_refused_before_read"
        with self.subTest(window="during pull"):
            assert_t27_2_junction_cleanup(
                self, method, "pull", replaces_directory=True, rebase_probe=True,
            )
        with self.subTest(window="before pull"):
            assert_t27_2_junction_cleanup(
                self, method, "_refusal_snapshot",
                replaces_directory=True, rebase_probe=True, before_rebase_pull=True,
            )

    def test_parent_junction_under_mirror_refuses_publish(self):
        import subprocess
        outside = os.path.join(self.tmp.name, "pull-outside")
        os.makedirs(outside)
        before_out = file_map(outside)
        report = os.path.join(self.ws.mirror, self.project.name + ".Report")
        definition = os.path.join(report, "definition")
        # Move definition aside and replace with a junction to outside.
        held = definition + ".held"
        os.rename(definition, held)
        try:
            made = subprocess.run(["cmd", "/c", "mklink", "/J", definition, outside], capture_output=True)
        except OSError:
            os.rename(held, definition)
            self.skipTest("creating a junction is unavailable")
        if made.returncode != 0:
            os.rename(held, definition)
            self.skipTest("creating a junction is unavailable")
        register_junction_cleanup(self, definition, held)
        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(file_map(outside), before_out)
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertTrue(no_tmp(outside))
        self.assertTrue(no_tmp(self.ws.mirror))
        self._assert_refusal_unchanged(before)

    def test_stale_symlink_delete_preflight_keeps_maps(self):
        files = mirror.project_files(self.project)
        safe_rel, safe_real = next(
            (rel, real) for rel, real in files if rel.lower().endswith(".tmdl"))
        stale_rel, stale_real = next(
            (rel, real) for rel, real in files
            if rel != safe_rel and rel.lower().endswith((".json", ".tmdl")))
        outside = os.path.join(self.tmp.name, "stale-outside")
        os.makedirs(outside)
        secret = os.path.join(outside, "CANARY-STALE.bin")
        with open(secret, "wb") as f:
            f.write(b"CANARY-STALE")
        # Remove the real source so pull treats the mirror copy as stale.
        os.remove(stale_real)
        stale_mirror = os.path.join(self.ws.mirror, *stale_rel.split("/"))
        if os.path.exists(stale_mirror):
            os.remove(stale_mirror)
        try:
            os.symlink(secret, stale_mirror)
        except OSError:
            self.skipTest("file symlink is unavailable")
        with open(safe_real, "ab") as f:
            f.write(b"\n")
        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before_out = file_map(outside)
        before = self._refusal_snapshot()
        with self.assertRaises(common.PbzError) as caught:
            mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertEqual(file_map(outside), before_out)
        self.assertTrue(no_tmp(self.ws.mirror))
        self.assertTrue(no_tmp(outside))
        self._assert_refusal_unchanged(before)

    def test_rebase_input_under_junction_is_refused_before_read(self):
        import subprocess
        from unittest.mock import patch
        files = mirror.project_files(self.project)
        rel, real = next((r, p) for r, p in files if r.lower().endswith(".tmdl"))
        # Edit the mirror so rebase wants to keep/merge this path, then change real.
        mpath = os.path.join(self.ws.mirror, *rel.split("/"))
        with open(mpath, "ab") as f:
            f.write(b"\n")
        with open(real, "ab") as f:
            f.write(b"\n")
        parent = os.path.dirname(mpath)
        outside = os.path.join(self.tmp.name, "rebase-out")
        os.makedirs(outside)
        # Canary at the basename rebase would open through the junctioned parent.
        secret = os.path.join(outside, os.path.basename(mpath))
        with open(secret, "wb") as f:
            f.write(b"CANARY-REBASE")
        secret_id = (os.lstat(secret).st_dev, os.lstat(secret).st_ino)
        held = parent + ".held"
        os.rename(parent, held)
        try:
            made = subprocess.run(["cmd", "/c", "mklink", "/J", parent, outside], capture_output=True)
        except OSError:
            os.rename(held, parent)
            self.skipTest("creating a junction is unavailable")
        if made.returncode != 0:
            os.rename(held, parent)
            self.skipTest("creating a junction is unavailable")
        register_junction_cleanup(self, parent, held)
        external_opens = []
        external_reads = []
        real_open = open

        def watch(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            try:
                info = os.fstat(handle.fileno())
                if (info.st_dev, info.st_ino) == secret_id:
                    external_opens.append(str(path))
                    orig_read = handle.read

                    def tracked(*a, **k):
                        external_reads.append(b"read")
                        return orig_read(*a, **k)

                    handle.read = tracked
            except OSError:
                pass
            return handle

        # Positive control: opening the junctioned mirror path reaches the canary.
        with patch("builtins.open", watch):
            with open(mpath, "rb") as probe:
                probe.read()
        self.assertEqual(len(external_opens), 1)
        self.assertEqual(external_reads, [b"read"])
        external_opens.clear()
        external_reads.clear()

        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before_out = file_map(outside)
        before = self._refusal_snapshot()
        with patch("builtins.open", watch):
            with self.assertRaises(common.PbzError) as caught:
                mirror.pull(self.ws, self.project, rebase=True)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(external_opens, [])
        self.assertEqual(external_reads, [])
        self.assertNotIn("CANARY-REBASE", str(caught.exception))
        self.assertEqual(file_map(self.ws.mirror), before_m)
        self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
        self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
        self.assertEqual(file_map(outside), before_out)
        self.assertTrue(no_tmp(self.ws.mirror))
        self.assertTrue(no_tmp(outside))
        self._assert_refusal_unchanged(before)

    def test_aliased_source_report_root_is_refused(self):
        import subprocess
        from pbz import tokens
        outside = os.path.join(self.tmp.name, "src-out")
        os.makedirs(os.path.join(outside, "definition"))
        canary = os.path.join(outside, "definition", "report.json")
        with open(canary, "w", encoding="utf-8") as f:
            f.write('{"name":"CANARY-SOURCE"}')
        report = self.project.report_dir
        held = report + ".held"
        os.rename(report, held)
        try:
            made = subprocess.run(["cmd", "/c", "mklink", "/J", report, outside], capture_output=True)
        except OSError:
            os.rename(held, report)
            self.skipTest("creating a junction is unavailable")
        if made.returncode != 0:
            os.rename(held, report)
            self.skipTest("creating a junction is unavailable")
        before_m = file_map(self.ws.mirror)
        before_base = file_map(mirror.base_dir(self.ws, self.project))
        before_man = file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project)))
        before_tm = file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path))
        before_out = file_map(outside)
        before = self._refusal_snapshot()
        try:
            with self.assertRaises(common.PbzError) as caught:
                mirror.pull(self.ws, self.project, force=True)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertNotIn("CANARY-SOURCE", str(caught.exception))
            self.assertEqual(file_map(self.ws.mirror), before_m)
            self.assertEqual(file_map(mirror.base_dir(self.ws, self.project)), before_base)
            self.assertEqual(file_map(os.path.dirname(mirror.manifest_path(self.ws, self.project))), before_man)
            self.assertEqual(file_map(os.path.dirname(tokens.TokenMap(self.ws.private).path)), before_tm)
            self.assertEqual(file_map(outside), before_out)
            self._assert_refusal_unchanged(before)
        finally:
            os.rmdir(report)
            os.rename(held, report)


    def test_tokenize_pbir_callers_stay_in_mirror(self):
        import pathlib
        from unittest.mock import patch
        from pbz import tokens
        root = pathlib.Path(__file__).resolve().parents[1] / "pbz"
        sources = {path.name: path.read_text(encoding="utf-8")
                   for path in sorted(root.glob("*.py")) if path.name != "tokens.py"}
        self.assertIn("mirror.py", sources)
        self.assertEqual(_tokenize_boundary_problems(sources), [])
        mirror_text = (root / "mirror.py").read_text(encoding="utf-8")
        self.assertRegex(mirror_text, r"def _tokenize\(")
        self.assertIn("tokens.tokenize_pbir(", mirror_text)
        self.assertRegex(
            mirror_text,
            r"except PbzError as err:\s*\n\s*if err\.code == \"REFUSED\":\s*\n\s*raise PbzError\(\"REFUSED\", rel\)",
        )
        files = mirror.project_files(self.project)
        rel, _real = next(pair for pair in files if not pair[0].lower().endswith(".tmdl"))

        def boom(*_a, **_k):
            raise common.PbzError("REFUSED", "CANARY-SECRET-DETAIL")

        before = self._refusal_snapshot()
        with patch.object(tokens, "tokenize_pbir", boom):
            with self.assertRaises(common.PbzError) as caught:
                mirror.pull(self.ws, self.project, force=True)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, rel)
        self.assertNotIn("CANARY-SECRET-DETAIL", str(caught.exception))
        self._assert_refusal_unchanged(before)



class PullRefusalT317WitnessTests(unittest.TestCase):
    def setUp(self):
        fake_dpapi = patch.dict(os.environ, PBZ_FAKE_DPAPI="1", PBZ_TEST_HARNESS="1")
        fake_dpapi.start()
        self.addCleanup(fake_dpapi.stop)

    def _snapshot_case(self):
        from pbz import tokens

        case = PullRefusalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        roots = {
            "mirror": Path(case.ws.mirror),
            "base": Path(mirror.base_dir(case.ws, case.project)),
            "manifest": Path(mirror.manifest_path(case.ws, case.project)).parent,
            "token_map": Path(tokens.TokenMap(case.ws.private).path).parent,
            "private": Path(case.ws.private),
        }
        return case, roots

    def test_eligible_snapshot_walks_each_tree_once(self):
        import builtins
        from collections import Counter

        case, roots = self._snapshot_case()
        private = roots["private"]
        for key, root in roots.items():
            self.assertTrue(root.is_dir(), key)
            if key in ("base", "manifest", "token_map"):
                self.assertTrue(root.is_relative_to(private), key)
            for component in (root, *root.parents):
                if component.is_relative_to(case.tmp.name):
                    self.assertFalse(common._reparse_link(component), str(component))

        expected = {key: file_map(root) for key, root in roots.items()}
        expected_reads = {
            os.path.normpath(root / rel)
            for key, root in roots.items()
            for rel in expected[key]
        }
        reads = Counter()
        original_open = builtins.open

        def track_open(path, mode="r", *args, **kwargs):
            if mode == "rb":
                reads[os.path.normpath(path)] += 1
            return original_open(path, mode, *args, **kwargs)

        with (
            patch.object(os, "walk", wraps=os.walk) as walk,
            patch.object(builtins, "open", side_effect=track_open),
        ):
            actual = case._refusal_snapshot()

        self.assertEqual(actual, expected)
        with self.subTest(operation="walk"):
            self.assertEqual(walk.call_count, 2)
        with self.subTest(operation="file opens"):
            self.assertEqual(set(reads), expected_reads)
            self.assertEqual(sum(reads.values()), len(expected_reads),
                             f"{sum(reads.values())} reads for {len(expected_reads)} distinct files")

    def test_snapshot_parity_for_empty_missing_and_linked_base(self):
        case, roots = self._snapshot_case()
        empty = roots["private"] / "empty"
        empty.mkdir()
        missing = roots["private"] / "missing"
        outside = Path(case.tmp.name) / "outside"
        outside.mkdir()
        (outside / "synthetic.bin").write_bytes(b"linked fixture")
        for alternate in (empty, missing, outside):
            with self.subTest(base=alternate.name):
                with patch.object(mirror, "base_dir", return_value=str(alternate)):
                    expected = {key: file_map(root) for key, root in dict(roots, base=alternate).items()}
                    self.assertEqual(case._refusal_snapshot(), expected)

        linked = roots["private"] / "linked"
        try:
            linked.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"directory links unavailable: {exc}")
        self.assertTrue(common._reparse_link(linked))
        with patch.object(mirror, "base_dir", return_value=str(linked)):
            expected = {key: file_map(root) for key, root in dict(roots, base=linked).items()}
            self.assertEqual(case._refusal_snapshot(), expected)

    def test_malformed_pbir_reuses_post_refusal_mirror_map(self):
        calls = []
        original_file_map = file_map

        def count_file_map(root):
            calls.append(os.path.normpath(root))
            return original_file_map(root)

        case = PullRefusalTests("test_malformed_pbir_refuses_before_publish")
        with patch.object(sys.modules[__name__], "file_map", side_effect=count_file_map):
            result = case.run()
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.errors + result.failures + result.skipped, [])
        self.assertEqual(calls.count(os.path.normpath(case.ws.mirror)), 4)



if __name__ == "__main__":
    unittest.main()
