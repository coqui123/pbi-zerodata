"""Offline checks that invalid filter and relationship requests write nothing.

Run: python tests/test_edit_refusals.py
"""
from __future__ import annotations

import builtins
import decimal
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import cli, common, filters, move, props, relate, rename, tmdl, unused, zipdash  # noqa: E402
from pbz.common import PbzError  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness_support import file_map as _bytes, write_fixture_file as _write  # noqa: E402

SALES = "table Sales\n\n\tcolumn Region\n\t\tdataType: string\n\n\tmeasure Amount = 1\n\n"
MODEL = "model Model\n\tculture: en-US\n\nref table Sales\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"


def _identity(info):
    return info.st_dev, info.st_ino


def _path(value):
    return Path(os.fsdecode(value))


def _write_flags(flags):
    mask = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    tmpfile = getattr(os, "O_TMPFILE", 0)
    return bool(flags & mask or (tmpfile and flags & tmpfile == tmpfile))


@contextmanager
def _refusal_file_boundary(on_write):
    """Track names and identities for descriptors acquired through instrumented opens."""
    descriptors = {}

    def fd_path(fd):
        try:
            identity = _identity(os.fstat(fd))
        except OSError:
            descriptors.pop(fd, None)
            return None
        known = descriptors.get(fd)
        if known and identity == known[0]:
            return known[1]
        descriptors.pop(fd, None)
        return None

    def absolute(value, dir_fd=None):
        if isinstance(value, int):
            return fd_path(value)
        path = _path(value)
        if not path.is_absolute() and dir_fd is not None:
            parent = fd_path(dir_fd)
            return descriptors[dir_fd][2] / path if parent is not None else None
        # Keep '..' until symlink resolution has interpreted it.
        return Path.cwd() / path

    def remember(fd, path):
        descriptors.pop(fd, None)
        if path is not None:
            descriptors[fd] = (_identity(os.fstat(fd)), path, path.resolve())

    def record_write(operation, location, follow, value, **kwargs):
        if isinstance(value, int) and location is not None:
            kwargs["effective"] = descriptors[value][2]
        on_write(operation, location, follow, **kwargs)

    def wrap_open(real, operation, raw=False):
        def open_file(file, mode="r", *args, **kwargs):
            path = absolute(file)
            writing = any(flag in mode for flag in "wax+")
            opener_index = 1 if raw else 5
            positional_opener = args[opener_index] if len(args) > opener_index else None
            opener = kwargs.get("opener", positional_opener)
            if writing:
                record_write(operation, path, True, file)
                if opener is not None:
                    on_write(operation + " custom opener", None, True)
            handle = real(file, mode, *args, **kwargs)
            if not isinstance(file, int):
                try:
                    remember(handle.fileno(), path if opener is None else None)
                except BaseException:
                    handle.close()
                    raise
            return handle

        return open_file

    real_open, real_close = os.open, os.close

    def open_fd(path, flags, mode=0o777, *, dir_fd=None):
        location = absolute(path, dir_fd)
        if _write_flags(flags):
            on_write("os.open", location, True)
        options = {} if dir_fd is None else {"dir_fd": dir_fd}
        fd = real_open(path, flags, mode, **options)
        try:
            remember(fd, location)
        except BaseException:
            real_close(fd)
            raise
        return fd

    def close_fd(fd):
        real_close(fd)
        descriptors.pop(fd, None)

    def wrap_operation(real, operation, operands):
        def mutate(*args, **kwargs):
            for index, name, dir_key, follow in operands:
                value = args[index] if len(args) > index else kwargs[name]
                location = absolute(value, kwargs.get(dir_key))
                link_source = operation.endswith(".link") and index == 0
                dereference = kwargs.get("follow_symlinks", follow) if link_source else follow
                record_write(operation, location, dereference, value, link_source=link_source)
            return real(*args, **kwargs)

        return mutate

    with ExitStack() as stack:
        for module, name, operation, raw in (
            (builtins, "open", "builtins.open", False), (io, "open", "io.open", False),
            (io, "FileIO", "io.FileIO", True),
        ):
            stack.enter_context(patch.object(module, name, wrap_open(getattr(module, name), operation, raw)))
        for name, wrapper in (("open", open_fd), ("close", close_fd)):
            stack.enter_context(patch.object(os, name, wrapper))
        entry = ((0, "path", "dir_fd", False),)
        pair = ((0, "src", "src_dir_fd", False), (1, "dst", "dst_dir_fd", False))
        link = ((0, "src", "src_dir_fd", True), pair[1])
        for module, names, operands in (
            (os, ("replace", "rename"), pair),
            (os, ("remove", "unlink", "mkdir", "rmdir"), entry),
            (os, ("link",), link), (os, ("symlink",), ((1, "dst", "dir_fd", False),)),
            (os, ("truncate",), ((0, "path", "dir_fd", True),)),
            (zipdash, ("replace",), pair), (zipdash, ("link",), link),
        ):
            for name in names:
                label = ("os." if module is os else "pbz.zipdash.") + name
                stack.enter_context(patch.object(module, name, wrap_operation(getattr(module, name), label, operands)))

        real_write_text = common.write_text

        def write_text(path, *args, **kwargs):
            on_write(
                "pbz.common.write_text must not have been called",
                absolute(path),
                True,
                unconditional=True,
            )
            return real_write_text(path, *args, **kwargs)

        stack.enter_context(patch.object(common, "write_text", write_text))
        yield


def _workspace_root(ws):
    return _path(ws if isinstance(ws, (str, bytes, os.PathLike)) else ws.root).absolute()


def _snapshot_workspace(ws):
    entries = {}

    def visit(path, relative):
        info = path.lstat()
        mode = info.st_mode
        if stat.S_ISLNK(mode) or getattr(info, "st_reparse_tag", None) in common._LINK_TAGS:
            entries[relative] = ("symlink", os.readlink(path))
        elif stat.S_ISDIR(mode):
            entries[relative] = ("directory",)
            for child in path.iterdir():
                visit(child, (Path(relative) / child.name).as_posix())
        elif stat.S_ISREG(mode):
            entries[relative] = ("file", path.read_bytes())
        else:
            entries[relative] = ("special", stat.S_IFMT(mode))

    root = _workspace_root(ws)
    if os.path.lexists(root):
        visit(root, ".")
    return entries


def _refusal_problems(before, after):
    return [f"snapshot {path}: {operation}" for operation, paths in (
        ("added", after.keys() - before.keys()),
        ("removed", before.keys() - after.keys()),
        ("changed", {key for key in before.keys() & after.keys() if before[key] != after[key]}),
    ) for path in sorted(paths)]


@contextmanager
def _refusal_guard(ws):
    """Record attempts and compare persistent state even when the body raises."""
    before = _snapshot_workspace(ws)
    root = _workspace_root(ws).resolve()
    attempts = []

    def source_identity_path(path, follow):
        try:
            source_id = _identity(path.stat(follow_symlinks=follow))
        except OSError:
            return ()
        for relative in before:
            tracked = root / relative
            try:
                if _identity(tracked.lstat()) == source_id:
                    return (tracked,)
            except FileNotFoundError:
                continue
        return ()

    def record(operation, path, follow, *, unconditional=False, effective=None, link_source=False):
        if path is None:
            attempts.append(f"{operation} <unresolved fd or unsupported acquisition>")
            return
        entry = path.parent.resolve() / path.name
        # Resolving the parent expands Windows short paths without following the last component.
        candidates = (Path(os.path.abspath(path)), entry, effective or path.resolve()) if follow else (entry,)
        if link_source and not any(candidate.is_relative_to(root) for candidate in candidates):
            candidates += source_identity_path(path, follow)
        for candidate in candidates:
            if candidate.is_relative_to(root):
                attempts.append(f"{operation} {candidate.relative_to(root).as_posix()}")
                return
        if unconditional:
            attempts.append(f"{operation} {path}")

    try:
        with _refusal_file_boundary(record):
            yield
    finally:
        original = sys.exc_info()[1]
        problems = attempts + _refusal_problems(before, _snapshot_workspace(ws))
        if problems:
            raise AssertionError("\n".join(problems)) from original


class RefusalOracleWitnessTests(unittest.TestCase):
    data = b"original!"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.space = Path(temp.name)
        self.root = self.space / "workspace"
        self.ws = common.Workspace(str(self.root))
        self.ws.private = str(self.root / "private")
        Path(self.ws.private).mkdir(parents=True)
        self.mirror = Path(self.ws.mirror)
        self.mirror.mkdir(parents=True, exist_ok=True)
        self.ledger = self.mirror / "ledger"
        self.ledger.write_bytes(self.data)
        self.external = self.space / "outside"
        self.external.write_bytes(b"synthetic outside")

    def _symlink(self, target, link):
        try:
            os.symlink(target, link)
        except OSError as exc:
            self.skipTest(f"symlink unavailable for {link.name}: {exc}")

    def _transient(self, opener, operation):
        with self.assertRaisesRegex(AssertionError, operation + r" [^\n]*ledger"):
            with _refusal_guard(self.ws):
                with opener(self.ledger, "r+b") as stream:
                    stream.write(b"modified!")
                    stream.seek(0)
                    stream.write(self.data)
        self.assertEqual(self.ledger.read_bytes(), self.data)

    def test_refusal_oracle_detects_empty_directory(self):
        with self.assertRaisesRegex(AssertionError, r"os\.mkdir [^\n]*empty"):
            with _refusal_guard(self.ws):
                (self.mirror / "empty").mkdir()

    def test_refusal_oracle_detects_private_write(self):
        with self.assertRaisesRegex(AssertionError, r"io\.open [^\n]*private[/\\]note"):
            with _refusal_guard(self.ws):
                (Path(self.ws.private) / "note").write_text("synthetic", encoding="utf-8")

    def test_refusal_oracle_detects_transient_builtins_write_restore(self):
        self._transient(lambda path, mode: builtins.open(path, mode), r"builtins\.open")

    def test_refusal_oracle_detects_transient_io_write_restore(self):
        self._transient(lambda path, mode: io.open(path, mode), r"io\.open")

    def test_refusal_oracle_detects_fileio_write_restore(self):
        self._transient(lambda path, mode: io.FileIO(path, mode), r"io\.FileIO")

    def test_refusal_oracle_detects_int_fd_write_restore(self):
        @contextmanager
        def reopen(path, mode):
            fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
            try:
                with builtins.open(fd, mode, closefd=False) as stream:
                    yield stream
            finally:
                os.close(fd)

        self._transient(reopen, r"os\.open [^\n]*ledger[\s\S]*builtins\.open")

    def test_refusal_oracle_detects_mutating_os_family(self):
        cases = {
            "replace": lambda src, dst: os.replace(src, dst),
            "rename": lambda src, dst: os.rename(src, dst),
            "remove": lambda src, _: os.remove(src),
            "unlink": lambda src, _: os.unlink(src),
            "mkdir": lambda _, dst: os.mkdir(dst),
            "rmdir": lambda src, _: os.rmdir(src),
            "link": lambda src, dst: os.link(src, dst),
            "symlink": self._symlink,
            "truncate": lambda src, _: os.truncate(src, 0),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.mirror) as case:
                src, dst = Path(case) / f"{name}-source", Path(case) / f"{name}-dest"
                if name == "rmdir":
                    src.mkdir()
                else:
                    src.write_bytes(self.data)
                with self.assertRaisesRegex(AssertionError, rf"os\.{name} [^\n]*{name}-(source|dest)"):
                    with _refusal_guard(self.ws):
                        mutate(src, dst)

    def test_refusal_oracle_detects_zipdash_link_replace(self):
        for name in ("link", "replace"):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.mirror) as case:
                src, dst = Path(case) / f"{name}-source", Path(case) / f"{name}-dest"
                src.write_bytes(self.data)
                with self.assertRaisesRegex(AssertionError, rf"pbz\.zipdash\.{name} [^\n]*{name}-source"):
                    with _refusal_guard(self.ws):
                        getattr(zipdash, name)(src, dst)

    def test_refusal_oracle_detects_cross_boundary_symlink_write(self):
        outgoing, incoming = self.mirror / "outgoing", self.space / "incoming"
        self._symlink(self.external, outgoing)
        self._symlink(self.ledger, incoming)
        for alias, attributed in ((outgoing, "outgoing"), (incoming, "ledger")):
            with self.subTest(alias=alias.name):
                with self.assertRaisesRegex(AssertionError, rf"builtins\.open [^\n]*{attributed}"):
                    with _refusal_guard(self.ws):
                        with open(alias, "r+b"):
                            pass

    def test_refusal_guard_chains_original_and_write_diagnostic(self):
        original = common.PbzError("REFUSED", "synthetic")
        with self.assertRaisesRegex(AssertionError, r"builtins\.open [^\n]*ledger") as caught:
            with _refusal_guard(self.ws):
                with builtins.open(self.ledger, "r+b") as stream:
                    stream.write(b"modified!")
                    stream.seek(0)
                    stream.write(self.data)
                raise original
        self.assertIs(caught.exception.__cause__, original)

    def test_refusal_oracle_allows_no_write_control(self):
        original = common.PbzError("REFUSED", "synthetic")
        with self.assertRaises(common.PbzError) as caught:
            with _refusal_guard(self.ws):
                self.assertEqual(self.ledger.read_bytes(), self.data)
                self.external.write_bytes(b"external control")
                raise original
        self.assertIs(caught.exception, original)

    def test_refusal_oracle_ignores_external_symlink_target_text(self):
        alias = self.space / "external-alias"
        self._symlink(self.ledger, alias)
        with _refusal_guard(self.ws):
            os.unlink(alias)
            self._symlink(self.ledger, alias)
            os.rename(alias, self.space / "renamed-alias")

    def test_refusal_oracle_detects_persistent_mirror_content_change_control(self):
        with self.assertRaisesRegex(AssertionError, r"snapshot [^\n]*ledger: changed"):
            with _refusal_guard(self.ws):
                self.ledger.write_bytes(b"modified!")


class _EditWorkspaceFixture:
    def _init_workspace(self, root):
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(root, "private")
        os.makedirs(self.ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        self.project = common.Project(self.ws, "Mini")
        mdef = os.path.join(self.project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), SALES)
        _write(os.path.join(mdef, "model.tmdl"), MODEL)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        _write(os.path.join(self.project.mirror_report, "definition", "report.json"), "{}\n")
        self.model = tmdl.load_model(mdef)
        self.before = _bytes(self.ws.mirror)

    def _fenced_fixture(self, eol, target_fenced=True, fence_style="flat", description_gap=""):
        mdef = os.path.join(self.project.mirror_model, "definition")
        def block(name, fenced):
            if not fenced:
                declaration = f"\tmeasure {name} = 1\n"
            elif fence_style == "property":
                declaration = (f"\tmeasure {name}\n"
                               "\t\tfilterExpression = ```\n\t\t\t1\n\t\t```\n")
            else:
                expr = ("```\n1\n```suffix\n\t```" if fence_style == "flat"
                        else "```\n\t\t1\n\t\t```")
                declaration = f"\tmeasure {name} = {expr}\n"
            return (f"\t/// {name} description\n{description_gap}{declaration}"
                    f"\t\tformatString: {name}\n"
                    f"\t\tannotation Note = {name}\n\n").replace("\n", eol)
        before, target, after = block("Before", True), block("Target", target_fenced), block("After", True)
        path = os.path.join(mdef, "tables", "Sales.tmdl")
        _write(path, "table Sales" + eol + eol + before + target + after)
        _write(os.path.join(mdef, "tables", "Destination.tmdl"), "table Destination" + eol + eol)
        _write(os.path.join(mdef, "model.tmdl"), MODEL + "ref table Destination\n")
        _write(os.path.join(self.project.mirror_report, "definition.pbir"),
               json.dumps({"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}))
        _write(os.path.join(self.project.mirror_report, "definition", "pages", "p1", "page.json"),
               json.dumps({"name": "p1", "displayName": "Synthetic"}))
        visual = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
            {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": name}}}
            for name in ("Before", "After")
        ]}}}}}
        _write(os.path.join(self.project.mirror_report, "definition", "pages", "p1", "visuals", "v1", "visual.json"),
               json.dumps(visual))
        return path, before.encode(), target.encode(), after.encode()


class EditRefusalTests(_EditWorkspaceFixture, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self._init_workspace(tmp.name)

    def _refuse(self, fn):
        with _refusal_guard(self.ws):
            with self.assertRaises(PbzError) as caught:
                fn()
        return caught.exception

    def test_refuse_detects_masked_write(self):
        target = os.path.join(self.project.mirror_model, "definition", "tables", "Sales.tmdl")

        def masked_write():
            try:
                common.write_text(target, SALES)
            except AssertionError:
                pass
            raise common.PbzError("REFUSED", "masked write")

        with self.assertRaises(AssertionError) as caught:
            self._refuse(masked_write)
        self.assertIn("not have been called", str(caught.exception))

    def test_sanitized_table_path_identity_refuses(self):
        mdef = os.path.join(self.project.mirror_model, "definition")
        tables = os.path.join(mdef, "tables")
        for old, new, filename in (("Sales", "sales", "Sales.tmdl"), ("A/B", "a?b", "A_B.tmdl")):
            with self.subTest(old=old, new=new):
                if old != "Sales":
                    os.rename(os.path.join(tables, "Sales.tmdl"), os.path.join(tables, filename))
                    _write(os.path.join(tables, filename), "table 'A/B'\n")
                    _write(os.path.join(mdef, "model.tmdl"), "model Model\n\nref table 'A/B'\n")
                self.before = _bytes(self.ws.mirror)
                err = self._refuse(lambda: rename.rename(self.ws, self.project, "table", old, new))
                self.assertEqual(err.code, "UNSUPPORTED")
                self.assertEqual(err.detail, "table rename requires a distinct sanitized file path")
                # Reopen the project and inspect directory entries, also on Windows.
                reopened = common.Project(self.ws, "Mini")
                reopened_tables = os.path.join(reopened.mirror_model, "definition", "tables")
                self.assertEqual(os.listdir(reopened_tables), [filename])

    def test_normal_table_rename_still_works(self):
        mdef = os.path.join(self.project.mirror_model, "definition")
        result = rename.rename(self.ws, self.project, "table", "Sales", "Accounts")
        self.assertEqual(result["to"], "Accounts")
        reopened = common.Project(self.ws, "Mini")
        self.assertEqual(os.listdir(os.path.join(reopened.mirror_model, "definition", "tables")), ["Accounts.tmdl"])
        self.assertEqual(set(tmdl.load_model(mdef).tables), {"Accounts"})

    def test_pending_description_before_sibling_property_does_not_expand_target_span(self):
        for eol in ("\n", "\r\n"):
            for action in ("move", "delete"):
                with self.subTest(eol=repr(eol), action=action):
                    path, *_ = self._fenced_fixture(eol)
                    prefix = ("table Sales\n\n\t/// Before description\n\tmeasure Before = 1\n"
                              "\t/// Target description\n\t\tformatString: Before\n").replace("\n", eol)
                    target = ("\tmeasure Target = 1\n\t\tformatString: Target\n\n").replace("\n", eol)
                    after = ("\t/// After description\n\tmeasure After = 1\n\n").replace("\n", eol)
                    _write(path, prefix + target + after)
                    doc = tmdl.parse("tables/Sales.tmdl", prefix + target + after)
                    node = next(n for n in doc.nodes if n.name == "Target")
                    self.assertEqual([doc.text[r.start:r.end] for r in doc.regions_for(node)
                                      if r.prop == "description"], [" Target description"])
                    s, e = tmdl.block_span(doc, node)
                    self.assertEqual(doc.text[s:e], target)
                    self.before = _bytes(self.ws.mirror)
                    if action == "move":
                        err = self._refuse(lambda: move.move_measure(self.ws, self.project, "Target", "Destination"))
                    else:
                        err = self._refuse(lambda: unused.remove(self.ws, self.project, only=["measure"]))
                    self.assertEqual(err.code, "REFUSED")
                    self.assertEqual(err.detail, "TMDL description outside node block span")
                    dest = os.path.join(os.path.dirname(path), "Destination.tmdl")
                    self.assertEqual(common.read_checked(dest, root=self.ws.mirror),
                                     ("table Destination" + eol + eol).encode())
                    self.assertEqual(common.read_checked(path, root=self.ws.mirror),
                                     (prefix + target + after).encode())

    def _unused_description_fixture(self):
        path, *_ = self._fenced_fixture("\n")
        prefix = ("table Sales\n\n\t/// Before description\n\tmeasure Before = 1\n"
                  "\t/// Target description\n\t\tformatString: Before\n")
        target = "\tmeasure Target = 1\n\t\tformatString: Target\n\n"
        after = "\t/// After description\n\tmeasure After = 1\n\n"
        _write(path, prefix + target + after)
        return path, prefix, target, after

    def test_unused_whole_table_skips_member_description_guard(self):
        path, *_ = self._unused_description_fixture()
        # With no visual references, the table and all its measures are unused.
        visual = os.path.join(self.project.mirror_report, "definition", "pages", "p1",
                              "visuals", "v1", "visual.json")
        os.remove(visual)
        self.before = _bytes(self.ws.mirror)
        for dry_run in (False, True):
            with self.subTest(selection="measure", dry_run=dry_run):
                err = self._refuse(lambda: unused.remove(self.ws, self.project, only=["measure"],
                                                        dry_run=dry_run))
                self.assertEqual(err.code, "REFUSED")
                self.assertEqual(err.detail, "TMDL description outside node block span")
        with self.subTest(selection="whole-table", dry_run=True):
            preview = unused.remove(self.ws, self.project, only=["table", "measure"], dry_run=True)
            self.assertEqual(preview["result"], "DRY_RUN")
            self.assertIn("table Sales", preview["removed"])
            self.assertEqual(_bytes(self.ws.mirror), self.before)
        result = unused.remove(self.ws, self.project, only=["table", "measure"])
        self.assertEqual(result["result"], "REMOVED")
        self.assertEqual(result["removed"], preview["removed"])
        self.assertFalse(os.path.exists(path))
        restored = unused.restore(self.ws, self.project, result["restore_point"])
        self.assertEqual(restored["result"], "RESTORED")
        restored_bytes = {rel: data for rel, data in _bytes(self.ws.mirror).items()
                          if not rel.startswith(unused.TRASH + os.sep)}
        self.assertEqual(restored_bytes, self.before)

    def test_unused_cascade_description_refusal_is_partial(self):
        path, prefix, target, after = self._unused_description_fixture()
        self.before = _bytes(self.ws.mirror)
        # The same refusal before any committed round must remain a plain error.
        err = self._refuse(lambda: unused.remove(self.ws, self.project, only=["measure"], cascade=True))
        self.assertEqual(err.code, "REFUSED")
        self.assertEqual(err.detail, "TMDL description outside node block span")
        trigger = "\tmeasure Trigger = [Target]\n\n"
        _write(path, prefix + target + after + trigger)
        self.before = _bytes(self.ws.mirror)
        result = unused.remove(self.ws, self.project, only=["measure"], cascade=True)
        self.assertEqual(result["result"], "PARTIAL")
        self.assertTrue(result["restore_point"])
        self.assertEqual(result["rounds"], 1)
        self.assertEqual(result["removed"], ["measure [Trigger]"])
        self.assertEqual(result["skipped"], [{"object": "measure [Target] (Sales)",
                                             "reason": err.detail}])
        self.assertEqual(common.read_checked(path, root=self.ws.mirror),
                         (prefix + target + after).encode())
        restored = unused.restore(self.ws, self.project, result["restore_point"])
        self.assertEqual(restored["result"], "RESTORED")
        restored_bytes = {rel: data for rel, data in _bytes(self.ws.mirror).items()
                          if not rel.startswith(unused.TRASH + os.sep)}
        self.assertEqual(restored_bytes, self.before)

    def test_move_refuses_unclosed_fence_in_third_file_without_writes(self):
        path, *_ = self._fenced_fixture("\n", target_fenced=False)
        third = os.path.join(os.path.dirname(path), "References.tmdl")
        _write(third, "table References\n\tmeasure Ref = ```\n\t\t'Sales'[Target]\n")
        doc = tmdl.parse("tables/References.tmdl", common.read_checked(third, root=self.ws.mirror).decode())
        self.assertTrue(doc.unclosed_fence)
        self.assertTrue(any(move.dax_qualifier_edits(doc.text, r.start, r.end,
                                                   "Target", "Sales", "Destination")
                            for r in doc.regions if r.kind == "dax"))
        self.before = _bytes(self.ws.mirror)
        err = self._refuse(lambda: move.move_measure(self.ws, self.project, "Target", "Destination"))
        self.assertEqual(err.code, "REFUSED")
        self.assertEqual(err.detail, "unclosed TMDL expression fence")

    def test_unclosed_fence_allows_parse_and_load_but_refuses_block_span(self):
        path, *_ = self._fenced_fixture("\r\n")
        text = "table Sales\r\n\tmeasure Target = ```\r\n1\r\n\tmeasure After = 2\r\n"
        _write(path, text)
        parsed = tmdl.parse("tables/Sales.tmdl", text)
        model = tmdl.load_model(os.path.dirname(os.path.dirname(path)))
        loaded = model.docs["tables/Sales.tmdl"]
        self.assertEqual(model.measure("Target").expression, "1\r\n\tmeasure After = 2\r\n")
        for doc in (parsed, loaded):
            with self.subTest(path=doc.path):
                self.assertTrue(doc.unclosed_fence)
                node = next(n for n in doc.nodes if n.kind == "measure")
                self.assertEqual(node.expr.end, len(text))
                with self.assertRaises(PbzError) as caught:
                    tmdl.block_span(doc, node)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "unclosed TMDL expression fence")

    def test_unclosed_fence_refuses_mutations_without_writes(self):
        path, *_ = self._fenced_fixture("\r\n")
        _write(path, "table Sales\r\n\tmeasure Target = ```\r\n1\r\n\tmeasure After = 2\r\n")
        self.before = _bytes(self.ws.mirror)
        for action in (
            lambda: move.move_measure(self.ws, self.project, "Target", "Destination"),
            lambda: props.run(self.ws, self.project, "[Target]", ["formatString=Changed"]),
            lambda: unused.remove(self.ws, self.project, only=["measure"]),
        ):
            err = self._refuse(action)
            self.assertEqual(err.code, "REFUSED")
            self.assertEqual(err.detail, "unclosed TMDL expression fence")

    def test_top_n_and_ranking_refuse(self):
        # T39-9: pin code and exact detail for every case; each substring ban
        # stays only on the case that already carried it, so a failure shows
        # whether the input was echoed or the wording changed.
        err = self._refuse(lambda: filters.add(
            self.ws, self.project, "'Sales'[Region]", report=True, top=0, by="[Amount]"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "--top needs a positive count and --by [Measure]")
        self.assertNotIn("0", err.detail)
        err = self._refuse(lambda: filters.build(self.model, "'Sales'[Region]", top=-3, by="[Amount]"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "--top needs a positive count and --by [Measure]")
        self.assertNotIn("-3", err.detail)
        err = self._refuse(lambda: filters.build(self.model, "'Sales'[Region]", by="[Amount]"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "ranking modifiers need --top")
        self.assertIn("ranking", err.detail)
        err = self._refuse(lambda: filters.build(self.model, "'Sales'[Region]", bottom=True))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "ranking modifiers need --top")
        self.assertIn("ranking", err.detail)

    def test_non_finite_and_bad_datetime_refuse(self):
        # T39-9: as above. The operator case's exact detail contains
        # ">= 100", so no digit ban from the top-N cases applies to it.
        err = self._refuse(lambda: filters.literal("nan", "double"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is not a finite number (double column)")
        self.assertNotIn("nan", err.detail.lower())
        err = self._refuse(lambda: filters.literal("inf", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is not a finite number (decimal column)")
        self.assertNotIn("inf", err.detail.lower())
        err = self._refuse(lambda: filters.literal("2020-02-31", "datetime"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "use a real calendar date as YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS")
        self.assertNotIn("2020-02-31", err.detail)
        err = self._refuse(lambda: filters.build(self.model, "'Sales'[Region]", where=["nope"]))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, 'use an operator and a value, for example ">= 100"')
        self.assertNotIn("nope", err.detail)

    def test_valid_values_still_work(self):
        self.assertEqual(filters.literal("«lit#1»", "int64"), "«lit#1»")
        self.assertEqual(filters.literal("1.5", "double"), "1.5D")
        self.assertTrue(filters.literal("2020-01-02", "datetime").startswith("datetime'"))
        built = filters.build(self.model, "'Sales'[Region]", top=3, by="[Amount]")
        self.assertEqual(built["type"], "TopN")
        added = filters.add(self.ws, self.project, "'Sales'[Region]", report=True, values_in=["East"])
        self.assertEqual(added["action"], "add")
        self.assertTrue(added["files"])

    def test_decimal_literals_keep_full_precision(self):
        self.assertEqual(filters.literal("0.1234567890123456789012345678", "decimal"), "0.1234567890123456789012345678M")
        self.assertEqual(filters.literal("12345678901234567890.5", "currency"), "12345678901234567890.5M")
        self.assertEqual(filters.literal("1.0000000000000000001", "decimal"), "1.0000000000000000001M")
        self.assertEqual(filters.literal("1.50", "decimal"), "1.50M")
        self.assertEqual(filters.literal("1.5", "decimal"), "1.5M")
        self.assertEqual(filters.literal("2", "decimal"), "2M")
        # Bounds: .NET decimal.MaxValue and its smallest positive value.
        self.assertEqual(filters.literal("79228162514264337593543950335", "decimal"), "79228162514264337593543950335M")
        self.assertEqual(filters.literal("-79228162514264337593543950335", "decimal"), "-79228162514264337593543950335M")
        self.assertEqual(filters.literal("0.0000000000000000000000000001", "decimal"), "0.0000000000000000000000000001M")
        self.assertEqual(filters.literal("0e99999999", "decimal"), "0M")
        err = self._refuse(lambda: filters.literal("79228162514264337593543950336", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        err = self._refuse(lambda: filters.literal("1e-29", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        err = self._refuse(lambda: filters.literal("1e99999999", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        err = self._refuse(lambda: filters.literal("1__2", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is not a number (decimal column)")
        self.assertEqual(filters.literal("0e99999999999999999999999999", "decimal"), "0M")
        self.assertEqual(filters.literal("1e-7", "decimal"), "0.0000001M")
        # Nonzero values that float underflows to zero are refused, never emitted as 0M.
        err = self._refuse(lambda: filters.literal("1e-99999999999999999999999999", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is out of range (decimal column)")
        err = self._refuse(lambda: filters.literal("-1e-99999999999999999999999999", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is out of range (decimal column)")
        err = self._refuse(lambda: filters.literal("1e-400", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        err = self._refuse(lambda: filters.literal("inf", "decimal"))
        self.assertEqual(err.code, "BAD_REQUEST")
        self.assertEqual(err.detail, "value is not a finite number (decimal column)")
        # The caller's decimal context must not change any outcome.
        with decimal.localcontext() as ctx:
            ctx.traps[decimal.InvalidOperation] = False
            self.assertEqual(filters.literal("0e99999999999999999999999999", "decimal"), "0M")
            err = self._refuse(lambda: filters.literal("1e-99999999999999999999999999", "decimal"))
            self.assertEqual(err.code, "BAD_REQUEST")
            self.assertEqual(err.detail, "value is out of range (decimal column)")
        with decimal.localcontext() as ctx:
            ctx.prec = 6
            self.assertEqual(filters.literal("0.1234567890123456789012345678", "decimal"),
                             "0.1234567890123456789012345678M")
            self.assertEqual(filters.literal("12345678901234567890.5", "currency"), "12345678901234567890.5M")


class EditRefusalWithoutSetupTests(_EditWorkspaceFixture, unittest.TestCase):
    def test_fenced_siblings_are_disjoint_for_move_delete_and_property_edit(self):
        for eol in ("\n", "\r\n"):
            for fence_style in ("flat", "indented", "property"):
                for fenced in (False, True):
                    for action in ("move", "delete", "property"):
                        with self.subTest(eol=repr(eol), fence_style=fence_style, target_fenced=fenced, action=action):
                            self._check_fenced_edit(eol, fenced, action, fence_style)

    def test_fenced_description_across_blank_line_moves_and_deletes_with_target(self):
        for eol in ("\n", "\r\n"):
            for action in ("move", "delete"):
                with self.subTest(eol=repr(eol), action=action):
                    self._check_fenced_edit(eol, True, action, description_gap="\n")

    def _check_fenced_edit(self, eol, fenced, action, fence_style="flat", description_gap=""):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self._init_workspace(tmp.name)
        path, before, target, after = self._fenced_fixture(eol, fenced, fence_style, description_gap)
        original = common.read_checked(path, root=self.ws.mirror)
        model = tmdl.load_model(os.path.dirname(os.path.dirname(path)))
        doc = model.docs["tables/Sales.tmdl"]
        self.assertFalse(doc.unclosed_fence)
        node = model.measure("Target").node
        if fenced and fence_style == "property":
            self.assertTrue(any(r.prop == "filterExpression" and r.node is node
                                for r in doc.regions_for(node)))
        if fenced and fence_style == "indented":
            closing = [line for line in target.decode().splitlines() if line.strip() == "```"]
            self.assertEqual(closing, ["\t\t```"])
        self.assertEqual(doc.text[slice(*tmdl.block_span(doc, node))].encode(), target)
        if action == "move":
            move.move_measure(self.ws, self.project, "Target", "Destination")
            dest = os.path.join(os.path.dirname(path), "Destination.tmdl")
            moved = common.read_checked(dest, root=self.ws.mirror)
            # Empty destination tables get a literal LF separator before the preserved block.
            self.assertEqual(moved, ("table Destination" + eol + eol + "\n").encode() + target)
        elif action == "delete":
            result = unused.remove(self.ws, self.project, only=["measure"])
            self.assertEqual(result["removed"], ["measure [Target]"])
            # Each subcase needs its own restore-point timestamp directory.
            shutil.rmtree(os.path.join(self.ws.mirror, unused.TRASH))
        else:
            props.run(self.ws, self.project, "[Target]", ["formatString=Changed"])
        changed = common.read_checked(path, root=self.ws.mirror)
        self.assertEqual(changed.count(before), 1)
        self.assertEqual(changed.count(after), 1)
        expected = (original.replace(target, target.replace(b"formatString: Target", b"formatString: Changed"))
                    if action == "property" else original.replace(target, b""))
        self.assertEqual(changed, expected)
        updated = tmdl.load_model(os.path.dirname(os.path.dirname(path)))
        after_node = updated.measure("After").node
        updated_doc = updated.docs[after_node.file]
        descriptions = [updated_doc.text[r.start:r.end] for r in updated_doc.regions_for(after_node)
                        if r.prop == "description"]
        self.assertEqual(descriptions, [" After description"])

    def test_property_insert_at_unterminated_eof_preserves_eol(self):
        from pbz.tokens import apply_edits
        for prefix, eol in (("table T\r\n", "\r\n"), ("table T\n", "\n"),
                            ("table T\n\r\n", "\r\n"), ("table T\r\n\n", "\n"), ("", "\n")):
            with self.subTest(prefix=repr(prefix)):
                text = prefix + "\tmeasure M = 7"
                doc = tmdl.parse("tables/T.tmdl", text)
                node = next(n for n in doc.nodes if n.kind == "measure")
                result = apply_edits(text, tmdl.prop_edit(doc, node, "displayFolder", "KPIs"))
                self.assertEqual(result.encode(),
                                 (text + eol + "\t\tdisplayFolder: KPIs" + eol).encode())

    def test_block_span_requires_parser_span_but_accepts_first_parsed_node(self):
        text = "function F = 1\n"
        doc = tmdl.parse("functions.tmdl", text)
        self.assertEqual(tmdl.block_span(doc, doc.nodes[0]), (0, len(text)))
        with self.assertRaises(PbzError) as caught:
            tmdl.block_span(doc, tmdl.Node("function", "F", 0, 0))
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, "node has no parser span")

    def test_fenced_block_at_eof_includes_properties_and_children(self):
        for eol in ("\n", "\r\n"):
            text = ("table Sales\n\tmeasure Target = ```\n1\n```suffix\n\t```\n"
                    "\t\tformatString: Target\n\t\tannotation Note = Target\n\n").replace("\n", eol)
            doc = tmdl.parse("tables/Sales.tmdl", text)
            node = next(n for n in doc.nodes if n.kind == "measure")
            start, end = tmdl.block_span(doc, node)
            self.assertEqual(start, len("table Sales" + eol))
            self.assertEqual(end, len(text))
            self.assertEqual(node.props["formatString"], "Target")
            self.assertEqual([child.kind for child in node.children], ["annotation"])

    def test_opposing_relationship_flags(self):
        parser = cli.argument_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["relationship", "set", "'A'[A]", "'B'[B]", "--active", "--inactive"])
        with self.assertRaises(SystemExit):
            parser.parse_args(["relationship", "set", "'A'[A]", "'B'[B]", "--both", "--single"])
        args = parser.parse_args(["relationship", "set", "'A'[A]", "'B'[B]", "--active", "--single"])
        self.assertTrue(args.active)
        self.assertTrue(args.single)


class MoveRelateResidualTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=SKILL)
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(root, "private")
        os.makedirs(self.ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        self.project = common.Project(self.ws, "Mini")
        self.mdef = os.path.join(self.project.mirror_model, "definition")
        tables = os.path.join(self.mdef, "tables")
        _write(os.path.join(tables, "Sales.tmdl"),
               "table Sales\n\n\tcolumn Region\n\t\tdataType: string\n\n"
               "\tcolumn CustomerKey\n\t\tdataType: int64\n\n\tmeasure Amount = 1\n\n")
        _write(os.path.join(tables, "Customer.tmdl"),
               "table Customer\n\n\tcolumn CustomerKey\n\t\tdataType: int64\n")
        _write(os.path.join(tables, "Destination.tmdl"),
               "table Destination\n\n\tcolumn Note\n\t\tdataType: string\n")
        _write(os.path.join(self.mdef, "model.tmdl"), MODEL + "ref table Customer\nref table Destination\n")
        _write(os.path.join(self.mdef, "database.tmdl"), DATABASE)
        _write(os.path.join(self.project.mirror_report, "definition", "report.json"), "{}\n")

    def _rels(self, text):
        _write(os.path.join(self.mdef, "relationships.tmdl"), text)

    def _rel_text(self):
        return common.read_checked(os.path.join(self.mdef, "relationships.tmdl"),
                                   root=self.ws.mirror).decode("utf-8")

    def _duplicate_endpoint_relationships(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n\n"
                   "relationship r2\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n\tisActive: false\n")

    def test_remove_canonical_block_exact_remaining_bytes(self):
        r1 = ("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
              "\ttoColumn: Customer.CustomerKey\n")
        r2 = ("relationship r2\n\tfromColumn: Sales.Region\n"
              "\ttoColumn: Destination.Note\n")
        self._rels(r1 + "\n" + r2)

        relate.remove(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]")

        self.assertEqual(self._rel_text(), r2)

    def test_remove_duplicate_relationships_is_ambiguous(self):
        self._duplicate_endpoint_relationships()
        before = _bytes(self.ws.mirror)

        with self.assertRaises(PbzError) as caught:
            relate.remove(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]")

        self.assertEqual(caught.exception.code, "AMBIGUOUS")
        self.assertEqual(_bytes(self.ws.mirror), before)

    def test_set_duplicate_relationships_is_ambiguous(self):
        self._duplicate_endpoint_relationships()
        before = _bytes(self.ws.mirror)

        with self.assertRaises(PbzError) as caught:
            relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                        active=False)

        self.assertEqual(caught.exception.code, "AMBIGUOUS")
        self.assertEqual(_bytes(self.ws.mirror), before)

    def test_single_relationship_remove_and_set_still_work(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n")

        out = relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                          active=False)
        self.assertEqual(out["action"], "updated")
        self.assertIs(tmdl.load_model(self.mdef).relationships[0].active, False)

        out = relate.remove(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]")
        self.assertEqual(out["action"], "removed")
        self.assertNotIn("relationship r1", self._rel_text())

    def test_plan_add_many_many_verify(self):
        model = tmdl.load_model(self.mdef)
        planned, info = relate.plan_add(
            model, "", "'Sales'[CustomerKey]", "'Customer'[CustomerKey]", many_to_many=True,
        )
        self.assertEqual(info["checks"]["cardinality"], "many-many")
        self.assertIn("toCardinality: many", planned)
        self.assertEqual(
            info["verify"],
            "pbz check: no_orphans from Sales[CustomerKey]; "
            "destination uniqueness not required for many-many (Desktop open)",
        )

    def test_plan_add_many_one_verify(self):
        model = tmdl.load_model(self.mdef)
        _, info = relate.plan_add(
            model, "", "'Sales'[CustomerKey]", "'Customer'[CustomerKey]", many_to_many=False,
        )
        self.assertEqual(info["checks"]["cardinality"], "many-one")
        self.assertEqual(
            info["verify"],
            "pbz check: unique on Customer[CustomerKey], no_orphans from Sales[CustomerKey] (Desktop open)",
        )

    def test_paths_single_direction_is_directed(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n")
        self.assertEqual(
            relate.paths(self.ws, self.project, "Customer", "Sales"),
            {"verb": "relationship", "action": "paths",
             "from": "Customer", "to": "Sales", "status": "ONE", "relationships": ["r1"]},
        )
        self.assertEqual(
            relate.paths(self.ws, self.project, "Sales", "Customer"),
            {"verb": "relationship", "action": "paths",
             "from": "Sales", "to": "Customer", "status": "NONE", "relationships": []},
        )

    def test_paths_both_directions_traverses_reverse(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n"
                   "\tcrossFilteringBehavior: bothDirections\n")
        self.assertEqual(
            relate.paths(self.ws, self.project, "Customer", "Sales"),
            {"verb": "relationship", "action": "paths",
             "from": "Customer", "to": "Sales", "status": "ONE", "relationships": ["r1"]},
        )
        self.assertEqual(
            relate.paths(self.ws, self.project, "Sales", "Customer"),
            {"verb": "relationship", "action": "paths",
             "from": "Sales", "to": "Customer", "status": "ONE", "relationships": ["r1"]},
        )

    def test_paths_inactive_is_none(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n"
                   "\tisActive: false\n")
        self.assertEqual(
            relate.paths(self.ws, self.project, "Customer", "Sales"),
            {"verb": "relationship", "action": "paths",
             "from": "Customer", "to": "Sales", "status": "NONE", "relationships": []},
        )
        self.assertEqual(
            relate.paths(self.ws, self.project, "Sales", "Customer"),
            {"verb": "relationship", "action": "paths",
             "from": "Sales", "to": "Customer", "status": "NONE", "relationships": []},
        )

    def test_paths_many_many_single_direction_stays_directed(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n"
                   "\ttoCardinality: many\n")
        self.assertEqual(
            relate.paths(self.ws, self.project, "Customer", "Sales"),
            {"verb": "relationship", "action": "paths",
             "from": "Customer", "to": "Sales", "status": "ONE", "relationships": ["r1"]},
        )
        self.assertEqual(
            relate.paths(self.ws, self.project, "Sales", "Customer"),
            {"verb": "relationship", "action": "paths",
             "from": "Sales", "to": "Customer", "status": "NONE", "relationships": []},
        )

    def test_constant_measure_move_is_verified_in_destination(self):
        before = _bytes(self.ws.mirror)
        real_load_model = tmdl.load_model
        intercepted = False

        class ModelWithoutMeasure:
            def measure(self, name):
                return None

        def fake(mdef, texts=None, root=None):
            nonlocal intercepted
            if texts is not None and mdef == self.mdef:
                intercepted = True
                return ModelWithoutMeasure()
            return real_load_model(mdef, texts=texts, root=root)

        with patch.object(move.tmdl, "load_model", side_effect=fake):
            with self.assertRaises(PbzError) as caught:
                move.move_measure(self.ws, self.project, "Amount", "Destination")
        self.assertTrue(intercepted)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(_bytes(self.ws.mirror), before)

    def test_constant_measure_move_still_works(self):
        out = move.move_measure(self.ws, self.project, "Amount", "Destination")
        self.assertEqual(out["to"], "Destination")
        self.assertEqual(tmdl.load_model(self.mdef).measure("Amount").table, "Destination")


    def test_set_active_removes_space_indented_is_active(self):
        neighbor = ("relationship r2\n\tfromColumn: Sales.CustomerKey\n"
                    "\ttoColumn: Destination.Note\n")
        self._rels("relationship r1\n    isActive: false\n\tisActiveNote: keep\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n\n"
                   + neighbor)
        model = tmdl.load_model(self.mdef)
        r1 = next(r for r in model.relationships if r.name == "r1")
        self.assertEqual((r1.from_table, r1.from_column), ("Sales", "CustomerKey"))
        self.assertEqual((r1.to_table, r1.to_column), ("Customer", "CustomerKey"))
        self.assertIs(r1.active, True)
        node = r1.node
        doc = model.docs[node.file]
        start, end = tmdl.block_span(doc, node)
        line = "    isActive: false\n"
        line_start = doc.text.index("\n" + line) + 1
        self.assertTrue(line_start + len(line) <= start or line_start >= end)

        out = relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                          active=True)
        self.assertEqual(out["action"], "updated")
        text = self._rel_text()
        self.assertNotRegex(text, r"(?m)^[ \t]*isActive[ \t]*:")
        self.assertIn("isActiveNote: keep", text)
        self.assertEqual(text[text.index("relationship r2"):], neighbor)

    def test_set_single_removes_unterminated_final_cross_filtering(self):
        self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                   "\ttoColumn: Customer.CustomerKey\n\tcrossFilteringBehavior: bothDirections")
        self.assertIs(tmdl.load_model(self.mdef).relationships[0].both, True)

        out = relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                          both=False)
        self.assertEqual(out["action"], "updated")
        self.assertNotIn("crossFilteringBehavior", self._rel_text())
        self.assertIs(tmdl.load_model(self.mdef).relationships[0].both, False)

    def test_set_active_false_no_duplicate_space_indented(self):
        self._rels("relationship r1\n    isActive: true\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n")
        relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                    active=False)
        self.assertEqual(re.findall(r"(?m)^[ \t]*isActive[ \t]*:.*$", self._rel_text()),
                         ["\tisActive: false"])
        self.assertIs(tmdl.load_model(self.mdef).relationships[0].active, False)

    def test_set_both_true_no_duplicate_space_indented(self):
        self._rels("relationship r1\n    crossFilteringBehavior: singleDirection\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n")
        relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                    both=True)
        self.assertEqual(re.findall(r"(?m)^[ \t]*crossFilteringBehavior[ \t]*:.*$", self._rel_text()),
                         ["\tcrossFilteringBehavior: bothDirections"])
        self.assertIs(tmdl.load_model(self.mdef).relationships[0].both, True)

    def test_deeper_indented_property_line_preserved(self):
        self._rels("relationship r1\n    isActive: false\n\t\tisActive: false\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n")
        relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                    active=True)
        text = self._rel_text()
        self.assertEqual(text.splitlines().count("\t\tisActive: false"), 1)
        self.assertNotRegex(text, r"(?m)^(?:\t| +)isActive[ \t]*:")

    def test_remove_space_indented_block_leaves_no_orphans(self):
        neighbor = ("    /// Description belonging to r2\n"
                    "relationship r2\n\tfromColumn: Destination.Note\n\ttoColumn: Customer.CustomerKey\n")
        self._rels("relationship r1\n    isActive: false\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n\n"
                   + neighbor)

        relate.remove(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]")
        text = self._rel_text()
        self.assertNotIn("relationship r1", text)
        self.assertNotIn("fromColumn: Sales.CustomerKey", text)
        self.assertNotIn("isActive: false", text)
        self.assertTrue(text.endswith(neighbor))

    def test_remove_internal_blank_block_leaves_no_orphans(self):
        neighbor = ("relationship r2\n\tfromColumn: Destination.Note\n"
                    "\ttoColumn: Sales.Region\n")
        self._rels("relationship r1\n    isActive: false\n\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n\n"
                   + neighbor)

        relate.remove(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]")
        text = self._rel_text()
        self.assertNotIn("relationship r1", text)
        self.assertNotIn("isActive: false", text)
        self.assertNotIn("fromColumn: Sales.CustomerKey", text)
        self.assertNotIn("toColumn: Customer.CustomerKey", text)
        self.assertTrue(text.endswith(neighbor))

    def test_set_noop_canonical_property_after_endpoints(self):
        for prop, value, options in (
            ("isActive", "false", {"active": False}),
            ("crossFilteringBehavior", "bothDirections", {"both": True}),
        ):
            with self.subTest(prop=prop):
                self._rels("relationship r1\n\tfromColumn: Sales.CustomerKey\n"
                           f"\ttoColumn: Customer.CustomerKey\n\t{prop}: {value}\n")
                before = _bytes(self.ws.mirror)

                out = relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                                  **options)
                self.assertEqual(out["action"], "unchanged")
                self.assertEqual(out["files"], [])
                self.assertEqual(_bytes(self.ws.mirror), before)

    def test_set_preserves_indented_neighbor_description(self):
        neighbor = ("    /// Description belonging to r2\n"
                    "relationship r2\n\tfromColumn: Sales.CustomerKey\n\ttoColumn: Destination.Note\n")
        self._rels("relationship r1\n    isActive: false\n"
                   "\tfromColumn: Sales.CustomerKey\n\ttoColumn: Customer.CustomerKey\n\n"
                   + neighbor)

        relate.set_(self.ws, self.project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]",
                    active=True)
        self.assertTrue(self._rel_text().endswith(neighbor))



class FencedMatrixIsolationProbeTests(unittest.TestCase):
    """T39-8 red probe: each fenced-matrix case gets a fresh managed workspace."""

    def test_fenced_matrix_cases_are_isolated(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src[src.index("def _check_fenced_edit"):src.index("def test_property_insert")]
        self.assertTrue("setUp" in body or "TemporaryDirectory" in body,
                        "fenced matrix reuses one workspace")


class T310T3916WitnessTests(unittest.TestCase):
    def test_pure_tests_are_outside_edit_refusal_class(self):
        import ast
        import inspect

        refusal_class = ast.parse(inspect.getsource(EditRefusalTests)).body[0]
        methods = {node.name for node in refusal_class.body if isinstance(node, ast.FunctionDef)}
        pure_tests = {
            "test_fenced_siblings_are_disjoint_for_move_delete_and_property_edit",
            "test_fenced_description_across_blank_line_moves_and_deletes_with_target",
            "test_property_insert_at_unterminated_eof_preserves_eol",
            "test_block_span_requires_parser_span_but_accepts_first_parsed_node",
            "test_fenced_block_at_eof_includes_properties_and_children",
            "test_opposing_relationship_flags",
        }
        self.assertEqual(sorted(methods & pure_tests), [])


if __name__ == "__main__":
    unittest.main()
