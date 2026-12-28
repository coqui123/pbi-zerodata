"""Offline checks that repair and property edits commit as one edit.

Run: python tests/test_repair_props_atomic.py
"""
from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, props, repair  # noqa: E402
from pbz.common import PbzError  # noqa: E402

TAG = "11111111-1111-1111-1111-111111111111"
SALES = (
    "table Sales\n\n"
    "\tmeasure Keep = 1\n"
    "\t\tformatString: #,0\n"
    "\t\tlineageTag: " + TAG + "\n\n"
    "\t\tformatStringDefinition = \"#,0\"\n\n"
    "\tmeasure Copy = 1\n"
    "\t\tlineageTag: " + TAG + "\n\n"
)
TAG_B = "22222222-2222-2222-2222-222222222222"
OTHER = (
    "table Other\n\n"
    "\tmeasure Extra = 1\n"
    "\t\tlineageTag: " + TAG_B + "\n\n"
    "\tmeasure Extra2 = 2\n"
    "\t\tlineageTag: " + TAG_B + "\n\n"
)
MODEL = "model Model\n\tculture: en-US\n\nref table Sales\nref table Other\n"
DATABASE = "database\n\tcompatibilityLevel: 1601\n"
PAGE = '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n'


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _snapshot(*roots, swapped_note=None):
    entries = {}
    def record(path):
        if path in entries:
            return
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            entries[path] = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            if path == swapped_note:
                entries[path] = (info.st_dev, info.st_ino, info.st_nlink)
            else:
                entries[path] = path.read_bytes()
        else:
            entries[path] = stat.S_IFMT(info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                for child in path.iterdir():
                    record(child)

    for root in roots:
        record(Path(root))
    return entries


def _assert_snapshot(case, before, *roots, swapped_note=None, allowed_additions=None):
    after = _snapshot(*roots, swapped_note=swapped_note)
    for path, data in (allowed_additions or {}).items():
        if path not in before and path in after:
            case.assertEqual(after.pop(path), data, "T22-4 private snapshot: unexpected backup entry")
    case.assertEqual(after, before, "T22-4 private snapshot: workspace contents changed")
    case.assertEqual([path for path in after if path.name.endswith(".pbz-tmp")], [],
                     "T22-4 private snapshot: temporary artifacts")


class _OpenSpy(ExitStack):
    # Witness patches may exclude an exact path. Normal tests use an empty set.
    excluded_paths = frozenset()

    def __init__(self):
        super().__init__()
        self.reads = []
        self.writes = []
        self.fd_writes = []

    def _record(self, path, writes, reads, *, fd=False):
        if isinstance(path, int):
            return
        path = Path(os.path.abspath(os.fsdecode(path)))
        if path in self.excluded_paths:
            return
        if writes:
            (self.fd_writes if fd else self.writes).append(path)
        if reads:
            self.reads.append(path)

    def _wrap_open(self, real):
        def watched(file, mode="r", *args, **kwargs):
            self._record(file, any(flag in mode for flag in "wax+"),
                         "r" in mode or "+" in mode)
            return real(file, mode, *args, **kwargs)
        return watched

    def __enter__(self):
        real_os_open = os.open

        def watched(path, flags, *args, **kwargs):
            self._record(path, flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND),
                         not flags & os.O_WRONLY, fd=True)
            return real_os_open(path, flags, *args, **kwargs)

        self.enter_context(patch("builtins.open", self._wrap_open(open)))
        self.enter_context(patch("io.open", self._wrap_open(io.open)))
        self.enter_context(patch("os.open", watched))
        return self

    def assert_writes(self, case, *atomic_dirs):
        case.assertFalse(self.excluded_paths, "T22-4 spy exclusions must be empty")
        case.assertEqual(self.writes, [], "T22-4 I/O spy: unexpected writable open")
        case.assertEqual([path.parent for path in self.fd_writes],
                         [Path(directory) for directory in atomic_dirs],
                         "T22-4 I/O spy: unexpected descriptor writes")
        case.assertTrue(all(path.name.startswith(".pbz-") and path.name.endswith(".pbz-tmp")
                            for path in self.fd_writes),
                        "T22-4 I/O spy: expected atomic temporary files")


def _assert_t22_6_write_forwarding(case, module, entry, run_target):
    real_write = common.write_text
    real_entry = getattr(module, entry)
    record_open = _OpenSpy._record
    received = []

    with tempfile.TemporaryDirectory(prefix="pbz-t22-6-") as scratch:
        probe = os.path.join(scratch, "sentinel.md")

        def recording_write(path, *args, **kwargs):
            if path == probe:
                received.append(kwargs.pop("pbz_sentinel", None))
            return real_write(path, *args, **kwargs)

        def record_outside_scratch(spy, path, *args, **kwargs):
            if not isinstance(path, int) and Path(os.fsdecode(path)).parent == Path(scratch):
                return
            return record_open(spy, path, *args, **kwargs)

        def wrapped_entry(*args, **kwargs):
            stub = common.write_text
            closure = dict(zip(stub.__code__.co_freevars, stub.__closure__))
            calls = closure["calls"].cell_contents

            def reset_calls():
                for key in ("attempted", "completed", "failed"):
                    calls[key].clear()
                if "n" in calls:
                    calls["n"] = 0

            reset_calls()
            try:
                # Exclude only scratch I/O while exercising the installed stub.
                with patch.object(_OpenSpy, "_record", record_outside_scratch):
                    stub(probe, "synthetic", root=scratch, pbz_sentinel=1)
            finally:
                reset_calls()
            return real_entry(*args, **kwargs)

        with patch.object(common, "write_text", recording_write), \
                patch.object(module, entry, wrapped_entry):
            run_target()

        case.assertEqual(Path(probe).read_bytes(), b"synthetic")
        case.assertEqual(received, [1], "T22-6 installed fault stub dropped pbz_sentinel")


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _boom():
    """Recording second-write fault: attempted, completed (with destination
    bytes), and failed paths, in order."""
    real = common.write_text
    calls = {"n": 0, "attempted": [], "completed": [], "failed": []}

    def wrapped(path, *args, **kwargs):
        calls["n"] += 1
        calls["attempted"].append(path)
        if calls["n"] >= 2:
            calls["failed"].append(path)
            raise OSError("disk")
        result = real(path, *args, **kwargs)
        with open(path, "rb") as f:
            calls["completed"].append((path, f.read()))
        return result

    return calls, wrapped


class RepairPropsAtomicT22_4Tests(unittest.TestCase):
    def _assert_t22_4_detection(self, target, mutation, operation, run_target, mutate, call):
        fired = []
        invocations = 0
        real = getattr(*operation)

        def sabotaged(ws, *args, **kwargs):
            nonlocal invocations
            invocations += 1
            selected = invocations == call
            try:
                return real(ws, *args, **kwargs)
            finally:
                if selected:
                    fired.append(mutate(ws, *args, **kwargs))

        failure = None
        with patch.object(*operation, sabotaged):
            try:
                run_target()
            except AssertionError as exc:
                failure = exc

        self.assertEqual(fired, [True], "T22-4 sabotage did not complete")
        self.assertIsNotNone(failure, f"{target} missed T22-4 {mutation}")
        # An unrelated assertion failure does not detect this mutation.
        self.assertRegex(str(failure), f"T22-4 {mutation.removesuffix(' empty directory')}")

    def test_t22_4_repair_assertions_detect_mutations(self):
        for target, call in (
            ("test_repair_dry_run_writes_nothing", 1),
            ("test_malformed_page_refuses_apply_and_dry_run", 1),
            ("test_malformed_page_refuses_apply_and_dry_run", 2),
        ):
            for mutation in ("private snapshot", "private snapshot empty directory", "I/O spy"):
                with self.subTest(target=target, call=call, mutation=mutation):
                    case = RepairPropsAtomicTests(target)
                    project_fixture = case._project

                    def isolated_project(**kwargs):
                        ws, project = project_fixture(**kwargs)
                        ws.private = os.path.join(ws.root, "synthetic-private")
                        os.makedirs(ws.private)
                        return ws, project

                    def mutate(ws, project, **kwargs):
                        if mutation == "private snapshot":
                            path = Path(ws.private, "t22_4-extra")
                            with path.open("xb") as handle:
                                handle.write(b"synthetic")
                            return path.read_bytes() == b"synthetic"
                        if mutation == "private snapshot empty directory":
                            path = Path(ws.private, "t22_4-empty")
                            path.mkdir()
                            return path.is_dir() and not any(path.iterdir())
                        path = Path(project.mirror_model, "definition", "tables", "Sales.tmdl")
                        with open(path, "r+b") as handle:
                            before = handle.read()
                            handle.seek(0)
                            written = handle.write(before)
                        return (before == SALES.encode("utf-8") and written == len(before)
                                and path.read_bytes() == before)

                    try:
                        with patch.object(case, "_project", isolated_project):
                            self._assert_t22_4_detection(
                                target, mutation, (repair, "run"), getattr(case, target), mutate, call)
                    finally:
                        case.doCleanups()


class RepairPropsAtomicTests(unittest.TestCase):
    def test_t22_6_props_write_stub_forwards_kwargs(self):
        _assert_t22_6_write_forwarding(
            self, props, "run", self.test_props_second_write_rolls_back)

    def _assert_causal(self, calls, before, mirror, eligible):
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual([path for path, _data in calls["completed"]],
                         calls["attempted"][:1],
                         "the first write did not complete first")
        completed_path, completed_bytes = calls["completed"][0]
        completed_rel = os.path.relpath(completed_path, mirror)
        self.assertIn(completed_rel, eligible,
                      "completed write is not an eligible final destination")
        self.assertNotEqual(completed_bytes, before.get(completed_rel),
                            "completed destination content did not change")

    def _project(self, *, broken_page=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        ws.private = os.path.join(root, "private")
        os.makedirs(ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"), SALES)
        _write(os.path.join(mdef, "tables", "Other.tmdl"), OTHER)
        _write(os.path.join(mdef, "model.tmdl"), MODEL)
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        page = os.path.join(project.mirror_report, "definition", "pages", "p1", "page.json")
        _write(page, "{" if broken_page else PAGE)
        _write(os.path.join(project.mirror_report, "definition", "pages", "pages.json"),
               '{"pageOrder": ["p1"]}\n')
        return ws, project

    def test_props_second_write_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        tables = os.path.join("Mini.SemanticModel", "definition", "tables")
        eligible = {os.path.join(tables, "Sales.tmdl"),
                    os.path.join(tables, "Other.tmdl")}
        calls, boom = _boom()
        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                props.run(ws, project, kind="measure", sets=["displayFolder=Pack"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self._assert_causal(calls, before, ws.mirror, eligible)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_repair_second_write_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        tables = os.path.join("Mini.SemanticModel", "definition", "tables")
        eligible = {os.path.join(tables, "Sales.tmdl"),
                    os.path.join(tables, "Other.tmdl")}
        calls, boom = _boom()
        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                repair.run(ws, project, lineage=True)
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self._assert_causal(calls, before, ws.mirror, eligible)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_repair_dry_run_writes_nothing(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        roots = (ws.root, ws.private)
        snapshot = _snapshot(*roots)
        with _OpenSpy() as spy:
            out = repair.run(ws, project, dry_run=True, lineage=True)
        _assert_snapshot(self, snapshot, *roots)
        spy.assert_writes(self)
        self.assertEqual(out["result"], "DRY_RUN")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_repair_lineage_and_format_together(self):
        ws, project = self._project()
        out = repair.run(ws, project, lineage=True)
        codes = {f["code"] for f in out["fixes"]}
        self.assertIn("DUPLICATE_LINEAGE_TAG", codes)
        self.assertIn("FORMAT_STRING_CONFLICT", codes)
        text = Path(os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")).read_text(encoding="utf-8")
        self.assertNotIn("formatString:", text)
        self.assertIn("formatStringDefinition", text)
        self.assertEqual(text.lower().count(TAG), 1)
        other = Path(os.path.join(project.mirror_model, "definition", "tables", "Other.tmdl")).read_text(encoding="utf-8")
        self.assertEqual(other.lower().count(TAG_B), 1)

    def test_malformed_page_refuses_apply_and_dry_run(self):
        ws, project = self._project(broken_page=True)
        before = _bytes(ws.mirror)
        roots = (ws.root, ws.private)
        for dry in (False, True):
            snapshot = _snapshot(*roots)
            with _OpenSpy() as spy, self.assertRaises(PbzError) as caught:
                repair.run(ws, project, dry_run=dry, lineage=True)
            _assert_snapshot(self, snapshot, *roots)
            spy.assert_writes(self)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertIn("page.json", caught.exception.detail)
            self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_malformed_nested_documents_refuse_apply_and_dry_run(self):
        cases = {
            "pages/p1/visuals/v1/visual.json": {"name": "v1", "visual": {"query": False}},
            "pages/p1/page.json": {"name": "p1", "visualInteractions": [{"source": [], "target": "v1"}]},
            "pages/pages.json": {"pageOrder": ""},
            "bookmarks/bookmarks.json": {"items": [{"children": 0}]},
            "bookmarks/b1.bookmark.json": {"options": []},
        }
        for document, body in cases.items():
            for dry in (False, True):
                with self.subTest(document=document, dry_run=dry):
                    ws, project = self._project()
                    path = os.path.join(project.mirror_report, "definition", document)
                    _write(path, json.dumps(body))
                    before = _bytes(ws.mirror)
                    rel = os.path.relpath(path, ws.mirror).replace(os.sep, "/")
                    try:
                        with self.assertRaises(PbzError) as caught:
                            repair.run(ws, project, dry_run=dry, fields=True)
                        self.assertEqual((caught.exception.code, caught.exception.detail), ("REFUSED", rel))
                    finally:
                        self.assertEqual(_bytes(ws.mirror), before)

    def test_malformed_report_members_refuse_after_repairable_page(self):
        for document, body in (
            ("bookmarks/bookmarks.json", {"items": [{"children": [{}]}]}),
            ("pages/pages.json", {"pageOrder": [[]]}),
            ("bookmarks/b1.bookmark.json", {"explorationState": {"activeSection": {"x": 1}}}),
        ):
            with self.subTest(document=document):
                ws, project = self._project()
                definition = Path(project.mirror_report) / "definition"
                page = definition / "pages/p1/page.json"
                _write(str(page), PAGE.replace('"p1"', '"stale"'))
                page_rel = page.relative_to(ws.mirror).as_posix()
                self.assertIn(page_rel, repair.run(ws, project, dry_run=True)["files"])

                path = definition / document
                _write(str(path), json.dumps(body))
                before = _bytes(ws.mirror)
                for dry in (False, True):
                    with self.subTest(dry_run=dry), patch.object(
                        repair, "commit_bytes", wraps=repair.commit_bytes
                    ) as commit:
                        with self.assertRaises(PbzError) as caught:
                            repair.run(ws, project, dry_run=dry)
                        self.assertEqual((caught.exception.code, caught.exception.detail),
                                         ("REFUSED", path.relative_to(ws.mirror).as_posix()))
                        commit.assert_not_called()
                        self.assertEqual(_bytes(ws.mirror), before)

    def test_non_object_bookmark_item_refuses_with_or_without_stale_item(self):
        for case, items in (("sole", ["junk"]), ("mixed", ["junk", {"name": "stale"}])):
            for dry in (False, True):
                with self.subTest(case=case, dry_run=dry):
                    ws, project = self._project()
                    tables = Path(project.mirror_model) / "definition" / "tables"
                    _write(str(tables / "Sales.tmdl"), SALES.replace("\t\tformatString: #,0\n", ""))
                    document = "bookmarks/bookmarks.json"
                    _write(os.path.join(project.mirror_report, "definition", document),
                           json.dumps({"items": items}))
                    before = _bytes(ws.mirror)
                    try:
                        with self.assertRaises(PbzError) as caught:
                            repair.run(ws, project, dry_run=dry)
                        self.assertEqual((caught.exception.code, caught.exception.detail), ("REFUSED", document))
                    finally:
                        self.assertEqual(_bytes(ws.mirror), before)


class RepairHierarchyFieldTests(unittest.TestCase):
    def _project(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ws = common.Workspace(tmp.name)
        _write(os.path.join(tmp.name, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        mdef = os.path.join(project.mirror_model, "definition")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\n"
               "\tcolumn Region\n\t\tdataType: string\n\n"
               "\tcolumn OrderDate\n\t\tdataType: dateTime\n\n"
               "\thierarchy Geo\n\n"
               "\t\tlevel Region\n\t\t\tcolumn: Region\n")
        _write(os.path.join(mdef, "model.tmdl"), MODEL.replace("ref table Other\n", ""))
        _write(os.path.join(mdef, "database.tmdl"), DATABASE)
        pages = Path(project.mirror_report) / "definition" / "pages"
        _write(str(pages / "p1/page.json"), PAGE)
        _write(str(pages / "pages.json"), '{"pageOrder": ["p1"]}\n')
        return ws, project, pages / "p1/visuals/v1/visual.json"

    def test_repair_drops_invalid_hierarchy_projections(self):
        ws, project, path = self._project()
        cases = (
            ("missing hierarchy", "Sales", "Missing", "Region", None),
            ("missing level", "Sales", "Geo", "Missing", None),
            ("valid level", "Sales", "Geo", "Region", None),
            ("valid date variation", "Sales", "Date Hierarchy", "Year", "OrderDate"),
            ("missing date base", "Sales", "Date Hierarchy", "Year", "MissingDate"),
            ("mixed case level", "SALES", "geo", "REGION", None),
            ("empty hierarchy", "Sales", "", "Region", None),
            ("empty level", "Sales", "Geo", "", None),
        )
        projections = []
        for label, table, hierarchy, level, base in cases:
            source = {"SourceRef": {"Entity": table}}
            if base is not None:
                source = {"PropertyVariationSource": {
                    "Expression": source, "Name": "Variation", "Property": base,
                }}
            field = {"HierarchyLevel": {
                "Expression": {"Hierarchy": {"Expression": source, "Hierarchy": hierarchy}},
                "Level": level,
            }}
            projections.append({"field": field, "queryRef": label})
        _write(str(path), json.dumps({
            "name": "v1",
            "visual": {"query": {"queryState": {"Rows": {"projections": projections}}}},
        }))

        out = repair.run(ws, project, fields=True)

        visual = json.loads(path.read_text(encoding="utf-8"))
        rows = visual["visual"]["query"]["queryState"]["Rows"]["projections"]
        kept = [projection["queryRef"] for projection in rows]
        expected = ["valid level", "valid date variation", "mixed case level"]
        for label, *_ in cases:
            with self.subTest(query_ref=label):
                self.assertEqual(label in kept, label in expected)
        with self.subTest(check="retained queryRefs"):
            self.assertEqual(kept, expected)
        with self.subTest(check="UNKNOWN_FIELD count"):
            self.assertEqual([fix["code"] for fix in out["fixes"]].count("UNKNOWN_FIELD"), 5)


if __name__ == "__main__":
    unittest.main()
