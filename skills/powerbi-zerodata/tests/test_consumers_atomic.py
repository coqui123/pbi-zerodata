"""Consumer registry and cache land in one private commit.

Run: python tests/test_consumers_atomic.py
"""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, consumers, mirror  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    if not os.path.isdir(root):
        return out
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


class ConsumersAtomicTests(unittest.TestCase):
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

    def _reg(self) -> bytes | None:
        path = consumers._reg_path(self.ws)
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            return f.read()

    def test_cache_write_failure_leaves_registry(self):
        consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="one")
        before = self._reg()
        before_private = _bytes(self.ws.private)
        real = common.write_text
        fired = []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            if path.endswith("c2.json"):
                fired.append(path)
                raise OSError("cache")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                consumers.add(self.ws, self.project, objects=["Sales"], label="two")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(fired, "the c2.json write fault never fired")
        self.assertEqual(self._reg(), before)
        self.assertFalse(os.path.exists(consumers._cache_path(self.ws, "c2")))
        self.assertEqual(_bytes(self.ws.private), before_private)
        for root in (self.ws.root, self.ws.private):
            self.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [])

    def test_cache_delete_failure_restores_registry(self):
        consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="one")
        before = self._reg()
        before_private = _bytes(self.ws.private)
        real = os.remove

        def boom(path):
            if str(path).endswith("c1.json"):
                raise OSError("delete")
            return real(path)

        with patch("os.remove", boom):
            with self.assertRaises(PbzError) as caught:
                consumers.remove(self.ws, "c1")
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(self._reg(), before)
        self.assertTrue(os.path.isfile(consumers._cache_path(self.ws, "c1")))
        self.assertEqual(_bytes(self.ws.private), before_private)
        for root in (self.ws.root, self.ws.private):
            self.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [])

    def test_discover_register_is_one_commit(self):
        folder = os.path.join(self.tmp.name, "found")
        for name in ("A", "B"):
            report = os.path.join(folder, name + ".Report")
            os.makedirs(report)
            with open(os.path.join(report, "definition.pbir"), "w", encoding="utf-8") as f:
                json.dump({"datasetReference": {"byConnection": {
                    "connectionString": "Data Source=localhost;Initial Catalog=Parity"}}}, f)
        real = common.write_text
        fired = []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            if path.endswith("c2.json"):
                fired.append(path)
                raise OSError("second")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                consumers.discover(self.ws, self.project, folder, add_matches=True)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(fired, "the c2.json write fault never fired")
        self.assertIsNone(self._reg())
        self.assertEqual(_bytes(os.path.join(self.ws.private, "consumers")), {})

    def test_cache_tests_snapshot_private_tree(self):
        # T19-1 count case: both cache failure tests snapshot the whole private
        # tree before the faulted operation, compare it afterward, and assert
        # no temporary residue under either root. Ast over this file, so the
        # case cannot match its own text. Negative controls below prove the
        # detector rejects a post-operation snapshot, a search bound to the
        # wrong root, and a discarded search result.
        def _is_ws_attr(n, attr):
            return (isinstance(n, ast.Attribute) and n.attr == attr
                    and isinstance(n.value, ast.Attribute) and n.value.attr == "ws"
                    and isinstance(n.value.value, ast.Name)
                    and n.value.value.id == "self")

        def _is_snapshot_call(n):
            return (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id == "_bytes" and n.args
                    and _is_ws_attr(n.args[0], "private"))

        def _qualifies(node):
            parents = {}
            for parent in ast.walk(node):
                for child in ast.iter_child_nodes(parent):
                    parents[child] = parent
            # Fault block: the with statement whose context is assertRaises.
            fault_blocks = [
                n for n in ast.walk(node) if isinstance(n, ast.With)
                and any(isinstance(m, ast.Call)
                        and isinstance(m.func, ast.Attribute)
                        and m.func.attr == "assertRaises"
                        for item in n.items for m in ast.walk(item.context_expr))]
            if not fault_blocks:
                return False
            fault = min(fault_blocks, key=lambda n: n.lineno)
            snapshot_vars = {
                n.targets[0].id: n.lineno for n in ast.walk(node)
                if isinstance(n, ast.Assign) and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
                and _is_snapshot_call(n.value) and n.lineno < fault.lineno}
            if not snapshot_vars:
                return False

            def _operands(n):
                return n.args if (isinstance(n, ast.Call)
                                  and isinstance(n.func, ast.Attribute)
                                  and n.func.attr == "assertEqual"
                                  and len(n.args) == 2) else None

            compared = False
            for n in ast.walk(node):
                args = _operands(n)
                if args is None or n.lineno <= fault.end_lineno:
                    continue
                first, second = args
                saved = None
                if _is_snapshot_call(first) and isinstance(second, ast.Name):
                    saved = second.id
                elif _is_snapshot_call(second) and isinstance(first, ast.Name):
                    saved = first.id
                if saved is None or saved not in snapshot_vars:
                    continue
                # The saved snapshot must not be reassigned between its
                # pre-fault assignment and this comparison.
                reassigned = any(
                    isinstance(m, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == saved
                            for t in m.targets)
                    and snapshot_vars[saved] < m.lineno < n.lineno
                    for m in ast.walk(node))
                if not reassigned:
                    compared = True
            if not compared:
                return False

            def _tmp_asserted(attr):
                for n in ast.walk(node):
                    args = _operands(n)
                    if args is None or n.lineno <= fault.end_lineno:
                        continue
                    first, second = args
                    if not (isinstance(second, ast.List) and not second.elts
                            and isinstance(first, ast.Call)
                            and isinstance(first.func, ast.Name)
                            and first.func.id == "list" and len(first.args) == 1):
                        continue
                    search = first.args[0]
                    if not (isinstance(search, ast.Call)
                            and isinstance(search.func, ast.Attribute)
                            and search.func.attr == "rglob" and search.args
                            and isinstance(search.args[0], ast.Constant)
                            and search.args[0].value == "*.pbz-tmp"):
                        continue
                    receiver = search.func.value
                    if not (isinstance(receiver, ast.Call)
                            and isinstance(receiver.func, ast.Name)
                            and receiver.func.id == "Path" and receiver.args):
                        continue
                    arg = receiver.args[0]
                    if _is_ws_attr(arg, attr):
                        return True
                    if not isinstance(arg, ast.Name):
                        continue
                    # Loop variable: the assertion must sit inside a loop over
                    # a collection containing self.ws.<attr>, bound to this
                    # name, with no rebinding of the name before the assertion.
                    cursor = n
                    while cursor in parents:
                        cursor = parents[cursor]
                        if not (isinstance(cursor, ast.For)
                                and isinstance(cursor.target, ast.Name)
                                and cursor.target.id == arg.id):
                            continue
                        if not any(_is_ws_attr(m, attr)
                                   for m in ast.walk(cursor.iter)):
                            continue
                        rebound = any(
                            isinstance(m, ast.Assign)
                            and any(isinstance(t, ast.Name) and t.id == arg.id
                                    for t in m.targets)
                            and m.lineno < n.lineno
                            for m in ast.walk(cursor))
                        if not rebound:
                            return True
                return False

            return _tmp_asserted("root") and _tmp_asserted("private")

        def _method(source):
            return ast.parse(source).body[0]

        _good = (
            "def test_x(self):\n"
            "    before_private = _bytes(self.ws.private)\n"
            "    with self.assertRaises(PbzError):\n"
            "        consumers.add(self.ws, self.project)\n"
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n"
            "    for root in (self.ws.root, self.ws.private):\n"
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n")
        self.assertTrue(_qualifies(_method(_good)),
                        "detector rejects the intended snapshot form")
        _post_only = _good.replace(
            "    before_private = _bytes(self.ws.private)\n", "").replace(
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n",
            "    before_private = _bytes(self.ws.private)\n"
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n")
        self.assertFalse(_qualifies(_method(_post_only)),
                         "detector accepts a post-operation snapshot")
        _wrong_root = _good.replace("Path(root)", "Path(self.ws.root)")
        self.assertFalse(_qualifies(_method(_wrong_root)),
                         "detector accepts a search bound to the wrong root")
        _discarded = _good.replace(
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n",
            "        list(Path(root).rglob('*.pbz-tmp'))\n")
        self.assertFalse(_qualifies(_method(_discarded)),
                         "detector accepts a discarded search result")
        _out_of_loop = _good.replace(
            "    for root in (self.ws.root, self.ws.private):\n"
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n",
            "    for root in (self.ws.root, self.ws.private):\n"
            "        pass\n"
            "    self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n")
        self.assertFalse(_qualifies(_method(_out_of_loop)),
                         "detector accepts an out-of-loop search")
        _inside_fault = _good.replace(
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n", "").replace(
            "        consumers.add(self.ws, self.project)\n",
            "        self.assertEqual(_bytes(self.ws.private), before_private)\n"
            "        consumers.add(self.ws, self.project)\n")
        self.assertFalse(_qualifies(_method(_inside_fault)),
                         "detector accepts a comparison inside the fault block")
        _message_only = _good.replace(
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n",
            "    self.assertEqual(_bytes(self.ws.private), _bytes(self.ws.private),"
            " before_private)\n")
        self.assertFalse(_qualifies(_method(_message_only)),
                         "detector accepts a snapshot only in the message")
        _rebound = _good.replace(
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n",
            "        root = self.ws.root\n"
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n")
        self.assertFalse(_qualifies(_method(_rebound)),
                         "detector accepts a rebound loop variable")
        _pre_fault_tmp = (
            "def test_x(self):\n"
            "    for root in (self.ws.root, self.ws.private):\n"
            "        self.assertEqual(list(Path(root).rglob('*.pbz-tmp')), [])\n"
            "    before_private = _bytes(self.ws.private)\n"
            "    with self.assertRaises(PbzError):\n"
            "        consumers.add(self.ws, self.project)\n"
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n")
        self.assertFalse(_qualifies(_method(_pre_fault_tmp)),
                         "detector accepts a pre-fault cleanup search")
        _reassigned = _good.replace(
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n",
            "    before_private = _bytes(self.ws.private)\n"
            "    self.assertEqual(_bytes(self.ws.private), before_private)\n")
        self.assertFalse(_qualifies(_method(_reassigned)),
                         "detector accepts a reassigned snapshot")
        _overwritten_pre_fault = _good.replace(
            "    with self.assertRaises(PbzError):\n",
            "    before_private = {}\n"
            "    with self.assertRaises(PbzError):\n")
        self.assertFalse(_qualifies(_method(_overwritten_pre_fault)),
                         "detector accepts a pre-fault overwritten snapshot")

        with open(os.path.abspath(__file__), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        qualifying = sum(
            1 for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name in (
                "test_cache_write_failure_leaves_registry",
                "test_cache_delete_failure_restores_registry")
            and _qualifies(node))
        self.assertEqual(qualifying, 2,
                         "both cache tests must snapshot ws.private before the "
                         "fault, compare it after, and assert no *.pbz-tmp "
                         "under either root")

    def test_private_snapshot_detects_tmp_residue(self):
        # Oracle-sensitivity control: private temporary residue alone changes the
        # snapshot, and removing it restores equality.
        consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="one")
        clean = _bytes(self.ws.private)
        planted = os.path.join(self.ws.private, "leftover.pbz-tmp")
        with open(planted, "wb") as f:
            f.write(b"residue")
        self.assertNotEqual(_bytes(self.ws.private), clean)
        os.remove(planted)
        self.assertEqual(_bytes(self.ws.private), clean)

    def test_private_snapshot_detects_cache_truncation(self):
        # Oracle-sensitivity control: truncating the existing cache alone changes
        # the snapshot, and restoring its bytes restores equality.
        consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="one")
        clean = _bytes(self.ws.private)
        cache = consumers._cache_path(self.ws, "c1")
        with open(cache, "rb") as f:
            original = f.read()
        with open(cache, "wb") as f:
            f.write(original[:1])
        self.assertNotEqual(_bytes(self.ws.private), clean)
        with open(cache, "wb") as f:
            f.write(original)
        self.assertEqual(_bytes(self.ws.private), clean)

    def test_signature_tracks_parser_configuration(self):
        first, second = (Path(self.tmp.name, name) for name in ("one.json", "two.json"))
        for path in (first, second):
            path.write_bytes(b"{}")
            os.utime(path, (1000000000, 1000000000))
        entry = {"id": "c1", "kind": "scan", "path": str(first), "model_names": ["Alpha", "Beta"]}

        def signature(project="Sample", **changes):
            # Observe the persisted signature so project forwarding is covered too.
            cache = {}
            consumers.evaluate(self.ws, SimpleNamespace(name=project), dict(entry, **changes),
                               names=set(), persist=False, cache_out=cache)
            return json.loads(cache["c1"])["sig"]

        original = signature()
        for changes in ({"kind": "queries"}, {"model_names": ["Alpha"]},
                        {"path": str(second)}, {"project": "Other"}):
            with self.subTest(field=next(iter(changes))):
                self.assertNotEqual(signature(**changes), original)
        self.assertEqual(signature(label="Display"), original)
        self.assertEqual(signature(added="2026-01-01"), original)
        self.assertEqual(signature(model_names=["BETA", "alpha", "Alpha"]), original)
        self.assertEqual(signature(project="sample"), original)
        self.assertEqual(signature(model_names=[]), signature(model_names=["sample"]))

    def test_scan_cache_invalidated_by_model_names(self):
        path = Path(self.tmp.name, "scan.json")
        path.write_text(json.dumps({"workspaces": [{
            "datasets": [{"id": "d1", "name": "Alpha"}],
            "reports": [{"id": "r1", "name": "Overview", "datasetId": "d1"}],
        }]}), encoding="utf-8")
        entry = {"id": "c1", "kind": "scan", "path": str(path), "model_names": ["Beta"]}
        first = consumers.evaluate(self.ws, self.project, entry, names=set())
        self.assertEqual(first["status"], "not_bound")
        self.assertTrue(os.path.isfile(consumers._cache_path(self.ws, "c1")))
        entry["model_names"] = ["Alpha"]
        bound = consumers.evaluate(self.ws, self.project, entry, names=set())
        self.assertEqual(bound["status"], "ok")
        self.assertEqual(bound["coverage"], "consumers")
        self.assertEqual(bound["known"], [{"id": "r1", "name": "overview", "kind": "service_report"}])

    def test_signature_oserror_is_missing(self):
        path = os.path.join(self.tmp.name, "q.dax")
        with open(path, "w", encoding="utf-8") as f:
            f.write("EVALUATE ROW()")
        with patch("os.stat", side_effect=OSError("stat")):
            self.assertEqual(consumers._signature({"kind": "queries", "path": path}), "missing")

    # PKG-T4-01 GREEN T19-5
    def _assert_commit_files(self, before, added=(), removed=()):
        after = _bytes(self.ws.private)
        self.assertEqual(set(after), (set(before) - set(removed)) | set(added))
        for path in before.keys() - set(removed):
            self.assertEqual(after[path], before[path])
        for root in (self.ws.root, self.ws.private):
            self.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [])

    def test_add_commits_registry_and_cache(self):
        consumers.add(self.ws, self.project, objects=["Sales"], label="Existing")
        before = json.loads(self._reg())["consumers"]
        private = _bytes(self.ws.private)
        result = consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="New")
        entries = json.loads(self._reg())["consumers"]
        new = next(e for e in entries if e["id"] == result["id"])
        self.assertEqual([e for e in entries if e != new], before)
        self.assertEqual((new["kind"], new["label"], new["objects"]),
                         ("manual", "New", ["[Total Sales]"]))
        path = Path(consumers._cache_path(self.ws, new["id"]))
        cache = json.loads(path.read_bytes())["result"]
        self.assertEqual(cache["status"], "ok")
        self.assertEqual([(r["k"], r["n"]) for r in cache["refs"]], [("object", "[Total Sales]")])
        self._assert_commit_files(private, added=[os.path.relpath(path, self.ws.private)])

    def test_remove_commits_registry_and_cache(self):
        keep = consumers.add(self.ws, self.project, objects=["Sales"], label="Keep")
        drop = consumers.add(self.ws, self.project, objects=["[Total Sales]"], label="Drop")
        kept = next(e for e in json.loads(self._reg())["consumers"] if e["id"] == keep["id"])
        path = Path(consumers._cache_path(self.ws, drop["id"]))
        self.assertTrue(path.is_file())
        private = _bytes(self.ws.private)
        result = consumers.remove(self.ws, drop["id"])
        self.assertEqual(result["consumer_removed"], drop["id"])
        self.assertEqual(json.loads(self._reg())["consumers"], [kept])
        self.assertFalse(path.exists())
        self._assert_commit_files(private, removed=[os.path.relpath(path, self.ws.private)])

    def test_discover_commits_batch_registry_and_cache(self):
        consumers.add(self.ws, self.project, objects=["Sales"], label="Existing")
        before = json.loads(self._reg())["consumers"]
        private = _bytes(self.ws.private)
        folder = Path(self.tmp.name, "found")
        for name, catalog in (("A", "Parity"), ("B", "Parity"), ("Other", "Unrelated")):
            report = folder / f"{name}.Report"
            report.mkdir(parents=True)
            (report / "definition.pbir").write_text(json.dumps({"datasetReference": {"byConnection": {
                "connectionString": f"Data Source=localhost;Initial Catalog={catalog}"}}}), encoding="utf-8")

        result = consumers.discover(self.ws, self.project, str(folder), add_matches=True)
        entries = json.loads(self._reg())["consumers"]
        added = {e["id"]: e for e in entries if e not in before}
        self.assertCountEqual(result["added"], list(added))
        self.assertEqual([e for e in entries if e["id"] not in added], before)
        self.assertCountEqual([e["path"] for e in added.values()],
                              [str(folder / f"{name}.Report") for name in ("A", "B")])
        paths = []
        for row in result["candidates"]:
            entry = added[row["registered"]]
            self.assertEqual((entry["kind"], entry["path"]), ("pbir", str(folder / row["path"])))
            path = Path(consumers._cache_path(self.ws, entry["id"]))
            cache = json.loads(path.read_bytes())["result"]
            self.assertEqual(cache["status"], "ok")
            self.assertEqual(cache["report_names"], [Path(entry["path"]).stem])
            paths.append(os.path.relpath(path, self.ws.private))
        self.assertEqual(len(set(paths)), 2)
        self._assert_commit_files(private, added=paths)


if __name__ == "__main__":
    unittest.main()
