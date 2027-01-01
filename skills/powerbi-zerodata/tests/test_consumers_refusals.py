"""A present consumer registry that cannot be trusted refuses before any write.

A missing registry stays "none" and does not block removal. Run: python tests/test_consumers_refusals.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, consumers, unused  # noqa: E402
from pbz.common import PbzError  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness_support import file_map as _bytes, write_fixture_file as _write  # noqa: E402

SALES = "table Sales\n\n\tmeasure Keep = 1\n\n"
ORPHAN = "table Orphan\n\n\tmeasure Gone = 1\n\n"
MODEL = "model Model\n\tculture: en-US\n\nref table Sales\nref table Orphan\n"
DATABASE = "database\n\tcompatibilityLevel: 1400\n"
VISUAL = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
    {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Keep"}}}
]}}}}}






class ConsumerRefusalTests(unittest.TestCase):
    @contextmanager
    def _project(self):
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            ws.private = os.path.join(root, "private")
            os.makedirs(ws.private)
            _write(os.path.join(root, "Mini.pbip"), "{}")
            project = common.Project(ws, "Mini")
            mdef = os.path.join(project.mirror_model, "definition")
            _write(os.path.join(mdef, "tables", "Sales.tmdl"), SALES)
            _write(os.path.join(mdef, "tables", "Orphan.tmdl"), ORPHAN)
            _write(os.path.join(mdef, "model.tmdl"), MODEL)
            _write(os.path.join(mdef, "database.tmdl"), DATABASE)
            page = os.path.join(project.mirror_report, "definition", "pages", "p1")
            _write(os.path.join(project.mirror_report, "definition.pbir"),
                   json.dumps({"version": "4.0", "datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}))
            _write(os.path.join(page, "page.json"), json.dumps({"name": "p1", "displayName": "Synthetic"}))
            _write(os.path.join(page, "visuals", "v1", "visual.json"), json.dumps(VISUAL))
            yield ws, project

    def _reg(self, ws) -> str:
        return os.path.join(ws.root, ".pbz", "consumers.json")

    def test_malformed_cache_is_reparsed_and_replaced(self):
        with self._project() as (ws, project):
            entry = {"kind": "manual", "id": "sample", "objects": ["[Keep]"]}
            path = consumers._cache_path(ws, entry["id"])
            consumers.evaluate(ws, project, entry)
            with open(path, encoding="utf-8") as handle:
                sig = json.load(handle)["sig"]
            results = [None, {"refs": {}}, {"refs": [1]}, {"gaps": []}, {"binding": []},
                       {"status": 1}, {"coverage": 1}, {"known": {}}, {"known": [1]}, {"report_names": {}}]
            results.extend({"refs": [{key: 1}]} for key in "ktnlv")
            envelopes = [[], {"sig": sig}]
            for result in results:
                if isinstance(result, dict):
                    result = {"refs": [], "status": "ok", **result}
                envelopes.append({"sig": sig, "result": result})
            for envelope in envelopes:
                with self.subTest(envelope=envelope):
                    _write(path, json.dumps(envelope))
                    parser = Mock(return_value={"refs": [], "status": "ok"})
                    with patch.dict(consumers.PARSERS, manual=parser):
                        fresh = consumers.evaluate(ws, project, entry)
                    parser.assert_called_once_with(entry, project)
                    self.assertEqual(fresh["status"], "ok")
                    self.assertEqual(fresh["refs"], [])
                    with open(path, encoding="utf-8") as handle:
                        self.assertEqual(json.load(handle), {"sig": sig, "result": fresh})

    def test_cache_decoder_depth_is_reparsed_and_replaced(self):
        with self._project() as (ws, project):
            entry = {"kind": "manual", "id": "sample", "objects": ["[Keep]"]}
            path = consumers._cache_path(ws, entry["id"])
            consumers.evaluate(ws, project, entry)
            with open(path, encoding="utf-8") as handle:
                sig = json.load(handle)["sig"]
            depth = 20000
            _write(path, "[" * depth + "]" * depth)
            parser = Mock(return_value={"refs": [], "status": "ok"})
            with patch.dict(consumers.PARSERS, manual=parser):
                fresh = consumers.evaluate(ws, project, entry)
            parser.assert_called_once_with(entry, project)
            self.assertEqual(fresh["status"], "ok")
            self.assertEqual(fresh["refs"], [])
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), {"sig": sig, "result": fresh})

    def test_missing_registry_stays_none_and_allows_remove(self):
        with self._project() as (ws, project):
            rep = unused.report(ws, project)
            self.assertIn("none", rep["scope"]["external_coverage"])
            self.assertEqual(rep["analysis"], "complete")
            out = unused.remove(ws, project, only=["measure"])
            self.assertEqual(out["result"], "REMOVED")

    def test_malformed_json_structure_and_entry_refuse(self):
        cases = {
            "{": "malformed",
            b"\xff\xfe": "malformed",
            json.dumps([]): "structure",
            json.dumps({"version": 1}): "structure",
            json.dumps({"version": 1, "consumers": [{"id": "c1", "kind": "pbir"}]}): "entry",
            json.dumps({"version": 1, "consumers": ["c1"]}): "entry",
            json.dumps({"version": 1, "consumers": [{"id": "", "kind": "manual", "objects": []}]}): "entry",
            json.dumps({"version": 1, "consumers": [{"id": "c1", "kind": "nope", "path": "x"}]}): "entry",
        }
        for body, word in cases.items():
            with self.subTest(word=word):
                with self._project() as (ws, project):
                    _write(self._reg(ws), body)
                    before = _bytes(ws.root)
                    with self.assertRaises(PbzError) as caught:
                        consumers.add(ws, project, objects=["[Gone]"], label="elsewhere")
                    self.assertEqual(caught.exception.code, "REFUSED")
                    self.assertIn(word, caught.exception.detail)
                    self.assertNotIn(ws.root, caught.exception.detail)
                    self.assertEqual(_bytes(ws.root), before)

    def test_unreadable_registry_refuses_without_write(self):
        with self._project() as (ws, project):
            _write(self._reg(ws), json.dumps({"version": 1, "consumers": []}))
            before = _bytes(ws.root)
            real = open

            def boom(path, *args, **kwargs):
                if str(path).replace("\\", "/").endswith(".pbz/consumers.json"):
                    raise PermissionError("denied-secret")
                return real(path, *args, **kwargs)

            with patch("builtins.open", boom):
                with self.assertRaises(PbzError) as caught:
                    consumers.load_registry(ws)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertIn("unreadable", caught.exception.detail)
            self.assertNotIn("denied-secret", caught.exception.detail)
            self.assertNotIn("PermissionError", caught.exception.detail)
            self.assertEqual(_bytes(ws.root), before)

    def test_add_does_not_overwrite_a_bad_registry(self):
        with self._project() as (ws, project):
            path = self._reg(ws)
            _write(path, "{not json")
            with open(path, "rb") as f:
                before = f.read()
            with self.assertRaises(PbzError) as caught:
                consumers.add(ws, project, objects=["[Gone]"], label="elsewhere")
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(caught.exception.detail, "consumer registry is malformed")
            self.assertNotIn(ws.root, caught.exception.detail)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_unused_remove_refuses_when_registry_is_bad(self):
        with self._project() as (ws, project):
            _write(self._reg(ws), "{")
            before = _bytes(ws.root)
            with self.assertRaises(PbzError) as caught:
                unused.remove(ws, project, only=["measure"])
            self.assertEqual(caught.exception.code, "INCOMPLETE")
            self.assertEqual(caught.exception.detail,
                             "a report file or a registered consumer could not be read or fully "
                             "covered (see `pbz consumers list`); nothing removed")
            self.assertNotIn(ws.root, caught.exception.detail)
            self.assertEqual(_bytes(ws.root), before)
            rep = unused.report(ws, project)
            self.assertEqual(rep["analysis"], "incomplete")
            self.assertTrue(any(w.get("code") == "CONSUMER_REGISTRY" for w in rep.get("warnings", [])))

    def test_discover_hint_uses_register(self):
        with self._project() as (ws, project):
            folder = os.path.join(ws.root, "share")
            _write(os.path.join(folder, "bound.rdl"), "<Report><ConnectString>Initial Catalog=Mini</ConnectString></Report>")
            out = consumers.discover(ws, project, folder)
            self.assertIn("--register", out.get("next", ""))
            self.assertNotIn("--add", out.get("next", ""))


class T310T3916WitnessTests(unittest.TestCase):
    def test_malformed_json_uses_project_context_manager(self):
        import ast
        import inspect
        import textwrap

        refusal_class = ast.parse(inspect.getsource(ConsumerRefusalTests)).body[0]
        project = next(
            node for node in refusal_class.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == "_project"
        )
        decorated = any(
            isinstance(decorator, ast.Name) and decorator.id == "contextmanager"
            for decorator in project.decorator_list
        )
        explicit = any(
            isinstance(node, ast.ClassDef)
            and any(isinstance(member, ast.FunctionDef) and member.name == "__enter__" for member in node.body)
            for node in ast.walk(project)
        )
        self.assertTrue(decorated or explicit, "_project must provide a context manager")
        source = inspect.getsource(ConsumerRefusalTests.test_malformed_json_structure_and_entry_refuse)
        self.assertIn("with self._project()", source)


if __name__ == "__main__":
    unittest.main()
