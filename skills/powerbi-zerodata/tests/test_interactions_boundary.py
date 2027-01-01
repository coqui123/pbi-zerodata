"""Round 18 Item 2 boundary: aliased mirror pages refuse. Run: python tests/test_interactions_boundary.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, interactiontest, mirror  # noqa: E402
from pbz.common import PbzError  # noqa: E402


class InteractionsBoundary(unittest.TestCase):
    def test_sync_group_fields_are_cached_on_success(self):
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch

        def query(name):
            return {"Column": {"Expression": {"SourceRef": {"Entity": "T"}}, "Property": name}}

        def visual(group, fields):
            return {"visual": {"visualType": "slicer", "syncGroup": {"groupName": group}, "query": fields}}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "Synthetic.Report"
            page = report / "definition" / "pages" / "p"
            page.mkdir(parents=True)
            (page / "page.json").write_text("{}", encoding="utf-8")

            def run(visuals, ids):
                for vid, doc in visuals.items():
                    folder = page / "visuals" / vid
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "visual.json").write_text(json.dumps(doc), encoding="utf-8")
                cases = [{"id": f"c{i}", "action": "slicer", "page": "p", "visual": vid}
                         for i, vid in enumerate(ids)]
                with patch.object(interactiontest, "anchor_mirror", return_value=tmp):
                    result = interactiontest.run(SimpleNamespace(root=tmp),
                                                 SimpleNamespace(mirror_report=str(report)), {"cases": cases})
                return [item["status"] for item in result["results"]]

            visuals = {f"v{i}": visual("group", query("Key")) for i in range(200)}
            with patch.object(interactiontest, "_fields", wraps=interactiontest._fields) as fields:
                self.assertEqual(run(visuals, ["v0"] * 10), ["MATCH"] * 10)

            malformed = {"Column": {"Expression": None}}
            self.assertEqual(run({
                "a": visual("mixed", query("A")), "b": visual("mixed", query("B")),
                "c": visual("mixed", {}), "d": visual("bad", query("A")),
                "e": visual("bad", malformed), "f": visual(["list"], query("A")),
                "g": visual({"dict": True}, query("A")), "h": visual("unused", malformed),
            }, ["a", "d", "d", "f", "g", "v0"]), [
                "DEFAULT_UNRESOLVED", "REFUSED", "REFUSED", "MATCH", "MATCH", "MATCH"])
            self.assertEqual(fields.call_count, 210)

    def test_hardlinked_page_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        project = ws.project()
        mirror.pull(ws, project)
        pages = os.path.join(project.mirror_report, "definition", "pages", "p1")
        os.makedirs(os.path.join(pages, "visuals", "v1"), exist_ok=True)
        real = os.path.join(tmp.name, "outside.json")
        with open(real, "w", encoding="utf-8") as handle:
            handle.write('{"displayName":"PBZ_CANARY_PAGE"}')
        page = os.path.join(pages, "page.json")
        if os.path.lexists(page):
            os.remove(page)
        try:
            os.link(real, page)
        except OSError:
            self.skipTest("hardlinks unavailable")
        with self.assertRaises(PbzError) as caught:
            interactiontest.run(ws, project, {
                "version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]})
        self.assertIn(caught.exception.code, ("UNSAFE_PATH", "REFUSED"))
        self.assertNotIn("PBZ_CANARY_PAGE", str(caught.exception))

    def test_parent_page_id_rejected(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        project = ws.project()
        mirror.pull(ws, project)
        with self.assertRaises(PbzError):
            interactiontest.run(ws, project, {
                "version": 1, "cases": [{"id": "bad", "action": "hover", "page": "../A", "visual": "D"}]})

    def test_hardlinked_spec_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        project = ws.project()
        mirror.pull(ws, project)
        real = os.path.join(tmp.name, "spec.json")
        with open(real, "w", encoding="utf-8") as handle:
            handle.write('{"version":1,"title":"PBZ_CANARY_SPEC","cases":[]}')
        link = os.path.join(tmp.name, "alias.json")
        try:
            os.link(real, link)
        except OSError:
            self.skipTest("hardlinks unavailable")
        with self.assertRaises(PbzError) as caught:
            interactiontest.run(ws, project, link)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("PBZ_CANARY_SPEC", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
