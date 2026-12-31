"""Review and change workflow on the synthetic parity project: revision-bound evidence and the review
packet (release classes, impact, STALE evidence, human-only acceptance), recipes (transactional
batches with rollback, expectations, limits, parameters, refusals) and the pending Power Query guard.

Run: python tests/test_workflow.py
"""
from __future__ import annotations

import glob
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import cli, common, evidence, mirror, recipes, tmdl, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    with tempfile.TemporaryDirectory(prefix="pbzflow-") as tmp:
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        orig_find = common.find_workspace

        def find(start=None):  # CLI calls in this process use the temp private store
            w = orig_find(start)
            w.private = ws.private
            return w

        with (
            patch.object(validate, "report_author", new=lambda *a, **k: []),
            patch.object(cli, "find_workspace", new=find),
        ):
            _run_scenario(ws, project, root, check)

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


def _run_scenario(ws, project, root, check):
    def pbz(*args):
        rc, out = recipes._call(ws, project, args[0], list(args[1:]))
        return out

    # ---------------------------------------------------------------- evidence and review
    pbz("validate")
    r = evidence.review(ws, project)
    ev = {e["stage"]: e["status"] for e in r["evidence"]}
    check(not r["pending_edits"] and ev["PARSED"] == "CURRENT" and ev["BOUND"] == "NOT_RUN", f"clean review: {ev}")
    pbz("set", "[Total Sales]", "formatString=#,0.0")
    pbz("set", "[Sales Copy]", "description=Copy for testing")
    sales = tmdl.load_model(os.path.join(project.mirror_model, "definition")).tables["Sales"]
    path = os.path.join(project.mirror_model, "definition", *sales.file.split("/"))
    original = open(path, encoding="utf-8").read()
    check("SUM(Sales[Amount])" in original, "fixture measure expression present before the edit")
    text = original.replace("SUM(Sales[Amount])", "SUM(Sales[Amount]) * 1", 1)
    check(text != original and "SUM(Sales[Amount]) * 1" in text, "the edit changed the measure expression")
    open(path, "w", encoding="utf-8", newline="").write(text)
    pbz("add", "page", "Flow Lab")
    r = evidence.review(ws, project)
    classes = r["classes"]
    ev = {e["stage"]: e["status"] for e in r["evidence"]}
    check(r["pending_edits"] and classes.get("METADATA_ONLY") and classes.get("REPORT_ONLY"), f"classes: {classes}")
    check(ev["PARSED"] == "STALE", f"evidence from before the edits must be STALE: {ev}")
    check(os.path.exists(os.path.join(ws.mirror, "REVIEW.md")) and "Changes by release class" in
          open(os.path.join(ws.mirror, "REVIEW.md"), encoding="utf-8").read(), "REVIEW.md")
    logic = [c for c in r["changes"] if c["class"] == "LOGIC"]
    check(logic and any("compiles" in t for t in r["suggested_tests"]), f"logic change and suggested tests: {r['changes']}")
    pbz("validate")
    res = pbz("push")
    check(res.get("result") == "PUSHED", f"push: {res.get('result')}")
    r = evidence.review(ws, project)
    ev = {e["stage"]: e["status"] for e in r["evidence"]}
    check(not r["pending_edits"] and ev["BOUND"] == "CURRENT", f"after push: {ev}")
    try:
        evidence.review(ws, project, accept=True)
        check(False, "an agent accepted a review")
    except PbzError as e:
        check(e.code == "HUMAN_ONLY", f"accept: {e.code}")
    log = open(os.path.join(ws.pbz_dir, evidence.LOG), encoding="utf-8").read()
    check('"stage": "PARSED"' in log and '"stage": "BOUND"' in log, "evidence log")

    # ---------------------------------------------------------------- recipes
    good = {"recipe": "folders", "version": 1, "params": {"table": "Sales"},
            "steps": [{"verb": "set", "args": ["--table", "{table}", "--kind", "measure", "--match", "Unused", "displayFolder=Cleanup"],
                       "expect": {"result": "CHANGED"}},
                      {"verb": "hierarchy", "args": ["add", "Customer", "Geo", "--level", "Segment", "--level", "Name"]},
                      {"verb": "hierarchy", "args": ["add", "Customer", "Geo", "--level", "Segment"],
                       "on_error": {"NAME_TAKEN": "skip"}}],
            "limits": {"max_files": 10}}
    out = recipes.run(ws, project, json.dumps(good))
    check(out["result"] == "APPLIED" and out["steps"][2].get("skipped"), f"recipe applied: {out}")
    check("Geo" in tmdl.load_model(os.path.join(project.mirror_model, "definition")).tables["Customer"].hierarchies,
          "recipe effect")
    snap = recipes._snapshot(ws, project)

    def direct_mirror_bytes():
        # T48-4: independent byte walk of the mirror model and report
        # trees, read directly, not via recipes._snapshot.
        walked = {}
        for base in (project.mirror_model, project.mirror_report):
            for cur, dirs, files in os.walk(base):
                for name in files:
                    path = os.path.join(cur, name)
                    with open(path, "rb") as handle:
                        walked[os.path.relpath(path, ws.mirror)] = handle.read()
        return walked

    direct_before = direct_mirror_bytes()
    bad = {"recipe": "breaks", "steps": [{"verb": "set", "args": ["[Total Sales]", "displayFolder=Temp"]},
                                         {"verb": "rename", "args": ["measure", "Nope", "Nope2"]}]}
    out = recipes.run(ws, project, json.dumps(bad))
    check(out["result"] == "ROLLED_BACK" and recipes._snapshot(ws, project) == snap, f"rollback on a failed step: {out}")
    check(direct_mirror_bytes() == direct_before, "direct bytes after rollback on a failed step")
    exp = {"recipe": "expects", "steps": [{"verb": "set", "args": ["[Total Sales]", "displayFolder=Temp2"],
                                           "expect": {"result": "NOTHING_TO_CHANGE"}}]}
    out = recipes.run(ws, project, json.dumps(exp))
    check(out["result"] == "ROLLED_BACK" and recipes._snapshot(ws, project) == snap, f"rollback on expectation: {out}")
    check(direct_mirror_bytes() == direct_before, "direct bytes after rollback on expectation")
    lim = {"recipe": "limits", "steps": [{"verb": "add", "args": ["page", "One"]}, {"verb": "add", "args": ["page", "Two"]}],
           "limits": {"max_files": 2}}
    out = recipes.run(ws, project, json.dumps(lim))
    check(out["result"] == "ROLLED_BACK" and recipes._snapshot(ws, project) == snap, f"rollback on limit: {out}")
    check(direct_mirror_bytes() == direct_before, "direct bytes after rollback on limit")
    out = recipes.run(ws, project, json.dumps({"recipe": "dry", "steps": [{"verb": "add", "args": ["page", "Dry"]}]}), dry_run=True)
    check(out["result"] == "DRY_RUN" and recipes._snapshot(ws, project) == snap, f"dry run: {out}")
    check(direct_mirror_bytes() == direct_before, "direct bytes after dry run")
    for spec, why in (({"steps": [{"verb": "push", "args": []}]}, "push"),
                      ({"steps": [{"verb": "set", "args": ["--workspace", "x"]}]}, "workspace arg"),
                      ({"steps": [{"verb": "set", "args": ["{nope}", "isHidden=true"]}]}, "missing parameter"),
                      ({"steps": []}, "empty")):
        try:
            recipes.run(ws, project, json.dumps(spec))
            check(False, f"recipe with {why} accepted")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"{why}: {e.code}")
    check(recipes._snapshot(ws, project) == snap, "refused recipes changed the mirror")
    check(direct_mirror_bytes() == direct_before, "direct bytes after refused recipes")

    # ---------------------------------------------------------------- pending Power Query edits
    pbz("set", "[Total Sales]", "displayFolder=Guarded")
    pq = os.path.join(project.model_dir, ".pbi")
    os.makedirs(pq, exist_ok=True)
    open(os.path.join(pq, "unappliedChanges.json"), "w").write("{}")

    def target_snapshot():
        # T48-5: byte snapshot of the whole target project (model + report),
        # analogous to recipes._snapshot on the mirror side.
        snap = {}
        for base in (project.model_dir, project.report_dir):
            for cur, _dirs, files in os.walk(base):
                for f in files:
                    p = os.path.join(cur, f)
                    with open(p, "rb") as fh:
                        snap[os.path.relpath(p, root)] = fh.read()
        return snap

    target_before = target_snapshot()
    mirror_before = recipes._snapshot(ws, project)
    check(not any(b"Guarded" in data for data in target_before.values()),
          "Guarded edit absent from target before the refused push")
    check(any(b"Guarded" in data for data in mirror_before.values()),
          "Guarded edit present in mirror before the refused push")
    res = mirror.push(ws, project)
    check(res["result"] == "PENDING_PQ_CHANGES", f"push with unapplied Power Query edits: {res.get('result')}")
    check(target_snapshot() == target_before, "refused push left the target byte-identical")
    check(recipes._snapshot(ws, project) == mirror_before, "refused push left the mirror byte-identical")
    check(not any(b"Guarded" in data for data in target_snapshot().values()),
          "Guarded edit still absent from target after the refused push")
    check(any(b"Guarded" in data for data in recipes._snapshot(ws, project).values()),
          "Guarded edit still pending in mirror after the refused push")
    os.remove(os.path.join(pq, "unappliedChanges.json"))
    check(mirror.push(ws, project)["result"] == "PUSHED", "push after the user resolved them")
    check(any(b"Guarded" in data for data in target_snapshot().values()),
          "Guarded edit present in target after marker removal and PUSHED")


class DirectPreservationProbeTests(__import__("unittest").TestCase):
    """T48-4 probe: preservation checked by direct byte walk, not only
    recipes._snapshot equality."""

    def test_direct_byte_walk_at_all_sites(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src.split("class DirectPreservationProbeTests")[0]
        self.assertIn("def direct_mirror_bytes", body)
        self.assertEqual(body.count("check(direct_mirror_bytes() == direct_before"), 5,
                         "five direct comparison sites")


class WorkflowCleanupProbeTests(unittest.TestCase):
    def test_main_restores_patches_and_removes_temp_dir_on_error(self):
        original_report_author = validate.report_author
        original_find_workspace = cli.find_workspace
        self.addCleanup(setattr, validate, "report_author", original_report_author)
        self.addCleanup(setattr, cli, "find_workspace", original_find_workspace)

        def sentinel_report_author(*args, **kwargs):
            return original_report_author(*args, **kwargs)

        def sentinel_find_workspace(*args, **kwargs):
            return original_find_workspace(*args, **kwargs)

        validate.report_author = sentinel_report_author
        cli.find_workspace = sentinel_find_workspace

        def flow_dirs():
            return {path for path in glob.glob(os.path.join(tempfile.gettempdir(), "pbzflow-*"))
                    if os.path.isdir(path)}

        before = flow_dirs()
        during = {}

        def fail_review(*args, **kwargs):
            during["report_author"] = validate.report_author
            during["find_workspace"] = cli.find_workspace
            raise RuntimeError("injected review failure")

        try:
            with (
                patch.object(mirror, "pull", return_value={}),
                patch.object(recipes, "_call", return_value=(0, {})),
                patch.object(evidence, "review", side_effect=fail_review),
                self.assertRaisesRegex(RuntimeError, "^injected review failure$"),
            ):
                main()
        finally:
            leaked = flow_dirs() - before
            for path in leaked:
                shutil.rmtree(path)

        with self.subTest("report_author patched during review"):
            self.assertIsNot(during["report_author"], sentinel_report_author)
        with self.subTest("find_workspace patched during review"):
            self.assertIsNot(during["find_workspace"], sentinel_find_workspace)
        with self.subTest("report_author restored after error"):
            self.assertIs(validate.report_author, sentinel_report_author)
        with self.subTest("find_workspace restored after error"):
            self.assertIs(cli.find_workspace, sentinel_find_workspace)
        with self.subTest("temp directory removed after error"):
            self.assertEqual(leaked, set())


if __name__ == "__main__":
    probes = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromTestCase(case)
        for case in (DirectPreservationProbeTests, WorkflowCleanupProbeTests)
    )
    probe = unittest.TextTestRunner(verbosity=1).run(probes)
    raise SystemExit(main() if probe.wasSuccessful() else 1)
