"""Round 18 Item 2: static interaction contracts. Run: python tests/test_interactions_static.py
"""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, evidence, interactiontest, mirror  # noqa: E402

CANARY = "PBZ_CANARY_TITLE"


def _props(value):
    return {"type": {"expr": {"Literal": {"Value": value}}}}


class LiteralGrammarTests(unittest.TestCase):
    def test_unterminated_or_lone_quote_literal_is_refused(self):
        for bad in ("'Backx", "'Back", "'", "'a'b'", "'truex"):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    interactiontest._literal(_props(bad), "type")

    def test_valid_literals_unchanged(self):
        self.assertEqual(interactiontest._literal(_props("'Back'"), "type"), "Back")
        self.assertEqual(interactiontest._literal(_props("''"), "type"), "")
        self.assertEqual(interactiontest._literal(_props("'a''b'"), "type"), "a'b")
        self.assertEqual(interactiontest._literal(_props("true"), "type"), "true")


class InteractionsStatic(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        pages = os.path.join(self.project.mirror_report, "definition", "pages", "p1")
        os.makedirs(os.path.join(pages, "visuals", "v1"), exist_ok=True)
        with open(os.path.join(pages, "page.json"), "w", encoding="utf-8") as handle:
            json.dump({"name": CANARY, "displayName": CANARY}, handle)
        with open(os.path.join(pages, "visuals", "v1", "visual.json"), "w", encoding="utf-8") as handle:
            json.dump({"visual": {"visualType": "actionButton", "visualContainerObjects": {
                "visualLink": [{"properties": {"type": {"expr": {"Literal": {"Value": "'Back'"}}}}}]
            }}}, handle)


    def test_back_is_match_without_canary(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]})
        blob = json.dumps(out)
        self.assertEqual(out["results"][0]["status"], "MATCH")
        self.assertEqual(out["stage"], "STATIC_CONTRACT")
        self.assertNotIn(CANARY, blob)
        self.assertFalse(out["native_executed"])

    def test_unterminated_back_literal_is_refused(self):
        self._visual({"visual": {"visualType": "actionButton", "visualContainerObjects": {
            "visualLink": [{"properties": _props("'Backx")}]
        }}})
        spec = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "REFUSED")

    def test_missing_visual(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "m", "action": "hover", "page": "p1", "visual": "nope"}]})
        self.assertEqual(out["results"][0]["status"], "MISSING_ID")

    def test_native_unsupported(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "n", "action": "back", "page": "p1", "visual": "v1"}]}, "native")
        self.assertEqual(out["status"], "UNSUPPORTED")
        self.assertFalse(out["executed"])
        self.assertTrue(all(r["status"] == "UNSUPPORTED" for r in out["results"]))

    def test_navigate_without_target_is_bad_request(self):
        spec = {"version": 1, "cases": [{"id": "n", "action": "navigate", "page": "p1", "visual": "v1"}]}
        with self.assertRaises(common.PbzError) as ctx:
            interactiontest.run(self.ws, self.project, spec)
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(ctx.exception.detail, "target is required for navigate and drillthrough cases")

    def test_drillthrough_without_target_is_bad_request(self):
        spec = {"version": 1, "cases": [{"id": "n", "action": "drillthrough", "page": "p1", "visual": "v1"}]}
        with self.assertRaises(common.PbzError) as ctx:
            interactiontest.run(self.ws, self.project, spec)
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(ctx.exception.detail, "target is required for navigate and drillthrough cases")

    def test_navigate_without_target_native_is_bad_request(self):
        spec = {"version": 1, "cases": [{"id": "n", "action": "navigate", "page": "p1", "visual": "v1"}]}
        with self.assertRaises(common.PbzError) as ctx:
            interactiontest.run(self.ws, self.project, spec, "native")
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(ctx.exception.detail, "target is required for navigate and drillthrough cases")

    def test_drillthrough_without_target_native_is_bad_request(self):
        spec = {"version": 1, "cases": [{"id": "n", "action": "drillthrough", "page": "p1", "visual": "v1"}]}
        with self.assertRaises(common.PbzError) as ctx:
            interactiontest.run(self.ws, self.project, spec, "native")
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(ctx.exception.detail, "target is required for navigate and drillthrough cases")

    def test_missing_target_in_mixed_spec_is_bad_request(self):
        spec = {"version": 1, "cases": [
            {"id": "b", "action": "back", "page": "p1", "visual": "v1"},
            {"id": "n", "action": "navigate", "page": "p1", "visual": "v1"},
        ]}
        with self.assertRaises(common.PbzError) as ctx:
            interactiontest.run(self.ws, self.project, spec)
        self.assertEqual(ctx.exception.code, "BAD_REQUEST")
        self.assertEqual(ctx.exception.detail, "target is required for navigate and drillthrough cases")

    def test_navigate_with_target_still_evaluates(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "n", "action": "navigate", "page": "p1", "visual": "v1", "target": "p1"}]})
        self.assertIsInstance(out, dict)
        self.assertIn(out["results"][0]["status"], interactiontest.RESULTS)

    def test_drillthrough_with_target_still_evaluates(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "d", "action": "drillthrough", "page": "p1", "visual": "v1", "target": "p1"}]})
        self.assertIn(out["results"][0]["status"], interactiontest.RESULTS)

    def test_back_and_hover_without_target_still_evaluate(self):
        out = interactiontest.run(self.ws, self.project, {"version": 1, "cases": [
            {"id": "b", "action": "back", "page": "p1", "visual": "v1"},
            {"id": "h", "action": "hover", "page": "p1", "visual": "v1"},
        ]})
        self.assertEqual(out["results"][0]["status"], "MATCH")
        self.assertIn(out["results"][1]["status"], interactiontest.RESULTS)

    def test_slicer_without_target_still_evaluates(self):
        self._visual({"visual": {"visualType": "slicer"}})
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "s", "action": "slicer", "page": "p1", "visual": "v1"}]})
        self.assertEqual(out["results"][0]["status"], "MATCH")

    def test_static_evidence_is_not_human_accepted(self):
        out = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]})
        stage, summary = evidence.summarize("interactions", None, out)
        self.assertEqual(stage, "STATIC_CONTRACT")
        self.assertNotEqual(stage, "HUMAN_ACCEPTED")
        self.assertEqual(summary["outcome"], "INCOMPLETE")
        self.assertFalse(summary["executed"])
        self.assertNotIn(CANARY, json.dumps(summary))
        entry = {"stage": stage, "scope": "interactions", "mirror_rev": "m0123456789ab", "summary": summary}
        self.assertTrue(evidence.static_proof_ok([entry], mirror_rev="m0123456789ab", spec_digest=summary["spec_digest"]))
        self.assertFalse(evidence.static_proof_ok([entry], mirror_rev="m000000000000", spec_digest=summary["spec_digest"]))
        self.assertFalse(evidence.static_proof_ok([entry], mirror_rev="m0123456789ab", spec_digest="s000000000000"))
        self.assertIsNone(evidence.summarize("interactions", None, {"stage": "STATIC_CONTRACT", "results": [], "spec_digest": "nope"}))
        view = evidence.consume_static([entry], mirror_rev="m0123456789ab", spec_digest=summary["spec_digest"])
        self.assertTrue(view["static_contract"])
        self.assertFalse(view["runtime_satisfied"])
        self.assertFalse(view["human_accepted"])
        bad = dict(entry)
        bad["summary"] = dict(summary, counts={"MISMATCH": 1})
        self.assertFalse(evidence.static_proof_ok([bad], mirror_rev="m0123456789ab", spec_digest=summary["spec_digest"]))
        self.assertFalse(evidence.consume_static([{"stage": "HUMAN_ACCEPTED", "scope": "review", "mirror_rev": "m0123456789ab", "summary": summary}],
                                                  mirror_rev="m0123456789ab", spec_digest=summary["spec_digest"])["static_contract"])

    def _visual(self, visual):
        path = os.path.join(self.project.mirror_report, "definition", "pages", "p1", "visuals", "v1", "visual.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(visual, handle)

    def test_closed_tokens_from_classification(self):
        spec = {"version": 1, "cases": [{"id": "c", "action": "hover", "page": "p1", "visual": "v1"}]}
        self._visual({"visual": {"visualType": "legacy.card"}})
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "LEGACY")
        self._visual({"visual": {"visualType": "runtime:chart", "nativeOnly": True}})
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "RUNTIME_ONLY")
        self._visual({"visual": {"visualType": "unknown"}})
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "UNKNOWN_TYPE")
        self._visual({"visual": {"visualType": "unrecognizedCustomType", "visualContainerObjects": {
            "visualLink": [{"properties": {"type": {"expr": {"Literal": {"Value": "'Back'"}}}}}]
        }}})
        back = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        self.assertEqual(interactiontest.run(self.ws, self.project, back)["results"][0]["status"], "UNKNOWN_TYPE")
        self._visual({"visual": {"visualType": "actionButton"}})
        drill = {"version": 1, "cases": [{"id": "d", "action": "drillthrough", "page": "p1", "visual": "v1", "target": "p1"}]}
        self.assertEqual(interactiontest.run(self.ws, self.project, drill)["results"][0]["status"], "DEFAULT_UNRESOLVED")
        self._visual({"visual": {"visualType": "card", "visualContainerObjects": {
            "visualLink": [{"properties": {"enabledTooltip": {"expr": {"Literal": {"Value": "'false'"}}}}}]
        }}})
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "MISMATCH")
        self._visual({"visual": {"visualType": "card", "visualContainerObjects": {
            "visualHeader": [{"properties": {"showTooltipButton": {"expr": {"Literal": {"Value": "'true'"}}}}}],
            "visualHeaderTooltip": [{"properties": {"text": {"expr": {"Literal": {"Value": "'hint'"}}}}}],
        }}})
        self.assertEqual(interactiontest.run(self.ws, self.project, spec)["results"][0]["status"], "MATCH")
        native = interactiontest.run(self.ws, self.project, spec, "native")
        self.assertIsNone(evidence.summarize("interactions", None, native))
        with open(interactiontest.__file__, encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("socket", "urllib", "engine_call", "http.client"):
            self.assertNotIn(banned, source)

    def test_review_binds_current_spec_digest(self):
        spec = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        out = interactiontest.run(self.ws, self.project, spec)
        evidence.record(self.ws, self.project, "interactions", None, out)
        other = interactiontest.run(self.ws, self.project, {
            "version": 1, "cases": [{"id": "c", "action": "back", "page": "p1", "visual": "v1"}]})
        self.assertNotEqual(out["spec_digest"], other["spec_digest"])
        review = evidence.review(self.ws, self.project)
        self.assertFalse(review["coverage"]["static_contract"])
        self.assertFalse(review["coverage"]["runtime_from_static"])
        self.assertFalse(review["coverage"]["human_from_static"])
        bound = evidence.review(self.ws, self.project, current_spec_digest=out["spec_digest"])
        self.assertTrue(bound["coverage"]["static_contract"])
        self.assertFalse(bound["coverage"]["runtime_from_static"])
        stale = evidence.review(self.ws, self.project, current_spec_digest=other["spec_digest"])
        self.assertFalse(stale["coverage"]["static_contract"])
        self.assertFalse(evidence.static_proof_ok(
            [{"stage": "STATIC_CONTRACT", "scope": "interactions", "mirror_rev": "not-a-rev", "summary": {}}],
            mirror_rev="not-a-rev", spec_digest=out["spec_digest"]))

    def test_cli_and_evidence_omit_canary(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from pbz import cli
        spec = os.path.join(self.tmp.name, "spec.json")
        with open(spec, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}, handle)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["--workspace", self.ws.root, "interactions", "check", spec])
        self.assertEqual(rc, 0)
        self.assertNotIn(CANARY, out.getvalue())
        self.assertNotIn(CANARY, err.getvalue())
        log = os.path.join(self.ws.root, ".pbz", "evidence.jsonl")
        self.assertTrue(os.path.isfile(log))
        with open(log, encoding="utf-8") as handle:
            self.assertNotIn(CANARY, handle.read())
        guard = os.path.join(self.ws.root, ".pbz", "logs", "guard.log")
        if os.path.isfile(guard):
            with open(guard, encoding="utf-8") as handle:
                self.assertNotIn(CANARY, handle.read())
        page = os.path.join(self.project.mirror_report, "definition", "pages", "p1", "page.json")
        with open(page, "w", encoding="utf-8") as handle:
            handle.write("{")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["--workspace", self.ws.root, "interactions", "check", spec])
        self.assertNotEqual(rc, 0)
        self.assertNotIn(CANARY, out.getvalue())
        self.assertNotIn(CANARY, err.getvalue())
        with open(log, encoding="utf-8") as handle:
            self.assertNotIn(CANARY, handle.read())

    def test_malformed_nested_metadata_is_refused(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from pbz import cli
        visual = os.path.join(self.project.mirror_report, "definition", "pages", "p1", "visuals", "v1", "visual.json")
        spec = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        with open(visual, "w", encoding="utf-8") as handle:
            json.dump({"visual": {"visualType": "actionButton", "visualContainerObjects": {
                "visualLink": [{"properties": {"type": {"expr": {"Literal": {"Value": 123}}}}}]
            }}}, handle)
        out = interactiontest.run(self.ws, self.project, spec)
        self.assertEqual(out["results"][0]["status"], "REFUSED")
        blob = json.dumps(out)
        self.assertNotIn(CANARY, blob)
        self.assertNotIn("AttributeError", blob)
        self.assertNotIn("Traceback", blob)
        stage, summary = evidence.summarize("interactions", None, out)
        entry = {"stage": stage, "scope": "interactions", "mirror_rev": "m0123456789ab", "summary": summary}
        self.assertFalse(evidence.static_proof_ok(
            [entry], mirror_rev="m0123456789ab", spec_digest=summary["spec_digest"]))
        with open(visual, "w", encoding="utf-8") as handle:
            json.dump({"visual": None}, handle)
        out = interactiontest.run(self.ws, self.project, spec)
        self.assertEqual(out["results"][0]["status"], "REFUSED")
        self.assertNotIn(CANARY, json.dumps(out))
        path = os.path.join(self.tmp.name, "spec.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(spec, handle)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            cli.main(["--workspace", self.ws.root, "interactions", "check", path])
        shown = stdout.getvalue() + stderr.getvalue()
        self.assertIn("REFUSED", shown)
        self.assertNotIn(CANARY, shown)
        self.assertNotIn("Traceback", shown)
        self.assertNotIn("AttributeError", shown)

    def test_behavioral_boundary_probe_present(self):
        # T52-1 probe: behavioral boundary tests supplement source bans.
        import inspect
        source = inspect.getsource(InteractionsStatic)
        own = inspect.getsource(InteractionsStatic.test_behavioral_boundary_probe_present)
        source = source.replace(own, "", 1)
        self.assertIn("test_interactions_never_touch_network_or_engine", source)
        self.assertIn("test_static_evidence_does_not_satisfy_requirements", source)

    def test_interactions_never_touch_network_or_engine(self):
        # T52-1: fail-fast doubles on every network/engine entry point an
        # indirection would need; representative paths still evaluate.
        import http.client
        import socket
        import urllib.request
        from unittest import mock
        from pbz import checks, common
        calls = []

        def forbidden(name):
            def double(*args, **kwargs):
                calls.append(name)
                raise AssertionError(f"prohibited entry point called: {name}")
            return double

        self._visual({"visual": {"visualType": "card", "visualContainerObjects": {
            "visualHeader": [{"properties": {"showTooltipButton": _lit("true")}}],
            "visualHeaderTooltip": [{"properties": {"text": _lit("hint")}}],
        }}})
        hover = {"version": 1, "cases": [{"id": "h", "action": "hover", "page": "p1", "visual": "v1"}]}
        back = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        with mock.patch.object(socket, "socket", forbidden("socket.socket")), \
                mock.patch.object(urllib.request, "urlopen", forbidden("urllib.request.urlopen")), \
                mock.patch.object(http.client, "HTTPConnection", forbidden("http.client.HTTPConnection")), \
                mock.patch.object(common, "engine_call", forbidden("pbz.common.engine_call")), \
                mock.patch.object(checks, "engine_call", forbidden("pbz.checks.engine_call")):
            self.assertEqual(interactiontest.run(self.ws, self.project, hover)["results"][0]["status"], "MATCH")
            self.assertIn(interactiontest.run(self.ws, self.project, back)["results"][0]["status"],
                          interactiontest.RESULTS)
        self.assertEqual(calls, [])

    def test_static_evidence_does_not_satisfy_requirements(self):
        # T52-1 differential: verify stays INCOMPLETE with static evidence
        # recorded, exactly as without it.
        from unittest import mock
        from pbz import requirements
        # Sync mirror and real so verify binding passes: copy the setUp
        # page/visual into the real report and register both in the
        # manifest with identical digests.
        import hashlib
        import shutil
        manifest = mirror.load_manifest(self.ws, self.project)
        for rel in ("Parity.Report/definition/pages/p1/page.json",
                    "Parity.Report/definition/pages/p1/visuals/v1/visual.json"):
            src = os.path.join(self.ws.mirror, *rel.split("/"))
            dst = os.path.join(self.ws.root, *rel.split("/"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            with open(src, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            manifest["files"][rel] = {"real": digest, "mirror": digest}
        mirror.save_manifest(self.ws, self.project, manifest)
        task = {"id": "R1", "description": "synthetic requirement",
                "source": {"file": "Tasks.xlsx", "sheet": "Tasks", "cells": ["A1"]},
                "checks": [{"id": "c1", "kind": "compiles", "expr": "1"}]}
        requirements.import_spec(self.ws, self.project, {"tasks": [task]})

        def failing(_ws, _project, _spec):
            return {"results": [{"id": "c1", "status": "FAIL"}]}

        with mock.patch("pbz.checks.run_checks", failing):
            before = requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(before["result"], "INCOMPLETE")
        back = {"version": 1, "cases": [{"id": "b", "action": "back", "page": "p1", "visual": "v1"}]}
        out = interactiontest.run(self.ws, self.project, back)
        evidence.record(self.ws, self.project, "interactions", None, out)
        coverage = evidence.review(
            self.ws, self.project, current_spec_digest=out["spec_digest"])["coverage"]
        self.assertTrue(coverage["static_contract"])
        with mock.patch("pbz.checks.run_checks", failing):
            after = requirements.verify(self.ws, self.project, "R1")
        self.assertEqual(after["result"], "INCOMPLETE")
        self.assertEqual(after["results"], before["results"])




class InteractionsStaticContractTests(unittest.TestCase):
    """T52-10: constant/source checks, no workspace fixture."""

    def test_frozen_results(self):
        self.assertEqual(interactiontest.RESULTS, frozenset({
            "MATCH", "MISMATCH", "DEFAULT_UNRESOLVED", "MISSING_ID", "RUNTIME_ONLY",
            "LEGACY", "UNKNOWN_TYPE", "UNSUPPORTED", "REFUSED",
        }))

    def test_requirements_verify_ignores_static_contract(self):
        import inspect
        from pbz import requirements
        src = inspect.getsource(requirements.verify)
        self.assertNotIn("STATIC_CONTRACT", src)
        self.assertNotIn("static_proof", src)
        self.assertNotIn("evidence", src)


class InteractionsFixtureProbeTests(unittest.TestCase):
    """T52-10 probe: pure tests fixture-free; identical review calls consolidated."""

    def _classes(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        return {cls.name: cls for cls in tree.body if isinstance(cls, ast.ClassDef)}

    def test_pure_tests_are_fixture_free(self):
        for target in ("test_frozen_results",
                       "test_requirements_verify_ignores_static_contract"):
            for cls in self._classes().values():
                names = [m.name for m in cls.body if isinstance(m, ast.FunctionDef)]
                if target not in names:
                    continue
                setup = next((m for m in cls.body
                              if isinstance(m, ast.FunctionDef) and m.name == "setUp"), None)
                src = ast.dump(setup) if setup else ""
                self.assertNotIn("build", src, target)
                self.assertNotIn("pull", src, target)
                break
            else:
                self.fail(target + " not found")

    def test_identical_review_calls_consolidated(self):
        cls = self._classes()["InteractionsStatic"]
        method = next(m for m in cls.body if isinstance(m, ast.FunctionDef)
                      and m.name == "test_review_binds_current_spec_digest")
        identical = 0
        for node in ast.walk(method):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "review" and not node.keywords
                    and len(node.args) == 2):
                identical += 1
        self.assertEqual(identical, 1, "identical evidence.review calls")


def _lit(value):
    return {"expr": {"Literal": {"Value": f"'{value}'"}}}


class HoverTargetTests(unittest.TestCase):
    """A-interaction-1: a hover case naming a target is a contract about that page only."""

    @staticmethod
    def _pages(objects):
        visual = {"visual": {"visualType": "card", "visualContainerObjects": objects}}
        return {
            "p1": ({}, {"v1": visual}),
            "p2": ({"pageBinding": {"type": "Tooltip"}}, {}),
            "p3": ({"pageBinding": {"type": "Tooltip"}}, {}),
        }

    @staticmethod
    def _case(target=None):
        case = {"id": "h", "action": "hover", "page": "p1", "visual": "v1"}
        if target is not None:
            case["target"] = target
        return case

    HEADER_HELP = {
        "visualHeader": [{"properties": {"showTooltipButton": _lit("true")}}],
        "visualHeaderTooltip": [{"properties": {"text": _lit("hint")}}],
    }
    SECTION_P3 = {"visualTooltip": [{"properties": {"section": _lit("p3")}}]}
    LINK_TOOLTIP = {"visualLink": [{"properties": {"enabledTooltip": _lit("true")}}]}
    DISABLED_TOOLTIP = {"visualLink": [{"properties": {"enabledTooltip": _lit("false")}}]}

    def test_targeted_header_help_nonexistent_target(self):
        self.assertEqual(
            interactiontest._one_case(self._case("nope"), self._pages(self.HEADER_HELP)), "MISMATCH")

    def test_targeted_section_other_page(self):
        self.assertEqual(
            interactiontest._one_case(self._case("p2"), self._pages(self.SECTION_P3)), "MISMATCH")

    def test_targeted_section_named_page(self):
        self.assertEqual(
            interactiontest._one_case(self._case("p3"), self._pages(self.SECTION_P3)), "MATCH")

    def test_untargeted_controls(self):
        self.assertEqual(interactiontest._one_case(self._case(), self._pages(self.HEADER_HELP)), "MATCH")
        self.assertEqual(interactiontest._one_case(self._case(), self._pages(self.LINK_TOOLTIP)), "MATCH")

    def test_disabled_tooltip_untargeted(self):
        self.assertEqual(
            interactiontest._one_case(self._case(), self._pages(self.DISABLED_TOOLTIP)), "MISMATCH")

    def test_targeted_link_tooltip(self):
        self.assertEqual(
            interactiontest._one_case(self._case("p2"), self._pages(self.LINK_TOOLTIP)), "MISMATCH")


class SlicerSyncUnresolvedTests(unittest.TestCase):
    """A-interaction-2: slicer sync requires resolved fields across the group."""

    @staticmethod
    def _visual(prop=None, *, visual_type="slicer", group="sync"):
        visual = {"visualType": visual_type, "query": {}}
        if group is not None:
            visual["syncGroup"] = {"groupName": group}
        if prop is not None:
            visual["query"]["field"] = {"Column": {
                "Expression": {"SourceRef": {"Entity": "Items"}}, "Property": prop,
            }}
        return {"visual": visual}

    def _status(self, own, peer=None, *, same_page_peer=None):
        case = {"id": "s", "action": "slicer", "page": "p1", "visual": "v1"}
        pages = {"p1": ({}, {"v1": own}), "p2": ({}, {})}
        if peer is not None:
            pages["p2"][1]["v2"] = peer
        if same_page_peer is not None:
            pages["p1"][1]["v3"] = same_page_peer
        return interactiontest._one_case(case, pages)

    def test_both_fields_empty(self):
        self.assertEqual(self._status(self._visual(), self._visual()), "DEFAULT_UNRESOLVED")

    def test_solo_grouped_empty_fields(self):
        self.assertEqual(self._status(self._visual()), "DEFAULT_UNRESOLVED")

    def test_sync_field_unresolved_reason_known_and_mapped(self):
        from unittest import mock

        self.assertIn("SYNC_FIELD_UNRESOLVED", interactiontest._KNOWN)
        self.assertEqual(
            interactiontest._token("SYNC_FIELD_UNRESOLVED", ok=False), "DEFAULT_UNRESOLVED")
        with mock.patch.object(interactiontest, "_token", wraps=interactiontest._token) as token:
            self.assertEqual(self._status(self._visual(), self._visual()), "DEFAULT_UNRESOLVED")
        token.assert_any_call("SYNC_FIELD_UNRESOLVED", ok=False)

    def test_peer_fields_empty(self):
        self.assertEqual(self._status(self._visual("Name"), self._visual()), "DEFAULT_UNRESOLVED")

    def test_own_fields_empty(self):
        self.assertEqual(self._status(self._visual(), self._visual("Name")), "DEFAULT_UNRESOLVED")

    def test_equal_resolved_fields(self):
        self.assertEqual(self._status(self._visual("Name"), self._visual("Name")), "MATCH")

    def test_different_resolved_fields(self):
        self.assertEqual(self._status(self._visual("Name"), self._visual("Category")), "MISMATCH")

    def test_ungrouped_empty_fields(self):
        self.assertEqual(self._status(self._visual(group=None)), "MATCH")

    def test_grouped_card_equal_resolved_fields(self):
        self.assertEqual(
            self._status(self._visual("Name", visual_type="card"), self._visual("Name")), "MISMATCH")

    def test_grouped_card_empty_fields(self):
        self.assertEqual(
            self._status(self._visual(visual_type="card"), self._visual()), "MISMATCH")

    def test_empty_peer_takes_precedence_over_different_peer(self):
        self.assertEqual(
            self._status(self._visual("Name"), self._visual(),
                         same_page_peer=self._visual("Category")), "DEFAULT_UNRESOLVED")

    def test_empty_same_page_peer_takes_precedence_over_different_peer(self):
        self.assertEqual(
            self._status(self._visual("Name"), self._visual("Category"),
                         same_page_peer=self._visual()), "DEFAULT_UNRESOLVED")


if __name__ == "__main__":
    unittest.main()
