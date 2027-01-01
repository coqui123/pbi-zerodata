"""Report authoring beyond visuals on the synthetic parity project: filters (basic, not-in, advanced
with AND, Top N, measure filters, empty), interactions, tooltip and drillthrough pages, button
actions and report-page tooltips, the link checks in validate, and a push of the result.
Report schema validation is bypassed (validate.report_author is stubbed) while staged TOM
validation runs, and the stub is restored on success and on exceptions.

Run: python tests/test_reportedit.py
"""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import author, common, filters, mirror, pbircheck, usage, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _read_text(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _write_text(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def tom_evidence_ok(findings) -> bool:
    return any(f.get("code") == "TOM_PASSED" for f in findings)


def _final_push_problems(res) -> list[str]:
    problems: list[str] = []
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    if not (res["result"] == "PUSHED" and not errs):
        problems.append(f"push: {res.get('result')} {errs}")
    if not tom_evidence_ok(res.get("findings", [])):
        problems.append("push: no TOM_PASSED evidence")
    return problems


def _filters(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    pg = ctx.pg
    ch = ctx.ch
    tb = ctx.tb
    pj = ctx.page_document
    r = filters.add(ws, project, "'Customer'[Segment]", page=pg, values_in=["Retail", "Corporate"])
    check(r["type"] == "Categorical" and r["condition"] == "in ('Retail', 'Corporate')", f"basic: {r}")
    flt = pj()["filterConfig"]["filters"][0]
    check(flt["filter"]["From"] == [{"Name": "c", "Entity": "Customer", "Type": 0}]
          and flt["filter"]["Where"][0]["Condition"]["In"]["Expressions"][0]["Column"]["Expression"]["SourceRef"] == {"Source": "c"}
          and flt["howCreated"] == "User", f"basic shape: {flt}")
    r = filters.add(ws, project, "'Sales'[Region]", page=pg, values_out=["North"])
    check(r["condition"] == "not in ('North')", f"not in: {r}")
    r = filters.add(ws, project, "'Date'[Year]", report=True, where=[">= 2020", "<= 2030"])
    check(r["scope"] == "report" and r["condition"] == ">= 2020L and <= 2030L", f"advanced AND: {r}")
    r = filters.add(ws, project, "'Customer'[Name]", page=pg, visual=tb["id"], top=5, by="[Total Sales]")
    check(r["type"] == "TopN" and r["condition"] == "top 5 by [Total Sales]", f"top n: {r}")
    r = filters.add(ws, project, "[Total Sales]", page=pg, visual=ch["id"], where=["> 0"])
    check(r["type"] == "Advanced" and r["field"] == "[Total Sales]", f"measure filter: {r}")
    r = filters.add(ws, project, "'Sales'[Comment]", page=pg)
    check(r["condition"] == "no condition", f"empty filter: {r}")
    r = filters.add(ws, project, "'Customer'[Segment]", page=pg, values_in=["«Customer[Segment]#1»"])
    lit = _load_json(os.path.join(ws.mirror, r["files"][0]))["filterConfig"]["filters"][-1]
    check(lit["filter"]["Where"][0]["Condition"]["In"]["Values"][0][0]["Literal"]["Value"] == "«Customer[Segment]#1»",
          "a mirror token must stand for the whole literal")
    filters.remove(ws, project, r["name"], page=pg)  # an invented token: push would refuse it (UNKNOWN_TOKEN)
    refused(filters.add, ws, project, "[Total Sales]", page=pg, where=["> 0"], code="BAD_REQUEST")
    refused(filters.add, ws, project, "'Customer'[Segment]", page=pg, values_in=["a"], where=["> 1"], code="BAD_REQUEST")
    refused(filters.add, ws, project, "'Date'[Year]", page=pg, values_in=["twenty"], code="BAD_REQUEST")
    refused(filters.add, ws, project, "'Customer'[Name]", page=pg, top=3, by="'Sales'[Amount]", code="BAD_REQUEST")
    refused(filters.add, ws, project, "'Customer'[Segment]", page=pg, values_in=["x «lit#1»"], code="BAD_REQUEST")
    lst = filters.list_(ws, project)
    names = [f["name"] for s in lst["scopes"] for f in s["filters"]]
    ours = [f for s in lst["scopes"] for f in s["filters"] if f.get("how") == "User"]
    check(len(names) == len(set(names)) and len(ours) >= 6, f"filter names unique across the report: {names}")
    r = filters.remove(ws, project, "'Sales'[Comment]", page=pg)
    check(r["removed"] == 1, f"remove: {r}")
    refused(filters.remove, ws, project, "'Sales'[Ghost]", page=pg, code="NOT_FOUND")
    g = usage.build(ws, project)
    check(g.state[usage.key("column", "Sales", "Region")] == "used", "filter fields count as used")


def _interactions(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    pg = ctx.pg
    ch = ctx.ch
    tb = ctx.tb
    pj = ctx.page_document
    r = filters.interaction(ws, project, pg, ch["id"], tb["id"], "highlight")
    check(pj()["visualInteractions"] == [{"source": ch["id"], "target": tb["id"], "type": "HighlightFilter"}], f"interaction: {r}")
    filters.interaction(ws, project, pg, ch["id"], "all", "none")
    check(pj()["visualInteractions"] == [{"source": ch["id"], "target": tb["id"], "type": "NoFilter"}], "interaction replaced")
    filters.interaction(ws, project, pg, ch["id"], tb["id"], "default")
    check("visualInteractions" not in pj(), "default removes the entry")
    refused(filters.interaction, ws, project, pg, ch["id"], ch["id"], "none", code="BAD_REQUEST")


def _tooltip_and_links(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    pg = ctx.pg
    ch = ctx.ch
    tip = author.add_page(ws, project, "Hover Tip", tooltip=True)
    tpj = _load_json(os.path.join(ws.mirror, tip["files"][0]))
    check(tpj["width"] == 320 and tpj["height"] == 240 and tpj["visibility"] == "HiddenInViewMode"
          and tpj["pageBinding"]["type"] == "Tooltip" and tpj["type"] == "Tooltip", f"tooltip page: {tpj}")
    dt = author.add_page(ws, project, "Detail", drillthrough=["'Customer'[Segment]"])
    dpj = _load_json(os.path.join(ws.mirror, dt["files"][0]))
    par = dpj["pageBinding"]["parameters"][0]
    dflt = dpj["filterConfig"]["filters"][0]
    check(dpj["pageBinding"]["type"] == "Drillthrough" and par["boundFilter"] == dflt["name"]
          and par["fieldExpr"] == dflt["field"] and dflt["howCreated"] == "Drillthrough" and dt.get("back_button"),
          f"drillthrough page: {dpj}")
    refused(author.add_page, ws, project, "Both", tooltip=True, drillthrough=["'Customer'[Segment]"], code="BAD_REQUEST")
    refused(author.add_page, ws, project, "Bad", drillthrough=["[Total Sales]"], code="BAD_REQUEST")
    btn = author.add_visual(ws, project, "actionButton", pg, [])
    r = author.link(ws, project, pg, btn["id"], to_page="Detail")
    check(r["set"] == ["page Detail"], f"page link: {r}")
    r = author.link(ws, project, pg, btn["id"], drillthrough="Detail")
    vl = _load_json(os.path.join(ws.mirror, btn["files"][0]))["visual"]["visualContainerObjects"]["visualLink"]
    check(vl[0]["properties"]["drillthroughSection"] == {"expr": {"Literal": {"Value": f"'{dt['id']}'"}}}, f"drillthrough link: {vl}")
    r = author.link(ws, project, pg, btn["id"], url="https://example.com/help")
    check(r["set"] == ["web link"], f"url: {r}")
    r = author.link(ws, project, pg, ch["id"], tooltip="Hover Tip")
    vt = _load_json(os.path.join(ws.mirror, ch["files"][0]))["visual"]["visualContainerObjects"]["visualTooltip"]
    check(vt[0]["properties"]["type"] == {"expr": {"Literal": {"Value": "'Canvas'"}}}, f"tooltip link: {vt}")
    refused(author.link, ws, project, pg, btn["id"], drillthrough="Lab", code="BAD_REQUEST")
    refused(author.link, ws, project, pg, btn["id"], to_page="Nowhere", code="NOT_FOUND")
    refused(author.link, ws, project, pg, ch["id"], back=True, code="BAD_REQUEST")
    refused(author.link, ws, project, pg, btn["id"], back=True, to_page="Hover Tip", code="BAD_REQUEST")
    refused(author.link, ws, project, pg, ch["id"], tooltip="Lab", code="BAD_REQUEST")
    refused(author.link, ws, project, pg, btn["id"], url="javascript:alert(1)", code="BAD_REQUEST")
    ctx.button = btn


def _bookmarks(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    pg = ctx.pg
    ch = ctx.ch
    tb = ctx.tb
    btn = ctx.button
    fails = ctx.fails
    from pbz import bookmarks
    bm = bookmarks.add(ws, project, "Chart only", pg, hide=[tb["id"]])
    bj = _load_json(os.path.join(ws.mirror, bm["files"][0]))
    cont = bj["explorationState"]["sections"][next(iter(bj["explorationState"]["sections"]))]["visualContainers"]
    check(bm["hidden"] == [tb["id"]] and cont[tb["id"]]["singleVisual"]["display"] == {"mode": "hidden"}
          and "display" not in cont[ch["id"]]["singleVisual"] and bj["options"]["suppressData"] is True, f"bookmark: {bj}")
    meta = _load_json(os.path.join(ws.mirror, bm["files"][1]))
    check({"name": bm["name"]} in meta["items"], "bookmark not listed in bookmarks.json")
    r = author.link(ws, project, pg, btn["id"], bookmark="Chart only")
    check(r["set"] == ["bookmark Chart only"], f"bookmark link: {r}")
    only = bookmarks.add(ws, project, "Table off", pg, hide=[tb["id"]], only=[tb["id"]])
    check(_load_json(os.path.join(ws.mirror, only["files"][0]))["options"]["targetVisualNames"] == [tb["id"]],
          "bookmark scope")
    refused(bookmarks.add, ws, project, "Chart only", pg, code="NAME_TAKEN")
    refused(bookmarks.add, ws, project, "Bad", pg, hide=["nope"], code="NOT_FOUND")
    refused(bookmarks.add, ws, project, "Both", pg, hide=[tb["id"]], show=[tb["id"]], code="BAD_REQUEST")
    check(any(b["display_name"] == "Chart only" for b in bookmarks.list_(ws, project)["bookmarks"]), "bookmark list")
    bookmarks.remove(ws, project, "Table off")
    check(not any(b["display_name"] == "Table off" for b in bookmarks.list_(ws, project)["bookmarks"]), "bookmark remove")
    g = usage.build(ws, project)
    bk = next((o for o in g.report_objects if o["kind"] == "bookmark" and o.get("name") == "Chart only"), {})
    check(bk.get("referenced"), f"a bookmark a button points at counts as referenced: {bk}")
    check(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"],
          f"authored report fails checks: {pbircheck.run(project.mirror_report)}")
    author.link(ws, project, pg, btn["id"], to_page="Detail")
    bp = os.path.join(ws.mirror, btn["files"][0])
    doc = _load_json(bp)
    doc["visual"]["visualContainerObjects"]["visualLink"][0]["properties"]["navigationSection"] = {"expr": {"Literal": {"Value": "'gone'"}}}
    saved = _read_text(bp)
    _write_text(bp, json.dumps(doc, indent=2))
    check("PBIR_LINK_TARGET_MISSING" in {f["code"] for f in pbircheck.run(project.mirror_report)}, "dangling link not flagged")
    _write_text(bp, saved)
    res = mirror.push(ws, project)
    fails.extend(_final_push_problems(res))


def _run_body(body):
    orig = validate.report_author
    try:
        return body()
    finally:
        validate.report_author = orig


def _restoration_control() -> bool:
    orig = validate.report_author

    def boom():
        validate.report_author = lambda *a, **k: []
        raise RuntimeError("restoration control")

    try:
        _run_body(boom)
    except RuntimeError:
        pass
    else:
        return False
    return validate.report_author is orig


class ReportEditTests(unittest.TestCase):
    def setUp(self):
        self.fails = []
        orig = validate.report_author
        self.addCleanup(self._assert_restored, orig)
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbzrep-"))
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        self.enterContext(patch.object(validate, "report_author", lambda *a, **k: []))  # schema validator needs a Desktop-made report; TOM still runs
        pg = author.add_page(ws, project, "Lab")["page"]
        ch = author.add_visual(ws, project, "clusteredColumnChart", pg, ["'Customer'[Segment]", "[Total Sales]"])
        tb = author.add_visual(ws, project, "tableEx", pg, ["'Customer'[Name]", "[Total Sales]"])
        page_json = os.path.join(ws.mirror, ch["files"][0].rsplit("/visuals/", 1)[0], "page.json")
        self.page_json = page_json
        self.ws = ws
        self.project = project
        self.pg = pg
        self.ch = ch
        self.tb = tb

    def _assert_restored(self, orig):
        self.assertIs(validate.report_author, orig,
                      "restoration witness: validate.report_author was not restored")

    def check(self, cond, msg):
        if not cond:
            self.fails.append(msg)

    def refused(self, fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            self.check(False, f"{fn.__name__} {kw} should fail with {code}")
        except PbzError as e:
            self.check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    def page_document(self):
        with open(self.page_json, encoding="utf-8") as handle:
            return json.load(handle)

    def _run_sections(self, *sections):
        check = self.check
        check(_final_push_problems({"result": "PUSHED", "findings": []}),
              "TOM witness: push accepted without TOM evidence")
        mixed = {"result": "PUSHED", "findings": [{"code": "TOM_PASSED", "severity": "info"},
                                                  {"code": "UNRELATED", "severity": "error"}]}
        check(tom_evidence_ok(mixed["findings"]) and _final_push_problems(mixed),
              "TOM row (d): complete guard accepted TOM_PASSED with an unrelated error")
        check(not tom_evidence_ok([]),
              "TOM predicate row (a): empty findings must not be TOM evidence")
        check(tom_evidence_ok([{"code": "TOM_PASSED"}]),
              "TOM predicate row (b): TOM_PASSED alone must be TOM evidence")
        check(not tom_evidence_ok([{"code": "TOM_FAILED", "severity": "error"}]),
              "TOM predicate row (c): a lone TOM error must not be TOM evidence")
        check(tom_evidence_ok([{"code": "TOM_PASSED"}, {"code": "UNRELATED", "severity": "error"}]),
              "TOM predicate row (d): TOM_PASSED with an unrelated error is TOM evidence")
        for section in sections:
            section(self)
        self.assertFalse(self.fails, "\n".join("FAIL " + failure for failure in self.fails))

    def test_filters(self):
        self.check(_restoration_control(),
                   "restoration control: report_author not restored after an exception")
        self._run_sections(_filters)

    def test_interactions(self):
        self._run_sections(_filters, _interactions)

    def test_tooltip_and_links(self):
        self._run_sections(_filters, _interactions, _tooltip_and_links)

    def test_bookmarks(self):
        self._run_sections(_filters, _interactions, _tooltip_and_links, _bookmarks)


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite((
        loader.loadTestsFromTestCase(ReportEditTests),
        loader.loadTestsFromTestCase(ReportEditDiscoverabilityProbeTests),
        loader.loadTestsFromTestCase(CleanupWitnessTests),
    ))
    return int(not unittest.TextTestRunner().run(suite).wasSuccessful())


class ReportEditDiscoverabilityProbeTests(unittest.TestCase):
    """T38-3 probe: sections are independently discoverable cases."""

    def test_named_cases_discoverable(self):
        loader = unittest.TestLoader()
        names = set()
        for suite in loader.loadTestsFromModule(sys.modules[__name__]):
            for case in suite:
                names.add(case._testMethodName)
        for required in ('test_filters', 'test_interactions', 'test_tooltip_and_links', 'test_bookmarks'):
            self.assertIn(required, names)


class CleanupWitnessTests(unittest.TestCase):
    def _source_before_witness(self):
        return Path(__file__).read_text(encoding="utf-8").split(
            "\nclass CleanupWitnessTests(", 1
        )[0]

    def test_t38_11_authored_report_checkpoint_runs_once(self):
        source = self._source_before_witness()
        checkpoint = source.split('a bookmark a button points at counts as referenced:', 1)[1]
        checkpoint = checkpoint.split('author.link(ws, project, pg, btn["id"], to_page=', 1)[0]
        self.assertEqual(checkpoint.count("pbircheck.run(project.mirror_report)"), 1)

    def test_no_bare_open_calls(self):
        nodes = list(ast.walk(ast.parse(self._source_before_witness())))
        managed = {
            expression
            for node in nodes
            if isinstance(node, ast.With)
            for item in node.items
            for expression in ast.walk(item.context_expr)
        }
        bare_lines = sorted(
            node.lineno
            for node in nodes
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
            and node not in managed
        )
        self.assertFalse(bare_lines, f"Bare open() calls at lines {bare_lines}")

    def test_temporary_directory_cleanup_is_exception_safe_green_guard(self):
        source = self._source_before_witness()
        self.assertIn("enterContext(tempfile.TemporaryDirectory", source)
        self.assertNotIn("mkdtemp", source)
        self.assertNotIn("rmtree", source)

        inner = unittest.TestCase()
        directory = inner.enterContext(tempfile.TemporaryDirectory())
        try:
            with self.assertRaisesRegex(RuntimeError, "injected failure"):
                self.assertTrue(os.path.isdir(directory))
                raise RuntimeError("injected failure")
        finally:
            inner.doCleanups()
        self.assertFalse(os.path.exists(directory))


if __name__ == "__main__":
    raise SystemExit(main())
