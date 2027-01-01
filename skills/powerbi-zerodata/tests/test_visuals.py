"""Visual catalog on the synthetic parity project: every built-in type from Microsoft's core visual
capabilities (roles, kinds, mapping conditions), and custom visuals: .pbiviz contracts, AppSource,
organizational and private registration (the package travels with `pbz push`), registration and role
checks, untrusted zip handling, and package code never reaching the mirror or any output.

Run: python tests/test_visuals.py
"""
from __future__ import annotations

import inspect
import json
import os
import sys
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import author, common, mirror, pbircheck, validate, visuals  # noqa: E402
from pbz.common import PbzError  # noqa: E402

GUID = "pbzTestVisual1234567890ABCDEF"
CANARY_JS = "PBZ_CANARY_VISUAL_CODE"


def privacy_problems(texts):
    # map releases each text before requesting the next file.
    return ["custom visual code reached the mirror or an output"] if any(
        map(lambda text: CANARY_JS in text, texts)
    ) else []


def make_pbiviz(path: str, guid: str = GUID, evil: bool = False) -> None:
    payload = {"visual": {"guid": guid, "name": "pbzTestVisual", "displayName": "PBZ Test Visual", "version": "1.2.3"},
               "apiVersion": "5.11.0",
               "capabilities": {"dataRoles": [{"name": "category", "kind": "Grouping", "displayName": "Category"},
                                              {"name": "measure", "kind": "Measure", "displayName": "Values"}],
                                "dataViewMappings": [{"conditions": [{"category": {"max": 1}, "measure": {"max": 2}}],
                                                      "categorical": {}}],
                                "objects": {"colors": {"properties": {"fill": {"type": {"fill": {"solid": {"color": True}}}}}}}},
               "content": {"js": f"var x = '{CANARY_JS}';", "css": "", "iconBase64": ""}}
    manifest = {"visual": payload["visual"], "resources": [{"resourceId": "rId0", "sourceType": 5,
                                                            "file": f"resources/{guid}.pbiviz.json"}],
                "version": "1.2.3"}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("package.json", json.dumps(manifest))
        z.writestr(f"resources/{guid}.pbiviz.json", json.dumps(payload))
        if evil:
            z.writestr("../escape.txt", "x")


def check_registration_conflict(check) -> None:
    """A-visuals-2: planning a registration that report.json lists twice with different kinds refuses
    exactly like resolve(), and a kind mismatch keeps its existing detail."""
    guid = "pbzConflictVisual0000000001"
    data = {"publicCustomVisuals": [guid],
            "resourcePackages": [{"name": guid, "type": "CustomVisual",
                                  "items": [{"name": f"{guid}.pbiviz.json", "path": f"{guid}.pbiviz.json",
                                             "type": "CustomVisualMetadata"}]}]}
    text = json.dumps(data, indent=2)
    reg = visuals._registrations_from(data)
    check(reg.get(guid) == {"kind": "public", "conflict": True}, f"conflict fixture: {reg.get(guid)}")
    try:
        out = visuals._plan_registration_text(text, b"", reg, guid, "public", "")
        check(False, f"A-visuals-2: conflicting registration planned as {out[1]!r}")
    except PbzError as e:
        check(e.code == "CONFLICT" and e.detail == f"{guid} is registered twice with different kinds: fix report.json first",
              f"A-visuals-2: {e.code} {e.detail}")
    try:
        visuals._plan_registration_text(text, b"", reg, guid, "private", "")
        check(False, "A-visuals-2 control: kind mismatch was not refused")
    except PbzError as e:
        check(e.code == "CONFLICT" and e.detail == f"{guid} is already registered as public",
              f"A-visuals-2 control: {e.code} {e.detail}")
    clean = {"publicCustomVisuals": [guid]}
    out = visuals._plan_registration_text(json.dumps(clean), b"", visuals._registrations_from(clean), guid, "public", "")
    check(out == (guid, "present", None), f"A-visuals-2 control: non-conflicting plan {out}")


_PBIR_SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"


def _pbir_report(root: str, *, tooltips=None) -> str:
    """A well-formed report directory: one page p1 with one card visual v1."""
    rd = os.path.join(root, "Stub.Report")
    d = os.path.join(rd, "definition")

    def put(path, obj):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as h:
            h.write(obj if isinstance(obj, str) else json.dumps(obj, indent=2))

    put(os.path.join(rd, "definition.pbir"),
        {"version": "4.0", "datasetReference": {"byPath": {"path": "../Stub.SemanticModel"}}})
    put(os.path.join(d, "version.json"), {"$schema": f"{_PBIR_SCHEMA}/versionMetadata/1.0.0/schema.json", "version": "2.0.0"})
    put(os.path.join(d, "report.json"), {"$schema": f"{_PBIR_SCHEMA}/report/3.3.0/schema.json", "settings": {}})
    put(os.path.join(d, "pages", "pages.json"), {"$schema": f"{_PBIR_SCHEMA}/pagesMetadata/1.1.0/schema.json",
                                                 "pageOrder": ["p1"], "activePageName": "p1"})
    put(os.path.join(d, "pages", "p1", "page.json"),
        {"$schema": f"{_PBIR_SCHEMA}/page/2.1.0/schema.json", "name": "p1", "displayName": "Page One",
         "displayOption": "FitToPage", "height": 720, "width": 1280})
    body = {"visualType": "card"}
    if tooltips is not None:
        body["visualContainerObjects"] = {"visualTooltip": tooltips}
    put(os.path.join(d, "pages", "p1", "visuals", "v1", "visual.json"),
        {"$schema": f"{_PBIR_SCHEMA}/visualContainer/2.4.0/schema.json", "name": "v1",
         "position": {"x": 0, "y": 0, "z": 0, "height": 100, "width": 100}, "visual": body})
    return rd


def check_pbircheck_roots(check) -> None:
    """A-pbircheck-1: non-object roots of definition.pbir, page.json and visual.json are named error
    findings and the run continues; missing and unreadable documents keep today's results; a PbzError
    from a read propagates unchanged; _tooltip_sections is total."""
    stack = ExitStack()
    page_where, visual_where = "definition/pages/p1", "definition/pages/p1/visuals/v1"
    # Page and visual roots include truthy non-objects: amendment 1 brings images.scan's
    # `(doc or {}).get` reads of the same documents into this finding's scope.
    sites = {
        "definition.pbir": (lambda rd: os.path.join(rd, "definition.pbir"), "PBIR_NO_DATASET_REFERENCE",
                            "definition.pbir", "missing or unreadable definition.pbir",
                            "definition.pbir is not a JSON object", ("[1, 2]", "null", '"text"', "7", "[]")),
        "page.json": (lambda rd: os.path.join(rd, "definition", "pages", "p1", "page.json"), "PAGE_JSON_MISSING",
                      page_where, "page folder without page.json", "page.json is not a JSON object",
                      ("[]", "null", '""', "0", "false", "[1, 2]", '"text"', "7")),
        "visual.json": (lambda rd: os.path.join(rd, "definition", "pages", "p1", "visuals", "v1", "visual.json"),
                        "VISUAL_JSON_MISSING", visual_where, "visual folder without visual.json",
                        "visual.json is not a JSON object", ("[]", "null", '""', "0", "false", "[1, 2]", '"text"', "7")),
    }
    n = [0]

    def fresh(**kw):
        n[0] += 1
        return _pbir_report(os.path.join(tmp, str(n[0])), **kw)

    def run(rd, label):
        try:
            return pbircheck.run(rd)
        except Exception as e:  # noqa: BLE001
            check(False, f"A-pbircheck-1 {label}: run() raised {type(e).__name__}")
            return None

    def coded(found, code):
        return [{k: f[k] for k in ("severity", "code", "where", "message")} for f in found if f["code"] == code]

    try:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="pbzvis-pbircheck-"))
        named = {"PBIR_NO_DATASET_REFERENCE", "PAGE_JSON_MISSING", "VISUAL_JSON_MISSING", "TOOLTIP_PAGE_MISSING"}
        control = run(fresh(), "well-formed control")
        if control is not None:
            check(not [f for f in control if f["severity"] == "error" or f["code"] in named],
                  f"A-pbircheck-1 well-formed control: {control}")
        for name, (path_of, code, where, missing_msg, not_object_msg, roots) in sites.items():
            # parsed roots that are not a JSON object, null included
            for root_text in roots:
                rd = fresh()
                with open(path_of(rd), "w", encoding="utf-8") as h:
                    h.write(root_text)
                found = run(rd, f"{name} root {root_text}")
                if found is not None:
                    check(coded(found, code) == [{"severity": "error", "code": code, "where": where,
                                                  "message": not_object_msg}],
                          f"A-pbircheck-1 {name} root {root_text}: {coded(found, code)}")
            # missing document: today's finding
            rd = fresh()
            os.remove(path_of(rd))
            found = run(rd, f"{name} missing")
            if found is not None:
                check(coded(found, code) == [{"severity": "error", "code": code, "where": where, "message": missing_msg}],
                      f"A-pbircheck-1 {name} missing: {coded(found, code)}")
            # unreadable document: today's result (the reference is reported, a page or visual is not)
            rd = fresh()
            with open(path_of(rd), "w", encoding="utf-8") as h:
                h.write("{")
            found = run(rd, f"{name} unreadable")
            if found is not None:
                want = ([{"severity": "error", "code": code, "where": where, "message": missing_msg}]
                        if name == "definition.pbir" else [])
                check(coded(found, code) == want, f"A-pbircheck-1 {name} unreadable: {coded(found, code)}")
            # a PbzError from the read propagates out of run() unchanged
            rd = fresh()
            target = os.path.normcase(os.path.abspath(path_of(rd)))
            boom = PbzError("UNSAFE_PATH", "refusing to read through a link")
            real_read = pbircheck.read_definition_text

            def guarded(path, *a, **kw):
                if os.path.normcase(os.path.abspath(str(path))) == target:
                    raise boom
                return real_read(path, *a, **kw)

            try:
                with patch.object(pbircheck, "read_definition_text", side_effect=guarded):
                    pbircheck.run(rd)
                check(False, f"A-pbircheck-1 {name}: a PbzError from the read did not propagate")
            except PbzError as e:
                check(e is boom, f"A-pbircheck-1 {name}: read refusal changed to {e.code} {e.detail}")
            except Exception as e:  # noqa: BLE001
                check(False, f"A-pbircheck-1 {name}: read refusal became {type(e).__name__}")

        # a non-object page root does not stop the run: a second page is still checked
        rd = fresh()
        with open(sites["page.json"][0](rd), "w", encoding="utf-8") as h:
            h.write("[]")
        p2 = os.path.join(rd, "definition", "pages", "p2")
        os.makedirs(os.path.join(p2, "visuals", "w1"))
        with open(os.path.join(p2, "page.json"), "w", encoding="utf-8") as h:
            h.write(json.dumps({"name": "p2", "displayName": "Page Two", "height": 720, "width": 1280}))
        with open(os.path.join(p2, "visuals", "w1", "visual.json"), "w", encoding="utf-8") as h:
            h.write(json.dumps({"name": "WRONG", "position": {"x": 0, "y": 0, "width": 10, "height": 10},
                                "visual": {"visualType": "card"}}))
        found = run(rd, "page continuation")
        if found is not None:
            check(any(f["code"] == "VISUAL_NAME_MISMATCH" and f["where"] == "definition/pages/p2/visuals/w1/visual.json"
                      for f in found), f"A-pbircheck-1: run did not continue past a non-object page: {found}")

        # coercion sites fall back safely
        for rel in (("definition", "report.json"), ("definition", "bookmarks", "bookmarks.json")):
            rd = fresh()
            path = os.path.join(rd, *rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as h:
                h.write("[1, 2]")
            run(rd, f"{'/'.join(rel)} array root")

        # a string entry in a visualTooltip list is skipped; the real entry is still checked
        tip = {"properties": {"section": {"expr": {"Literal": {"Value": "'Nowhere Page'"}}}}}
        found = run(fresh(tooltips=["junk", tip]), "visualTooltip string entry")
        if found is not None:
            check([(f["code"], f["where"]) for f in found if f["code"] == "TOOLTIP_PAGE_MISSING"]
                  == [("TOOLTIP_PAGE_MISSING", visual_where + "/visual.json")],
                  f"A-pbircheck-1 visualTooltip string entry: {found}")
        lit = lambda v: {"expr": {"Literal": {"Value": v}}}  # noqa: E731
        node = {"visual": {"visualContainerObjects": {"visualTooltip": [
            "junk", 5, None, ["nested"], {"properties": "text"}, {"properties": {"section": "text"}},
            {"properties": {"section": {"expr": [1]}}}, {"properties": {"section": {"expr": {"Literal": "text"}}}},
            {"properties": {"section": lit("'Tip Page'")}}]}}}
        try:
            got = pbircheck._tooltip_sections(node)
            check(got == ["Tip Page"], f"A-pbircheck-1 _tooltip_sections: {got}")
        except Exception as e:  # noqa: BLE001
            check(False, f"A-pbircheck-1 _tooltip_sections raised {type(e).__name__}")
    finally:
        stack.close()


class VisualTests(unittest.TestCase):
    def check(self, cond, msg):
        self.assertTrue(cond, msg)

    def keep(self, res):
        self.outputs.append(res)
        return res

    def refused(self, fn, *args, code, **kw):
        with self.assertRaises(PbzError) as caught:
            self.keep(fn(*args, **kw))
        e = caught.exception
        self.outputs.append({"refused": str(e), "detail": e.detail})
        self.check(e.code == code, f"{fn.__name__}: {e.code} (want {code})")

    def setUp(self):
        self.outputs = []

    def _fixture(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbzvis-"))
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        self.enterContext(patch.object(validate, "report_author", return_value=[]))  # TOM still runs
        page = author.add_page(ws, project, "Visual Lab")["page"]
        rj = os.path.join(project.mirror_report, "definition", "report.json")
    
        self.tmp, self.root, self.ws, self.project, self.page, self.rj = tmp, root, ws, project, page, rj

    def test_t51_14_privacy_scan_short_circuits_after_a_canary(self):
        seen = []

        def texts():
            for text in ("clean", CANARY_JS):
                seen.append(text)
                yield text
            raise OSError("synthetic unreadable tail")

        finding = ["custom visual code reached the mirror or an output"]
        self.assertEqual(privacy_problems(iter(["clean", "also clean"])), [])
        self.assertEqual(privacy_problems(iter(["clean", CANARY_JS])), finding)
        try:
            problems = privacy_problems(texts())
        except OSError as exc:
            self.fail(str(exc))
        self.assertEqual(problems, finding)
        self.assertEqual(seen, ["clean", CANARY_JS])

    def test_t51_14_privacy_scan_bounds_peak_file_text(self):
        import gc
        import tracemalloc

        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.ws = common.Workspace(self.root)
        self.ws.private = os.path.join(self.root, "fixture-private")
        root = Path(self.ws.mirror)
        root.mkdir()
        for number in range(20):
            (root / f"fixture{number}.txt").write_bytes(b"x" * (200 * 1024))
        texts = getattr(self, "_privacy_texts", None) or self._privacy_blobs
        gc.collect()
        tracemalloc.start()
        try:
            problems = privacy_problems(texts())
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(problems, [])
        self.assertLessEqual(peak, 600 * 1024)

    def test_registration_conflict(self):
        check_registration_conflict(self.check)

    def test_pbircheck_roots(self):
        check_pbircheck_roots(self.check)

    def _catalog(self):
        check, keep, refused = self.check, self.keep, self.refused
        ws, project, page = self.ws, self.project, self.page
        core = visuals.core()
        check(len(core) >= 50 and {"kpi", "gauge", "cardVisual", "listSlicer", "matrix", "tableEx"} <= set(core),
              f"core catalog: {len(core)}")
        kpi = keep(visuals.roles(ws, project, "KPI"))
        check(kpi["visual_type"] == "kpi" and [r["name"] for r in kpi["roles"]] == ["Indicator", "TrendLine", "Goal"],
              f"kpi roles: {kpi}")
        v = keep(author.add_visual(ws, project, "kpi", page, ["[Total Sales]", "TrendLine='Date'[Year]"]))
        check(v["roles"] == {"Indicator": 1, "TrendLine": 1} and "custom" not in v, f"kpi: {v}")
        v = keep(author.add_visual(ws, project, "gauge", page, ["[Total Sales]", "TargetValue=[Ship Sales]"]))
        check(v["roles"] == {"Y": 1, "TargetValue": 1}, f"gauge: {v}")
        v = keep(author.add_visual(ws, project, "cardVisual", page, ["[Total Sales]"]))
        check(v["roles"] == {"Data": 1}, f"new card: {v}")
        refused(author.add_visual, ws, project, "card", page, ["[Total Sales]", "[Ship Sales]"], code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "kpi", page, ["Nope=[Total Sales]"], code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "listSlicer", page, ["[Total Sales]"], code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "image", page, [], code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "notAVisual", page, ["[Total Sales]"], code="BAD_REQUEST")
        check(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"], "built-in visuals fail checks")

    def _pbiviz_import(self):
        check, keep, refused = self.check, self.keep, self.refused
        tmp, ws, project, page, rj = self.tmp, self.ws, self.project, self.page, self.rj
        pv = os.path.join(tmp, "test.pbiviz")
        make_pbiviz(pv)
        imp = keep(visuals.import_pbiviz(ws, project, pv))
        check(imp["guid"] == GUID and imp["roles"] == ["category:grouping", "measure:measure"] and "registered" not in imp,
              f"contract import: {imp}")
        check(imp["conditions"] == ["category<=1 measure<=2"], f"conditions: {imp['conditions']}")
        refused(author.add_visual, ws, project, "PBZ Test Visual", page, ["[Total Sales]"], code="NOT_REGISTERED")
        before = json.loads(Path(rj).read_text(encoding="utf-8"))
        imp = keep(visuals.import_pbiviz(ws, project, pv, "private"))
        check(imp["registered"] == "private" and imp["report_json"] == "added", f"private import: {imp}")
        data = json.loads(Path(rj).read_text(encoding="utf-8"))
        new_pkg = {"name": GUID, "type": "CustomVisual",
                   "items": [{"name": f"{GUID}.pbiviz.json", "path": f"{GUID}.pbiviz.json", "type": "CustomVisualMetadata"}]}
        check(data["resourcePackages"] == (before.get("resourcePackages") or []) + [new_pkg]
              and {k: v for k, v in data.items() if k != "resourcePackages"} == {k: v for k, v in before.items() if k != "resourcePackages"},
              f"report.json edit: {data.get('resourcePackages')}")
        mf = validate.run_mirror(ws, project)
        check(not any(f["code"] == "PBIR_PRIVATE_VISUAL_PACKAGE_MISSING" for f in mf), f"staged package not seen: {mf}")
        v = keep(author.add_visual(ws, project, "PBZ Test Visual", page, ["'Customer'[Segment]", "[Total Sales]", "[Ship Sales]"]))
        check(v["type"] == GUID and v["roles"] == {"category": 1, "measure": 2} and v["custom"]["roles_from"] == "contract",
              f"custom visual: {v}")
        vj = json.loads(Path(ws.mirror, v["files"][0]).read_text(encoding="utf-8"))
        check(set(vj["visual"]["query"]["queryState"]) == {"category", "measure"}, "queryState keys are not the internal role names")
        refused(author.add_visual, ws, project, GUID, page, ["'Customer'[Segment]", "'Customer'[Name]"], code="BAD_REQUEST")
        res = keep(mirror.push(ws, project))
        errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
        check(res["result"] == "PUSHED" and not errs and res.get("custom_visuals_installed") == [GUID], f"push: {res.get('result')} {errs}")
        real_pkg = os.path.join(project.report_dir, "CustomVisuals", GUID)
        check(os.path.isfile(os.path.join(real_pkg, "package.json")) and
              os.path.isfile(os.path.join(real_pkg, "resources", f"{GUID}.pbiviz.json")), "package not installed in the report")
        check(not os.path.isdir(os.path.join(ws.private, visuals.PENDING, GUID)), "pending package not cleared")
        lst = keep(visuals.list_visuals(ws, project))
        me = next((c for c in lst["custom"] if c["visual_type"] == GUID), {})
        check(me.get("registered") == "private" and me.get("package") == "present" and me.get("instances") == 1, f"list: {me}")
        refused(visuals.import_pbiviz, ws, project, pv, "private", code="CONFLICT")
        evil = os.path.join(tmp, "evil.pbiviz")
        make_pbiviz(evil, guid="pbzEvilVisual99", evil=True)
        refused(visuals.import_pbiviz, ws, project, evil, code="UNSAFE_PACKAGE")
        drive = os.path.join(tmp, "drive.pbiviz")
        with zipfile.ZipFile(drive, "w") as z:
            z.writestr("package.json", "{}")
            z.writestr("resources/D:../escaped.txt", "x")
        refused(visuals.import_pbiviz, ws, project, drive, code="UNSAFE_PACKAGE")

    def _roles(self):
        check, keep, refused = self.check, self.keep, self.refused
        tmp, ws, project, page, rj = self.tmp, self.ws, self.project, self.page, self.rj
        deneb = "deneb7E15AEF80B9E4D4F8E12924291ECE89A"
        r = keep(visuals.register(ws, project, deneb, "public", ["dataset:either"]))
        check(r["registered"] == "public" and r["report_json"] == "added", f"public register: {r}")
        check(deneb in json.loads(Path(rj).read_text(encoding="utf-8")).get("publicCustomVisuals", []), "publicCustomVisuals not written")
        v = keep(author.add_visual(ws, project, deneb, page, ["'Customer'[Segment]", "[Total Sales]"]))
        check(v["roles"] == {"dataset": 2} and "setup" in v["custom"], f"deneb: {v}")
        r = keep(visuals.register(ws, project, "orgVisualABC", "organizational", ["values:measure"]))
        check(r["visual_type"] == "orgVisualABC_OrgStore", f"org register: {r}")
        v = keep(author.add_visual(ws, project, "orgVisualABC_OrgStore", page, ["[Total Sales]"]))
        check(v["type"] == "orgVisualABC_OrgStore" and v["roles"] == {"values": 1}, f"org visual: {v}")
        keep(visuals.register(ws, project, "observedVis123", "public"))
        refused(author.add_visual, ws, project, "observedVis123", page, ["[Total Sales]"], code="NO_CONTRACT")
        seed = keep(author.add_visual(ws, project, "tableEx", page, ["[Total Sales]"]))
        sp = os.path.join(ws.mirror, seed["files"][0])
        sj = json.loads(Path(sp).read_text(encoding="utf-8"))
        sj["visual"]["visualType"] = "observedVis123"
        sj["visual"]["query"]["queryState"] = {"foo": sj["visual"]["query"]["queryState"]["Values"]}
        Path(sp).write_text(json.dumps(sj, indent=2), encoding="utf-8")
        v = keep(author.add_visual(ws, project, "observedVis123", page, ["foo=[Ship Sales]"]))
        check(v["custom"]["roles_from"] == "observed", f"observed roles: {v}")
        check(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"], "registered custom visuals fail checks")
        pv2 = os.path.join(tmp, "second.pbiviz")
        make_pbiviz(pv2, guid="pbzSecondVisual77")
        keep(visuals.import_pbiviz(ws, project, pv2, "public"))
        text = Path(rj).read_text(encoding="utf-8")
        data = json.loads(text)
        data["publicCustomVisuals"] = [g for g in data["publicCustomVisuals"] if g != "pbzSecondVisual77"]
        Path(rj).write_text(json.dumps(data, indent=2), encoding="utf-8")
        refused(author.add_visual, ws, project, "pbzSecondVisual77", page, ["'Customer'[Segment]", "'Customer'[Name]"],
                code="BAD_REQUEST")
        check("pbzSecondVisual77" not in Path(rj).read_text(encoding="utf-8"), "a refused visual still registered its type")
        v = keep(author.add_visual(ws, project, "pbzSecondVisual77", page, ["[Total Sales]"]))
        check(any(n.startswith("registered pbzSecondVisual77") for n in v["custom"].get("notes", []))
              and "pbzSecondVisual77" in json.loads(Path(rj).read_text(encoding="utf-8"))["publicCustomVisuals"]
              and len(v["files"]) == 2, f"deferred registration: {v}")
        return sj, sp

    def _registration(self):
        sj, sp = self._roles()
        check, keep = self.check, self.keep
        ws, project, rj = self.ws, self.project, self.rj
        sj["visual"]["visualType"] = "mysteryVisual123"
        Path(sp).write_text(json.dumps(sj, indent=2), encoding="utf-8")
        codes = {f["code"] for f in pbircheck.run(project.mirror_report)}
        check("PBIR_VISUAL_TYPE_UNREGISTERED" in codes, f"unregistered type not flagged: {codes}")
        sj["visual"]["visualType"] = "tableEx"
        Path(sp).write_text(json.dumps(sj, indent=2), encoding="utf-8")
        codes = {f["code"] for f in pbircheck.run(project.mirror_report)}
        check("PBIR_ROLE_UNKNOWN" in codes, f"unknown role of a built-in type not flagged: {codes}")
        os.remove(sp)
        os.rmdir(os.path.dirname(sp))
        text = Path(rj).read_text(encoding="utf-8")
        bad = text.replace("orgVisualABC_OrgStore", "orgVisualABC")
        Path(rj).write_text(bad, encoding="utf-8")
        codes = {f["code"] for f in pbircheck.run(project.mirror_report)}
        check("PBIR_ORGSTORE_NAME" in codes, f"org package without suffix not flagged: {codes}")
        Path(rj).write_text(text, encoding="utf-8")
        res = keep(mirror.push(ws, project))
        errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
        check(res["result"] == "PUSHED" and not errs, f"second push: {res.get('result')} {errs}")

    def _commit_protocol(self):
        check, keep = self.check, self.keep
        tmp, ws, project, rj = self.tmp, self.ws, self.project, self.rj
        # A private import is one logical operation across the pending package, the report.json
        # registration and the contract: any failure leaves all three exactly as they were, or
        # raises RECOVERY_REQUIRED naming what could not be restored. Registration writes go
        # through visuals.commit_bytes, the seam the base code also funnels through.
        G2 = "pbzProtoVisual9876543210ZYX"

        def make_pbiviz_v(path, guid, version):
            payload = {"visual": {"guid": guid, "name": "pbzTestVisual", "displayName": "PBZ Test Visual",
                                  "version": version},
                       "apiVersion": "5.11.0",
                       "capabilities": {"dataRoles": [{"name": "category", "kind": "Grouping", "displayName": "Category"}],
                                        "dataViewMappings": [], "objects": {}},
                       "content": {"js": f"var x = '{CANARY_JS}';", "css": "", "iconBase64": ""}}
            manifest = {"visual": payload["visual"], "resources": [{"resourceId": "rId0", "sourceType": 5,
                                                                     "file": f"resources/{guid}.pbiviz.json"}],
                        "version": version}
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("package.json", json.dumps(manifest))
                z.writestr(f"resources/{guid}.pbiviz.json", json.dumps(payload))

        def tree(d):
            out = {}
            for cur, _ds, fs in os.walk(d):
                for f in fs:
                    p = os.path.join(cur, f)
                    with open(p, "rb") as h:
                        out[os.path.relpath(p, d).replace("\\", "/")] = h.read()
            return out

        def rj_bytes():
            with open(rj, "rb") as h:
                return h.read()

        def contract_bytes(guid):
            p = visuals._contract_path(ws, guid)
            if not os.path.isfile(p):
                return None
            with open(p, "rb") as h:
                return h.read()

        def pend_siblings(guid):
            d = os.path.join(ws.private, visuals.PENDING)
            return sorted(n for n in os.listdir(d) if n.startswith(guid)) if os.path.isdir(d) else []

        def attempt(fn, *args, **kw):
            try:
                return ("ok", fn(*args, **kw))
            except PbzError as e:
                return ("pbz", e)
            except Exception as e:  # noqa: BLE001
                return ("err", e)

        pv3 = os.path.join(tmp, "proto.pbiviz")
        make_pbiviz_v(pv3, G2, "1.0.0")
        r = keep(visuals.import_pbiviz(ws, project, pv3, "private"))
        check(r.get("registered") == "private" and r.get("report_json") == "added", f"protocol control import: {r}")
        pend2 = visuals._pending_dir(ws, G2)
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        check(base_contract is not None and set(base_pend) == {"package.json", f"resources/{G2}.pbiviz.json"},
              f"protocol control state: {sorted(base_pend)}")
        pv3b = os.path.join(tmp, "proto2.pbiviz")
        make_pbiviz_v(pv3b, G2, "2.0.0")

        # registration write fails during a first import: nothing may remain, and the
        # exact injected error propagates
        G6 = "pbzProtoRegFail44444444444DD"
        pv6 = os.path.join(tmp, "proto-regfail.pbiviz")
        make_pbiviz_v(pv6, G6, "1.0.0")
        reg_boom = OSError("injected registration failure")
        with patch.object(visuals, "commit_bytes", side_effect=reg_boom):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv6, "private")
        check(kind == "err" and e is reg_boom, f"registration failure propagation: {kind} {e}")
        check(rj_bytes() == base_rj and pend_siblings(G6) == [] and contract_bytes(G6) is None,
              "a failed registration left report.json changed, a pending package or a contract")

        # staging fails midway (entries 'a' and 'a/b' collide): the old package survives.
        # Each fault scenario re-snapshots the G2 state it starts from, so an earlier
        # scenario's residue cannot make a later scenario red.
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        pv3c = os.path.join(tmp, "proto-collide.pbiviz")
        make_pbiviz_v(pv3c, G2, "3.0.0")
        with zipfile.ZipFile(pv3c, "a") as z:
            z.writestr("a", "x")
            z.writestr("a/b", "y")
        kind, e = attempt(visuals.import_pbiviz, ws, project, pv3c, "private", replace=True)
        check(kind in ("err", "pbz"), f"a colliding package imported cleanly: {kind}")
        check(rj_bytes() == base_rj and tree(pend2) == base_pend and contract_bytes(G2) == base_contract,
              "a failed staging changed report.json, the pending package or the contract")
        check(pend_siblings(G2) == [G2], f"staging left residue: {pend_siblings(G2)}")

        # the registration snapshot read fails before any mutation
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        snap_boom = OSError("injected snapshot failure")
        with patch.object(visuals, "_report_json", side_effect=snap_boom):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv3b, "private", replace=True)
        check(kind == "err" and e is snap_boom, f"snapshot failure propagation: {kind} {e}")
        check(rj_bytes() == base_rj and tree(pend2) == base_pend and contract_bytes(G2) == base_contract,
              "a failed snapshot read changed report.json, the pending package or the contract")

        # the install rename fails during a replacement: old package back in place, no residue
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        real_rename = os.rename
        install_boom = OSError("injected install failure")

        def rename_fail_install(src, dst):
            if ".staging-" in src:
                raise install_boom
            return real_rename(src, dst)

        with patch("os.rename", side_effect=rename_fail_install):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv3b, "private", replace=True)
        check(kind == "err" and e is install_boom, f"install failure propagation: {kind} {e}")
        check(tree(pend2) == base_pend and rj_bytes() == base_rj and contract_bytes(G2) == base_contract,
              "a failed install changed the pending package, report.json or the contract")
        check(pend_siblings(G2) == [G2], f"install failure left residue: {pend_siblings(G2)}")

        # install and restore renames both fail: RECOVERY_REQUIRED, backup preserved untouched.
        # Distinct instances per rename, so the chain must name the ORIGINAL (install) failure.
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        install_boom2 = OSError("injected install rename failure")
        restore_boom = OSError("injected restore rename failure")

        def rename_fail_both(src, dst):
            if ".staging-" in src:
                raise install_boom2
            if ".backup-" in src:
                raise restore_boom
            return real_rename(src, dst)

        with patch("os.rename", side_effect=rename_fail_both):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv3b, "private", replace=True)
        sibs = pend_siblings(G2)
        check(kind == "pbz" and e.code == "RECOVERY_REQUIRED", f"double rename failure: {kind} {e}")
        if kind == "pbz":
            check(e.__cause__ is install_boom2,
                  "RECOVERY_REQUIRED is not chained from the original install rename failure")
            backup_path = os.path.join(ws.private, visuals.PENDING, sibs[0]) if sibs else ""
            # pend2 is a prefix of backup_path, so the pending path must be named outside
            # the backup path mention for the check to discriminate.
            check(bool(backup_path) and backup_path in e.detail and pend2 in e.detail.replace(backup_path, ""),
                  f"RECOVERY_REQUIRED does not name both actual paths: {e.detail}")
        check(len(sibs) == 1 and ".backup-" in sibs[0], f"double rename failure siblings: {sibs}")
        if len(sibs) == 1:
            check(tree(os.path.join(ws.private, visuals.PENDING, sibs[0])) == base_pend,
                  "the preserved backup does not hold the previous package byte for byte")
        check(not os.path.isdir(pend2), "the pending dir exists after an unrecoverable swap")
        check(rj_bytes() == base_rj and contract_bytes(G2) == base_contract,
              "an unrecoverable swap changed report.json or the contract")
        # restore the fixture state for the remaining scenarios
        if len(sibs) == 1 and ".backup-" in sibs[0]:
            os.rename(os.path.join(ws.private, visuals.PENDING, sibs[0]), pend2)

        # first import whose install rename fails: no package, registration or contract remains
        G3 = "pbzProtoFirst1111111111111AA"
        pv4 = os.path.join(tmp, "proto-first.pbiviz")
        make_pbiviz_v(pv4, G3, "1.0.0")
        with patch("os.rename", side_effect=rename_fail_install):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv4, "private")
        check(kind == "err" and e is install_boom, f"first-import install failure: {kind} {e}")
        check(pend_siblings(G3) == [] and contract_bytes(G3) is None and G3.encode() not in rj_bytes(),
              "a failed first import left a package, contract or registration behind")

        # report.json changes between the registration snapshot and its commit: the commit
        # refuses, the concurrent bytes survive, the staged package is removed
        G7 = "pbzProtoRace55555555555555EE"
        pv7 = os.path.join(tmp, "proto-race.pbiviz")
        make_pbiviz_v(pv7, G7, "1.0.0")
        race_rj = rj_bytes()
        real_plan_text = getattr(visuals, "_plan_registration_text", None)
        if real_plan_text is None:
            check(False, "visuals._plan_registration_text seam missing (registration is not planned from one snapshot)")
        else:
            def plan_then_race(*args, **kw):
                out = real_plan_text(*args, **kw)
                with open(rj, "ab") as h:
                    h.write(b" ")
                return out

            with patch.object(visuals, "_plan_registration_text", side_effect=plan_then_race):
                kind, e = attempt(visuals.import_pbiviz, ws, project, pv7, "private")
            check(kind == "pbz" and e.code == "RECOVERY_REQUIRED", f"binding race outcome: {kind} {e}")
            check(rj_bytes() == race_rj + b" ", "the binding race overwrote the concurrent report.json edit")
            check(pend_siblings(G7) == [] and contract_bytes(G7) is None,
                  "the binding race left a pending package or a contract")
            with open(rj, "wb") as h:
                h.write(race_rj)

        # the contract save fails after the registration committed, and a concurrent edit makes
        # the registration unrestorable: the package rollback still runs, RECOVERY_REQUIRED
        G8 = "pbzProtoSave66666666666666FF"
        pv8 = os.path.join(tmp, "proto-save.pbiviz")
        make_pbiviz_v(pv8, G8, "1.0.0")
        save_rj = rj_bytes()

        contract_boom = OSError("injected contract failure")

        def save_contract_race(_ws, _c):
            with open(rj, "ab") as h:
                h.write(b" ")
            raise contract_boom

        with patch.object(visuals, "_save_contract", side_effect=save_contract_race):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv8, "private")
        check(kind == "pbz" and e.code == "RECOVERY_REQUIRED", f"contract failure outcome: {kind} {e}")
        if kind == "pbz":
            check(e.__cause__ is contract_boom, "contract-failure RECOVERY_REQUIRED is not chained from the save error")
        check(G8.encode() in rj_bytes() and rj_bytes().endswith(b" "),
              "the unrestorable registration was removed or overwritten")
        check(pend_siblings(G8) == [], "the package rollback was skipped when the registration restore failed")
        check(contract_bytes(G8) is None, "a contract exists even though its save failed")
        with open(rj, "wb") as h:
            h.write(save_rj)

        # replacement whose contract save fails cleanly: the old package is restored, the
        # old contract and report.json are byte-identical, the original error propagates
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        repl_save_boom = OSError("injected replacement contract failure")
        with patch.object(visuals, "_save_contract", side_effect=repl_save_boom):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv3b, "private", replace=True)
        check(kind == "err" and e is repl_save_boom, f"replacement contract failure propagation: {kind} {e}")
        check(tree(pend2) == base_pend and contract_bytes(G2) == base_contract and rj_bytes() == base_rj,
              "a failed replacement contract save changed the package, the contract or report.json")

        # replacement with an old package present but the registration absent from
        # report.json: the registration write IS attempted, and its failure restores
        # the old package, leaving the contract and report.json byte-identical
        data = json.loads(rj_bytes())
        data["resourcePackages"] = [e for e in data.get("resourcePackages", []) if e.get("name") != G2]
        with open(rj, "w", encoding="utf-8") as h:
            h.write(json.dumps(data, indent=2))
        base_rj, base_pend, base_contract = rj_bytes(), tree(pend2), contract_bytes(G2)
        pv3d = os.path.join(tmp, "proto3.pbiviz")
        make_pbiviz_v(pv3d, G2, "3.0.0")
        reg_boom4 = OSError("injected replacement registration failure")
        commit_calls = []

        def commit_fail(ops, **kw):
            commit_calls.append(ops)
            raise reg_boom4

        with patch.object(visuals, "commit_bytes", side_effect=commit_fail):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv3d, "private", replace=True)
        check(kind == "err" and e is reg_boom4, f"replacement registration failure propagation: {kind} {e}")
        check(bool(commit_calls) and str(commit_calls[0][0][1]).endswith("report.json"),
              f"the registration write was never attempted: {commit_calls}")
        check(tree(pend2) == base_pend and contract_bytes(G2) == base_contract and rj_bytes() == base_rj,
              "a failed replacement registration changed the package, the contract or report.json")
        check(pend_siblings(G2) == [G2], f"replacement registration failure left residue: {pend_siblings(G2)}")

        # public register and import: a failed registration write leaves no contract behind
        G4 = "pbzProtoReg222222222222222BB"
        reg_boom2 = OSError("injected registration failure")
        with patch.object(visuals, "commit_bytes", side_effect=reg_boom2):
            kind, e = attempt(visuals.register, ws, project, G4, "public", ["values:measure"])
        check(kind == "err" and e is reg_boom2, f"register failure propagation: {kind} {e}")
        check(contract_bytes(G4) is None and G4.encode() not in rj_bytes(),
              "a failed public register left a contract or a registration behind")
        r = keep(visuals.register(ws, project, G4, "public", ["values:measure"]))
        check(r.get("registered") == "public" and r.get("report_json") == "added", f"register control: {r}")
        G5 = "pbzProtoPub333333333333333CC"
        pv5 = os.path.join(tmp, "proto-pub.pbiviz")
        make_pbiviz_v(pv5, G5, "1.0.0")
        reg_boom3 = OSError("injected registration failure")
        with patch.object(visuals, "commit_bytes", side_effect=reg_boom3):
            kind, e = attempt(visuals.import_pbiviz, ws, project, pv5, "public")
        check(kind == "err" and e is reg_boom3, f"public import failure propagation: {kind} {e}")
        check(contract_bytes(G5) is None and G5.encode() not in rj_bytes(),
              "a failed public import left a contract or a registration behind")
        r = keep(visuals.import_pbiviz(ws, project, pv5, "public"))
        check(r.get("report_json") == "added" and contract_bytes(G5) is not None, f"public import control: {r}")
        # register with a failing contract save and a clean report: the registration is
        # rolled back byte-identically and the original error propagates (not masked)
        G9 = "pbzProtoRegSave77777777777GG"
        reg_rj = rj_bytes()
        reg_save_boom = OSError("injected contract failure")
        with patch.object(visuals, "_save_contract", side_effect=reg_save_boom):
            kind, e = attempt(visuals.register, ws, project, G9, "public", ["values:measure"])
        check(kind == "err" and e is reg_save_boom, f"register contract failure propagation: {kind} {e}")
        check(rj_bytes() == reg_rj and contract_bytes(G9) is None,
              "a failed register contract save left the registration or a contract behind")

    def _privacy_texts(self):
        ws, root = self.ws, self.root
        pending = os.path.join(ws.private, visuals.PENDING)
        yield json.dumps(self.outputs, ensure_ascii=False)
        for base in (ws.mirror, os.path.join(root, ".pbz"), ws.private):
            for cur, dirs, fs in os.walk(base):
                dirs[:] = [d for d in dirs if os.path.join(cur, d) != pending]
                for fn in fs:
                    with open(os.path.join(cur, fn), encoding="utf-8", errors="replace") as h:
                        yield h.read()

    def _privacy_scan(self):
        ws, project = self.ws, self.project
        self.check(os.path.isdir(ws.private), f"ws.private missing: {ws.private}")
        self.check(not privacy_problems(self._privacy_texts()), "custom visual code reached the mirror or an output")
        pulled = mirror.pull(ws, project, rebase=True)

        def post_pull_texts():
            yield json.dumps(pulled)
            yield from self._privacy_texts()

        problems = privacy_problems(post_pull_texts())
        self.check(not os.path.isdir(os.path.join(project.mirror_report, "CustomVisuals")), f"CustomVisuals mirrored: {pulled}")
        return problems

    def test_catalog(self):
        self._fixture()
        self._catalog()

    def test_pbiviz_import(self):
        self._fixture()
        self._pbiviz_import()

    def test_roles(self):
        self._fixture()
        self._roles()

    def test_registration(self):
        self._fixture()
        self._registration()

    def test_commit_protocol(self):
        self._fixture()
        self._commit_protocol()

    def _privacy_scenario(self):
        # Preserve the original complete scenario and its ordered lifecycle.
        self._fixture()
        self._catalog()
        self._pbiviz_import()
        self._registration()
        self._commit_protocol()
        return self._privacy_scan()

    def test_privacy(self):
        self.assertEqual(self._privacy_scenario(), [], "custom visual code reached the mirror or an output after pull")

    def test_post_pull_witness(self):
        real_pull = mirror.pull

        def pull_with_package_code(ws, project, *args, **kwargs):
            result = real_pull(ws, project, *args, **kwargs)
            if kwargs.get("rebase") is True:
                with open(os.path.join(ws.mirror, "post-pull-canary.txt"), "w", encoding="utf-8") as h:
                    h.write(CANARY_JS)
            return result

        with patch.object(mirror, "pull", side_effect=pull_with_package_code):
            problems = self._privacy_scenario()
        self.assertEqual(problems, ["custom visual code reached the mirror or an output"])
        planted = Path(self.ws.mirror, "post-pull-canary.txt")
        self.assertEqual(planted.read_text(encoding="utf-8"), CANARY_JS)
        planted.unlink()
        self.assertEqual(privacy_problems(self._privacy_texts()), [])

    def test_pull_result_witness(self):
        real_pull = mirror.pull

        def pull_with_package_code(ws, project, *args, **kwargs):
            result = real_pull(ws, project, *args, **kwargs)
            if kwargs.get("rebase") is True:
                result["canary"] = CANARY_JS
            return result

        with patch.object(mirror, "pull", side_effect=pull_with_package_code):
            problems = self._privacy_scenario()
        self.assertEqual(problems, ["custom visual code reached the mirror or an output"])
        self.assertEqual(privacy_problems(self._privacy_texts()), [])

    def test_refusal_detail(self):
        def refuse_with_package_code():
            raise common.PbzError("BAD_REQUEST", CANARY_JS)

        self.refused(refuse_with_package_code, code="BAD_REQUEST")
        self.assertIn(CANARY_JS, json.dumps(self.outputs, ensure_ascii=False),
                      "T51-4 witness: refusal detail is missing from the scanned outputs")
        self.assertTrue(privacy_problems([json.dumps(self.outputs, ensure_ascii=False)]))


class VisualCleanupProbeTests(unittest.TestCase):
    def test_source_cleanup(self):
        source = Path(__file__).read_text(encoding="utf-8")
        with self.subTest(clause="no mk" "dtemp"):
            self.assertFalse("mk" "dtemp" in source, "Use TemporaryDirectory for visual fixtures")
        with self.subTest(clause="check_pbircheck_roots uses TemporaryDirectory"):
            self.assertTrue(
                "TemporaryDirectory(" in inspect.getsource(check_pbircheck_roots),
                "check_pbircheck_roots must use TemporaryDirectory",
            )
        with self.subTest(clause="VisualTests fixture uses TemporaryDirectory"):
            self.assertIn("TemporaryDirectory(", inspect.getsource(VisualTests._fixture))
        with self.subTest(clause="no bare open read or write"):
            self.assertNotRegex(source, r"\bopen\s*\([^\n]*\)\s*\.\s*(?:read|write)\s*\(")
        with self.subTest(clause="report_author patch is scoped"):
            self.assertRegex(
                inspect.getsource(VisualTests._fixture),
                r"""enterContext\(\s*patch\.object\(\s*validate,\s*['"]report_author['"]""",
            )
            self.assertNotRegex(source, r"(?m)^\s*validate\.report_author\s*=(?!=)")

    def test_pbircheck_cleanup_on_completion(self):
        temp_root = Path(tempfile.gettempdir())
        before = {path for path in temp_root.glob("pbzvis-pbircheck-*") if path.is_dir()}
        failures = []

        def check(condition, message):
            if not condition:
                failures.append(message)

        check_pbircheck_roots(check)
        after = {path for path in temp_root.glob("pbzvis-pbircheck-*") if path.is_dir()}
        self.assertEqual(failures, [])
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
