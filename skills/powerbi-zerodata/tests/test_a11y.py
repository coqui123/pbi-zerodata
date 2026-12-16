"""Accessibility audit, tab-order fix and phone layout on the synthetic parity project: alt text
(missing, token-only, too long, set through `pbz style`), hidden titles, reading-order tab order
with duplicates and hidden visuals, small fonts typed by the formatting catalog, WCAG contrast of
static colors, the no-phone-layout note, mobile.json placement / repositioning / removal, and a push.

Run: python tests/test_a11y.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import a11y, author, common, mirror, pbircheck, style, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def lit(v: str) -> dict:
    return {"expr": {"Literal": {"Value": v}}}


def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    td = tempfile.mkdtemp(prefix="pbz-a11y-order-")
    try:
        report = os.path.join(td, "pbz-workspace", "Sales.Report")
        pages = os.path.join(report, "definition", "pages")
        outside = os.path.join(td, "outside", "Other.Report", "definition", "pages", "Secret")
        os.makedirs(pages)
        os.makedirs(outside)
        with open(os.path.join(outside, "page.json"), "w", encoding="utf-8") as handle:
            handle.write('{"displayName":"OUTSIDE"}')
        pid = os.path.relpath(outside, pages)
        with open(os.path.join(pages, "pages.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"pageOrder": [pid]}))
        from types import SimpleNamespace
        got = a11y._pages(SimpleNamespace(mirror_report=report))
        check(not any(item[1] == "OUTSIDE" for item in got), f"pageOrder .. left the mirror: {got}")
    finally:
        import shutil
        shutil.rmtree(td, ignore_errors=True)

    # ------------------------------------------------- malformed documents (PKG-N-05)
    # Synthetic mirrors: a malformed JSON value must not crash the read-only
    # audit. Each case collects its exception as a named failure so the red
    # witness lists every guard crash instead of aborting main().
    def synth_write(path, doc):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(doc if isinstance(doc, str) else json.dumps(doc) + "\n")

    def synth_card(**over):
        doc = {"name": "card1",
               "position": {"x": 0, "y": 0, "width": 200, "height": 100, "tabOrder": 0},
               "visual": {"visualType": "card"}}
        doc.update(over)
        return doc

    def synth(pages_json, page_docs=None, visual_docs=None, mobile_docs=None):
        root = tempfile.mkdtemp(prefix="pbz-a11y-synth-")
        ws2 = common.Workspace(root)
        synth_write(os.path.join(root, "Mini.pbip"), "{}")
        project2 = common.Project(ws2, "Mini")
        pages_dir = os.path.join(project2.mirror_report, "definition", "pages")
        synth_write(os.path.join(pages_dir, "pages.json"), pages_json)
        for pid in ("PageA", "PageB", "PageC"):
            if pid == "PageC" and not (page_docs and pid in page_docs):
                continue
            page_doc = (page_docs or {}).get(
                pid, {"name": pid, "displayName": pid, "width": 1280, "height": 720})
            synth_write(os.path.join(pages_dir, pid, "page.json"), page_doc)
            visual_doc = (visual_docs or {}).get(pid, synth_card())
            synth_write(os.path.join(pages_dir, pid, "visuals", "card1", "visual.json"),
                        visual_doc)
            if mobile_docs and pid in mobile_docs:
                synth_write(os.path.join(pages_dir, pid, "visuals", "card1", "mobile.json"),
                            mobile_docs[pid])
        return ws2, project2

    def synth_case(name, fn):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - collected as a named failure
            fails.append(f"{name}: {type(exc).__name__}: {exc}")

    def synth_audit(pages_json, **kw):
        ws2, project2 = synth(pages_json, **kw)
        return a11y.audit(ws2, project2)

    valid = synth_audit({"pageOrder": ["PageA", "PageB"]})

    def case_page_order_int():
        got = synth_audit({"pageOrder": 5})
        check(got == valid, f"int pageOrder audit differs from valid: {got['summary']}")
    synth_case("pageOrder int", case_page_order_int)

    def case_pages_json_list():
        got = synth_audit(["PageA"])
        check(got == valid, f"list pages.json audit differs from valid: {got['summary']}")
    synth_case("pages.json list", case_pages_json_list)

    def case_page_json_list():
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          page_docs={"PageB": ["PageB"]})
        check(got["pages"] == 1 and got["visuals"] == 1,
              f"list page.json not skipped: pages={got['pages']} visuals={got['visuals']}")
        check(all(f["page"] == "PageA" for f in got["findings"]),
              "list page.json: findings from the skipped page remain")
    synth_case("page.json list", case_page_json_list)

    def case_visual_json_list():
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": ["card1"]})
        check(got["pages"] == 2 and got["visuals"] == 1,
              f"list visual.json not skipped: pages={got['pages']} visuals={got['visuals']}")
        check(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageA"
                  for f in got["findings"]),
              "list visual.json: PageA findings lost")
    synth_case("visual.json list", case_visual_json_list)

    def case_page_binding_int():
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          page_docs={"PageA": {"name": "PageA", "displayName": "PageA",
                                               "width": 1280, "height": 720,
                                               "pageBinding": 5}})
        check(got == valid, f"int pageBinding audit differs from valid: {got['summary']}")
    synth_case("pageBinding int", case_page_binding_int)

    def title_case(title):
        card = synth_card()
        card["visual"]["visualContainerObjects"] = {"title": title}
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageA": card})
        check(not any(f["code"] == "A11Y_TITLE_HIDDEN" for f in got["findings"]),
              "malformed title produced A11Y_TITLE_HIDDEN")
        check(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageA"
                  for f in got["findings"]),
              "malformed title: alt-text finding lost")
    synth_case("title entry int", lambda: title_case([5]))
    synth_case("title properties int", lambda: title_case([{"properties": 5}]))

    def visual_type_case(vt):
        card = synth_card()
        card["visual"]["visualType"] = vt
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": card})
        check(got["visuals"] == 2, f"unhashable visualType not counted: {got['visuals']}")
        check(not any(f["page"] == "PageB" and f["code"].startswith("A11Y_ALT_TEXT")
                      for f in got["findings"]),
              "unhashable visualType produced data-visual findings")
    synth_case("visualType list", lambda: visual_type_case(["card"]))
    synth_case("visualType dict", lambda: visual_type_case({"t": "card"}))

    def parent_group_case(group):
        card = synth_card(parentGroupName=group)
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": card})
        check(got == valid, f"unhashable parentGroupName differs from ungrouped: {got['summary']}")
    synth_case("parentGroupName list", lambda: parent_group_case(["G"]))
    synth_case("parentGroupName dict", lambda: parent_group_case({"id": "G"}))

    def case_valid_order_control():
        got = synth_audit({"pageOrder": ["PageB", "PageA"]})
        order = [f["page"] for f in got["findings"]
                 if f["code"] == "A11Y_ALT_TEXT_MISSING"]
        check(order == ["PageB", "PageA"], f"valid pageOrder not followed: {order}")
    synth_case("valid pageOrder control", case_valid_order_control)

    def case_string_page_order_control():
        got = synth_audit({"pageOrder": "PageBPageA"})
        check(got == valid, f"string pageOrder differs from directory order: {got['summary']}")
    synth_case("string pageOrder control", case_string_page_order_control)

    def case_dict_page_order_declared():
        got = synth_audit({"pageOrder": {"PageB": 1, "PageA": 1}})
        check(got == valid,
              f"dict pageOrder not normalized to directory order: {got['summary']}")
    synth_case("dict pageOrder normalization", case_dict_page_order_declared)

    def case_repeated_page_id_declared():
        root = tempfile.mkdtemp(prefix="pbz-a11y-synth-")
        ws2 = common.Workspace(root)
        synth_write(os.path.join(root, "Mini.pbip"), "{}")
        project2 = common.Project(ws2, "Mini")
        pages_dir = os.path.join(project2.mirror_report, "definition", "pages")
        synth_write(os.path.join(pages_dir, "pages.json"), {"pageOrder": "AA"})
        synth_write(os.path.join(pages_dir, "A", "page.json"),
                    {"name": "A", "displayName": "A", "width": 1280, "height": 720})
        synth_write(os.path.join(pages_dir, "A", "visuals", "card1", "visual.json"),
                    synth_card())
        got = a11y.audit(ws2, project2)
        synth_write(os.path.join(pages_dir, "pages.json"), {"pageOrder": ["A"]})
        want = a11y.audit(ws2, project2)
        check(got == want and got["pages"] == 1 and got["visuals"] == 1,
              f"repeated page id audited more than once: pages={got['pages']} "
              f"visuals={got['visuals']} summary={got['summary']}")
    synth_case("repeated single-character page id", case_repeated_page_id_declared)

    def case_int_visual_type_control():
        card = synth_card()
        card["visual"]["visualType"] = 5
        got = synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": card})
        check(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageB"
                  for f in got["findings"]),
              "int visualType lost its alt-text finding")
    synth_case("int visualType control", case_int_visual_type_control)

    def mobile_case(pages_json, **kw):
        ws2, project2 = synth(pages_json, **kw)
        out = a11y.mobile(ws2, project2, "PageA", "all")
        written = os.path.join(project2.mirror_report, "definition", "pages", "PageA",
                               "visuals", "card1", "mobile.json")
        check(os.path.isfile(written) and out["placed"],
              f"mobile placement wrote nothing: {out}")
    synth_case("mobile int pageOrder", lambda: mobile_case({"pageOrder": 5}))
    synth_case("mobile list page.json on non-target page",
               lambda: mobile_case({"pageOrder": ["PageA", "PageB"]},
                                   page_docs={"PageB": ["PageB"]}))
    synth_case("mobile list visual.json on non-target page",
               lambda: mobile_case({"pageOrder": ["PageA", "PageB"]},
                                   visual_docs={"PageB": ["card1"]}))

    def case_mobile_schema_tie():
        schema = ("https://developer.microsoft.com/json-schemas/fabric/item/report/"
                  "definition/visualContainerMobileState/{}/schema.json")
        ws2, project2 = synth(
            {"pageOrder": {"PageB": 1, "PageA": 1}},
            page_docs={"PageA": {"name": "PageA", "displayName": "PageA",
                                 "width": 1280, "height": 720},
                       "PageB": {"name": "PageB", "displayName": "PageB",
                                 "width": 1280, "height": 720},
                       "PageC": {"name": "PageC", "displayName": "PageC",
                                 "width": 1280, "height": 720}},
            mobile_docs={"PageA": {"$schema": schema.format("2.0.0"),
                                   "position": {"x": 0, "y": 0, "width": 320, "height": 100}},
                         "PageB": {"$schema": schema.format("2.1.0"),
                                   "position": {"x": 0, "y": 0, "width": 320, "height": 100}}})
        a11y.mobile(ws2, project2, "PageC", "all")
        written = os.path.join(project2.mirror_report, "definition", "pages", "PageC",
                               "visuals", "card1", "mobile.json")
        with open(written, encoding="utf-8") as handle:
            got_schema = json.load(handle)["$schema"]
        check(got_schema == schema.format("2.0.0"),
              f"mobile schema tie wrote {got_schema}, want the 2.0.0 schema")
    synth_case("mobile schema tie", case_mobile_schema_tie)


    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    tmp = tempfile.mkdtemp(prefix="pbza11y-")
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    validate.report_author = lambda *a, **k: []
    pg = author.add_page(ws, project, "A11y Lab")["page"]
    ch = author.add_visual(ws, project, "clusteredColumnChart", pg, ["'Customer'[Segment]", "[Total Sales]"], pos="20,20,400,300")
    card = author.add_visual(ws, project, "card", pg, ["[Total Sales]"], pos="440,20,200,120")
    tb = author.add_visual(ws, project, "tableEx", pg, ["'Customer'[Name]", "[Total Sales]"], pos="20,340,620,300")
    txt = author.add_visual(ws, project, "textbox", pg, [], text="Notes", pos="660,20,200,60")
    path = lambda v: os.path.join(ws.mirror, v["files"][0])  # noqa: E731

    def codes(vid=None):
        return {f["code"] for f in a11y.audit(ws, project, pg)["findings"] if vid is None or f["visual"] == vid}

    # ---------------------------------------------------------------- alt text and titles
    r = a11y.audit(ws, project, pg)
    missing = {f["visual"] for f in r["findings"] if f["code"] == "A11Y_ALT_TEXT_MISSING"}
    check(missing == {ch["id"], card["id"], tb["id"]}, f"alt text missing on data visuals only: {missing}")
    check(all("container.general.altText" in f.get("hint", "") for f in r["findings"] if f["code"] == "A11Y_ALT_TEXT_MISSING"),
          "alt-text hint")
    style.run(ws, project, pg, ch["id"], sets=["container.general.altText=Sales by customer segment"])
    gen = json.load(open(path(ch), encoding="utf-8"))["visual"]["visualContainerObjects"]["general"]
    check(gen[0]["properties"]["altText"] == lit("'Sales by customer segment'"), f"style sets alt text: {gen}")
    check("A11Y_ALT_TEXT_MISSING" not in codes(ch["id"]), "alt text set through pbz style still reported")
    doc = json.load(open(path(card), encoding="utf-8"))
    doc["visual"].setdefault("visualContainerObjects", {})["general"] = [{"properties": {"altText": lit("«lit#3»")}}]
    json.dump(doc, open(path(card), "w", encoding="utf-8"), indent=2)
    check("A11Y_ALT_TEXT_TOKEN" in codes(card["id"]), "token-only alt text not flagged")
    style.run(ws, project, pg, tb["id"], sets=["container.general.altText=" + "x" * 300])
    check("A11Y_ALT_TEXT_LONG" in codes(tb["id"]), "long alt text not flagged")
    style.run(ws, project, pg, tb["id"], sets=["container.general.altText=Customers and their sales", "container.title.show=false"])
    check("A11Y_TITLE_HIDDEN" in codes(tb["id"]), "hidden title not flagged")

    # ---------------------------------------------------------------- fonts and contrast
    style.run(ws, project, pg, ch["id"], sets=["labels.fontSize=6", "container.title.fontSize=14"])
    small = [f for f in a11y.audit(ws, project, pg)["findings"] if f["code"] == "A11Y_SMALL_FONT"]
    check(len(small) == 1 and "labels.fontSize" in small[0]["message"], f"small font: {small}")
    style.run(ws, project, pg, ch["id"], sets=["container.title.fontColor=#777777", "container.title.background=#888888"])
    check("A11Y_LOW_CONTRAST" in codes(ch["id"]), "low contrast title not flagged")
    style.run(ws, project, pg, ch["id"], sets=["container.title.fontColor=#000000", "container.title.background=#FFFFFF"])
    check("A11Y_LOW_CONTRAST" not in codes(ch["id"]), "black on white flagged")
    check(round(a11y.contrast("000000", "FFFFFF"), 1) == 21.0 and round(a11y.contrast("777777", "FFFFFF"), 2) == 4.48,
          "WCAG ratio formula")

    # ---------------------------------------------------------------- tab order
    order = [ch["id"], card["id"], txt["id"], tb["id"]]  # reading order: top row left to right, then the table
    check(a11y.reading_order(a11y._visuals(os.path.dirname(os.path.dirname(os.path.dirname(path(ch)))))) == order,
          "reading order")
    for i, v in enumerate((tb, txt, card, ch)):  # reversed keyboard order
        d = json.load(open(path(v), encoding="utf-8"))
        d["position"]["tabOrder"] = i * 10
        json.dump(d, open(path(v), "w", encoding="utf-8"), indent=2)
    check("A11Y_TAB_ORDER" in codes(), "wrong keyboard order not flagged")
    d = json.load(open(path(card), encoding="utf-8"))
    d["position"]["tabOrder"] = 0
    json.dump(d, open(path(card), "w", encoding="utf-8"), indent=2)
    check("A11Y_TAB_ORDER_DUPLICATE" in codes(), "duplicate tab order not flagged")
    r = a11y.fix_tab_order(ws, project, pg)
    check(r["order"] == order and r["changed"], f"fix tab order: {r}")
    check(not {"A11Y_TAB_ORDER", "A11Y_TAB_ORDER_DUPLICATE"} & codes(), "tab order still flagged after the fix")
    check(a11y.fix_tab_order(ws, project, pg)["changed"] == [], "tab order fix is not idempotent")
    d = json.load(open(path(txt), encoding="utf-8"))
    d["isHidden"] = True
    json.dump(d, open(path(txt), "w", encoding="utf-8"), indent=2)
    check("A11Y_HIDDEN_IN_TAB_ORDER" in codes(txt["id"]), "hidden visual in tab order not noted")
    check(a11y.fix_tab_order(ws, project, pg)["order"][-1] == txt["id"], "hidden visuals go last")

    # ---------------------------------------------------------------- phone layout
    check("A11Y_NO_MOBILE_LAYOUT" in codes(), "missing phone layout not noted")
    r = a11y.mobile(ws, project, pg, "all")
    placed = {p["visual"]: p["box"] for p in r["placed"]}
    check(set(placed) == {ch["id"], card["id"], tb["id"]} and all(b[2] == a11y.PHONE_WIDTH for b in placed.values()),
          f"phone layout of the page: {r}")
    mj = json.load(open(os.path.join(os.path.dirname(path(ch)), "mobile.json"), encoding="utf-8"))
    check(mj["$schema"].startswith(a11y.MOBILE_SCHEMA + "/") and set(mj["position"]) >= {"x", "y", "width", "height"},
          f"mobile.json shape: {mj}")
    ys = sorted(b[1] for b in placed.values())
    check(ys[0] == 0 and all(b > a for a, b in zip(ys, ys[1:])), f"stacked placement: {ys}")
    check("A11Y_NO_MOBILE_LAYOUT" not in codes(), "phone layout still reported missing")
    r = a11y.mobile(ws, project, pg, card["id"], pos="10,500,150,90")
    mj = json.load(open(os.path.join(os.path.dirname(path(card)), "mobile.json"), encoding="utf-8"))
    check(mj["position"]["x"] == 10 and mj["position"]["width"] == 150, f"explicit phone position: {mj}")
    refused(a11y.mobile, ws, project, pg, card["id"], pos="10,500,-1,90", code="BAD_REQUEST")
    refused(a11y.mobile, ws, project, pg, "all", pos="0,0,10,10", code="BAD_REQUEST")
    refused(a11y.mobile, ws, project, pg, "nope", code="NOT_FOUND")
    r = a11y.mobile(ws, project, pg, card["id"], remove=True)
    check(r["removed"] == [card["id"]] and not os.path.exists(os.path.join(os.path.dirname(path(card)), "mobile.json")),
          f"remove phone position: {r}")
    check(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"], "a11y edits fail PBIR checks")
    style.run(ws, project, pg, card["id"], sets=["container.general.altText=Total sales"])  # the planted token is not in the map
    res = mirror.push(ws, project)
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    check(res["result"] == "PUSHED" and not errs, f"push: {res.get('result')} {errs}")
    real = os.path.join(project.report_dir, os.path.relpath(os.path.dirname(path(ch)), project.mirror_report), "mobile.json")
    check(os.path.exists(real), "mobile.json not pushed to the real report")

    # A-a11y-1: reading_order() must be total (a permutation of its input).
    def vis(vid, group, y, x=0):
        return {"id": vid, "group": group, "pos": {"x": x, "y": y}}

    got = a11y.reading_order([vis("R", None, 0), vis("A", "B", 100), vis("B", "A", 200)])
    check(got == ["R", "A", "B"], f"reading order omits a parent cycle: {got}")
    got = a11y.reading_order([vis("X", "X", 0)])
    check(got == ["X"], f"reading order omits a self-grouped visual: {got}")
    chain = [vis(f"G{i}", f"G{i - 1}" if i > 1 else None, (i - 1) * 100) for i in range(1, 11)]
    chain.append(vis("L", "G10", 1000))
    got = a11y.reading_order(chain)
    check(got == [f"G{i}" for i in range(1, 11)] + ["L"], f"reading order stops at a depth cap: {got}")
    grouped = [vis("root", None, 0), vis("grp", None, 100), vis("m1", "grp", 200), vis("m2", "grp", 300)]
    got = a11y.reading_order(grouped)
    check(got == ["root", "grp", "m1", "m2"], f"reading order changed for a complete grouping: {got}")
    got = a11y.reading_order([vis("orphan", "ghost", 0), vis("plain", None, 100)])
    check(got == ["orphan", "plain"], f"a visual naming a nonexistent parent is not a root: {got}")
    flat = [vis("b", None, 0, x=50), vis("a", None, 10, x=10), vis("c", None, 100, x=0)]
    got = a11y.reading_order(flat)
    check(got == ["a", "b", "c"], f"row tolerance or left-to-right order changed: {got}")
    pinned = [vis("R", None, 0), vis("A", "B", 100), vis("X", "X", 200), vis("C", "A", 300), vis("B", "A", 400)]
    got = a11y.reading_order(pinned)
    check(got == ["R", "A", "C", "B", "X"], f"leftover pass order is not start-then-pre-order: {got}")

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
