"""Visual formatting on the synthetic parity project: typed values from Microsoft's formatting catalog,
container vs visual objects, series and state selectors, bulk edits by type and page, unset cleanup,
refusals (types, members, unknown names, tokens, complex values), the formatting checks in validate,
and a push of the formatted report.

Run: python tests/test_style.py
"""
from __future__ import annotations

import decimal
import json
import os
import sys
import tempfile

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import author, common, layout, mirror, pbircheck, style, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def lit(v: str) -> dict:
    return {"expr": {"Literal": {"Value": v}}}


def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:4]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    tmp = tempfile.mkdtemp(prefix="pbzstyle-")
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    validate.report_author = lambda *a, **k: []  # schema validator needs a Desktop-made report; TOM still runs
    pg = author.add_page(ws, project, "Style Lab")["page"]
    ch = author.add_visual(ws, project, "clusteredColumnChart", pg, ["'Customer'[Segment]", "[Total Sales]"])
    card = author.add_visual(ws, project, "card", pg, ["[Total Sales]"])
    btn = author.add_visual(ws, project, "actionButton", pg, [])
    path = lambda v: os.path.join(ws.mirror, v["files"][0])  # noqa: E731
    load = lambda v: json.load(open(path(v), encoding="utf-8"))["visual"]  # noqa: E731

    # ---------------------------------------------------------------- typed values
    r = style.run(ws, project, pg, ch["id"], sets=[
        "title.text=Sales by segment", "title.fontSize=14", "labels.show=on", "labels.labelDisplayUnits=thousands",
        "labels.labelPrecision=1", "legend.position=top", "dataPoint.fill=theme:2:-25", "container.background.color=#fff",
        "categoryAxis.fontFamily=Segoe UI", "title.alignment=Center"])
    check(len(r["changed"]) == 1 and len(r["changed"][0]["changes"]) == 10, f"set: {r}")
    v = load(ch)
    check(v["visualContainerObjects"]["title"][0]["properties"]["text"] == lit("'Sales by segment'"), "title text")
    check(v["visualContainerObjects"]["title"][0]["properties"]["fontSize"] == lit("14D"), "font size")
    check(v["visualContainerObjects"]["title"][0]["properties"]["alignment"] == lit("'center'"), "alignment")
    check(v["objects"]["labels"][0]["properties"]["show"] == lit("true"), "bool")
    check(v["objects"]["labels"][0]["properties"]["labelDisplayUnits"] == lit("1000D"), "display units")
    check(v["objects"]["labels"][0]["properties"]["labelPrecision"] == lit("1L"), "integer")
    check(v["objects"]["legend"][0]["properties"]["position"] == lit("'Top'"), "enum member case")
    check(v["objects"]["dataPoint"][0]["properties"]["fill"] ==
          {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 2, "Percent": -0.25}}}}}, "theme color shade")
    check(v["visualContainerObjects"]["background"][0]["properties"]["color"] == {"solid": {"color": lit("'#FFFFFF'")}},
          "background resolves to the container, hex normalized")

    # ---------------------------------------------------------------- selectors
    style.run(ws, project, pg, ch["id"], sets=["dataPoint.fill=#118DFF"], series="[Total Sales]")
    entries = load(ch)["objects"]["dataPoint"]
    check(len(entries) == 2 and entries[1]["selector"] == {"metadata": "Sales.Total Sales"}, f"series selector: {entries}")
    style.run(ws, project, pg, btn["id"], sets=["fill.fillColor=#333333"], state="hover")
    check(load(btn)["objects"]["fill"][0]["selector"] == {"id": "hover"}, "state selector")
    refused(style.run, ws, project, pg, btn["id"], sets=["fill.fillColor=#333333"], state="dancing", code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["dataPoint.fill=#111111"], series="[Ship Sales]", code="NOT_FOUND")
    style.run(ws, project, pg, ch["id"], sets=["dataPoint.fill=measure:[Total Sales]"], series="[Total Sales]")
    check(load(ch)["objects"]["dataPoint"][1]["properties"]["fill"]["solid"]["color"]["expr"]["Measure"]["Property"] == "Total Sales",
          "field value color")

    # ---------------------------------------------------------------- show, unset, bulk
    rows = style.run(ws, project, pg, ch["id"], show=True)["formatting"][0]["properties"]
    check({"labels.show = true", "labels.labelDisplayUnits = 1000", "container.title.text = Sales by segment",
           "dataPoint.fill = theme:2:-0.25", "dataPoint.fill [metadata=Sales.Total Sales] = measure:[Total Sales]"} <= set(rows),
          f"show: {rows}")
    r = style.run(ws, project, pg, ch["id"], unsets=["labels.show", "labels.labelDisplayUnits", "labels.labelPrecision",
                                                     "container.background.color"])
    v = load(ch)
    check("labels" not in v["objects"] and "background" not in v["visualContainerObjects"], f"unset cleanup: {v.get('objects')}")
    r = style.run(ws, project, None, None, sets=["labels.show=true"], vtype="clusteredColumnChart")
    check(len(r["changed"]) >= 2, f"report-wide by type: {r}")
    r = style.run(ws, project, pg, None, sets=["labels.show=true", "container.border.show=true"], all_=True)
    kinds = {c["type"]: c["changes"] for c in r["changed"]}
    check(kinds.get("actionButton") == ["container.border.show"] and kinds.get("card") == ["container.border.show"]
          and kinds.get("clusteredColumnChart") == ["labels.show", "container.border.show"], f"page bulk: {r}")
    check({s["type"] for s in r.get("skipped", [])} == {"actionButton", "card"}, f"inapplicable property not reported: {r}")

    # ---------------------------------------------------------------- refusals
    refused(style.run, ws, project, pg, card["id"], sets=["labels.show=true"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["labels.show=maybe"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["legend.position=Sideways"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["labels.colour=#000000"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["title.text=«lit#1»"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["dataPoint.fill=measure:[Nope]"], code="NOT_FOUND")
    refused(style.run, ws, project, pg, ch["id"], sets=["dataPoint.fillRule=x"], code="UNSUPPORTED")
    refused(style.run, ws, project, pg, None, sets=["labels.show=true"], code="BAD_REQUEST")
    refused(style.run, ws, project, pg, "zz-not-a-visual", sets=["labels.show=true"], code="NOT_FOUND")
    try:
        style.run(ws, project, pg, ch["id"], sets=["labels.colour=#000000"])
    except PbzError as e:
        check("labels.color" in e.detail, f"no close match offered: {e.detail}")
    lst = style.list_(ws, project, "KPI", "indicator")
    check(lst["type"] == "kpi" and lst["visual"]["showIcon"] == "bool", f"list: {lst}")
    check("title" in style.list_(ws, project, "card")["container_objects"], "container objects not listed")

    # ---------------------------------------------------------------- exact numbers (direct encode, no model)
    def integer_refused(raw, detail):
        try:
            style.encode("integer", raw, None)
            check(False, f"integer encode {raw} should fail with BAD_REQUEST")
        except PbzError as e:
            check(e.code == "BAD_REQUEST" and e.detail == detail,
                  f"integer encode {raw}: {e.code} {e.detail} (want BAD_REQUEST, {detail})")

    check(style.encode("integer", "9007199254740993", None) == lit("9007199254740993L"), "integer encode keeps 2^53+1 exact")
    check(style.encode("integer", "9007199254740992", None) == lit("9007199254740992L"), "integer encode 2^53 control")
    check(style.encode("integer", "5.0", None) == lit("5L"), "integer encode accepts 5.0")
    check(style.encode("integer", "9223372036854775807", None) == lit("9223372036854775807L"),
          "integer encode Int64 max exact")
    check(style.encode("integer", "-9223372036854775808", None) == lit("-9223372036854775808L"),
          "integer encode Int64 min exact")
    # The first three are accepted on the base (rounded through float); the rest are refused before and after.
    for raw in ("9223372036854775808", "-9223372036854775809", "5.0000000000000001", "1e999", "1e5000", "5.5", "1__2"):
        refused(style.encode, "integer", raw=raw, model=None, code="BAD_REQUEST")
    check(style.encode("integer", "0e99999999999999999999999999", None) == lit("0L"), "integer encode extreme zero")
    # Nonzero values that float underflows to zero are refused, never emitted as 0L.
    for raw in ("1e-99999999999999999999999999", "-1e-99999999999999999999999999"):
        integer_refused(raw, f"{raw} is out of range for a whole number")
    refused(style.encode, "integer", raw="1e-400", model=None, code="BAD_REQUEST")
    integer_refused("inf", "inf is not a whole number")
    with decimal.localcontext() as ctx:  # a caller context with the InvalidOperation trap off changes nothing
        ctx.traps[decimal.InvalidOperation] = False
        check(style.encode("integer", "0e99999999999999999999999999", None) == lit("0L"),
              "integer encode extreme zero (InvalidOperation trap off)")
        raw = "1e-99999999999999999999999999"
        integer_refused(raw, f"{raw} is out of range for a whole number")
    for raw in ("nan", "inf", "-inf", "1e999"):
        refused(style.encode, "numeric", raw=raw, model=None, code="BAD_REQUEST")

    # ---------------------------------------------------------------- checks and push
    check(not pbircheck.run(project.mirror_report), f"formatted report fails checks: {pbircheck.run(project.mirror_report)}")
    doc = json.load(open(path(card), encoding="utf-8"))
    saved = json.dumps(doc, indent=2)
    doc["visual"].setdefault("objects", {})["wobble"] = [{"properties": {"x": lit("true")}}]
    doc["visual"]["objects"]["labels"] = [{"properties": {"fontSize": lit("'big'"), "glow": lit("true")}}]
    open(path(card), "w", encoding="utf-8").write(json.dumps(doc, indent=2))
    codes = {f["code"] for f in pbircheck.run(project.mirror_report)}
    check({"PBIR_OBJECT_UNKNOWN", "PBIR_PROPERTY_UNKNOWN", "PBIR_PROPERTY_VALUE"} <= codes, f"formatting checks: {codes}")
    open(path(card), "w", encoding="utf-8").write(saved)
    res = mirror.push(ws, project)
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    check(res["result"] == "PUSHED" and not errs, f"push: {res.get('result')} {errs}")


    # ---------------------------------------------------------------- PKG-N-16: unmodeled version is readable
    # v_opaque declares visualContainer 2.99.0, a version this build has no model for. It is an ordinary
    # readable visual: style shows it, refuses a catalog miss the way it would for a 2.10.0 table, and a
    # page sweep writes to it. Every expectation below is the outcome for the identical body at 2.10.0
    # (base code, read from style.run/_show/targets): show yields one formatting row set for the visual
    # with no properties (objects is empty), labels.show refuses with BAD_REQUEST "table has no
    # formatting property labels.show", and the container.border.show sweep changes the visual.
    # v_broken, v_missing and zz-absent are controls and stay NOT_FOUND.
    tmp2 = tempfile.mkdtemp(prefix="pbzstyle-n02-")
    root2 = os.path.join(tmp2, "ws")
    test_parity.build(root2)
    schema = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"
    vdir = os.path.join(root2, "Parity.Report", "definition", "pages", "p1", "visuals")

    def put(vid, doc):
        d = os.path.join(vdir, vid)
        os.makedirs(d, exist_ok=True)
        if doc is not None:
            with open(os.path.join(d, "visual.json"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps(doc, indent=2))

    put("v_opaque", {"$schema": f"{schema}/visualContainer/2.99.0/schema.json", "name": "v_opaque",
                     "position": {"x": 10, "y": 20, "z": 0, "width": 300, "height": 200},
                     "visual": {"visualType": "table", "objects": {}}})
    put("v_broken", {"$schema": f"{schema}/visualContainer/2.4.0/schema.json", "name": "wrongname"})
    put("v_missing", None)
    ws2 = common.Workspace(root2)
    ws2.private = os.path.join(tmp2, "private")
    project2 = ws2.project()
    mirror.pull(ws2, project2)
    lab = {v["id"]: v["label"] for v in layout.run(ws2, project2, page="p1")["pages"][0]["visuals"]}
    for ref in ("v_opaque", lab.get("v_opaque")):
        try:
            shown = style.run(ws2, project2, "p1", ref, show=True).get("formatting")
        except PbzError as e:
            check(False, f"N-16 style: show {ref} on the unmodeled-version visual refused: {e.code} {e.detail}")
            continue
        check(isinstance(shown, list) and len(shown) == 1 and shown[0].get("visual") == "v_opaque"
              and shown[0].get("type") == "table" and shown[0].get("label") == lab.get("v_opaque")
              and shown[0].get("properties") == [],
              f"N-16 style: show {ref} does not cover the unmodeled-version visual: {shown}")
    mpath = os.path.join(project2.mirror_report, "definition", "pages", "p1", "visuals", "v_opaque", "visual.json")
    before_bytes = open(mpath, "rb").read()
    refused(style.run, ws2, project2, "p1", "v_opaque", sets=["labels.show=true"], code="BAD_REQUEST")
    check(open(mpath, "rb").read() == before_bytes, "N-16 style: a refused set wrote to the readable visual")
    r = style.run(ws2, project2, "p1", None, sets=["container.border.show=true"], all_=True)
    check(bool(r["changed"]), f"N-16 style: the page sweep changed nothing readable: {r}")
    check(any(c.get("visual") == "v_opaque" for c in r["changed"]),
          f"N-16 style: the page sweep skipped the unmodeled-version visual: {r}")
    check(open(mpath, "rb").read() != before_bytes, "N-16 style: the page sweep did not write to the readable visual")
    refused(style.run, ws2, project2, "p1", "v_broken", show=True, code="NOT_FOUND")
    refused(style.run, ws2, project2, "p1", "v_missing", show=True, code="NOT_FOUND")
    refused(style.run, ws2, project2, "p1", "zz-absent", show=True, code="NOT_FOUND")

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
