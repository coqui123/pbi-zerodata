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

    # ---------------------------------------------------------------- PKG-N-17: ambiguous entries, $schema spelling
    # More than one formatting entry matching the requested selector is refused (REFUSED) for a set, an
    # unset, a series selector and the page canvas, and nothing is written. A page sweep skips the
    # ambiguous property and still commits the visual's other changes. A style write keeps the raw
    # spelling of the $schema string the file declares.
    tmp3 = tempfile.mkdtemp(prefix="pbzstyle-n17-")
    root3 = os.path.join(tmp3, "ws")
    test_parity.build(root3)
    vdir3 = os.path.join(root3, "Parity.Report", "definition", "pages", "p1", "visuals")

    def put3(vid, doc):
        os.makedirs(os.path.join(vdir3, vid), exist_ok=True)
        with open(os.path.join(vdir3, vid, "visual.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc, indent=2))

    def table_doc(name, headers):
        return {"$schema": f"{schema}/visualContainer/2.10.0/schema.json", "name": name,
                "position": {"x": 10, "y": 20, "z": 0, "width": 300, "height": 200},
                "visual": {"visualType": "tableEx",
                           "query": {"queryState": {"Values": {"projections": [
                               {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Total Sales"}},
                                "queryRef": "Sales.Total Sales"}]}}},
                           "objects": {"columnHeaders": headers}}}

    amb = [{"properties": {"wordWrap": lit("true")}}, {"properties": {"wordWrap": lit("false")}}]
    put3("v_amb", table_doc("v_amb", amb))
    put3("v_series", table_doc("v_series", [{"selector": {"metadata": "Sales.Total Sales"},
                                             "properties": {"wordWrap": lit("true")}} for _ in range(2)]))
    put3("v_clean", table_doc("v_clean", [{"properties": {"wordWrap": lit("true")}}]))
    put3("v_esc", table_doc("v_esc", [{"properties": {"wordWrap": lit("true")}}]))
    ws3 = common.Workspace(root3)
    ws3.private = os.path.join(tmp3, "private")
    project3 = ws3.project()
    mirror.pull(ws3, project3)
    grow = ["columnHeaders.columnAdjustment=growToFit"]

    def vpath(vid):
        return os.path.join(project3.mirror_report, "definition", "pages", "p1", "visuals", vid, "visual.json")

    def objects(vid):
        return json.load(open(vpath(vid), encoding="utf-8"))["visual"]["objects"]

    before_bytes = open(vpath("v_amb"), "rb").read()
    refused(style.run, ws3, project3, "p1", "v_amb", sets=grow, code="REFUSED")
    check(open(vpath("v_amb"), "rb").read() == before_bytes, "N-17 case 10: a refused ambiguous set wrote to the visual")
    before_bytes = open(vpath("v_amb"), "rb").read()
    refused(style.run, ws3, project3, "p1", "v_amb", unsets=["columnHeaders.wordWrap"], code="REFUSED")
    check(open(vpath("v_amb"), "rb").read() == before_bytes,
          "N-17 case 11: a refused ambiguous unset wrote to the visual")
    before_bytes = open(vpath("v_series"), "rb").read()
    refused(style.run, ws3, project3, "p1", "v_series", sets=grow, series="[Total Sales]", code="REFUSED")
    check(open(vpath("v_series"), "rb").read() == before_bytes,
          "N-17 case 12: a refused ambiguous series set wrote to the visual")

    before_bytes = open(vpath("v_amb"), "rb").read()
    r = style.run(ws3, project3, "p1", None, sets=grow, all_=True)
    clean = [e for e in objects("v_clean")["columnHeaders"] if not e.get("selector")]
    check(any(c["visual"] == "v_clean" for c in r["changed"]) and len(clean) == 1
          and clean[0]["properties"].get("columnAdjustment") == lit("'growToFit'"),
          f"N-17 case 13: the sweep did not set growToFit on the unambiguous visual: {r}")
    reasons = {s["visual"]: s for s in r.get("skipped", [])}.get("v_amb", {}).get("reasons", [])
    check(len(reasons) == 1 and "entries match" in reasons[0],
          f"N-17 case 13: the sweep did not skip the ambiguous visual with one reason: {r}")
    check(open(vpath("v_amb"), "rb").read() == before_bytes, "N-17 case 13: the sweep wrote to the ambiguous visual")
    r2 = style.run(ws3, project3, "p1", None, sets=["values.fontSize=12", *grow], all_=True)
    amb_objects = objects("v_amb")
    check(any("fontSize" in (e.get("properties") or {}) for e in amb_objects.get("values", [])),
          f"N-17 case 13: the second sweep did not commit values.fontSize to the ambiguous visual: {amb_objects}")
    check(amb_objects.get("columnHeaders") == amb,
          f"N-17 case 13: the ambiguous columnHeaders entries changed: {amb_objects.get('columnHeaders')}")
    reasons = {s["visual"]: s for s in r2.get("skipped", [])}.get("v_amb", {}).get("reasons", [])
    check(any("entries match" in reason for reason in reasons),
          f"N-17 case 13: the second sweep did not report the ambiguous visual: {r2}")

    # "background.color" is _canvas_key's ("background", "color"): page.json objects.background.
    pj = os.path.join(project3.mirror_report, "definition", "pages", "p1", "page.json")
    pdoc = json.load(open(pj, encoding="utf-8"))
    pdoc.setdefault("objects", {})["background"] = [
        {"properties": {"color": {"solid": {"color": lit("'#000000'")}}}},
        {"properties": {"color": {"solid": {"color": lit("'#111111'")}}}}]
    with open(pj, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(pdoc, indent=2))
    before_bytes = open(pj, "rb").read()
    refused(style.run_canvas, ws3, project3, "p1", sets=["background.color=#112233"], code="REFUSED")
    check(open(pj, "rb").read() == before_bytes, "N-17 case 14: a refused ambiguous canvas set wrote to page.json")

    helper = getattr(style, "_preserve_schema_spelling", None)
    check(helper is not None, "N-17 case 15: style._preserve_schema_spelling exists")
    if helper is not None:
        src = '{"$schema": "https:\\/\\/example.com\\/x\\/schema.json", "a": 1}'
        ser = '{"$schema": "https://example.com/x/schema.json", "a": 1}'
        dup = '{"$schema": "https:\\/\\/example.com\\/x\\/schema.json", "$schema": "https://example.com/x/schema.json"}'
        other = '{"$schema": "https://other.example.com/y", "a": 1}'
        check(helper(src, ser) == src, "N-17 case 15: the helper splices the escaped literal")
        check(helper('{"a": 1}', ser) == ser, "N-17 case 15: no source declaration: unchanged")
        check(helper('{"$schema": 5, "a": 1}', ser) == ser, "N-17 case 15: non-string source declaration: unchanged")
        check(helper(dup, ser) == ser, "N-17 case 15: duplicate-key source: unchanged")
        check(helper(src, other) == other, "N-17 case 15: unequal decoded values: unchanged")
        check(helper(src, '{"a": 1}') == '{"a": 1}', "N-17 case 15: serialized without declaration: unchanged")
        check(helper(src, '{"$schema": 7, "a": 1}') == '{"$schema": 7, "a": 1}',
              "N-17 case 15: non-string serialized declaration: unchanged")
    # The case-13 sweeps already wrote v_esc; a values.fontSize set rewrites it whatever its current state.
    decl = f"{schema}/visualContainer/2.10.0/schema.json"
    escaped = '"' + decl.replace("/", "\\/") + '"'
    text = open(vpath("v_esc"), encoding="utf-8").read()
    with open(vpath("v_esc"), "w", encoding="utf-8") as fh:
        fh.write(text.replace(f'"{decl}"', escaped, 1))
    style.run(ws3, project3, "p1", "v_esc", sets=["values.fontSize=12"])
    text = open(vpath("v_esc"), encoding="utf-8").read()
    check(escaped in text, "N-17 case 15: the style write respelled the escaped $schema literal")
    check(any("fontSize" in (e.get("properties") or {}) for e in json.loads(text)["visual"]["objects"].get("values", [])),
          "N-17 case 15: values.fontSize did not land on the escaped-schema visual")

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
