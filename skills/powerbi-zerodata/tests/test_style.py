"""Visual formatting on the synthetic parity project: typed values from Microsoft's formatting catalog,
container vs visual objects, series and state selectors, bulk edits by type and page, unset cleanup,
refusals (types, members, unknown names, tokens, complex values), the formatting checks in validate,
and a push of the formatted report.

Run: python tests/test_style.py
"""
from __future__ import annotations

import contextlib
import decimal
import io
import json
import os
import shutil
import sys
import tempfile
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import author, common, layout, mirror, pbircheck, style, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def lit(v: str) -> dict:
    return {"expr": {"Literal": {"Value": v}}}


_MISSING = object()


def dig(obj, *keys):
    """Walk dict keys and list/tuple int indexes; _MISSING on a missing key, bad index or type mismatch."""
    for k in keys:
        if isinstance(obj, dict):
            try:
                obj = obj[k]
            except (KeyError, TypeError):
                return _MISSING
        elif (isinstance(obj, (list, tuple)) and isinstance(k, int) and not isinstance(k, bool)
              and 0 <= k < len(obj)):
            obj = obj[k]
        else:
            return _MISSING
    return obj


_TMPDIRS: list[str] = []


def mktmp(prefix):
    path = tempfile.mkdtemp(prefix=prefix)
    _TMPDIRS.append(path)
    return path


@contextlib.contextmanager
def _preserved_bytes(path):
    with open(path, "rb") as fh:
        original = fh.read()
    try:
        yield original
    finally:
        with open(path, "wb") as fh:
            fh.write(original)


def _report_retained():
    for path in _TMPDIRS:
        print(f"Retained temporary directory: {path}", file=sys.stderr)


def _run_wrapped(fn) -> int:
    _TMPDIRS.clear()
    original_report_author = validate.report_author
    try:
        try:
            rc = fn()
        finally:
            validate.report_author = original_report_author
    except BaseException:
        _report_retained()
        raise

    if rc != 0:
        _report_retained()
        return rc

    errors = []

    def onerror(func, path, exc_info):
        errors.append(f"{func.__name__} failed for {path}: {exc_info[1]}")

    for path in _TMPDIRS:
        try:
            shutil.rmtree(path, onerror=onerror)
        except OSError as exc:
            errors.append(f"rmtree failed for {path}: {exc}")
        if os.path.lexists(path):
            errors.append(f"Temporary directory still present: {path}")

    for error in errors:
        print(f"FAIL {error}", file=sys.stderr)
    return 1 if errors else 0


def main() -> int:
    return _run_wrapped(_main)


def _witness_lifecycle() -> list[str]:
    fails = []
    original_report_author = validate.report_author
    outer_tmpdirs = _TMPDIRS.copy()
    injected = RuntimeError("injected witness exception")
    path = None

    def stub():
        nonlocal path
        path = mktmp("pbzstyle-witness-")
        validate.report_author = lambda *a, **k: []
        if outcome == "raise":
            raise injected
        return int(outcome == "failure")

    try:
        for outcome in ("raise", "success", "failure", "cleanup failure"):
            path = None
            output = io.StringIO()
            raised = None
            rc = None
            cleanup = (
                patch.object(shutil, "rmtree", side_effect=OSError("injected cleanup failure"))
                if outcome == "cleanup failure" else contextlib.nullcontext()
            )
            try:
                try:
                    with contextlib.redirect_stderr(output), cleanup:
                        rc = _run_wrapped(stub)
                except RuntimeError as exc:
                    raised = exc
                if validate.report_author is not original_report_author:
                    fails.append(f"lifecycle {outcome}: report_author was not restored")
                expected_rc = {"raise": None, "success": 0, "failure": 1, "cleanup failure": 1}[outcome]
                expected_exception = injected if outcome == "raise" else None
                if rc != expected_rc or raised is not expected_exception:
                    fails.append(f"lifecycle {outcome}: unexpected result {rc!r}, {raised!r}")
                if path is None or os.path.lexists(path) != (outcome != "success"):
                    fails.append(f"lifecycle {outcome}: unexpected temporary directory state")
                if outcome in ("raise", "failure") and (path is None or path not in output.getvalue()):
                    fails.append(f"lifecycle {outcome}: retained path was not reported")
                if outcome == "cleanup failure" and "injected cleanup failure" not in output.getvalue():
                    fails.append("lifecycle cleanup failure: cleanup error was not reported")
            finally:
                validate.report_author = original_report_author
                if path is not None and os.path.lexists(path):
                    shutil.rmtree(path)
    finally:
        _TMPDIRS[:] = outer_tmpdirs

    card_path = os.path.join(mktmp("pbzstyle-witness-"), "visual.json")
    original = b'{ "visual": {} }\r\n'
    with open(card_path, "wb") as fh:
        fh.write(original)
    try:
        with _preserved_bytes(card_path):
            with open(card_path, "wb") as fh:
                fh.write(b"corrupted")
            raise injected
    except RuntimeError as exc:
        if exc is not injected:
            raise
    else:
        fails.append("card lifecycle: injected exception did not propagate")
    with open(card_path, "rb") as fh:
        if fh.read() != original:
            fails.append("card lifecycle: original bytes were not restored after the exception")
    return fails


def _main() -> int:
    fails = _witness_lifecycle()

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:4]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    tmp = mktmp("pbzstyle-")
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

    def load(v):
        with open(path(v), encoding="utf-8") as fh:
            return json.load(fh)["visual"]

    # ---------------------------------------------------------------- typed values
    r = style.run(ws, project, pg, ch["id"], sets=[
        "title.text=Sales by segment", "title.fontSize=14", "labels.show=on", "labels.labelDisplayUnits=thousands",
        "labels.labelPrecision=1", "legend.position=top", "dataPoint.fill=theme:2:-25", "container.background.color=#fff",
        "categoryAxis.fontFamily=Segoe UI", "title.alignment=Center"])
    check(isinstance(dig(r, "changed"), list) and len(r["changed"]) == 1
          and isinstance(dig(r, "changed", 0, "changes"), list) and len(r["changed"][0]["changes"]) == 10, f"set: {r}")
    v = load(ch)
    check(dig(v, "visualContainerObjects", "title", 0, "properties", "text") == lit("'Sales by segment'"), "title text")
    check(dig(v, "visualContainerObjects", "title", 0, "properties", "fontSize") == lit("14D"), "font size")
    check(dig(v, "visualContainerObjects", "title", 0, "properties", "alignment") == lit("'center'"), "alignment")
    check(dig(v, "objects", "labels", 0, "properties", "show") == lit("true"), "bool")
    check(dig(v, "objects", "labels", 0, "properties", "labelDisplayUnits") == lit("1000D"), "display units")
    check(dig(v, "objects", "labels", 0, "properties", "labelPrecision") == lit("1L"), "integer")
    check(dig(v, "objects", "legend", 0, "properties", "position") == lit("'Top'"), "enum member case")
    check(dig(v, "objects", "dataPoint", 0, "properties", "fill") ==
          {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 2, "Percent": -0.25}}}}}, "theme color shade")
    check(dig(v, "visualContainerObjects", "background", 0, "properties", "color") == {"solid": {"color": lit("'#FFFFFF'")}},
          "background resolves to the container, hex normalized")
    check(dig(v, "objects", "categoryAxis", 0, "properties", "fontFamily") == lit("'Segoe UI'"), "category axis font family")

    # ---------------------------------------------------------------- selectors
    style.run(ws, project, pg, ch["id"], sets=["dataPoint.fill=#118DFF"], series="[Total Sales]")
    entries = dig(load(ch), "objects", "dataPoint")
    check(isinstance(entries, list) and len(entries) == 2
          and dig(entries, 1, "selector") == {"metadata": "Sales.Total Sales"}, f"series selector: {entries}")
    style.run(ws, project, pg, btn["id"], sets=["fill.fillColor=#333333"], state="hover")
    check(dig(load(btn), "objects", "fill", 0, "selector") == {"id": "hover"}, "state selector")
    refused(style.run, ws, project, pg, btn["id"], sets=["fill.fillColor=#333333"], state="dancing", code="BAD_REQUEST")
    refused(style.run, ws, project, pg, ch["id"], sets=["dataPoint.fill=#111111"], series="[Ship Sales]", code="NOT_FOUND")
    style.run(ws, project, pg, ch["id"], sets=["dataPoint.fill=measure:[Total Sales]"], series="[Total Sales]")
    entries = dig(load(ch), "objects", "dataPoint")
    check(isinstance(entries, list) and len(entries) == 2, f"second series write changed the entry count: {entries}")
    check(dig(entries, 1, "properties", "fill", "solid", "color", "expr", "Measure", "Property") == "Total Sales",
          "field value color")

    # ---------------------------------------------------------------- show, unset, bulk
    rows = dig(style.run(ws, project, pg, ch["id"], show=True), "formatting", 0, "properties")
    if not isinstance(rows, list) or not all(isinstance(row, str) for row in rows):
        check(False, f"show rows are not a list of strings: {rows}")
        rows = [row for row in rows if isinstance(row, str)] if isinstance(rows, list) else []
    check({"labels.show = true", "labels.labelDisplayUnits = 1000", "container.title.text = Sales by segment",
           "dataPoint.fill = theme:2:-0.25", "dataPoint.fill [metadata=Sales.Total Sales] = measure:[Total Sales]"} <= set(rows),
          f"show: {rows}")
    r = style.run(ws, project, pg, ch["id"], unsets=["labels.show", "labels.labelDisplayUnits", "labels.labelPrecision",
                                                     "container.background.color"])
    check(dig(r, "verb") == "style" and isinstance(dig(r, "changed"), list) and len(r["changed"]) == 1
          and dig(r, "changed", 0, "changes") == ["-labels.show", "-labels.labelDisplayUnits", "-labels.labelPrecision",
                                                  "-container.background.color"],
          f"unsets result does not report the four removals on one visual: {r}")
    v = load(ch)
    check(isinstance(dig(v, "objects"), dict) and "labels" not in v["objects"]
          and isinstance(dig(v, "visualContainerObjects"), dict) and "background" not in v["visualContainerObjects"],
          f"unset cleanup: {dig(v, 'objects')}")
    r = style.run(ws, project, None, None, sets=["labels.show=true"], vtype="clusteredColumnChart")
    check(isinstance(dig(r, "changed"), list) and len(r["changed"]) >= 2, f"report-wide by type: {r}")
    r = style.run(ws, project, pg, None, sets=["labels.show=true", "container.border.show=true"], all_=True)
    changed = dig(r, "changed")

    def valid_change(c):
        return isinstance(c, dict) and isinstance(c.get("type"), str) and isinstance(c.get("changes"), list)

    if not isinstance(changed, list) or not all(valid_change(c) for c in changed):
        check(False, f"page bulk changed entries are malformed: {changed}")
        changed = [c for c in changed if valid_change(c)] if isinstance(changed, list) else []
    kinds = {c["type"]: c["changes"] for c in changed}
    check(kinds.get("actionButton") == ["container.border.show"] and kinds.get("card") == ["container.border.show"]
          and kinds.get("clusteredColumnChart") == ["labels.show", "container.border.show"], f"page bulk: {r}")
    skipped = dig(r, "skipped")
    if not isinstance(skipped, list) or not all(isinstance(s, dict) and isinstance(s.get("type"), str) for s in skipped):
        check(False, f"page bulk skipped entries are malformed: {skipped}")
        skipped = [s for s in skipped if isinstance(s, dict) and isinstance(s.get("type"), str)] \
            if isinstance(skipped, list) else []
    check({s["type"] for s in skipped} == {"actionButton", "card"},
          f"inapplicable property not reported: {r}")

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
        check(isinstance(e.detail, str) and "labels.color" in e.detail, f"no close match offered: {e.detail}")
    else:
        check(False, "labels.colour should fail with a close match offered")
    lst = style.list_(ws, project, "KPI", "indicator")
    check(dig(lst, "type") == "kpi" and dig(lst, "visual", "showIcon") == "bool", f"list: {lst}")
    container_objects = dig(style.list_(ws, project, "card"), "container_objects")
    check(isinstance(container_objects, (list, tuple, dict)) and "title" in container_objects,
          "container objects not listed")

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
    card_path = path(card)
    with _preserved_bytes(card_path) as original:
        with open(card_path, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["visual"].setdefault("objects", {})["wobble"] = [{"properties": {"x": lit("true")}}]
        doc["visual"]["objects"]["labels"] = [{"properties": {"fontSize": lit("'big'"), "glow": lit("true")}}]
        with open(card_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc, indent=2))
        format_findings = pbircheck.run(project.mirror_report)
        if not isinstance(format_findings, list) or not all(isinstance(f, dict) and isinstance(f.get("code"), str)
                                                            for f in format_findings):
            check(False, f"formatting findings are malformed: {format_findings}")
            format_findings = [f for f in format_findings if isinstance(f, dict) and isinstance(f.get("code"), str)] \
                if isinstance(format_findings, list) else []
        codes = {f["code"] for f in format_findings}
        check({"PBIR_OBJECT_UNKNOWN", "PBIR_PROPERTY_UNKNOWN", "PBIR_PROPERTY_VALUE"} <= codes, f"formatting checks: {codes}")
    with open(card_path, "rb") as fh:
        check(fh.read() == original, "card visual bytes were not restored before push")
    res = mirror.push(ws, project)
    findings = dig(res, "findings")
    if findings is _MISSING:
        findings = []
    if not isinstance(findings, list) or not all(isinstance(f, dict) and isinstance(f.get("severity"), str)
                                                 for f in findings):
        check(False, f"push findings are malformed: {findings}")
        findings = [f for f in findings if isinstance(f, dict) and isinstance(f.get("severity"), str)] \
            if isinstance(findings, list) else []
    errs = [f for f in findings if f["severity"] == "error"]
    check(dig(res, "result") == "PUSHED" and not errs, f"push: {dig(res, 'result')} {errs}")


    # ---------------------------------------------------------------- PKG-N-16: unmodeled version is readable
    # v_opaque declares visualContainer 2.99.0, a version this build has no model for. It is an ordinary
    # readable visual: style shows it, refuses a catalog miss the way it would for a 2.10.0 table, and a
    # page sweep writes to it. Every expectation below is the outcome for the identical body at 2.10.0
    # (base code, read from style.run/_show/targets): show yields one formatting row set for the visual
    # with no properties (objects is empty), labels.show refuses with BAD_REQUEST "table has no
    # formatting property labels.show", and the container.border.show sweep changes the visual.
    # v_broken, v_missing and zz-absent are controls and stay NOT_FOUND.
    tmp2 = mktmp("pbzstyle-n02-")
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
    tmp3 = mktmp("pbzstyle-n17-")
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

    # ---------------------------------------------------------------- PKG-N-06: conditional font colors
    # Design revision 5, unanimous council gate. Synthetic 2.13.0 tableEx fixtures modeled on
    # tests/test_mirror.py ledger_visual, on the parity model (Sales.Total Sales). Canaries are planted
    # inside the conditional expression, in a string comparison literal, in an unknown expr key, and in
    # unrelated members; none may appear in show output, diagnostics, mirror output, or inventories.
    import math as _math
    from pbz import changes as _changes, layout as _layout, pathedit as _pathedit

    CANARY = "CANARY-N06-7f3a"
    tmp4 = mktmp("pbzstyle-n06-")
    root4 = os.path.join(tmp4, "ws")
    test_parity.build(root4)
    vdir4 = os.path.join(root4, "Parity.Report", "definition", "pages", "p1", "visuals")
    MEAS = {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Total Sales"}}
    MEAS2 = {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Sales Copy"}}

    def solid(hexv):
        return {"solid": {"color": lit(f"'{hexv}'")}}

    def nlit(v):
        return {"Literal": {"Value": v}}

    def cond(cases, default="#FFFFFF", field=None):
        body = {"Cases": [{"Condition": {"Comparison": {"ComparisonKind": k, "Left": field or MEAS,
                                                         "Right": nlit(f"{v}D")}},
                           "Value": nlit(f"'{c}'")} for k, v, c in cases]}
        if default is not None:
            body["DefaultValue"] = nlit(f"'{default}'")
        return {"solid": {"color": {"expr": {"Conditional": body}}}}

    def grad(stops, field=None, extra=None):
        names = ["min", "mid", "max"] if len(stops) == 3 else ["min", "max"]
        rule = {("linearGradient3" if len(stops) == 3 else "linearGradient2"):
                {n: {"color": nlit(f"'{c}'"), "value": nlit(v if isinstance(v, str) else f"{v}D")}
                 for n, (v, c) in zip(names, stops)}}
        fill = {"Input": field or MEAS, "FillRule": rule}
        if extra:
            fill.update(extra)
        return {"solid": {"color": {"expr": {"FillRule": fill}}}}

    def n06_doc(name, entries, schema_ver="2.13.0"):
        return {"$schema": f"{schema}/visualContainer/{schema_ver}/schema.json", "name": name,
                "position": {"x": 10, "y": 20, "z": 0, "width": 300, "height": 200},
                "visual": {"visualType": "tableEx",
                           "query": {"queryState": {"Values": {"projections": [
                               {"field": MEAS, "queryRef": "Sales.Total Sales"},
                               {"field": MEAS2, "queryRef": "Sales.Sales Copy"}]}},
                                     "sortDefinition": {"sort": [{"field": MEAS, "direction": "Descending"}]}},
                           "objects": {"values": entries},
                           "visualContainerObjects": {"title": [{"properties":
                               {"text": lit("'Ledger'")}}]},
                           "expansionStates": [f"{CANARY}-expansion"]},
                "filterConfig": {"filters": [{"name": "f1", "field": MEAS, "type": "Advanced",
                                              "filter": {"Version": 2, "From": [{"Name": "s", "Entity": "Sales",
                                                                                 "Type": 0}]}}]}}

    def entry(props, meta="Sales.Total Sales"):
        e = {"properties": props}
        if meta:
            e["selector"] = {"metadata": meta}
        return e

    def cond_raw(case_value, default):
        body = {"Cases": [{"Condition": {"Comparison": {"ComparisonKind": 3, "Left": MEAS,
                                                         "Right": nlit("0D")}},
                           "Value": case_value}]}
        if default is not None:
            body["DefaultValue"] = default
        return {"solid": {"color": {"expr": {"Conditional": body}}}}

    def grad_raw(stops):
        return {"solid": {"color": {"expr": {"FillRule": {
            "Input": MEAS, "FillRule": {"linearGradient2": stops}}}}}}

    THEME_VAL = {"expr": {"ThemeDataColor": {"ColorId": 1, "Percent": 0}}}
    DARK_BG = cond([(3, 0, "#8B0000")])                     # [Total Sales] < 0 -> dark red, default white
    fixtures = {
        "v_rules": [entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")})],
        "v_light": [entry({"backColor": cond([(3, 0, "#FFF2CC")], default="#8B0000"),
                           "fontColor": solid("#FFFFFF")})],
        "v_nodefault": [entry({"backColor": cond([(3, 0, "#8B0000")], default=None),
                               "fontColor": solid("#FFFFFF")})],
        "v_solidbg": [entry({"backColor": solid("#8B0000"), "fontColor": solid("#FFFFFF")})],
        "v_nobg": [entry({"fontColor": solid("#FFFFFF")})],
        "v_otherentry": [entry({"fontColor": solid("#FFFFFF")}),
                         entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")}, meta="Sales.Sales Copy")],
        "v_grad": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")]),
                          "fontColor": solid("#FFFFFF")})],
        "v_grad_rev": [entry({"backColor": grad([(-50, "#FFFFFF"), (150, "#8B0000")]),
                              "fontColor": solid("#FFFFFF")})],
        "v_grad3": [entry({"backColor": grad([(-50, "#8B0000"), (50, "#FFFFFF"), (150, "#FFFFFF")]),
                           "fontColor": solid("#FFFFFF")})],
        "v_grad_dld": [entry({"backColor": grad([(-50, "#8B0000"), (50, "#FFFFFF"), (150, "#8B0000")]),
                              "fontColor": solid("#FFFFFF")})],
        "v_grad_same": [entry({"backColor": grad([(-50, "#FFFFFF"), (150, "#FFF2CC")]),
                               "fontColor": solid("#FFFFFF")})],
        "v_grad_null": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")],
                                                 extra={"nullColoringStrategy":
                                                        {"strategy": nlit("'noColor'")}}),
                               "fontColor": solid("#FFFFFF")})],
        "v_grad_eq": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")]),
                             "fontColor": solid("#FFFFFF")})],
        "v_measbg": [entry({"backColor": {"solid": {"color": {"expr": MEAS}}},
                            "fontColor": solid("#FFFFFF")})],
        "v_colbg": [entry({"backColor": {"solid": {"color": {"expr":
                           {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                       "Property": "Amount"}}}}},
                           "fontColor": solid("#FFFFFF")})],
        "v_aggbg": [entry({"backColor": {"solid": {"color": {"expr":
                           {"Aggregation": {"Expression": {"Column": {}}, "Function": 0}}}}},
                           "fontColor": solid("#FFFFFF")})],
        "v_unknownkey": [entry({"backColor": {"solid": {"color": {"expr": {f"{CANARY}Key": {}}}}},
                                "fontColor": solid("#FFFFFF")})],
        "v_strcase": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 0, "Left": MEAS,
                                          "Right": nlit(f"'{CANARY}'")}},
             "Value": nlit("'#8B0000'")}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                             "fontColor": solid("#FFFFFF")})],
        "v_themecase": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 3, "Left": MEAS, "Right": nlit("0D")}},
             "Value": {"expr": {"ThemeDataColor": {"ColorId": 1, "Percent": 0}}}}],
            "DefaultValue": nlit("'#FFFFFF'")}}}}},
                               "fontColor": solid("#FFFFFF")})],
        "v_condfont": [entry({"backColor": DARK_BG, "fontColor": cond([(3, 0, "#EEEEEE")], default="#222222")})],
        "v_unknownfont": [entry({"backColor": DARK_BG,
                                 "fontColor": {"solid": {"color": {"expr": {"Mystery": {}}}}}})],
        "v_nofont": [entry({"backColor": DARK_BG})],
        "v_grad_b": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")]),
                            "fontColor": solid("#FFFFFF")})],
        "v_grad_rev_b": [entry({"backColor": grad([(-50, "#FFFFFF"), (150, "#8B0000")]),
                                "fontColor": solid("#FFFFFF")})],
        "v_grad_double": [entry({"backColor": grad([(-50, "#FF0000"), (150, "#00FF00")]),
                                 "fontColor": solid("#FFFFFF")})],
        "v_grad_close": [entry({"backColor": grad([("-0.001D", "#8B0000"), (0, "#FFFFFF"),
                                                  ("0.001D", "#8B0000")]),
                                "fontColor": solid("#FFFFFF")})],
        "v_grad_tangent": [entry({"backColor": grad([(-50, "#FFFFFF"), (50, "#5AABA2"), (150, "#FFFFFF")]),
                                  "fontColor": solid("#FFFFFF")})],
        "v_grad_break": [entry({"backColor": grad([(-50, "#000000"), (150, "#FFFFFF")]),
                                "fontColor": solid("#FFFFFF")})],
        "v_grad_narrow": [entry({"backColor": grad([("0D", "#8B0000"), ("0.000000000001D", "#FFFFFF")]),
                                 "fontColor": solid("#FFFFFF")})],
        "v_grad_tiny": [entry({"backColor": grad([("-0.000000000001D", "#8B0000"),
                                                  ("0.000000000001D", "#FFFFFF")]),
                               "fontColor": solid("#FFFFFF")})],
        "v_grad_huge": [entry({"backColor": grad([("0D", "#8B0000"),
                                                  ("1000000000000000D", "#FFFFFF")]),
                               "fontColor": solid("#FFFFFF")})],
        "v_grad_badorder": [entry({"backColor": grad([(150, "#8B0000"), (-50, "#FFFFFF")]),
                                   "fontColor": solid("#FFFFFF")})],
        "v_grad_exp": [entry({"backColor": grad([("-50D", "#8B0000"), ("1.5E2D", "#FFFFFF")]),
                              "fontColor": solid("#FFFFFF")})],
        "v_grad_suffix": [entry({"backColor": grad([("-50D", "#8B0000"), ("150F", "#FFFFFF")]),
                                 "fontColor": solid("#FFFFFF")})],
        "v_ow_cond": [entry({"backColor": DARK_BG, "fontColor": cond([(3, 0, "#FFFFFF")], default="#1A1A1A")})],
        "v_ow_grad": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")]),
                             "fontColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")])})],
        "v_ow_unknown": [entry({"backColor": {"solid": {"color": {"expr": {"Mystery": {}}}}},
                                "fontColor": {"solid": {"color": {"expr": {"Mystery": {}}}}}})],
        "v_badfont_extra": [entry({"backColor": DARK_BG,
                                   "fontColor": {"solid": {"color": {"expr": {"Conditional":
                                       {"Cases": [], "DefaultValue": nlit("'#FFFFFF'"), "Extra": 1}}}}}})],
        "v_nonobjfont": [entry({"backColor": DARK_BG, "fontColor": "red"})],
        "v_badbg_kind": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 9, "Left": MEAS, "Right": nlit("0D")}},
             "Value": nlit("'#8B0000'")}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                                "fontColor": solid("#FFFFFF")})],
        "v_badbg_leftlit": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 3, "Left": nlit("0D"), "Right": nlit("1D")}},
             "Value": nlit("'#8B0000'")}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                                   "fontColor": solid("#FFFFFF")})],
        "v_badbg_extra": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 3, "Left": MEAS, "Right": nlit("0D")}},
             "Value": nlit("'#8B0000'"), "Extra": 1}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                                 "fontColor": solid("#FFFFFF")})],
        "v_dupsel": [entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")}),
                     entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")})],
        "v_noncolor": [entry({"fontFamily": {"expr": {"Mystery": {}}}, "fontColor": solid("#FFFFFF")})],
        "v_badfont_themecase": [entry({"backColor": DARK_BG,
                                       "fontColor": cond_raw(THEME_VAL, nlit("'#1A1A1A'"))})],
        "v_badfont_themedefault": [entry({"backColor": DARK_BG,
                                          "fontColor": cond_raw(nlit("'#FFFFFF'"), THEME_VAL)})],
        "v_badfont_extradefault": [entry({"backColor": DARK_BG,
                                          "fontColor": cond_raw(nlit("'#FFFFFF'"),
                                                                {"Literal": {"Value": "'#1A1A1A'"},
                                                                 "Extra": 1})})],
        "v_badfont_binding": [entry({"backColor": DARK_BG, "fontColor": {"solid": {"color": {"expr":
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}}}}})],
        "v_badbg_measurecase": [entry({"backColor": cond_raw({"expr": MEAS}, nlit("'#FFFFFF'")),
                                       "fontColor": solid("#FFFFFF")})],
        "v_badbg_nested": [entry({"backColor": cond_raw(
            {"expr": {"Conditional": {"Cases": [], "DefaultValue": nlit("'#000000'")}}},
            nlit("'#FFFFFF'")), "fontColor": solid("#FFFFFF")})],
        "v_badbg_shorthex": [entry({"backColor": cond_raw(nlit("'#FFF'"), nlit("'#FFFFFF'")),
                                    "fontColor": solid("#FFFFFF")})],
        "v_badbg_baddefault": [entry({"backColor": cond_raw(nlit("'#8B0000'"), THEME_VAL),
                                      "fontColor": solid("#FFFFFF")})],
        "v_grad_auto": [entry({"backColor": grad([("'auto'", "#8B0000"), (150, "#FFFFFF")]),
                               "fontColor": solid("#FFFFFF")})],
        "v_grad_equal": [entry({"backColor": grad([(50, "#8B0000"), (50, "#FFFFFF")]),
                                "fontColor": solid("#FFFFFF")})],
        "v_ctrl": [entry({"backColor": solid("#8B0000"),
                          "fontColor": {"solid": {"color": {"expr":
                              {"ThemeDataColor": {"ColorId": 1, "Percent": 0}}}}}})],
        "v_darkboth": [entry({"backColor": cond([(3, 0, "#8B0000")], default="#1A1A1A"),
                              "fontColor": solid("#FFFFFF")})],
        "v_badfont_measurecase": [entry({"backColor": DARK_BG,
                                         "fontColor": cond_raw({"expr": MEAS}, nlit("'#1A1A1A'"))})],
        "v_badfont_nested": [entry({"backColor": DARK_BG, "fontColor": cond_raw(
            {"expr": {"Conditional": {"Cases": [], "DefaultValue": nlit("'#000000'")}}},
            nlit("'#1A1A1A'"))})],
        "v_badfont_shorthex": [entry({"backColor": DARK_BG,
                                       "fontColor": cond_raw(nlit("'#FFF'"), nlit("'#1A1A1A'"))})],
        "v_badbg_nocond": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {
            "Cases": [{"Value": nlit("'#8B0000'")}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                                  "fontColor": solid("#FFFFFF")})],
        "v_grad_omitted": [entry({"backColor": grad_raw({
            "min": {"color": nlit("'#8B0000'")},
            "max": {"color": nlit("'#FFFFFF'"), "value": nlit("150D")}}),
                                  "fontColor": solid("#FFFFFF")})],
        "v_grad_themestop": [entry({"backColor": grad_raw({
            "min": {"color": THEME_VAL, "value": nlit("-50D")},
            "max": {"color": nlit("'#FFFFFF'"), "value": nlit("150D")}}),
                                    "fontColor": solid("#FFFFFF")})],
        "v_colcond": [entry({"backColor": cond([(3, 0, "#8B0000")], field={
            "Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}),
                             "fontColor": solid("#FFFFFF")})],
        "v_colgrad": [entry({"backColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")], field={
            "Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}),
                             "fontColor": solid("#FFFFFF")})],
        "v_gradfont": [entry({"backColor": DARK_BG,
                              "fontColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")])})],
        "v_gradfont2": [entry({"backColor": DARK_BG,
                               "fontColor": grad([(-50, "#8B0000"), (150, "#FFFFFF")])})],
        "v_tiebg": [entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")})],
        "v_canarycond": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {
            "Cases": [{"Condition": {"Comparison": {"ComparisonKind": 3, "Left": MEAS,
                                                    "Right": nlit("0D")}},
                       "Value": nlit("'#8B0000'")}],
            "DefaultValue": nlit("'#FFFFFF'"), f"{CANARY}-member": 1}}}}},
                               "fontColor": solid("#FFFFFF")})],
        "v_badfont_wrap": [entry({"backColor": DARK_BG,
                                  "fontColor": dict(solid("#FFFFFF"), Extra=1)})],
        "v_badbg_operandextra": [entry({"backColor": cond_raw(nlit("'#8B0000'"), nlit("'#FFFFFF'")),
                                        "fontColor": solid("#FFFFFF")})],
        "v_badbg_expop": [entry({"backColor": {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 3, "Left": MEAS, "Right": nlit("1E2D")}},
             "Value": nlit("'#8B0000'")}], "DefaultValue": nlit("'#FFFFFF'")}}}}},
                                 "fontColor": solid("#FFFFFF")})],
        "v_unknownprop": [entry({"wobbleProp": {"expr": {"Mystery": {}}},
                                 "fontColor": solid("#FFFFFF")})],
        "v_isolation": [entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")}),
                        entry({"backColor": DARK_BG, "fontColor": solid("#FFFFFF")}, meta="Sales.Sales Copy")],
        # Green gate round 1 amendment fixtures: endpoint-probe gradient cutoffs and
        # malformed binding wrappers (binding classification needs an exact wrapper).
        "v_grad_endpoint": [entry({"backColor": grad([(0, "#000000"), ("0.000000000002D", "#FFFFFF")]),
                                   "fontColor": solid("#FFFFFF")})],
        "v_grad_endpoint_rev": [entry({"backColor": grad([(0, "#FFFFFF"), ("0.000000000002D", "#000000")]),
                                       "fontColor": solid("#FFFFFF")})],
        "v_bindwrap_col": [entry({"backColor": {"expr": {"Column": {}}, "unexpected": True},
                                  "fontColor": solid("#FFFFFF")})],
        "v_bindwrap_agg": [entry({"backColor": {"solid": {"color": {"expr": {"Aggregation": {}}},
                                                          "extra": 1}},
                                  "fontColor": solid("#FFFFFF")})],
        "v_bindwrap_unknown": [entry({"backColor": {"solid": {"color": {"expr": {"Mystery": {}}},
                                                              "extra": 1}},
                                      "fontColor": solid("#FFFFFF")})],
        "v_kindbool": [entry({"backColor": cond([(True, 0, "#8B0000")]),
                              "fontColor": solid("#FFFFFF")})],
        "v_kindfloat": [entry({"backColor": cond([(3.0, 0, "#8B0000")]),
                               "fontColor": solid("#FFFFFF")})],
        "v_kindstr": [entry({"backColor": cond([("3", 0, "#8B0000")]),
                             "fontColor": solid("#FFFFFF")})],
        "v_kindfont": [entry({"backColor": DARK_BG,
                              "fontColor": cond([(True, 0, "#FFFFFF")], default="#1A1A1A")})],
        "v_kinds": [entry({"backColor": cond([(0, 0, "#8B0000"), (1, 1, "#8B0000"),
                                              (2, 2, "#8B0000"), (3, 3, "#8B0000"),
                                              (4, 4, "#8B0000")]),
                           "fontColor": solid("#FFFFFF")})],
        "v_guard_boolcolorid": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": True, "Percent": 0}}}}}})],
        "v_guard_boolpercent": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 1, "Percent": True}}}}}})],
        "v_guard_tokenmeasure": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"Measure": {
                "Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "«x»"}}}}}})],
        "v_guard_extrawrap": [entry({"backColor": DARK_BG,
                                     "fontColor": dict(solid("#FFFFFF"), Extra=1)})],
        "v_kindfontfloat": [entry({"backColor": DARK_BG,
                                   "fontColor": cond([(3.0, 0, "#FFFFFF")], default="#1A1A1A")})],
        "v_kindfontstr": [entry({"backColor": DARK_BG,
                                 "fontColor": cond([("3", 0, "#FFFFFF")], default="#1A1A1A")})],
        "v_kindvalid": [entry({"backColor": DARK_BG,
                               "fontColor": cond([(0, 0, "#FFFFFF"), (4, 4, "#1A1A1A")],
                                                 default="#1A1A1A")})],
        "v_guard_measfont": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": MEAS}}}})],
        "v_guard_directlit": [entry({"backColor": DARK_BG,
                                     "fontColor": {"expr": {"Literal": {"Value": "'#FFFFFF'"}}}})],
        "v_guard_directtheme": [entry({"backColor": DARK_BG, "fontColor":
            {"expr": {"ThemeDataColor": {"ColorId": 1, "Percent": 0.5}}}})],
        "v_guard_shorthex": [entry({"backColor": DARK_BG, "fontColor": solid("#FFF")})],
        "v_guard_floatcolorid": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 1.0, "Percent": 0}}}}}})],
        "v_guard_strcolorid": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": "1", "Percent": 0}}}}}})],
        "v_guard_strpercent": [entry({"backColor": DARK_BG, "fontColor":
            {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 1, "Percent": "0"}}}}}})],
        "v_wrap_outer": [entry({"backColor": dict(DARK_BG, Extra=1),
                                "fontColor": solid("#FFFFFF")})],
        "v_wrap_solid": [entry({"backColor": {"solid": {
            "color": DARK_BG["solid"]["color"], "extra": 1}},
                                "fontColor": solid("#FFFFFF")})],
        "v_wrap_color": [entry({"backColor": {"solid": {"color": {
            "expr": DARK_BG["solid"]["color"]["expr"], "extra": 1}}},
                                "fontColor": solid("#FFFFFF")})],
        "v_wrap_expr": [entry({"backColor": {"solid": {"color": {"expr": dict(
            DARK_BG["solid"]["color"]["expr"], Other={})}}},
                               "fontColor": solid("#FFFFFF")})],
        "v_wrap_grad": [entry({"backColor": dict(
            grad([(-50, "#8B0000"), (150, "#FFFFFF")]), Extra=1),
                               "fontColor": solid("#FFFFFF")})],
    }
    fixtures["v_badbg_operandextra"][0]["properties"]["backColor"]["solid"]["color"]["expr"][
        "Conditional"]["Cases"][0]["Condition"]["Comparison"]["Left"] = dict(MEAS, Extra=1)
    for vid, entries in fixtures.items():
        os.makedirs(os.path.join(vdir4, vid), exist_ok=True)
        with open(os.path.join(vdir4, vid, "visual.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(n06_doc(vid, entries), indent=2))
    ws4 = common.Workspace(root4)
    ws4.private = os.path.join(tmp4, "private")
    project4 = ws4.project()
    mirror.pull(ws4, project4)

    def mpath4(vid):
        return os.path.join(project4.mirror_report, "definition", "pages", "p1", "visuals", vid, "visual.json")

    def bytes4(vid):
        return open(mpath4(vid), "rb").read()

    def props4(vid, meta="Sales.Total Sales"):
        doc = json.load(open(mpath4(vid), encoding="utf-8"))
        for e in doc["visual"]["objects"]["values"]:
            if (e.get("selector") or {}).get("metadata") == meta:
                return e["properties"]
        return {}

    def show4(vid):
        return style.run(ws4, project4, "p1", vid, show=True)["formatting"][0]["properties"]

    def refused4(vid, code, **kw):
        before = bytes4(vid)
        try:
            style.run(ws4, project4, "p1", vid, **kw)
            check(False, f"N-06 {vid} {kw} should fail with {code}")
            return ""
        except PbzError as e:
            check(e.code == code, f"N-06 {vid} {kw}: {e.code} {e.detail} (want {code})")
            check(CANARY not in (e.detail or ""), f"N-06 {vid}: canary in diagnostic {e.detail}")
            check(bytes4(vid) == before, f"N-06 {vid} {kw}: refused edit changed file bytes")
            return e.detail or ""


    def do4(vid, **kw):
        try:
            return style.run(ws4, project4, "p1", vid, **kw)
        except PbzError as e:
            check(False, f"N-06 {vid} {kw} raised {e.code} {e.detail}")
            return {}

    MATCH = ["values.fontColor=match:backColor:#FFFFFF:#1A1A1A"]

    def check_preserved(vid, before_bytes, entry_index=0):
        from pbz import pbir as _pbir
        before_text = before_bytes.decode("utf-8")
        root = _pbir.parse_json(before_text)
        entries = root.get("visual").get("objects").get("values").items
        node = entries[entry_index].get("properties").get("fontColor")
        after_bytes = bytes4(vid)
        prefix = before_text[:node.start].encode("utf-8")
        suffix = before_text[node.end:].encode("utf-8")
        check(after_bytes.startswith(prefix) and after_bytes.endswith(suffix)
              and len(after_bytes) >= len(prefix) + len(suffix),
              f"N-06 {vid} bytes outside fontColor span changed")

    # --- inspection
    rows = show4("v_rules")
    check(any("values.backColor" in r and "conditional: [Total Sales] < 0 -> #8B0000; default #FFFFFF" in r
               for r in rows), f"N-06 show conditional: {rows}")
    check(all(CANARY not in r for r in rows), f"N-06 show canary: {rows}")
    rows = show4("v_grad")
    check(any("gradient: [Total Sales] -50 #8B0000 .. 150 #FFFFFF" in r for r in rows),
          f"N-06 show gradient: {rows}")
    rows = show4("v_colbg")
    check(any("(unsupported binding: Column)" in r for r in rows), f"N-06 show column binding: {rows}")
    rows = show4("v_unknownkey")
    check(any("(unsupported binding)" in r for r in rows) and all(CANARY not in r for r in rows),
          f"N-06 show unknown binding key: {rows}")
    rows = show4("v_strcase")
    check(any("(unsupported case 1:" in r for r in rows) and all(CANARY not in r for r in rows),
          f"N-06 show string-literal case: {rows}")
    rows = show4("v_nodefault")
    check(any("default (blank)" in r for r in rows), f"N-06 show blank default: {rows}")

    # --- rules match: contrast-chosen font, byte preservation outside the span
    raw = bytes4("v_rules").decode("utf-8")
    doc = json.loads(raw)
    compact = json.dumps(doc, separators=(",", ":"))  # deliberately noncanonical serialization
    with open(mpath4("v_rules"), "w", encoding="utf-8") as fh:
        fh.write(compact)
    before_doc = json.loads(compact)
    r = do4("v_rules", sets=MATCH, series="[Total Sales]")
    after_text = open(mpath4("v_rules"), encoding="utf-8").read()
    after_doc = json.loads(after_text)
    want_font = cond([(3, 0, "#FFFFFF")], default="#1A1A1A")
    check(props4("v_rules").get("fontColor") == want_font,
          f"N-06 match rules font: {props4('v_rules').get('fontColor')}")
    check(props4("v_rules").get("backColor") == DARK_BG, "N-06 match rules background changed")
    check(after_doc["visual"]["query"] == before_doc["visual"]["query"]
          and after_doc["filterConfig"] == before_doc["filterConfig"],
          "N-06 match rules bindings/filters/sort changed")
    check_preserved("v_rules", compact.encode("utf-8"))
    check(CANARY not in json.dumps(r), "N-06 match rules canary in mirror output")

    # light fill: light case gets dark font, dark default gets white
    crlf = open(mpath4("v_light"), "rb").read().replace(b"\n", b"\r\n")
    with open(mpath4("v_light"), "wb") as fh:
        fh.write(crlf)
    before_light = crlf
    do4("v_light", sets=MATCH, series="[Total Sales]")
    check_preserved("v_light", before_light)
    check(props4("v_light").get("fontColor") == cond([(3, 0, "#1A1A1A")], default="#FFFFFF"),
          f"N-06 match light: {props4('v_light').get('fontColor')}")
    # blank/default: no DefaultValue on either side
    before_nd = bytes4("v_nodefault")
    do4("v_nodefault", sets=MATCH, series="[Total Sales]")
    check_preserved("v_nodefault", before_nd)
    check(props4("v_nodefault").get("fontColor") == cond([(3, 0, "#FFFFFF")], default=None),
          f"N-06 match no-default: {props4('v_nodefault').get('fontColor')}")
    # re-derive over an existing conditional fontColor
    check(props4("v_condfont").get("fontColor") != want_font,
          "N-06 re-derive precondition: seeded font differs from derived")
    do4("v_condfont", sets=MATCH, series="[Total Sales]")
    check(props4("v_condfont").get("fontColor") == want_font, "N-06 match re-derive over conditional font")

    # --- precise refusals, byte-identical after
    detail = refused4("v_solidbg", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("solid" in detail, f"N-06 solid bg diagnostic: {detail}")
    detail = refused4("v_nobg", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("backColor" in detail, f"N-06 absent bg diagnostic: {detail}")
    refused4("v_otherentry", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    detail = refused4("v_rules", "UNSUPPORTED", sets=MATCH)  # --series omitted
    check("--series" in detail, f"N-06 omitted series diagnostic: {detail}")
    for vid, form in (("v_measbg", "Measure"), ("v_colbg", "Column"), ("v_aggbg", "Aggregation")):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check(form in detail and "pbz edit" in detail, f"N-06 binding bg diagnostic {vid}: {detail}")
    refused4("v_strcase", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    refused4("v_themecase", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    refused4("v_unknownfont", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    refused4("v_nofont", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    refused4("v_rules", "UNSUPPORTED", sets=["values.backColor=match:backColor:#FFFFFF:#1A1A1A"],
             series="[Total Sales]")
    refused4("v_rules", "UNSUPPORTED", sets=["values.fontColor=match:backColor:theme:1:#1A1A1A"],
             series="[Total Sales]")
    refused4("v_rules", "BAD_REQUEST", sets=[*MATCH, "values.fontSize=12"], series="[Total Sales]")
    refused4("v_rules", "BAD_REQUEST", sets=["values.fontColor=match:backColor:#FFFFFF:#FFFFFF"],
             series="[Total Sales]")
    refused4("v_grad", "BAD_REQUEST", sets=["values.fontColor=match:backColor:#FFFFFF:#FFFFFF"],
             series="[Total Sales]")

    # --- direct rules: authoring
    before_rules = bytes4("v_solidbg")
    do4("v_solidbg",
        sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    check_preserved("v_solidbg", before_rules)
    check(props4("v_solidbg").get("fontColor") == want_font,
          f"N-06 rules authoring: {props4('v_solidbg').get('fontColor')}")
    rows = show4("v_solidbg")
    check(any("conditional: [Total Sales] < 0 -> #FFFFFF; default #1A1A1A" in r for r in rows),
          f"N-06 rules round-trip show: {rows}")
    refused4("v_solidbg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<>0:#FFFFFF,default:#1A1A1A"])
    refused4("v_solidbg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Nope]<0:#FFFFFF,default:#1A1A1A"])
    refused4("v_solidbg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF"])
    refused4("v_solidbg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<1e3:#FFFFFF,default:#1A1A1A"])

    # --- gradient derivation
    def lum(hexv):
        def lin(c):
            c = c / 255.0
            return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
        r_, g_, b_ = (int(hexv[i:i + 2], 16) for i in (1, 3, 5))
        return 0.2126 * lin(r_) + 0.7152 * lin(g_) + 0.0722 * lin(b_)

    def flip(stops, cand_a="#FFFFFF", cand_b="#1A1A1A"):
        lstar = _math.sqrt((lum(cand_a) + 0.05) * (lum(cand_b) + 0.05)) - 0.05
        (v0, c0), (v1, c1) = stops[0], stops[-1]
        def bg(v):
            t = min(1.0, max(0.0, (v - v0) / (v1 - v0)))
            ch = [int(c0[i:i + 2], 16) + t * (int(c1[i:i + 2], 16) - int(c0[i:i + 2], 16))
                  for i in (1, 3, 5)]
            def linf(c):
                c = c / 255.0
                return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
            return 0.2126 * linf(ch[0]) + 0.7152 * linf(ch[1]) + 0.0722 * linf(ch[2])
        lo, hi = v0, v1
        for _ in range(200):
            mid = (lo + hi) / 2
            if (bg(mid) - lstar) * (bg(lo) - lstar) <= 0:
                hi = mid
            else:
                lo = mid
        return (lo + hi) / 2

    def cutoff_of(vid):
        font = props4(vid).get("fontColor") or {}
        cases = (((font.get("solid") or {}).get("color") or {}).get("expr") or {}).get("Conditional", {}).get("Cases", [])
        out = []
        for case in cases:
            cmp_ = case["Condition"]["Comparison"]
            raw_lit = cmp_["Right"]["Literal"]["Value"]
            out.append((cmp_["ComparisonKind"], float(raw_lit[:-1]),
                        case["Value"]["Literal"]["Value"], raw_lit))
        return out

    do4("v_grad", sets=MATCH, series="[Total Sales]")
    cases = cutoff_of("v_grad")
    want_flip = flip([(-50, "#8B0000"), (150, "#FFFFFF")])
    check(len(cases) == 2 and cases[0][0] == 4 and cases[1][0] == 1
          and abs(cases[0][1] - want_flip) < 1e-6 and cases[0][1] == cases[1][1]
          and cases[0][2] == "'#FFFFFF'" and cases[1][2] == "'#1A1A1A'",
          f"N-06 gradient cutoff {cases} want flip {want_flip}")
    check("DefaultValue" not in json.dumps(props4("v_grad").get("fontColor")),
          "N-06 gradient font must omit DefaultValue (blank contract)")
    do4("v_grad_rev", sets=MATCH, series="[Total Sales]")
    cases = cutoff_of("v_grad_rev")
    want_flip_rev = flip([(-50, "#FFFFFF"), (150, "#8B0000")])
    check(len(cases) == 2 and cases[0][0] == 3 and cases[1][0] == 2
          and abs(cases[0][1] - want_flip_rev) < 1e-6 and cases[0][1] == cases[1][1]
          and cases[0][2] == "'#1A1A1A'" and cases[1][2] == "'#FFFFFF'"
          and "DefaultValue" not in json.dumps(props4("v_grad_rev").get("fontColor")),
          f"N-06 gradient reversed: {cases} want flip {want_flip_rev}")
    do4("v_grad3", sets=MATCH, series="[Total Sales]")
    cases = cutoff_of("v_grad3")
    want_flip3 = flip([(-50, "#8B0000"), (50, "#FFFFFF")])
    check(len(cases) == 2 and cases[0][0] == 4 and cases[1][0] == 1
          and abs(cases[0][1] - want_flip3) < 1e-6 and cases[0][1] == cases[1][1]
          and cases[0][2] == "'#FFFFFF'" and cases[1][2] == "'#1A1A1A'"
          and "DefaultValue" not in json.dumps(props4("v_grad3").get("fontColor")),
          f"N-06 gradient3 single flip: {cases} want flip {want_flip3}")
    detail = refused4("v_grad_dld", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("multiple" in detail, f"N-06 multiple transitions diagnostic: {detail}")
    detail = refused4("v_grad_same", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("no preference transition" in detail, f"N-06 no transition diagnostic: {detail}")
    detail = refused4("v_grad_null", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("nullColoringStrategy" in detail, f"N-06 null strategy diagnostic: {detail}")
    refused4("v_grad", "UNSUPPORTED",
             sets=["values.fontColor=match:backColor:#632AE1:#5F592A"], series="[Total Sales]")
    do4("v_grad_eq", sets=["values.fontColor=match:backColor:#FF0000:#008C9F"], series="[Total Sales]")
    check(len(cutoff_of("v_grad_eq")) == 2,
          f"N-06 near-equal outside tolerance derives: {cutoff_of('v_grad_eq')}")

    # --- overwrite guard: all color properties, stored conditional/gradient/unknown
    refused4("v_condfont", "UNSUPPORTED", sets=["values.fontColor=#000000"], series="[Total Sales]")
    refused4("v_condfont", "UNSUPPORTED", sets=["values.fontColor=theme:1"], series="[Total Sales]")
    refused4("v_condfont", "UNSUPPORTED", sets=["values.fontColor=measure:[Total Sales]"],
             series="[Total Sales]")
    refused4("v_rules", "UNSUPPORTED", sets=["values.backColor=#000000"], series="[Total Sales]")
    refused4("v_unknownfont", "UNSUPPORTED", sets=["values.fontColor=#000000"], series="[Total Sales]")
    do4("v_condfont", unsets=["values.fontColor"], series="[Total Sales]")
    check("fontColor" not in props4("v_condfont"), "N-06 unset conditional font still works (control)")

    # --- selector isolation
    before_iso = bytes4("v_isolation")
    do4("v_isolation", sets=MATCH, series="[Total Sales]")
    check_preserved("v_isolation", before_iso)
    check(props4("v_isolation").get("fontColor") == want_font
          and props4("v_isolation", "Sales.Sales Copy").get("fontColor") == solid("#FFFFFF"),
          "N-06 selector isolation")

    # --- pathedit guard regression (PKG-N-16): solid-to-Conditional still refused there
    check(props4("v_nobg").get("fontColor") == solid("#FFFFFF"),
          "N-06 pathedit precondition: v_nobg fontColor is solid")
    before_pe = bytes4("v_nobg")
    try:
        _pathedit.run(ws4, project4, page="p1", visual="v_nobg",
                      path="visual.objects.values.0.properties.fontColor",
                      value=json.dumps(want_font))
        check(False, "N-06 pathedit solid-to-Conditional should refuse")
    except PbzError as e:
        check(e.code == "BAD_REQUEST", f"N-06 pathedit guard: {e.code} {e.detail}")
        check(bytes4("v_nobg") == before_pe, "N-06 pathedit refusal changed bytes")


    # --- directed rounding: exactly 12 decimal places, first-candidate side, both orders/orientations
    import re as _re
    def bg_lum(stops, v):
        (v0, c0), (v1, c1) = stops[0], stops[-1]
        t = min(1.0, max(0.0, (v - v0) / (v1 - v0)))
        ch = [int(c0[i:i + 2], 16) + t * (int(c1[i:i + 2], 16) - int(c0[i:i + 2], 16))
              for i in (1, 3, 5)]
        def linf(c):
            c = c / 255.0
            return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * linf(ch[0]) + 0.7152 * linf(ch[1]) + 0.0722 * linf(ch[2])

    def check_directed(vid, stops, cand_a, cand_b, want_kinds):
        cases = cutoff_of(vid)
        check(len(cases) == 2, f"N-06 directed {vid}: {cases}")
        if len(cases) != 2:
            return
        check(cases[0][3] == cases[1][3] and _re.fullmatch(r"-?\d+\.\d{12}D", cases[0][3]),
              f"N-06 directed {vid} literal spelling: {cases}")
        cut = cases[0][1]
        true_flip = flip(stops, cand_a, cand_b)
        first_below = bg_lum(stops, stops[0][0]) < bg_lum(stops, stops[-1][0])
        # first candidate wins on the dark side; directed rounding moves cutoff toward that side
        err = (cut - true_flip) if first_below == (lum(cand_a) > lum(cand_b)) else (true_flip - cut)
        check(-1e-12 < err <= 0, f"N-06 directed {vid} cutoff {cut} flip {true_flip} err {err}")
        check([c[0] for c in cases] == want_kinds
              and cases[0][2] in (f"'{cand_a}'", f"'{cand_b}'")
              and cases[1][2] in (f"'{cand_a}'", f"'{cand_b}'")
              and cases[0][2] != cases[1][2],
              f"N-06 directed {vid} kinds/colors: {cases}")
        def holds(kind, v, cut):
            return {0: v == cut, 1: v > cut, 2: v >= cut, 3: v < cut, 4: v <= cut}[kind]
        owners = [c[2] for c in cases if holds(c[0], cut, cut)]
        check(owners == [f"'{cand_a}'"], f"N-06 directed {vid} equality owner: {owners}")
        at = bg_lum(stops, cut)
        def ratio(cand):
            lo, hi = sorted((lum(cand), at))
            return (hi + 0.05) / (lo + 0.05)
        check(ratio(cand_a) >= ratio(cand_b),
              f"N-06 directed {vid} first candidate contrast at cutoff")
        check(stops[0][0] < cut < stops[-1][0], f"N-06 directed {vid} cutoff strictly inside scale")
        for probe, want in ((cut - 1e-12, None), (cut + 1e-12, None)):
            owners = [c[2] for c in cases if holds(c[0], probe, cut)]
            check(len(owners) == 1, f"N-06 directed {vid} probe {probe} owners {owners}")
        below = [c[2] for c in cases if holds(c[0], cut - 1e-12, cut)]
        above = [c[2] for c in cases if holds(c[0], cut + 1e-12, cut)]
        check(below != above and f"'{cand_a}'" in below + above,
              f"N-06 directed {vid} branch selection across cutoff {below} {above}")
        opp = cut + 1e-12 if below == [f"'{cand_a}'"] else cut - 1e-12
        check(stops[0][0] < opp < stops[-1][0],
              f"N-06 directed {vid} opposite probe inside scale")
        at_opp = bg_lum(stops, opp)
        def ratio_opp(cand):
            lo, hi = sorted((lum(cand), at_opp))
            return (hi + 0.05) / (lo + 0.05)
        check(ratio_opp(cand_b) > ratio_opp(cand_a),
              f"N-06 directed {vid} second candidate wins one unit opposite")

    check_directed("v_grad", [(-50, "#8B0000"), (150, "#FFFFFF")], "#FFFFFF", "#1A1A1A", [4, 1])
    check_directed("v_grad_rev", [(-50, "#FFFFFF"), (150, "#8B0000")], "#FFFFFF", "#1A1A1A", [3, 2])
    do4("v_grad_b", sets=["values.fontColor=match:backColor:#1A1A1A:#FFFFFF"], series="[Total Sales]")
    check_directed("v_grad_b", [(-50, "#8B0000"), (150, "#FFFFFF")], "#1A1A1A", "#FFFFFF", [3, 2])
    do4("v_grad_rev_b", sets=["values.fontColor=match:backColor:#1A1A1A:#FFFFFF"], series="[Total Sales]")
    check_directed("v_grad_rev_b", [(-50, "#FFFFFF"), (150, "#8B0000")], "#1A1A1A", "#FFFFFF", [4, 1])
    # breakpoint-adjacent flip (channel linearization discontinuity near the crossing)
    do4("v_grad_break", sets=["values.fontColor=match:backColor:#000000:#121212"], series="[Total Sales]")
    check_directed("v_grad_break", [(-50, "#000000"), (150, "#FFFFFF")], "#000000", "#121212", [3, 2])

    for vid, reason in (("v_badbg_kind", "unknown comparison kind"),
                        ("v_badbg_leftlit", "unsupported operand"),
                        ("v_badbg_extra", "extra members"),
                        ("v_badbg_nocond", "missing condition"),
                        ("v_themecase", "nonliteral case color")):
        rows = show4(vid)
        check(any(f"(unsupported case 1: {reason})" in r for r in rows)
              and all(CANARY not in r for r in rows),
              f"N-06 show reason {vid}: {rows}")
    check(CANARY not in json.dumps(_layout.run(ws4, project4, page="p1")),
          "N-06 canary in inventory before cleanup")
    for vid in ("v_badfont_measurecase", "v_badfont_nested", "v_badfont_shorthex"):
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        refused4(vid, "UNSUPPORTED",
                 sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    for vid, frag in (("v_grad_omitted", "scale"), ("v_grad_themestop", "stop")):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check(frag in detail, f"N-06 {vid} diagnostic: {detail}")
    detail = refused4("v_badbg_nocond", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("case 1" in detail and "missing condition" in detail,
          f"N-06 nocond edit diagnostic: {detail}")

    COLREF = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}
    before_colcond = bytes4("v_colcond")
    do4("v_colcond", sets=MATCH, series="[Total Sales]")
    check(props4("v_colcond").get("fontColor")
          == cond([(3, 0, "#FFFFFF")], default="#1A1A1A", field=COLREF),
          f"N-06 column conditional derivation complete: {props4('v_colcond').get('fontColor')}")
    check(props4("v_colcond").get("backColor")
          == cond([(3, 0, "#8B0000")], field=COLREF),
          "N-06 column conditional background changed")
    check_preserved("v_colcond", before_colcond)
    before_colgrad = bytes4("v_colgrad")
    do4("v_colgrad", sets=MATCH, series="[Total Sales]")
    check_directed("v_colgrad", [(-50, "#8B0000"), (150, "#FFFFFF")], "#FFFFFF", "#1A1A1A", [4, 1])
    colgrad_cases = cutoff_of("v_colgrad")
    check(len(colgrad_cases) == 2, f"N-06 column gradient derivation cases: {colgrad_cases}")
    if len(colgrad_cases) == 2:
        raw_cutoff = colgrad_cases[0][3]
        want_colgrad = {"solid": {"color": {"expr": {"Conditional": {"Cases": [
            {"Condition": {"Comparison": {"ComparisonKind": 4, "Left": COLREF,
                                          "Right": nlit(raw_cutoff)}},
             "Value": nlit("'#FFFFFF'")},
            {"Condition": {"Comparison": {"ComparisonKind": 1, "Left": COLREF,
                                          "Right": nlit(raw_cutoff)}},
             "Value": nlit("'#1A1A1A'")}]}}}}}
        check(props4("v_colgrad").get("fontColor") == want_colgrad,
              f"N-06 column gradient derivation complete: {props4('v_colgrad').get('fontColor')}")
    check(props4("v_colgrad").get("backColor")
          == grad([(-50, "#8B0000"), (150, "#FFFFFF")], field=COLREF),
          "N-06 column gradient background changed")
    check_preserved("v_colgrad", before_colgrad)
    before_gf = bytes4("v_gradfont")
    do4("v_gradfont", sets=MATCH, series="[Total Sales]")
    check(props4("v_gradfont").get("fontColor") == want_font, "N-06 match over gradient font target")
    check_preserved("v_gradfont", before_gf)
    before_gf2 = bytes4("v_gradfont2")
    do4("v_gradfont2", sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    check(props4("v_gradfont2").get("fontColor") == want_font, "N-06 rules over gradient font target")
    check_preserved("v_gradfont2", before_gf2)
    check(0 < abs(lum("#632AE1") - lum("#5F592A")) <= 1e-12,
          "N-06 equal-luminance tie precondition: "
          f"{lum('#632AE1')} {lum('#5F592A')}")
    do4("v_tiebg", sets=["values.fontColor=match:backColor:#632AE1:#5F592A"], series="[Total Sales]")
    check(props4("v_tiebg").get("fontColor") == cond([(3, 0, "#632AE1")], default="#632AE1"),
          "N-06 equal-luminance tie goes to first candidate")
    do4("v_tiebg", sets=["values.fontColor=match:backColor:#5F592A:#632AE1"], series="[Total Sales]")
    check(props4("v_tiebg").get("fontColor") == cond([(3, 0, "#5F592A")], default="#5F592A"),
          "N-06 equal-luminance tie reversed order")
    rows = show4("v_canarycond")
    check(all(CANARY not in r for r in rows), f"N-06 conditional canary show: {rows}")
    refused4("v_canarycond", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    for vid in ("v_badfont_wrap",):
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        refused4(vid, "UNSUPPORTED",
                 sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    for vid in ("v_badbg_operandextra", "v_badbg_expop"):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check("case 1" in detail, f"N-06 {vid} diagnostic: {detail}")
    rows = show4("v_unknownprop")
    check(any("wobbleProp" in r and "(complex)" in r for r in rows),
          f"N-06 unknown property legacy decode: {rows}")
    rows = show4("v_grad_null")
    check(any("(unsupported gradient:" in r for r in rows),
          f"N-06 unsupported gradient show: {rows}")
    detail = refused4("v_nofont", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("solid" in detail, f"N-06 absent fontColor guidance: {detail}")
    detail = refused4("v_ow_cond", "UNSUPPORTED", sets=["values.fontColor=#000000"],
                      series="[Total Sales]")
    check("match:" in detail, f"N-06 overwrite font guidance: {detail}")
    detail = refused4("v_ow_cond", "UNSUPPORTED", sets=["values.backColor=#000000"],
                      series="[Total Sales]")
    check("pbz edit" in detail, f"N-06 overwrite back guidance: {detail}")

    # --- adversarial gradients refuse UNSUPPORTED, byte-identical
    flip_a = flip([(-0.001, "#8B0000"), (0, "#FFFFFF")])
    flip_b = flip([(0, "#FFFFFF"), (0.001, "#8B0000")])
    check(0 < flip_b - flip_a < 0.01,
          f"N-06 close transitions precondition: {flip_a} {flip_b}")
    for vid, frag in (("v_grad_double", "multiple"), ("v_grad_close", "multiple"),
                      ("v_grad_narrow", "cutoff"), ("v_grad_tiny", "cutoff"),
                      ("v_grad_huge", "cutoff"), ("v_grad_badorder", "min"),
                      ("v_grad_exp", "literal"), ("v_grad_suffix", "literal")):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check(frag in detail, f"N-06 {vid} diagnostic: {detail}")
    detail = refused4("v_grad_tangent", "UNSUPPORTED",
                      sets=["values.fontColor=match:backColor:#FFFFFF:#275C77"],
                      series="[Total Sales]")
    check("tangent" in detail, f"N-06 tangent diagnostic: {detail}")

    # --- overwrite matrix: stored Conditional/FillRule/unknown x font/non-font x solid/theme/measure
    for vid in ("v_ow_cond", "v_ow_grad", "v_ow_unknown"):
        pristine = bytes4(vid)
        for prop in ("values.fontColor", "values.backColor"):
            for repl in ("#000000", "theme:1", "measure:[Total Sales]"):
                with open(mpath4(vid), "wb") as fh:
                    fh.write(pristine)
                refused4(vid, "UNSUPPORTED", sets=[f"{prop}={repl}"], series="[Total Sales]")

    # --- fail-closed structural validation, both authoring forms
    for vid in ("v_badfont_extra", "v_nonobjfont"):
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        refused4(vid, "UNSUPPORTED",
                 sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    for vid in ("v_badfont_themecase", "v_badfont_themedefault", "v_badfont_extradefault",
                "v_badfont_binding", "v_unknownfont"):
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        refused4(vid, "UNSUPPORTED",
                 sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    for vid in ("v_badbg_measurecase", "v_badbg_nested", "v_badbg_shorthex"):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check("case 1" in detail, f"N-06 {vid} diagnostic names case: {detail}")
    detail = refused4("v_badbg_baddefault", "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    check("default" in detail.lower(), f"N-06 bad default diagnostic: {detail}")
    for vid in ("v_grad_auto", "v_grad_equal"):
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    for vid in ("v_badbg_kind", "v_badbg_leftlit", "v_badbg_extra"):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check("case 1" in detail, f"N-06 {vid} diagnostic names case: {detail}")
    rows = show4("v_noncolor")
    check(any("values.fontFamily" in r and "(complex)" in r for r in rows),
          f"N-06 non-color unknown stays complex: {rows}")
    rows = show4("v_aggbg")
    check(any("(unsupported binding: Aggregation)" in r for r in rows),
          f"N-06 show aggregation binding: {rows}")

    # --- grammar completeness
    do4("v_nobg", sets=["values.fontColor=rules:[Total Sales]>=1.5:#FFFFFF,"
                        "[Total Sales]=0:#EEEEEE,default:#1A1A1A"])
    font = props4("v_nobg").get("fontColor") or {}
    cases = (((font.get("solid") or {}).get("color") or {}).get("expr") or {}).get("Conditional", {}).get("Cases", [])
    kinds = [c["Condition"]["Comparison"]["ComparisonKind"] for c in cases]
    lits = [c["Condition"]["Comparison"]["Right"]["Literal"]["Value"] for c in cases]
    check(kinds == [2, 0] and lits == ["1.5D", "0D"], f"N-06 rules operators/decimal: {kinds} {lits}")
    refused4("v_nobg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A,default:#000000"])
    refused4("v_nobg", "UNSUPPORTED",
             sets=["values.fontColor=rules:default:#1A1A1A,[Total Sales]<0:#FFFFFF"])
    detail = refused4("v_nobg", "UNSUPPORTED",
                      sets=["values.fontColor=rules:[A:B]<0:#FFFFFF,default:#1A1A1A"])
    check("pbz edit" in detail, f"N-06 special field guidance: {detail}")
    refused4("v_nobg", "UNSUPPORTED",
             sets=["values.backColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    refused4("v_nobg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<0:theme:1,default:#1A1A1A"])
    refused4("v_rules", "BAD_REQUEST", sets=MATCH, series="[Total Sales]",
             unsets=["values.bold"])
    refused4("v_dupsel", "REFUSED", sets=MATCH, series="[Total Sales]")

    do4("v_nobg", sets=["values.fontColor=rules:[Total Sales]>-2.5:#FFFFFF,"
                        "[Total Sales]<=10:#EEEEEE,default:#1A1A1A"])
    font = props4("v_nobg").get("fontColor") or {}
    cases = (((font.get("solid") or {}).get("color") or {}).get("expr") or {}).get("Conditional", {}).get("Cases", [])
    kinds = [c["Condition"]["Comparison"]["ComparisonKind"] for c in cases]
    lits = [c["Condition"]["Comparison"]["Right"]["Literal"]["Value"] for c in cases]
    check(kinds == [1, 4] and lits == ["-2.5D", "10D"], f"N-06 rules > <= negative decimal: {kinds} {lits}")
    refused4("v_nobg", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Amount]<0:#FFFFFF,default:#1A1A1A"])
    do4("v_darkboth", sets=["values.fontColor=match:backColor:#FFFFFF:#EEEEEE"], series="[Total Sales]")
    check(props4("v_darkboth").get("fontColor") == cond([(3, 0, "#FFFFFF")], default="#FFFFFF"),
          "N-06 same candidate every case still writes Conditional")
    do4("v_ctrl", sets=["values.fontColor=#000000"], series="[Total Sales]")
    check(props4("v_ctrl").get("fontColor") == solid("#000000"),
          "N-06 stored theme replaceable (control)")
    do4("v_ctrl", sets=["values.fontColor=measure:[Total Sales]"], series="[Total Sales]")
    do4("v_ctrl", sets=["values.fontColor=theme:2"], series="[Total Sales]")
    check("ThemeDataColor" in json.dumps(props4("v_ctrl").get("fontColor")),
          "N-06 stored measure replaceable (control)")

    # --- tokenizer placeholder inside the fontColor span refuses, byte-identical
    raw_tok = open(mpath4("v_otherentry"), encoding="utf-8").read()
    head_tok, _, tail_tok = raw_tok.rpartition("'#FFFFFF'")
    with open(mpath4("v_otherentry"), "w", encoding="utf-8") as fh:
        fh.write(head_tok + "'«tok-1»'" + tail_tok)
    check("«tok-1»" in json.dumps(props4("v_otherentry", "Sales.Sales Copy").get("fontColor"),
                                  ensure_ascii=False),
          "N-06 tokenizer precondition: placeholder in selected fontColor")
    detail = refused4("v_otherentry", "UNSUPPORTED", sets=MATCH, series="[Sales Copy]")
    check("tokenizer" in detail, f"N-06 tokenizer diagnostic: {detail}")
    detail = refused4("v_otherentry", "UNSUPPORTED",
                      sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"],
                      series="[Sales Copy]")
    check("tokenizer" in detail, f"N-06 rules tokenizer diagnostic: {detail}")
    refused4("v_nofont", "UNSUPPORTED",
             sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    refused4("v_rules", "BAD_REQUEST",
             sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A",
                   "values.fontSize=12"], series="[Total Sales]")
    refused4("v_rules", "BAD_REQUEST",
             sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"],
             series="[Total Sales]", unsets=["values.bold"])

    # --- sanitized diff, validate, preflight; unrelated error still fails; canaries absent
    diff = _changes.run(ws4, project4)
    check(CANARY not in json.dumps(diff), "N-06 canary in sanitized diff")
    check("backColor" not in json.dumps(diff), "N-06 sanitized diff shows no backColor change")
    check(all("/visuals/" in f for f in diff.get("files", {}).get("changed", [])),
          f"N-06 sanitized diff only visual files: {diff.get('files')}")
    check(diff.get("result") == "CHANGED"
          and any("v_rules" in f for f in diff.get("files", {}).get("changed", [])),
          f"N-06 sanitized diff scope: {diff.get('result')} {diff.get('files')}")

    # Isolated sanitized diff: the complete structural change set is the selected
    # fontColor only, and the sanitized report identifies only that visual's format.
    tmp5 = mktmp("pbzstyle-n06-diff-")
    root5 = os.path.join(tmp5, "ws")
    test_parity.build(root5)
    vdir5 = os.path.join(root5, "Parity.Report", "definition", "pages", "p1", "visuals", "v_isodiff")
    os.makedirs(vdir5, exist_ok=True)
    with open(os.path.join(vdir5, "visual.json"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(n06_doc("v_isodiff",
                                    [entry({"backColor": DARK_BG,
                                            "fontColor": solid("#FFFFFF")})]), indent=2))
    ws5 = common.Workspace(root5)
    ws5.private = os.path.join(tmp5, "private")
    project5 = ws5.project()
    mirror.pull(ws5, project5)
    mpath5 = os.path.join(project5.mirror_report, "definition", "pages", "p1",
                          "visuals", "v_isodiff", "visual.json")
    before_iso_bytes = open(mpath5, "rb").read()
    before_iso_doc = json.loads(before_iso_bytes.decode("utf-8"))
    try:
        iso_result = style.run(ws5, project5, "p1", "v_isodiff", sets=MATCH,
                               series="[Total Sales]")
    except PbzError as e:
        check(False, f"N-06 isolated diff edit raised {e.code} {e.detail}")
        iso_result = {}
    check(CANARY not in json.dumps(iso_result), "N-06 isolated diff canary in mirror output")
    after_iso_bytes = open(mpath5, "rb").read()
    after_iso_doc = json.loads(after_iso_bytes.decode("utf-8"))

    def structural_changes(a, b, path=""):
        # The selected fontColor property is the atomic change boundary; every
        # other part of the document is compared recursively.
        if path == "visual.objects.values[0].properties.fontColor":
            return [path] if a != b else []
        if type(a) is not type(b):
            return [path]
        if isinstance(a, dict):
            out = []
            for key in sorted(set(a) | set(b)):
                child = f"{path}.{key}" if path else key
                if key not in a or key not in b:
                    out.append(child)
                else:
                    out.extend(structural_changes(a[key], b[key], child))
            return out
        if isinstance(a, list):
            if len(a) != len(b):
                return [path]
            out = []
            for i, (x, y) in enumerate(zip(a, b)):
                out.extend(structural_changes(x, y, f"{path}[{i}]"))
            return out
        return [path] if a != b else []

    check(structural_changes(before_iso_doc, after_iso_doc)
          == ["visual.objects.values[0].properties.fontColor"],
          "N-06 isolated structural change set: "
          f"{structural_changes(before_iso_doc, after_iso_doc)}")
    from pbz import pbir as _pbir5
    before_iso_text = before_iso_bytes.decode("utf-8")
    iso_node = (_pbir5.parse_json(before_iso_text).get("visual").get("objects")
                .get("values").items[0].get("properties").get("fontColor"))
    iso_prefix = before_iso_text[:iso_node.start].encode("utf-8")
    iso_suffix = before_iso_text[iso_node.end:].encode("utf-8")
    check(after_iso_bytes.startswith(iso_prefix) and after_iso_bytes.endswith(iso_suffix)
          and len(after_iso_bytes) >= len(iso_prefix) + len(iso_suffix),
          "N-06 isolated diff bytes outside fontColor span changed")
    iso_diff = _changes.run(ws5, project5)
    iso_files = iso_diff.get("files", {})
    check(iso_diff.get("result") == "CHANGED"
          and len(iso_files.get("changed", [])) == 1
          and iso_files["changed"][0].endswith("/visuals/v_isodiff/visual.json")
          and not iso_files.get("added") and not iso_files.get("removed"),
          f"N-06 isolated sanitized diff files: {iso_diff}")
    iso_report = iso_diff.get("report", [])
    check(not iso_diff.get("model") and len(iso_report) == 1
          and iso_report[0].get("kind") == "visual"
          and iso_report[0].get("id") == "v_isodiff"
          and iso_report[0].get("status") == "modified"
          and iso_report[0].get("aspects") == ["format"],
          f"N-06 isolated sanitized diff report: {iso_diff}")
    check(CANARY not in json.dumps(iso_diff), "N-06 isolated sanitized diff canary")

    # --- green gate round 1 amendment: ordinary text, endpoint probes, binding wrappers
    # Ordinary text values that merely start with the conditional prefixes stay text,
    # including combined with another ordinary assignment.
    do4("v_light", sets=["container.title.text=Rules: Monthly Revenue", "values.fontSize=12"])
    rows = show4("v_light")
    check(any("container.title.text" in r and "Rules: Monthly Revenue" in r for r in rows),
          f"N-06 ordinary Rules: text: {rows}")
    do4("v_light", sets=["container.title.text=Match: Point"])
    rows = show4("v_light")
    check(any("container.title.text" in r and "Match: Point" in r for r in rows),
          f"N-06 ordinary Match: text: {rows}")
    # Conditional grammar targeted at backColor stays a precise refusal.
    refused4("v_rules", "UNSUPPORTED",
             sets=["values.backColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"],
             series="[Total Sales]")
    # Endpoint-probe cutoffs: the cutoff is strictly interior, the adjacent
    # validation probe sits exactly on a scale endpoint, both orientations.
    do4("v_grad_endpoint",
        sets=["values.fontColor=match:backColor:#000000:#FFFFFF"], series="[Total Sales]")
    check(props4("v_grad_endpoint").get("fontColor") ==
          cond([(3, "0.000000000001", "#FFFFFF"), (2, "0.000000000001", "#000000")], default=None),
          f"N-06 gradient endpoint probe: {props4('v_grad_endpoint').get('fontColor')}")
    do4("v_grad_endpoint_rev",
        sets=["values.fontColor=match:backColor:#000000:#FFFFFF"], series="[Total Sales]")
    check(props4("v_grad_endpoint_rev").get("fontColor") ==
          cond([(4, "0.000000000001", "#000000"), (1, "0.000000000001", "#FFFFFF")], default=None),
          f"N-06 gradient endpoint probe reversed: {props4('v_grad_endpoint_rev').get('fontColor')}")
    # Binding classification requires an exact wrapper; extra members stay (complex).
    for vid in ("v_bindwrap_col", "v_bindwrap_agg", "v_bindwrap_unknown"):
        rows = show4(vid)
        check(any("values.backColor" in r and "(complex)" in r for r in rows)
              and all("(unsupported binding" not in r for r in rows),
              f"N-06 malformed binding wrapper {vid}: {rows}")

    # --- green gate round 2 amendment: canvas guard, type-resolved disambiguation
    # Conditional syntax on a non-font color property refuses precisely whatever the
    # candidate or field spelling; the same strings on a text property stay text.
    for raw in ("values.backColor=match:backColor:theme:1:#1A1A1A",
                "values.backColor=rules:Sales[Total Sales]<0:#FFFFFF,default:#1A1A1A",
                "values.backColor=rules:[Total Sales]<0:#FFF,default:#1A1A1A"):
        detail = refused4("v_rules", "UNSUPPORTED", sets=[raw], series="[Total Sales]")
        check("fontColor" in detail, f"N-06 non-font diagnostic names restriction: {detail}")
    do4("v_light", sets=["container.title.text=match:backColor:foo:bar", "values.fontSize=13"])
    rows = show4("v_light")
    check(any("container.title.text" in r and "match:backColor:foo:bar" in r for r in rows)
          and any("values.fontSize" in r and "13" in r for r in rows),
          f"N-06 conditional-looking text stays text, combined: {rows}")
    do4("v_light", sets=["container.title.text=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
    rows = show4("v_light")
    check(any("container.title.text" in r
              and "rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A" in r for r in rows),
          f"N-06 conditional-looking rules text stays text: {rows}")
    # Canvas colors carry the same overwrite guard; recognized values stay replaceable
    # and unset still removes a conditional canvas color.
    pj4 = os.path.join(project4.mirror_report, "definition", "pages", "p1", "page.json")
    pdoc4 = json.load(open(pj4, encoding="utf-8"))
    pdoc4.setdefault("objects", {})["background"] = [{"properties": {"color": DARK_BG}}]
    with open(pj4, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(pdoc4, indent=2))
    canvas_before = open(pj4, "rb").read()
    for raw in ("background.color=#112233", "background.color=theme:1"):
        try:
            style.run_canvas(ws4, project4, "p1", sets=[raw])
            check(False, f"N-06 canvas guard {raw} should fail")
        except PbzError as e:
            check(e.code == "UNSUPPORTED", f"N-06 canvas guard {raw}: {e.code} {e.detail}")
        check(open(pj4, "rb").read() == canvas_before,
              f"N-06 canvas guard {raw} changed page bytes")
    style.run_canvas(ws4, project4, "p1", unsets=["background.color"])
    pdoc4 = json.load(open(pj4, encoding="utf-8"))
    check("color" not in json.dumps(pdoc4.get("objects") or {}),
          f"N-06 canvas unset conditional: {pdoc4.get('objects')}")
    def canvas_color():
        doc = json.load(open(pj4, encoding="utf-8"))
        return doc["objects"]["background"][0]["properties"]["color"]
    style.run_canvas(ws4, project4, "p1", sets=["background.color=#112233"])
    check(canvas_color() == solid("#112233"), f"N-06 canvas literal set: {canvas_color()}")
    style.run_canvas(ws4, project4, "p1", sets=["background.color=theme:1"])
    check(canvas_color() == {"solid": {"color": {"expr":
          {"ThemeDataColor": {"ColorId": 1, "Percent": 0}}}}},
          f"N-06 canvas theme replaces literal: {canvas_color()}")
    style.run_canvas(ws4, project4, "p1", sets=["background.color=#445566"])
    check(canvas_color() == solid("#445566"),
          f"N-06 canvas literal replaces theme: {canvas_color()}")

    # Guard refusal does not suppress inspection: conditional, gradient, and binding
    # values stay inspectable while ordinary overwrites refuse byte-identical.
    rows = show4("v_grad")
    check(any("values.backColor" in r and "gradient: [Total Sales] -50 #8B0000 .. 150 #FFFFFF" in r
               for r in rows), f"N-06 gradient inspectable under guard: {rows}")
    refused4("v_grad", "UNSUPPORTED", sets=["values.backColor=#112233"], series="[Total Sales]")
    rows = show4("v_colbg")
    check(any("(unsupported binding: Column)" in r for r in rows),
          f"N-06 binding inspectable under guard: {rows}")
    refused4("v_colbg", "UNSUPPORTED", sets=["values.backColor=#112233"], series="[Total Sales]")
    # ComparisonKind strict typing: boolean, float, and string kinds are unknown.
    for vid in ("v_kindbool", "v_kindfloat", "v_kindstr"):
        rows = show4(vid)
        check(any("(unsupported case 1: unknown comparison kind)" in r for r in rows),
              f"N-06 comparison kind typing {vid}: {rows}")
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check("case 1" in detail and "unknown comparison kind" in detail,
              f"N-06 copied kind diagnostic {vid}: {detail}")

    for vid in ("v_kindfont", "v_kindfontfloat", "v_kindfontstr"):
        detail = refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
        check("unknown comparison kind" in detail, f"N-06 target kind diagnostic {vid}: {detail}")
        detail = refused4(vid, "UNSUPPORTED",
                          sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"],
                          series="[Total Sales]")
        check("unknown comparison kind" in detail, f"N-06 target kind rules diagnostic {vid}: {detail}")
    rows = show4("v_kinds")
    check(any(all(f"[Total Sales] {op} {n} -> #8B0000" in r
                  for op, n in (("=", 0), (">", 1), (">=", 2), ("<", 3), ("<=", 4)))
              for r in rows), f"N-06 valid comparison kinds 0..4: {rows}")
    # Valid kinds copy and replace successfully, conditions preserved.
    check(props4("v_kinds")["backColor"]["solid"]["color"]["expr"]["Conditional"]
          ["DefaultValue"] == nlit("'#FFFFFF'"),
          "N-06 v_kinds background default precondition (cond() default #FFFFFF)")
    before_kinds = bytes4("v_kinds")
    do4("v_kinds", sets=MATCH, series="[Total Sales]")
    check_preserved("v_kinds", before_kinds)
    check(props4("v_kinds").get("fontColor") ==
          cond([(0, 0, "#FFFFFF"), (1, 1, "#FFFFFF"), (2, 2, "#FFFFFF"),
                (3, 3, "#FFFFFF"), (4, 4, "#FFFFFF")], default="#1A1A1A"),
          f"N-06 valid kinds copied: {props4('v_kinds').get('fontColor')}")
    do4("v_kindvalid", sets=MATCH, series="[Total Sales]")
    check(props4("v_kindvalid").get("fontColor") == want_font,
          f"N-06 valid conditional target match: {props4('v_kindvalid').get('fontColor')}")
    before_valid = bytes4("v_kindvalid")
    do4("v_kindvalid",
        sets=["values.fontColor=rules:[Total Sales]>=5:#1A1A1A,default:#FFFFFF"],
        series="[Total Sales]")
    check_preserved("v_kindvalid", before_valid)
    check(props4("v_kindvalid").get("fontColor") ==
          cond([(2, 5, "#1A1A1A")], default="#FFFFFF"),
          f"N-06 valid conditional target rules: {props4('v_kindvalid').get('fontColor')}")
    # Recognized stored forms remain replaceable: measure, direct literal, direct theme.
    for vid in ("v_guard_measfont", "v_guard_directlit", "v_guard_directtheme",
                "v_guard_shorthex"):
        do4(vid, sets=["values.fontColor=#112233"], series="[Total Sales]")
        check(props4(vid).get("fontColor") == solid("#112233"),
              f"N-06 recognized form replaceable {vid}: {props4(vid).get('fontColor')}")
    # Non-finite Percent: strict document parsing refuses such a file before style
    # loads it, so the classifier is pinned directly, with finite controls.
    import inspect as _inspect
    def decode_color(node):
        if len(_inspect.signature(style.decode).parameters) > 1:
            return style.decode(node, "color")
        return style.decode(node)
    for pct in (float("inf"), float("-inf"), float("nan")):
        check(decode_color({"solid": {"color": {"expr": {"ThemeDataColor":
              {"ColorId": 1, "Percent": pct}}}}}) == "(complex)",
              f"N-06 non-finite Percent decode {pct}")
    simple = getattr(style, "_simple_color", None)
    exact = getattr(style, "_exact_color_expr", None)
    nan_theme = {"solid": {"color": {"expr": {"ThemeDataColor":
                 {"ColorId": 1, "Percent": float("nan")}}}}}
    check(simple is not None and exact is not None
          and simple(exact(nan_theme)) is None,
          "N-06 non-finite Percent guard predicate")
    for pct, want in ((0, "theme:1:0"), (0.5, "theme:1:0.5")):
        check(decode_color({"solid": {"color": {"expr": {"ThemeDataColor":
              {"ColorId": 1, "Percent": pct}}}}}) == want,
              f"N-06 finite Percent decode {pct}")
    # Structural guard recognition: malformed theme/measure/wrapper values decode
    # (complex) and refuse ordinary overwrites byte-identical.
    for vid in ("v_guard_boolcolorid", "v_guard_boolpercent", "v_guard_floatcolorid",
                "v_guard_strcolorid", "v_guard_strpercent",
                "v_guard_tokenmeasure", "v_guard_extrawrap"):
        rows = show4(vid)
        check(any("values.fontColor" in r and "(complex)" in r for r in rows),
              f"N-06 guard recognition decode {vid}: {rows}")
        refused4(vid, "UNSUPPORTED", sets=["values.fontColor=#112233"], series="[Total Sales]")
    for vid in ("v_kindfont", "v_kindfontfloat", "v_kindfontstr"):
        rows = show4(vid)
        check(any("values.fontColor" in r
                  and "(unsupported case 1: unknown comparison kind)" in r for r in rows),
              f"N-06 invalid kind target inspection {vid}: {rows}")
        refused4(vid, "UNSUPPORTED", sets=["values.fontColor=#112233"], series="[Total Sales]")
    # Wallpaper canvas color carries the guard too.
    pdoc4 = json.load(open(pj4, encoding="utf-8"))
    pdoc4.setdefault("objects", {})["outspace"] = [{"properties": {"color": DARK_BG}}]
    with open(pj4, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(pdoc4, indent=2))
    canvas_before = open(pj4, "rb").read()
    try:
        style.run_canvas(ws4, project4, "p1", sets=["wallpaper.color=#112233"])
        check(False, "N-06 wallpaper guard should fail")
    except PbzError as e:
        check(e.code == "UNSUPPORTED", f"N-06 wallpaper guard: {e.code} {e.detail}")
    check(open(pj4, "rb").read() == canvas_before, "N-06 wallpaper guard changed page bytes")
    style.run_canvas(ws4, project4, "p1", unsets=["wallpaper.color"])
    pdoc4 = json.load(open(pj4, encoding="utf-8"))
    check("outspace" not in (pdoc4.get("objects") or {}),
          f"N-06 wallpaper unset conditional: {pdoc4.get('objects')}")
    style.run_canvas(ws4, project4, "p1", sets=["wallpaper.color=#112233"])
    pdoc4 = json.load(open(pj4, encoding="utf-8"))
    check(pdoc4["objects"]["outspace"][0]["properties"]["color"] == solid("#112233"),
          f"N-06 wallpaper recognized color set: {pdoc4.get('objects')}")

    # Malformed outer wrappers inspect as (complex); edits still refuse byte-identical.
    for vid in ("v_wrap_outer", "v_wrap_solid", "v_wrap_color", "v_wrap_expr", "v_wrap_grad"):
        rows = show4(vid)
        check(any("values.backColor" in r and "(complex)" in r for r in rows)
              and all("(unsupported conditional" not in r and "(unsupported gradient" not in r
                      for r in rows),
              f"N-06 malformed wrapper inspection {vid}: {rows}")
        refused4(vid, "UNSUPPORTED", sets=MATCH, series="[Total Sales]")
    # A resolved non-color fontColor property keeps ordinary handling, combined
    # assignments included, with no --series requirement for match:-looking text.
    real_objects_for = style._objects_for
    style._objects_for = lambda ws, project, vt: (
        {"values": {"fontColor": "text", "fontSize": "numeric"}}, "contract")
    try:
        def unscoped4(vid):
            doc = json.load(open(mpath4(vid), encoding="utf-8"))
            for e in doc["visual"]["objects"]["values"]:
                if not e.get("selector"):
                    return e["properties"]
            return {}
        do4("v_light", sets=["values.fontColor=match:backColor:foo:bar", "values.fontSize=14"])
        check(unscoped4("v_light").get("fontColor") ==
              {"expr": {"Literal": {"Value": "'match:backColor:foo:bar'"}}},
              f"N-06 non-color fontColor text: {unscoped4('v_light').get('fontColor')}")
        check(unscoped4("v_light").get("fontSize") ==
              {"expr": {"Literal": {"Value": "14D"}}},
              f"N-06 non-color combined fontSize: {unscoped4('v_light').get('fontSize')}")
        do4("v_light", sets=["values.fontColor=rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A"])
        check(unscoped4("v_light").get("fontColor") ==
              {"expr": {"Literal": {"Value":
               "'rules:[Total Sales]<0:#FFFFFF,default:#1A1A1A'"}}},
              f"N-06 non-color fontColor rules text: {unscoped4('v_light').get('fontColor')}")
    finally:
        style._objects_for = real_objects_for

    # Privacy diagnostics run while the conditional-expression, string-literal, and
    # unknown-expression-key canary fixtures are still present. Structural errors are
    # allowed; canary disclosure is not.
    for vid in ("v_canarycond", "v_strcase", "v_unknownkey"):
        check(os.path.isfile(mpath4(vid)), f"N-06 privacy fixture missing before diagnostics: {vid}")

    def diagnostic_surface(label, fn):
        try:
            rendered = json.dumps(fn(), default=str)
        except PbzError as e:
            rendered = f"{e.code} {e.detail or ''}"
        check(CANARY not in rendered,
              f"N-06 canary in {label} diagnostics before cleanup: {rendered[:500]}")

    diagnostic_surface("validation", lambda: validate.run_mirror(ws4, project4))
    diagnostic_surface("checker", lambda: pbircheck.run(project4.mirror_report))
    diagnostic_surface("preflight", lambda: mirror.preflight(ws4, project4))
    diagnostic_surface("inventory", lambda: _layout.run(ws4, project4, page="p1"))
    import shutil as _shutil
    for vid in ("v_nonobjfont", "v_badfont_extra", "v_badbg_kind", "v_badbg_leftlit", "v_badbg_extra",
                "v_ow_unknown", "v_unknownkey", "v_strcase", "v_themecase", "v_grad_null",
                "v_grad_exp", "v_grad_suffix", "v_grad_badorder", "v_noncolor", "v_dupsel",
                "v_otherentry", "v_unknownfont", "v_aggbg", "v_colbg", "v_badfont_themecase",
                "v_badfont_themedefault", "v_badfont_extradefault", "v_badfont_binding",
                "v_badbg_measurecase", "v_badbg_nested", "v_badbg_shorthex", "v_badbg_baddefault",
                "v_grad_auto", "v_grad_equal", "v_badfont_measurecase", "v_badfont_nested",
                "v_badfont_shorthex", "v_badbg_nocond", "v_grad_omitted", "v_grad_themestop",
                "v_canarycond", "v_badfont_wrap", "v_badbg_operandextra", "v_badbg_expop",
                "v_unknownprop", "v_bindwrap_col", "v_bindwrap_agg", "v_bindwrap_unknown",
                "v_kindbool", "v_kindfloat", "v_kindstr", "v_kindfont",
                "v_guard_boolcolorid", "v_guard_boolpercent",
                "v_guard_tokenmeasure", "v_guard_extrawrap", "v_kindfontfloat", "v_kindfontstr",
                "v_guard_floatcolorid", "v_guard_strcolorid", "v_guard_strpercent",
                "v_wrap_outer", "v_wrap_solid", "v_wrap_color", "v_wrap_expr", "v_wrap_grad"):
        _shutil.rmtree(os.path.dirname(mpath4(vid)), ignore_errors=True)
    check(not [f for f in validate.run_mirror(ws4, project4) if f["severity"] == "error"],
          f"N-06 edited fixture fails mirror validation: {validate.run_mirror(ws4, project4)}")
    check(not pbircheck.run(project4.mirror_report),
          f"N-06 edited fixture fails checks: {pbircheck.run(project4.mirror_report)}")
    pre = mirror.preflight(ws4, project4)
    check(pre.get("result") == "PREFLIGHT_OK", f"N-06 preflight: {pre.get('result')}")
    check(CANARY not in json.dumps(pre), "N-06 canary in preflight diagnostics")
    check(CANARY not in json.dumps(validate.run_mirror(ws4, project4)),
          "N-06 canary in validation diagnostics")
    check(CANARY not in json.dumps(pbircheck.run(project4.mirror_report)),
          "N-06 canary in checker diagnostics")
    check(CANARY not in json.dumps(_layout.run(ws4, project4, page="p1")), "N-06 canary in inventory")
    doc = json.load(open(mpath4("v_rules"), encoding="utf-8"))
    doc["visual"]["objects"]["wobble"] = [{"properties": {"x": lit("true")}}]
    with open(mpath4("v_rules"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2))
    check("PBIR_OBJECT_UNKNOWN" in {f["code"] for f in pbircheck.run(project4.mirror_report)},
          "N-06 unrelated validation error no longer fails")


    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
