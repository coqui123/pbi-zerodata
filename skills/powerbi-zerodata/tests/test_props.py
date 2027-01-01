"""Typed model property edits (`pbz set` / `pbz get`) on the synthetic parity project: descriptions
(/// lines), display folders, format strings, hidden and key flags, data category, summarize-by,
sort-by with loop refusal, bulk selection, unset, refusals, and a push that TOM validates.

Run: python tests/test_props.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
from unittest.mock import patch
from contextlib import redirect_stdout

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import cli, common, mirror, props, tmdl, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def block_and_cap_checks(check) -> None:
    """A-props-4: get() reads back the block-type properties run() writes, and discloses its 500 cap.

    Uses its own workspace so the main flow (and its TOM push) is untouched."""
    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-cap-"); tmp = tmp_obj.name
    try:
        _block_and_cap_body(check, tmp)
    finally:
        tmp_obj.cleanup()


def _block_and_cap_body(check, tmp) -> None:
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    mdef = os.path.join(project.mirror_model, "definition")

    # Block-type read-back: lineageTag, detailRowsExpression, alternateOf.
    tag = tmdl.load_model(mdef).measure("Total Sales").node.props.get("lineageTag", "").strip()
    check(bool(tag), "fixture: [Total Sales] has a lineageTag")
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check(g.get("lineageTag") == tag, f"get lineageTag: {g.get('lineageTag')!r} want {tag!r}")
    props.run(ws, project, "[Total Sales]", ["lineageTag=regenerate"])
    new_tag = tmdl.load_model(mdef).measure("Total Sales").node.props.get("lineageTag", "").strip()
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check(new_tag != tag and g.get("lineageTag") == new_tag,
          f"get lineageTag after regenerate: {g.get('lineageTag')!r} want {new_tag!r}")

    detail = "VALUES(Sales[CustomerKey])"
    props.run(ws, project, "[Total Sales]", [f"detailRowsExpression={detail}"])
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check(g.get("detailRowsExpression") == detail, f"get detailRowsExpression: {g.get('detailRowsExpression')!r}")
    if isinstance(g.get("detailRowsExpression"), str):
        r = props.run(ws, project, "[Total Sales]", [f"detailRowsExpression={g['detailRowsExpression']}"])
        check(r["result"] == "NOTHING_TO_CHANGE", f"detailRowsExpression read-back re-applies as a no-op: {r}")

    detail = " \r\n    FILTER(\r\n        Sales,  \n  \r        Sales[Amount] > 0\r\n    )  \n\t"
    props.run(ws, project, "[Total Sales]", [f"detailRowsExpression={detail}"])
    detail = props.get(ws, project, "[Total Sales]")["objects"][0].get("detailRowsExpression")
    check(detail == "FILTER(\n    Sales,  \n\n    Sales[Amount] > 0\n)  ",
          f"get multiline detailRowsExpression: {detail!r}")
    if isinstance(detail, str):
        r = props.run(ws, project, "[Total Sales]", [f"detailRowsExpression={detail}"])
        check(r["result"] == "NOTHING_TO_CHANGE", f"multiline detailRowsExpression read-back re-applies as a no-op: {r}")

    props.run(ws, project, "[Sales Copy]", ["alternateOf=sum: 'Sales'[Amount]"])
    alt = props.get(ws, project, "[Sales Copy]")["objects"][0].get("alternateOf")
    check(isinstance(alt, str) and alt.lower().startswith("sum:") and "[Amount]" in alt,
          f"get alternateOf in editor syntax: {alt!r}")
    if isinstance(alt, str):
        try:
            r = props.run(ws, project, "[Sales Copy]", [f"alternateOf={alt}"])
            check(r["result"] == "NOTHING_TO_CHANGE", f"alternateOf read-back re-applies as a no-op: {r}")
        except PbzError as e:
            check(False, f"alternateOf read-back {alt!r} is not accepted by run(): {e.code} {e.detail}")
    props.run(ws, project, "[Sales Copy]", ["alternateOf=sum: [Total Sales]"])
    alt = props.get(ws, project, "[Sales Copy]")["objects"][0].get("alternateOf")
    check(isinstance(alt, str) and alt.lower().startswith("sum:") and "[Total Sales]" in alt,
          f"get alternateOf over a measure: {alt!r}")

    # Cap disclosure: at or under 500, and over 500. `more` is the count beyond 500
    # (mirroring run()'s convention), an integer, 0 when not truncated.
    one = props.get(ws, project, "[Total Sales]")
    check(one.get("objects_total") == 1 and type(one.get("more")) is int and one.get("more") == 0,
          f"get under the cap: objects_total={one.get('objects_total')!r} more={one.get('more')!r}")
    path = os.path.join(mdef, "tables", "Sales.tmdl")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    marker = "\tpartition Sales = m\n"
    check(marker in text, "fixture: Sales partition marker")
    block = "".join(f"\tmeasure 'Cap {i:04d}' = 1\n\t\tlineageTag: 90000000-0000-0000-0000-{i:012d}\n\n"
                    for i in range(520))
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text.replace(marker, block + marker, 1))
    total = len(props._objects(tmdl.load_model(mdef), None, "measure", None, None, None))
    check(total > 520, f"fixture: {total} measures selected")
    many = props.get(ws, project, None, kind="measure")
    check(len(many["objects"]) == 500, f"get caps at 500: {len(many['objects'])}")
    check(many.get("objects_total") == total and type(many.get("more")) is int
          and many.get("more") == total - 500,
          f"get over the cap: objects_total={many.get('objects_total')!r} want {total}, more={many.get('more')!r}")
    sales = props.get(ws, project, None, kind="measure", match="^Cap 0[0-4]")
    check(len(sales["objects"]) == 500 and sales.get("objects_total") == 500
          and type(sales.get("more")) is int and sales.get("more") == 0,
          f"get at exactly the cap: {len(sales['objects'])} objects_total={sales.get('objects_total')!r} "
          f"more={sales.get('more')!r}")


def _tree_bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as handle:
                out[os.path.relpath(path, root).replace("\\", "/")] = handle.read()
    return out


def props_contract_checks(check) -> None:
    """T53-5: refusals do not mutate, read-backs are exact, bulk selections are exact, sort loops of
    any length are refused, sortByColumn unsets, and one request is all-or-nothing.

    Uses its own workspace so the main flow (and its TOM push) is untouched."""
    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-contract-"); tmp = tmp_obj.name
    try:
        _props_contract_body(check, tmp)
    except Exception as e:  # noqa: BLE001 - one arm's crash must not mask the suite's other checks
        check(False, f"T53-5 contract checks raised {type(e).__name__}: {e}")
    finally:
        tmp_obj.cleanup()


def _props_contract_body(check, tmp) -> None:
    import re
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    mdef = os.path.join(project.mirror_model, "definition")
    model = lambda: tmdl.load_model(mdef)  # noqa: E731
    one = lambda target: props.get(ws, project, target)["objects"][0]  # noqa: E731

    def refused_unchanged(fn, *args, code, **kw):
        before = _tree_bytes(mdef)
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")
        check(_tree_bytes(mdef) == before, f"refusal {args[2:]} {kw} changed model files")

    # every refusal of the main flow leaves the model files byte-identical
    refused_unchanged(props.run, ws, project, "[Total Sales]", ["description=First", "description=Second"],
                      code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "[Total Sales]", ["description=First"], unsets=["description"],
                      code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Date'[MonthNo]", ["sortByColumn=Month"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Date'[Month]", ["sortByColumn=Month"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Date'[Month]", ["sortByColumn=Nope"], code="NOT_FOUND")
    refused_unchanged(props.run, ws, project, "[Total Sales]", ["summarizeBy=sum"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Sales'[Amount]", ["summarizeBy=median"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Sales'[Amount]", ["dataType=string"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "[Total Sales]", ["description=has «lit#1» token"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "'Sales'", ["dataCategory=City"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, None, ["isHidden=true"], code="BAD_REQUEST")
    refused_unchanged(props.run, ws, project, "[Nope]", ["isHidden=true"], code="NOT_FOUND")

    # one request with a valid and an invalid assignment is all-or-nothing
    refused_unchanged(props.run, ws, project, "'Sales'[Amount]", ["displayFolder=Mixed", "summarizeBy=median"],
                      code="BAD_REQUEST")
    check("displayFolder" not in one("'Sales'[Amount]"), "a refused request wrote its valid assignment")

    # exact read-back of every exercised property
    r = props.run(ws, project, "[Total Sales]", ["description=Read back", "formatString=0.0", "displayFolder=KPIs"])
    check(r["result"] == "CHANGED", f"set: {r}")
    g = one("[Total Sales]")
    check(g.get("description") == "Read back" and g.get("formatString") == "0.0" and g.get("displayFolder") == "KPIs",
          f"read-back of description/formatString/displayFolder: {g}")
    check(model().measure("Total Sales").format_string == "0.0", "formatString not parsed back")
    props.run(ws, project, "'Sales'[Amount]", ["summarizeBy=count", "dataCategory=Uncategorized"])
    g = one("'Sales'[Amount]")
    check(g.get("summarizeBy") == "count", f"combined set summarizeBy read-back: {g}")
    check(g.get("dataCategory") == "Uncategorized", f"combined set dataCategory read-back: {g}")
    props.run(ws, project, "'Sales'[Region]", ["isHidden=true"])
    check(one("'Sales'[Region]").get("isHidden") is True and model().column("Sales", "Region").hidden,
          "isHidden read-back")

    # bulk selections are exactly the fixture objects the filters select, and parse back
    sales = model().table("Sales")
    want = {f"[{m.name}]" for m in sales.measures.values() if re.search("Unused", m.name, re.I)}
    check(want == {"[Base Unused]", "[Top Unused]"}, f"fixture: Unused measures {want}")
    r = props.run(ws, project, None, ["displayFolder=Base"], kind="measure", table="Sales", match="Unused")
    check({c["object"] for c in r["changed"]} == want and len(r["changed"]) == len(want), f"bulk by match: {r}")
    for label in sorted(want):
        check(one(label).get("displayFolder") == "Base", f"bulk displayFolder read-back {label}")
        check(model().measure(label[1:-1]).folder == "Base", f"bulk displayFolder parse-back {label}")
    keys = {f"'Sales'[{c.name}]" for c in sales.columns.values() if re.search("Key$", c.name, re.I)}
    check(keys == {"'Sales'[CustomerKey]", "'Sales'[DateKey]", "'Sales'[ShipDateKey]", "'Sales'[DueDateKey]"},
          f"fixture: Sales key columns {keys}")
    r = props.run(ws, project, None, ["isHidden=true"], kind="column", table="Sales", match="Key$")
    check({c["object"] for c in r["changed"]} == keys and len(r["changed"]) == len(keys)
          and all(c["changes"] == ["isHidden"] for c in r["changed"]), f"bulk hide keys: {r}")
    after = model()
    for label in sorted(keys):
        check(after.column("Sales", label.split("[", 1)[1][:-1]).hidden, f"bulk isHidden parse-back {label}")
        check(one(label).get("isHidden") is True, f"bulk isHidden read-back {label}")

    # a three-column sort loop is refused like a two-column one, without writing
    r = props.run(ws, project, "'Date'[MonthNo]", ["sortByColumn=Year"])
    check(r["result"] == "CHANGED" and model().column("Date", "MonthNo").sort_by == "Year", f"MonthNo by Year: {r}")
    check(model().column("Date", "Month").sort_by == "MonthNo", "fixture: Month sorts by MonthNo")
    refused_unchanged(props.run, ws, project, "'Date'[Year]", ["sortByColumn=Month"], code="BAD_REQUEST")
    check(not model().column("Date", "Year").sort_by, "a three-column sort loop was written")

    # sortByColumn unset
    check(one("'Date'[Month]").get("sortByColumn") == "MonthNo", "sortByColumn read-back")
    r = props.run(ws, project, "'Date'[Month]", [], unsets=["sortByColumn"])
    check(r["result"] == "CHANGED" and r["changed"][0]["changes"] == ["-sortByColumn"], f"sortByColumn unset: {r}")
    check("sortByColumn" not in one("'Date'[Month]") and not model().column("Date", "Month").sort_by,
          "sortByColumn still present after unset")


def consent_list_persistence_checks(check) -> None:
    """A-consent-2: listing status persists an invalidated receipt exactly like a single status call,
    and a receipt whose save fails is omitted from the listing."""
    from types import SimpleNamespace
    from unittest.mock import patch
    from pbz import consent
    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-consent-"); tmp = tmp_obj.name
    patches = [patch("pbz.consent.dpapi.load_key", return_value=b"synthetic-key" * 3),
               patch("pbz.consent.dpapi.protect", side_effect=lambda b: b),
               patch("pbz.consent.dpapi.unprotect", side_effect=lambda b: b)]
    for p in patches:
        p.start()
    try:
        root = os.path.join(tmp, "workspace")
        os.makedirs(root)
        ws = SimpleNamespace(root=root, private=os.path.join(tmp, "private"))
        src = os.path.join(root, "requirements.txt")
        with open(src, "wb") as handle:
            handle.write(b"Synthetic requirements only")
        req = consent.request(ws, src, "requirements")
        record = os.path.join(ws.private, "source-consents", req["id"] + ".bin")
        with open(record, "rb") as handle:
            pending = handle.read()
        check(json.loads(pending)["status"] == "PENDING", "consent fixture: receipt is PENDING")
        with open(src, "wb") as handle:
            handle.write(b"Synthetic requirements, changed")

        listed = consent.status(ws, None)
        rows = listed["requests"]
        check(len(rows) == 1 and rows[0]["status"] == "CHANGED" and rows[0]["attested_no_sensitive_data"] is False,
              f"consent list status: {rows}")
        with open(record, "rb") as handle:
            list_bytes = handle.read()
        stored = json.loads(list_bytes)
        check(stored["status"] == "CHANGED" and stored["attested_no_sensitive_data"] is False,
              f"consent list path did not persist the CHANGED receipt: {stored.get('status')}")

        with open(record, "wb") as handle:
            handle.write(pending)
        single = consent.status(ws, req["id"])
        check(single["status"] == "CHANGED" and single["attested_no_sensitive_data"] is False,
              f"consent single status: {single}")
        with open(record, "rb") as handle:
            single_bytes = handle.read()
        check(list_bytes == single_bytes, "consent list path and single path persist different receipts")

        with open(record, "wb") as handle:
            handle.write(pending)
        with patch("pbz.consent._save", side_effect=PbzError("CONSENT_UNAVAILABLE", "private consent storage is unavailable")):
            failed = consent.status(ws, None)
        check(failed["requests"] == [] and failed["total"] == 1,
              f"consent list path reported a receipt whose save failed: {failed}")
        with open(record, "rb") as handle:
            check(handle.read() == pending, "a failed consent save changed the stored receipt")
    except Exception as e:  # noqa: BLE001
        check(False, f"A-consent-2 checks raised {type(e).__name__}: {e}")
    finally:
        for p in reversed(patches):
            p.stop()
        tmp_obj.cleanup()


def layout_num_checks(check) -> None:
    """A-layout-2, dispositioned by amendment 2: the scan observed that _num returns infinity for an
    overflow literal and the value chokes the later int() conversion. That fail-loud behavior is the
    verified twin contract (tests/test_disclosure_gate.py pins OverflowError at every version), so
    this witness pins it: finite literals read exactly, overflow literals read as infinity, and the
    int() conversion of the infinite coordinate raises OverflowError."""
    from pbz import layout, pbir
    try:
        for literal, want in (("1e999", float("inf")), ("-1e999", float("-inf"))):
            node = pbir.parse_json('{"width": %s}' % literal)
            got = layout._num(node, "width", 7.0)
            check(got == want, f"layout._num({literal}) = {got!r}, want {want!r} (the pinned flow)")
            try:
                int(got)
                check(False, f"layout conversion of {literal} did not raise OverflowError")
            except OverflowError:
                pass
        node = pbir.parse_json('{"width": 12.5, "height": -3}')
        check(layout._num(node, "width", 7.0) == 12.5 and layout._num(node, "height", 7.0) == -3.0,
              "layout._num finite literals changed")
        check(layout._num(node, "missing", 7.0) == 7.0, "layout._num missing key changed")
    except Exception as e:  # noqa: BLE001
        check(False, f"A-layout-2 checks raised {type(e).__name__}: {e}")


def layout_canvas_checks(check) -> None:
    """A-layout-1: a wholly off-canvas visual with finite geometry, both extents non-negative, and a
    positive finite page draws no cells on any side and cannot crash the map. The right/bottom crash
    was already fixed after the scan and is pinned by PKG-N-16; what remains is the phantom left/top
    rendering (label stamps and near-edge fragments) and the finite x + w / y + h overflow skip.
    Fixture convention: horizontal cases use y 100 height 100, vertical cases use x 100 width 100,
    type card, not hidden, z 0, on a 1280 by 720 page unless a case states its page size. Interior
    cells are the non-space cells inside the map border. Controls pin the exact base cell sets
    (box(r0, c0, r1, c1) is that perimeter with the label at (r0 + 1, c0 + 1)), the non-finite
    fail-loud behavior, negative-size and degenerate-page drawing, and _lint findings."""
    from types import SimpleNamespace
    from pbz import layout
    inf, nan = float("inf"), float("nan")

    def vis(x, y, w, h, **kw):
        v = {"id": "v1", "type": "card", "x": float(x), "y": float(y), "w": float(w), "h": float(h),
             "z": 0.0, "tab": -1.0, "hidden": False, "group": "", "fields": []}
        v.update(kw)
        return v

    def cells(v, pw=1280.0, ph=720.0):
        m = layout._canvas([v], pw, ph)
        return tuple((r, c, ch) for r, row in enumerate(m[1:-1])
                     for c, ch in enumerate(row[1:-1]) if ch != " ")

    def box(r0, c0, r1, c1):
        out = []
        for r in range(r0, r1 + 1):
            for c in range(c0, c1 + 1):
                er, ec = r in (r0, r1), c in (c0, c1)
                if er or ec:
                    out.append((r, c, "+" if er and ec else ("-" if er else "|")))
        out = [(r, c, "1" if (r, c) == (r0 + 1, c0 + 1) else ch) for r, c, ch in out]
        if (r0 + 1, c0 + 1) not in [(r, c) for r, c, _ in out]:
            out.append((r0 + 1, c0 + 1, "1"))
            out.sort()
        return tuple(out)

    def blank(name, v, pw=1280.0, ph=720.0):
        try:
            got = cells(v, pw, ph)
            check(got == (), f"A-layout-1 {name}: drew {len(got)} cells, want 0")
        except Exception as e:  # noqa: BLE001
            check(False, f"A-layout-1 {name}: raised {type(e).__name__}, want 0 cells")

    def exact(name, v, want, pw=1280.0, ph=720.0):
        try:
            got = cells(v, pw, ph)
            check(got == want, f"A-layout-1 {name}: cells {got}, want {want}")
        except Exception as e:  # noqa: BLE001
            check(False, f"A-layout-1 {name}: raised {type(e).__name__}, want {want}")

    def raises(name, v, exc, pw=1280.0, ph=720.0):
        try:
            cells(v, pw, ph)
            check(False, f"A-layout-1 {name}: did not raise {exc.__name__}")
        except exc:
            check(True, f"A-layout-1 {name}: raised {exc.__name__}")
        except Exception as e:  # noqa: BLE001
            check(False, f"A-layout-1 {name}: raised {type(e).__name__}, want {exc.__name__}")

    def lint_is(name, v, want, pw=1280.0, ph=720.0):
        got = [f["code"] for f in layout._lint([v], pw, ph, "P")]
        check(got == want, f"A-layout-1 {name}: _lint {got}, want {want}")

    # (1) wholly left/top phantom label stamps draw nothing
    blank("(1) wholly left x -500 width 300", vis(-500, 100, 300, 100))
    blank("(1) wholly left x -100 width 0", vis(-100, 100, 0, 100))
    blank("(1) wholly top y -500 height 300", vis(100, -500, 100, 300))
    blank("(1) wholly left/top x -500 y -500", vis(-500, -500, 300, 300))
    # (2) near-edge wholly outside phantom fragments draw nothing
    blank("(2) near-edge x -20 width 10", vis(-20, 100, 10, 100))
    blank("(2) near-edge y -20 height 10", vis(100, -20, 100, 10))
    # (2b) finite overflow wholly right/bottom is skipped, not raised
    blank("(2b) x 1e308 width 1e308", vis(1e308, 0, 1e308, 100))
    blank("(2b) y 1e308 height 1e308", vis(0, 1e308, 100, 1e308))
    # (2c) inclusive boundary x + w == 0 / y + h == 0 draws nothing
    blank("(2c) x -10 width 10", vis(-10, 100, 10, 100))
    blank("(2c) y -10 height 10", vis(100, -10, 100, 10))
    # (2d) cross-axis finite overflow on a wholly off-canvas visual is skipped
    blank("(2d) wholly left, y 1e308 height 1e308", vis(-500, 1e308, 300, 1e308))
    blank("(2d) wholly top, x 1e308 width 1e308", vis(1e308, -500, 1e308, 300))
    blank("(2d) wholly right, y 1e308 height 1e308", vis(2000, 1e308, 100, 1e308))
    blank("(2d) wholly bottom, x 1e308 width 1e308", vis(1e308, 1000, 1e308, 100))
    # (2e) run level: the finite-overflow visual returns a map, record box unchanged, OFF_CANVAS kept
    def write(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-canvas-"); tmp = tmp_obj.name
    try:
        schema = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"
        rd = os.path.join(tmp, "Stub.Report")
        write(os.path.join(rd, "definition", "pages", "pages.json"),
                     json.dumps({"$schema": f"{schema}/pagesMetadata/1.1.0/schema.json",
                                 "pageOrder": ["p1"], "activePageName": "p1"}))
        write(os.path.join(rd, "definition", "pages", "p1", "page.json"),
                     json.dumps({"$schema": f"{schema}/page/2.1.0/schema.json", "name": "p1",
                                 "displayName": "Page One", "displayOption": "FitToPage",
                                 "height": 720, "width": 1280}))
        doc = {"$schema": f"{schema}/visualContainer/2.4.0/schema.json", "name": "v1",
               "position": {"x": "__X__", "y": 24, "z": 0, "height": 300, "width": "__W__"},
               "visual": {"visualType": "card"}}
        write(os.path.join(rd, "definition", "pages", "p1", "visuals", "v1", "visual.json"),
                     json.dumps(doc).replace('"__X__"', "1e308").replace('"__W__"', "1e308"))
        try:
            out = layout.run(None, SimpleNamespace(mirror_report=rd, name="Stub"),
                             page="p1", show_map=True)
            page = out["pages"][0]
            grid = page.get("map") or []
            interior = tuple(ch for row in grid[1:-1] for ch in row[1:-1] if ch != " ")
            rec = page["visuals"][0] if page["visuals"] else {}
            check(len(grid) == layout.ROWS + 2 and all(len(row) == layout.COLS + 2 for row in grid)
                  and interior == () and rec.get("box") == [int(1e308), 24, int(1e308), 300],
                  f"A-layout-1 (2e) run level: map {len(grid)} rows, interior {len(interior)} cells, "
                  f"box {rec.get('box')}")
        except Exception as e:  # noqa: BLE001
            check(False, f"A-layout-1 (2e) run level: raised {type(e).__name__}, want map and box")
    finally:
        tmp_obj.cleanup()
    lint_is("(2e) _lint x 1e308 width 1e308 y 24 height 300", vis(1e308, 24, 1e308, 300), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2b) x overflow", vis(1e308, 0, 1e308, 100), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2b) y overflow", vis(0, 1e308, 100, 1e308), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2d) wholly left, y overflow", vis(-500, 1e308, 300, 1e308), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2d) wholly top, x overflow", vis(1e308, -500, 1e308, 300), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2d) wholly right, y overflow", vis(2000, 1e308, 100, 1e308), ["OFF_CANVAS"])
    lint_is("(2e) _lint (2d) wholly bottom, x overflow", vis(1e308, 1000, 1e308, 100), ["OFF_CANVAS"])
    # (2f) declared page-size correction; disclosure is ZERO_SIZE only, no OFF_CANVAS
    blank("(2f) page 47 wide, x 47 width 0", vis(47, 100, 0, 100), 47, 720)
    blank("(2f) page 11 high, y 11 height 0", vis(100, 11, 100, 0), 1280, 11)
    lint_is("(2f) _lint page 47 wide", vis(47, 100, 0, 100), ["ZERO_SIZE"], 47, 720)
    lint_is("(2f) _lint page 11 high", vis(100, 11, 100, 0), ["ZERO_SIZE"], 1280, 11)
    # (2g) lint disclosure for the newly blank fixtures, identical on base and after
    lint_is("(2g) _lint x -100 width 0", vis(-100, 100, 0, 100), ["ZERO_SIZE", "OFF_CANVAS"])
    lint_is("(2g) _lint x -20 width 10", vis(-20, 100, 10, 100), ["TINY", "OFF_CANVAS"])
    lint_is("(2g) _lint y -20 height 10", vis(100, -20, 100, 10), ["TINY", "OFF_CANVAS"])
    lint_is("(2g) _lint x -10 width 10", vis(-10, 100, 10, 100), ["TINY", "OFF_CANVAS"])
    lint_is("(2g) _lint y -10 height 10", vis(100, -10, 100, 10), ["TINY", "OFF_CANVAS"])
    lint_is("(2g) _lint corner x -500 y -500", vis(-500, -500, 300, 300), ["OFF_CANVAS"])
    lint_is("(2g) _lint x -500 width 300", vis(-500, 100, 300, 100), ["OFF_CANVAS"])
    lint_is("(2g) _lint y -500 height 300", vis(100, -500, 100, 300), ["OFF_CANVAS"])
    # (2h) sub-1 page left/top correction; OFF_CANVAS kept
    blank("(2h) page 0.5 wide, wholly left", vis(-500, 0, 300, 300), 0.5, 720)
    blank("(2h) page 0.5 high, wholly top", vis(0, -500, 300, 300), 1280, 0.5)
    lint_is("(2h) _lint page 0.5 wide", vis(-500, 0, 300, 300), ["OFF_CANVAS"], 0.5, 720)
    lint_is("(2h) _lint page 0.5 high", vis(0, -500, 300, 300), ["OFF_CANVAS"], 1280, 0.5)
    # (3) controls: exact base cell sets, unchanged
    blank("(3) control wholly right x 1280 width 0", vis(1280, 100, 0, 100))
    blank("(3) control wholly right x 2000", vis(2000, 100, 100, 100))
    blank("(3) control wholly bottom y 720 height 0", vis(100, 720, 100, 0))
    blank("(3) control wholly bottom y 1000", vis(100, 1000, 100, 100))
    blank("(3) control bounded x 1e308 width 1e305 height -1e305", vis(1e308, 24, 1e305, -1e305))
    exact("(3) control normal", vis(100, 100, 100, 100), box(4, 7, 7, 14))
    exact("(3) control partial-left x -100 width 300", vis(-100, 100, 300, 100), box(4, 0, 7, 14))
    exact("(3) control partial-right x 1100 width 300", vis(1100, 100, 300, 100), box(4, 82, 7, 95))
    exact("(3) control zero-size x 100 y 100", vis(100, 100, 0, 0), box(4, 7, 5, 8))
    exact("(3) control negative width", vis(100, 100, -50, 100), box(4, 7, 7, 8))
    exact("(3) control negative height", vis(100, 100, 100, -50), box(4, 7, 5, 14))
    exact("(3) control zero-size origin", vis(0, 0, 0, 0), box(0, 0, 1, 1))
    exact("(3) control x 0 width 0 at y 100", vis(0, 100, 0, 100), box(4, 0, 7, 1))
    blank("(3) control hidden", vis(100, 100, 100, 100, hidden=True))
    blank("(3) control group", vis(100, 100, 100, 100, type="group"))
    blank("(3) control opaque", vis(100, 100, 100, 100, opaque=True))
    exact("(3) control negative-size wholly left x -500 width -100",
          vis(-500, 100, -100, 100), ((4, 0, "1"),))
    exact("(3) control mixed-sign wholly left height -10", vis(-500, 100, 300, -10), ((4, 0, "1"),))
    exact("(3) control mixed-sign wholly top width -10", vis(100, -500, -10, 300), ((0, 7, "1"),))
    exact("(3) control page 0.5 wide x 0.6 width 0.2", vis(0.6, 100, 0.2, 100), box(4, 57, 7, 75), 0.5, 720)
    exact("(3) control degenerate page width 0", vis(-500, 100, 300, 100), ((4, 0, "1"),), 0, 720)
    exact("(3) control degenerate page width -5", vis(-500, 100, 300, 100), ((4, 0, "1"),), -5, 720)
    exact("(3) control degenerate page height 0", vis(100, -500, 100, 300), ((0, 7, "1"),), 1280, 0)
    # (4) controls: unchanged failure and reporting
    raises("(4) control x NaN", vis(nan, 100, 100, 100), ValueError)
    raises("(4) control infinite width", vis(100, 100, inf, 100), OverflowError)
    raises("(4) control x infinity", vis(inf, 100, 100, 100), OverflowError)
    raises("(4) control x -infinity", vis(-inf, 100, 100, 100), OverflowError)
    raises("(4) control y infinity", vis(100, inf, 100, 100), OverflowError)
    raises("(4) control y -infinity", vis(100, -inf, 100, 100), OverflowError)
    exact("(4) control page width infinity", vis(100, 100, 100, 100), box(4, 0, 7, 1), inf, 720)
    exact("(4) control page height infinity", vis(100, 100, 100, 100), box(0, 7, 1, 14), 1280, inf)
    blank("(4) control page width -infinity", vis(100, 100, 100, 100), -inf, 720)
    raises("(4) control page width NaN", vis(100, 100, 100, 100), ValueError, nan, 720)
    raises("(4) control page height NaN", vis(100, 100, 100, 100), ValueError, 1280, nan)
    raises("(4) control x 1e308 width 1e308 height -10", vis(1e308, 100, 1e308, -10), OverflowError)
    lint_is("(4) control _lint wholly left", vis(-500, 100, 300, 100), ["OFF_CANVAS"])
    lint_is("(4) control _lint wholly right x 2000", vis(2000, 100, 100, 100), ["OFF_CANVAS"])
    lint_is("(4) control _lint wholly top", vis(100, -500, 100, 300), ["OFF_CANVAS"])
    lint_is("(4) control _lint wholly bottom y 1000", vis(100, 1000, 100, 100), ["OFF_CANVAS"])
    lint_is("(4) control _lint edge x 1280 width 0", vis(1280, 100, 0, 100), ["ZERO_SIZE"])
    lint_is("(4) control _lint edge x 0 width 0", vis(0, 100, 0, 100), ["ZERO_SIZE"])


_CLASS_SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"


def _class_write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _class_tree(report_dir: str, *, page1_array: bool, valid: bool) -> None:
    """Two pages. Page 2's visual carries the defects unless `valid`: a tooltip at a missing page, a
    string entry in the same visualTooltip list, and a width literal of 1e999."""
    d = os.path.join(report_dir, "definition")
    _class_write(os.path.join(report_dir, "definition.pbir"),
                 json.dumps({"version": "4.0", "datasetReference": {"byPath": {"path": "../Stub.SemanticModel"}}}))
    _class_write(os.path.join(d, "version.json"),
                 json.dumps({"$schema": f"{_CLASS_SCHEMA}/versionMetadata/1.0.0/schema.json", "version": "2.0.0"}))
    _class_write(os.path.join(d, "report.json"),
                 json.dumps({"$schema": f"{_CLASS_SCHEMA}/report/3.3.0/schema.json", "settings": {}}))
    _class_write(os.path.join(d, "pages", "pages.json"),
                 json.dumps({"$schema": f"{_CLASS_SCHEMA}/pagesMetadata/1.1.0/schema.json",
                             "pageOrder": ["p1", "p2"], "activePageName": "p1"}))
    page = lambda pid, name: json.dumps({"$schema": f"{_CLASS_SCHEMA}/page/2.1.0/schema.json", "name": pid,  # noqa: E731
                                         "displayName": name, "displayOption": "FitToPage",
                                         "height": 720, "width": 1280})
    # An empty array as page 1's root: falsy, so images.scan's `(page or {})` reads already treat
    # it as absent; the defect under test is pbircheck's own page handling and continuation.
    _class_write(os.path.join(d, "pages", "p1", "page.json"), "[]" if page1_array else page("p1", "Page One"))
    _class_write(os.path.join(d, "pages", "p2", "page.json"), page("p2", "Page Two"))

    def visual(vid, tooltips, width):
        doc = {"$schema": f"{_CLASS_SCHEMA}/visualContainer/2.4.0/schema.json", "name": vid,
               "position": {"x": 10, "y": 10, "z": 0, "height": 100, "width": "__WIDTH__"},
               "visual": {"visualType": "card", "visualContainerObjects": {"visualTooltip": tooltips}}}
        return json.dumps(doc).replace('"__WIDTH__"', width)

    tip = lambda name: {"properties": {"section": {"expr": {"Literal": {"Value": f"'{name}'"}}}}}  # noqa: E731
    _class_write(os.path.join(d, "pages", "p1", "visuals", "a1", "visual.json"), visual("a1", [], "200"))
    if valid:
        b1 = visual("b1", [tip("Page One")], "300")
    else:
        b1 = visual("b1", [tip("Nowhere Page"), "junk"], "1e999")
    _class_write(os.path.join(d, "pages", "p2", "visuals", "b1", "visual.json"), b1)


def class_level_fail_closed(check) -> None:
    """Class-level assertion (PKG-T1-16): two whole-report consumers over variants of one shared
    two-page tree shape. Page 2 is identical in both defective variants (a tooltip at a missing
    page, a string entry in the same visualTooltip list, a width literal of 1e999); page 1 is a
    JSON array in the pbircheck arm and well-formed in the layout arm (layout's page-root handling
    is outside this package's scope). pbircheck refuses the malformed page and still diagnoses
    page 2; layout fails loud with OverflowError on the infinite width (the verified twin
    contract, amendment 2). A valid control distinguishes the defects; nothing is mutated."""
    from types import SimpleNamespace
    from pbz import layout, pbircheck
    failures: list[str] = []
    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-class-"); tmp = tmp_obj.name
    page1 = "definition/pages/p1"
    tooltip_at = "definition/pages/p2/visuals/b1/visual.json"

    def has(findings, code, where):
        return any(f.get("code") == code and f.get("where") == where and f.get("severity") == "error"
                   for f in findings)

    try:
        # pbircheck arm: page 1's page.json is a JSON array
        rd = os.path.join(tmp, "array", "Stub.Report")
        _class_tree(rd, page1_array=True, valid=False)
        before = _tree_bytes(rd)
        try:
            found = pbircheck.run(rd)
            if not has(found, "PAGE_JSON_MISSING", page1):
                failures.append(f"pbircheck arm: no PAGE_JSON_MISSING error at {page1}")
            if not has(found, "TOOLTIP_PAGE_MISSING", tooltip_at):
                failures.append(f"pbircheck arm: no TOOLTIP_PAGE_MISSING error at {tooltip_at} (did not continue)")
        except Exception as e:  # noqa: BLE001
            failures.append(f"pbircheck arm raised {type(e).__name__}")
        if _tree_bytes(rd) != before:
            failures.append("pbircheck arm mutated the report tree")

        # layout arm: page 1 well-formed, page 2's visual width is 1e999. Per the verified twin
        # contract (amendment 2), layout fails loud with OverflowError on the infinite coordinate
        # and mutates nothing; the arm pins that behavior.
        rd = os.path.join(tmp, "layout", "Stub.Report")
        _class_tree(rd, page1_array=False, valid=False)
        before = _tree_bytes(rd)
        try:
            layout.run(None, SimpleNamespace(mirror_report=rd, name="Stub"), page="p2", show_map=True)
            failures.append("layout arm: the overflow visual did not raise OverflowError")
        except OverflowError:
            pass
        except Exception as e:  # noqa: BLE001
            failures.append(f"layout arm raised {type(e).__name__}, want OverflowError")
        if _tree_bytes(rd) != before:
            failures.append("layout arm mutated the report tree")

        # valid control arm: both consumers see a well-formed report
        rd = os.path.join(tmp, "valid", "Stub.Report")
        _class_tree(rd, page1_array=False, valid=True)
        before = _tree_bytes(rd)
        try:
            found = pbircheck.run(rd)
            if any(f.get("code") in ("PAGE_JSON_MISSING", "TOOLTIP_PAGE_MISSING") for f in found):
                failures.append(f"valid arm: unexpected findings {[f['code'] for f in found]}")
            out = layout.run(None, SimpleNamespace(mirror_report=rd, name="Stub"), page="p2", show_map=True)
            recs = [p for p in out["pages"] if p["id"] == "p2"]
            if len(recs) != 1:
                failures.append(f"valid arm: page p2 records {len(recs)}")
            else:
                boxes = {v["id"]: v["box"] for v in recs[0]["visuals"]}
                if boxes.get("b1") != [10, 10, 300, 100] or "map" not in recs[0]:
                    failures.append(f"valid arm: layout box {boxes.get('b1')}")
        except Exception as e:  # noqa: BLE001
            failures.append(f"valid arm raised {type(e).__name__}")
        if _tree_bytes(rd) != before:
            failures.append("valid arm mutated the report tree")
    finally:
        tmp_obj.cleanup()
    check(not failures, "class-level fail-closed: " + "; ".join(failures))


def tom_evidence_ok(findings) -> bool:
    return any(f.get("code") == "TOM_PASSED" for f in findings)


def _final_push_problems(res) -> list[str]:
    problems: list[str] = []
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    if not (res["result"] == "PUSHED" and not errs and not any(f["code"].startswith("TOM_") and f["code"] != "TOM_PASSED" for f in res.get("findings", []))):
        problems.append(f"push (TOM validates the TMDL): {res.get('result')} {errs}")
    if not tom_evidence_ok(res.get("findings", [])):
        problems.append("push (TOM validates the TMDL): no TOM_PASSED evidence")
    return problems


def _main_scenario() -> int:
    original_cli_main = cli.main
    verb_counts: dict[str, int] = {}

    def counting_cli_main(argv=None, *, parser_only=False):
        args = list(sys.argv[1:] if argv is None else argv)
        i = 0
        while i < len(args) and args[i].partition("=")[0] in ("--workspace", "--project"):
            i += 1 if "=" in args[i] else 2
        if i < len(args) and args[i] in ("set", "get"):
            verb_counts[args[i]] = verb_counts.get(args[i], 0) + 1
        return original_cli_main(args, parser_only=parser_only)

    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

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

    props_contract_checks(check)
    consent_list_persistence_checks(check)
    layout_num_checks(check)
    layout_canvas_checks(check)
    class_level_fail_closed(check)

    cli.main = counting_cli_main
    try:
        _run_checks(check)
    finally:
        cli.main = original_cli_main

    check(verb_counts.get("set", 0) >= 1 and verb_counts.get("get", 0) >= 1,
          f"CLI census: expected at least one set and get, got {verb_counts}")

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


def _run_checks(check) -> None:
    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzprops-"); tmp = tmp_obj.name
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    _author_patch = patch.object(validate, "report_author", return_value=[]); _author_patch.start(); _ACTIVE_PATCHES.append(_author_patch)
    mdef = os.path.join(project.mirror_model, "definition")
    model = lambda: tmdl.load_model(mdef)  # noqa: E731

    r = props.run(ws, project, "[Total Sales]", ["description=Sales amount\nexcluding returns", "formatString=#,0.00",
                                                 "displayFolder=KPIs\\Sales", "description=Sales amount\nexcluding returns"])
    check(r["result"] == "CHANGED" and r["changed"][0]["changes"] == ["description", "formatString", "displayFolder"], f"set: {r}")
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check(g.get("description") == "Sales amount\nexcluding returns" and g.get("formatString") == "#,0.00"
          and g.get("displayFolder") == "KPIs\\Sales", f"get: {g}")
    check(model().measure("Total Sales").format_string == "#,0.00", "format string not parsed back")
    r = props.run(ws, project, "[Total Sales]", ["description=One line now"])
    check(props.get(ws, project, "[Total Sales]")["objects"][0].get("description") == "One line now", "description replace")
    r = props.run(ws, project, None, ["displayFolder=Base"], kind="measure", table="Sales", match="Unused")
    check({c["object"] for c in r["changed"]} == {"[Base Unused]", "[Top Unused]"}, f"bulk by match: {r}")
    r = props.run(ws, project, None, ["isHidden=true"], kind="column", table="Sales", match="Key$")
    check(len(r["changed"]) >= 3 and all(c["changes"] == ["isHidden"] for c in r["changed"]), f"bulk hide keys: {r}")
    check(model().column("Sales", "CustomerKey").hidden, "isHidden not written")
    r = props.run(ws, project, "'Sales'[CustomerKey]", ["isHidden=false"])
    check(not model().column("Sales", "CustomerKey").hidden, f"unhide: {r}")
    props.run(ws, project, "'Sales'[Amount]", ["summarizeBy=sum", "dataCategory=Uncategorized"])
    check(props.get(ws, project, "'Sales'[Amount]")["objects"][0].get("summarizeBy") == "sum", "summarizeBy")
    props.run(ws, project, "'Date'[Month]", ["sortByColumn=MonthNo"])
    check(model().column("Date", "Month").sort_by == "MonthNo", "sortByColumn")
    refused(props.run, ws, project, "'Date'[MonthNo]", ["sortByColumn=Month"], code="BAD_REQUEST")
    refused(props.run, ws, project, "'Date'[Month]", ["sortByColumn=Month"], code="BAD_REQUEST")
    refused(props.run, ws, project, "'Date'[Month]", ["sortByColumn=Nope"], code="NOT_FOUND")
    refused(props.run, ws, project, "[Total Sales]", ["summarizeBy=sum"], code="BAD_REQUEST")
    refused(props.run, ws, project, "'Sales'[Amount]", ["summarizeBy=median"], code="BAD_REQUEST")
    refused(props.run, ws, project, "'Sales'[Amount]", ["dataType=string"], code="BAD_REQUEST")
    refused(props.run, ws, project, "[Total Sales]", ["description=has «lit#1» token"], code="BAD_REQUEST")
    refused(props.run, ws, project, "'Sales'", ["dataCategory=City"], code="BAD_REQUEST")
    refused(props.run, ws, project, None, ["isHidden=true"], code="BAD_REQUEST")
    refused(props.run, ws, project, "[Nope]", ["isHidden=true"], code="NOT_FOUND")
    r = props.run(ws, project, "[Total Sales]", [], unsets=["displayFolder", "description"])
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check("displayFolder" not in g and "description" not in g, f"unset: {g}")
    r = props.run(ws, project, "[Total Sales]", ["formatString=#,0.00"])
    check(r["result"] == "NOTHING_TO_CHANGE", f"idempotent: {r}")
    props.run(ws, project, "'Date'", ["dataCategory=Time"])
    check(props.get(ws, project, "'Date'")["objects"][0].get("dataCategory") == "Time", "mark date table category")
    def _integration_checks(check):
        try:
            res = mirror.push(ws, project)
        except PbzError as e:
            if e.code != "ENGINE_UNAVAILABLE":
                raise
            print("SKIP props integration: engine unavailable")
            return
        problems = _final_push_problems(res)
        for problem in problems:
            check(False, problem)
        if not problems:
            print("INTEGRATION props push TOM_PASSED ok")

    cli_args = ["--workspace", root, "--project", project.name]
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main([*cli_args, "set", "[Total Sales]", "description=CLI set"])
    result = json.loads(buf.getvalue())
    check(rc == 0 and result.get("result") == "CHANGED", f"CLI set: {rc} {result}")
    g = props.get(ws, project, "[Total Sales]")["objects"][0]
    check(g.get("description") == "CLI set", f"CLI set description: {g}")

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main([*cli_args, "get", "[Total Sales]"])
    result = json.loads(buf.getvalue())
    check(rc == 0 and any(obj.get("description") == "CLI set" for obj in result.get("objects", [])),
          f"CLI get: {rc} {result}")

    _integration_checks(check)

    block_and_cap_checks(check)
    _author_patch.stop()
    tmp_obj.cleanup()





_ACTIVE_PATCHES = []


def pbir_duplicate_key_witness():
    from pathlib import Path
    from time import perf_counter
    from unittest import TestCase
    from pbz import pbir

    case = TestCase()
    text = json.dumps({f"k{i}": i for i in range(5000)})
    started = perf_counter()
    root = pbir.parse_json(text)
    elapsed = perf_counter() - started
    case.assertEqual(len(root.pairs), 5000)
    case.assertLess(elapsed, 0.25)

    text = '{"a":{"x":0},"x":1}'
    root = pbir.parse_json(text)
    case.assertEqual(pbir.to_py(root), {"a": {"x": 0}, "x": 1})
    case.assertEqual((root.start, root.end), (0, len(text)))
    case.assertEqual([text[key.start:key.end] for key, _ in root.pairs], ['"a"', '"x"'])
    for text in ('{"a":1,"a":2}', r'{"a":1,"\u0061":2}'):
        with case.assertRaisesRegex(pbir.JsonError, "duplicate key"):
            pbir.parse_json(text)
    with case.assertRaisesRegex(pbir.JsonError, "unexpected end"):
        pbir.parse_json('{"a":1,"a":')

    source = Path(pbir.__file__).read_text(encoding="utf-8")
    object_parser = source.split('if c == "{":', 1)[1].split('if c == "[":', 1)[0]
    positions = [object_parser.index(line) for line in (
        "seen = set()", "v, j = value(", "if k.value in seen:", "seen.add(k.value)", "pairs.append((k, v))",
    )]
    case.assertEqual(positions, sorted(positions))
    case.assertNotIn("prev.value", object_parser)

def main() -> int:
    pbir_duplicate_key_witness()
    try:
        return _main_scenario()
    finally:
        while _ACTIVE_PATCHES:
            _ACTIVE_PATCHES.pop().stop()


class MonolithHygieneProbeTests(__import__("unittest").TestCase):
    """T53-1 red probe: managed workspace, scoped validator, TestCase entry."""

    _harness_probe = True

    def test_monolith_hygiene(self):
        with open(__import__("os").path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src.split("class MonolithHygieneProbeTests")[0]
        self.assertFalse("mkd" + "temp(prefix=" in body, "unmanaged mkdtemp workspace")
        self.assertFalse("validate.report_author" + " = lambda" in body,
                         "validator assigned directly")
        self.assertTrue("TemporaryDirectory" in body, "workspace unmanaged")


if __name__ == "__main__":
    raise SystemExit(main())
