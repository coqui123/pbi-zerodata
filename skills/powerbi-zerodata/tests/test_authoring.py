"""Authoring verbs on the synthetic parity project: `new` scaffolds, `relationship`, `add page|visual`
and `repair`. Every result is pushed through staged validation (TOM, PBIR integrity, fields);
report schema validation is bypassed (validate.report_author is stubbed) while staged TOM
validation runs, and the stub is restored on success and on exceptions.

Run: python tests/test_authoring.py
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import author, common, layout, mirror, pbircheck, relate, repair, scaffold, style, tmdl, usage, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _read_text(path, newline=None):
    with open(path, encoding="utf-8", newline=newline) as handle:
        return handle.read()


def _write_text(path, text, newline=None):
    with open(path, "w", encoding="utf-8", newline=newline) as handle:
        handle.write(text)


def _load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _dump_json(path, data):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def tom_evidence_ok(findings) -> bool:
    return any(f.get("code") == "TOM_PASSED" for f in findings)


def _push_problems(res) -> list[str]:
    problems: list[str] = []
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    if not (res["result"] == "PUSHED" and not errs):
        problems.append(f"push after {{label}}: {res.get('result')} {errs}")
    if any(f["code"].startswith("TOM_") and f["code"] != "TOM_PASSED" for f in res.get("findings", [])):
        problems.append("TOM did not run after {label}")
    if not tom_evidence_ok(res.get("findings", [])):
        problems.append("push after {label}: no TOM_PASSED evidence")
    return problems


def _scaffolds(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    mdef = ctx.mdef
    pushed = ctx.pushed
    scaffold.measure_table(ws, project, "_Measures")
    mp = os.path.join(mdef, "model.tmdl")
    mtext = _read_text(mp, newline="")
    _write_text(mp, mtext.replace("\tdiscourageImplicitMeasures\n", ""), newline="")
    cg = scaffold.calc_group(ws, project, "Time Intel", "'Date'[Date]", ["Current", "YTD", "PY", "YoY %"])
    check(cg["precedence"] == 1 and "model_setting" in cg, f"calc group: {cg}")
    fp = scaffold.field_parameter(ws, project, "Metric Picker", ["[Total Sales]", "'Sales'[Amount]"], ["Sales", "Amount"])
    check(fp["fields"] == 2, f"field parameter: {fp}")
    model = tmdl.load_model(mdef)
    check(model.model_node.flag("discourageImplicitMeasures"), "discourageImplicitMeasures not set")
    for t in ("_Measures", "Time Intel", "Metric Picker"):
        check(model.table(t) is not None, f"scaffold table {t} missing")
    check(set(model.table("Time Intel").calc_items) == {"Current", "YTD", "PY", "YoY %"}, "calc items")
    fpt = _read_text(os.path.join(mdef, "tables", "Metric Picker.tmdl"))
    check("NAMEOF('Sales'[Total Sales])" in fpt and "ParameterMetadata" in fpt and "groupByColumn: 'Metric Picker Fields'" in fpt,
          "field parameter shape")
    g = usage.build(ws, project)
    check(g.state[usage.key("calc_item", "Time Intel", "YTD")] in ("unused", "used_by_unused"), "new calc group state")
    refused(scaffold.date_table, ws, project, "Calendar", 2024, 2026, code="AMBIGUOUS")  # 'Date' is marked
    refused(scaffold.calc_group, ws, project, "TI2", "'Date'[Date]", ["Nope"], code="BAD_REQUEST")
    refused(scaffold.calc_group, ws, project, "TI3", "'Date'[Date]", ["YTD"], precedence=1, code="NAME_TAKEN")
    refused(scaffold.field_parameter, ws, project, "FP2", ["[Missing]"], code="NOT_FOUND")
    refused(scaffold.field_parameter, ws, project, "FP3", ["[Total Sales]"], ["«lit#1»"], code="BAD_REQUEST")
    refused(scaffold.measure_table, ws, project, "Sales", code="NAME_TAKEN")
    # A-scaffold-2: empty, None, and duplicate calculation-item selections are refused
    # before any write. Collecting wrapper: each case records its own outcome (PbzError
    # code, or the exception type) so no case is masked by an earlier failure.
    def refused_items(label, name, items):
        try:
            scaffold.calc_group(ws, project, name, "'Date'[Date]", items)
            check(False, f"calc-group {label} selection should fail with BAD_REQUEST")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"calc-group {label} selection: {e.code} (want BAD_REQUEST)")
        except Exception as e:  # noqa: BLE001 - the type itself is the recorded outcome
            check(False, f"calc-group {label} selection raised {type(e).__name__} (want BAD_REQUEST)")
        check(not os.path.exists(os.path.join(mdef, "tables", name + ".tmdl")),
              f"calc-group {label} refusal left a table file")
    refused_items("empty", "TI Empty", [])
    refused_items("None", "TI None", None)
    refused_items("adjacent duplicate", "TI Dup", ["YTD", "YTD"])
    refused_items("non-adjacent duplicate", "TI Dup2", ["YTD", "PY", "YTD"])
    import types as _types
    try:
        scaffold.run(ws, project, _types.SimpleNamespace(
            kind="calc-group", name="TI CliDup", date="'Date'[Date]",
            items=["YTD", "YTD"], precedence=None))
        check(False, "calc-group CLI duplicate selection should fail with BAD_REQUEST")
    except PbzError as e:
        check(e.code == "BAD_REQUEST", f"calc-group CLI duplicate selection: {e.code} (want BAD_REQUEST)")
    except Exception as e:  # noqa: BLE001
        check(False, f"calc-group CLI duplicate selection raised {type(e).__name__} (want BAD_REQUEST)")
    check(not os.path.exists(os.path.join(mdef, "tables", "TI CliDup.tmdl")),
          "calc-group CLI duplicate refusal left a table file")
    # Control: a zero-value CLI selection still receives the default item list.
    # Non-writing: capture the items run() passes to calc_group.
    _captured = {}
    _real_calc_group = scaffold.calc_group
    def _capture_calc_group(ws_, project_, name, date_col, items, precedence=None):
        _captured["items"] = items
        return {"items": items}
    scaffold.calc_group = _capture_calc_group
    try:
        scaffold.run(ws, project, _types.SimpleNamespace(
            kind="calc-group", name="TI Default", date="'Date'[Date]", items=[],
            precedence=None))
    finally:
        scaffold.calc_group = _real_calc_group
    check(_captured.get("items") == ["Current", "YTD", "PY", "YoY", "YoY %"],
          f"calc-group CLI empty selection default: {_captured.get('items')}")
    pushed("scaffolds")
    # unmark the existing date table, then scaffold a new one related to a fact column
    dp = os.path.join(mdef, "tables", "Date.tmdl")
    text = _read_text(dp, newline="")
    _write_text(dp, text.replace("\tdataCategory: Time\n", ""), newline="")
    dt = scaffold.date_table(ws, project, "Calendar", 2024, 2026, ["'Sales'[ShipDateKey]"])
    check(dt.get("relationships") == ["Sales[ShipDateKey] -> Calendar[Date]"], f"date table relate: {dt}")
    cal = tmdl.load_model(mdef).table("Calendar")
    check(cal is not None and cal.node.props.get("dataCategory", "").strip() == "Time" and cal.columns["Date"].node.flag("isKey"),
          "date table not marked")
    check(cal.columns["Month"].sort_by == "Month Number" and "Calendar" in cal.hierarchies, "date table sort / hierarchy")
    pushed("date table")


def _relationships(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    mdef = ctx.mdef
    pushed = ctx.pushed
    refused(relate.add, ws, project, "'Sales'[CustomerKey]", "'Customer'[CustomerKey]", code="DUPLICATE")
    refused(relate.add, ws, project, "'Sales'[Region]", "'Date'[Date]", code="TYPE_MISMATCH")
    refused(relate.add, ws, project, "'Sales'[Amount]", "'Sales'[Amount]", code="BAD_REQUEST")
    refused(relate.set_, ws, project, "'Sales'[DueDateKey]", "'Date'[Date]", active=True, code="AMBIGUOUS_PATH")
    check(relate.remove(ws, project, "'Sales'[DueDateKey]", "'Date'[Date]")["action"] == "removed", "remove")
    refused(relate.add, ws, project, "'Sales'[DueDateKey]", "'Date'[Date]", code="AMBIGUOUS_PATH")
    r = relate.add(ws, project, "'Sales'[DueDateKey]", "'Date'[Date]", inactive=True)
    check(r["action"] == "added" and r["checks"]["active"] is False, f"add inactive: {r}")
    check(relate.set_(ws, project, "'Sales'[DueDateKey]", "'Date'[Date]", both=True)["action"] == "updated", "set both")
    rel = [x for x in tmdl.load_model(mdef).relationships if x.from_column == "DueDateKey"]
    check(len(rel) == 1 and not rel[0].active and rel[0].both, "relationship properties")
    check(relate.set_(ws, project, "'Sales'[DueDateKey]", "'Date'[Date]", both=False)["action"] == "updated", "set single")
    pushed("relationships")


def _pages_and_visuals(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    pushed = ctx.pushed
    pg = author.add_page(ws, project, "Sales Review", after="Overview")
    check(pg["position"] == 1, f"page position: {pg}")
    made = {}
    for vt, fields in (("card", ["[Total Sales]"]), ("clusteredColumnChart", ["'Customer'[Segment]", "'Sales'[Amount]"]),
                       ("pivotTable", ["Rows='Sales'[Region]", "Columns='Calendar'[Year]", "[Total Sales]"]),
                       ("slicer", ["'Metric Picker'[Metric Picker]"]), ("textbox", [])):
        v = author.add_visual(ws, project, vt, "Sales Review", fields, title=None if vt == "textbox" else "T",
                              text="Notes" if vt == "textbox" else None)
        made[vt] = v
    card = _load_json(os.path.join(ws.mirror, made["card"]["files"][0]))
    check("visualContainerObjects" in card["visual"] and "visualContainerObjects" not in card,
          "title must sit in visual.visualContainerObjects (Microsoft's schema rejects it at the root)")
    card_path = os.path.join(ws.mirror, made["card"]["files"][0])
    bad = dict(card, visualContainerObjects=card["visual"]["visualContainerObjects"])
    _dump_json(card_path, bad)
    check(any(f["code"] == "PBIR_MISPLACED_PROPERTY" for f in pbircheck.run(project.mirror_report)), "misplaced root key not flagged")
    _dump_json(card_path, card)
    check(made["clusteredColumnChart"]["roles"] == {"Category": 1, "Y": 1}, f"chart roles: {made['clusteredColumnChart']}")
    check(made["pivotTable"]["roles"] == {"Rows": 1, "Columns": 1, "Values": 1}, "matrix roles")
    check(all(v["placement"] == "free_spot" for v in made.values()), "placement")
    refused(author.add_visual, ws, project, "slicer", "Sales Review", ["[Total Sales]"], code="BAD_REQUEST")
    refused(author.add_visual, ws, project, "card", "Nope", ["[Total Sales]"], code="NOT_FOUND")
    refused(author.add_visual, ws, project, "card", "Sales Review", ["[Missing]"], code="NOT_FOUND")
    refused(author.add_page, ws, project, "Overview", code="NAME_TAKEN")
    check(not layout.run(ws, project, "Sales Review", show_map=False)["findings"], "new visuals overlap")
    check(not pbircheck.run(project.mirror_report), "new page fails PBIR checks")
    check(not [f for f in validate.run_mirror(ws, project) if f["severity"] == "error"], "new visuals fail field refs")
    g = usage.build(ws, project)
    check(g.state[usage.key("table", "", "Metric Picker")] == "used" and
          g.state[usage.key("measure", "Sales", "Total Sales")] == "used", "new bindings not seen by the usage graph")
    pushed("pages and visuals")


def _repair(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    mdef = ctx.mdef
    pushed = ctx.pushed
    d = os.path.join(project.mirror_report, "definition")
    pj = os.path.join(d, "pages", "pages.json")
    meta = _load_json(pj)
    meta["pageOrder"].append("ghost")
    meta["activePageName"] = "ghost"
    _dump_json(pj, meta)
    os.remove(os.path.join(d, "bookmarks", "BmOrphan.bookmark.json"))
    check(any(f["severity"] == "error" for f in pbircheck.run(project.mirror_report)), "breakage not detected")
    r = repair.run(ws, project)
    check(r["result"] == "REPAIRED" and {"PAGE_ORDER", "ACTIVE_PAGE_MISSING", "BOOKMARK_LIST"} <= {f["code"] for f in r["fixes"]},
          f"repair: {r}")
    check(not pbircheck.run(project.mirror_report) and repair.run(ws, project)["result"] == "NOTHING_TO_REPAIR", "repair not clean")
    sp = os.path.join(mdef, "tables", "Sales.tmdl")
    text = _read_text(sp, newline="")
    _write_text(
        sp,
        text.replace("10000000-0000-0000-0000-000000000003", "10000000-0000-0000-0000-000000000002"),  # copied tag
        newline="",
    )
    dup = [f for f in validate.run_mirror(ws, project) if f["code"] == "DUPLICATE_LINEAGE_TAG"]
    check(dup and dup[0]["severity"] == "warning", f"duplicate lineageTag not reported as a warning: {dup}")
    r = repair.run(ws, project, lineage=True)
    check([f["code"] for f in r["fixes"]] == ["DUPLICATE_LINEAGE_TAG"], f"lineage repair: {r['fixes']}")
    check(not [f for f in validate.run_mirror(ws, project) if f["code"] == "DUPLICATE_LINEAGE_TAG"], "lineage still duplicated")
    check("10000000-0000-0000-0000-000000000002" in _read_text(sp), "the first object lost its tag")
    pushed("repair")


def _geometry(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    # Runs after the final push, so invalid geometry accepted on the base
    # cannot pollute earlier staged validation.
    def refused_geo(fn, *args, code, **kw):
        # refused() records acceptance and wrong PbzError codes; a non-PbzError
        # (base add_visual int(nan)/int(inf)) is recorded here instead of aborting.
        try:
            refused(fn, *args, code=code, **kw)
        except Exception as e:  # noqa: BLE001 - the type itself is the recorded outcome
            check(False, f"{fn.__name__}{args[2:]} raised {type(e).__name__} (want {code})")

    bad_dims = [("zero", 0), ("negative", -1), ("nan", float("nan")), ("posinf", float("inf")),
                ("neginf", float("-inf")), ("true", True), ("false", False)]
    for label, value in bad_dims:
        refused_geo(author.add_page, ws, project, f"Geo Width {label}", width=value, code="BAD_REQUEST")
        refused_geo(author.add_page, ws, project, f"Geo Height {label}", height=value, code="BAD_REQUEST")
    # Controls: omitted geometry keeps the defaults; positive fractions stay accepted.
    for name, kw, want in (("Geo Default", {}, (1280, 720)),
                           ("Geo Tooltip", {"tooltip": True}, (320, 240)),
                           ("Geo Fractional", {"width": 1000.5, "height": 700.25}, (1000.5, 700.25))):
        made_page = author.add_page(ws, project, name, **kw)
        doc = _load_json(os.path.join(ws.mirror, made_page["files"][0]))
        check((doc["width"], doc["height"]) == want, f"{name} size: {(doc['width'], doc['height'])} (want {want})")
    base_pos = [10, 10, 220, 120]
    for idx, axis in enumerate(("x", "y", "w", "h")):
        for label in ("nan", "inf", "-inf"):
            pos = list(base_pos)
            pos[idx] = label
            refused_geo(author.add_visual, ws, project, "card", "Sales Review", ["[Total Sales]"],
                        ",".join(str(v) for v in pos), code="BAD_REQUEST")
    for pos in ("10,10,0,120", "10,10,-1,120", "10,10,220,0", "10,10,220,-1"):
        refused_geo(author.add_visual, ws, project, "card", "Sales Review", ["[Total Sales]"], pos,
                    code="BAD_REQUEST")
    # Control: negative x/y (off-canvas placement) stays accepted.
    neg = author.add_visual(ws, project, "card", "Sales Review", ["[Total Sales]"], "-50,-25,220,120")
    neg_doc = _load_json(os.path.join(ws.mirror, neg["files"][0]))
    check((neg_doc["position"]["x"], neg_doc["position"]["y"]) == (-50, -25),
          f"negative x/y control: {neg_doc['position']}")

    # Class-level: a geometry refusal leaves the whole report tree byte-identical;
    # a valid page+visual pair changes exactly the expected files (control).
    def report_tree():
        snap = {}
        for dirpath, _dirs, names in os.walk(project.mirror_report):
            for fname in names:
                full = os.path.join(dirpath, fname)
                with open(full, "rb") as handle:
                    snap[os.path.relpath(full, project.mirror_report)] = handle.read()
        return snap

    for label, attempt in (
            ("add_page zero width", lambda: author.add_page(ws, project, "Geo Class Zero", width=0)),
            ("add_visual nan width", lambda: author.add_visual(
                ws, project, "card", "Sales Review", ["[Total Sales]"], "10,10,nan,120"))):
        before = report_tree()
        try:
            attempt()
            check(False, f"class-level {label} should fail with BAD_REQUEST")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"class-level {label}: {e.code} (want BAD_REQUEST)")
        except Exception as e:  # noqa: BLE001
            check(False, f"class-level {label} raised {type(e).__name__} (want BAD_REQUEST)")
        check(report_tree() == before, f"class-level {label} mutated the report tree")
    before = report_tree()
    class_page = author.add_page(ws, project, "Geo Class Valid")
    class_visual = author.add_visual(ws, project, "card", "Geo Class Valid", ["[Total Sales]"], "10,10,220,120")
    after = report_tree()
    changed = {p for p in set(before) | set(after) if before.get(p) != after.get(p)}
    expected = {os.path.relpath(os.path.join(ws.mirror, f), project.mirror_report)
                for f in class_page["files"] + class_visual["files"]}
    check(changed == expected, f"class-level valid pair changed {sorted(changed)} (want {sorted(expected)})")


def _missing_page_order(ctx):
    ws = ctx.ws
    project = ctx.project
    check = ctx.check
    refused = ctx.refused
    # A page that exists but is missing from pageOrder is a known degraded
    # state (PAGE_NOT_IN_ORDER). Anchoring add_page on it must not crash with
    # a bare ValueError: the new page appends after the last existing
    # pageOrder entry (the components.py copy-page semantics), the returned
    # position is that append index, the anchor stays out of pageOrder, and
    # every other entry is undisturbed. Runs last, after the final push, so
    # the deliberately degraded pageOrder cannot pollute staged validation.
    pages_p = os.path.join(project.mirror_report, "definition", "pages", "pages.json")
    meta = _load_json(pages_p)
    order_before = list(meta["pageOrder"])
    check(len(order_before) >= 2, f"A-author-2 setup: pageOrder too short: {order_before}")
    anchor = order_before[0]
    order_degraded = order_before[1:]
    meta["pageOrder"] = list(order_degraded)
    _dump_json(pages_p, meta)
    # Control: a genuinely missing anchor still refuses NOT_FOUND and writes
    # nothing (the degraded order is byte-identical afterwards).
    refused(author.add_page, ws, project, "A Author Missing Anchor",
            after="No Such Anchor Page", code="NOT_FOUND")
    check(_load_json(pages_p)["pageOrder"] == order_degraded,
          "A-author-2 control: NOT_FOUND refusal disturbed pageOrder")
    try:
        appended = author.add_page(ws, project, "A Author Appended", after=anchor)
    except Exception as e:  # noqa: BLE001 - the type itself is the recorded outcome
        check(False, f"A-author-2: add_page after unordered anchor raised "
                     f"{type(e).__name__}: {e} (want success, appended at end)")
    else:
        order_after = _load_json(pages_p)["pageOrder"]
        check(appended["position"] == len(order_degraded),
              f"A-author-2: position {appended['position']} (want append index "
              f"{len(order_degraded)}, after the last existing pageOrder entry)")
        check(order_after == order_degraded + [appended["id"]],
              f"A-author-2: pageOrder {order_after} (want {order_degraded} + "
              f"[{appended['id']!r}], other entries undisturbed)")
        check(anchor not in order_after,
              "A-author-2: anchor was inserted into pageOrder (want left out until repair)")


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



def _scaffold_token_name_cases():
    fails = []
    for kind, name in (("date_table", "Scaffold «lit#1»"), ("calc_group", "Scaffold «lit#1»"),
                       ("date_table", "Synthetic Scaffold"), ("calc_group", "Synthetic Scaffold")):
        with tempfile.TemporaryDirectory(prefix="pbzauthor-token-") as root:
            test_parity.build(root)
            ws = common.Workspace(root)
            project = ws.project()
            shutil.copytree(project.model_dir, project.mirror_model)
            date = os.path.join(project.mirror_model, "definition", "tables", "Date.tmdl")
            with open(date, encoding="utf-8") as handle:
                text = handle.read()
            with open(date, "w", encoding="utf-8") as handle:
                handle.write(text.replace("\tdataCategory: Time\n", ""))
            args = (2024, 2026) if kind == "date_table" else ("'Date'[Date]", ["Current"])
            create = getattr(scaffold, kind)
            label = f"A-scaffold-3/{kind}"
            if name == "Synthetic Scaffold":
                if create(ws, project, name, *args)["table"] != name:
                    fails.append(f"{label}/valid-name: expected the named table")
                continue
            try:
                create(ws, project, name, *args)
            except PbzError as exc:
                if (exc.code, exc.detail) != ("BAD_REQUEST", "mirror tokens cannot be used as names or labels"):
                    fails.append(f"{label}: unexpected refusal: {exc}")
            else:
                fails.append(f"{label}: created a table with a mirror token in its name")
    return fails


class AuthoringTests(unittest.TestCase):
    def test_active_relationship_paths_bound_dense_search(self):
        from time import perf_counter
        from types import SimpleNamespace

        def edge(source, target, name="r", *, both=False, active=True):
            return SimpleNamespace(to_table=source, from_table=target, name=name, both=both, active=active)

        layers = [["S"]] + [[f"L{i}A", f"L{i}B"] for i in range(19)]
        dense = [edge(a, b) for left, right in zip(layers, layers[1:]) for a in left for b in right]
        model = SimpleNamespace(relationships=dense)
        started = perf_counter()
        self.assertEqual(relate._active_paths(model, "S", "isolated"), [])
        elapsed = perf_counter() - started
        self.assertLess(elapsed, 0.5)

        model.relationships = [edge("S", "Middle", "first", both=True), edge("Middle", "End", "second"),
                               edge("S", "End", "inactive", active=False), edge("S", "S", "loop")]
        with patch.object(relate, "_model", return_value=(None, model)), \
                patch.object(relate, "_table_arg", side_effect=lambda _model, name: name):
            for source, target, status, names in (
                ("s", "end", "ONE", ["first", "second"]), ("Middle", "S", "ONE", ["first"]),
                ("End", "S", "NONE", []), ("S", "s", "NONE", []),
            ):
                result = relate.paths(None, None, source, target)
                self.assertEqual((result["status"], result["relationships"]), (status, names))
            model.relationships.append(edge("Middle", "End", "second"))
            result = relate.paths(None, None, "S", "End")
            self.assertEqual((result["status"], result["relationships"]), ("AMBIGUOUS", []))
            self.assertEqual(relate._active_paths(model, "S", "End"), [["first", "second"]] * 2)

    def setUp(self):
        self.fails = []
        orig = validate.report_author
        self.addCleanup(self._assert_restored, orig)
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbzauthor-"))
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        self.enterContext(patch.object(validate, "report_author", lambda *a, **k: []))  # schema validator needs a Desktop-made report; TOM still runs
        mdef = os.path.join(ws.mirror, "Parity.SemanticModel", "definition")
        self.ws = ws
        self.project = project
        self.mdef = mdef

    def _assert_restored(self, orig):
        self.assertIs(validate.report_author, orig,
                      "restoration witness: validate.report_author was not restored")

    def check(self, cond, msg):
        if not cond:
            self.fails.append(msg)

    def refused(self, fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            self.check(False, f"{fn.__name__}{args[2:]} should fail with {code}")
        except PbzError as e:
            self.check(e.code == code, f"{fn.__name__}{args[2:]}: {e.code} (want {code})")

    def pushed(self, label):
        res = mirror.push(self.ws, self.project)
        for problem in _push_problems(res):
            self.fails.append(problem.replace("{label}", label, 1))

    def _run_sections(self, *sections):
        check = self.check
        check(_push_problems({"result": "PUSHED", "findings": []}),
              "TOM witness: push accepted without TOM evidence")
        mixed = {"result": "PUSHED", "findings": [{"code": "TOM_PASSED", "severity": "info"},
                                                  {"code": "UNRELATED", "severity": "error"}]}
        check(tom_evidence_ok(mixed["findings"]) and _push_problems(mixed),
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

    def test_scaffolds(self):
        self.check(_restoration_control(),
                   "restoration control: report_author not restored after an exception")
        self.fails.extend(_scaffold_token_name_cases())
        self._run_sections(_scaffolds)

    def test_relationships(self):
        self._run_sections(_scaffolds, _relationships)

    def test_pages_and_visuals(self):
        self._run_sections(_scaffolds, _relationships, _pages_and_visuals)

    def test_repair(self):
        self._run_sections(_scaffolds, _relationships, _pages_and_visuals, _repair)

    def test_geometry(self):
        self._run_sections(_scaffolds, _relationships, _pages_and_visuals, _repair, _geometry)

    def test_style_and_authoring_model_loads(self):
        for label, fn, args, kwargs, expected in (
            ("visual show", style.run, ("Overview", "v_card"), {"show": True}, 0),
            ("visual unset", style.run, ("Overview", "v_card"), {"unsets": ["container.background.color"]}, 0),
            ("canvas show", style.run_canvas, ("Overview",), {"show": True}, 0),
            ("canvas unset", style.run_canvas, ("Overview",), {"unsets": ["background.color"]}, 0),
            ("fieldless add", author.add_visual, ("textbox", "Overview", []), {"text": "Notes"}, 0),
            ("field add", author.add_visual, ("card", "Overview", ["[Total Sales]"]), {}, 1),
        ):
            with self.subTest(operation=label), patch.object(tmdl, "load_model", wraps=tmdl.load_model) as load:
                fn(self.ws, self.project, *args, **kwargs)
                self.assertEqual(load.call_count, expected, "A-style-4")

    def test_missing_page_order(self):
        self._run_sections(
            _scaffolds, _relationships, _pages_and_visuals, _repair, _geometry, _missing_page_order)


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite((
        loader.loadTestsFromTestCase(AuthoringTests),
        loader.loadTestsFromTestCase(AuthoringDiscoverabilityProbeTests),
        loader.loadTestsFromTestCase(CleanupWitnessTests),
    ))
    return int(not unittest.TextTestRunner().run(suite).wasSuccessful())


class AuthoringDiscoverabilityProbeTests(unittest.TestCase):
    """T38-3 probe: sections are independently discoverable cases."""

    def test_named_cases_discoverable(self):
        loader = unittest.TestLoader()
        names = set()
        for suite in loader.loadTestsFromModule(sys.modules[__name__]):
            for case in suite:
                names.add(case._testMethodName)
        for required in ('test_scaffolds', 'test_relationships', 'test_pages_and_visuals', 'test_repair', 'test_geometry', 'test_missing_page_order'):
            self.assertIn(required, names)


class CleanupWitnessTests(unittest.TestCase):
    def _source_before_witness(self):
        return Path(__file__).read_text(encoding="utf-8").split(
            "\nclass CleanupWitnessTests(", 1
        )[0]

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
    from ci_timing import instrument
    instrument()
    sys.exit(main())
