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
    tmp = tempfile.mkdtemp(prefix="pbzprops-cap-")
    try:
        _block_and_cap_body(check, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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


def main() -> int:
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

    tmp = tempfile.mkdtemp(prefix="pbzprops-")
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    validate.report_author = lambda *a, **k: []
    mdef = os.path.join(project.mirror_model, "definition")
    model = lambda: tmdl.load_model(mdef)  # noqa: E731

    r = props.run(ws, project, "[Total Sales]", ["description=Sales amount\nexcluding returns", "formatString=#,0.00",
                                                 "displayFolder=KPIs\\Sales"])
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



if __name__ == "__main__":
    raise SystemExit(main())
