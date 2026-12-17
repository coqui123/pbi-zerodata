"""Hierarchies, dynamic format strings, DAX user-defined functions and object-level security on the
synthetic parity project, each pushed through TOM validation.

Run: python tests/test_modeling.py
"""
from __future__ import annotations

import os
import sys
import tempfile

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, governance as gv, mirror, modeling as md, tmdl, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def test_region_index(check):
    import statistics
    import time
    from unittest.mock import patch
    from pbz import consolidate, deps, describe
    from pbz.tokens import apply_edits

    text = ("table T\n\tcolumn Plain\n\t\tdataType: int64\n"
            "\t/// calculated description\n\tcolumn Calc = 1 + 2\n\t\tdataType: int64\n"
            "\tmeasure Multiple = 10\n\t\tdetailRowsExpression = ROW(\"x\", 3)\n"
            "\t/// measure description\n\tmeasure M = 7\n\t\tformatStringDefinition = \"0.00\"\n"
            "\t/// M description\n\tpartition Import = m\n\t\tsource = Table.FromRows({{1}})\n"
            "\t/// calculated description\n\tpartition Calc = calculated\n\t\tsource = ROW(\"x\", 2)\n"
            "\tmeasure Fenced = ```\n\t\t8 + 9\n\t\t```\n\t\tformatString: 0\n")
    texts = {"mixed.tmdl": text, "expression.tmdl": "expression Query = 42\n"}
    model = tmdl.load_model("", texts)
    def snapshot(m):
        tables = [(t.name, t.calculated, t.partitions,
                 [(c.name, c.calculated, c.data_type) for c in t.columns.values()],
                 [(v.name, v.expression, v.format_string) for v in t.measures.values()])
                for t in m.tables.values()]
        expressions = [(name, m.docs[n.file].text[n.expr.start:n.expr.end])
                       for name, n in m.expressions.items()]
        return tables, expressions
    # Corrected baseline: the source-property rule remains in force, with legacy full scans.
    with patch.object(tmdl.TmdlDoc, "regions_for", lambda d, n: [r for r in d.regions if r.node is n]):
        baseline = tmdl.load_model("", texts)
    check(snapshot(model) == snapshot(baseline), "indexed model equals corrected scanning baseline")
    check(snapshot(model)[1] == [("Query", "42")], "expected shared expression source")
    t = model.tables["T"]
    check(t.partitions == [("Import", "m", "Table.FromRows({{1}})"),
                           ("Calc", "calculated", 'ROW("x", 2)')], "expected partition text")
    check(t.calculated and not t.columns["Plain"].calculated and t.columns["Calc"].calculated,
          "expected calculated flags")
    check(t.measures["Multiple"].expression == "10", "first DAX region wins among multiple own regions")
    check(t.measures["M"].expression == "7" and t.measures["Fenced"].expression == "\t\t8 + 9\n",
          "expected measure expressions, excluding descriptions and formats")
    doc = model.docs["mixed.tmdl"]
    m = t.measures["M"].node
    check(m.expr is not None and doc.text[m.expr.start:m.expr.end] == "7", "parser assigns expression")
    for n in doc.nodes:
        ids = {id(n), *(id(d) for d in n.descendants())}
        check(tmdl.node_regions(doc, n) == [r for r in doc.regions if id(r.node) in ids], "deep global order")
        check(tmdl.node_regions(doc, n, False) == [r for r in doc.regions if r.node is n], "own global order")
    with patch.object(tmdl, "_lines", wraps=tmdl._lines) as line_table:
        parsed = tmdl.parse("mixed.tmdl", text)
        check(line_table.call_count == 1, "parse computes line table once")
        direct = tmdl.TmdlDoc("mixed.tmdl", text, parsed.nodes, parsed.regions)
        check(line_table.call_count == 2 and direct.lines == parsed.lines,
              "direct document construction computes line table")
    for ending, other in (("\n", "\r\n"), ("\r\n", "\n")):
        mixed = "table Mixed" + other + "\tmeasure M = 7" + ending + "\tmeasure Next = 8" + other
        mixed_doc = tmdl.parse("mixed.tmdl", mixed)
        measure = next(n for n in mixed_doc.nodes if n.kind == "measure")
        result = apply_edits(mixed, tmdl.prop_edit(mixed_doc, measure, "displayFolder", "KPIs"))
        check(result == mixed.replace("\tmeasure M = 7" + ending,
                                     "\tmeasure M = 7" + ending + "\t\tdisplayFolder: KPIs" + ending),
              "insert uses local line ending " + repr(ending))
    # Interleaved ownership, including a parent region after a descendant's region.
    regs = [doc.regions_for(m)[0], doc.regions_for(m.children[0])[0], doc.regions_for(m)[1]]
    interleaved = tmdl.TmdlDoc("", text, doc.nodes, regs)
    check(tmdl.node_regions(interleaved, m) == regs, "deep order is global, not concatenated per owner")

    class NoScan(list):
        attempted = False
        def __iter__(self):
            self.attempted = True
            raise AssertionError("consumer rescanned all document regions")
    doc.regions = NoScan(doc.regions)
    check(len(tmdl.node_regions(doc, m)) == 3, "indexed deep lookup avoids full traversal")
    edited = apply_edits(text, tmdl.prop_edit(doc, m, "displayFolder", "KPIs"))
    check("measure M = 7\n\t\tdisplayFolder: KPIs\n\t\tformatStringDefinition" in edited, "property insertion span")
    fenced = t.measures["Fenced"].node
    check(apply_edits(text, tmdl.prop_edit(doc, fenced, "formatString", "0.00")) ==
          text.replace("formatString: 0", "formatString: 0.00"), "property replacement span")
    a, b = consolidate._expr_span(doc, m)
    check(text[a:b] == " 7", "inline consolidation span")
    a, b = consolidate._expr_span(doc, fenced)
    check(text[a:b] == " ```\n\t\t8 + 9\n\t\t```", "fenced consolidation span")
    a, b = tmdl.block_span(doc, m)
    check(text[a:b] == "\t/// measure description\n\tmeasure M = 7\n\t\tformatStringDefinition = \"0.00\"\n", "block excludes next description")
    fmt = consolidate._format_of(model, t.measures["M"], deps.Resolver(model))
    check(fmt == ("", ("LIT:S0.00",)), "dynamic format uses indexed regions")
    check(mirror._object_summary("mixed.tmdl", text, text.replace("measure M = 7", "measure M = 6")) ==
          ["~ measure M"], "mirror object summary")

    # Every load_model member lookup must avoid iterating the global region list.
    original_parse = tmdl.parse
    def guarded_parse(*args):
        d = original_parse(*args)
        d.regions = NoScan(d.regions)
        return d
    with patch.object(tmdl, "parse", guarded_parse):
        guarded_model = tmdl.load_model("", texts)
        check(snapshot(guarded_model) == snapshot(baseline), "zero global traversals in load_model")
        check(mirror._object_summary("mixed.tmdl", text, text.replace("measure M = 7", "measure M = 6")) ==
              ["~ measure M"], "zero global traversals in summary")

    check(not doc.regions.attempted and not any(d.regions.attempted for d in guarded_model.docs.values()),
          "no traversal attempts in indexed consumers")

    # Table describe must use the same parsed model for its classifier.
    from types import SimpleNamespace
    with tempfile.TemporaryDirectory() as directory:
        project = SimpleNamespace(mirror_model=directory, name="fixture")
        os.mkdir(os.path.join(directory, "definition"))
        ws = SimpleNamespace(private=directory)
        with patch.object(tmdl, "load_model", return_value=model) as load, \
             patch.object(describe, "Classifier") as classifier, \
             patch.object(describe.policy_mod, "load", return_value={}), \
             patch.object(describe, "_index_summary", return_value={}), \
             patch.object(describe, "field_usage", return_value={}):
            classifier.return_value.column_class.return_value = "high"
            classifier.return_value.category_values.return_value = None
            result = describe.describe(ws, project, "T")
            check(load.call_count == 1 and classifier.call_args.args[0] is model, "describe loads directory once")
            check(result["partitions"][0]["functions"] == ["Table.FromRows"], "describe sees source expression")

    # One large document, repeated measurements; setup is outside each measurement.
    timings = {}
    for size in (4000, 8000):
        large = {"large.tmdl": "table Large\n" + "".join(f"\tmeasure M{i} = {i}\n" for i in range(size))}
        elapsed = []
        for _ in range(5):
            start = time.perf_counter()
            with patch.object(tmdl, "parse", guarded_parse):
                loaded = tmdl.load_model("", large)
            elapsed.append(time.perf_counter() - start)
            check(len(loaded.tables["Large"].measures) == size, "benchmark member count")
            check(not loaded.docs["large.tmdl"].regions.attempted, "zero global traversals per large document")
        timings[size] = statistics.median(elapsed)
    ratio = timings[8000] / timings[4000]
    print(f"region benchmark: median of 5, 8k/4k = {ratio:.3f}")
    check(ratio < 2.5, f"region scaling ratio {ratio:.3f} exceeds 2.5")


def check_param_types(check):
    """A-modeling-4: every PARAM_TYPES member is usable as a parameter type; a non-member is refused."""
    check("int64" in md.PARAM_TYPES, "fixture: int64 is an allowlisted parameter type")
    try:
        text = md._fn_text("AddOne", "(x: int64)", "x + 1", "\n", "tag")
        check("(x: int64) => x + 1" in text, f"int64 parameter text: {text!r}")
    except PbzError as e:
        check(False, f"A-modeling-4: int64 parameter refused: {e.code} {e.detail}")
    try:
        md._fn_text("AddOne", "(x: int64 val)", "x + 1", "\n", "tag")
    except PbzError as e:
        check(False, f"A-modeling-4: int64 with a subtype refused: {e.code} {e.detail}")
    for params in ("(x: bogus)", "(x: int64z)", "(x: 64int)", "(x: int64 bogus)"):
        try:
            md._fn_text("AddOne", params, "x + 1", "\n", "tag")
            check(False, f"A-modeling-4: {params} should fail with BAD_REQUEST")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"A-modeling-4: {params}: {e.code} (want BAD_REQUEST)")


def check_unknown_equals_prop(check):
    """A-tmdl-4: only the column's own expression makes it calculated; an unknown `prop = value`
    child property (tokenized as a DAX region, fail-closed) does not."""
    text = ("table T\n"
            "\tcolumn Plain\n\t\tdataType: string\n\t\tsourceColumn: Plain\n\t\tsomeFutureProp = \"x\"\n"
            "\tcolumn Calc = 1 + 2\n\t\tdataType: int64\n")
    t = tmdl.load_model("", {"tables/T.tmdl": text}).tables["T"]
    plain = t.columns["Plain"]
    check(not plain.calculated,
          f"A-tmdl-4: data column with an unknown equals-prop is calculated (expr {plain.node.expr})")
    check(t.columns["Calc"].calculated, "A-tmdl-4 control: declared calculated column lost its calculated flag")


def check_unstated_compat(check):
    """A-modeling-1: an unstated compatibility level refuses the three guarded write
    paths (format_expression set path, function_add, function_import) with the
    unstated message, before any file is written; upgrade=True does not rescue it.
    The format_expression removal path has no compat check, on base or after."""
    import hashlib
    import json

    def snapshot(directory):
        out = {}
        for base, _dirs, files in os.walk(directory):
            for name in files:
                p = os.path.join(base, name)
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, directory)] = hashlib.sha256(fh.read()).hexdigest()
        return out

    def refused_unstated(fn, *args, want, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} should refuse an unstated level")
        except PbzError as e:
            check(e.code == "COMPAT_LEVEL" and e.detail == want,
                  f"{fn.__name__}: {e.code} {e.detail} (want COMPAT_LEVEL {want!r})")

    tmp = tempfile.mkdtemp(prefix="pbzmodel-unstated-")
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    mdef = os.path.join(project.mirror_model, "definition")
    dbpath = os.path.join(mdef, "database.tmdl")

    # Stated-low control (the fixture states 1600, below the function need of
    # 1702): function_import refuses with the stated message and writes
    # nothing, on base and after; it has no upgrade setting.
    lowfile = os.path.join(root, "importedLow.json")
    common.write_text(lowfile, json.dumps([{"name": "StatedLowFn", "parameters": "x : NUMERIC",
                                            "expression": "x + 1"}]))
    before_low = snapshot(mdef)
    refused_unstated(md.function_import, ws, project, lowfile,
                     want="function needs compatibility level 1702; the model is at 1600")
    check(snapshot(mdef) == before_low, "stated-low control: function_import created or changed a file")

    # Removal control, arranged while the level is still stated: set a dynamic
    # format through the upgrade path, strip the level line, then remove it.
    md.format_expression(ws, project, "[Total Sales]", '"#,0"', upgrade=True)
    text, bom = common.read_text(dbpath)
    common.write_text(dbpath, "".join(l for l in text.splitlines(keepends=True)
                                      if "compatibilityLevel" not in l), bom)
    r = md.format_expression(ws, project, "[Total Sales]", None)
    m = tmdl.load_model(mdef).measure("Total Sales")
    check(r["result"] == "REMOVED" and not any(c.kind == "formatStringDefinition" for c in m.node.children),
          f"removal on an unstated level behaves as on base: {r}")

    fmt_msg = "formatStringDefinition needs compatibility level 1601; the model does not state one"
    fn_msg = "function needs compatibility level 1702; the model does not state one"
    for variant, tag in (("no-line", "Noline"), ("absent", "Absent")):
        if variant == "absent":
            os.remove(dbpath)
        fnfile = os.path.join(root, f"imported{tag}.json")
        common.write_text(fnfile, json.dumps([{"name": f"ImportedFn{tag}", "parameters": "x : NUMERIC",
                                               "expression": "x + 1"}]))
        before = snapshot(mdef)
        for i, upgrade in enumerate((False, True)):
            refused_unstated(md.format_expression, ws, project, "[Total Sales]", '"#,0"',
                             want=fmt_msg, upgrade=upgrade)
            check(snapshot(mdef) == before,
                  f"unstated variant {variant}: format_expression (upgrade={upgrade}) created or changed a file")
            refused_unstated(md.function_add, ws, project, f"NewFn{tag}{i}", "x : NUMERIC", "x + 1",
                             want=fn_msg, upgrade=upgrade)
            check(snapshot(mdef) == before,
                  f"unstated variant {variant}: function_add (upgrade={upgrade}) created or changed a file")
        refused_unstated(md.function_import, ws, project, fnfile, want=fn_msg)
        check(snapshot(mdef) == before,
              f"unstated variant {variant}: function_import created or changed a file")
        check(os.path.exists(dbpath) == (variant == "no-line"),
              f"unstated variant {variant}: database.tmdl presence unchanged")


def check_lint_casing(check):
    """A-lint-1: a whole-table call whose table name is accepted case-insensitively
    must traverse the expanded table under the model's stored spelling, so the
    EXPANDED_TABLE_CLEARS_DATE finding is not silently missed; an ambiguous
    duplicate-spelling model keeps the caller's spelling (today's behavior)."""
    from pbz import lint

    def rel(rid, frm, to):
        return (f"relationship {rid}\n\tfromColumn: {frm}\n\ttoColumn: {to}\n\n")

    def table(name, cols, measures=""):
        out = f"table {name}\n"
        for c, dt in cols:
            out += f"\tcolumn {c}\n\t\tdataType: {dt}\n\n"
        return out + measures

    def meas(name, expr):
        return f"\tmeasure {name} = {expr}\n\n"

    def hits(texts):
        model = tmdl.load_model("", texts)
        return [f for f in lint.run(model) if f["code"] == "EXPANDED_TABLE_CLEARS_DATE"]

    def finding(where, call, cleared):
        return {"severity": "warning", "code": "EXPANDED_TABLE_CLEARS_DATE", "where": where,
                "message": f"ALL('{call}') also clears filters on {cleared} through the expanded "
                           "table. Scope it to columns or use ALLSELECTED for the selected window."}

    base = {"tables/Sales.tmdl": table("Sales", [("DateKey", "dateTime")]),
            "tables/Calendar.tmdl": table("Calendar", [("Date", "dateTime")]),
            "relationships.tmdl": rel("r0000001", "Sales.DateKey", "Calendar.Date")}

    texts = dict(base)
    texts["tables/Sales.tmdl"] = table("Sales", [("DateKey", "dateTime")],
                                       meas("M", "COUNTROWS(ALL('sales'))"))
    check(hits(texts) == [finding("Sales[M]", "Sales", "Calendar")],
          f"lint casing (1): mis-cased 'sales' resolves to the stored spelling: {hits(texts)}")

    texts = dict(base)
    texts["tables/Sales.tmdl"] = table("Sales", [("DateKey", "dateTime")],
                                       meas("M", "COUNTROWS(ALL('Sales'))"))
    check(hits(texts) == [finding("Sales[M]", "Sales", "Calendar")],
          f"lint casing (2): correctly cased 'Sales' finding unchanged: {hits(texts)}")

    texts = {"tables/Other.tmdl": table("Other", [("k", "int64")],
                                        meas("M", "COUNTROWS(ALL('other'))"))}
    check(hits(texts) == [],
          f"lint casing (3): no date table in the expanded set reports nothing: {hits(texts)}")

    texts = dict(base)
    texts["tables/Calendar.tmdl"] = table("Calendar", [("Date", "dateTime")],
                                          meas("M", "COUNTROWS(ALL('calendar'))"))
    check(hits(texts) == [],
          f"lint casing (4): the date table does not clear itself: {hits(texts)}")

    texts = {"tables/Sales.tmdl": table("Sales", [("DateKey", "dateTime")],
                                         meas("M1", "COUNTROWS(ALL('Sales'))")
                                         + meas("M2", "COUNTROWS(ALL('SALES'))")
                                         + meas("M3", "COUNTROWS(ALL('sales'))")),
             "tables/SALES.tmdl": table("SALES", [("DateKey2", "dateTime")]),
             "tables/Calendar.tmdl": table("Calendar", [("Date", "dateTime")]),
             "tables/Calendar2.tmdl": table("Calendar2", [("Date", "dateTime")]),
             "relationships.tmdl": rel("r0000001", "Sales.DateKey", "Calendar.Date")
             + rel("r0000002", "SALES.DateKey2", "Calendar2.Date")}
    check(hits(texts) == [finding("Sales[M1]", "Sales", "Calendar"),
                          finding("Sales[M2]", "SALES", "Calendar2")],
          f"lint casing (5): ambiguous 'sales' keeps the caller's spelling: {hits(texts)}")


def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    test_region_index(check)
    if "--regions-only" in sys.argv:
        for failure in fails:
            print("FAIL " + failure)
        print(f"region acceptance: {len(fails)} failed")
        return int(bool(fails))

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:]} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    check_param_types(check)
    check_unknown_equals_prop(check)
    check_unstated_compat(check)
    check_lint_casing(check)

    def pushed(label):
        res = mirror.push(ws, project)
        errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
        check(res["result"] == "PUSHED" and not errs and not any(f["code"].startswith("TOM_") and f["code"] != "TOM_PASSED" for f in res.get("findings", [])),
              f"push after {label}: {res.get('result')} {errs}")

    tmp = tempfile.mkdtemp(prefix="pbzmodel-")
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    validate.report_author = lambda *a, **k: []
    mdef = os.path.join(project.mirror_model, "definition")
    model = lambda: tmdl.load_model(mdef)  # noqa: E731

    # Item 30a: source must be selected explicitly, independently of model equality.
    partitions = tmdl.load_model("", {"mixed.tmdl":
        "table Sources\n\t/// M description\n\tpartition Import = m\n"
        "\t\tsource = Table.FromRows({{1}})\n"
        "\t/// Calculated description\n\tpartition Calc = calculated\n"
        "\t\tsource = ROW(\"x\", 2)\n"
        "\t/// Multiline description\n\tpartition Multi = m\n\t\tsource = ```\n"
        "\t\t\tlet\n\t\t\t\tRows = Table.FromRows({{3}})\n\t\t\tin\n\t\t\t\tRows\n\t\t```\n"
        "\tpartition Undocumented = m\n\t\tsource = Table.FromRows({{4}})\n"}).tables["Sources"]
    check(partitions.partitions == [("Import", "m", "Table.FromRows({{1}})"),
                                    ("Calc", "calculated", 'ROW("x", 2)'),
                                    ("Multi", "m", "\t\t\tlet\n\t\t\t\tRows = Table.FromRows({{3}})\n\t\t\tin\n\t\t\t\tRows\n"),
                                    ("Undocumented", "m", "Table.FromRows({{4}})")],
          f"documented partition sources: {partitions.partitions}")
    check(partitions.calculated, "calculated partition sets table flag")

    # ---------------------------------------------------------------- hierarchies
    r = md.hierarchy_add(ws, project, "Customer", "Geo", ["Segment", "Name"], names=["Segment", "Customer"])
    check(model().tables["Customer"].hierarchies.get("Geo") == {"Segment": "Segment", "Customer": "Name"}, f"add: {r}")
    tags = {lv.name: lv.props.get("lineageTag") for lv in next(n for n in model().tables["Customer"].node.children
                                                               if n.kind == "hierarchy" and n.name == "Geo").children}
    r = md.hierarchy_levels(ws, project, "Customer", "Geo", ["Segment", "SortOrder", "Name"], names=["Segment", "Order", "Customer"])
    h = next(n for n in model().tables["Customer"].node.children if n.kind == "hierarchy" and n.name == "Geo")
    new_tags = {lv.name: lv.props.get("lineageTag") for lv in h.children}
    check(r["kept_identity"] == 2 and new_tags["Segment"] == tags["Segment"] and new_tags["Customer"] == tags["Customer"]
          and [lv.name for lv in h.children] == ["Segment", "Order", "Customer"], f"relevel keeps identity: {r} {new_tags}")
    refused(md.hierarchy_add, ws, project, "Customer", "Geo", ["Segment"], code="NAME_TAKEN")
    refused(md.hierarchy_add, ws, project, "Customer", "Bad", ["Segment", "Segment"], code="BAD_REQUEST")
    refused(md.hierarchy_add, ws, project, "Customer", "Bad", ["Nope"], code="NOT_FOUND")
    pushed("hierarchies")
    refused(md.hierarchy_remove, ws, project, "Date", "Calendar", code="IN_USE")
    r = md.hierarchy_remove(ws, project, "Customer", "Geo")
    check("Geo" not in model().tables["Customer"].hierarchies, f"remove: {r}")

    # ---------------------------------------------------------------- dynamic format strings
    refused(md.format_expression, ws, project, "[Total Sales]", '"#,0"', code="COMPAT_LEVEL")
    r = md.format_expression(ws, project, "[Total Sales]", 'IF([Total Sales] >= 1000, "#,0,K", "#,0")', upgrade=True)
    check("1601" in r.get("note", ""), f"compat upgrade note: {r}")
    m = model().measure("Total Sales")
    check(any(c.kind == "formatStringDefinition" for c in m.node.children), f"format expr: {r}")
    r = md.format_expression(ws, project, "[Total Sales]", 'SWITCH(TRUE(),\n[Total Sales] >= 1000000, "#,0,,M",\n"#,0")')
    check(sum(1 for c in model().measure("Total Sales").node.children if c.kind == "formatStringDefinition") == 1,
          "format expr replaced, not duplicated")
    check("formatString" not in model().measure("Total Sales").node.props,
          "the dynamic format replaces the static formatString (Desktop refuses both)")
    # a hand-made conflict: lint error (push refuses it), set refuses, repair drops the static format
    from pbz import lint, props, repair
    from pbz.tokens import apply_edits
    mt = model().measure("Total Sales")
    doc = model().docs[mt.node.file]
    path = os.path.join(project.mirror_model, "definition", *mt.node.file.split("/"))
    common.write_text(path, apply_edits(doc.text, tmdl.prop_edit(doc, mt.node, "formatString", "#,0")),
                      common.read_text(path)[1])
    check(any(f["code"] == "FORMAT_STRING_CONFLICT" for f in lint.run(model())), "lint flags formatString + definition")
    refused(props.run, ws, project, "[Total Sales]", ["formatString=#,0.0"], code="FORMAT_STRING_CONFLICT")
    r = repair.run(ws, project)
    check(any(f["code"] == "FORMAT_STRING_CONFLICT" for f in r["fixes"])
          and "formatString" not in model().measure("Total Sales").node.props
          and any(c.kind == "formatStringDefinition" for c in model().measure("Total Sales").node.children),
          f"repair drops the static format: {r}")
    refused(md.format_expression, ws, project, "[Total Sales]", "[Nope] & \"x\"", code="UNKNOWN_REF")
    pushed("dynamic format string")
    r = md.format_expression(ws, project, "[Total Sales]", None)
    check(r["result"] == "REMOVED" and not any(c.kind == "formatStringDefinition" for c in model().measure("Total Sales").node.children),
          "format expr removed")

    # ---------------------------------------------------------------- functions
    refused(md.function_add, ws, project, "AddTax", "amount : NUMERIC", "amount * 1.1", code="COMPAT_LEVEL")
    r = md.function_add(ws, project, "AddTax", "amount : NUMERIC", "amount * 1.1", upgrade=True)
    check("AddTax" in model().functions, f"function add: {r}")
    r = md.function_add(ws, project, "SafeRatio", "(numerator : NUMERIC, denominator : NUMERIC)",
                        "IF(denominator = 0,\nBLANK(),\nnumerator / denominator)")
    check("SafeRatio" in model().functions, f"multi-line function: {r}")
    refused(md.function_add, ws, project, "AddTax", "x", "x", code="NAME_TAKEN")
    refused(md.function_add, ws, project, "Bad", "x : WIDGET", "x", code="BAD_REQUEST")
    refused(md.function_add, ws, project, "Bad2", "x", "x + [Nope]", code="UNKNOWN_REF")
    sales = model().tables["Sales"]
    doc = model().docs[sales.file]
    eol = "\r\n" if "\r\n" in doc.text else "\n"
    with open(os.path.join(mdef, *sales.file.split("/")), "a", encoding="utf-8", newline="") as f:
        f.write(f"{eol}\tmeasure 'Taxed Sales' = AddTax([Total Sales]){eol}\t\tlineageTag: 50000000-0000-0000-0000-00000000aaaa{eol}")
    pushed("functions")
    lst = md.function_list(ws, project)
    check({f["function"]: f["calls"] for f in lst["functions"]}.get("AddTax") == 1, f"list: {lst}")
    r = md.function_update(ws, project, "AddTax", None, "amount * 1.2")
    check("1.2" in "".join(model().docs[model().functions['AddTax'].file].text.splitlines()), f"update: {r}")
    r = md.function_rename(ws, project, "AddTax", "WithTax")
    check(r["calls_fixed"] == 1 and "WithTax" in model().functions and "WithTax(" in model().measure("Taxed Sales").expression,
          f"rename fixes calls: {r}")
    refused(md.function_remove, ws, project, "WithTax", code="IN_USE")
    check(md.function_remove(ws, project, "SafeRatio")["action"] == "remove" and "SafeRatio" not in model().functions,
          "remove unused function")
    pushed("function update and rename")

    # ---------------------------------------------------------------- OLS
    gv.role_add(ws, project, "Limited")

    def ols_state():
        # T46-8: exact column-permission name-to-value mapping, plus the Sales
        # row-filter expression text (Node.expr region sliced from its doc, so
        # offset shifts from later edits do not masquerade as filter changes).
        # The raw columnPermission names ride along too: the mapping alone
        # would collapse duplicate children, so callers also assert the
        # underlying node count and the uniqueness of the names.
        m = model()
        tps = {c.name: c for c in m.role_nodes["Limited"].children if c.kind == "tablePermission"}
        perm_nodes = ([c for c in tps["Customer"].children if c.kind == "columnPermission"]
                      if "Customer" in tps else [])
        perms = {c.name: c.props.get("metadataPermission", "").strip() for c in perm_nodes}
        sales = tps.get("Sales")
        filt = (m.docs[sales.file].text[sales.expr.start:sales.expr.end].strip()
                if sales is not None and sales.expr is not None else None)
        return tps, perms, filt, [c.name for c in perm_nodes]

    r = md.role_ols(ws, project, "Limited", "'Customer'[Name]", "none")
    r2 = md.role_ols(ws, project, "Limited", "Orphan", "none")
    tps, perms, _, perm_names = ols_state()
    check(perms == {"Name": "none"} and len(perm_names) == 1
          and len(set(perm_names)) == len(perm_names)
          and tps["Orphan"].props.get("metadataPermission", "").strip() == "none",
          f"ols: {r} {r2} perms={perms} perm_names={perm_names}")
    r = md.role_ols(ws, project, "Limited", "'Customer'[SortOrder]", "none")
    tps, perms, _, perm_names = ols_state()
    check(perms == {"Name": "none", "SortOrder": "none"} and len(perm_names) == 2
          and len(set(perm_names)) == len(perm_names),
          f"second column: {r} perms={perms} perm_names={perm_names}")
    gv.role_filter(ws, project, "Limited", "Sales", "[Region] <> \"North\"")
    _, perms, sales_filter, perm_names = ols_state()
    check(perms == {"Name": "none", "SortOrder": "none"} and len(perm_names) == 2
          and len(set(perm_names)) == len(perm_names)
          and sales_filter == '[Region] <> "North"',
          f"sales filter created: {sales_filter!r} perms={perms} perm_names={perm_names}")
    pushed("object-level security")
    r = md.role_ols(ws, project, "Limited", "'Customer'[SortOrder]", "default")
    tps, perms, filt_after, perm_names = ols_state()
    check(perms == {"Name": "none"} and len(perm_names) == 1
          and len(set(perm_names)) == len(perm_names),
          f"default removes: {r} perms={perms} perm_names={perm_names}")
    check(filt_after == sales_filter, f"sales filter preserved across OLS edit: {sales_filter!r} -> {filt_after!r}")
    refused(md.role_ols, ws, project, "Limited", "'Customer'[Nope]", "none", code="NOT_FOUND")
    refused(md.role_ols, ws, project, "Limited", "Orphan", "hidden", code="BAD_REQUEST")
    pushed("ols removal")

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
