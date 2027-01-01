"""Hierarchies, dynamic format strings, DAX user-defined functions and object-level security on the
synthetic parity project, each pushed through TOM validation.

Run: python tests/test_modeling.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, governance as gv, mirror, modeling as md, tmdl, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def test_region_index(check, benchmark=False):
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
    # A-tmdl-2: property-like lines inside a fenced expression body are not
    # properties; edits land on the real property or insert a new one.
    fenced_text = ("table T\n\tmeasure M = ```\n\t\tformatString: 9.99\n\t\t```\n"
                   "\t\tformatString: 0\n")
    fenced_doc = tmdl.parse("fenced.tmdl", fenced_text)
    fenced_node = next(n for n in fenced_doc.nodes if n.kind == "measure")
    check(apply_edits(fenced_text, tmdl.prop_edit(fenced_doc, fenced_node, "formatString", "0.00")) ==
          fenced_text.replace("\t\tformatString: 0\n", "\t\tformatString: 0.00\n"),
          "prop_edit replaces the real property, not the fenced line")
    folder_text = "table T\n\tmeasure M = ```\n\t\tdisplayFolder: Inside\n\t\t```\n"
    folder_doc = tmdl.parse("folder.tmdl", folder_text)
    folder_node = next(n for n in folder_doc.nodes if n.kind == "measure")
    check(apply_edits(folder_text, tmdl.prop_edit(folder_doc, folder_node, "displayFolder", "KPIs")) ==
          folder_text + "\t\tdisplayFolder: KPIs\n",
          "prop_edit inserts when the property exists only inside the fence")
    flag_text = "table T\n\tmeasure M = ```\n\t\tisHidden\n\t\t```\n"
    flag_doc = tmdl.parse("flag.tmdl", flag_text)
    flag_node = next(n for n in flag_doc.nodes if n.kind == "measure")
    check(apply_edits(flag_text, tmdl.prop_edit(flag_doc, flag_node, "isHidden", None)) ==
          flag_text + "\t\tisHidden\n",
          "fenced bare flag line is not a present property")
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

    if not benchmark:
        # T46-9: ordinary acceptance keeps the deterministic NoScan guards above;
        # the timed scaling benchmark runs only in --regions-benchmark mode.
        return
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

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzmodel-unstated-"); tmp = tmp_obj.name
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


def check_lint_work_counts(check):
    from pbz import lint

    names = [f"T{i}" for i in range(9)] + ["Date"]
    texts = {f"tables/{name}.tmdl": f"table {name}\n\tcolumn Key\n\t\tdataType: string\n"
             for name in names}
    texts["tables/T0.tmdl"] += "".join(
        f"\tmeasure M{i} = COUNTROWS(ALL('T0'))\n" for i in range(20))
    texts["relationships.tmdl"] = "".join(
        f"relationship R{i}\n\tfromColumn: {source}.Key\n\ttoColumn: {target}.Key\n"
        for i, (source, target) in enumerate(zip(names, names[1:])))
    texts["relationships.tmdl"] += "".join(
        f"relationship Inactive{i}\n\tfromColumn: T0.Key\n\ttoColumn: T1.Key\n\tisActive: false\n"
        for i in range(91))
    model = tmdl.load_model("", texts)
    visits = 0

    class CountedRelationships(list):
        def __iter__(self):
            nonlocal visits
            for relationship in super().__iter__():
                visits += 1
                yield relationship

    model.relationships = CountedRelationships(model.relationships)
    with patch.object(lint.lexers, "lex_dax", wraps=lint.lexers.lex_dax) as lex:
        findings = lint.run(model)
    expected = [
        {"severity": "warning", "code": "EXPANDED_TABLE_CLEARS_DATE", "where": f"T0[M{i}]",
         "message": "ALL('T0') also clears filters on Date through the expanded table. "
                    "Scope it to columns or use ALLSELECTED for the selected window."}
        for i in range(20)
    ]
    check(findings == expected, f"A-lint-3 exact findings: {findings}")
    check(lex.call_count == 20, f"A-lint-3 lex calls: {lex.call_count} (want 20)")
    check(visits <= 300, f"A-lint-3 relationship visits: {visits} (want <= 300)")


def check_lint_short_substring(check):
    from pbz import lint

    cases = [
        ('CONTAINSSTRING(col, "ab")', 2),
        ('SEARCH("ab", col)', 2),
        ('FIND("ab", col)', 2),
        ('containsstring(IF(x, y, z), " abcd ")', 4),
        ('SEARCH("ab" /* needle */, col, 1, 0)', 2),
        ('SEARCH(col, "ab")', 0),
        ('CONTAINSSTRING("ab", col)', 0),
        ('SEARCH("ab" & x, col)', 0),
        ('SEARCH(("ab"), col)', 0),
        ('SEARCH(UPPER("ab"), col)', 0),
        ('SEARCH("longer", col)', 0),
        ('SEARCH("abcde", col)', 0),
        ('SEARCH("  ", col)', 0),
        ('SEARCH(col, x) & "ab"', 0),
        ('SEARCH + x & "ab"', 0),
        ('SEARCH("ab")', 0),
        ('FIND("ab")', 0),
        ('SEARCH("ab", col', 0),
        ('CONTAINSSTRING("a" IN {"a", "b"}, "ab")', 2),
        ('SEARCH("ab",)', 0),
        ('FIND("ab",)', 0),
        ('CONTAINSSTRING(, "ab")', 0),
    ]
    for expression, length in cases:
        model = tmdl.load_model("", {"tables/Sample.tmdl": f"table Sample\n\tmeasure M = {expression}\n"})
        hits = [f for f in lint.run(model) if f["code"] == "SHORT_SUBSTRING"]
        expected = []
        if length:
            function = expression.split("(", 1)[0].upper()
            expected.append({"severity": "info", "code": "SHORT_SUBSTRING", "where": "Sample[M]",
                             "message": f"{function} with a {length}-character literal "
                                        "matches inside longer values (case-insensitive). Prefer exact match."})
        check(hits == expected, f"short substring for {expression}: {hits}")


def check_lint_unknown_ref(check):
    from pbz import lint

    cases = [
        ("'Sales' [Nope]", "'Sales'[Nope]"),
        ("Sales[Nope]", "'Sales'[Nope]"),
        ("Sales [Nope]", "'Sales'[Nope]"),
        ("sales [Nope]", "'sales'[Nope]"),
        ("Sales[Amount]", None),
        ("Unknown[Nope]", None),
        ("Return [X]", "'Return'[X]"),
        ("Return [Amount]", "'Return'[Amount]"),
        ("SUMX(Sales, VAR v = 1 RETURN [Amount] + v)", None),
        ("VAR v = 1 RETURN Return[Nope]", "'Return'[Nope]"),
        ("NOT Return[Nope]", "'Return'[Nope]"),
        ("SUMX(Sales, NOT [Amount])", None),
        ("VAR t = Not RETURN [Amount]", None),
        ("VAR v = NOT Return[Other] RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] && TRUE() RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] VAR w = 1 RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 VAR b = 2 RETURN a = NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + VAR b = 2 RETURN b RETURN [Amount]", None),
        ("VAR a = VAR b = 1 RETURN VAR c = 2 RETURN c RETURN [Amount]", None),
        ("IF(TRUE(), VAR t = Not RETURN [Amount], VAR u = 1 RETURN u)", None),
        ("VAR t = Not RETURN [Amount] + Return[Other]", None),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN a", None),
        ("VAR v = NOT Return[Nope] RETURN v", "'Return'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = VAR v = NOT Return[Amount] RETURN v RETURN a", "'Return'[Amount]"),
        ("VAR a = VAR v = NOT Return[Amount] RETURN (v) RETURN a", "'Return'[Amount]"),
        ("VAR a = VAR v = NOT Return[Amount] RETURN IF(v, 1, 0) RETURN a", "'Return'[Amount]"),
        ("VAR t = Not RETURN [Amount] + VAR c = 1 VAR d = 2 RETURN c + d", None),
        ("VAR a = VAR t = Not RETURN [Amount] VAR b = 1 RETURN a + b", None),
        ("VAR a = VAR v = NOT Return[Amount] RETURN v VAR b = 1 RETURN a + b", "'Return'[Amount]"),
        ("VAR a = VAR v = NOT Return[Amount] RETURN VAR c = 1 VAR d = 2 RETURN c + d RETURN a", "'Return'[Amount]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN Return[Other]", None),
        ("VAR t = Not RETURN [Amount] + VAR c = 1 RETURN c", None),
        ("VAR a = VAR v = NOT Return[Amount] RETURN V RETURN a", "'Return'[Amount]"),
        ("VAR v = not Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = VAR t = NOT RETURN [Amount] RETURN [Amount]", None),
        ("VAR t = Return RETURN [Amount]", None),
        ("VAR t = VAR u = 1 RETURN Return RETURN [Amount]", None),
        ("SUMX(Sales, VAR v = {1} RETURN [Amount] + COUNTROWS(v))", None),
        ("VAR t = Not RETURN [Amount] + NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + NOT Return[Other]", None),
        ("VAR a = VAR v = NOT Return[Amount] VAR w = 1 VAR z = 2 RETURN v RETURN a", "'Return'[Amount]"),
        ("VAR v = NOT Return[Nope] + VAR t = Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = Not return [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = Not Return [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN Not RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] + VAR a = VAR b = 1 RETURN Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = Not RETURN[Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT Return[Nope] RETURN b", "'Return'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN not Return[Nope]", "'Return'[Nope]"),
        ("VAR a = not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = Not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR t = Not RETURN [Amount] + NOT RETURN[Other]", None),
        ("VAR a = TRUE() && NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] + NOT VAR b = 1 RETURN b RETURN [Amount]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + NOT RETURN [Other]", None),
        ("VAR t = Not RETURN [Amount] + NOT return [Nope]", "'return'[Nope]"),
        ("VAR a = 1 IN VAR b = {1} RETURN b RETURN [Amount]", None),
        ("VAR a = VAR t = Not VAR b = 1 RETURN b RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN NOT RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN NOT return[Nope]", "'return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT RETURN[Nope] RETURN b", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT return[Nope] RETURN b", "'return'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN NOT RETURN [Nope]", "'RETURN'[Nope]"),
        ("VAR a = VAR t = Not RETURN [Amount] RETURN NOT return [Nope]", "'return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT RETURN [Nope] RETURN b", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT return [Nope] RETURN b", "'return'[Nope]"),
        ("VAR t = Not VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 VAR b = NOT VAR c = 1 RETURN c RETURN [Amount]", None),
        ("VAR x = VAR a = NOT VAR b = 1 RETURN b RETURN a RETURN [Amount]", None),
        ("VAR c = VAR d = not VAR b = 1 RETURN b RETURN d RETURN [Amount]", None),
        ("IF(TRUE(), VAR t = Not VAR b = 1 RETURN NOT Return[Nope], VAR c = 1 RETURN c)", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = NOT RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = not return [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR t = Not VAR b = 1 RETURN NOT Return [Nope]", "'Return'[Nope]"),
        ("VAR a = VAR t = Not VAR b = 1 RETURN b RETURN NOT Return [Nope]", "'Return'[Nope]"),
        ("VAR t = Not VAR b = 1 RETURN NOT Return[Nope] + VAR c = 1 RETURN c", "'Return'[Nope]"),
        ("VAR a = VAR t = Not VAR b = 1 RETURN b + VAR c = 1 RETURN c RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("SUMX(Sales, VAR a = NOT VAR b = 1 RETURN[Amount] RETURN [Amount])", None),
        ("VAR c = Not VAR f = VAR c = Sales RETURN c RETURN NOT Return[Amount]", "'Return'[Amount]"),
        ("VAR b = Not VAR c = NOT Return[Nope] RETURN VAR a = [Amount] + 1 RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 VAR c = 2 RETURN b + c RETURN [Amount]", None),
        ("VAR a = 1 VAR b = NOT VAR c = 1 VAR d = 2 RETURN c + d RETURN [Amount]", None),
        ("VAR t = Not VAR b = 1 RETURN NOT Return [Amount]", "'Return'[Amount]"),
        ("VAR c = Not VAR f = VAR c = Sales RETURN c RETURN NOT Return [Amount]", "'Return'[Amount]"),
        ("VAR outer = NOT VAR inner = 1 VAR t = Not RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = Not VAR b = Return RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = Not VAR b = Return[Other] RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = Not VAR b = 1 RETURN NOT Return[Nope] + Return[Other]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR a = Not VAR b = 1 RETURN Return[Other] RETURN v", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + VAR b = NOT RETURN [Other] RETURN b", None),
        ("VAR v = NOT Return[Nope] + VAR t = NOT RETURN[Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = not return[Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = Return RETURN b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 RETURN Return RETURN [Amount]", None),
        ("VAR a = NOT VAR b = Return VAR c = 1 RETURN c RETURN [Amount]", None),
        ("VAR t = Not RETURN [Amount] + VAR b = Not Return[Other] RETURN b", None),
        ("VAR a = 1 IN Not RETURN [Amount]", None),
        ("VAR a = 1 IN Not RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR a = TRUE() && 1 IN Not RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN [Temp] RETURN [Amount]", None),
        ("VAR a = 1 IN NOT RETURN [Amount]", None),
        ("VAR a = 1 IN not RETURN [Amount]", None),
        ("VAR a = 1 IN NOT RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR x = NOT VAR a = 1 IN Return VAR b = 1 RETURN a + b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 IN Return RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 IN NOT RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = 1 IN Not VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR a = 1 IN Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR a = 1 IN NOT RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 IN NOT RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = NOT RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = not return [Amount] RETURN [Amount]", None),
        ("VAR u = Not RETURN [Amount] = NOT VAR a = 1 RETURN a", None),
        ("VAR a = NOT VAR b = 1 IN Not VAR c = 1 RETURN b + c RETURN [Amount]", None),
        ("VAR t = In VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = And VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Or VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = 1 IN In VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = In VAR b = 1 RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] = Not RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] = NOT RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] IN Return", None),
        ("VAR t = Not RETURN [Nope] IN Return", None),
        ("VAR t = Not RETURN [Nope] + VAR b = 6 VAR c = 1 RETURN b", None),
        ("VAR v = NOT Return[Nope] + VAR t = In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = And RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = Or RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 IN In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR a = VAR b = 1 RETURN In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = Not VAR b = NOT Return[Amount] RETURN b", "'Return'[Amount]"),
        ("VAR a = Not VAR b = 1 RETURN 1 = NOT Return[Amount]", "'Return'[Amount]"),
        ("VAR a = VAR t = Not RETURN [Nope] VAR b = 1 RETURN a", None),
        ("VAR a = Not VAR b = 1 RETURN 1 = NOT RETURN[Amount]", "'RETURN'[Amount]"),
        ("VAR a = Not VAR b = 1 RETURN 1 = NOT return[Amount]", "'return'[Amount]"),
        ("VAR A = NOT VAR B = NOT RETURN[AMOUNT] RETURN B", "'RETURN'[AMOUNT]"),
        ("VAR a = Not VAR b = NOT return[Amount] RETURN b", "'return'[Amount]"),
        ("VAR v = NOT Return + 1 RETURN [Amount]", None),
        ("VAR a = VAR b = NOT Return RETURN Return[Nope] RETURN a", "'Return'[Nope]"),
        ("VAR v = NOT Return RETURN [Amount]", None),
        ("VAR a = 1 = NOT Return RETURN [Amount]", None),
        ("VAR a = VAR b = NOT Return RETURN [Amount] RETURN a", None),
        ("VAR v = 1 + And RETURN [Amount]", None),
        ("VAR v = 1 + Or RETURN [Amount]", None),
        ("VAR v = 1 + In RETURN [Amount]", None),
        ("VAR v = 1 + Not RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 + And RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 + Or RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 + In RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 + And RETURN b RETURN [Amount]", None),
        ("VAR a = 1 + And VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + Or VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + In VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + Not VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + And RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + Or RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR t = Not RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR a = VAR v = NOT Return[Nope] RETURN Not VAR b = 1 RETURN a", "'Return'[Nope]"),
        ("VAR a = VAR v = NOT Return[Nope] RETURN In VAR b = 1 RETURN a", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = Not RETURN [Amount] VAR c = Not VAR d = 1 RETURN 1", None),
        ("VAR a = VAR b = 1 RETURN In VAR c = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN And VAR c = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN Or VAR c = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN Not VAR c = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN b RETURN [Amount] + VAR c = VAR d = 1 RETURN In VAR e = 1 RETURN 1", None),
        ("VAR a = NOT VAR b = 1 RETURN b RETURN [Amount] + VAR c = Not VAR d = 1 RETURN 1", None),
        ("VAR v = Not Return [Amount] RETURN v", "'Return'[Amount]"),
        ("VAR v = NOT Return [Amount] RETURN v", "'Return'[Amount]"),
        ("VAR a = Not Return [Amount] RETURN [Amount]", "'Return'[Amount]"),
        ("VAR a = Not Return [Amount] RETURN Return [Amount]",
         ["'Return'[Amount]", "'Return'[Amount]"]),
        ("VAR t = NOT RETURN [Nope] + NOT RETURN[Amount]", "'RETURN'[Amount]"),
        ("VAR a = Not VAR b = 1 = NOT VAR c = 1 RETURN c RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + Not VAR b = 1 = NOT VAR c = 1 RETURN c RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = Not VAR b = 1 + NOT Return [Amount] RETURN [Amount]", "'Return'[Amount]"),
        ("VAR a = Not VAR b = 1 = NOT Return [Amount] RETURN [Amount]", "'Return'[Amount]"),
        ("VAR a = Not VAR b = 1 + NOT RETURN [Amount] RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR t = NOT RETURN [Nope] + NOT RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR t = Not RETURN [Nope] + NOT RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN c RETURN [Amount]", None),
        ("VAR a = VAR b = 1 RETURN not VAR c = 1 RETURN c RETURN [Amount]", None),
        ("VAR a = NOT Not RETURN [Amount]", None),
        ("VAR a = not Not RETURN [Amount]", None),
        ("VAR a = Not In RETURN [Amount]", None),
        ("VAR a = 1 + NOT Not RETURN [Amount]", None),
        ("VAR a = In IN Return[Nope] RETURN 1", "'Return'[Nope]"),
        ("VAR a = In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 OR In RETURN [Amount]", None),
        ("VAR a = TRUE() And Not RETURN [Amount]", None),
        ("VAR a = TRUE() && In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 + In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 = In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Not IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Not AND Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Not OR Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = Not In RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 OR In RETURN [Amount] RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] + VAR t = Not In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 OR In RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = NOT Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = TRUE() AND Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = TRUE() OR Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = Not In VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 OR In VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT Not VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR a = 1 OR IN RETURN [Amount]", None),
        ("VAR a = 1 OR in RETURN [Amount]", None),
        ("VAR a = 1 AND IN RETURN [Amount]", None),
        ("VAR a = 1 AND in RETURN [Amount]", None),
        ("VAR a = Not IN Return RETURN [Amount]", None),
        ("VAR b = Not RETURN [Nope] + NOT Return", None),
        ("VAR a = VAR b = Not RETURN [Amount] RETURN NOT Return", None),
        ("VAR v = NOT Return [Amount] VAR b = NOT Not RETURN [M]", "'Return'[Amount]"),
        ("VAR a = NOT NOT Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = not not Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = TRUE() AND NOT Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = TRUE() OR NOT Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = TRUE() AND NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = TRUE() OR NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = NOT NOT Return[Nope] RETURN b RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT In IN VAR b = {1} RETURN b RETURN [Amount]", None),
        ("VAR b = Not RETURN [Nope] + Not Return", None),
        ("VAR a = VAR b = Not RETURN [Amount] RETURN Not Return", None),
        ("VAR v = NOT NOT Return[Nope] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT NOT Return[Other] RETURN [Amount]", None),
        ("VAR v = TRUE() OR NOT Return[Other] RETURN [Amount]", None),
        ("VAR v = VAR v = Not return NOT Sales[Nope] RETURN Not RETURN[Nope]", ["'Sales'[Nope]", "'RETURN'[Nope]"]),
        ("VAR v = Not Return v + VAR v = Sales [Amount] return Not return[Nope]", "'return'[Nope]"),
        ("VAR a = And IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Or IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = And OR Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Or AND Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT And IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = And IN VAR b = {1} RETURN b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = And IN Return[Other] RETURN b RETURN [Amount]", None),
        ("VAR a = 1 OR In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 AND In IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 OR In IN VAR b = {1} RETURN b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 OR In IN Return[Other] RETURN b RETURN [Amount]", None),
        ("VAR a = NOT Not Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + NOT Return + 1", None),
        ("VAR a = In AND Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = And AND Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Or OR Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = 1 + In AND Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = In AND Return[Other] RETURN [Amount]", None),
        ("VAR c = 1 = Not VAR d = NOT Return[Nope] RETURN d", "'Return'[Nope]"),
        ("VAR c = 1 > Not VAR d = NOT Return[Nope] RETURN d", "'Return'[Nope]"),
        ("VAR c = 1 + Not VAR d = NOT Return[Nope] RETURN d", "'Return'[Nope]"),
        ("TRUE() AND [Amount]", None),
        ("TRUE() OR [Amount]", None),
        ("1 IN [Amount]", None),
        ("VAR a = NOT Not Return [Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT Not Return [Other] RETURN [Amount]", None),
        ("VAR a = TRUE() AND Not Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = TRUE() OR Not Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT Not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = TRUE() AND Not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = TRUE() OR Not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] + VAR t = Not RETURN -1 RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = Not RETURN +1 RETURN v", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + NOT Return IN {1}", None),
        ("VAR t = Not RETURN [Amount] + NOT Return AND TRUE()", None),
        ("VAR t = Not RETURN [Amount] + NOT Return OR TRUE()", None),
        ("VAR a = Not NOT Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = AND IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = OR IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = and in Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = or in Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v = NOT Not VAR a = 1 RETURN a RETURN [Amount]", None),
        ("VAR v = Not Not VAR a = 1 RETURN a RETURN [Amount]", None),
        ("VAR v = Not NOT VAR a = 1 RETURN a RETURN [Amount]", None),
        ("VAR v = not Not VAR a = 1 RETURN a RETURN [Amount]", None),
        ("VAR v = Not not VAR a = 1 RETURN a RETURN [Amount]", None),
        ("VAR a = VAR b = 1 RETURN Not VAR c = 1 RETURN c RETURN [Amount]", None),
        ("VAR v = NOT Return[Nope] + VAR t = NOT Not RETURN [M] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = TRUE() AND Not RETURN [M] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = TRUE() OR Not RETURN [M] RETURN v", "'Return'[Nope]"),
        ("VAR a = NOT Not RETURN [Nope] RETURN [Amount]", "'RETURN'[Nope]"),
        ("VAR a = TRUE() AND Not RETURN [Nope] RETURN [Amount]", "'RETURN'[Nope]"),
        ("VAR a = Not NOT RETURN [Nope] RETURN [Amount]", "'RETURN'[Nope]"),
        ("VAR a = NOT Not return [Nope] RETURN [Amount]", "'return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + Not RETURN -1 RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 + Not RETURN +1 RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 = Not RETURN -1 RETURN v", "'Return'[Nope]"),
        ("VAR a = NOT AND IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = NOT OR IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = TRUE() AND AND IN Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = And Or Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = Or And Return[Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR b = [M] IN NOT Return[Other] RETURN [Amount]", None),
        ("VAR b = x IN NOT Return[Nope] RETURN [Nope]", "'Return'[Nope]"),
        ("VAR b = 1 IN NOT Return[Nope] RETURN 1", "'Return'[Nope]"),
        ("VAR b = NOT Return[Nope] = Or RETURN [Amount]", "'Return'[Nope]"),
        ("VAR b = NOT Return[Nope] = Or RETURN [M]", "'Return'[Nope]"),
        ("VAR a = VAR b = Not RETURN And RETURN [Amount]", None),
        ("VAR b = NOT Return[Nope] && Not RETURN And", "'Return'[Nope]"),
        ("VAR b = NOT Return[Nope] = Not RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 = Not RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = 1 IN Not VAR b = 1 RETURN b RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 IN NOT VAR c = 1 RETURN c RETURN b RETURN [Amount]", None),
        ("VAR a = VAR b = 1 RETURN Not RETURN[Amount]", None),
        ("VAR a = NOT VAR b = 1 OR Return RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 AND Return RETURN b RETURN [Amount]", None),
        ("VAR a = x IN NOT VAR b = 1 RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] + Not Return [Amount]", "'Return'[Amount]"),
        ("VAR t = Not RETURN [Amount] + NOT Return [Amount]", "'Return'[Amount]"),
        ("VAR t = Not RETURN [Amount] + Not Return[Amount]", "'Return'[Amount]"),
        ("VAR b = NOT VAR c = Not RETURN [Nope] RETURN [Amount]", None),
        ("VAR v = Not RETURN 1 IN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [M] IN NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR v = Not VAR v = NOT Return RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR w = VAR w = Not RETURN Or VAR v = NOT Return[Nope] RETURN 1", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] IN Not RETURN And = Sales[Nope]", ["'Return'[Nope]", "'Sales'[Nope]"]),
        ("VAR v = Not RETURN 1 IN NOT RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR v = Not RETURN 1 IN NOT return[Nope]", "'return'[Nope]"),
        ("VAR t = Not RETURN [Amount] IN NOT RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] + Not RETURN [Nope]", "'RETURN'[Nope]"),
        ("VAR t = Not RETURN [Amount] + Not return [Nope]", "'return'[Nope]"),
        ("VAR t = Not RETURN TRUE() AND Not Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Not RETURN NOT Not Return[Nope]", "'Return'[Nope]"),
        ("VAR t = Not RETURN [Amount] && TRUE() AND Not Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN NOT RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 RETURN Not RETURN [Nope]", None),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT Return[Other] && NOT Return[Nope]", "'Return'[Nope]"),
        ("VAR t = VAR u = Not RETURN 1 VAR v = NOT RETURN [Amount] RETURN v", "'RETURN'[Amount]"),
        ("VAR t = VAR u = Not RETURN 1 VAR v = NOT RETURN[Amount] RETURN v", "'RETURN'[Amount]"),
        ("VAR a = VAR b = Not RETURN c IN NOT RETURN [Nope] RETURN 1", "'RETURN'[Nope]"),
        ("VAR a = VAR b = Not RETURN c IN NOT RETURN[Nope] RETURN 1", "'RETURN'[Nope]"),
        ("VAR t = VAR w = Not Return RETURN Return [Nope]", None),
        ("VAR t = VAR w = Return RETURN Return [Nope] RETURN 1", "'Return'[Nope]"),
        ("VAR t = VAR w = Not Return RETURN Return [Nope] RETURN 1", "'Return'[Nope]"),
        ("VAR t = Not RETURN 1 + Not RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR t = Not RETURN 1 = Not RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR t = Not RETURN 1 IN NOT RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR t = Not RETURN [M] IN NOT RETURN [Amount]", "'RETURN'[Amount]"),
        ("VAR a = VAR b = 1 RETURN 1 + Not RETURN [Nope]", None),
        ("VAR a = VAR b = 1 RETURN 1 IN Not RETURN [Nope]", None),
        ("VAR a = NOT VAR b = 1 RETURN 1 + Not RETURN [Nope]", None),
        ("VAR a = VAR b = Return RETURN Return [Other] RETURN [Amount]", None),
        ("VAR a = VAR b = Return RETURN Return [Nope] RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v1 = Not RETURN [Amount] + NOT VAR v2 = 1 RETURN v2", None),
        ("VAR v1 = Not VAR v2 = 1 RETURN NOT VAR v3 = NOT Return[Nope] RETURN v3", "'Return'[Nope]"),
        ("VAR v1 = Not RETURN Return [Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN NOT Return RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 RETURN Not Return RETURN [Amount]", None),
        ("VAR a = 1 + NOT VAR b = 1 RETURN NOT Return RETURN [Amount]", None),
        ("VAR a = VAR b = NOT Return [Nope] RETURN 1 + Not RETURN [Amount]", "'Return'[Nope]"),
        ("VAR a = VAR b = NOT Return [Nope] RETURN 1 + Not RETURN [Nope]", "'Return'[Nope]"),
        ("VAR a = VAR b = NOT Return [Nope] RETURN 1 IN Not RETURN [Amount]", "'Return'[Nope]"),
        ("VAR v = NOT Return[Nope] + VAR t = 1 RETURN 1 + Not RETURN [Nope]", "'Return'[Nope]"),
        ("VAR a = 1 + NOT VAR b = 1 RETURN 1 + Not RETURN [Nope]", None),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 + Not Return [Nope] RETURN a", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 + Not RETURN [Nope] RETURN a", "'RETURN'[Nope]"),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 = Not Return [Nope] RETURN a", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 IN Not Return [Nope] RETURN a", "'Return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 + Not RETURN [Nope]", None),
        ("VAR x = VAR a = VAR b = 1 RETURN NOT VAR c = 1 RETURN 1 + Not RETURN [Nope] RETURN x", None),
        ("VAR v = NOT RETURN RETURN [Amount]", None),
        ("VAR v = NOT return RETURN [Amount]", None),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT RETURN [Nope]", "'RETURN'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT return [Nope]", "'return'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT RETURN[Nope]", "'RETURN'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT return[Nope]", "'return'[Nope]"),
        ("VAR v = NOT Return [Nope] + VAR t = Return RETURN[Amount] RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT Return [Nope] + VAR t = Return RETURN [Amount] RETURN v", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = NOT Return RETURN 1 RETURN [Amount]", None),
        ("VAR a = VAR b = Return RETURN Return [Nope] VAR c = NOT Return RETURN 1", "'Return'[Nope]"),
        ("VAR a = 1 IN NOT VAR b = 1 RETURN NOT Return [Nope]", "'Return'[Nope]"),
        ("VAR v = NOT Return [Nope] + VAR a = 1 + NOT VAR b = 1 RETURN b RETURN v", "'Return'[Nope]"),
        ("VAR v = NOT RETURN[Nope] + VAR a = 1 + NOT VAR b = 1 RETURN b RETURN v", "'RETURN'[Nope]"),
        ("VAR v = NOT return[Nope] + VAR a = 1 + NOT VAR b = 1 RETURN b RETURN v", "'return'[Nope]"),
        ("VAR a = VAR b = 1 RETURN Not RETURN [Amount] + TRUE() AND Not VAR c = 1 RETURN c", None),
        ("VAR a = VAR b = 1 RETURN Not RETURN [Amount] + TRUE() OR Not VAR c = 1 RETURN c", None),
        ("VAR a = VAR b = 1 RETURN Not RETURN [Amount] + NOT Not VAR c = 1 RETURN c", None),
        ("VAR a = VAR b = 1 RETURN Not RETURN [Amount] + Not NOT VAR c = 1 RETURN c", None),
        ("VAR v = NOT RETURN RETURN[Amount]", None),
        ("VAR v = NOT return RETURN[Amount]", None),
        ("VAR a = NOT VAR b = 1 RETURN NOT RETURN[Amount]", None),
        ("VAR b = NOT Return[Nope] = Not RETURN[Amount]", "'Return'[Nope]"),
        ("VAR a = Not VAR b = NOT Return [Amount] RETURN b", "'Return'[Amount]"),
        ("VAR a = VAR b = 1 RETURN 1 + Not RETURN[Nope]", None),
        ("VAR t = Var RETURN [Amount]", None),
        ("VAR t = Var RETURN Return[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = NOT Var RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = TRUE() AND Var RETURN [Amount] RETURN [Amount]", None),
        ("VAR a = NOT VAR b = NOT Var VAR c = 1 RETURN b + c RETURN [Amount]", None),
        ("VAR a = NOT VAR b = 1 RETURN 1 + Not RETURN[Nope]", None),
        ("VAR a = 1 + NOT VAR b = 1 RETURN 1 + Not RETURN[Nope]", None),
        ("VAR v = NOT Return[Nope] + VAR t = 1 RETURN 1 + Not RETURN[Nope]", "'Return'[Nope]"),
        ("VAR a = NOT VAR b = 1 RETURN Not RETURN[Nope]", None),
        ("VAR b = NOT VAR c = Not RETURN[Nope] RETURN[Amount]", None),
        ("VAR t = VAR w = Not Return RETURN Return[Nope]", None),
    ]
    for expression, reference in cases:
        model = tmdl.load_model("", {
            "tables/Sales.tmdl": "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n"
                                 f"\tmeasure M = {expression}\n",
            "tables/Return.tmdl": "table Return\n\tcolumn Other\n\t\tdataType: int64\n",
            "tables/Not.tmdl": "table Not\n\tcolumn Other\n\t\tdataType: int64\n",
            "tables/And.tmdl": "table And\n\tcolumn Other\n\t\tdataType: int64\n",
            "tables/Or.tmdl": "table Or\n\tcolumn Other\n\t\tdataType: int64\n",
            "tables/In.tmdl": "table In\n\tcolumn Other\n\t\tdataType: int64\n",
        })
        hits = [f for f in lint.run(model) if f["code"] == "UNKNOWN_REF"]
        expected = []
        if reference:
            for ref in reference if isinstance(reference, list) else [reference]:
                expected.append({"severity": "warning", "code": "UNKNOWN_REF", "where": "Sales[M]",
                                 "message": f"reference {ref} not found in the model"})
        check(hits == expected, f"unknown reference for {expression}: {hits} (want {expected})")


def _main_scenario() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    benchmark = "--regions-benchmark" in sys.argv
    test_region_index(check, benchmark=benchmark)
    if "--regions-only" in sys.argv or benchmark:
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
    check_lint_work_counts(check)
    check_lint_casing(check)
    check_lint_short_substring(check)
    check_lint_unknown_ref(check)

    def pushed(label):
        res = mirror.push(ws, project)
        errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
        check(res["result"] == "PUSHED" and not errs and not any(f["code"].startswith("TOM_") and f["code"] != "TOM_PASSED" for f in res.get("findings", [])),
              f"push after {label}: {res.get('result')} {errs}")

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzmodel-"); tmp = tmp_obj.name
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    _author_patch = patch.object(validate, "report_author", return_value=[]); _author_patch.start(); _ACTIVE_PATCHES.append(_author_patch)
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

    def stored_body(node):
        # T46-2: exact stored expression body from the parsed expr region.
        doc = model().docs[node.file]
        region = node.expr
        if region is None:
            regions = doc.regions_for(node)
            region = regions[0] if regions else None
        if region is None:
            return None
        text = doc.text[region.start:region.end]
        return "\n".join(line.lstrip("\t").rstrip() for line in text.splitlines()).strip()

    def stored_signature(node):
        doc = model().docs[node.file]
        end = node.expr.start if node.expr is not None else node.block_end
        return " ".join(doc.text[node.block_start:end].split())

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
    check(model().tables["Customer"].hierarchies.get("Geo") ==
          {"Segment": "Segment", "Order": "SortOrder", "Customer": "Name"},
          "relevel level-to-column binding")
    refused(md.hierarchy_add, ws, project, "Customer", "Geo", ["Segment"], code="NAME_TAKEN")
    refused(md.hierarchy_add, ws, project, "Customer", "Bad", ["Segment", "Segment"], code="BAD_REQUEST")
    refused(md.hierarchy_add, ws, project, "Customer", "Bad", ["Nope"], code="NOT_FOUND")
    pushed("hierarchies")
    refused(md.hierarchy_remove, ws, project, "Date", "Calendar", code="IN_USE")
    r = md.hierarchy_remove(ws, project, "Customer", "Geo")
    check("Geo" not in model().tables["Customer"].hierarchies, f"remove: {r}")

    # PKG-T2-36 A-modeling-5: surviving levels retain their original metadata.
    import re

    initial_columns = ["Segment", "Name"]
    initial_names = ["Segment", "Customer"]
    order_columns = ["Segment", "SortOrder"]
    order_names = ["Segment", "Order"]
    md.hierarchy_add(ws, project, "Customer", "Geo", initial_columns, names=initial_names)

    def cust_text():
        t = model().tables["Customer"]
        path = os.path.join(mdef, *t.file.split("/"))
        text, bom = common.read_text(path)
        return path, text, bom

    def write_cust(text):
        path, _, bom = cust_text()
        common.write_text(path, text, bom)

    def geo_levels():
        hierarchy = next(n for n in model().tables["Customer"].node.children
                         if n.kind == "hierarchy" and n.name == "Geo")
        return [level for level in hierarchy.children if level.kind == "level"]

    def level_prop(name, prop):
        return next((level.props.get(prop) for level in geo_levels() if level.name == name), None)

    def verify(case, cond, msg):
        check(cond, f"A-modeling-5 ({case}) {msg}")

    def replace_cust(case, old, new):
        before = cust_text()[1]
        after = before.replace(old, new, 1)
        verify(case, after != before, f"fixture replacement matched {old!r}")
        write_cust(after)

    def edit_levels(case, columns, names):
        try:
            return md.hierarchy_levels(ws, project, "Customer", "Geo", columns, names=names)
        except PbzError as exc:
            verify(case, False, f"unexpected {exc.code}: {exc.detail}")
            return {}

    def has_line(line):
        return line in cust_text()[1].splitlines()

    _, clean_geo, _ = cust_text()
    eol = "\r\n" if "\r\n" in clean_geo else "\n"
    segment = "\t\tlevel Segment"
    customer = "\t\tlevel Customer"
    order = "\t\tlevel Order"
    region = "\t\tlevel Region"
    hierarchy = "\thierarchy Geo"
    partition = "\tpartition Customer"
    segment_column = "\t\t\tcolumn: Segment"
    description = "\t\t/// Segment desc"
    folder = "\t\t\tdisplayFolder: Keep"
    comment = "\t\t\t// inner comment"
    annotation = '\t\t\tannotation PBZKeep = "yes"'
    cust_folder = "\t\t\tdisplayFolder: CustKeep"
    tag_prefix = "\t\t\tlineageTag:"
    tag_pattern = tag_prefix + r" [0-9a-f-]{36}"

    def level_lines(declaration):
        text = cust_text()[1]
        _, found, tail = text.partition(declaration + eol)
        if not found:
            return []
        body = re.split(r"\r?\n\t\tlevel |\r?\n(?:\r?\n)*\tpartition ", tail, maxsplit=1)[0]
        return [declaration, *body.splitlines()]

    replace_cust("a", segment + eol, eol.join([description, segment, folder, comment, ""]))
    segment_fixture = cust_text()[1]
    segment_tag = level_prop("Segment", "lineageTag")
    result = edit_levels("a", initial_columns, initial_names)
    verify("a", has_line(description), "Segment description survives verbatim")
    verify("a", has_line(folder), "Segment displayFolder survives verbatim")
    verify("a", has_line(comment), "Segment internal comment survives verbatim")
    verify("a", bool(segment_tag) and level_prop("Segment", "lineageTag") == segment_tag,
           "Segment lineageTag is unchanged")
    verify("a", result.get("kept_identity") == 2, "both levels keep identity")

    write_cust(segment_fixture)
    replace_cust("b", segment_column + eol, eol.join([segment_column, annotation, ""]))
    annotated_fixture = cust_text()[1]
    edit_levels("b", ["SortOrder", "Name"], initial_names)
    after = cust_text()[1]
    verify("b", after == annotated_fixture.replace(segment_column, "\t\t\tcolumn: SortOrder", 1),
           "rebinding changes only the Segment column line")
    verify("b", has_line(annotation), "Segment annotation survives rebinding verbatim")
    verify("b", has_line(folder), "Segment displayFolder survives rebinding verbatim")
    verify("b", level_prop("Segment", "column") == "SortOrder", "Segment binds to SortOrder")
    before_prefix, before_hierarchy, _ = annotated_fixture.partition(hierarchy)
    after_prefix, after_hierarchy, _ = after.partition(hierarchy)
    _, before_partition, before_suffix = annotated_fixture.partition(partition)
    _, after_partition, after_suffix = after.partition(partition)
    verify("b", before_hierarchy and after_hierarchy and before_prefix == after_prefix,
           "text before Geo is unchanged")
    verify("b", before_partition and after_partition and before_suffix == after_suffix,
           "text from the Customer partition onward is unchanged")

    write_cust(annotated_fixture)
    replace_cust("c", segment_column + eol, "")
    edit_levels("c", initial_columns, initial_names)
    verify("c", level_prop("Segment", "column") == "Segment", "missing Segment column is inserted")
    verify("c", has_line(folder), "Segment displayFolder survives column insertion")
    verify("c", has_line(annotation), "Segment annotation survives column insertion")

    write_cust(annotated_fixture)
    replace_cust("d", customer + eol, eol.join([customer, cust_folder, ""]))
    reorder_fixture = cust_text()[1]
    reorder_tags = {level.name: level.props.get("lineageTag") for level in geo_levels()}
    edit_levels("d", ["Name", "Segment"], ["Customer", "Segment"])
    verify("d", [level.name for level in geo_levels()] == ["Customer", "Segment"], "level order is updated")
    for name, declaration, metadata in [("Customer", customer, cust_folder), ("Segment", segment, folder)]:
        verify("d", metadata in level_lines(declaration), f"{name} keeps its own displayFolder")
        verify("d", bool(reorder_tags.get(name)) and level_prop(name, "lineageTag") == reorder_tags[name],
               f"{name} keeps its own lineageTag")

    write_cust(reorder_fixture)
    pre_edit_tags = set(reorder_tags.values())
    edit_levels("e", order_columns, order_names)
    after = cust_text()[1]
    verify("e", "CustKeep" not in after, "removed Customer displayFolder is absent")
    customer_tag = reorder_tags.get("Customer")
    verify("e", bool(customer_tag) and customer_tag not in after, "removed Customer lineageTag is absent")
    verify("e", bool(level_prop("Order", "lineageTag")), "new Order level has a lineageTag")
    verify("e", level_prop("Order", "column") == "SortOrder", "new Order level binds to SortOrder")
    order_tag = level_prop("Order", "lineageTag")
    verify("e", bool(order_tag) and order_tag not in pre_edit_tags, "new Order lineageTag is fresh")
    order_tag_line = f"{tag_prefix} {order_tag}"
    verify("e", re.fullmatch(tag_pattern, order_tag_line)
           and [line for line in level_lines(order) if line.strip()]
           == [order, order_tag_line, "\t\t\tcolumn: SortOrder"],
           "new Order block contains only its declaration, lineageTag and column")

    write_cust(clean_geo)
    edit_levels("f", order_columns, order_names)
    replace_cust("f", segment + eol, eol.join([segment, folder, ""]))
    order_fixture = cust_text()[1]
    original_tag_line = f"{tag_prefix} {level_prop('Segment', 'lineageTag')}"
    for tag_state, replacement in [("missing", ""), ("empty", tag_prefix + eol)]:
        write_cust(order_fixture)
        replace_cust("f", original_tag_line + eol, replacement)
        edit_levels("f", order_columns, order_names)
        lines = level_lines(segment)
        tag_lines = [line for line in lines if line.startswith(tag_prefix)]
        verify("f", len(tag_lines) == 1 and re.fullmatch(tag_pattern, tag_lines[0])
               and tag_lines[0] != original_tag_line,
               f"Segment lineageTag ({tag_state}) is replaced by a fresh UUID")
        verify("f", folder in lines, f"Segment displayFolder survives lineageTag repair ({tag_state})")

    write_cust(order_fixture)
    replace_cust("g", original_tag_line + eol, "")
    replace_cust("g", segment_column + eol, "")
    edit_levels("g", order_columns, order_names)
    lines = level_lines(segment)
    verify("g", len(lines) >= 3 and lines[0] == segment and re.fullmatch(tag_pattern, lines[1])
           and lines[2] == segment_column, "Segment declaration, new lineageTag and column are consecutive")
    verify("g", folder in lines, "Segment displayFolder survives insertion of both properties")

    write_cust(order_fixture)
    edit_levels("h", order_columns, ["Region", "Order"])
    region_folder = "\t\t\tdisplayFolder: KeepRegion"
    replace_cust("h", region + eol, eol.join([region, region_folder, ""]))
    region_tag = level_prop("Region", "lineageTag")
    result = edit_levels("h", order_columns, ["REGION", "Order"])
    verify("h", has_line("\t\tlevel REGION") and not has_line(region), "level declaration uses REGION")
    verify("h", region_folder in level_lines("\t\tlevel REGION"), "REGION keeps its displayFolder")
    verify("h", bool(region_tag) and level_prop("REGION", "lineageTag") == region_tag,
           "REGION keeps its lineageTag")
    verify("h", result.get("levels") == ["REGION (Segment)", "Order (SortOrder)"], "returned levels use REGION")

    before_tail = cust_text()[1]
    prefix, hierarchy_marker, tail = before_tail.partition(hierarchy)
    geo_body, partition_marker, suffix = tail.partition(partition)
    through_order, order_marker, _ = geo_body.partition(order + eol)
    verify("i", hierarchy_marker and partition_marker and order_marker
           and [level.name for level in geo_levels()] == ["REGION", "Order"],
           "fixture has Geo before the Customer partition with Order last")
    if hierarchy_marker and partition_marker and order_marker:
        remainder = prefix + partition_marker + suffix
        if not remainder.endswith(eol):
            remainder += eol
        unterminated = remainder + hierarchy_marker + through_order + order
        verify("i", unterminated != before_tail and unterminated.endswith(order), "fixture ends at Order declaration")
        write_cust(unterminated)
        try:
            edit_levels("i", order_columns, ["REGION", "Order"])
            expected_tail = eol.join([re.escape(order), tag_pattern, "\t\t\tcolumn: SortOrder"])
            verify("i", re.search(r"(?m)^" + expected_tail + f"(?:{eol})?" + r"\Z", cust_text()[1]),
                   "final Order declaration, new lineageTag and column are consecutive")
        finally:
            write_cust(before_tail)

    def refuse_level_edit(case):
        _, before, before_bom = cust_text()
        first_failure = len(fails)
        refused(md.hierarchy_levels, ws, project, "Customer", "Geo", initial_columns,
                names=initial_names, code="UNSUPPORTED")
        fails[first_failure:] = [f"A-modeling-5 ({case}) {failure}" for failure in fails[first_failure:]]
        _, after, after_bom = cust_text()
        verify(case, (after, after_bom) == (before, before_bom), "refused edit leaves Customer.tmdl byte-identical")

    write_cust(clean_geo)
    replace_cust("j", customer + eol, eol.join(["\t\t\t/// deep desc", customer, ""]))
    refuse_level_edit("j")

    write_cust(clean_geo)
    replace_cust("k", customer + eol, eol.join(['\t\tannotation HierKeep = "x"', "", customer, ""]))
    refuse_level_edit("k")

    write_cust(clean_geo)
    if "Geo" in model().tables["Customer"].hierarchies:
        md.hierarchy_remove(ws, project, "Customer", "Geo", force=True)

    # ---------------------------------------------------------------- dynamic format strings
    refused(md.format_expression, ws, project, "[Total Sales]", '"#,0"', code="COMPAT_LEVEL")
    measure_expr_before = model().measure("Total Sales").expression
    neighbor_exprs_before = {name: meas.expression for name, meas in
                             model().tables["Sales"].measures.items()}
    r = md.format_expression(ws, project, "[Total Sales]", 'IF([Total Sales] >= 1000, "#,0,K", "#,0")', upgrade=True)
    check("1601" in r.get("note", ""), f"compat upgrade note: {r}")
    m = model().measure("Total Sales")
    check(any(c.kind == "formatStringDefinition" for c in m.node.children), f"format expr: {r}")
    format_child = next(c for c in m.node.children if c.kind == "formatStringDefinition")
    check(stored_body(format_child) == 'IF([Total Sales] >= 1000, "#,0,K", "#,0")',
          f"stored format body: {stored_body(format_child)!r}")
    check(model().measure("Total Sales").expression == measure_expr_before,
          "measure expression changed by format write")
    r = md.format_expression(ws, project, "[Total Sales]", 'SWITCH(TRUE(),\n[Total Sales] >= 1000000, "#,0,,M",\n"#,0")')
    format_child = next(c for c in model().measure("Total Sales").node.children
                        if c.kind == "formatStringDefinition")
    check(stored_body(format_child) ==
          'SWITCH(TRUE(),\n[Total Sales] >= 1000000, "#,0,,M",\n"#,0")',
          f"stored replaced format body: {stored_body(format_child)!r}")
    check("IF([Total Sales] >= 1000" not in (stored_body(format_child) or ""),
          "old format body still stored")
    check(model().measure("Total Sales").expression == measure_expr_before,
          "measure expression changed by format replacement")
    check({name: meas.expression for name, meas in
           model().tables["Sales"].measures.items()} == neighbor_exprs_before,
          "neighboring measure expressions changed")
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
    check(stored_body(model().functions["AddTax"]) == "(amount : NUMERIC) => amount * 1.1",
          f"stored AddTax body: {stored_body(model().functions['AddTax'])!r}")
    check(stored_signature(model().functions["AddTax"]) == "function AddTax =",
          f"stored AddTax signature: {stored_signature(model().functions['AddTax'])!r}")
    r = md.function_add(ws, project, "SafeRatio", "(numerator : NUMERIC, denominator : NUMERIC)",
                        "IF(denominator = 0,\nBLANK(),\nnumerator / denominator)")
    check("SafeRatio" in model().functions, f"multi-line function: {r}")
    check(stored_body(model().functions["SafeRatio"]) ==
          "(numerator : NUMERIC, denominator : NUMERIC) =>\nIF(denominator = 0,\nBLANK(),\nnumerator / denominator)",
          f"stored SafeRatio body: {stored_body(model().functions['SafeRatio'])!r}")
    check(stored_signature(model().functions["SafeRatio"]) == "function SafeRatio =",
          f"stored SafeRatio signature: {stored_signature(model().functions['SafeRatio'])!r}")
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
    check(stored_signature(model().functions["AddTax"]) == "function AddTax =",
          f"stored updated AddTax signature: {stored_signature(model().functions['AddTax'])!r}")
    check(stored_body(model().functions["AddTax"]) == "(amount : NUMERIC) => amount * 1.2",
          f"stored updated AddTax body: {stored_body(model().functions['AddTax'])!r} update: {r}")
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

    _author_patch.stop()
    tmp_obj.cleanup()
    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0




_ACTIVE_PATCHES = []


def main() -> int:
    try:
        return _main_scenario()
    finally:
        while _ACTIVE_PATCHES:
            _ACTIVE_PATCHES.pop().stop()



class RegionBenchmarkProbeTests(__import__("unittest").TestCase):
    """T46-9 probe: ordinary paths run zero large loads; benchmark stays wired."""

    def _count_large(self, invoke):
        original = tmdl.load_model
        counts = {"large": 0, "sizes": []}

        def counting(path, texts=None, **kw):
            if texts:
                measures = sum(text.count("\tmeasure ") for text in texts.values())
                if measures >= 4000:
                    counts["large"] += 1
                    counts["sizes"].append(measures)
            return original(path, texts, **kw) if texts is not None else original(path, **kw)

        with patch.object(tmdl, "load_model", counting):
            invoke()
        return counts

    def test_default_region_index_has_no_large_loads(self):
        fails = []
        counts = self._count_large(lambda: test_region_index(
            lambda cond, msg: fails.append(msg) if not cond else None))
        self.assertEqual(fails, [])
        self.assertEqual(counts["large"], 0, counts)

    def test_regions_only_dispatch_has_no_large_loads(self):
        argv = sys.argv
        sys.argv = [argv[0], "--regions-only"]
        try:
            counts = self._count_large(lambda: self.assertEqual(_main_scenario(), 0))
        finally:
            sys.argv = argv
        self.assertEqual(counts["large"], 0, counts)

    def test_benchmark_mode_wiring(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        # Exclude this probe class (by AST node span) so its own literals
        # cannot satisfy the checks.
        import ast
        lines = src.splitlines(keepends=True)
        for node in ast.parse(src).body:
            if isinstance(node, ast.ClassDef) and node.name == "RegionBenchmarkProbeTests":
                del lines[node.lineno - 1:node.end_lineno]
                break
        src = "".join(lines)
        self.assertIn("--regions-benchmark", src)
        self.assertIn("ratio < 2.5", src)
        self.assertIn("benchmark=benchmark", src)
        workflow = os.path.join(os.path.dirname(os.path.dirname(SKILL)),
                                ".github", "workflows", "tests.yml")
        with open(workflow, encoding="utf-8") as handle:
            self.assertIn("--regions-benchmark", handle.read())


class MonolithHygieneProbeTests(__import__("unittest").TestCase):
    """T46-1 red probe: managed workspace, scoped validator, TestCase entry."""

    _harness_probe = True

    def test_monolith_hygiene(self):
        with open(__import__("os").path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src.split("class MonolithHygieneProbeTests")[0]
        self.assertFalse("mkd" + "temp(prefix=" in body, "unmanaged mkdtemp workspace")
        self.assertFalse("validate.report_author" + " = lambda" in body,
                         "validator assigned directly")
        self.assertTrue("TemporaryDirectory" in body, "workspace unmanaged")


class ModelingContentProbeTests(__import__("unittest").TestCase):
    """T46-2 probe: modeling edits assert stored content, not presence."""

    def test_content_assertions_present(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src.split("class ModelingContentProbeTests")[0]
        self.assertIn("def stored_body", body)
        self.assertIn('{"Segment": "Segment", "Order": "SortOrder", "Customer": "Name"}', body)
        self.assertIn("amount * 1.2", body.split("stored_body", 1)[1])
        self.assertEqual(body.count("check(stored_body(format_child) =="), 2,
                         "format stored-body comparisons")
        for exact, count in (
                ('check(stored_body(model().functions["AddTax"]) == "(amount : NUMERIC) => amount * 1.1"', 1),
                ('check(stored_body(model().functions["SafeRatio"]) ==', 1),
                ('check(stored_body(model().functions["AddTax"]) == "(amount : NUMERIC) => amount * 1.2"', 1),
                ('check(stored_signature(model().functions["AddTax"]) == "function AddTax ="', 2),
                ('check(stored_signature(model().functions["SafeRatio"]) == "function SafeRatio ="', 1)):
            self.assertEqual(body.count(exact), count, exact)
        for expected in ('"(amount : NUMERIC) => amount * 1.1"',
                         '"(amount : NUMERIC) => amount * 1.2"',
                         '"function AddTax ="', '"function SafeRatio ="'):
            self.assertIn(expected, body)


if __name__ == "__main__":
    import unittest

    probes = unittest.TestSuite()
    for probe_case in (MonolithHygieneProbeTests, ModelingContentProbeTests, RegionBenchmarkProbeTests):
        probes.addTests(unittest.TestLoader().loadTestsFromTestCase(probe_case))
    probe_result = unittest.TextTestRunner(verbosity=1).run(probes)
    raise SystemExit(main() if probe_result.wasSuccessful() else 1)
