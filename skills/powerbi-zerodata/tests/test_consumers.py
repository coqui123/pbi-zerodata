"""External consumers on the synthetic parity project: every consumer kind keeps the objects it uses
(used_external, never removable), opaque or missing coverage blocks removal (unknown), and planted
canaries (cached pivot items, cell values, member keys, query literals, parameter defaults, scanner
users and connection secrets) never reach any output, the registry or the private cache.

Run: python tests/test_consumers.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, consumers, guard, mirror, rename, unused, usage  # noqa: E402
from pbz.common import PbzError  # noqa: E402

CANARIES = ["Zorblax Industries", "ZorblaxRegion", "987654.321", "zara.secret@example.com", "QuietPassword9",
            "Glimmerfen", "Vantablack Ledger"]
Q = "EVAL" + "UATE"  # keep the query keyword out of this file's text
MAIN = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
X14 = 'xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main"'
REL = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'


def make_xlsx(path: str) -> None:
    ext = "Provider=MSOLAP.8;Data Source=powerbi://example/myorg/ws;Initial Catalog=Parity;Password=QuietPassword9"
    dax = f"{Q} ROW(&quot;x&quot;, CALCULATE(COUNTROWS('Param'), 'Param'[Param Fields] = &quot;Zorblax Industries&quot;))"
    files = {
        "[Content_Types].xml": "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'/>",
        "xl/workbook.xml": f"<workbook {MAIN}><definedNames><definedName name='S'>"
                           "CUBESET(\"Parity Model\",\"[Sales].[Region].&amp;[ZorblaxRegion]\")</definedName></definedNames></workbook>",
        "xl/connections.xml": f"<connections {MAIN}>"
                              f"<connection id='1' name='Parity Model' type='5'><dbPr connection='{ext}' command='Model' commandType='1'/>"
                              "<olapPr sendLocale='1'/></connection>"
                              "<connection id='2' name='ThisWorkbookDataModel' type='5'>"
                              "<dbPr connection='Data Source=$Embedded$;Provider=MSOLAP' command='Model' commandType='1'/></connection>"
                              f"<connection id='3' name='Query Table' type='5'><dbPr connection='{ext}' command=\"{dax}\" commandType='4'/></connection>"
                              "</connections>",
        "xl/pivotCache/pivotCacheDefinition1.xml": (
            f"<pivotCacheDefinition {MAIN}><cacheSource type='external' connectionId='1'/>"
            "<cacheFields count='2'>"
            "<cacheField name='[Customer].[Segment].[Segment]' hierarchy='1' level='1'><sharedItems>"
            "<s v='Zorblax Industries'/><s v='Glimmerfen'/></sharedItems></cacheField>"
            "<cacheField name='[Measures].[Top Unused]' hierarchy='3'/></cacheFields>"
            "<cacheHierarchies count='4'>"
            "<cacheHierarchy uniqueName='[Customer].[Unused Col]' caption='Unused Col' attribute='1' "
            "defaultMemberUniqueName='[Customer].[Unused Col].&amp;[Zorblax Industries]' count='0'/>"
            "<cacheHierarchy uniqueName='[Customer].[Segment]' caption='Segment' count='2'><fieldsUsage count='1'>"
            "<fieldUsage x='0'/></fieldsUsage></cacheHierarchy>"
            "<cacheHierarchy uniqueName='[Sales].[Ghost]' caption='Ghost' attribute='1' count='0'/>"
            "<cacheHierarchy uniqueName='[Measures].[Top Unused]' measure='1' count='0'><fieldsUsage count='1'>"
            "<fieldUsage x='1'/></fieldsUsage></cacheHierarchy></cacheHierarchies>"
            "<calculatedMembers><calculatedMember name='[Measures].[Odd]' mdx='[Measures].[Zorblax Industries] * 2'/>"
            "</calculatedMembers></pivotCacheDefinition>"),
        "xl/pivotCache/pivotCacheRecords1.xml": f"<pivotCacheRecords {MAIN}><r><s v='Zorblax Industries'/><n v='987654.321'/></r></pivotCacheRecords>",
        "xl/pivotCache/pivotCacheDefinition2.xml": (
            f"<pivotCacheDefinition {MAIN}><cacheSource type='external' connectionId='2'/><cacheFields count='1'>"
            "<cacheField name='[Measures].[Named Sales]'/></cacheFields><cacheHierarchies count='1'>"
            "<cacheHierarchy uniqueName='[Measures].[Named Sales]' measure='1'><fieldsUsage count='1'><fieldUsage x='0'/>"
            "</fieldsUsage></cacheHierarchy></cacheHierarchies></pivotCacheDefinition>"),
        "xl/pivotTables/pivotTable1.xml": f"<pivotTableDefinition {MAIN} name='P1' cacheId='1'><pageFields count='1'>"
                                          "<pageField fld='0' hier='2' name='[Sales].[Ghost].&amp;[Vantablack Ledger]'/></pageFields>"
                                          "</pivotTableDefinition>",
        "xl/pivotTables/_rels/pivotTable1.xml.rels": f"<Relationships {REL}><Relationship Id='rId1' "
                                                     "Type='x/pivotCacheDefinition' Target='../pivotCache/pivotCacheDefinition1.xml'/></Relationships>",
        "xl/slicerCaches/slicerCache1.xml": (
            f"<slicerCacheDefinition {X14} name='Slicer_Comment' sourceName='[Sales].[Comment]'><data><olap pivotCacheId='1'>"
            "<levels count='1'><level uniqueName='[Sales].[Comment].[Comment]' sourceCaption='Comment' count='0'/></levels>"
            "<selections count='1'><selection n='[Sales].[Comment].&amp;[Glimmerfen]'/></selections></olap></data>"
            "</slicerCacheDefinition>"),
        "xl/sharedStrings.xml": f"<sst {MAIN}><si><t>Zorblax Industries</t></si></sst>",
        "xl/worksheets/sheet1.xml": (
            f"<worksheet {MAIN}><sheetData><row r='1'>"
            "<c r='A1'><f>CUBEVALUE(\"Parity Model\",\"[Measures].[Sales Copy]\",\"[Sales].[Region].&amp;[ZorblaxRegion]\")</f>"
            "<v>987654.321</v></c>"
            "<c r='B1'><f>CUBEVALUE(\"ThisWorkbookDataModel\",\"[Measures].[Named Sales]\")</f><v>1</v></c>"
            "<c r='C1' t='s'><v>0</v></c></row></sheetData></worksheet>"),
        "xl/model/item.data": "Zorblax Industries 987654.321",
    }
    with zipfile.ZipFile(path, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)


def make_pbix(path: str) -> None:
    config = {"name": "v1", "singleVisual": {"visualType": "tableEx", "prototypeQuery": {
        "Version": 2, "From": [{"Name": "c", "Entity": "Customer", "Type": 0}],
        "Select": [{"Column": {"Expression": {"SourceRef": {"Source": "c"}}, "Property": "Unused Col"},
                    "Name": "Customer.Unused Col"}]}}}
    filters = [{"name": "f1", "expression": {"Column": {"Expression": {"SourceRef": {"Entity": "Customer"}}, "Property": "Name"}},
                "filter": {"Version": 2, "From": [{"Name": "c", "Entity": "Customer", "Type": 0}],
                           "Where": [{"Condition": {"In": {"Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "c"}},
                                                                                       "Property": "Name"}}],
                                                           "Values": [[{"Literal": {"Value": "'Zorblax Industries'"}}]]}}}]}}]
    layout = {"id": 0, "sections": [{"name": "s1", "displayName": "Page 1",
                                     "visualContainers": [{"x": 0, "y": 0, "config": json.dumps(config),
                                                           "filters": json.dumps(filters)}]}]}
    conn = {"Version": 3, "Connections": [{"Name": "EntityDataSource", "ConnectionType": "pbiServiceLive",
                                           "ConnectionString": "Data Source=pbiazure://example;Initial Catalog=Parity;Password=QuietPassword9"}],
            "RemoteArtifacts": [{"DatasetId": "d1", "ReportId": "R-1"}]}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Report/Layout", json.dumps(layout).encode("utf-16-le"))
        z.writestr("Connections", json.dumps(conn))
        z.writestr("DataModel", b"Zorblax Industries 987654.321")


def make_thin_pbir(root: str) -> str:
    rdir = os.path.join(root, "Thin.Report")
    vdir = os.path.join(rdir, "definition", "pages", "p1", "visuals", "v1")
    os.makedirs(vdir)
    with open(os.path.join(rdir, "definition.pbir"), "w", encoding="utf-8") as f:
        json.dump({"version": "4.0", "datasetReference": {"byConnection": {
            "connectionString": "Data Source=powerbi://example/myorg/ws;Initial Catalog=Parity"}}}, f)
    visual = {"name": "v1", "position": {"x": 0, "y": 0, "width": 100, "height": 100}, "visual": {
        "visualType": "tableEx", "query": {"queryState": {"Values": {"projections": [
            {"field": {"Column": {"Expression": {"SourceRef": {"Entity": "Orphan"}}, "Property": "Code"}},
             "queryRef": "Orphan.Code"}]}}},
        "objects": {"general": [{"properties": {"x": {"expr": {"Literal": {"Value": "'Glimmerfen'"}}}}}]}}}
    with open(os.path.join(vdir, "visual.json"), "w", encoding="utf-8") as f:
        json.dump(visual, f)
    return root


def make_composite(root: str) -> str:
    mdir = os.path.join(root, "Downstream.SemanticModel")
    tdir = os.path.join(mdir, "definition", "tables")
    os.makedirs(tdir)
    with open(os.path.join(mdir, "definition", "model.tmdl"), "w", encoding="utf-8") as f:
        f.write("model Model\n\tculture: en-US\n")
    with open(os.path.join(mdir, "definition", "expressions.tmdl"), "w", encoding="utf-8") as f:
        f.write("expression 'DirectQuery to AS - Parity' = AnalysisServices.Database(\"powerbi://example\", \"Parity\")\n"
                "\tlineageTag: 22222222-2222-2222-2222-222222222222\n")
    with open(os.path.join(tdir, "Sales.tmdl"), "w", encoding="utf-8") as f:
        f.write("table Sales\n\tlineageTag: 33333333-3333-3333-3333-333333333333\n\n"
                "\tcolumn DueDateKey\n\t\tdataType: int64\n\t\tsourceColumn: DueDateKey\n\n"
                "\tpartition Sales = entity\n\t\tmode: directQuery\n\t\tsource\n\t\t\tentityName: Sales\n"
                "\t\t\texpressionSource: 'DirectQuery to AS - Parity'\n")
    return mdir


def shown(obj) -> str:
    """Render captured output for an assertion message only after canary-checking it."""
    text = json.dumps(obj, ensure_ascii=False, default=str)
    return "<withheld: a canary is present>" if any(c in text for c in CANARIES) else text


def canary_trees(ws) -> tuple[str, str, str]:
    """The three on-disk trees a consumer operation may write: private cache, .pbz, mirror."""
    return (os.path.join(ws.private, consumers.CACHE), os.path.join(ws.root, ".pbz"), ws.mirror)


def legacy_canary_leaks(outputs, ws) -> list[str]:
    """The pre-T40-5 aggregate scan: kept outputs plus the three trees, once, at the end."""
    blobs = [json.dumps(outputs, ensure_ascii=False)]
    for base in canary_trees(ws):
        for cur, _d, fs in os.walk(base):
            for fn in fs:
                with open(os.path.join(cur, fn), encoding="utf-8", errors="replace") as h:
                    blobs.append(h.read())
    text = "\n".join(blobs)
    return [c for c in CANARIES if c in text]


class CanaryAudit:
    """T40-5: every channel a consumer operation can reach, scanned at each audit point.

    Channels: kept outputs, captured stdout/stderr, recorded exception text and details,
    usage graphs, and the three on-disk trees of the audited workspace. Findings name the
    canary index and the channel or file, never the captured text.
    """

    def __init__(self, check, ws=None):
        self.check, self.ws = check, ws
        self.outputs: list = []
        self.errors: list[dict] = []
        self.graphs: list[str] = []
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        self.reported: set = set()

    def keep(self, res):
        self.outputs.append(res)
        return res

    def graph(self, g):
        self.graphs.append(repr(vars(g)))
        return g

    def refused(self, fn, *args, **kw):
        """Run an expected refusal; record the exception text and detail; None if it was accepted."""
        try:
            self.keep(fn(*args, **kw))
        except PbzError as e:
            self.errors.append({"code": e.code, "text": str(e), "detail": e.detail})
            return e
        return None

    @contextlib.contextmanager
    def capture(self):
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr):
            yield

    def channels(self, ws):
        yield "outputs", json.dumps(self.outputs, ensure_ascii=False, default=str)
        yield "stdout", self.stdout.getvalue()
        yield "stderr", self.stderr.getvalue()
        yield "exceptions", json.dumps(self.errors, ensure_ascii=False, default=str)
        yield "usage graphs", "\n".join(self.graphs)
        for base in canary_trees(ws):
            for cur, _d, fs in os.walk(base):
                for fn in fs:
                    path = os.path.join(cur, fn)
                    with open(path, encoding="utf-8", errors="replace") as h:
                        yield os.path.relpath(path, ws.root), h.read()

    def assert_no_canaries(self, label, ws=None):
        for where, text in self.channels(ws or self.ws):
            for i, canary in enumerate(CANARIES):
                if canary in text and (i, where) not in self.reported:
                    self.reported.add((i, where))
                    safe_where = "<withheld path>" if any(c in where for c in CANARIES) else where
                    self.check(False, f"canary #{i} leaked into {safe_where} (audit point: {label})")


def audit_witness_findings() -> tuple[list[str], list[str]]:
    """One sensitive registration, a usage graph and the removal on an isolated workspace.

    Returns (CanaryAudit findings, legacy aggregate scan leaks). Clean code gives two empty
    lists; each T40-5 witness double must show up in the first and stay out of the second.
    """
    found: list[str] = []

    def collect(cond, msg):
        if not cond:
            found.append(msg)

    with tempfile.TemporaryDirectory(prefix="pbzcons-audit-") as tmp:
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws2 = common.Workspace(root)
        ws2.private = os.path.join(tmp, "private")
        project2 = ws2.project()
        mirror.pull(ws2, project2)
        audit = CanaryAudit(collect, ws2)
        xl = os.path.join(tmp, "Audit pack.xlsx")
        make_xlsx(xl)
        with audit.capture():
            r = audit.keep(consumers.add(ws2, project2, xl))
            audit.assert_no_canaries("witness add")
            audit.graph(usage.build(ws2, project2))
            audit.assert_no_canaries("witness registration")
            audit.keep(consumers.remove(ws2, r["id"]))
        legacy = legacy_canary_leaks(audit.outputs, ws2)
        audit.assert_no_canaries("witness after removal")
    return found, legacy


def removal_safety_problems(ws, project, rdl, audit) -> list[str]:
    keep = audit.keep
    problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pbzcons-removal-") as tmp:
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws2 = common.Workspace(root)
        ws2.private = os.path.join(tmp, "private")
        project2 = ws2.project()
        keep(mirror.pull(ws2, project2))
        audit.assert_no_canaries("isolated initial pull", ws2)

        rep = keep(unused.report(ws2, project2))
        if not any(o["state"] == "unused" for o in rep["objects"]):
            problems.append("isolated removal fixture has no unused objects")

        xl = os.path.join(tmp, "Finance pack.xlsx")
        make_xlsx(xl)
        keep(consumers.add(ws2, project2, xl))
        audit.assert_no_canaries("isolated workbook add", ws2)
        audit.graph(usage.build(ws2, project2))
        audit.assert_no_canaries("isolated workbook registration", ws2)
        rep = keep(unused.report(ws2, project2))
        audit.assert_no_canaries("isolated workbook refresh", ws2)
        control = next((o for o in rep["objects"]
                        if o["state"] == "unused" and o["kind"] in ("column", "measure", "table")), None)
        plan = keep(unused.remove(ws2, project2, dry_run=True))
        removed = plan["removed"]
        if not removed:
            problems.append("isolated removal plan is empty")
        if control is None:
            problems.append("isolated removal fixture has no unused control after workbook registration")
        else:
            obj = usage.Obj(control["kind"], control["table"], control["name"])
            if f"{obj.kind} {obj.label()}" not in removed:
                problems.append(f"isolated removal plan omits unused control: {shown(obj.label())}")
        if {"measure [Top Unused]", "measure [Base Unused]"}.intersection(removed):
            problems.append("isolated removal plan includes an externally kept measure")

        rdl2 = shutil.copyfile(rdl, os.path.join(tmp, os.path.basename(rdl)))
        keep(consumers.add(ws2, project2, rdl2))
        audit.assert_no_canaries("isolated paged report add", ws2)
        rep = keep(unused.report(ws2, project2))
        audit.assert_no_canaries("isolated paged report refresh", ws2)
        if not (rep["analysis"] == "incomplete" and rep["scope"]["external_coverage"] == "incomplete"):
            problems.append(f"isolated rdl gap: {shown(rep['scope'])}")
        e = audit.refused(unused.remove, ws2, project2, dry_run=True)
        if e is None:
            problems.append("isolated removal allowed with an opaque consumer")
        elif e.code != "INCOMPLETE":
            problems.append(f"isolated removal with gap: {shown(e.code)}")
        audit.assert_no_canaries("isolated paged report registration", ws2)

    r = keep(consumers.add(ws, project, rdl))
    audit.assert_no_canaries("paged report add", ws)
    if not (r["kind"] == "rdl" and r.get("gaps") == {"expression_query": 1}):
        problems.append(f"rdl add: {shown(r)}")
    rep = keep(unused.report(ws, project))
    audit.assert_no_canaries("paged report refresh", ws)
    if not (rep["analysis"] == "incomplete" and rep["scope"]["external_coverage"] == "incomplete"):
        problems.append(f"rdl gap: {shown(rep['scope'])}")
    e = audit.refused(unused.remove, ws, project, dry_run=True)
    if e is None:
        problems.append("removal allowed with an opaque consumer")
    elif e.code != "INCOMPLETE":
        problems.append(f"removal with gap: {shown(e.code)}")
    audit.assert_no_canaries("paged report registration", ws)
    keep(consumers.remove(ws, r["id"]))
    return problems


def audit_witness_problems() -> list[str]:
    """T40-5 witnesses: three leak doubles modeled on the T40-1 double. Each wraps the real
    function; the CanaryAudit must report it in the named channel while the legacy aggregate
    scan stays blind to it. Findings are canary indexes and channels, never captured text."""
    problems: list[str] = []
    found, legacy = audit_witness_findings()
    if found or legacy:
        problems.append(f"T40-5 control: a clean audit scenario reported {found} / legacy count {len(legacy)}")

    real_add, real_remove, real_build = consumers.add, consumers.remove, usage.build
    transient_name = "transient-debug.txt"

    def diagnostic_leak_add(ws_, project_, *args, **kw):
        out = real_add(ws_, project_, *args, **kw)
        print(f"consumer diagnostic: {CANARIES[0]}", file=sys.stderr)
        return out

    def transient_add(ws_, project_, *args, **kw):
        out = real_add(ws_, project_, *args, **kw)
        path = os.path.join(ws_.private, consumers.CACHE, transient_name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as h:
            h.write(CANARIES[1])
        return out

    def transient_remove(ws_, cid):
        path = os.path.join(ws_.private, consumers.CACHE, transient_name)
        if os.path.exists(path):
            os.remove(path)
        return real_remove(ws_, cid)

    def uncollected_graph_build(*args, **kw):
        g = real_build(*args, **kw)
        g.debug_trace = CANARIES[2]
        return g

    witnesses = (
        (0, "diagnostic leak", "into stderr", {"add": diagnostic_leak_add}),
        (1, "transient persistence deleted on removal", transient_name,
         {"add": transient_add, "remove": transient_remove}),
        (2, "uncollected result", "into usage graphs", {"build": uncollected_graph_build}),
    )
    for index, label, channel, doubles in witnesses:
        with contextlib.ExitStack() as stack:
            if "add" in doubles:
                stack.enter_context(patch.object(consumers, "add", doubles["add"]))
            if "remove" in doubles:
                stack.enter_context(patch.object(consumers, "remove", doubles["remove"]))
            if "build" in doubles:
                stack.enter_context(patch.object(usage, "build", doubles["build"]))
            found, legacy = audit_witness_findings()
        if not any(m.startswith(f"canary #{index} leaked into ") and channel in m for m in found):
            problems.append(f"T40-5 witness ({label}): the audit did not report it in {channel!r}: {found}")
        if legacy:
            problems.append(f"T40-5 witness ({label}): the legacy scan already saw it, so the double proves nothing")
    return problems


def check_archive_budget(ws, project, root, keep, check):
    report = "Report/definition/report.json"
    connections = "xl/connections.xml"
    sheet = "xl/worksheets/sheet1.xml"
    conn = (f'<connections {MAIN}><connection id="1">'
            '<dbPr connection="Provider=MSOLAP;Initial Catalog=Parity"/></connection></connections>')
    worksheet = "<worksheet>" + " " * 2048 + "</worksheet>"

    def evaluate(label, kind, members, expected="unreadable"):
        path = os.path.join(root, label + "." + kind)
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        entry = {"id": label, "kind": kind, "path": path}
        result = keep(consumers.evaluate(ws, project, entry, names=set(), persist=False))
        check(result["status"] == expected and (expected == "ok" or
              (result["coverage"], result.get("error")) == ("none", "ValueError")),
              "budget " + label)
        return path

    with patch.object(consumers, "MAX_TEXT", 1024),             patch.object(consumers, "MAX_ARCHIVE_READ", 1024, create=True):
        evaluate("definition", "pbix", {report: "{}" + " " * 2048})
        part = "{}" + " " * 700
        evaluate("aggregate", "pbix", {report: part, "Report/definition/pages/page.json": part})
        evaluate("unread", "pbix", {report: "{}", "DataModel": b"x" * 4096}, "ok")
        path = evaluate("connections", "xlsx", {connections: conn + " " * 2048})
        try:
            consumers._binding_only(path, "xlsx")
        except ValueError as exc:
            check(str(exc) == "too large", "budget discovery error")
        else:
            check(False, "budget discovery")
        evaluate("worksheet", "xlsx", {connections: conn, sheet: worksheet})

        # Keep the declared size small but supply more bytes than the remaining budget.
        original_open = zipfile.ZipFile.open

        def open_member(archive, name, *args, **kwargs):
            if archive.mode == "r" and getattr(name, "filename", name) == sheet:
                return io.BytesIO(worksheet.encode())
            return original_open(archive, name, *args, **kwargs)

        with patch.object(zipfile.ZipFile, "open", open_member):
            evaluate("understated", "xlsx", {connections: conn, sheet: "<worksheet/>"})


def run(audit, check) -> None:
    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzcons-"); tmp = tmp_obj.name
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    audit.ws = ws

    def keep(result):
        audit.keep(result)
        audit.assert_no_canaries("consumer operation result")
        return result

    keep(mirror.pull(ws, project))
    audit.assert_no_canaries("initial pull")
    files = os.path.join(tmp, "consumer-files")
    os.makedirs(files)
    check_archive_budget(ws, project, files, keep, check)

    def state(kind, table, name):
        g = audit.graph(usage.build(ws, project))
        audit.assert_no_canaries("usage graph refresh")
        return g.state.get(usage.key(kind, table, name))

    check(state("measure", "Sales", "Top Unused") == "unused", "baseline: Top Unused should start unused")
    none = keep(consumers.list_(ws, project))
    check(none["consumers"] == [] and "none registered" in none["note"], f"empty registry: {shown(none)}")
    rep = keep(unused.report(ws, project))
    check(rep["scope"]["external_coverage"].startswith("none registered"), f"coverage note: {shown(rep['scope'])}")

    # ---------------------------------------------------------------- Excel
    xl = os.path.join(files, "Finance pack.xlsx")
    make_xlsx(xl)
    r = keep(consumers.add(ws, project, xl))
    g = audit.graph(usage.build(ws, project))
    audit.assert_no_canaries("workbook registration")
    check(r["kind"] == "xlsx" and r["status"] == "ok" and r["binding"] == "model name", f"xlsx add: {shown(r)}")
    st = lambda k, t, n: g.state.get(usage.key(k, t, n))  # noqa: E731
    check(st("measure", "Sales", "Top Unused") == "used_external", "pivot measure not kept")
    check(st("measure", "Sales", "Base Unused") == "used_external", "dependency of a kept measure not kept")
    check(st("measure", "Sales", "Sales Copy") == "used_external", "CUBE formula measure not kept")
    check(st("column", "Sales", "Comment") == "used_external", "slicer column not kept")
    check(st("column", "Sales", "Ghost") == "used_external", "pivot page field (hierarchy usage) not kept")
    check(st("column", "Param", "Param Fields") == "used_external", "DAX query table column not kept")
    check(st("column", "Customer", "Unused Col") == "unused", "a cube hierarchy that no pivot uses counted as used")
    check(st("measure", "Sales", "Named Sales") == "unused", "the workbook's own data model counted as this model")
    rep = keep(unused.report(ws, project))
    top = next(o for o in rep["objects"] if o["name"] == "Top Unused")
    check(top["state"] == "used_external" and top.get("consumers") == ["c1"], f"report record: {shown(top)}")
    check(rep["scope"]["external_coverage"] == "registered consumers complete", f"scope: {shown(rep['scope'])}")
    plan = keep(unused.remove(ws, project, dry_run=True))
    check(not any("Top Unused" in x or "Sales Copy" in x for x in plan.get("removed", [])), f"removal plan: {shown(plan)}")
    lin = keep(unused.lineage(ws, project, "[Top Unused]"))
    check("used_externally" in json.dumps(lin), f"lineage shows no external use: {shown(lin)}")
    show_out = keep(consumers.show(ws, project, "c1"))
    objs = {u["object"] for u in show_out["uses"]}
    check({"[Top Unused]", "[Sales Copy]", "Sales[Comment]"} <= objs, f"show: {shown(sorted(objs))}")
    audit.assert_no_canaries("workbook refresh")

    # ---------------------------------------------------------------- thin reports, composite, queries, manual
    pbix = os.path.join(files, "Thin pbix.pbix")
    make_pbix(pbix)
    r = keep(consumers.add(ws, project, pbix))
    check(r["kind"] == "pbix" and r["status"] == "ok", f"pbix add: {shown(r)}")
    check(state("column", "Customer", "Unused Col") == "used_external", "legacy layout field (via alias) not kept")
    audit.assert_no_canaries("pbix registration")
    r = keep(consumers.add(ws, project, make_thin_pbir(os.path.join(files, "git-export"))))
    check(r["kind"] == "pbir" and r["status"] == "ok", f"pbir add: {shown(r)}")
    check(state("column", "Orphan", "Code") == "used_external", "thin PBIR field not kept")
    audit.assert_no_canaries("thin PBIR registration")
    r = keep(consumers.add(ws, project, make_composite(files)))
    check(r["kind"] == "model" and r["binding"] == "composite", f"composite add: {shown(r)}")
    check(state("column", "Sales", "DueDateKey") == "used_external", "composite model column not kept")
    audit.assert_no_canaries("composite model registration")
    log = os.path.join(files, "queries.csv")
    with open(log, "w", encoding="utf-8", newline="") as f:
        f.write("ApplicationName,EventText\n")
        f.write(f"Microsoft Excel,\"{Q} SUMMARIZECOLUMNS('Date'[Year], \"\"v\"\", [Named Sales], "
                f"FILTER(ALL('Customer'[Name]), 'Customer'[Name] = \"\"Zorblax Industries\"\"))\"\n")
    r = keep(consumers.add(ws, project, log))
    check(r["kind"] == "queries" and r["coverage"] == "observed", f"queries add: {shown(r)}")
    check(state("measure", "Sales", "Named Sales") == "used_external", "query-log measure not kept")
    audit.assert_no_canaries("query registration")
    r = keep(consumers.add(ws, project, objects=["'Customer'[SortOrder]", "[No Such Measure]"], label="Board pack"))
    check(r["kind"] == "manual", f"manual add: {shown(r)}")
    rep = keep(unused.report(ws, project))
    left = [o for o in rep["objects"] if o["state"] == "unused" and o["kind"] in ("column", "measure", "table")]
    check(not left, f"objects still unused after every consumer: {shown(left)}")
    lst = keep(consumers.list_(ws, project))
    man = next(c for c in lst["consumers"] if c["kind"] == "manual")
    check(man.get("unresolved") == 1, f"manual unresolved count: {shown(man)}")
    audit.assert_no_canaries("manual registration and refresh")

    def registry_snapshot():
        # The registry file and every file and directory of the private consumer cache, by content.
        snap = {}
        reg_path = os.path.join(ws.root, *consumers.REG)
        if os.path.lexists(reg_path):
            with open(reg_path, "rb") as f:
                snap["registry"] = f.read()
        cache = os.path.join(ws.private, consumers.CACHE)
        for current, dirs, names in os.walk(cache):
            for name in dirs:
                snap[os.path.relpath(os.path.join(current, name), ws.private)] = "<dir>"
            for name in names:
                path = os.path.join(current, name)
                with open(path, "rb") as f:
                    snap[os.path.relpath(path, ws.private)] = f.read()
        return snap

    before = registry_snapshot()
    check("registry" in before, "the registry is missing before the refused adds")
    e = audit.refused(consumers.add, ws, project, pbix)
    if e is None:
        check(False, "duplicate consumer accepted")
    else:
        check(e.code == "NAME_TAKEN", f"duplicate: {shown(e.code)}")
    check(registry_snapshot() == before, "a refused duplicate consumer changed the registry or the cache")
    audit.assert_no_canaries("duplicate refusal")
    before = registry_snapshot()
    e = audit.refused(consumers.add, ws, project, os.path.join(ws.mirror, "Parity.Report"))
    if e is None:
        check(False, "mirror registered as a consumer")
    else:
        check(e.code == "BAD_REQUEST", f"mirror consumer: {shown(e.code)}")
    check(registry_snapshot() == before, "a refused mirror consumer changed the registry or the cache")
    audit.assert_no_canaries("refused registrations")

    # ---------------------------------------------------------------- missing coverage blocks removal
    rdl = os.path.join(files, "Paged.rdl")
    with open(rdl, "w", encoding="utf-8") as f:
        f.write("<Report xmlns='http://schemas.microsoft.com/sqlserver/reporting/2016/01/reportdefinition'>"
                "<DataSources><DataSource Name='ds'><ConnectionProperties><DataProvider>PBIDATASET</DataProvider>"
                "<ConnectString>Data Source=powerbi://example;Initial Catalog=Parity;Password=QuietPassword9</ConnectString>"
                "</ConnectionProperties></DataSource></DataSources><DataSets>"
                f"<DataSet Name='a'><Query><DataSourceName>ds</DataSourceName><CommandText>{Q} VALUES('Sales'[Region])"
                "</CommandText><QueryParameters><QueryParameter Name='p'><Value>Zorblax Industries</Value></QueryParameter>"
                "</QueryParameters></Query><Fields><Field Name='Region'><DataField>Sales[Region]</DataField></Field></Fields></DataSet>"
                "<DataSet Name='b'><Query><DataSourceName>ds</DataSourceName><CommandText>=Code.BuildQuery()</CommandText></Query>"
                "</DataSet></DataSets><ReportParameters><ReportParameter Name='p'><DefaultValue><Values><Value>Glimmerfen</Value>"
                "</Values></DefaultValue></ReportParameter></ReportParameters></Report>")
    for problem in removal_safety_problems(ws, project, rdl, audit):
        check(False, problem)

    real_remove = unused.remove

    def empty_plan_double(ws_, project_, *args, **kw):
        out = real_remove(ws_, project_, *args, **kw)
        return {"removed": []}

    with patch.object(unused, "remove", side_effect=empty_plan_double):
        witness_problems = removal_safety_problems(ws, project, rdl, audit)
    check(bool(witness_problems), "T40-1 witness: removal safety accepts an always-empty plan")
    for problem in audit_witness_problems():
        check(False, problem)
    scan = os.path.join(files, "scan.json")
    with open(scan, "w", encoding="utf-8") as f:
        json.dump({"workspaces": [{"id": "w1", "users": [{"emailAddress": "zara.secret@example.com"}],
                                   "datasets": [{"id": "D1", "name": "Parity", "expressions": [{"name": "p", "expression": "\"Zorblax Industries\""}]}],
                                   "reports": [{"id": "R-1", "datasetId": "D1", "name": "Thin pbix"},
                                               {"id": "R-2", "datasetId": "D1", "name": "Mystery"}]}]}, f)
    r = keep(consumers.add(ws, project, scan))
    check(r["kind"] == "scan", f"scan add: {shown(r)}")
    lst = keep(consumers.list_(ws, project))
    sc = next(c for c in lst["consumers"] if c["kind"] == "scan")
    check(sc.get("gaps") == {"service_report": 1} and lst["coverage"] == "incomplete",
          f"scanner gaps (R-1 is covered by the pbix): {shown(sc)}")
    audit.assert_no_canaries("scanner registration")
    keep(consumers.remove(ws, sc["id"]))
    rep = keep(unused.report(ws, project))
    check(rep["analysis"] == "complete", f"coverage back after removing the gaps: {shown(rep['analysis'])}")
    gone = os.path.join(files, "gone.xlsx")
    make_xlsx(gone)
    r = keep(consumers.add(ws, project, gone))
    audit.assert_no_canaries("missing workbook registration")
    os.remove(gone)
    rep = keep(unused.report(ws, project))
    check(rep["analysis"] == "incomplete", "a missing consumer file did not block the analysis")
    audit.assert_no_canaries("missing workbook refresh")
    keep(consumers.remove(ws, r["id"]))
    bad = os.path.join(files, "broken.xlsx")
    with open(bad, "w", encoding="utf-8") as f:
        f.write("Zorblax Industries is not a workbook")
    r = keep(consumers.add(ws, project, bad))
    check(r["status"] == "unreadable" and r.get("error") and "Zorblax" not in json.dumps(r), f"broken file: {shown(r)}")
    check(keep(unused.report(ws, project))["analysis"] == "incomplete", "an unreadable consumer did not block the analysis")
    audit.assert_no_canaries("broken workbook refresh")
    keep(consumers.remove(ws, r["id"]))

    # ---------------------------------------------------------------- rename warning, guard
    rn = keep(rename.rename(ws, project, "measure", "Sales Copy", "Sales Copy 2"))
    check(any(w["code"] == "USED_EXTERNALLY" and "c1" in w["consumers"] for w in rn.get("warnings", [])),
          f"rename of an externally used measure did not warn: {shown(rn)}")
    gw = os.path.join(tmp, "realws")
    os.makedirs(os.path.join(gw, ".pbz"))
    open(os.path.join(gw, "Real.pbip"), "w").close()
    reg_path = guard.norm(os.path.join(gw, ".pbz", "consumers.json"))
    why = guard.check_write(reg_path, "Write", {"file_path": reg_path, "content": "{}"}, guard.norm(gw))
    check(why == "consumers", f"guard let an agent edit the consumer registry: {shown(why)}")

    check_connection_parts_only(ws, project, files, keep, check)
    audit.assert_no_canaries("discovery registration")

    # ---------------------------------------------------------------- canaries
    audit.assert_no_canaries("final aggregate")
    blobs = [json.dumps(audit.outputs, ensure_ascii=False)]
    for base in (os.path.join(ws.private, consumers.CACHE), os.path.join(root, ".pbz"), ws.mirror):
        for cur, _d, fs in os.walk(base):
            for fn in fs:
                with open(os.path.join(cur, fn), encoding="utf-8", errors="replace") as h:
                    blobs.append(h.read())
    text = "\n".join(blobs)
    for i, c in enumerate(CANARIES):
        check(c not in text, f"canary #{i} leaked in final aggregate")


def check_connection_parts_only(ws, project, files, keep, check):
    share = os.path.join(files, "share")
    os.makedirs(os.path.join(share, "sub"))
    os.makedirs(os.path.join(share, "pbz-workspace"))
    make_xlsx(os.path.join(share, "Team pack.xlsx"))
    make_xlsx(os.path.join(share, "pbz-workspace", "skipped.xlsx"))
    make_xlsx(os.path.join(share, "~$Team pack.xlsx"))
    with zipfile.ZipFile(os.path.join(share, "other.xlsx"), "w") as z:
        z.writestr("xl/connections.xml", f"<connections {MAIN}><connection id='1' name='x'><dbPr connection="
                                         "'Provider=MSOLAP.8;Data Source=powerbi://example;Initial Catalog=OtherModel'/>"
                                         "</connection></connections>")
        z.writestr("xl/sharedStrings.xml", f"<sst {MAIN}><si><t>Zorblax Industries</t></si></sst>")
    with zipfile.ZipFile(os.path.join(share, "sub", "byid.pbix"), "w") as z:
        z.writestr("Connections", json.dumps({"Connections": [{"ConnectionString":
                                              "Data Source=pbiazure://example;Initial Catalog=1b2c3d4e-0000-1111-2222-333344445555"}]}))
        z.writestr("DataModel", b"Zorblax Industries")
    with open(os.path.join(share, "sub", "paged2.rdl"), "w", encoding="utf-8") as f:
        f.write("<Report><DataSources><DataSource Name='d'><ConnectionProperties><ConnectString>"
                "Data Source=powerbi://example;Initial Catalog=Parity</ConnectString></ConnectionProperties></DataSource>"
                f"</DataSources><DataSets><DataSet Name='a'><Query><CommandText>{Q} VALUES('Sales'[Region])</CommandText>"
                "</Query></DataSet></DataSets></Report>")
    make_thin_pbir(os.path.join(share, "git"))
    prohibited = {"xl/worksheets/sheet1.xml", "xl/sharedStrings.xml",
                  "xl/pivotCache/pivotCacheRecords1.xml", "DataModel"}
    open_member = zipfile.ZipFile.open

    def discover_connections_only():
        opened = []

        def checked_open(archive, member, *args, **kwargs):
            name = member.filename if isinstance(member, zipfile.ZipInfo) else member
            opened.append(name)
            if name in prohibited:
                raise AssertionError("discovery opened a data-bearing archive member")
            return open_member(archive, member, *args, **kwargs)

        with patch.object(zipfile.ZipFile, "open", checked_open):
            result = consumers.discover(ws, project, share)
        check({"xl/connections.xml", "Connections"} <= set(opened), "discovery archive spy was bypassed")
        check(not prohibited.intersection(opened), f"discovery opened data members: {prohibited.intersection(opened)}")
        return result

    d = keep(discover_connections_only())
    cands = {c["path"]: c["match"] for c in d["candidates"]}
    check(cands == {"Team pack.xlsx": "model name", "sub/paged2.rdl": "model name", "git/Thin.Report": "model name",
                    "sub/byid.pbix": "dataset id (unverified)"} and d["other"] == 1, f"discover: {shown(d)}")
    d = keep(consumers.discover(ws, project, share, add_matches=True))
    check(len(d.get("added", [])) == 3, f"discover --register: {shown(d)}")
    d = keep(discover_connections_only())
    check(all(c.get("registered") for c in d["candidates"] if c["match"] == "model name") and "added" not in d,
          f"rediscover: {shown(d)}")



class ConsumerDiscoveryTests(unittest.TestCase):
    # PKG-T4-03 T40-9
    def test_discovery_opens_connection_parts_only(self):
        def check(condition, message):
            self.assertTrue(condition, message)

        with tempfile.TemporaryDirectory(prefix="pbzcons-discover-") as tmp:
            root = os.path.join(tmp, "ws")
            test_parity.build(root)
            ws = common.Workspace(root)
            ws.private = os.path.join(tmp, "private")
            project = ws.project()
            audit = CanaryAudit(check)
            audit.ws = ws

            def keep(result):
                audit.keep(result)
                audit.assert_no_canaries("discovery")
                return result

            with audit.capture():
                keep(mirror.pull(ws, project))
                check_connection_parts_only(ws, project, tmp, keep, check)


def check_rdl_references(check) -> None:
    embedded_sources = "<DataSource Name='embedded'><ConnectionProperties/></DataSource>"
    embedded_datasets = "<DataSet Name='local'><Query><DataSourceName>embedded</DataSourceName></Query></DataSet>"
    shared_sources = (
        "<DataSource Name='first'><DataSourceReference>SharedSource</DataSourceReference></DataSource>"
        "<DataSource Name='second'><DataSourceReference>SharedSource</DataSourceReference></DataSource>"
    )
    shared_datasets = (
        "<DataSet Name='first'><SharedDataSet><SharedDataSetReference>SharedSet</SharedDataSetReference>"
        "</SharedDataSet></DataSet>"
        "<DataSet Name='second'><SharedDataSet><SharedDataSetReference>SharedSet</SharedDataSetReference>"
        "</SharedDataSet></DataSet>"
    )
    with tempfile.TemporaryDirectory() as tmp:
        for name, sources, datasets, expected_gaps in (
            ("Embedded", "", "", {}),
            ("SharedDatasets", "", shared_datasets, {"shared_dataset_reference": 2}),
            ("SharedSources", shared_sources, "", {"shared_data_source_reference": 2}),
        ):
            path = os.path.join(tmp, f"{name}.rdl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("<Report xmlns='http://schemas.microsoft.com/sqlserver/reporting/2016/01/reportdefinition'>"
                        f"<DataSources>{embedded_sources}{sources}</DataSources>"
                        f"<DataSets>{embedded_datasets}{datasets}</DataSets></Report>")
            parsed = consumers._parse_rdl({"path": path, "model_names": ["Synthetic"]}, None)
            check(parsed["gaps"] == expected_gaps, f"{name} RDL gaps: {parsed['gaps']}")
            check(parsed["status"] == ("partial" if expected_gaps else "ok"), f"{name} RDL status: {parsed['status']}")
            check(parsed["coverage"] == ("partial" if expected_gaps else None), f"{name} RDL coverage: {parsed['coverage']}")


def main() -> int:
    fails = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    check_rdl_references(check)

    audit = CanaryAudit(check)
    with audit.capture():
        run(audit, check)

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0



class MonolithHygieneProbeTests(__import__("unittest").TestCase):
    """T40-6 red probe: managed workspace, scoped validator, TestCase entry."""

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
    status = main()
    if status == 0:
        coverage = unittest.defaultTestLoader.loadTestsFromTestCase(ConsumerDiscoveryTests)
        status = int(not unittest.TextTestRunner().run(coverage).wasSuccessful())
    raise SystemExit(status)
