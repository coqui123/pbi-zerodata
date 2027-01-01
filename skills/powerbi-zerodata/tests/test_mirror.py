"""Mirror / tokenizer tests on a synthetic mini project (no engine, heuristic classification).

Run: python tests/test_mirror.py
"""
from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import inspect
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import common, dpapi, findreplace, handoff, layout, mirror, pbir, pbircheck, rename, style, tokens, validate  # noqa: E402

SECRETS = ["Jane Doe", "jane.doe@example.invalid", "Zed Quill", "918273", "CANARY-BLOB", "$1,234,567",
           "Ana Ruiz", "ana.ruiz@example.invalid"]
VISIBLE = ["Active", "Current Year", "PTO", "Total Hours", "Owner Hours"]

BLOB = base64.b64encode(("CANARY-BLOB " * 40).encode()).decode()

MODEL_TMDL = """model Model
\tculture: en-US

ref table Person
ref table Project
"""

PERSON_TMDL = f"""/// Owners. Contact ana.ruiz@example.invalid for access.
table Person
\tlineageTag: 11111111-1111-1111-1111-111111111111

\tmeasure 'Owner Hours' = CALCULATE([Total Hours], Person[Name] = "Jane Doe", Project[Status] = "Active")
\t\tformatString: #,0
\t\tlineageTag: 22222222-2222-2222-2222-222222222222

\tmeasure 'Total Hours' =
\t\t\tVAR who = SELECTEDVALUE(Person[Name])
\t\t\tRETURN
\t\t\t\tIF(who = "Zed Quill", 0, SUM(Project[Hours])) // check with Ana Ruiz
\t\tformatString: 0.0
\t\tlineageTag: 33333333-3333-3333-3333-333333333333

\tmeasure 'PTO Hours' = CALCULATE([Total Hours], CONTAINSSTRING(Project[Work Type], "PTO"))
\t\tlineageTag: 44444444-4444-4444-4444-444444444444

\tmeasure 'KPI Hours' = [Total Hours]
\t\tlineageTag: 45454545-4545-4545-4545-454545454545

\t\tkpi
\t\t\ttargetExpression = IF(SELECTEDVALUE(Person[Name]) = "Ana Ruiz", 10, 20)
\t\t\tstatusExpression = 1
\t\t\tfutureProperty = "jane.doe@example.invalid"

\tcolumn Name
\t\tdataType: string
\t\tlineageTag: 55555555-5555-5555-5555-555555555555
\t\tsummarizeBy: none
\t\tsourceColumn: Name

\tcolumn Email
\t\tdataType: string
\t\tlineageTag: 66666666-6666-6666-6666-666666666666
\t\tsummarizeBy: none
\t\tsourceColumn: Email

\tpartition Person = m
\t\tmode: import
\t\tsource =
\t\t\t\tlet
\t\t\t\t    Source = Table.FromRows(Json.Document(Binary.Decompress(Binary.FromText("{BLOB}", BinaryEncoding.Base64), Compression.Deflate))),
\t\t\t\t    Kept = Table.SelectRows(Source, each [Name] <> "Jane Doe" and [Email] <> "jane.doe@example.invalid")
\t\t\t\tin
\t\t\t\t    Kept
"""

PROJECT_TMDL = """table Project
\tlineageTag: 77777777-7777-7777-7777-777777777777

\tcolumn ProjectID
\t\tdataType: int64
\t\tlineageTag: 88888888-8888-8888-8888-888888888888
\t\tsummarizeBy: none
\t\tsourceColumn: ProjectID

\tcolumn Status
\t\tdataType: string
\t\tlineageTag: 99999999-9999-9999-9999-999999999999
\t\tsummarizeBy: none
\t\tsourceColumn: Status

\tcolumn 'Work Type'
\t\tdataType: string
\t\tlineageTag: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
\t\tsummarizeBy: none
\t\tsourceColumn: Work Type

\tcolumn Hours
\t\tdataType: double
\t\tlineageTag: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
\t\tsourceColumn: Hours

\tmeasure 'Big Project Hours' = CALCULATE(SUM(Project[Hours]), Project[ProjectID] IN {918273, 5}, Project[Hours] > 40)
\t\tlineageTag: cccccccc-cccc-cccc-cccc-cccccccccccc

\tpartition Project = m
\t\tmode: import
\t\tsource = OData.Feed("https://example.invalid/odata/Projects", null, [Implementation="2.0"])
"""

PAGE = {
    "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json",
    "name": "p1", "displayName": "Overview", "displayOption": "FitToPage", "height": 720, "width": 1280,
    "filterConfig": {"filters": [
        {"name": "f1", "field": {"Column": {"Expression": {"SourceRef": {"Entity": "Person"}}, "Property": "Name"}},
         "type": "Categorical",
         "filter": {"Version": 2, "From": [{"Name": "p", "Entity": "Person", "Type": 0}],
                    "Where": [{"Condition": {"In": {"Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "p"}}, "Property": "Name"}}],
                                                    "Values": [[{"Literal": {"Value": "'Jane Doe'"}}], [{"Literal": {"Value": "'Zed Quill'"}}]]}}}]}},
        {"name": "f2", "field": {"Column": {"Expression": {"SourceRef": {"Entity": "Project"}}, "Property": "Status"}},
         "type": "Categorical",
         "filter": {"Version": 2, "From": [{"Name": "q", "Entity": "Project", "Type": 0}],
                    "Where": [{"Condition": {"In": {"Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "q"}}, "Property": "Status"}}],
                                                    "Values": [[{"Literal": {"Value": "'Active'"}}]]}}}]}},
        {"name": "f3", "field": {"Column": {"Expression": {"SourceRef": {"Entity": "Project"}}, "Property": "ProjectID"}},
         "type": "Advanced",
         "filter": {"Version": 2, "From": [{"Name": "q", "Entity": "Project", "Type": 0}],
                    "Where": [{"Condition": {"Comparison": {"ComparisonKind": 0,
                                                            "Left": {"Column": {"Expression": {"SourceRef": {"Source": "q"}}, "Property": "ProjectID"}},
                                                            "Right": {"Literal": {"Value": "918273L"}}}}}]}}]},
}
CARD = {
    "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.10.0/schema.json",
    "name": "card1", "position": {"x": 10, "y": 10, "z": 0, "width": 200, "height": 100},
    "visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
        {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Person"}}, "Property": "Owner Hours"}},
         "queryRef": "Person.Owner Hours", "nativeQueryRef": "Owner Hours"}]}}},
        "objects": {"general": [{"properties": {"title": {"expr": {"Literal": {"Value": "'Hours for Current Year'"}}}}}]}},
}
TEXTBOX = {
    "$schema": CARD["$schema"], "name": "tb1", "position": {"x": 10, "y": 120, "z": 1, "width": 300, "height": 60},
    "visual": {"visualType": "textbox", "objects": {"general": [{"properties": {"paragraphs": [
        {"textRuns": [{"value": "Budget was $1,234,567 in 2026, owner Jane Doe."}]}]}}]}},
}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def build(root):
    write(os.path.join(root, "Mini.pbip"), json.dumps({"version": "1.0", "artifacts": [{"report": {"path": "Mini.Report"}}]}))
    d = os.path.join(root, "Mini.SemanticModel", "definition")
    write(os.path.join(d, "model.tmdl"), MODEL_TMDL)
    write(os.path.join(d, "tables", "Person.tmdl"), PERSON_TMDL)
    write(os.path.join(d, "tables", "Project.tmdl"), PROJECT_TMDL.replace("\n", "\r\n"))  # CRLF file
    write(os.path.join(root, "Mini.SemanticModel", "definition.pbism"), json.dumps({"version": "4.2", "settings": {}}))
    write(os.path.join(root, "Mini.SemanticModel", ".pbi", "cache.abf"), "binary")
    r = os.path.join(root, "Mini.Report", "definition")
    write(os.path.join(root, "Mini.Report", "definition.pbir"), json.dumps({"version": "4.0", "datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}))
    write(os.path.join(r, "pages", "p1", "page.json"), json.dumps(PAGE, indent=2))
    write(os.path.join(r, "pages", "p1", "visuals", "card1", "visual.json"), json.dumps(CARD, indent=2))
    write(os.path.join(r, "pages", "p1", "visuals", "tb1", "visual.json"), json.dumps(TEXTBOX, indent=2))


def read_tree(base):
    out = {}
    for cur, _d, files in os.walk(base):
        for f in files:
            p = os.path.join(cur, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, base)] = fh.read()
    return out


def main() -> int:
    fails = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    with ExitStack() as bypass:
        with tempfile.TemporaryDirectory(prefix="pbzmirror-") as tmp:
            root = os.path.join(tmp, "ws")
            build(root)
            with patch.dict(os.environ, PBZ_PRIVATE_ROOT=os.path.join(tmp, "private")):
                ws = common.Workspace(root)
            project = ws.project()

            before = read_tree(os.path.join(root))
            res = mirror.pull(ws, project)
            check(not res["lossy_files"], f"lossy files: {res['lossy_files']}")
            mtexts = {rel: Path(os.path.join(ws.mirror, *rel.split("/"))).read_bytes().decode("utf-8")
                      for rel in mirror.load_manifest(ws, project)["files"]}
            blob = "\n".join(mtexts.values())
            for s in SECRETS:
                check(s not in blob, f"secret visible in mirror: {s!r}")
            for v in VISIBLE:
                check(v in blob, f"expected visible text missing: {v!r}")
            check("«Person[Name]#" in blob, "column-bound token for Person[Name] missing")
            check("«payload:Person#" in blob, "Enter Data payload marker missing")
            check("«pii#" in blob, "pii token missing")
            check("«num#" in blob, "textbox number token missing")
            check(not os.path.exists(os.path.join(ws.mirror, "Mini.SemanticModel", ".pbi")), ".pbi mirrored")
            check(os.path.exists(os.path.join(ws.mirror, "MIRROR.md")), "MIRROR.md missing")

            # zero-edit push is a no-op and real files are untouched
            check(mirror.push(ws, project)["result"] == "NOTHING_TO_PUSH", "zero-edit push not a no-op")
            after = read_tree(root)
            workspace_files = {k: v for k, v in after.items() if k.startswith(("pbz-workspace", ".pbz"))}
            check(after == {**before, **workspace_files},
                  "real files changed by pull")

            # edit the mirror: change a format string, copy a token into a new measure, add a visible literal
            pt = os.path.join(ws.mirror, "Mini.SemanticModel", "definition", "tables", "Person.tmdl")
            text = Path(pt).read_bytes().decode("utf-8")
            tok = next(t for t in tokens.TOKEN_RE.findall(text) if t.startswith("«Person[Name]#"))
            text = text.replace("formatString: #,0", "formatString: #,0.0")
            text += f'\n\tmeasure \'Copy Hours\' = CALCULATE([Total Hours], Person[Name] = "{tok}", Project[Status] = "Closed")\n\t\tlineageTag: dddddddd-dddd-dddd-dddd-dddddddddddd\n'
            Path(pt).write_bytes(text.encode("utf-8"))
            # Report validation needs a full Desktop-made report, covered in e2e.
            bypass.enter_context(patch.object(validate, "run_stage", side_effect=lambda *a, **k: []))
            out = mirror.push(ws, project)
            check(out["result"] == "PUSHED", f"push failed: {out}")
            real = Path(os.path.join(root, "Mini.SemanticModel", "definition", "tables", "Person.tmdl")).read_bytes().decode("utf-8")
            check("formatString: #,0.0" in real, "edit not pushed")
            check('Person[Name] = "Jane Doe"' in real and real.count("Jane Doe") >= 3, "token not restored in real file")
            check("«" not in real, "token leaked into real file")
            check("Closed" in real, "new literal not pushed")
            check(BLOB in real, "payload not restored exactly")
            proj_real = Path(os.path.join(root, "Mini.SemanticModel", "definition", "tables", "Project.tmdl")).read_bytes()
            check(proj_real == before[os.path.join("Mini.SemanticModel", "definition", "tables", "Project.tmdl")], "untouched file changed")

            # rename a measure used by a visual, then push
            r = rename.rename(ws, project, "measure", "Owner Hours", "Owner Hrs")
            check(any("card1" in f for f in r["files"]), f"rename missed visual: {r}")
            out = mirror.push(ws, project)
            check(out["result"] == "PUSHED", f"rename push failed: {out}")
            card = Path(os.path.join(root, "Mini.Report", "definition", "pages", "p1", "visuals", "card1", "visual.json")).read_bytes().decode("utf-8")
            check('"Owner Hrs"' in card and "Person.Owner Hrs" in card and "Owner Hours" not in card, "visual refs not renamed")
            page = Path(os.path.join(root, "Mini.Report", "definition", "pages", "p1", "page.json")).read_bytes().decode("utf-8")
            check(page == json.dumps(PAGE, indent=2), "page.json not byte-identical after round trip")

            # describe / smoke query builder / handoff / scan (metadata only, no engine)
            from pbz import describe, handoff, pbir as pbir_mod, scan, smoke, tmdl as tmdl_mod
            ov = describe.overview(ws, project)
            check([t["table"] for t in ov["tables"]] == ["Person", "Project"], f"overview tables: {ov['tables']}")
            dm = describe.describe(ws, project, "[Owner Hrs]")
            check(dm["used_by_visuals"] and "«Person[Name]#" in dm["dax"], f"describe measure: {dm}")
            dc = describe.describe(ws, project, "'Project'[Status]")
            check(dc["class"] == "category", f"describe column class: {dc}")
            model = tmdl_mod.load_model(os.path.join(project.mirror_model, "definition"))
            tm = tokens.TokenMap(ws.private)
            vroot = pbir_mod.parse_json(Path(os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals", "card1", "visual.json")).read_bytes().decode("utf-8"))
            proot = pbir_mod.parse_json(Path(os.path.join(project.mirror_report, "definition", "pages", "p1", "page.json")).read_bytes().decode("utf-8"))
            dax, note = smoke.build_query(vroot, proot, model, tm)
            check(dax and "TREATAS" in dax and '"Jane Doe"' in dax and "[Owner Hrs]" in dax and "918273" in dax,
                  f"smoke query: {dax!r} {note!r}")
            ho = handoff.build(ws, project)
            check(ho.get("checklist") and "Overview" in ho["checklist"] and "Jane" not in ho["checklist"], f"handoff: {ho}")
            write(os.path.join(root, "exports", "a.csv"), "x")
            write(os.path.join(root, "exports", "b.csv"), "y")
            write(os.path.join(root, "report-figures.md"), "Totals: $1,234 and 45% and 12,345 rows and 9,876 more " * 20)
            write(os.path.join(root, "tools", "pull.py"), "import requests\nrequests.get('https://x/odata/Projects?$expand=Fields')\n")
            sc = scan.scan(ws, apply=True)
            check("exports/**" in sc["added"]["deny"] and "report-figures.md" in sc["added"]["deny"], f"scan deny: {sc['added']}")
            check("pull.py" in sc["added"]["deny_scripts"], f"scan scripts: {sc['added']}")

            # conflict: real file changes behind the mirror's back
            rp = os.path.join(root, "Mini.SemanticModel", "definition", "tables", "Project.tmdl")
            with open(rp, "ab") as handle:
                handle.write(b"\r\n")
            mp = os.path.join(ws.mirror, "Mini.SemanticModel", "definition", "tables", "Project.tmdl")
            with open(mp, "a", encoding="utf-8", newline="") as handle:
                handle.write("\r\n\t// note\r\n")
            check(mirror.push(ws, project)["result"] == "CONFLICT", "conflict not detected")

        scoped_visual_scenarios(check)
        diff_observed_scenarios(check)
        zip_scenarios(check)
        unsupported_schema_scenarios(check)
        generic_edit_scenarios(check)
        masked_form_scenarios(check)
        edit_resolution_scenarios(check)
        grow_to_fit_scenarios(check)
        scoped_edit_guard_scenarios(check)
        scan_disclosure(check)
        scan_policy_snapshot()
        for cls in (UnsafePushWaiverTests, UnsafeProvenanceAndArtifactTests, UnsafeDiffRenderTests, PersistedLoaderShapeTests):
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
            res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
            for test_case, tb in res.failures + res.errors:
                fails.append(f"{test_case.id()}: {tb}")
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


SCOPED_SCHEMA = CARD["$schema"].replace("/2.10.0/", "/2.13.0/")
LEDGER_CANARY = "private-account-canary"
LEDGER_URI = "data:image/png;base64," + BLOB
MEMBER_CANARIES = ("privateRootKey", "privateVisualKey", "privateObjectKey", "privatePropertyKey")
ANNOTATION_CANARY = "ledger-canary@example.invalid"
VISUAL_DIR = Path("Mini.Report/definition/pages/p1/visuals")
BOM = "\ufeff"


def ledger_field(column, source=None, kind="Column"):
    ref = {"Source": source} if source else {"Entity": "Ledger"}
    return {kind: {"Expression": {"SourceRef": ref}, "Property": column}}


def ledger_literal(value):
    return {"Literal": {"Value": value}}


def ledger_filter(column, *values):
    return {
        "name": "accountFilter", "type": "Categorical", "field": ledger_field(column),
        "filter": {"Version": 2, "From": [{"Name": "l", "Entity": "Ledger", "Type": 0}],
                   "Where": [{"Condition": {"In": {
                       "Expressions": [ledger_field(column, "l")],
                       "Values": [[ledger_literal(value)] for value in values],
                   }}}]},
    }


def ledger_visual(name="k_tbl", width=920.75):
    measure = ledger_field("Variance", kind="Measure")
    rule = {
        "Conditional": {"Cases": [{
            "Condition": {"Comparison": {"ComparisonKind": 3, "Left": measure,
                                          "Right": ledger_literal("0D")}},
            "Value": ledger_literal("'#8B0000'"),
        }], "DefaultValue": ledger_literal("'#FFFFFF'")},
    }
    return {
        "$schema": SCOPED_SCHEMA,
        "name": name,
        "position": {"x": 40.5, "y": 24.25, "width": width, "height": 300.5, "z": 0},
        "visual": {
            "visualType": "tableEx",
            "query": {
                "queryState": {
                    "Rows": {"projections": [
                        {"field": ledger_field(column), "queryRef": f"Ledger.{column}"}
                        for column in ("Account", "Planned", "Actual")
                    ]},
                    "Values": {"projections": [{"field": measure, "queryRef": "Ledger.Variance"}]},
                },
                "sortDefinition": {"sort": [{"field": measure, "direction": "Descending"}]},
            },
            "objects": {
                "values": [{"selector": {"metadata": "Ledger.Variance"}, "properties": {
                    "backColor": {"solid": {"color": {"expr": rule}}},
                    "fontColor": {"solid": {"color": {"expr": ledger_literal("'#FFFFFF'")}}},
                    MEMBER_CANARIES[3]: "private-property-value",
                }}],
                "columnFormatting": [{"properties": {
                    "fontColorPrimary": {"expr": ledger_literal("'#EEEEEE'")},
                }}],
                MEMBER_CANARIES[2]: {"text": "private-object-value"},
            },
            "visualContainerObjects": {"title": [{"properties": {
                "text": {"expr": ledger_literal("'private-title-value'")},
            }}]},
            "expansionStates": ["private-expansion-value"],
            "syncGroup": {"groupName": "private-sync-value"},
            MEMBER_CANARIES[1]: "private-visual-value",
        },
        "filterConfig": {"filters": [
            ledger_filter("Account", f"'{LEDGER_CANARY}'"),
            ledger_filter("Status", f"'preview before {LEDGER_URI} after'"),
        ]},
        "isHidden": False,
        "annotations": [{"name": "privateAnnotationMember", "value": ANNOTATION_CANARY},
                        {"name": "inlineBlob", "value": BLOB}],
        MEMBER_CANARIES[0]: "private-root-value",
    }


def visual_text(body):
    return json.dumps(body, indent=2, ensure_ascii=False)


def scoped_rel(name="k_tbl"):
    return VISUAL_DIR / name / "visual.json"


@contextmanager
def ledger_workspace(visuals, sensitive=("Account",)):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp) / "ws"
        build(root)
        # Keep the existing workspace scaffolding and add Ledger to its model.
        definition = root / "Mini.SemanticModel/definition"
        with (definition / "model.tmdl").open("a", encoding="utf-8") as model:
            model.write("ref table Ledger\n")
        columns = {"Account": "string", "Status": "string", "Planned": "double", "Actual": "double"}
        write(str(definition / "tables/Ledger.tmdl"),
              "table Ledger\n\tmeasure Variance = SUM(Ledger[Actual]) - SUM(Ledger[Planned])\n"
              + "".join(f"\tcolumn {column}\n\t\tdataType: {kind}\n"
                        for column, kind in columns.items()))
        policy = {"sensitive_columns": [f"Ledger[{column}]" for column in sensitive],
                  "category_columns": ["Ledger[Status]"]}
        write(str(root / ".pbz/policy.json"), json.dumps(policy))
        for name, authored in visuals.items():
            write(str(root / scoped_rel(name)), authored)
        ws = common.Workspace(str(root))
        ws.private = str(Path(tmp) / "private")
        if os.name != "nt":
            stack.enter_context(patch.object(dpapi, "protect", side_effect=lambda data: data))
            stack.enter_context(patch.object(dpapi, "unprotect", side_effect=lambda data: data))
        yield root, ws, ws.project()


def published_visual(ws, name="k_tbl"):
    return (Path(ws.mirror) / scoped_rel(name)).read_bytes().decode("utf-8")


def visual_rows(ws, project):
    page = layout.run(ws, project, page="p1")["pages"][0]
    return {row["id"]: row for row in page["visuals"]}


def scoped_style(ws, project):
    try:
        return style.run(ws, project, page="p1", visual="k_tbl", show=True)["formatting"]
    except common.PbzError as err:
        if err.code != "NOT_FOUND":
            raise
        return []


def push_visual(ws, project, **kwargs):
    with patch("pbz.mirror.desktop.processes", return_value=[]), \
            patch("pbz.mirror.validate.run_stage", return_value=[]):
        return mirror.push(ws, project, **kwargs)


def preflight_visual(ws, project, **kwargs):
    with patch("pbz.mirror.desktop.processes", return_value=[]), \
            patch("pbz.mirror.validate.run_stage", return_value=[]):
        return mirror.preflight(ws, project, **kwargs)


def replace_once(text, before, after):
    assert text.count(before) == 1, (before, text.count(before))
    return text.replace(before, after, 1)


def scoped_round_trip(ws, text, authored):
    return tokens.detokenize_pbir(text.removeprefix(BOM), tokens.TokenMap(ws.private)) == (
        authored.removeprefix(BOM), []
    ) and text.startswith(BOM) == authored.startswith(BOM)


def twin_published(files, sensitive=("Account",)):
    """The twin method: pull the identical bodies declared at 2.10.0 and return their mirror texts
    with the declaration relabeled back to 2.13.0, for comparison with the generic route."""
    twins = {name: text.replace("/2.13.0/", "/2.10.0/") for name, text in files.items()}
    with ledger_workspace(twins, sensitive=sensitive) as (_, ws, project):
        mirror.pull(ws, project)
        return {name: published_visual(ws, name).replace("/2.10.0/", "/2.13.0/") for name in files
                if (Path(ws.mirror) / scoped_rel(name)).is_file()}


def token_shape(text):
    """Mirror text with token sequence numbers erased (numbering is per workspace)."""
    return tokens.TOKEN_RE.sub(lambda m: m.group().rsplit("#", 1)[0] + "#»", text)


def generic_read_and_width(check):
    fixture = ledger_visual()
    admin = ledger_visual("pb_tbl_admin", 1140.5)
    authored = {"k_tbl": visual_text(fixture), "pb_tbl_admin": visual_text(admin)}
    with ledger_workspace(authored) as (root, ws, project):
        result = mirror.pull(ws, project)
        check(not result["lossy_files"], "2.13.0 fixtures publish without loss")
        text = published_visual(ws)
        doc = json.loads(text)
        check(doc["$schema"] == SCOPED_SCHEMA, "2.13.0 retains its schema")
        check(doc.get("position") == fixture["position"], "2.13.0 exposes the authored position")
        check(scoped_round_trip(ws, text, authored["k_tbl"]), "2.13.0 detokenizes byte-identically")
        layout_result = layout.run(ws, project, page="p1")
        rows = {row["id"]: row for row in layout_result["pages"][0]["visuals"]}
        row = rows["k_tbl"]
        check(row["type"] == "tableEx" and row["box"] == [40, 24, 920, 300],
              "2.13.0 layout exposes the type and box")
        check(set(row.get("fields", [])) == {
            "Rows: Ledger[Account]", "Rows: Ledger[Planned]", "Rows: Ledger[Actual]", "Values: [Variance]",
        }, "2.13.0 layout exposes the field bindings")
        mirror_blob = b"\n".join(read_tree(ws.mirror).values()).decode("utf-8", errors="replace")
        # The standard walk still hides the bound sensitive literal and the email-shaped value.
        for canary in (LEDGER_CANARY, ANNOTATION_CANARY):
            check(canary not in text and canary not in json.dumps(layout_result)
                  and canary not in mirror_blob, f"2.13.0 standard walk masks {canary}")
        # Policy consequence: members the scoped route kept opaque are ordinary readable content now.
        for readable in (*MEMBER_CANARIES, BLOB, "private-title-value", "private-root-value",
                         "private-visual-value", "private-object-value", "private-property-value",
                         "private-expansion-value", "private-sync-value", "privateAnnotationMember"):
            check(readable in text, f"2.13.0 standard walk publishes {readable} readable")
        shown = scoped_style(ws, project)
        properties = shown[0]["properties"] if shown else []
        check("values.backColor [metadata=Ledger.Variance] = conditional: [Variance] < 0 -> #8B0000; default #FFFFFF" in properties,
              "2.13.0 style shows conditional background")
        check("values.fontColor [metadata=Ledger.Variance] = #FFFFFF" in properties,
              "2.13.0 style shows literal font color")
        check("columnFormatting.fontColorPrimary = #EEEEEE" in properties,
              "2.13.0 style shows column formatting")
        before = (read_tree(project.report_dir), read_tree(project.model_dir))
        check(push_visual(ws, project)["result"] == "NOTHING_TO_PUSH", "2.13.0 no-op push")
        check((read_tree(project.report_dir), read_tree(project.model_dir)) == before,
              "2.13.0 no-op push preserves the real report and model bytes")
        for name, old, new in (("k_tbl", "920.75", "880.25"), ("pb_tbl_admin", "1140.5", "860.25")):
            before = f'"width": {old}'
            after = f'"width": {new}'
            text = published_visual(ws, name)
            check(text.count(before) == 1, f"{name} exposes the editable width")
            if before not in text:
                continue
            write(str(Path(ws.mirror) / scoped_rel(name)), replace_once(text, before, after))
            result = push_visual(ws, project)
            check(result["result"] == "PUSHED", f"{name} width-only push succeeds: {result}")
            expected = replace_once(authored[name], before, after).encode()
            check((root / scoped_rel(name)).read_bytes() == expected, f"{name} preserves all bytes outside width")


def generic_guard_refusals(check):
    def scan_result(result, label, extra=()):
        for canary in (*MEMBER_CANARIES, ANNOTATION_CANARY, "privateAnnotationMember",
                       "diagnostic-secret-canary", LEDGER_CANARY, LEDGER_URI, BLOB,
                       "private-root-value", "private-visual-value", "private-object-value",
                       "private-property-value", "private-title-value", "private-expansion-value",
                       "private-sync-value", *extra):
            check(canary not in json.dumps(result), f"{label}: refusal leaked a canary")

    def carried(label, before, after, *, body=None):
        authored = visual_text(ledger_visual() if body is None else body)
        with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
            mirror.pull(ws, project)
            published = published_visual(ws)
            check(published.count(before) == 1, f"{label}: the edited value is readable in the mirror")
            if published.count(before) != 1:
                return
            write(str(Path(ws.mirror) / scoped_rel()), replace_once(published, before, after))
            result = push_visual(ws, project)
            check(result.get("result") == "PUSHED", f"{label}: the generic guard carries the change: {result}")
            check((root / scoped_rel()).read_bytes() == replace_once(authored, before, after).encode(),
                  f"{label}: every byte outside the changed value is preserved")

    def run(label, change, *, body=None, exact=(), malformed=False, scan=()):
        body = ledger_visual() if body is None else body
        authored = visual_text(body)
        with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
            mirror.pull(ws, project)
            published = published_visual(ws)
            candidate = change(published, authored)
            write(str(Path(ws.mirror) / scoped_rel()), candidate)
            page = VISUAL_DIR.parent / "page.json"
            original_page = (root / page).read_bytes()
            mirrored_page = (Path(ws.mirror) / page).read_text(encoding="utf-8")
            write(str(Path(ws.mirror) / page), replace_once(mirrored_page, '"Overview"', '"Edited"'))
            with patch("pbz.mirror.shutil.copytree", wraps=shutil.copytree) as staging:
                result = push_visual(ws, project)
            check(result.get("result") == "UNSUPPORTED", f"{label}: expected UNSUPPORTED, got {result}")
            returned = result.get("paths", [])
            if result.get("result") == "UNSUPPORTED":
                check(result.get("file") == scoped_rel().as_posix(), f"{label}: refusal names the file")
                if malformed:
                    check(result.get("reason") == "unparseable_candidate" and "paths" not in result,
                          f"{label}: malformed refusal has a reason and no paths: {result}")
                else:
                    for path in exact:
                        check(returned == [path],
                              f"{label}: expected the complete path list [{path}], got {returned}")
                scan_result(result, label, scan)
            check(not staging.called, f"{label}: refusal precedes stage preparation")
            check((root / scoped_rel()).read_bytes() == authored.encode() and (root / page).read_bytes() == original_page,
                  f"{label}: neither file is written")
            return returned

    def edit(before, after):
        return lambda published, _authored: replace_once(published, before, after)

    # D6 guard: changes to a real 2.13.0 (unmodeled) visual are carried when the candidate parses as a
    # JSON object and keeps the real $schema bytes. Each push preserves every byte outside the change.
    width = '"width": 920.75'
    card = ledger_visual()
    card["visual"]["visualType"] = "card"
    font = ledger_visual()
    font["visual"]["objects"]["values"][0]["properties"]["fontColor"]["solid"]["color"]["expr"] = (
        ledger_literal("'#ABCDEF'")
    )
    for label, before, after, body in (
        ("height change", '"height": 300.5', '"height": 310.5', None),
        ("card width change", width, '"width": 880.25', card),
        ("fontColor Literal change", "#ABCDEF", "#FEDCBA", font),
        ("x change", '"x": 40.5', '"x": 41.5', None),
        ("expansionStates change", "private-expansion-value", "private-expansion-changed", None),
        ("readable filterConfig literal change", "'preview before ", "'preview ahead ", None),
    ):
        carried(label, before, after, body=body)

    # Refusals: an unparseable candidate, and any change to the $schema bytes.
    schema_line = f'  "$schema": "{SCOPED_SCHEMA}",\n'
    run("malformed candidate", lambda published, _: published[:-1], malformed=True)
    run("non-object candidate", lambda *_: "[]", malformed=True)
    run("duplicate $schema member", lambda published, _: published[:-1] + ', "$schema": "duplicate"}',
        malformed=True)
    run("schema relabel", edit("/2.13.0/", "/2.10.0/"), exact=("$schema",))
    run("schema removed", lambda published, _: replace_once(published, schema_line, ""), exact=("$schema",))


def generic_guard_precedence(check):
    for case in ("invalid UTF-8", "unknown token", "conflict", "Desktop open", "Desktop dirty", "pending PQ"):
        authored = visual_text(ledger_visual())
        with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
            mirror.pull(ws, project)
            published = published_visual(ws)
            path = Path(ws.mirror) / scoped_rel()
            real = root / scoped_rel()
            candidate = authored.replace('"x": 40.5', '"x": 41.5')
            kwargs = {}
            instance = None
            if case == "unknown token":
                candidate = candidate.replace('"isHidden": false', '"isHidden": "«unknown#999»"')
            if case == "conflict":
                real.write_bytes(real.read_bytes() + b"\n")
            if case in ("Desktop open", "Desktop dirty"):
                instance = {"unsaved": case == "Desktop dirty"}
                kwargs["reload"] = case == "Desktop dirty"
            if case == "pending PQ":
                write(str(Path(project.model_dir) / ".pbi/unappliedChanges.json"), "{}")
                model = Path(project.mirror_model) / "definition/tables/Ledger.tmdl"
                model.write_bytes(model.read_bytes() + b"\n")
            path.write_bytes(candidate.encode())

            def desktop_instance(_project):
                if case == "invalid UTF-8":
                    # Corrupt the bytes after mirror preflight has read the valid edit,
                    # so this exercises the strict decode of the captured candidate.
                    path.write_bytes(b"\xff")
                return instance

            before = real.read_bytes()
            real_model = Path(project.model_dir) / "definition/tables/Ledger.tmdl"
            before_model = real_model.read_bytes() if real_model.exists() else None
            with patch("pbz.mirror.desktop.find_instance", side_effect=desktop_instance), \
                    patch("pbz.mirror.shutil.copytree", wraps=shutil.copytree) as staging:
                if case == "invalid UTF-8":
                    try:
                        push_visual(ws, project)
                    except UnicodeDecodeError:
                        pass
                    else:
                        check(False, "invalid UTF-8 raises before staging")
                else:
                    expected = {"unknown token": "UNKNOWN_TOKEN", "conflict": "CONFLICT",
                                "Desktop open": "DESKTOP_OPEN", "Desktop dirty": "DESKTOP_DIRTY",
                                "pending PQ": "PENDING_PQ_CHANGES"}[case]
                    result = push_visual(ws, project, **kwargs)
                    check(result["result"] == expected, f"{case} precedes the generic guard: {result}")
                    if case == "conflict":
                        check(scoped_rel().as_posix() in result.get("files", []), "conflict names the visual")
                    if case == "unknown token":
                        check(result.get("tokens") == ["«unknown#999»"], "unknown token is reported first")
            check(not staging.called and real.read_bytes() == before, f"{case}: nothing staged or written")
            if case == "pending PQ":
                check(before_model is not None and real_model.read_bytes() == before_model,
                      "pending PQ: the real model file is not written either")
            check(json.loads(published).get("position", {}).get("x") == 40.5,
                  f"{case}: pulled 2.13.0 visual was readable")


def generic_completeness(check):
    expression = ledger_field("Account", "l")
    canary = ledger_literal(f"'{LEDGER_CANARY}'")
    conditions = {
        "decomposedIdentities sibling": {"decomposedIdentities": {
            "columns": [{"value": expression}], "values": [[ledger_literal("'other'")]],
            "Condition": {"Comparison": {"ComparisonKind": 0, "Left": expression, "Right": canary}},
        }},
        "Comparison extra operand": {"Comparison": {
            "ComparisonKind": 0, "Left": expression, "Right": ledger_literal("'other'"),
            "Expression": canary,
        }},
        "non-array In.Values": {"In": {"Expressions": [expression], "Values": canary}},
    }
    for name, condition in conditions.items():
        body = ledger_visual()
        entry = ledger_filter("Account", "'other'")
        entry["filter"]["Where"][0]["Condition"] = condition
        body["filterConfig"] = {"filters": [entry]}
        authored = visual_text(body)
        twin = twin_published({"k_tbl": authored}).get("k_tbl")
        with ledger_workspace({"k_tbl": authored}) as (_, ws, project):
            mirror.pull(ws, project)
            text = published_visual(ws)
            doc = json.loads(text)
            check(isinstance(doc.get("filterConfig"), dict), f"{name}: filterConfig stays a readable object")
            # Completeness: every literal site is treated exactly as the identical body at 2.10.0.
            check(twin is not None and token_shape(text) == token_shape(twin),
                  f"{name}: the mirror equals the 2.10.0 twin's mirror")
            check("tableEx" in text and doc.get("position", {}).get("width") == 920.75,
                  f"{name}: the rest of the visual stays readable")
            # The standard walk never visits these sites at any version, so the value stays
            # readable exactly as in the twin; the completeness claim is the twin equality above.
            check((LEDGER_CANARY in text) == (LEDGER_CANARY in (twin or "")),
                  f"{name}: skipped bound canary treated exactly as at 2.10.0")
            check(scoped_round_trip(ws, text, authored), f"{name}: bytes round-trip")


def generic_layout_and_style_edges(check):
    right = ledger_visual("right_edge", 0.5)
    right["position"]["x"] = 1280
    bottom = ledger_visual("bottom_edge", 0.5)
    bottom["position"].update(y=720, height=0.5)
    wide = visual_text(ledger_visual("bounded")).replace('"x": 40.5', '"x": 1e308').replace(
        '"width": 920.75', '"width": 1e305').replace('"height": 300.5', '"height": -1e305')
    # Keep one ordinary bound member on the bounded visual and use an empty
    # box at the edges to exercise the layout map fallback independently.
    malformed = ledger_visual()
    values = malformed["visual"]["objects"]["values"]
    values[0]["properties"]["fontColor"] = {"expr": {"Literal": "x"}}
    values.extend(["private-opaque-entry", {"properties": ["private-opaque-properties"]}])
    authored = {"k_tbl": visual_text(malformed), "right_edge": visual_text(right),
                "bottom_edge": visual_text(bottom), "bounded": wide}
    twins = twin_published(authored)
    with ledger_workspace(authored) as (_, ws, project):
        mirror.pull(ws, project)
        for name in authored:
            path = Path(ws.mirror) / scoped_rel(name)
            check(path.is_file() and name in twins
                  and token_shape(published_visual(ws, name)) == token_shape(twins[name]),
                  f"{name}: the mirror equals the 2.10.0 twin's mirror")
        text = published_visual(ws, "bounded")
        pos = json.loads(text).get("position", {})
        check(pos.get("x") == 1e308 and "1e308" in text and pos.get("width") == 1e305
              and pos.get("height") == -1e305, "the standard walk keeps every position member readable")
        page = layout.run(ws, project, page="p1", show_map=True)["pages"][0]
        rows = {row["id"]: row for row in page["visuals"]}
        check(bool(page["map"]), "2.13.0 layout produces a map")
        check(rows["bounded"]["box"] == [int(1e308), 24, int(1e305), int(-1e305)],
              "layout reads every authored position member")
        check(rows["right_edge"]["box"] == [1280, 24, 0, 300] and rows["right_edge"]["type"] == "tableEx",
              "layout lists the visual wholly beyond the right edge")
        check(rows["bottom_edge"]["box"] == [40, 720, 0, 0] and rows["bottom_edge"]["type"] == "tableEx",
              "layout lists the visual wholly beyond the bottom edge")
        text = published_visual(ws)
        for readable in ("private-opaque-entry", "private-opaque-properties", MEMBER_CANARIES[3]):
            check(readable in text, f"style fixture publishes {readable} readable")
        edge_doc = json.loads(text)
        edge_values = edge_doc.get("visual", {}).get("objects", {}).get("values")
        edge_font = None
        if isinstance(edge_values, list) and edge_values and isinstance(edge_values[0], dict):
            edge_properties = edge_values[0].get("properties")
            if isinstance(edge_properties, dict):
                edge_font = edge_properties.get("fontColor")
        check(isinstance(edge_font, dict) and isinstance(edge_font.get("expr"), dict)
              and edge_font["expr"].get("Literal") == "x",
              "style edge fixture keeps the malformed fontColor object readable")
        edge_properties = edge_values[0].get("properties") if isinstance(edge_values, list) and edge_values else None
        token_keys = [k for k in edge_properties if tokens.TOKEN_RE.fullmatch(k)] \
            if isinstance(edge_properties, dict) else []
        check(not token_keys, f"the standard walk tokenizes no property key: {token_keys}")
        check(isinstance(edge_properties, dict)
              and edge_properties.get(MEMBER_CANARIES[3]) == "private-property-value",
              "the planted property pair stays readable")
        # The two malformed entries (a non-object entry and an entry whose
        # properties is not an object) are published as authored.
        edge_entries = edge_values if isinstance(edge_values, list) else []
        check(edge_entries[1:] == ["private-opaque-entry", {"properties": ["private-opaque-properties"]}],
              f"malformed entries publish as authored: {edge_entries[1:]}")
        check(scoped_round_trip(ws, text, authored["k_tbl"]),
              "malformed visual round-trips byte-identically, malformed entries included")
        shown = scoped_style(ws, project)
        properties = shown[0]["properties"] if shown else []
        check("values.fontColor [metadata=Ledger.Variance] = (complex)" in properties,
              "style renders malformed in-vocabulary color and tolerates malformed entries")
        check(f"values.{MEMBER_CANARIES[3]} [metadata=Ledger.Variance] = (complex)" in properties,
              "style renders the planted property pair as (complex)")


def generic_text_runs(check):
    # 2.10.0 twin: the annotation spelling "textRuns" now sits in readable text, so the
    # standard walk's whole-text screen hides the query value number too ("opaque" -> True).
    for location, masked in (("opaque", True), ("role", True), ("value", True),
                             ("escaped-role", False), ("quoted-ending", True)):
        body = ledger_visual()
        query = body["visual"]["query"]
        query["value"] = "Budget 12,345 units"
        if location == "opaque":
            body["annotations"].append({"name": "textRuns", "value": "ordinary"})
        elif location in ("role", "escaped-role"):
            query["queryState"]["textRuns"] = {"projections": []}
        else:
            query["description"] = 'prefix"textRuns' if location == "quoted-ending" else "textRuns"
        authored = visual_text(body)
        if location == "escaped-role":
            authored = authored.replace('"textRuns":', r'"\u0074extRuns":')
        if location == "opaque":
            assert '"textRuns"' in authored
        with ledger_workspace({"k_tbl": authored}) as (_, ws, project):
            mirror.pull(ws, project)
            text = published_visual(ws)
            query_out = json.loads(text).get("visual", {}).get("query", {})
            check("Budget" in query_out.get("value", ""), f"{location}: textRuns test exposes the surrounding string")
            check(("12,345" not in text) == masked, f"{location}: textRuns raw-slice screening")
            check(scoped_round_trip(ws, text, authored), f"{location}: textRuns spelling round-trips")
            if location == "value":
                check(query_out.get("description") == "textRuns",
                      "value: the activating description itself stays exposed")
                check(': "textRuns"' in text, "value: published description keeps its spelling")
            if location == "quoted-ending":
                check(query_out.get("description") == 'prefix"textRuns',
                      "quoted-ending: the activating description itself stays exposed")
                check(r'prefix\"textRuns' in text,
                      "quoted-ending: published description keeps its raw spelling")
            if location in ("role", "escaped-role"):
                # The role itself is exposed under its decoded name with its
                # projections object; only its raw spelling differs.
                state = query_out.get("queryState", {})
                role = state.get("textRuns") if isinstance(state, dict) else None
                check(isinstance(role, dict) and isinstance(role.get("projections"), list),
                      f"{location}: textRuns role is exposed with its projections")
                spelling = r'"\u0074extRuns":' if location == "escaped-role" else '"textRuns":'
                check(spelling in text, f"{location}: published role keeps its raw spelling")


def generic_binding_labels(check):
    uri = "data:image/png;base64,c2NvcGVkLWJpbmRpbmctY2FuYXJ5"
    mixed = uri.replace(";base64,", ";BASE64,")
    plain = "data:text/plain,scoped-non-base64-binding"
    boundary = "q" * (298 - len("Ledger[]"))
    cases = (
        ("URI and alternate spelling", ("before " + uri + " after", plain),
         (uri, plain, "c2NvcGVkLWJpbmRpbmctY2FuYXJ5", "scoped-non-base64-binding")),
        ("uppercase marker", ("before " + mixed + " after",),
         (";BASE64,", "c2NvcGVkLWJpbmRpbmctY2FuYXJ5")),
        ("forbidden label characters", ("column»name", 'column"name'), ()),
        ("JSON escape in label", ("column\\name",), ()),
        ("matcher length boundary", (boundary,), ()),
    )
    # The third member (binding payloads the scoped fixed label kept out of token names) is not
    # asserted: the standard walk labels a bound literal token with its column name.
    for label, columns, _payloads in cases:
        body = ledger_visual()
        body["filterConfig"] = {"filters": [
            ledger_filter(column, f"'binding-sentinel-{index}'") for index, column in enumerate(columns)
        ]}
        authored = visual_text(body).replace("binding-sentinel-0", LEDGER_CANARY).replace(
            "binding-sentinel-1", r"\u0070" + LEDGER_CANARY[1:])
        with ledger_workspace({"k_tbl": authored}, sensitive=columns) as (_, ws, project):
            result = mirror.pull(ws, project)
            path = Path(ws.mirror) / scoped_rel()
            # Every case, including forbidden label characters, publishes without loss:
            # tokens._safe_label replaces «, », " and backslash in the column name with _,
            # so the token label stays inside TOKEN_RE and the file round-trips.
            check(not result["lossy_files"], f"{label}: file publishes without loss")
            if not path.is_file():
                check(False, f"{label}: visual published to the mirror")
                continue
            text = published_visual(ws)
            doc = json.loads(text)
            check(doc.get("visual", {}).get("visualType") == "tableEx", f"{label}: visual stays readable")
            check(LEDGER_CANARY not in text, f"{label}: bound canary is masked")
            config = doc.get("filterConfig")
            filters = config.get("filters", []) if isinstance(config, dict) else []
            check(len(filters) == len(columns), f"{label}: filter remains readable")
            # Tokens are defined on the raw text: a label carrying an escaped character
            # (the JSON-escape case) decodes to a character TOKEN_RE excludes, so the
            # site is checked on its raw slice, not on the decoded value.
            root = pbir.parse_json(text)
            for entry in root.get("filterConfig").get("filters").items:
                try:
                    node = entry.get("filter").get("Where").items[0].get("Condition")
                    node = node.get("In").get("Values").items[0].items[0].get("Literal").get("Value")
                    raw = text[node.start:node.end]
                    token = raw[1:-1]
                    if token.startswith("'") and token.endswith("'"):
                        token = token[1:-1]
                except (AttributeError, IndexError, TypeError):
                    token = ""
                check(bool(tokens.TOKEN_RE.fullmatch(token)),
                      f"{label}: every bound site holds a full literal token, got {token!r}")
            check(scoped_round_trip(ws, text, authored), f"{label}: reopens and round-trips byte-identically")


def generic_spelling_isolation(check):
    authored = visual_text(ledger_visual())
    legacy = authored.replace("/2.13.0/", "/2.10.0/")
    escaped = authored.replace(LEDGER_CANARY, r"\u0070" + LEDGER_CANARY[1:])
    escaped_legacy = escaped.replace("/2.13.0/", "/2.10.0/")
    with ledger_workspace({"legacy": legacy}) as (_, ws, project):
        mirror.pull(ws, project)
        legacy_control = published_visual(ws, "legacy")
        expected = replace_once(legacy, f"'{LEDGER_CANARY}'", "«Ledger[Account]#1»")
        expected = replace_once(expected, LEDGER_URI, "«payload:image#1»")
        expected = replace_once(expected, ANNOTATION_CANARY, "«pii#3»")
        check(legacy_control == expected, "2.10.0 twin-only mirror matches the base bytes")
        check(scoped_round_trip(ws, legacy_control, legacy), "2.10.0 twin-only file round-trips")
        mirror.pull(ws, project)
        check(published_visual(ws, "legacy") == legacy_control, "2.10.0 twin-only mirror stays byte-identical")

    def account_site(doc):
        node = doc
        for part in ("filterConfig", "filters", 0, "filter", "Where", 0, "Condition", "In",
                     "Values", 0, 0, "Literal", "Value"):
            if isinstance(part, int):
                if not isinstance(node, list) or len(node) <= part:
                    return None
            elif not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node

    def site_of(text):
        try:
            return account_site(json.loads(text))
        except Exception:
            return None

    def check_files(ws, project, files, *, first, second):
        result = mirror.pull(ws, project)
        check(not result["lossy_files"], f"{first} then {second}: both spellings publish")
        for name, original in files.items():
            path = Path(ws.mirror) / scoped_rel(name)
            if not path.is_file():
                check(False, f"{name}: missing visual")
                continue
            text = published_visual(ws, name)
            check("tableEx" in text and "Ledger.Variance" in text and LEDGER_CANARY not in text,
                  f"{name}: bindings readable and literal masked")
            check(scoped_round_trip(ws, text, original), f"{name}: spelling restored byte-identically")
        return {name: published_visual(ws, name) for name in files if (Path(ws.mirror) / scoped_rel(name)).is_file()}

    def normalize(text):
        return tokens.TOKEN_RE.sub(lambda m: m.group().rsplit("#", 1)[0] + "#»", text)

    # A 2.13.0 file and a 2.10.0 file in the same report round-trip independently, in either
    # name order, and the 2.13.0 file publishes exactly as its 2.10.0 twin.
    for scoped_name, legacy_name in (("a_scoped", "z_legacy"), ("z_scoped", "a_legacy")):
        files = {scoped_name: authored, legacy_name: legacy}
        with ledger_workspace(files) as (_, ws, project):
            published = check_files(ws, project, files, first=min(files), second=max(files))
            if scoped_name in published:
                check(normalize(published[scoped_name].replace("/2.13.0/", "/2.10.0/"))
                      == normalize(legacy_control),
                      f"{scoped_name}: the 2.13.0 file publishes exactly as its 2.10.0 twin")
            if legacy_name in published:
                check(normalize(published[legacy_name]) == normalize(legacy_control),
                      "2.10.0 twin content stays identical in a mixed pull")

    def check_mixed_pair(files):
        # The spellings decode to the same value, but raw spelling keys each literal token.
        # Both spellings publish and round-trip in either file order.
        with ledger_workspace(files) as (_, ws, project):
            result = mirror.pull(ws, project)
            check(not result["lossy_files"], f"{list(files)}: lossy files: {result['lossy_files']}")
            for name, source in files.items():
                path = Path(ws.mirror) / scoped_rel(name)
                if not path.is_file():
                    check(False, f"{name}: missing published visual")
                    continue
                text = published_visual(ws, name)
                check("«Ledger[Account]#" in text and "@2130" not in text,
                      f"{name}: Account literal is the standard bound token")
                check(LEDGER_CANARY not in text and (r"\u0070" + LEDGER_CANARY[1:]) not in text,
                      f"{name}: neither spelling of the canary is readable")
                check(scoped_round_trip(ws, text, source),
                      f"{name}: source spelling restored byte-identically")

    check_mixed_pair({"a_scoped": authored, "z_legacy": escaped_legacy})
    check_mixed_pair({"z_scoped": escaped, "a_legacy": legacy})

    check_mixed_pair({"a_scoped": authored, "z_scoped": escaped})
    check_mixed_pair({"a_scoped": escaped, "z_scoped": authored})

    with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
        mirror.pull(ws, project)
        first = published_visual(ws)
        check("«Ledger[Account]#" in first and "@2130" not in first,
              "first pull publishes the standard bound token")
        check(scoped_round_trip(ws, first, authored), "first pull round-trips through the reopened map")
        write(str(root / scoped_rel()), escaped)
        result = mirror.pull(ws, project)
        # The changed spelling has its own token key in the reopened map.
        check(not result["lossy_files"],
              f"second pull publishes without loss: {result['lossy_files']}")
        path = Path(ws.mirror) / scoped_rel()
        check(path.is_file(), "second pull publishes the visual to the mirror")
        if path.is_file():
            second = published_visual(ws)
            check("«Ledger[Account]#" in second and "@2130" not in second,
                  "second pull publishes the standard bound token")
            check(LEDGER_CANARY not in second and (r"\u0070" + LEDGER_CANARY[1:]) not in second,
                  "second pull masks both spellings of the canary")
            check(scoped_round_trip(ws, second, escaped),
                  "second pull restores the escaped source byte-identically")


def scoped_visual_scenarios(check):
    for scenario in (generic_read_and_width, generic_guard_refusals, generic_guard_precedence, generic_completeness,
                     generic_layout_and_style_edges, generic_text_runs, generic_binding_labels,
                     generic_spelling_isolation):
        scenario(check)


SCAN_LIMIT = 2_000_000
SCAN_FIGURES = "Totals: $1,234 and 45% and 12,345 rows and 9,876 more " * 20


def scan_policy_snapshot():
    from types import SimpleNamespace
    from pbz import scan

    with tempfile.TemporaryDirectory() as tmp:
        ws = SimpleNamespace(root=tmp)
        unreadable = Path(tmp, "unreadable.py")
        unreadable.write_text("", encoding="utf-8")

        def read(path, *args, **kwargs):
            if Path(path) == unreadable:
                raise PermissionError(path)
            return open(path, *args, **kwargs)

        with patch.object(scan, "open", read, create=True), \
                patch.object(scan.policy_mod, "load", return_value={"sensitive_hosts": ["synthetic.invalid"]}) as load:
            assert scan.scan(ws, apply=False)["skipped"] == ["unreadable.py"]
            load.assert_not_called()
            unreadable.unlink()
            assert scan.scan(ws, apply=False)["added"] == {"deny": [], "deny_scripts": []}
            load.assert_not_called()
            for i in range(100):
                Path(tmp, f"s{i}.py").write_text("print('synthetic.invalid')" if i == 0 else "pass",
                                                  encoding="utf-8")
            result = scan.scan(ws, apply=False)
            assert result == {
                "verb": "scan", "added": {"deny": [], "deny_scripts": ["s0.py"]},
                "reasons": [{"path": "s0.py", "why": "script reads data files, real definitions or a Power BI engine"}],
                "skipped": [], "walk_errors": [], "truncated_files": [], "incomplete": False,
            }, result
            load.assert_called_once_with(ws)

def scan_disclosure(check):
    """A-scan-1 / A-scan-2: scan() discloses skipped reads, walk errors and truncated reads."""
    from pbz import scan

    def run(files, label, unreadable=(), walk_error=False):
        tmp = tempfile.mkdtemp(prefix="pbzscan-")
        root = os.path.join(tmp, "ws")
        locked = []
        try:
            write(os.path.join(root, "report-figures.md"), SCAN_FIGURES)
            for name, text in files.items():
                write(os.path.join(root, name), text)
            stubbed = set()
            for name in unreadable:
                p = os.path.join(root, name)
                os.chmod(p, 0)
                locked.append(p)
                try:
                    with open(p, encoding="utf-8"):
                        pass
                    stubbed.add(os.path.normcase(os.path.abspath(p)))  # chmod ineffective (root/Windows)
                except OSError:
                    pass
            real_open, real_walk = open, os.walk

            def fake_open(path, *a, **k):
                if os.path.normcase(os.path.abspath(path)) in stubbed:
                    raise PermissionError(13, "Permission denied", path)
                return real_open(path, *a, **k)

            def fake_walk(top, topdown=True, onerror=None, followlinks=False):
                if onerror is not None:
                    onerror(PermissionError(13, "Permission denied", os.path.join(top, "locked")))
                yield from real_walk(top, topdown=topdown, followlinks=followlinks)

            with ExitStack() as stack:
                stack.enter_context(patch.object(scan, "open", fake_open, create=True))
                if walk_error:
                    stack.enter_context(patch.object(scan.os, "walk", fake_walk))
                out = scan.scan(common.Workspace(root), apply=False)
        finally:
            for p in locked:
                os.chmod(p, 0o600)
            shutil.rmtree(tmp, ignore_errors=True)
        # Control: decisions for readable files are unchanged.
        check(out["added"] == {"deny": ["report-figures.md"], "deny_scripts": []},
              f"scan {label}: decisions changed: {out['added']}")
        return out

    def disclosed(out, label, truncated=(), skipped=(), walk_errors=0):
        for k in ("incomplete", "skipped", "walk_errors", "truncated_files"):
            check(k in out, f"scan {label}: result lacks {k!r}: {sorted(out)}")
        check(sorted(out.get("truncated_files") or []) == sorted(truncated),
              f"scan {label}: truncated_files {out.get('truncated_files')!r}, expected {sorted(truncated)!r}")
        check(sorted(out.get("skipped") or []) == sorted(skipped),
              f"scan {label}: skipped {out.get('skipped')!r}, expected {sorted(skipped)!r}")
        errs = out.get("walk_errors") or []
        check(len(errs) == walk_errors and all("locked" in str(e) for e in errs),
              f"scan {label}: walk_errors {errs!r}, expected {walk_errors} entry for 'locked'")
        expect = bool(truncated or skipped or walk_errors)
        check(out.get("incomplete") is expect, f"scan {label}: incomplete {out.get('incomplete')!r}, expected {expect}")

    # Sized fixtures are built from short lines, never one giant character run: scan's NUMERIC
    # regex is pathologically slow on a 2,000,000-character unbroken word-character run at base.
    # The lines carry no digits or addresses, so the files are not data-heavy and stay readable.
    def sized(n, line):
        return (line * (n // len(line) + 1))[:n]

    ascii_line = "the quick brown fox jumps over the lazy dog again\n"
    multi_line = "é" * 99 + "\n"
    # Boundary controls: exactly 2,000,000 characters is complete; multibyte text is measured in
    # characters (multi-under is over 2,000,000 bytes but under the character limit).
    out = run({"exact.txt": sized(SCAN_LIMIT, ascii_line), "multi-exact.txt": sized(SCAN_LIMIT, multi_line),
               "multi-under.txt": sized(1_100_000, multi_line)}, "boundary")
    disclosed(out, "boundary")
    # Oversized only: one character past the limit, ASCII and multibyte.
    out = run({"big.txt": sized(SCAN_LIMIT + 1, ascii_line), "multi-big.txt": sized(SCAN_LIMIT + 1, multi_line)},
              "oversized")
    disclosed(out, "oversized", truncated=("big.txt", "multi-big.txt"))
    # Read failures in both read branches.
    out = run({"unreadable.txt": "plain words", "tool.py": "print('synthetic')\n"}, "unreadable",
              unreadable=("unreadable.txt", "tool.py"))
    disclosed(out, "unreadable", skipped=("tool.py", "unreadable.txt"))
    # Directory walk failure reported through os.walk's onerror.
    out = run({"notes.txt": "plain words"}, "walk error", walk_error=True)
    disclosed(out, "walk error", walk_errors=1)


def test_scan_disclosure():
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    scan_disclosure(check)
    assert not failures, "\n".join(failures)


def test_visual_container_2130_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    scoped_visual_scenarios(check)
    assert not failures, "\n".join(failures)


def diff_observed_scenarios(check):
    """diff(patch=True) renders the bytes classification observed and never reads a path it refused."""
    from mirror_helpers import make_project, make_workspace

    def pulled(tmp):
        ws = make_workspace(tmp)
        project = make_project(ws)
        mirror.pull(ws, project)
        return ws, project

    with tempfile.TemporaryDirectory() as tmp:  # an edit after classification is not in the patch
        ws, project = pulled(tmp)
        rel = project.name + ".SemanticModel/definition/tables/T.tmdl"
        path = Path(ws.mirror, *rel.split("/"))
        classified = b"table T\n\tmeasure M = 1\n\tmeasure ClassifiedX = 1\n"
        later = b"table T\n\tmeasure M = 1\n\tmeasure DiskY = 2\n"
        path.write_bytes(classified)
        real = mirror._mirror_changes_observed
        calls = []

        def classify_then_edit(*args, **kwargs):
            result = real(*args, **kwargs)
            calls.append(args)
            path.write_bytes(later)
            return result

        with patch("pbz.mirror._mirror_changes_observed", classify_then_edit):
            out = mirror.diff(ws, project, patch=True)
        check(len(calls) == 1 and out["changed"] == [rel],
              f"diff desync: {len(calls)} classification call(s), changed {out['changed']}")
        check("ClassifiedX" in out["patch"] and "DiskY" not in out["patch"],
              f"diff desync: patch is not the classified bytes: {out['patch']!r}")
        check(path.read_bytes() == later, "diff desync: the later edit is not on disk")

    with tempfile.TemporaryDirectory() as tmp:  # an added BOM + CRLF + non-ASCII file renders exactly
        ws, project = pulled(tmp)
        rel = project.name + ".SemanticModel/definition/tables/Added.tmdl"
        text = "table Added\r\n\tmeasure 'Café Ü' = \"naïve – ✓\"\r\n"
        Path(ws.mirror, *rel.split("/")).write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
        out = mirror.diff(ws, project, patch=True)
        added = [line[1:] for line in out["patch"].splitlines(keepends=True)
                 if line.startswith("+") and not line.startswith("+++")]
        check(out["added"] == [rel] and added == text.splitlines(keepends=True),
              f"diff added file not rendered byte-faithfully: {out['patch']!r}")

    with tempfile.TemporaryDirectory() as tmp:  # a boundary-refused manifest path is refused, never read
        ws, project = pulled(tmp)
        rel = project.name + ".SemanticModel/../Other.SemanticModel/definition/model.tmdl"
        joined = os.path.join(ws.mirror, *rel.split("/"))
        target = os.path.normpath(joined)
        write(target, "model Other\n\tculture: en-US\n")
        check(mirror._path_outside_project(joined, rel, ws, project), "diff _UNREAD: rel is not a boundary refusal")
        man = mirror.load_manifest(ws, project)
        man["files"][rel] = {"mirror": "0" * 64}
        mirror.save_manifest(ws, project, man)
        real = mirror._checked_raw
        reads = []

        def counted(path, root):
            if os.path.normpath(path) == target:
                reads.append(path)
            return real(path, root)

        with patch("pbz.mirror._checked_raw", counted):
            try:
                mirror.diff(ws, project, patch=True)
                outcome = "rendered a patch"
            except common.PbzError as e:
                outcome = (e.code, e.detail)
        check(outcome == ("RECOVERY_REQUIRED", f"{rel}: not inspected"), f"diff _UNREAD: patch=True {outcome!r}")
        check(not reads, f"diff _UNREAD: {len(reads)} read(s) of the uninspected path")
        plain = mirror.diff(ws, project)
        check(plain == {"verb": "diff", "project": project.name, "changed": [rel], "added": [], "deleted": []},
              f"diff _UNREAD: patch=False output changed: {plain}")


ZIP_MAIN13 = ["Mini.Report/.DS_Store", "Mini.Report/definition.pbir", "Mini.Report/definition/pages/p1/page.json",
              "Mini.Report/definition/pages/p1/visuals/card1/visual.json",
              "Mini.Report/definition/pages/p1/visuals/tb1/visual.json", "Mini.Report/local-notes.txt",
              "Mini.SemanticModel/.pbi/cache.abf", "Mini.SemanticModel/definition.pbism",
              "Mini.SemanticModel/definition/model.tmdl", "Mini.SemanticModel/definition/tables/Person.tmdl",
              "Mini.SemanticModel/definition/tables/Project.tmdl", "Mini.SemanticModel/pbz-project-id.json",
              "Mini.pbip"]
ZIP_MIRROR10 = ["pbz-workspace/MIRROR.md", "pbz-workspace/Mini.Report/definition.pbir",
                "pbz-workspace/Mini.Report/definition/pages/p1/page.json",
                "pbz-workspace/Mini.Report/definition/pages/p1/visuals/card1/visual.json",
                "pbz-workspace/Mini.Report/definition/pages/p1/visuals/tb1/visual.json",
                "pbz-workspace/Mini.SemanticModel/definition.pbism",
                "pbz-workspace/Mini.SemanticModel/definition/model.tmdl",
                "pbz-workspace/Mini.SemanticModel/definition/tables/Person.tmdl",
                "pbz-workspace/Mini.SemanticModel/definition/tables/Project.tmdl",
                "pbz-workspace/handoffs/packet.md"]
ZIP_OTHER_SOURCES = ["Mini.pbip", "Mini.SemanticModel/definition.pbism", "Mini.SemanticModel/definition/model.tmdl",
                     "Mini.SemanticModel/definition/tables/Person.tmdl",
                     "Mini.SemanticModel/definition/tables/Project.tmdl", "Mini.Report/definition.pbir",
                     "Mini.Report/definition/pages/p1/page.json",
                     "Mini.Report/definition/pages/p1/visuals/card1/visual.json",
                     "Mini.Report/definition/pages/p1/visuals/tb1/visual.json"]


def zip_scenarios(check):
    """pbz zip: archive the real dashboard tree or the mirror, never pbz state or the private store."""
    try:
        from pbz import cli, mcp, zipdash
    except ImportError as e:
        check(False, f"zip: pbz.zipdash must exist ({e})")
        return

    MAIN13, MIRROR10 = list(ZIP_MAIN13), list(ZIP_MIRROR10)
    MAIN_ZIP, MIRROR_ZIP = "Mini-main.zip", "Mini-mirror.zip"
    PARTIAL = ("FAILED", "zip incomplete: main archive written (Mini-main.zip); mirror archive failed")
    LINK_ERR = ("UNSAFE_PATH", "refusing to write through a link")
    PROTECTED = ("REFUSED", "zip destination is inside a protected tree")
    NO_MIRROR = ("NO_MIRROR", "no mirror for project Mini; run pbz pull first")
    MIRROR_FAILED = ("FAILED", "zip failed for target mirror")
    MAIN_FAILED = ("FAILED", "zip failed for target main")

    tmp = tempfile.mkdtemp(prefix="pbzzip-")
    root = os.path.join(tmp, "ws")
    build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    write(os.path.join(root, "Mini.SemanticModel", "pbz-project-id.json"),
          json.dumps({"project": "11111111-2222-3333-4444-555555555555"}))
    write(os.path.join(root, "Mini.Report", "local-notes.txt"), "local notes\n")
    write(os.path.join(root, "Mini.Report", ".DS_Store"), "junk")
    write(os.path.join(root, "pbz-workspace", "handoffs", "packet.md"), "packet\n")
    write(os.path.join(root, ".pbz", "push-log.jsonl"), "STATE_CANARY")
    write(os.path.join(root, ".pbz", "handoff.json"), "STATE_CANARY")
    write(os.path.join(ws.private, "canary.txt"), "PRIVATE_CANARY")

    def symlinks_work():
        probe = os.path.join(tmp, "symlink-probe")
        try:
            os.symlink(tmp, probe)
        except (OSError, NotImplementedError):
            return False
        os.remove(probe)
        return True

    SYMLINKS = symlinks_work()
    FIFOS = hasattr(os, "mkfifo")
    LOCKABLE = os.name == "posix" and os.geteuid() != 0

    def err_of(fn):
        try:
            fn()
        except common.PbzError as e:
            return (e.code, e.detail)
        return None

    def snap_all():
        return read_tree(root), read_tree(ws.private)

    def disk(base, name):
        return os.path.join(base, *name.split("/"))

    def member_bytes(names):
        out = {}
        for name in names:
            with open(disk(root, name), "rb") as f:
                out[name] = f.read()
        return out

    def read_bytes(path):
        with open(path, "rb") as f:
            return f.read()

    def dos_time(path):
        exp = list(time.localtime(os.path.getmtime(path))[:6])
        exp[5] -= exp[5] % 2
        return tuple(exp)

    def check_archive(path, expected_names, expected_bytes, label):
        try:
            zf = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile) as e:
            check(False, f"{label}: archive is not a readable zip ({e})")
            return
        with zf:
            names = zf.namelist()
            check(names == expected_names, f"{label}: members {names}, expected {expected_names}")
            for name in expected_names:
                if name not in names:
                    continue
                info = zf.getinfo(name)
                check(zf.read(name) == expected_bytes[name], f"{label}: bytes of {name} differ")
                check(info.compress_type == zipfile.ZIP_DEFLATED, f"{label}: {name} is not deflated")
                check(info.date_time == dos_time(disk(root, name)),
                      f"{label}: {name} date_time {info.date_time}, expected {dos_time(disk(root, name))}")

    def check_no_canary(path, label):
        try:
            with zipfile.ZipFile(path) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
        except (OSError, zipfile.BadZipFile) as e:
            check(False, f"{label}: archive is not a readable zip ({e})")
            return
        check(b"STATE_CANARY" not in blob and b"PRIVATE_CANARY" not in blob,
              f"{label}: archive holds pbz state or private store bytes")

    def check_record(rec, target, dest, archive_name, expected_names, expected_bytes, label):
        check(rec.get("target") == target, f"{label}: record target {rec.get('target')!r}")
        check(rec.get("file") == os.path.join(dest, archive_name), f"{label}: record file {rec.get('file')!r}")
        check(rec.get("files") == len(expected_names), f"{label}: record files {rec.get('files')!r}")
        check(rec.get("bytes") == sum(len(b) for b in expected_bytes.values()),
              f"{label}: record bytes {rec.get('bytes')!r}")
        path = rec.get("file")
        digest = hashlib.sha256(read_bytes(path)).hexdigest() if isinstance(path, str) and os.path.isfile(path) else None
        check(digest is not None and rec.get("sha256") == digest, f"{label}: record sha256 {rec.get('sha256')!r}")

    def dest_for(name):
        return tempfile.mkdtemp(prefix=name + "-", dir=tmp)

    def run(target, out, force=False, w=None, p=None):
        return zipdash.run(w or ws, p or project, target, out, force)

    def zipped(label, target, out, force=False, w=None, p=None, count=1):
        """A run expected to succeed: a PbzError is recorded as a failure instead of aborting the suite."""
        try:
            r = run(target, out, force, w, p)
        except common.PbzError as e:
            check(False, f"{label}: unexpected error {e.code}: {e.detail}")
            return None
        ok = (isinstance(r, dict) and r.get("verb") == "zip" and r.get("project") == "Mini"
              and r.get("result") == "ZIPPED" and isinstance(r.get("archives"), list)
              and len(r["archives"]) == count)
        check(ok, f"{label}: result {r}")
        return r if ok else None

    def temps(d):
        return [n for n in os.listdir(d) if ".tmp-" in n]

    def mirror_temps(d):
        return [n for n in os.listdir(d) if n.startswith(".Mini-mirror.zip.tmp-") and n.endswith(".zip")]

    @contextmanager
    def patched(name, value):
        orig = getattr(zipdash, name)
        setattr(zipdash, name, value)
        try:
            yield orig
        finally:
            setattr(zipdash, name, orig)

    def make_ws(pull=True):
        base = tempfile.mkdtemp(prefix="ws-", dir=tmp)
        r2 = os.path.join(base, "ws")
        build(r2)
        w2 = common.Workspace(r2)
        w2.private = os.path.join(base, "private")
        p2 = w2.project()
        if pull:
            mirror.pull(w2, p2)
        return base, r2, w2, p2

    main_bytes = member_bytes(MAIN13)
    mirror_bytes = member_bytes(MIRROR10)
    try:
        # Case 1: main archive.
        dest = os.path.join(tmp, "out")
        os.makedirs(dest)
        r = zipped("zip case1", "main", dest)
        final = os.path.join(dest, MAIN_ZIP)
        check_archive(final, MAIN13, main_bytes, "zip case1")
        if r:
            check_record(r["archives"][0], "main", dest, MAIN_ZIP, MAIN13, main_bytes, "zip case1")
        check_no_canary(final, "zip case1")

        # Case 2: mirror archive.
        d2 = dest_for("case2")
        r = zipped("zip case2", "mirror", d2)
        final = os.path.join(d2, MIRROR_ZIP)
        check_archive(final, MIRROR10, mirror_bytes, "zip case2")
        if r:
            check_record(r["archives"][0], "mirror", d2, MIRROR_ZIP, MIRROR10, mirror_bytes, "zip case2")
        check_no_canary(final, "zip case2")

        # Case 3: both, main then mirror.
        d3 = dest_for("case3")
        r = zipped("zip case3", "both", d3, count=2)
        check_archive(os.path.join(d3, MAIN_ZIP), MAIN13, main_bytes, "zip case3 main")
        check_archive(os.path.join(d3, MIRROR_ZIP), MIRROR10, mirror_bytes, "zip case3 mirror")
        if r:
            check_record(r["archives"][0], "main", d3, MAIN_ZIP, MAIN13, main_bytes, "zip case3 main")
            check_record(r["archives"][1], "mirror", d3, MIRROR_ZIP, MIRROR10, mirror_bytes, "zip case3 mirror")
        check_no_canary(os.path.join(d3, MAIN_ZIP), "zip case3 main")
        check_no_canary(os.path.join(d3, MIRROR_ZIP), "zip case3 mirror")

        # Case 4: a second project in the same root.
        for name in ZIP_OTHER_SOURCES:
            parts = ["Other." + c[len("Mini."):] if c.startswith("Mini.") else c for c in name.split("/")]
            target = os.path.join(root, *parts)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(disk(root, name), target)
        other = ws.project("Other")
        mirror.pull(ws, other)
        OTHER8 = [n.replace("/Mini.", "/Other.") for n in MIRROR10 if "/Mini." in n]
        mirror_all = sorted(MIRROR10 + OTHER8)
        mirror_all_bytes = member_bytes(mirror_all)
        d4 = dest_for("case4")
        zipped("zip case4 mirror", "mirror", d4)
        check_archive(os.path.join(d4, MIRROR_ZIP), mirror_all, mirror_all_bytes, "zip case4 mirror")
        d4m = dest_for("case4main")
        zipped("zip case4 main", "main", d4m)
        check_archive(os.path.join(d4m, MAIN_ZIP), MAIN13, main_bytes, "zip case4 main")

        # Case 5: overwrite needs --force.
        d5 = dest_for("case5")
        zipped("zip case5 first", "main", d5)
        final = os.path.join(d5, MAIN_ZIP)
        first = read_bytes(final) if os.path.isfile(final) else None
        notes = os.path.join(root, "Mini.Report", "local-notes.txt")
        write(notes, "local notes v2\n")
        try:
            before = snap_all()
            err = err_of(lambda: run("main", d5))
            check(snap_all() == before, "zip case5 no-force: workspace or private store changed")
            check(err == ("BAD_REQUEST", "archive already exists: Mini-main.zip"), f"zip case5: no-force {err}")
            check(first is not None and read_bytes(final) == first, "zip case5: refused overwrite changed the archive")
            zipped("zip case5 force", "main", d5, force=True)
            try:
                with zipfile.ZipFile(final) as zf:
                    got = zf.read("Mini.Report/local-notes.txt")
            except (OSError, KeyError, zipfile.BadZipFile) as e:
                got = repr(e)
            check(got == b"local notes v2\n", f"zip case5: forced archive holds {got!r}")
        finally:
            write(notes, "local notes\n")

        # Case 6: the mirror target needs a pulled mirror with a valid manifest.
        for label, mutate in (("never pulled", None), ("manifest removed", "remove")):
            _b, _r2, w2, p2 = make_ws(pull=mutate is not None)
            if mutate:
                os.remove(os.path.join(w2.private, "manifest-Mini.json"))
            d = dest_for("case6")
            err = err_of(lambda: run("mirror", d, w=w2, p=p2))
            check(err == NO_MIRROR, f"zip case6 {label}: {err}")
            check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), f"zip case6 {label}: an archive was created")
        man = os.path.join(ws.private, "manifest-Mini.json")
        os.rename(man, man + ".aside")
        try:
            check(os.path.isfile(os.path.join(ws.private, "manifest-Other.json")),
                  "zip case6 other manifest: Other's manifest exists")
            d = dest_for("case6c")
            err = err_of(lambda: run("mirror", d))
            check(err == NO_MIRROR, f"zip case6 other manifest: {err}")
            check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case6 other manifest: an archive was created")
        finally:
            os.rename(man + ".aside", man)
        original_manifest = read_bytes(man)
        for text, expected in (("{not json", MIRROR_FAILED), ("[1, 2]", MIRROR_FAILED), ("{}", NO_MIRROR)):
            try:
                with open(man, "wb") as f:
                    f.write(text.encode())
                d = dest_for("case6m")
                err = err_of(lambda: run("mirror", d))
                check(err == expected, f"zip case6 manifest {text!r}: {err}")
                check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), f"zip case6 manifest {text!r}: an archive was created")
            finally:
                with open(man, "wb") as f:
                    f.write(original_manifest)

        # Case 7: missing project files.
        for label, rel in (("report removed", "Mini.Report"), ("pbip removed", "Mini.pbip")):
            _b, r2, w2, p2 = make_ws(pull=False)
            gone = os.path.join(r2, rel)
            if os.path.isdir(gone):
                shutil.rmtree(gone)
            else:
                os.remove(gone)
            d = dest_for("case7")
            err = err_of(lambda: run("main", d, w=w2, p=p2))
            check(err == ("NOT_FOUND", "project file not found: Mini"), f"zip case7 {label}: {err}")
            check(not os.path.lexists(os.path.join(d, MAIN_ZIP)), f"zip case7 {label}: an archive was created")

        # Case 8: destination matrix.
        def attempt(out, target="main"):
            return err_of(lambda: zipdash.run(ws, project, target, out, False))

        for target in ("main", "both"):
            err = attempt(None, target)
            check(err == ("BAD_REQUEST", f"zip target {target} requires --out"), f"zip case8 no out {target}: {err}")
        missing = os.path.join(tmp, "no-such-dir")
        err = attempt(missing)
        check(err == ("NOT_FOUND", f"zip destination not found: {missing}"), f"zip case8 missing dest: {err}")
        plain = os.path.join(tmp, "plain-file")
        write(plain, "x")
        err = attempt(plain)
        check(err == ("BAD_REQUEST", f"zip destination is not a directory: {plain}"), f"zip case8 file dest: {err}")
        protected_subdirs = (os.path.join(root, ".pbz", "sub"), os.path.join(ws.private, "sub"))
        for sub in protected_subdirs:
            os.makedirs(sub, exist_ok=True)
        for out in (os.path.join(root, "Mini.SemanticModel", "definition"), os.path.join(root, "Mini.Report", "definition"),
                    os.path.join(root, "pbz-workspace", "Mini.Report"), os.path.join(root, ".pbz"), ws.private,
                    os.path.join(root, "Other.SemanticModel", "definition"),
                    os.path.join(root, "Other.Report", "definition"), os.path.join(root, "Mini.SemanticModel"),
                    os.path.join(root, "pbz-workspace")) + protected_subdirs:
            before = set(os.listdir(out))
            err = attempt(out)
            check(err == PROTECTED, f"zip case8 protected {out}: {err}")
            check(set(os.listdir(out)) == before, f"zip case8 protected {out}: something was written")
        if SYMLINKS:
            link = os.path.join(root, "linkdir")
            os.symlink(dest_for("case8ext"), link)
            try:
                err = attempt(os.path.join(link, "sub"))
                check(err == LINK_ERR, f"zip case8 symlink below root: {err}")
            finally:
                os.remove(link)
            dangling = os.path.join(tmp, "dangling")
            os.symlink(os.path.join(tmp, "nowhere"), dangling)
            err = attempt(dangling)
            check(err == LINK_ERR, f"zip case8 dangling dest: {err}")
            ext = dest_for("case8anc")
            os.symlink(ws.mirror, os.path.join(ext, "m"))
            err = attempt(os.path.join(ext, "m", "handoffs"))
            check(err == PROTECTED, f"zip case8 symlinked ancestor into mirror: {err}")
        leaf_err = ("REFUSED", "refusing to overwrite a linked or non-regular archive: Mini-main.zip")
        leaves = []
        if SYMLINKS:
            leaves += ["symlink", "dangling"]
        leaves.append("directory")
        if FIFOS:
            leaves.append("fifo")
        for kind in leaves:
            d = dest_for("case8leaf")
            leaf = os.path.join(d, MAIN_ZIP)
            pointee = None
            if kind == "symlink":
                pointee = os.path.join(dest_for("case8pointee"), "known.bin")
                with open(pointee, "wb") as f:
                    f.write(b"KNOWN")
                os.symlink(pointee, leaf)
            elif kind == "dangling":
                os.symlink(os.path.join(d, "nowhere"), leaf)
            elif kind == "directory":
                os.mkdir(leaf)
            else:
                os.mkfifo(leaf)
            st = os.lstat(leaf)
            link_to = os.readlink(leaf) if os.path.islink(leaf) else None
            for force in (False, True):
                err = err_of(lambda: run("main", d, force))
                check(err == leaf_err, f"zip case8 leaf {kind} force={force}: {err}")
            now = os.lstat(leaf) if os.path.lexists(leaf) else None
            check(now is not None and (now.st_mode, now.st_ino) == (st.st_mode, st.st_ino),
                  f"zip case8 leaf {kind}: leaf object changed")
            if link_to is not None:
                check(os.path.islink(leaf) and os.readlink(leaf) == link_to, f"zip case8 leaf {kind}: link target changed")
            if pointee:
                check(read_bytes(pointee) == b"KNOWN", f"zip case8 leaf {kind}: pointee bytes changed")
            if kind == "directory":
                check(os.path.isdir(leaf) and not os.path.islink(leaf), "zip case8 leaf directory: no longer a directory")

        # Case 9: source links and non-regular files, each in a fresh workspace.
        def expect_unsafe(label, w2, p2, target="main"):
            d = dest_for("case9")
            err = err_of(lambda: run(target, d, w=w2, p=p2))
            check(err == LINK_ERR, f"zip case9 {label}: {err}")
            check(not os.path.lexists(os.path.join(d, MAIN_ZIP if target == "main" else MIRROR_ZIP)),
                  f"zip case9 {label}: an archive was published")

        if SYMLINKS:
            base, r2, w2, p2 = make_ws(pull=False)
            pbip = os.path.join(r2, "Mini.pbip")
            copy = os.path.join(base, "copy-of.pbip")
            shutil.copyfile(pbip, copy)
            os.remove(pbip)
            os.symlink(copy, pbip)
            expect_unsafe("pbip symlink", w2, p2)

            base, r2, w2, p2 = make_ws(pull=False)
            pbip = os.path.join(r2, "Mini.pbip")
            os.remove(pbip)
            os.symlink(os.path.join(base, "missing.pbip"), pbip)
            expect_unsafe("pbip dangling symlink", w2, p2)

            _b, r2, w2, p2 = make_ws(pull=False)
            os.symlink(os.path.join(r2, "Mini.SemanticModel", "definition", "model.tmdl"),
                       os.path.join(r2, "Mini.Report", "definition", "extra.tmdl"))
            expect_unsafe("symlink in report tree", w2, p2)

            _b, r2, w2, p2 = make_ws()
            mdef = os.path.join(w2.mirror, "Mini.SemanticModel", "definition")
            os.symlink(os.path.join(mdef, "model.tmdl"), os.path.join(mdef, "link.tmdl"))
            expect_unsafe("symlink in mirror tree", w2, p2, "mirror")

            base, r2, w2, p2 = make_ws()
            os.rename(w2.mirror, os.path.join(base, "mirror-aside"))
            shutil.copytree(os.path.join(base, "mirror-aside"), os.path.join(base, "mirror-copy"))
            os.symlink(os.path.join(base, "mirror-copy"), w2.mirror)
            expect_unsafe("mirror root symlink", w2, p2, "mirror")

        _b, r2, w2, p2 = make_ws()
        mdef = os.path.join(w2.mirror, "Mini.SemanticModel", "definition")
        try:
            os.link(os.path.join(mdef, "model.tmdl"), os.path.join(mdef, "model-hard.tmdl"))
            hardlinked = True
        except (OSError, AttributeError, NotImplementedError):
            hardlinked = False
        if hardlinked:
            expect_unsafe("hard link in mirror tree", w2, p2, "mirror")

        if FIFOS:
            _b, r2, w2, p2 = make_ws(pull=False)
            os.mkfifo(os.path.join(r2, "Mini.Report", "definition", "pipe.json"))
            expect_unsafe("fifo in report tree", w2, p2)

        if LOCKABLE:
            _b, r2, w2, p2 = make_ws(pull=False)
            locked = os.path.join(r2, "Mini.Report", "definition", "locked")
            write(os.path.join(locked, "inner.json"), "{}")
            os.chmod(locked, 0)
            try:
                d = dest_for("case9")
                err = err_of(lambda: run("main", d, w=w2, p=p2))
                check(err == ("REFUSED", "a directory could not be listed"), f"zip case9 unlistable dir: {err}")
                check(not os.path.lexists(os.path.join(d, MAIN_ZIP)), "zip case9 unlistable dir: archive published")
            finally:
                os.chmod(locked, 0o755)

            _b, r2, w2, p2 = make_ws(pull=False)
            unreadable = os.path.join(r2, "Mini.Report", "definition", "pages", "p1", "page.json")
            os.chmod(unreadable, 0)
            try:
                d = dest_for("case9")
                err = err_of(lambda: run("main", d, w=w2, p=p2))
                check(err == MAIN_FAILED, f"zip case9 unreadable member: {err}")
                check(not os.path.lexists(os.path.join(d, MAIN_ZIP)), "zip case9 unreadable member: archive published")
            finally:
                os.chmod(unreadable, 0o644)

        def date_case(label, rel, year, out_of_range):
            """An out-of-range member mtime is refused in preflight: no temp, no archive, no overwrite."""
            _b, r2, w2, p2 = make_ws(pull=False)
            existing = dest_for("case9existing")
            if not zipped(f"zip case9 {label} existing archive", "main", existing, w=w2, p=p2):
                return
            existing_zip = os.path.join(existing, MAIN_ZIP)
            prior = read_bytes(existing_zip)
            src = os.path.join(r2, *rel.split("/"))
            st = os.stat(src)
            try:
                os.utime(src, (st.st_atime, time.mktime((year, 1, 1, 0, 0, 0, 0, 0, -1))))
            except (OverflowError, OSError, ValueError):
                return
            try:
                try:
                    kept = time.localtime(os.stat(src).st_mtime).tm_year
                except (OverflowError, OSError, ValueError):
                    return
                if not out_of_range(kept):
                    return
                d = dest_for("case9date")
                orig_mkstemp = zipdash.mkstemp
                temps_made = [0]

                def counting_mkstemp(*a, **k):
                    temps_made[0] += 1
                    return orig_mkstemp(*a, **k)

                with patched("mkstemp", counting_mkstemp):
                    err = err_of(lambda: run("main", d, w=w2, p=p2))
                check(err == MAIN_FAILED, f"zip case9 {label} mtime: {err}")
                check(temps_made[0] == 0, f"zip case9 {label} mtime: {temps_made[0]} temp(s) created before refusal")
                check(os.listdir(d) == [], f"zip case9 {label} mtime: dest holds {os.listdir(d)}")
                err = err_of(lambda: run("main", existing, True, w=w2, p=p2))
                check(err == MAIN_FAILED, f"zip case9 {label} mtime force: {err}")
                check(read_bytes(existing_zip) == prior, f"zip case9 {label} mtime force: existing archive changed")
                check(os.listdir(existing) == [MAIN_ZIP],
                      f"zip case9 {label} mtime force: dest holds {os.listdir(existing)}")
            finally:
                os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns))

        date_case("1975", "Mini.Report/definition.pbir", 1975, lambda y: y < 1980)
        date_case("2108", "Mini.pbip", 2108, lambda y: y > 2107)

        # Case 10: swaps between phases.
        orig_build = zipdash._build_one
        if SYMLINKS:
            d = dest_for("case10a")
            aside = d + "-aside"
            mirror_before = read_tree(ws.mirror)

            def swap_dest(target, *a, **k):
                if not os.path.islink(d):
                    os.rename(d, aside)
                    os.symlink(ws.mirror, d)
                return orig_build(target, *a, **k)

            try:
                with patched("_build_one", swap_dest):
                    err = err_of(lambda: run("mirror", d))
                check(err == LINK_ERR, f"zip case10a destination swap: {err}")
                check(read_tree(ws.mirror) == mirror_before, "zip case10a: the mirror tree changed")
                left = read_tree(aside) if os.path.isdir(aside) else {}
                check(left == {}, f"zip case10a: aside dir holds {sorted(left)}")
            finally:
                if os.path.islink(d):
                    os.remove(d)
                if os.path.isdir(aside):
                    os.rename(aside, d)

            d = dest_for("case10b")
            mirror_aside = ws.mirror + "-aside"
            decoy = dest_for("case10decoy")

            def swap_mirror(target, *a, **k):
                if not os.path.islink(ws.mirror):
                    os.rename(ws.mirror, mirror_aside)
                    os.symlink(decoy, ws.mirror)
                return orig_build(target, *a, **k)

            try:
                with patched("_build_one", swap_mirror):
                    err = err_of(lambda: run("mirror", d))
                check(err == LINK_ERR, f"zip case10b mirror-root swap: {err}")
                check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case10b: an archive was published")
            finally:
                if os.path.islink(ws.mirror):
                    os.remove(ws.mirror)
                if os.path.isdir(mirror_aside):
                    os.rename(mirror_aside, ws.mirror)

            d = dest_for("case10c")
            aside = d + "-aside"
            orig_sha = zipdash._sha256_of
            sentinel = []

            def swap_at_publish(path, *a, **k):
                if sentinel:
                    return orig_sha(path, *a, **k)
                digest = orig_sha(path, *a, **k)
                os.rename(d, aside)
                os.symlink(ws.mirror, d)
                planted = os.path.join(ws.mirror, os.path.basename(path))
                with open(planted, "wb") as f:
                    f.write(b"UNOWNED")
                sentinel.append(planted)
                return digest

            mirror_before = read_tree(ws.mirror)
            try:
                with patched("_sha256_of", swap_at_publish):
                    err = err_of(lambda: run("mirror", d))
                check(err == LINK_ERR, f"zip case10c publish-time swap: {err}")
                expected_mirror = dict(mirror_before)
                if sentinel:
                    expected_mirror[os.path.relpath(sentinel[0], ws.mirror)] = b"UNOWNED"
                mirror_after = read_tree(ws.mirror)
                check(bool(sentinel) and mirror_after == expected_mirror,
                      f"zip case10c: mirror changed beyond the sentinel: "
                      f"{sorted(set(mirror_after) ^ set(expected_mirror))}")
                left = mirror_temps(aside) if os.path.isdir(aside) else []
                check(len(left) == 1, f"zip case10c: aside temps {left}")
                if len(left) == 1:
                    try:
                        with zipfile.ZipFile(os.path.join(aside, left[0])) as zf:
                            names = zf.namelist()
                            got = {n: zf.read(n) for n in names}
                    except (OSError, zipfile.BadZipFile) as e:
                        names, got = repr(e), {}
                    # Case 4 added Other to the same mirror, so the mirror archive now holds both projects.
                    check(names == mirror_all, f"zip case10c: temp members {names}")
                    bad = [n for n in mirror_all if got.get(n) != mirror_all_bytes[n]]
                    check(bad == [], f"zip case10c: temp member bytes differ for {bad}")
                check(bool(sentinel) and os.path.isfile(sentinel[0]) and read_bytes(sentinel[0]) == b"UNOWNED",
                      "zip case10c: cleanup removed an unowned file in the mirror")
            finally:
                for planted in sentinel:
                    if os.path.lexists(planted):
                        os.remove(planted)
                if os.path.islink(d):
                    os.remove(d)
                if os.path.isdir(aside):
                    for n in os.listdir(aside):
                        os.remove(os.path.join(aside, n))
                    os.rename(aside, d)

            d = dest_for("case10d")
            report = os.path.join(root, "Mini.Report")
            report_aside = report + "-aside"
            decoy = dest_for("case10decoy")

            def swap_report(target, *a, **k):
                if not os.path.islink(report):
                    os.rename(report, report_aside)
                    os.symlink(decoy, report)
                return orig_build(target, *a, **k)

            try:
                with patched("_build_one", swap_report):
                    err = err_of(lambda: run("main", d))
                check(err == LINK_ERR, f"zip case10d report-root swap: {err}")
                check(os.listdir(d) == [], f"zip case10d: dest holds {os.listdir(d)}")
            finally:
                if os.path.islink(report):
                    os.remove(report)
                if os.path.isdir(report_aside):
                    os.rename(report_aside, report)

        # Case 11: build and publish boundaries.
        orig_link = zipdash.link
        orig_replace = zipdash.replace
        orig_read = zipdash.read_checked
        orig_fstat = zipdash.fstat

        d = dest_for("case11a")

        def competitor_link(src, dst):
            with open(dst, "wb") as f:
                f.write(b"COMPETITOR")
            return orig_link(src, dst)

        with patched("link", competitor_link):
            err = err_of(lambda: run("mirror", d))
        check(err == ("BAD_REQUEST", "archive already exists: Mini-mirror.zip"), f"zip case11a link collision: {err}")
        final = os.path.join(d, MIRROR_ZIP)
        check(os.path.isfile(final) and read_bytes(final) == b"COMPETITOR", "zip case11a: competitor file replaced")
        check(temps(d) == [], f"zip case11a: temp left {temps(d)}")

        d = dest_for("case11b")
        finals = [os.path.join(d, MAIN_ZIP), os.path.join(d, MIRROR_ZIP)]
        prior = [b"PRIOR MAIN SENTINEL", b"PRIOR MIRROR SENTINEL"]
        for f, data in zip(finals, prior):
            with open(f, "wb") as fh:
                fh.write(data)
        mirror_prefix = os.path.abspath(ws.mirror) + os.sep
        publish_calls = [0]

        def fail_mirror_read(path, *a, **k):
            if os.path.abspath(path).startswith(mirror_prefix):
                raise OSError("injected")
            return orig_read(path, *a, **k)

        def counting_link(*a, **k):
            publish_calls[0] += 1
            return orig_link(*a, **k)

        def counting_replace(*a, **k):
            publish_calls[0] += 1
            return orig_replace(*a, **k)

        with patched("read_checked", fail_mirror_read), patched("link", counting_link), \
                patched("replace", counting_replace):
            before = snap_all()
            err = err_of(lambda: run("both", d, True))
            check(snap_all() == before, "zip case11b: workspace or private store changed")
        check(err == MIRROR_FAILED, f"zip case11b second-build failure: {err}")
        check(publish_calls[0] == 0, "zip case11b: a publish seam was called before both builds finished")
        check(None not in prior and [read_bytes(f) for f in finals] == prior, "zip case11b: an existing archive changed")
        check(temps(d) == [], f"zip case11b: temp left {temps(d)}")

        def raise_oserror(*a, **k):
            raise OSError("injected")

        d = dest_for("case11c")
        with patched("fsync", raise_oserror):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case11c fsync failure: {err}")
        check(os.listdir(d) == [], f"zip case11c: dest holds {os.listdir(d)}")

        d = dest_for("case11d")
        zipped("zip case11d first", "mirror", d)
        final = os.path.join(d, MIRROR_ZIP)
        prior = read_bytes(final) if os.path.isfile(final) else None
        with patched("replace", raise_oserror):
            err = err_of(lambda: run("mirror", d, True))
        check(err == MIRROR_FAILED, f"zip case11d force-publish failure: {err}")
        check(prior is not None and read_bytes(final) == prior, "zip case11d: existing archive changed")

        class BrokenZip:
            def __init__(self, *a, **k):
                pass

            def writestr(self, *a, **k):
                raise OSError("injected")

            def open(self, *a, **k):
                raise OSError("injected")

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        d = dest_for("case11e")
        with patched("ZipFile", BrokenZip):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case11e write failure: {err}")
        check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case11e: an archive was published")

        d = dest_for("case11f")
        fstat_calls = []

        def fstat_fails_once(*a, **k):
            fstat_calls.append(a)
            if len(fstat_calls) == 1:
                raise OSError("injected")
            return orig_fstat(*a, **k)

        with patched("fstat", fstat_fails_once):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case11f temp-identity failure: {err}")
        check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case11f: an archive was published")
        # On Linux the discard's fallback identity matches lstat, so the temp must be removed;
        # elsewhere an empty temp may remain.
        expect_no_residue = os.path.isdir("/proc/self/fd")
        residue = os.listdir(d)
        if expect_no_residue:
            check(residue == [], f"zip case11f: residue {residue}")
        else:
            allowed = [n for n in residue if n in mirror_temps(d) and os.path.getsize(os.path.join(d, n)) == 0]
            check(residue == allowed, f"zip case11f: non-empty or non-temp residue {residue}")
            for n in allowed:
                os.remove(os.path.join(d, n))

        d = dest_for("case11g")

        def read_refused(*a, **k):
            raise common.PbzError("UNSAFE_PATH", "refusing to write through a link")

        with patched("read_checked", read_refused):
            err = err_of(lambda: run("mirror", d))
        check(err == LINK_ERR, f"zip case11g helper error propagation: {err}")
        check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case11g: an archive was published")

        d = dest_for("case11h")

        def no_hard_links(*a, **k):
            raise OSError("no hard links")

        with patched("link", no_hard_links):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case11h no-hardlink filesystem: {err}")
        check(not os.path.lexists(os.path.join(d, MIRROR_ZIP)), "zip case11h: an archive was published")
        check(temps(d) == [], f"zip case11h: temp left {temps(d)}")

        d = dest_for("case11i")
        with patched("mkstemp", raise_oserror):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case11i temp-creation failure: {err}")
        check(os.listdir(d) == [], f"zip case11i: dest holds {os.listdir(d)}")

        d = dest_for("case11j")
        link_calls = []

        def link_fails_once(src, dst):
            link_calls.append(dst)
            if len(link_calls) == 1:
                raise OSError("injected")
            return orig_link(src, dst)

        with patched("link", link_fails_once):
            err = err_of(lambda: run("both", d))
        check(err == ("FAILED", "zip failed for target main"), f"zip case11j first-publish failure: {err}")
        check(not os.path.lexists(os.path.join(d, MAIN_ZIP)) and not os.path.lexists(os.path.join(d, MIRROR_ZIP)),
              f"zip case11j: something was published: {os.listdir(d)}")
        check(temps(d) == [], f"zip case11j: temp left {temps(d)}")

        # Case 12: partial completion of "both".
        d = dest_for("case12a")
        zipped("zip case12a first", "mirror", d)
        final = os.path.join(d, MIRROR_ZIP)
        prior = read_bytes(final) if os.path.isfile(final) else None
        replace_calls = []

        def replace_fails_second(*a, **k):
            replace_calls.append(a)
            if len(replace_calls) == 2:
                raise OSError("injected")
            return orig_replace(*a, **k)

        before = snap_all()
        with patched("replace", replace_fails_second):
            err = err_of(lambda: run("both", d, True))
        check(snap_all() == before, "zip case12a: workspace or private store changed")
        check(err == PARTIAL, f"zip case12a partial: {err}")
        check_archive(os.path.join(d, MAIN_ZIP), MAIN13, main_bytes, "zip case12a main")
        check(prior is not None and read_bytes(final) == prior, "zip case12a: the old mirror archive changed")

        d = dest_for("case12b")
        blocker = os.path.join(d, MIRROR_ZIP)
        blocked = []

        def block_then(orig):
            def seam(*a, **k):
                if not blocked:
                    os.mkdir(blocker)
                    blocked.append(blocker)
                return orig(*a, **k)
            return seam

        try:
            with patched("link", block_then(orig_link)), patched("replace", block_then(orig_replace)):
                err = err_of(lambda: run("both", d))
            check(err == PARTIAL, f"zip case12b partial: {err}")
            check_archive(os.path.join(d, MAIN_ZIP), MAIN13, main_bytes, "zip case12b main")
        finally:
            if os.path.isdir(blocker) and not os.path.islink(blocker):
                os.rmdir(blocker)

        d = dest_for("case12c")

        def compete_on_mirror(src, dst):
            if str(dst).endswith(MIRROR_ZIP):
                with open(dst, "wb") as f:
                    f.write(b"COMPETITOR2")
            return orig_link(src, dst)

        with patched("link", compete_on_mirror):
            err = err_of(lambda: run("both", d))
        check(err == PARTIAL, f"zip case12c partial: {err}")
        final = os.path.join(d, MIRROR_ZIP)
        check(os.path.isfile(final) and read_bytes(final) == b"COMPETITOR2", "zip case12c: competitor file replaced")
        check_archive(os.path.join(d, MAIN_ZIP), MAIN13, main_bytes, "zip case12c main")

        # Case 13: CLI surface, with the private store placed by construction.
        old_private = os.environ.get("PBZ_PRIVATE_ROOT")
        os.environ["PBZ_PRIVATE_ROOT"] = os.path.join(tmp, "privroot")
        try:
            def make_cli_ws():
                root2 = os.path.join(tempfile.mkdtemp(prefix="cli-", dir=tmp), "ws")
                build(root2)
                ws2 = common.Workspace(root2)
                mirror.pull(ws2, ws2.project())
                return root2, ws2

            def cli_run(argv):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    try:
                        rc = cli.main(argv)
                    except SystemExit as e:
                        rc = e.code
                return rc, buf.getvalue()

            root2, ws2 = make_cli_ws()
            write(os.path.join(root2, ".pbz", "push-log.jsonl"), "STATE_CANARY")
            write(os.path.join(root2, ".pbz", "handoff.json"), "STATE_CANARY")
            write(os.path.join(ws2.private, "canary.txt"), "PRIVATE_CANARY")
            rc, out = cli_run(["--workspace", root2, "zip"])
            check(rc == 0, f"zip case13 default: rc {rc}: {out}")
            check(os.path.exists(os.path.join(root2, MIRROR_ZIP)), "zip case13 default: no mirror archive")
            check(not os.path.exists(os.path.join(root2, MAIN_ZIP)), "zip case13 default: main archive written")
            check("STATE_CANARY" not in out and "PRIVATE_CANARY" not in out,
                  f"zip case13 default: output discloses pbz state or private store content: {out}")
            for name in ZIP_MIRROR10:
                check(name not in out, f"zip case13 default: output discloses member name {name}: {out}")
            for target in ("main", "both"):
                root2, _ws2 = make_cli_ws()
                rc, out = cli_run(["--workspace", root2, "zip", target])
                check(rc == 2 and "BAD_REQUEST" in out, f"zip case13 {target} without --out: rc {rc}: {out}")
                check(not os.path.exists(os.path.join(root2, MAIN_ZIP)),
                      f"zip case13 {target} without --out: main archive written")
                check(not os.path.exists(os.path.join(root2, MIRROR_ZIP)),
                      f"zip case13 {target} without --out: mirror archive written")
                tmp_names = [f for _cur, _d, files in os.walk(root2) for f in files if ".tmp-" in f]
                check(tmp_names == [], f"zip case13 {target} without --out: temp files {tmp_names}")
            root2, _ws2 = make_cli_ws()
            ext = dest_for("case13ext")
            rc, out = cli_run(["--workspace", root2, "zip", "main", "--out", ext])
            check(rc == 0 and os.path.exists(os.path.join(ext, MAIN_ZIP)), f"zip case13 main --out: rc {rc}: {out}")
            root2, _ws2 = make_cli_ws()
            rc, out = cli_run(["--workspace", root2, "zip", "mirror"])
            check(rc == 0 and not os.path.exists(os.path.join(root2, MAIN_ZIP))
                  and os.path.exists(os.path.join(root2, MIRROR_ZIP)), f"zip case13 mirror: rc {rc}: {out}")
            parser = cli.argument_parser()
            subs = [a for a in parser._actions if isinstance(getattr(a, "choices", None), dict) and "zip" in a.choices]
            help_text = subs[0].choices["zip"].format_help() if subs else ""
            check("real dashboard data" in help_text, f"zip case13 help: {help_text!r}")
        finally:
            if old_private is None:
                os.environ.pop("PBZ_PRIVATE_ROOT", None)
            else:
                os.environ["PBZ_PRIVATE_ROOT"] = old_private

        # Case 14: MCP surface is mirror-only.
        tool = mcp.BY_NAME.get("zip")
        check(tool is not None, "zip case14: no zip tool")
        if tool is not None:
            check(tool.verb == ["zip", "mirror"], f"zip case14: verb {tool.verb}")
            check("target" not in [p[0] for p in tool.pos], f"zip case14: pos {tool.pos}")
            check("out" not in tool.opts and "force" in tool.opts, f"zip case14: opts {sorted(tool.opts)}")
            argv, cwd = mcp.build_argv(tool, {}, root, None)
            check(argv == ["--workspace", os.path.abspath(root), "zip", "mirror"] and cwd == os.path.abspath(root),
                  f"zip case14: argv {argv} cwd {cwd}")
            argv2, _ = mcp.build_argv(tool, {"force": True}, root, None)
            check(argv2[-3:] == ["zip", "mirror", "--force"], f"zip case14: force argv {argv2}")
            for bad in ({"target": "main"}, {"out": "x"}):
                try:
                    mcp.build_argv(tool, bad, root, None)
                    raised = False
                except mcp.ToolError:
                    raised = True
                check(raised, f"zip case14: {bad} accepted")

        # Case 15: immutability and cleanup failure.
        for target, count in (("main", 1), ("mirror", 1), ("both", 2)):
            d = dest_for("case15")
            before = snap_all()
            zipped(f"zip case15 {target}", target, d, count=count)
            check(snap_all() == before, f"zip case15 {target}: workspace or private store changed")
        d = dest_for("case15force")
        zipped("zip case15 force setup", "main", d)
        before = snap_all()
        zipped("zip case15 force", "main", d, force=True)
        check(snap_all() == before, "zip case15 force: workspace or private store changed")

        d = dest_for("case15dropfail")
        with patched("_drop_owned", lambda *a, **k: None), patched("fsync", raise_oserror):
            err = err_of(lambda: run("mirror", d))
        check(err == MIRROR_FAILED, f"zip case15 cleanup failure on failing run: {err}")
        left = temps(d)
        check(bool(left), "zip case15 cleanup failure on failing run: temp not left behind")
        for n in left:
            os.remove(os.path.join(d, n))

        d = dest_for("case15dropok")
        with patched("_drop_owned", lambda *a, **k: None):
            zipped("zip case15 cleanup failure on success", "mirror", d)
        check_archive(os.path.join(d, MIRROR_ZIP), mirror_all, mirror_all_bytes, "zip case15 cleanup failure on success")
        left = temps(d)
        check(bool(left), "zip case15 cleanup failure on success: temp not left behind")
        for n in left:
            os.remove(os.path.join(d, n))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_diff_observed_scenarios():
    """Pytest entry point for the same diff scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    diff_observed_scenarios(check)
    assert not failures, "\n".join(failures)


def unsupported_schema_scenarios(check):
    """PKG-N-02, re-pinned by PKG-N-16: a visual declaring an unmodeled visualContainer version
    (2.99.0) is read generically. validate reports it once as an info UNSUPPORTED_SCHEMA and runs
    the ordinary checks; layout, find, style, and handoff treat it as an ordinary readable visual.
    Readable files, broken or missing, keep today's outcomes exactly."""
    from pbz.common import PbzError, pbz_state_path

    schema = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"
    title = "CANARY-N02-SECRET"
    opaque = {"$schema": f"{schema}/visualContainer/2.99.0/schema.json", "name": "v_opaque",
              "position": {"x": 10.5, "y": 20, "z": 0, "width": 300, "height": 200},
              "visual": {"visualType": "table", "objects": {"general": [
                  {"properties": {"title": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]}}}
    broken = {"$schema": f"{schema}/visualContainer/2.4.0/schema.json", "name": "wrongname"}

    tmp = tempfile.mkdtemp(prefix="pbzn02-")
    root = os.path.join(tmp, "ws")
    build(root)
    r = os.path.join(root, "Mini.Report", "definition", "pages", "p2")
    write(os.path.join(r, "page.json"), json.dumps(dict(PAGE, name="p2", displayName="Opaque Lab"), indent=2))
    write(os.path.join(r, "visuals", "v_opaque", "visual.json"), json.dumps(opaque, indent=2))
    write(os.path.join(r, "visuals", "v_broken", "visual.json"), json.dumps(broken, indent=2))
    os.makedirs(os.path.join(r, "visuals", "v_missing"), exist_ok=True)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    vrel = lambda vid: f"definition/pages/p2/visuals/{vid}/visual.json"  # noqa: E731

    # ------------------------------------------------ validate, mirror domain (via run_mirror)
    findings = validate.run_mirror(ws, project)
    op = [f for f in findings if f["where"] == vrel("v_opaque")]
    ous = [f for f in op if f["code"] == "UNSUPPORTED_SCHEMA"]
    check(len(ous) == 1 and ous[0]["severity"] == "info"
          and "p2" in ous[0]["message"] and "v_opaque" in ous[0]["message"] and "2.99.0" in ous[0]["message"],
          f"N-16 validate: the 2.99.0 visual does not have exactly one info UNSUPPORTED_SCHEMA: {op}")
    check(not any(f["code"] in ("VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "VISUAL_EMPTY") for f in op),
          f"N-16 validate: the sound 2.99.0 visual gained a structural finding: {op}")
    # 2.10.0 twin: the identical body earns PBIR_PROPERTY_UNKNOWN; the ordinary checks run on it.
    check(any(f["code"] == "PBIR_PROPERTY_UNKNOWN" for f in op),
          f"N-16 validate: the ordinary checks did not run on the 2.99.0 visual: {op}")
    br = [f for f in findings if f["where"] == vrel("v_broken")]
    check({"VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "VISUAL_EMPTY"} <= {f["code"] for f in br},
          f"N-02 validate: broken visual lost its real findings: {br}")
    check(not any(f["where"] in (f"definition/pages/p1/visuals/{v}/visual.json" for v in ("card1", "tb1"))
                  and f["code"] in ("VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "VISUAL_EMPTY", "UNSUPPORTED_SCHEMA")
                  for f in findings),
          "N-02 validate: readable p1 visuals gained findings")

    # ------------------------------------------------ validate, readable domain (existing signature)
    def readable(doc, vid="v_x"):
        d = os.path.join(tempfile.mkdtemp(prefix="pbzn02r-"), "R.Report")
        write(os.path.join(d, "definition", "pages", "p9", "page.json"),
              json.dumps(dict(PAGE, name="p9", displayName="Readable Lab"), indent=2))
        vdir = os.path.join(d, "definition", "pages", "p9", "visuals", vid)
        os.makedirs(vdir)
        if doc is not None:
            write(os.path.join(vdir, "visual.json"), json.dumps(doc))
        return d

    def codes_for(d, vid="v_x"):
        return {f["code"] for f in pbircheck.run(d) if f["where"].endswith(f"{vid}/visual.json")}

    derived = {"VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "VISUAL_EMPTY"}
    decl = {"$schema": f"{schema}/visualContainer/2.99.0/schema.json"}
    codes = codes_for(readable(decl))
    check(derived <= codes and "UNSUPPORTED_SCHEMA" not in codes,
          "N-02 readable: a bare unsupported declaration must keep its genuine findings")
    wrong = {**decl, "name": "other"}
    codes = codes_for(readable(wrong))
    check(derived <= codes and "UNSUPPORTED_SCHEMA" not in codes,
          "N-02 readable: a readable wrong-name unsupported visual must keep its genuine findings")
    sound = {**decl, "name": "v_x", "position": {"x": 0, "y": 0, "width": 10, "height": 10},
             "visual": {"visualType": "card"}}
    check(not codes_for(readable(sound)), "N-02 readable: a sound unsupported visual gained findings")
    spoof = {"$schema": "https://evil.example.com/json-schemas/fabric/item/report/definition/visualContainer/2.4.0/schema.json",
             "name": "v_x", "visual": {"visualType": "card"}}
    codes = codes_for(readable(spoof))
    check("VISUAL_POSITION" in codes and "UNSUPPORTED_SCHEMA" not in codes,
          "N-02 readable: an unusable declaration must keep its genuine findings")
    padded = {"$schema": f"  {schema}/visualContainer/2.4.0/schema.json ",
              "name": "v_x", "position": {"x": 0, "y": 0, "width": 10, "height": 10},
              "visual": {"visualType": "card"}}
    check(not codes_for(readable(padded)), "N-02 readable: a whitespace-padded known declaration gained findings")
    check(any(f["code"] == "VISUAL_JSON_MISSING" and f["where"].endswith("visuals/v_x")
              for f in pbircheck.run(readable(None))),
          "N-02 readable: a missing visual.json must stay VISUAL_JSON_MISSING")

    # ------------------------------------------------ layout
    out = layout.run(ws, project, page="p2")
    page = out["pages"][0]
    recs = {v["id"]: v for v in page["visuals"]}
    check("opaque" not in recs["v_opaque"] and recs["v_opaque"].get("type") == "table"
          and recs["v_opaque"].get("box") == [10, 20, 300, 200],
          f"N-16 layout: the 2.99.0 record is not the ordinary readable record: {recs['v_opaque']}")
    vis = layout._visuals(os.path.join(project.mirror_report, "definition", "pages", "p2"))
    expected_map = layout._canvas(vis, 1280, 720)
    check(page["map"] == expected_map, "N-16 layout: the canvas does not equal the map of every record")
    check(recs["v_broken"]["label"] == "1" and recs["v_opaque"]["label"] == "2",
          f"N-02 layout: labels renumbered: {page['visuals']}")
    # The 2.99.0 box is drawn (its label "2" lands on the cell where v_broken's empty box put "1").
    joined_map = "\n".join(page["map"])
    check("2" in joined_map, "N-16 layout: the 2.99.0 visual's box is not drawn")
    check("opaque" not in recs["v_broken"]
          and any(f.get("code") == "ZERO_SIZE" and f.get("visual") == "v_broken" for f in out["findings"]),
          "N-02 layout: the broken visual lost its record or its real ZERO_SIZE finding")
    check("v_missing" not in recs, "N-02 layout: the missing visual produced a record")
    out1 = layout.run(ws, project, page="p1")
    recs1 = {v["id"]: v for v in out1["pages"][0]["visuals"]}
    check("opaque" not in recs1["card1"] and recs1["card1"]["box"] ==
          [CARD["position"]["x"], CARD["position"]["y"], CARD["position"]["width"], CARD["position"]["height"]],
          f"N-02 layout: the readable card1 record changed: {recs1['card1']}")
    d = tempfile.mkdtemp(prefix="pbzn02l-")
    pdir = os.path.join(d, "R.Report", "definition", "pages", "p9")
    write(os.path.join(pdir, "visuals", "v_z", "visual.json"), json.dumps(
        {"$schema": f"{schema}/visualContainer/2.99.0/schema.json", "name": "v_z",
         "position": {"x": 0, "y": 0, "z": 0, "width": 0, "height": 50},
         "visual": {"visualType": "card"}}))
    recs12 = layout._visuals(pdir)
    check(len(recs12) == 1 and "opaque" not in recs12[0] and recs12[0]["w"] == 0,
          f"N-02 layout: a readable unsupported visual was marked opaque: {recs12}")
    check(any(f["code"] == "ZERO_SIZE" for f in layout._lint(recs12, 1280, 720, "p9")),
          "N-02 layout: a readable zero-width visual lost its ZERO_SIZE finding")

    # ------------------------------------------------ find
    ftitle = findreplace.find(ws, project, title)
    check(ftitle["snippet_total"] >= 1 and any("v_opaque" in s["file"] for s in ftitle["snippets"]),
          f"N-16 find: the readable title is not found in the 2.99.0 visual: {ftitle['snippet_total']}")
    fver = findreplace.find(ws, project, "2.99.0")
    check(fver["snippet_total"] >= 1 and any("v_opaque" in s["file"] for s in fver["snippets"]),
          "N-02 find: the $schema version line is no longer searchable")
    check(findreplace.find(ws, project, "Active")["snippet_total"] >= 1,
          "N-02 find: a visible literal is no longer searchable")
    fbrk = findreplace.find(ws, project, "2.4.0")
    check(any(s["file"].endswith("v_broken/visual.json") for s in fbrk["snippets"]),
          "N-02 find: the broken visual's readable content is no longer searchable")
    check(fver.get("opaque_files") == [],
          f"N-16 find: the readable 2.99.0 visual is listed as opaque: {fver.get('opaque_files')}")
    tmp2 = tempfile.mkdtemp(prefix="pbzn02f-")
    root2 = os.path.join(tmp2, "ws")
    build(root2)
    ws2 = common.Workspace(root2)
    ws2.private = os.path.join(tmp2, "private")
    project2 = ws2.project()
    mirror.pull(ws2, project2)
    check(findreplace.find(ws2, project2, "Active").get("opaque_files") == [],
          "N-02 find: opaque_files is not an empty list when nothing is opaque")

    # ------------------------------------------------ style distinction (class-level, same fixture)
    try:
        style.run(ws, project, "p2", "v_opaque", show=True)
        scode, sdetail = None, ""
    except PbzError as e:
        scode, sdetail = e.code, e.detail
    check(scode is None, f"N-16 style: show on the readable 2.99.0 visual failed with {scode}")

    # ------------------------------------------------ handoff
    log = pbz_state_path(ws, "push-log.jsonl")
    os.makedirs(os.path.dirname(log), exist_ok=True)

    def build_with(objects):
        with open(log, "w", encoding="utf-8") as fh:
            for o in objects:
                fh.write(json.dumps({"stamp": "2026-11-30T00:00:00", "project": project.name,
                                     "objects": [o]}) + "\n")
        return handoff.build(ws, project, include_all=True).get("checklist", "")

    cl_opaque = build_with(["~ definition/pages/p2/visuals/v_opaque/visual.json"])
    oline = [l for l in cl_opaque.splitlines() if "v_opaque" in l]
    check(oline and "layout/format/binding changed" in oline[0] and "not supported" not in oline[0],
          f"N-16 handoff: the 2.99.0 item is not the ordinary line: {oline}")
    cl = build_with(["~ definition/pages/p1/visuals/card1/visual.json",
                     "~ definition/pages/p2/visuals/v_broken/visual.json",
                     "~ definition/pages/p2/visuals/v_missing/visual.json"])
    for vid in ("card1", "v_broken", "v_missing"):
        line = [l for l in cl.splitlines() if f"{vid}:" in l]
        check(line and "layout/format/binding changed" in line[0] and "not supported" not in line[0],
              f"N-02 handoff: the {vid} item changed: {line}")

    # ------------------------------------------------ class-level and privacy (same fixture, all five)
    check(len(ous) == 1 and ous[0]["severity"] == "info"
          and "opaque" not in recs["v_opaque"]
          and scode is None
          and fver.get("opaque_files") == []
          and oline and "layout/format/binding changed" in oline[0] and "not supported" not in oline[0],
          "N-16 class: the five consumers do not agree that the 2.99.0 visual is read generically")
    blob = json.dumps(findings) + json.dumps(out) + json.dumps(fver) + cl_opaque + sdetail
    check(title not in blob, "N-02 privacy: the title string leaked into a diagnostic output")

    # ------------------------------------------------ handoff: unsafe segment, then symlink refusal
    sentinel = os.path.join(project.mirror_report, "definition", "pages", "p2", "visual.json")
    write(sentinel, json.dumps({"$schema": f"{schema}/visualContainer/2.99.0/schema.json",
                                "«payload:schema#1»": "«payload:schema#2»"}))
    cl = build_with(["~ definition/pages/p2/visuals/../visual.json"])
    check(any("..: layout/format/binding changed" in l for l in cl.splitlines()) and "not supported" not in cl,
          f"N-02 handoff: the unsafe segment was used or annotated: {cl}")
    os.remove(sentinel)
    mpath = os.path.join(project.mirror_report, "definition", "pages", "p2", "visuals", "v_opaque", "visual.json")
    os.remove(mpath)
    try:
        os.symlink(os.path.join(root, "Mini.Report", "definition", "pages", "p2", "visuals",
                                "v_opaque", "visual.json"), mpath)
        linked = True
    except OSError:
        linked = False
    if linked:
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"stamp": "2026-11-30T00:00:00", "project": project.name,
                                 "objects": ["~ definition/pages/p2/visuals/v_opaque/visual.json"]}) + "\n")
        try:
            handoff.build(ws, project, include_all=True)
            raised = None
        except PbzError as e:
            raised = e
        check(raised is not None, "N-02 handoff: a symlinked visual.json did not raise the checked-read refusal")
    else:
        print("note: symlinks unavailable; N-02 handoff symlink check not run")


def test_unsupported_schema_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    unsupported_schema_scenarios(check)
    assert not failures, "\n".join(failures)


EDIT_FILTER_LITERAL = "filterConfig.filters.0.filter.Where.0.Condition.In.Values.0.0.Literal.Value"
EDIT_FONT_LITERAL = "visual.objects.values.0.properties.fontColor.solid.color.expr.Literal.Value"


def generic_edit_scenarios(check):
    """PKG-N-16 T5: `pbz edit` replaces one value in a mirror visual.json by path, with a
    same-type guard, byte preservation outside the edited span, and refusals that write nothing."""
    try:
        from pbz import pathedit
    except ImportError:
        check(False, "pbz.pathedit must exist (PKG-N-16)")
        return
    from pbz import mcp as pbz_mcp
    from pbz.common import PbzError

    schema = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"
    future = {"$schema": f"{schema}/visualContainer/2.99.0/schema.json", "name": "v_future",
              "position": {"x": 0, "y": 400, "z": 1, "width": 300, "height": 100},
              "visual": {"visualType": "card"}}
    # No $schema member at all: unrecognized, so the pull masks the whole object.
    masked = {"name": "v_masked", "position": {"x": 0, "y": 520, "z": 2, "width": 200, "height": 100},
              "visual": {"visualType": "card"}}
    # One readable (category-bound) filter, so filterConfig.filters holds no token and has length 1.
    filtered = ledger_visual("k_flt")
    filtered["filterConfig"] = {"filters": [ledger_filter("Status", "'Open'")]}
    authored = {"k_tbl": visual_text(ledger_visual()), "v_future": visual_text(future),
                "v_masked": visual_text(masked), "k_flt": visual_text(filtered)}
    width = '"width": 920.75'

    @contextmanager
    def fresh():
        with ledger_workspace(authored) as (root, ws, project):
            mirror.pull(ws, project)
            yield root, ws, project

    def mirror_bytes(ws, name):
        return (Path(ws.mirror) / scoped_rel(name)).read_bytes()

    def attempt(ws, project, visual, path, value=None, show=False):
        try:
            return pathedit.run(ws, project, "p1", visual, path=path, value=value, show=show), None
        except PbzError as err:
            return None, err.code

    def edited(label, visual, path, value, then):
        """Run one edit in a fresh workspace, then `then(root, ws, project, result)` on success."""
        with fresh() as (root, ws, project):
            result, code = attempt(ws, project, visual, path, value)
            check(code is None and isinstance(result, dict), f"edit {label}: expected success, got {code}")
            if code is None and isinstance(result, dict):
                then(root, ws, project, result)

    def refused(label, code, visual, path, value):
        with fresh() as (root, ws, project):
            before_mirror = mirror_bytes(ws, visual)
            before_real = read_tree(project.report_dir)
            result, got = attempt(ws, project, visual, path, value)
            got = got or (result or {}).get("result")
            check(got == code, f"edit {label}: expected {code}, got {got}: {result}")
            check(mirror_bytes(ws, visual) == before_mirror and read_tree(project.report_dir) == before_real,
                  f"edit {label}: the refusal leaves the mirror and real bytes unchanged")

    # ------------------------------------------------ show
    with fresh() as (_, ws, project):
        before = mirror_bytes(ws, "k_tbl")
        shown, code = attempt(ws, project, "k_tbl", "position.width", show=True)
        check(code is None and isinstance(shown, dict) and shown.get("verb") == "edit"
              and shown.get("project") == project.name and shown.get("page") == "p1"
              and shown.get("visual") == "k_tbl" and shown.get("path") == "position.width"
              and shown.get("value") in (920.75, "920.75") and shown.get("type") == "number",
              f"edit show: expected width 920.75 of type number, got {code} {shown}")
        check(mirror_bytes(ws, "k_tbl") == before, "edit show writes nothing")

    # ------------------------------------------------ width edit, byte preservation, push
    with fresh() as (root, ws, project):
        before = mirror_bytes(ws, "k_tbl")
        start = before.find(width.encode()) + len('"width": ')
        check(before.count(width.encode()) == 1, "edit width: the mirror exposes the width once")
        result, code = attempt(ws, project, "k_tbl", "position.width", "880.25")
        check(code is None and isinstance(result, dict)
              and {"verb", "project", "page", "visual", "path", "old", "new", "file"} <= set(result)
              and result.get("verb") == "edit" and result.get("path") == "position.width",
              f"edit width: expected success with the edit fields, got {code} {result}")
        after = mirror_bytes(ws, "k_tbl")
        check(after[:start] == before[:start] and after[start:start + 6] == b"880.25"
              and after[start + 6:] == before[start + 6:],
              "edit width: the mirror bytes differ only inside the width span")
        pushed = push_visual(ws, project)
        check(pushed.get("result") == "PUSHED", f"edit width: push failed: {pushed}")
        check((root / scoped_rel()).read_bytes() == replace_once(authored["k_tbl"], width, '"width": 880.25').encode(),
              "edit width: the real file is byte-identical outside the width")

    # ------------------------------------------------ height and fontColor Literal edits
    def height_edit(root, ws, project, _result):
        check(b'"height": 310.5' in mirror_bytes(ws, "k_tbl"), "edit height: the mirror holds the new height")
        pushed = push_visual(ws, project)
        check(pushed.get("result") == "PUSHED" and (root / scoped_rel()).read_bytes()
              == replace_once(authored["k_tbl"], '"height": 300.5', '"height": 310.5').encode(),
              f"edit height: push carries only the height: {pushed}")

    edited("height", "k_tbl", "position.height", "310.5", height_edit)

    def font_edit(root, ws, project, _result):
        doc = json.loads(mirror_bytes(ws, "k_tbl"))
        font = doc["visual"]["objects"]["values"][0]["properties"]["fontColor"]["solid"]["color"]["expr"]
        check(font.get("Literal", {}).get("Value") == "'#00FF00'", "edit fontColor: the mirror holds the new color")
        pushed = push_visual(ws, project)
        head, sep, tail = authored["k_tbl"].rpartition("'#FFFFFF'")
        check(pushed.get("result") == "PUSHED" and sep
              and (root / scoped_rel()).read_bytes() == (head + "'#00FF00'" + tail).encode(),
              f"edit fontColor: push carries only the fontColor literal: {pushed}")

    edited("fontColor Literal", "k_tbl", EDIT_FONT_LITERAL, "\"'#00FF00'\"", font_edit)

    # ------------------------------------------------ an unmodeled (2.99.0) visual is editable
    def future_edit(root, ws, project, _result):
        pushed = push_visual(ws, project)
        check(pushed.get("result") == "PUSHED" and (root / scoped_rel("v_future")).read_bytes()
              == replace_once(authored["v_future"], '"width": 300', '"width": 280').encode(),
              f"edit 2.99.0 width: push carries the width: {pushed}")

    edited("2.99.0 width", "v_future", "position.width", "280", future_edit)

    # ------------------------------------------------ refusals
    position = ledger_visual()["position"]
    refused("string into number", "BAD_REQUEST", "k_tbl", "position.width", "\"'wide'\"")
    refused("boolean into number", "BAD_REQUEST", "k_tbl", "position.width", "true")
    refused("$schema", "REFUSED", "k_tbl", "$schema", json.dumps(CARD["$schema"]))
    refused("missing path", "NOT_FOUND", "k_tbl", "position.depth", "1")
    refused("tokenized literal", "REFUSED", "k_tbl", EDIT_FILTER_LITERAL, "\"'other'\"")
    refused("masked visual", "REFUSED", "v_masked", "position.width", "180")
    missing_key = {k: v for k, v in position.items() if k != "z"}
    refused("object with a missing key", "BAD_REQUEST", "k_tbl", "position", json.dumps(missing_key))
    refused("object with a string width", "BAD_REQUEST", "k_tbl", "position",
            json.dumps({**position, "width": "920.75"}))
    flt = filtered["filterConfig"]["filters"]
    refused("array of another length", "BAD_REQUEST", "k_flt", "filterConfig.filters", json.dumps(flt * 2))
    refused("non-finite number", "BAD_REQUEST", "k_tbl", "position.width", "1e9999")

    # ------------------------------------------------ object and array replacement
    def object_edit(_root, ws, _project, _result):
        check(json.loads(mirror_bytes(ws, "k_tbl"))["position"] == {**position, "x": 41.5},
              "edit object: the mirror holds the replaced position")

    edited("same-shape object", "k_tbl", "position", json.dumps({**position, "x": 41.5}), object_edit)

    def same_shape_filters():
        changed = json.loads(json.dumps(flt))
        changed[0]["filter"]["Where"][0]["Condition"]["In"]["Values"][0][0]["Literal"]["Value"] = "'Pending'"
        return changed

    def array_edit(_root, ws, _project, _result):
        doc = json.loads(mirror_bytes(ws, "k_flt"))
        check(doc["filterConfig"]["filters"] == same_shape_filters(), "edit array: the mirror holds the replaced array")

    edited("same-shape array", "k_flt", "filterConfig.filters", json.dumps(same_shape_filters()), array_edit)

    # ------------------------------------------------ no-op, value-equal respelling, number admissibility
    with fresh() as (root, ws, project):
        before = mirror_bytes(ws, "k_tbl")
        _result, code = attempt(ws, project, "k_tbl", "position.width", "920.75")
        check(code is None, f"edit no-op: expected success reporting no change, got {code}")
        check(mirror_bytes(ws, "k_tbl") == before, "edit no-op: the mirror bytes are identical")
        pushed = push_visual(ws, project)
        check(pushed.get("result") == "NOTHING_TO_PUSH", f"edit no-op: a following push has nothing: {pushed}")

    def respelled(_root, ws, _project, _result):
        check(json.loads(mirror_bytes(ws, "k_tbl"))["position"] == position,
              "edit respelling: the position values are unchanged")

    edited("value-equal respelling", "k_tbl", "position", json.dumps(position, separators=(",", ":")), respelled)

    def large_finite(_root, ws, _project, _result):
        check(b'"width": 1e308' in mirror_bytes(ws, "k_tbl"), "edit 1e308: the mirror holds the new width")

    edited("finite 1e308", "k_tbl", "position.width", "1e308", large_finite)

    # ------------------------------------------------ MCP twin
    check(any(t.verb and t.verb[0] == "edit" for t in pbz_mcp.TOOLS), "MCP has no edit tool")


def test_generic_edit_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    generic_edit_scenarios(check)
    assert not failures, "\n".join(failures)


def masked_form_scenarios(check):
    """PKG-N-16 T6/T7: a visual is in masked form only when its declaration is unsupported or
    unrecognized, it has no structural key, and every non-$schema member is a placeholder. A
    readable 2.99.0 document without structural keys is not masked; a schema-only one is;
    a schema-only document at a supported version is not."""
    schema = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"
    future = f"{schema}/visualContainer/2.99.0/schema.json"
    docs = {
        "v_malformed": {"$schema": future, "customNote": "plain"},
        "v_noschema": {"name": "v_noschema", "position": {"x": 0, "y": 0, "z": 0, "width": 100, "height": 100},
                       "visual": {"visualType": "card"}},
        "v_schemaonly": {"$schema": future},
        "v_knownonly": {"$schema": f"{schema}/visualContainer/2.10.0/schema.json"},
    }
    derived = {"VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "VISUAL_EMPTY"}
    tmp = tempfile.mkdtemp(prefix="pbzn16m-")
    try:
        root = os.path.join(tmp, "ws")
        build(root)
        r = os.path.join(root, "Mini.Report", "definition", "pages", "p2")
        write(os.path.join(r, "page.json"), json.dumps(dict(PAGE, name="p2", displayName="Masked Lab"), indent=2))
        for vid, doc in docs.items():
            write(os.path.join(r, "visuals", vid, "visual.json"), json.dumps(doc, indent=2))
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        findings = validate.run_mirror(ws, project)

        def of(vid):
            return [f for f in findings if f["where"] == f"definition/pages/p2/visuals/{vid}/visual.json"]

        def unsupported(vid):
            return [f for f in of(vid) if f["code"] == "UNSUPPORTED_SCHEMA"]

        # (i) a freshly pulled readable 2.99.0 document without structural keys is not masked
        mal = unsupported("v_malformed")
        check(len(mal) == 1 and mal[0]["severity"] == "info",
              f"N-16 masked form (i): expected one info UNSUPPORTED_SCHEMA: {of('v_malformed')}")
        check(derived <= {f["code"] for f in of("v_malformed")},
              f"N-16 masked form (i): the derived findings are missing: {of('v_malformed')}")
        recs = {v["id"]: v for v in layout.run(ws, project, page="p2")["pages"][0]["visuals"]}
        check("v_malformed" in recs and "opaque" not in recs["v_malformed"],
              f"N-16 masked form (i): the layout record is opaque: {recs.get('v_malformed')}")
        # (ii) the genuine masked form: no $schema member, pulled whole-object masked
        nos = unsupported("v_noschema")
        check(len(nos) == 1 and nos[0]["severity"] == "warning",
              f"N-16 masked form (ii): expected one UNSUPPORTED_SCHEMA warning: {of('v_noschema')}")
        check(not derived & {f["code"] for f in of("v_noschema")},
              f"N-16 masked form (ii): derived findings were not suppressed: {of('v_noschema')}")
        # (iii) the schema-only limiting case is masked
        only = unsupported("v_schemaonly")
        check(len(only) == 1 and only[0]["severity"] == "warning",
              f"N-16 masked form (iii): expected one UNSUPPORTED_SCHEMA warning: {of('v_schemaonly')}")
        check(not derived & {f["code"] for f in of("v_schemaonly")},
              f"N-16 masked form (iii): derived findings were not suppressed: {of('v_schemaonly')}")
        # (iv) the declaration clause: a schema-only document at a supported version is not masked
        check(not unsupported("v_knownonly"),
              f"N-16 masked form (iv): a supported schema-only document drew UNSUPPORTED_SCHEMA: {of('v_knownonly')}")
        check("VISUAL_NAME_MISMATCH" in {f["code"] for f in of("v_knownonly")},
              f"N-16 masked form (iv): the derived findings did not run on the supported document: {of('v_knownonly')}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_masked_form_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    masked_form_scenarios(check)
    assert not failures, "\n".join(failures)


def edit_resolution_scenarios(check):
    """PKG-N-16 amendment: pbz edit resolves an exact id first; a page display name or a
    layout label is accepted only when it is unique, and an ambiguous selector refuses
    before writing (visuals past the 61 layout labels all carry the fallback label "#")."""
    try:
        from pbz import pathedit
    except ImportError:
        check(False, "pbz.pathedit must exist (PKG-N-16)")
        return
    from pbz.common import PbzError

    def attempt(ws, project, page, visual, value=None, show=False):
        try:
            return pathedit.run(ws, project, page, visual, path="position.width", value=value, show=show), None
        except PbzError as err:
            return None, err.code

    def card(name, width):
        return visual_text({"$schema": CARD["$schema"], "name": name,
                            "position": {"x": 0, "y": 0, "z": 0, "width": width, "height": 100},
                            "visual": {"visualType": "card"}})

    names = [f"v{i:02d}" for i in range(63)]
    authored = {name: card(name, 100 + i) for i, name in enumerate(names)}
    with ledger_workspace(authored) as (root, ws, project):
        write(str(root / "Mini.Report" / "definition" / "pages" / "p2" / "page.json"),
              json.dumps(dict(PAGE, name="p2"), indent=2))
        write(str(root / "Mini.Report" / "definition" / "pages" / "p2" / "visuals" / "vx" / "visual.json"),
              card("vx", 222))
        mirror.pull(ws, project)
        before61 = (Path(ws.mirror) / scoped_rel("v61")).read_bytes()
        before62 = (Path(ws.mirror) / scoped_rel("v62")).read_bytes()
        _result, code = attempt(ws, project, "p1", "#", "50")
        check(code == "BAD_REQUEST", f"edit resolution: the shared fallback label is refused, got {code}")
        check((Path(ws.mirror) / scoped_rel("v61")).read_bytes() == before61
              and (Path(ws.mirror) / scoped_rel("v62")).read_bytes() == before62,
              "edit resolution: the ambiguous refusal writes nothing")
        result, code = attempt(ws, project, "p1", "v62", "50")
        check(code is None and isinstance(result, dict) and result.get("visual") == "v62",
              f"edit resolution: an explicit id edits its visual, got {code} {result}")
        check(b'"width": 50' in (Path(ws.mirror) / scoped_rel("v62")).read_bytes()
              and (Path(ws.mirror) / scoped_rel("v61")).read_bytes() == before61,
              "edit resolution: only the named visual changed")
        _result, code = attempt(ws, project, "Overview", "vx", show=True)
        check(code == "BAD_REQUEST", f"edit resolution: a shared page display name is refused, got {code}")
        shown, code = attempt(ws, project, "p2", "vx", show=True)
        check(code is None and isinstance(shown, dict) and shown.get("value") in (222, "222"),
              f"edit resolution: the page id resolves the second page, got {code} {shown}")


def test_edit_resolution_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    edit_resolution_scenarios(check)
    assert not failures, "\n".join(failures)


def grow_to_fit_scenarios(check):
    """PKG-N-17: `pbz style --set columnHeaders.columnAdjustment=growToFit` on a 2.13.0 (unmodeled)
    tableEx reaches the real file through preflight and push. The default entry is updated in place or
    created, selector entries and masked properties stay as authored, an escaped $schema spelling
    survives the style write, and a mirror edit bundled with the style set is refused by the scoped
    guard. No preflight or push result discloses the bound literal."""
    from pbz.common import PbzError

    def lit(value):
        return {"expr": ledger_literal(value)}

    grow = lit("'growToFit'")
    created = [{"properties": {"columnAdjustment": grow}}]
    variance = {"selector": {"metadata": "Ledger.Variance"},
                "properties": {"fontColor": {"solid": {"color": lit("'#112233'")}}}}
    only = [str(scoped_rel("k_tbl")).replace("\\", "/")]

    def table(headers=None):
        body = ledger_visual()
        if headers is not None:
            body["visual"]["objects"]["columnHeaders"] = headers
        return body

    def attempt(ws, project, value="growToFit"):
        try:
            style.run(ws, project, page="p1", visual="k_tbl", sets=[f"columnHeaders.columnAdjustment={value}"])
        except PbzError as err:
            return err.code
        return None

    @contextmanager
    def styled(label, authored):
        with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
            mirror.pull(ws, project)
            code = attempt(ws, project)
            check(code is None, f"{label}: the style set succeeds, got {code}")
            yield root, ws, project

    def carried(label, root, ws, project, expected):
        pre = preflight_visual(ws, project, only=only)
        check(pre.get("result") == "PREFLIGHT_OK", f"{label}: preflight passes: {pre}")
        result = push_visual(ws, project)
        check(result.get("result") == "PUSHED", f"{label}: push carries the style set: {result}")
        real = (root / scoped_rel()).read_bytes().decode("utf-8")
        check(json.loads(real) == expected, f"{label}: the real file holds the expected document")
        check(LEDGER_CANARY in real, f"{label}: the real file keeps the bound literal")
        check(LEDGER_CANARY not in json.dumps(pre) and LEDGER_CANARY not in json.dumps(result),
              f"{label}: the preflight and push results do not disclose the bound literal")

    # ------------------------------------------------ the default entry is updated or created
    for n, name, headers, outcome in (
            (1, "existing headers", [{"properties": {"wordWrap": lit("true")}}, variance],
             [{"properties": {"wordWrap": lit("true"), "columnAdjustment": grow}}, variance]),
            (2, "replacement", [{"properties": {"wordWrap": lit("true"), "columnAdjustment": lit("'fitToContent'")}}],
             [{"properties": {"wordWrap": lit("true"), "columnAdjustment": grow}}]),
            (3, "creation absent", None, created),
            (4, "creation selector-only", [variance], [variance, *created])):
        label = f"N-17 case {n} {name}"
        with styled(label, visual_text(table(headers))) as (root, ws, project):
            carried(label, root, ws, project, table(outcome))

    # ------------------------------------------------ a masked header property is merged, not replaced
    label = "N-17 case 5b masked header property"
    owner = "header-owner@example.invalid"
    headers = [{"properties": {"wordWrap": lit("true"), "privateHeaderProp": owner}}]
    with styled(label, visual_text(table(headers))) as (root, ws, project):
        check("«pii#" in published_visual(ws), f"{label}: the mirror masks the header value")
        carried(label, root, ws, project,
                table([{"properties": {"wordWrap": lit("true"), "privateHeaderProp": owner,
                                        "columnAdjustment": grow}}]))

    # ------------------------------------------------ an escaped $schema spelling survives the style write
    label = "N-17 case 5 escaped $schema"
    escaped = SCOPED_SCHEMA.replace("/", "\\/")
    authored = replace_once(visual_text(table()), SCOPED_SCHEMA, escaped)
    with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
        mirror.pull(ws, project)
        check(escaped in published_visual(ws), f"{label}: the mirror publishes the escaped spelling")
        code = attempt(ws, project)
        check(code is None, f"{label}: the style set succeeds, got {code}")
        text = published_visual(ws)
        check(escaped in text, f"{label}: the style write keeps the escaped $schema spelling")
        check(SCOPED_SCHEMA not in text, f"{label}: the style write does not respell $schema plainly")
        carried(label, root, ws, project, table(created))
        check(escaped.encode() in (root / scoped_rel()).read_bytes(),
              f"{label}: the real file keeps the escaped spelling")

    # ------------------------------------------------ mirror edits bundled with the style set
    for n, name, before, after, refusal in (
            (6, "bundled $schema relabel", "/2.13.0/", "/2.10.0/", {"paths": ["$schema"]}),
            (7, "bundled corrupted candidate", '"width": 920.75', '"width": 920.75.5',
             {"reason": "unparseable_candidate"})):
        label = f"N-17 case {n} {name}"
        with styled(label, visual_text(table())) as (root, ws, project):
            write(str(Path(ws.mirror) / scoped_rel()), replace_once(published_visual(ws), before, after))
            tree = read_tree(project.report_dir)
            results = {"preflight": preflight_visual(ws, project, only=only), "push": push_visual(ws, project)}
            for step, result in results.items():
                check(result.get("result") == "UNSUPPORTED" and all(result.get(k) == v for k, v in refusal.items()),
                      f"{label}: {step} refuses with {refusal}: {result}")
                check(LEDGER_CANARY not in json.dumps(result),
                      f"{label}: the {step} result does not disclose the bound literal")
            check(read_tree(project.report_dir) == tree, f"{label}: the real report is unchanged")

    label = "N-17 case 8 bundled unrelated change"
    with styled(label, visual_text(table())) as (root, ws, project):
        write(str(Path(ws.mirror) / scoped_rel()),
              replace_once(published_visual(ws), '"height": 300.5', '"height": 301.5'))
        tree = read_tree(project.report_dir)
        results = {"preflight": preflight_visual(ws, project, only=only), "push": push_visual(ws, project)}
        for step, result in results.items():
            check(result.get("result") == "UNSUPPORTED" and result.get("paths") == ["position.height"],
                  f"{label}: {step} refuses the bundled change: {result}")
            check(LEDGER_CANARY not in json.dumps(result),
                  f"{label}: the {step} result does not disclose the bound literal")
        check(read_tree(project.report_dir) == tree, f"{label}: the real report is unchanged")

    # ------------------------------------------------ vocabulary control
    label = "N-17 case 9 vocabulary control"
    with ledger_workspace({"k_tbl": visual_text(table())}) as (_, ws, project):
        mirror.pull(ws, project)
        before = (Path(ws.mirror) / scoped_rel()).read_bytes()
        code = attempt(ws, project, "bogus")
        check(code == "BAD_REQUEST", f"{label}: an unknown member is refused with BAD_REQUEST, got {code}")
        check((Path(ws.mirror) / scoped_rel()).read_bytes() == before,
              f"{label}: the refusal leaves the mirror unchanged")



def scoped_edit_guard_scenarios(check):
    import decimal as _decimal
    """PR #98: scoped width/grow edits on a 2.13.0 tableEx stand alone.

    Direct mirror edits through preflight and push: grow gains and transfers,
    width creation and repair, ambiguous or malformed headers, and bundled
    changes refuse with named paths; edits carrying neither transition stay
    under the generic guard.
    """
    def lit(value):
        return {"expr": ledger_literal(value)}

    grow = lit("'growToFit'")
    grow_entry = {"properties": {"columnAdjustment": grow}}
    only = [str(scoped_rel("k_tbl")).replace("\\", "/")]

    def table(headers=None, position="KEEP"):
        body = ledger_visual()
        if headers is not None:
            body["visual"]["objects"]["columnHeaders"] = headers
        if position != "KEEP":
            body["position"] = position
        return body

    def run_case(label, authored, mutate, expect):
        with ledger_workspace({"k_tbl": visual_text(authored)}) as (root, ws, project):
            mirror.pull(ws, project)
            doc = json.loads(published_visual(ws))
            mutate(doc)
            write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
            tree = read_tree(project.report_dir)
            try:
                pre = preflight_visual(ws, project, only=only)
                result = push_visual(ws, project)
            except Exception as err:  # parent implementation may crash; red must complete
                check(False, f"{label}: raised {type(err).__name__}: {err}")
                return
            if expect is None:
                check(pre.get("result") == "PREFLIGHT_OK", f"{label}: preflight passes: {pre}")
                check(result.get("result") == "PUSHED", f"{label}: push carries: {result}")
                real_doc = json.loads((root / scoped_rel()).read_bytes().decode("utf-8"))
                check(type(real_doc.get("position", {}).get("width"))
                      is type(doc.get("position", {}).get("width"))
                      and real_doc.get("position") == doc.get("position")
                      and real_doc["visual"]["objects"].get("columnHeaders")
                      == doc["visual"]["objects"].get("columnHeaders")
                      and sorted(real_doc) == sorted(doc),
                      f"{label}: real report holds the edited document")
            else:
                for step, outcome in (("preflight", pre), ("push", result)):
                    check(outcome.get("result") == "UNSUPPORTED"
                          and all(outcome.get(k) == v for k, v in expect.items()
                                  if k != "hint_contains"),
                          f"{label}: {step} refuses {expect}: {outcome}")
                    if "hint_contains" in expect:
                        check(expect["hint_contains"] in outcome.get("hint", ""),
                              f"{label}: {step} hint: {outcome}")
                    elif expect.get("reason") == "malformed_scoped_shape":
                        check("ambiguous or malformed" in outcome.get("hint", "")
                              and "revert the other changes" not in outcome.get("hint", ""),
                              f"{label}: {step} malformed hint: {outcome}")
                    elif "reason" not in expect:
                        check("nothing else riding along" in outcome.get("hint", "")
                              and "reason" not in outcome,
                              f"{label}: {step} scoped hint: {outcome}")
                check(read_tree(project.report_dir) == tree, f"{label}: real report unchanged")
            check(LEDGER_CANARY not in json.dumps(pre) and LEDGER_CANARY not in json.dumps(result),
                  f"{label}: results do not disclose the bound literal")

    def headers_of(doc):
        return doc["visual"]["objects"].setdefault("columnHeaders", [])

    def set_headers(value):
        return lambda doc: doc["visual"]["objects"].__setitem__("columnHeaders", value)

    def bundled(mutate):
        def apply(doc):
            mutate(doc)
            doc["position"]["height"] = 301.5
        return apply

    malformed = {"reason": "malformed_scoped_shape", "paths": ["visual.objects.columnHeaders"]}
    height = {"paths": ["position.height"]}

    # grow gains that escaped first-entry detection
    run_case("scoped F1a second entry grows bundled",
             table([grow_entry, {"properties": {}}]),
             bundled(set_headers([grow_entry, grow_entry])), malformed)
    run_case("scoped F1b second grow entry added bundled",
             table([{"properties": {"wordWrap": lit("true")}}]),
             bundled(lambda doc: headers_of(doc).append(grow_entry)), malformed)
    run_case("scoped SW2 ambiguous swap bundled",
             table([grow_entry, {"properties": {}}]),
             bundled(set_headers([{"properties": {}}, grow_entry])), malformed)
    run_case("scoped SW1 ambiguous swap control",
             table([{"properties": {}}, grow_entry]),
             bundled(set_headers([grow_entry, {"properties": {}}])), malformed)
    entry_a = {"properties": {"columnAdjustment": grow, "wordWrap": lit("true")}}
    entry_b = {"properties": {"wordWrap": lit("false")}}
    run_case("scoped SW4 signature-preserving swap bundled",
             table([entry_a, entry_b]),
             bundled(set_headers([{**entry_b, "properties": {**entry_b["properties"],
                                                              "columnAdjustment": grow}},
                                  {"properties": {"wordWrap": lit("true")}}])), malformed)
    run_case("scoped SW3 membership swap bundled",
             table([entry_a, {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             bundled(set_headers([
                 {"selector": {"metadata": "Ledger.Status"},
                  "properties": {"columnAdjustment": grow, "wordWrap": lit("true")}},
                 grow_entry])),
             {"paths": ["position.height", "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment"]})
    run_case("scoped SW2 plus property edit bundled",
             table([grow_entry, {"properties": {}}]),
             bundled(set_headers([{"properties": {"wordWrap": lit("true")}}, grow_entry])),
             malformed)
    run_case("scoped SW2 plus extra entry bundled",
             table([grow_entry, {"properties": {}}]),
             bundled(set_headers([{"properties": {}}, grow_entry, {"properties": {}}])),
             malformed)
    run_case("scoped SW4 plus extra entry bundled",
             table([entry_a, entry_b]),
             bundled(set_headers([{**entry_b, "properties": {**entry_b["properties"],
                                                              "columnAdjustment": grow}},
                                  {"properties": {"wordWrap": lit("true")}},
                                  {"properties": {}}])), malformed)
    run_case("scoped insert non-grow before carrier generic",
             table([grow_entry]),
             set_headers([{"properties": {}}, grow_entry]), None)
    run_case("scoped delete non-grow before carrier ambiguous refuses",
             table([{"properties": {}}, grow_entry]), set_headers([grow_entry]), malformed)
    run_case("scoped colliding membership indistinguishable generic",
             table([grow_entry, {"selector": {"metadata": "Ledger.Status"},
                                 "properties": {"columnAdjustment": grow}}]),
             set_headers([{"selector": {"metadata": "Ledger.Status"},
                           "properties": {"columnAdjustment": grow}}, grow_entry]), None)
    run_case("scoped selector grow gain beside default refuses",
             table([grow_entry, {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             set_headers([{"selector": {"metadata": "Ledger.Status"},
                           "properties": {"columnAdjustment": grow}}, grow_entry]),
             {"paths": ["visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment"]})
    # malformed header classes on grow gain
    run_case("scoped F2b non-dict entry preserved grow append",
             table(["junk"]), lambda doc: headers_of(doc).append(grow_entry), malformed)
    run_case("scoped non-dict entry preserved grow merge",
             table(["junk", {"properties": {}}]),
             set_headers(["junk", grow_entry]), malformed)
    run_case("scoped candidate introduces non-dict entry with grow",
             table(), set_headers([grow_entry, "junk"]), malformed)
    run_case("scoped FB1 non-list headers replaced by grow list",
             table({"a": 1}), set_headers([grow_entry]), malformed)
    run_case("scoped M2 non-dict properties",
             table([{"properties": "junk"}]), set_headers([grow_entry]),
             {"reason": "malformed_scoped_shape",
              "paths": ["visual.objects.columnHeaders.0.properties"]})
    # width creation and repair are scoped
    no_width = {k: v for k, v in ledger_visual()["position"].items() if k != "width"}
    run_case("scoped F3a width created bundled", table(position=no_width),
             bundled(lambda doc: doc["position"].__setitem__("width", 250)), height)
    run_case("scoped F3b width created alone", table(position=no_width),
             lambda doc: doc["position"].__setitem__("width", 250), None)
    run_case("scoped F3c width repaired bundled",
             table(position={**ledger_visual()["position"], "width": "wide"}),
             bundled(lambda doc: doc["position"].__setitem__("width", 250)), height)
    run_case("scoped width true to 1 bundled",
             table(position={**ledger_visual()["position"], "width": True}),
             bundled(lambda doc: doc["position"].__setitem__("width", 1)), height)
    run_case("scoped width false to 0 bundled",
             table(position={**ledger_visual()["position"], "width": False}),
             bundled(lambda doc: doc["position"].__setitem__("width", 0)), height)
    run_case("scoped width true to 1 alone",
             table(position={**ledger_visual()["position"], "width": True}),
             lambda doc: doc["position"].__setitem__("width", 1), None)
    run_case("scoped absent position created with width only",
             {k: v for k, v in table().items() if k != "position"},
             lambda doc: doc.__setitem__("position", {"width": 250}), None)
    run_case("scoped present null position width set",
             table(position=None), lambda doc: doc.__setitem__("position", {"width": 250}),
             {"reason": "malformed_scoped_shape", "paths": ["position"]})
    # pair and comparator exactness
    run_case("scoped width and grow pair alone", table(),
             lambda doc: (doc["position"].__setitem__("width", 250),
                           headers_of(doc).append(grow_entry)), None)
    run_case("scoped width bundled bool swap", table(),
             lambda doc: (doc["position"].__setitem__("width", 250),
                           doc.__setitem__("isHidden", 0)),
             {"paths": ["isHidden"]})
    run_case("scoped grow bundled bool swap", table(),
             lambda doc: (headers_of(doc).append(grow_entry), doc.__setitem__("isHidden", 0)),
             {"paths": ["isHidden"]})
    # neither transition: generic guard carries
    run_case("scoped height only generic", table([grow_entry]),
             lambda doc: doc["position"].__setitem__("height", 301.5), None)
    run_case("scoped colliding identities height only",
             table([grow_entry, {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             lambda doc: doc["position"].__setitem__("height", 301.5), None)
    run_case("scoped selector append beside existing grow",
             table([grow_entry]),
             lambda doc: headers_of(doc).append(
                 {"selector": {"metadata": "Ledger.Status"}, "properties": {}}), None)
    run_case("scoped simultaneous property edits existing grow",
             table([{"properties": {"columnAdjustment": grow, "wordWrap": lit("true")}},
                    {"selector": {"metadata": "Ledger.Status"},
                     "properties": {"wordWrap": lit("true")}}]),
             set_headers([{"properties": {"columnAdjustment": grow, "wordWrap": lit("false")}},
                          {"selector": {"metadata": "Ledger.Status"},
                           "properties": {"wordWrap": lit("false")}}]), None)
    run_case("scoped partial grow removal ambiguous refuses",
             table([grow_entry, grow_entry]), set_headers([grow_entry, {"properties": {}}]),
             malformed)
    run_case("scoped complete grow removal generic",
             table([grow_entry]), bundled(set_headers([{"properties": {}}])), None)
    run_case("scoped non-grow entry deleted beside grow",
             table([grow_entry, {"properties": {}}]), set_headers([grow_entry]), None)
    run_case("scoped width removal generic", table(),
             bundled(lambda doc: doc["position"].pop("width")), None)
    run_case("scoped selector null default grow alone",
             table([{"selector": None, "properties": {}}]),
             set_headers([{"selector": None, "properties": {"columnAdjustment": grow}}]), None)
    run_case("scoped selector null creation refuses",
             table(), set_headers([{"selector": None,
                                    "properties": {"columnAdjustment": grow}}]),
             {"paths": ["visual.objects.columnHeaders.0.selector"]})
    # width-only asymmetry: unchanged malformed headers pass
    run_case("scoped width only unchanged ambiguous headers",
             table([grow_entry, {"properties": {}}]),
             lambda doc: doc["position"].__setitem__("width", 250), None)
    run_case("scoped width only unchanged non-list headers",
             table({"a": 1}), lambda doc: doc["position"].__setitem__("width", 250), None)
    run_case("scoped width only unchanged non-dict entry",
             table(["junk"]), lambda doc: doc["position"].__setitem__("width", 250), None)

    # revision 38 insertion/deletion predicate fixtures
    n_entry = {"properties": {}}
    run_case("scoped insert non-grow after carrier generic",
             table([grow_entry]), set_headers([grow_entry, n_entry]), None)
    run_case("scoped insert non-grow after carrier bundled generic",
             table([grow_entry]), bundled(set_headers([grow_entry, n_entry])), None)
    run_case("scoped insert non-grow before carrier bundled generic",
             table([grow_entry]), bundled(set_headers([n_entry, grow_entry])), None)
    run_case("scoped ambiguous insert shifting grow refuses",
             table([grow_entry, n_entry]),
             set_headers([n_entry, grow_entry, n_entry]), malformed)
    run_case("scoped ambiguous insert shifting grow bundled refuses",
             table([grow_entry, n_entry]),
             bundled(set_headers([n_entry, grow_entry, n_entry])), malformed)
    run_case("scoped ambiguous insert onto absent ordinal refuses",
             table([n_entry, grow_entry]),
             set_headers([n_entry, n_entry, grow_entry]), malformed)
    run_case("scoped ambiguous insert onto absent ordinal bundled refuses",
             table([n_entry, grow_entry]),
             bundled(set_headers([n_entry, n_entry, grow_entry])), malformed)
    run_case("scoped delete preceding non-grow bundled refuses",
             table([n_entry, grow_entry]), bundled(set_headers([grow_entry])), malformed)
    run_case("scoped delete trailing non-grow bundled generic",
             table([grow_entry, n_entry]), bundled(set_headers([grow_entry])), None)

    run_case("scoped ambiguous insert preserving ordinals generic",
             table([grow_entry, n_entry]),
             set_headers([grow_entry, n_entry, n_entry]), None)
    run_case("scoped ambiguous insert preserving ordinals bundled generic",
             table([grow_entry, n_entry]),
             bundled(set_headers([grow_entry, n_entry, n_entry])), None)

    # independently discriminating membership-transfer fixtures
    a_grow = {"properties": {"columnAdjustment": grow, "wordWrap": lit("true")}}
    b_sel = {"selector": {"metadata": "Ledger.Status"},
             "properties": {"wordWrap": lit("false")}}
    run_case("scoped rule ii only membership exchange refuses",
             table([a_grow, b_sel]),
             set_headers([{"selector": {"metadata": "Ledger.Status"},
                           "properties": {"wordWrap": lit("true")}},
                          {"properties": {"columnAdjustment": grow,
                                          "wordWrap": lit("false")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.columnAdjustment",
                        "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment"]})
    run_case("scoped rule iv only selector grow increase refuses",
             table([a_grow, b_sel]),
             set_headers([{"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}},
                          {"selector": {"metadata": "Ledger.Status"},
                           "properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#445566'")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.wordWrap",
                        "visual.objects.columnHeaders.0.properties.fontColor",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})
    # selector-specific entry becoming sole default grow carrier (rule i)
    run_case("scoped selector entry becomes sole carrier refuses",
             table([{"selector": {"metadata": "Ledger.Status"},
                     "properties": {"wordWrap": lit("true")}}]),
             set_headers([{"properties": {"wordWrap": lit("false"),
                                          "columnAdjustment": grow}}]),
             {"paths": ["visual.objects.columnHeaders"]})
    run_case("scoped selector entry becomes sole carrier bundled refuses",
             table([{"selector": {"metadata": "Ledger.Status"},
                     "properties": {"wordWrap": lit("true")}}]),
             bundled(set_headers([{"properties": {"wordWrap": lit("false"),
                                                  "columnAdjustment": grow}}])),
             {"paths": ["position.height", "visual.objects.columnHeaders"]})
    # overlapping residual: rule iii fires despite identity changes
    run_case("scoped overlapping residual ambiguous refuses",
             table([a_grow, n_entry,
                    {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             set_headers([{"selector": {"metadata": "Ledger.Status"},
                           "properties": {"wordWrap": lit("false")}},
                          n_entry,
                          {"properties": {"columnAdjustment": grow,
                                          "wordWrap": lit("true")}}]),
             malformed)
    run_case("scoped overlapping residual ambiguous bundled refuses",
             table([a_grow, n_entry,
                    {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             bundled(set_headers([{"selector": {"metadata": "Ledger.Status"},
                                   "properties": {"wordWrap": lit("false")}},
                                  n_entry,
                                  {"properties": {"columnAdjustment": grow,
                                                  "wordWrap": lit("true")}}])),
             malformed)

    # width engagement takes precedence over grow-generic exceptions
    def width_and(mutate):
        def apply(doc):
            doc["position"]["width"] = 250
            mutate(doc)
        return apply
    run_case("scoped width plus generic insertion refuses",
             table([grow_entry]),
             width_and(set_headers([n_entry, grow_entry])),
             {"paths": ["visual.objects.columnHeaders"]})
    run_case("scoped width plus complete grow removal refuses",
             table([grow_entry]),
             width_and(set_headers([n_entry])),
             {"paths": ["visual.objects.columnHeaders.0.properties.columnAdjustment"]})
    run_case("scoped width plus identity cancellation refuses",
             table([grow_entry, {"selector": {"metadata": "Ledger.Status"},
                                 "properties": {"columnAdjustment": grow}}]),
             width_and(set_headers([{"selector": {"metadata": "Ledger.Status"},
                                     "properties": {"columnAdjustment": grow}},
                                    grow_entry])),
             {"paths": ["visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector"]})

    # missing discriminating controls (design revision 40)
    junk_objects = table()
    junk_objects["visual"]["objects"] = "junk"
    run_case("scoped non-dict objects grow refuses",
             junk_objects,
             lambda doc: doc["visual"].__setitem__(
                 "objects", {"columnHeaders": [grow_entry]}),
             malformed)
    def width_and_ambiguous_gain(doc):
        doc["position"] = {"width": 250}
        doc["visual"]["objects"]["columnHeaders"] = [grow_entry, grow_entry]
    run_case("scoped malformed position and headers precedence",
             table([grow_entry, n_entry], position=None),
             width_and_ambiguous_gain,
             {"reason": "malformed_scoped_shape", "paths": ["position"]})
    run_case("scoped overlapping header classes precedence",
             table([{"properties": "junk"}, "junk"]),
             set_headers([grow_entry, "junk"]),
             malformed)
    run_case("scoped width grow and height refuses",
             table(), bundled(width_and(
                 lambda doc: headers_of(doc).append(grow_entry))),
             {"paths": ["position.height"]})
    run_case("scoped rule ii only bundled refuses",
             table([a_grow, b_sel]),
             bundled(set_headers([{"selector": {"metadata": "Ledger.Status"},
                                   "properties": {"wordWrap": lit("true")}},
                                  {"properties": {"columnAdjustment": grow,
                                                  "wordWrap": lit("false")}}])),
             {"paths": ["position.height",
                        "visual.objects.columnHeaders.0.properties.columnAdjustment",
                        "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment"]})
    run_case("scoped rule iv only bundled refuses",
             table([a_grow, b_sel]),
             bundled(set_headers([{"properties": {"columnAdjustment": grow,
                                                  "fontColor": lit("'#112233'")}},
                                  {"selector": {"metadata": "Ledger.Status"},
                                   "properties": {"columnAdjustment": grow,
                                                  "fontColor": lit("'#445566'")}}])),
             {"paths": ["position.height",
                        "visual.objects.columnHeaders.0.properties.wordWrap",
                        "visual.objects.columnHeaders.0.properties.fontColor",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})
    # opposing identity deltas from property edits alone refuse conservatively
    run_case("scoped opposing deltas property edits refuse",
             table([a_grow, b_sel]),
             set_headers([{"properties": {"columnAdjustment": grow,
                                          "wordWrap": lit("false")}},
                          {"selector": {"metadata": "Ledger.Status"},
                           "properties": {"wordWrap": lit("true")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.wordWrap.expr.Literal.Value",
                        "visual.objects.columnHeaders.1.properties.wordWrap.expr.Literal.Value"]})
    # changed identities, selector-grow count unchanged, no trigger: generic
    run_case("scoped changed identities no trigger generic",
             table([a_grow, b_sel]),
             set_headers([{"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}},
                          {"selector": {"metadata": "Ledger.Status"},
                           "properties": {"fontColor": lit("'#445566'")}}]),
             None)

    run_case("scoped width number to non-number bundled generic",
             table(), bundled(lambda doc: doc["position"].__setitem__("width", "wide")),
             None)
    run_case("scoped non-dict entry replaced without grow generic",
             table(["junk"]), set_headers([n_entry]), None)
    run_case("scoped selector removal beside existing grow generic",
             table([grow_entry, {"selector": {"metadata": "Ledger.Status"},
                                 "properties": {"wordWrap": lit("true")}}]),
             set_headers([grow_entry]), None)
    run_case("scoped selector reorder beside existing grow generic",
             table([grow_entry,
                    {"selector": {"metadata": "Ledger.Status"}, "properties": {}},
                    {"selector": {"metadata": "Ledger.Account"}, "properties": {}}]),
             set_headers([grow_entry,
                          {"selector": {"metadata": "Ledger.Account"}, "properties": {}},
                          {"selector": {"metadata": "Ledger.Status"}, "properties": {}}]),
             None)

    # unilateral membership transfers (rule ii, one identity crosses)
    run_case("scoped unilateral transfer to selector refuses",
             table([a_grow, b_sel]),
             set_headers([{"selector": {"metadata": "Ledger.Account"},
                           "properties": {"wordWrap": lit("true")}},
                          {"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.columnAdjustment",
                        "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})
    run_case("scoped unilateral transfer to default refuses",
             table([a_grow, b_sel]),
             set_headers([{"properties": {"columnAdjustment": grow,
                                          "wordWrap": lit("false")}},
                          {"selector": {"metadata": "Ledger.Account"},
                           "properties": {"fontColor": lit("'#112233'")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.wordWrap.expr.Literal.Value",
                        "visual.objects.columnHeaders.1.selector.metadata",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})
    run_case("scoped unilateral transfer bundled refuses",
             table([a_grow, b_sel]),
             bundled(set_headers([{"selector": {"metadata": "Ledger.Account"},
                                   "properties": {"wordWrap": lit("true")}},
                                  {"properties": {"columnAdjustment": grow,
                                                  "fontColor": lit("'#112233'")}}])),
             {"paths": ["position.height",
                        "visual.objects.columnHeaders.0.properties.columnAdjustment",
                        "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})

    # canonical identity equality: 1 == 1.0 same carrier, true != 1,
    # distinct close decimals are different carriers
    def carrier(value):
        return {"properties": {"columnAdjustment": grow, "tabOrder": value}}
    def carrier_sel(value):
        return {"selector": {"metadata": "Ledger.Status"},
                "properties": {"tabOrder": value}}
    run_case("scoped identity integer float same carrier refuses",
             table([carrier(1), b_sel]),
             set_headers([carrier_sel(1.0),
                          {"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}}]),
             {"paths": ["visual.objects.columnHeaders.0.properties.columnAdjustment",
                        "visual.objects.columnHeaders.0.selector",
                        "visual.objects.columnHeaders.1.selector",
                        "visual.objects.columnHeaders.1.properties.wordWrap",
                        "visual.objects.columnHeaders.1.properties.columnAdjustment",
                        "visual.objects.columnHeaders.1.properties.fontColor"]})
    run_case("scoped identity bool int different carrier generic",
             table([carrier(True), b_sel]),
             set_headers([carrier_sel(1),
                          {"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}}]),
             None)
    run_case("scoped identity close decimals different carrier generic",
             table([carrier(9007199254740993), b_sel]),
             set_headers([carrier_sel(9007199254740992),
                          {"properties": {"columnAdjustment": grow,
                                          "fontColor": lit("'#112233'")}}]),
             None)

    # ambiguous carrier property edit without grow relocation (rule iii)
    run_case("scoped ambiguous carrier property edit refuses",
             table([a_grow, n_entry]),
             set_headers([{"properties": {"columnAdjustment": grow,
                                          "wordWrap": lit("false")}}, n_entry]),
             malformed)
    run_case("scoped ambiguous carrier property edit bundled refuses",
             table([a_grow, n_entry]),
             bundled(set_headers([{"properties": {"columnAdjustment": grow,
                                                  "wordWrap": lit("false")}},
                                  n_entry])),
             malformed)

    run_case("scoped ambiguous non-carrier property edit refuses",
             table([grow_entry, n_entry]),
             set_headers([grow_entry,
                          {"properties": {"wordWrap": lit("true")}}]),
             malformed)
    run_case("scoped ambiguous non-carrier property edit bundled refuses",
             table([grow_entry, n_entry]),
             bundled(set_headers([grow_entry,
                                  {"properties": {"wordWrap": lit("true")}}])),
             malformed)
    run_case("scoped ambiguous selector edit beside refuses",
             table([grow_entry, n_entry, b_sel]),
             set_headers([grow_entry, n_entry,
                          {"selector": {"metadata": "Ledger.Status"},
                           "properties": {"wordWrap": lit("true")}}]),
             malformed)
    def junk_position_width(doc):
        doc["position"] = {"width": 250}
        doc["visual"]["objects"]["columnHeaders"] = [grow_entry]
    run_case("scoped malformed position junk refuses",
             table(position="junk"),
             junk_position_width,
             {"reason": "malformed_scoped_shape", "paths": ["position"]})

    # per-document enforcement boundary: width in A, generic height in B
    label = "scoped multi-document width plus generic height"
    with ledger_workspace({"k_tbl": visual_text(table()),
                           "k_tbl2": visual_text(table())}) as (root, ws, project):
        mirror.pull(ws, project)
        doc_a = json.loads(published_visual(ws, "k_tbl"))
        doc_a["position"]["width"] = 250
        write(str(Path(ws.mirror) / scoped_rel("k_tbl")), json.dumps(doc_a, indent=2))
        doc_b = json.loads(published_visual(ws, "k_tbl2"))
        doc_b["position"]["height"] = 301.5
        write(str(Path(ws.mirror) / scoped_rel("k_tbl2")), json.dumps(doc_b, indent=2))
        both = [str(scoped_rel(name)).replace("\\", "/") for name in ("k_tbl", "k_tbl2")]
        pre = preflight_visual(ws, project, only=both)
        result = push_visual(ws, project)
        check(pre.get("result") == "PREFLIGHT_OK", f"{label}: preflight passes: {pre}")
        check(result.get("result") == "PUSHED", f"{label}: push carries: {result}")
        real_a = json.loads((root / scoped_rel("k_tbl")).read_bytes().decode("utf-8"))
        real_b = json.loads((root / scoped_rel("k_tbl2")).read_bytes().decode("utf-8"))
        check(real_a.get("position") == doc_a.get("position"),
              f"{label}: visual A holds the width edit")
        check(real_b.get("position") == doc_b.get("position"),
              f"{label}: visual B holds the height edit")

    # raw-text precision and internal-error cases
    def raw_case(label, authored, before, after, expect):
        with ledger_workspace({"k_tbl": authored}) as (root, ws, project):
            mirror.pull(ws, project)
            text = published_visual(ws)
            for old, new in (before if isinstance(before, list) else [(before, after)]):
                text = replace_once(text, old, new)
            write(str(Path(ws.mirror) / scoped_rel()), text)
            tree = read_tree(project.report_dir)
            try:
                pre = preflight_visual(ws, project, only=only)
                result = push_visual(ws, project)
            except Exception as err:  # parent implementation may crash; red must complete
                check(False, f"{label}: raised {type(err).__name__}: {err}")
                return
            if expect is None:
                check(pre.get("result") == "PREFLIGHT_OK", f"{label}: preflight passes: {pre}")
                check(result.get("result") == "PUSHED", f"{label}: push carries: {result}")
                real_doc = json.loads((root / scoped_rel()).read_bytes().decode("utf-8"),
                                      parse_float=_decimal.Decimal)
                cand_doc = json.loads(text, parse_float=_decimal.Decimal)
                check(real_doc.get("position") == cand_doc.get("position")
                      and real_doc.get("visual", {}).get("objects", {}).get("columnHeaders")
                      == cand_doc.get("visual", {}).get("objects", {}).get("columnHeaders"),
                      f"{label}: real report holds the edited document")
            else:
                for step, outcome in (("preflight", pre), ("push", result)):
                    check(outcome.get("result") == "UNSUPPORTED"
                          and all(outcome.get(k) == v for k, v in expect.items()
                                  if k != "hint_contains"),
                          f"{label}: {step} refuses {expect}: {outcome}")
                    if "hint_contains" in expect:
                        check(expect["hint_contains"] in outcome.get("hint", ""),
                              f"{label}: {step} hint: {outcome}")
                    elif expect.get("reason") == "malformed_scoped_shape":
                        check("ambiguous or malformed" in outcome.get("hint", "")
                              and "revert the other changes" not in outcome.get("hint", ""),
                              f"{label}: {step} malformed hint: {outcome}")
                    elif "reason" not in expect:
                        check("nothing else riding along" in outcome.get("hint", "")
                              and "reason" not in outcome,
                              f"{label}: {step} scoped hint: {outcome}")
                check(read_tree(project.report_dir) == tree, f"{label}: real report unchanged")

    raw_case("scoped precision bundled decimal", visual_text(table()),
             [('"width": 920.75', '"width": 250'),
              ('"height": 300.5', '"height": 300.50000000000001')], None, height)
    raw_case("scoped precision width detection", visual_text(table()),
             [('"width": 920.75', '"width": 920.75000000000001'),
              ('"height": 300.5', '"height": 301.5')], None, height)
    raw_case("scoped equivalent width spelling bundled generic", visual_text(table()),
             [('"width": 920.75', '"width": 920.750'),
              ('"height": 300.5', '"height": 301.5')], None, None)

    # Decimal conversion is independent of ambient context traps
    huge = "1e1000000000000000000"
    conversion = {"reason": "malformed_scoped_shape", "paths": ["visual"]}
    raw_case("scoped huge exponent candidate width", visual_text(table()),
             '"width": 920.75', f'"width": {huge}', conversion)
    _ctx = _decimal.getcontext()
    _was = _ctx.traps[_decimal.InvalidOperation]
    _ctx.traps[_decimal.InvalidOperation] = False
    try:
        raw_case("scoped huge exponent candidate width trap off", visual_text(table()),
                 '"width": 920.75', f'"width": {huge}', conversion)
    finally:
        _ctx.traps[_decimal.InvalidOperation] = _was
    raw_case("scoped huge exponent real height generic edit",
             visual_text(table()).replace('"height": 300.5', f'"height": {huge}'),
             '"width": 920.75', '"width": 250', conversion)
    # validation precedence: invalid candidate spelling stays unparseable
    raw_case("scoped invalid candidate number spelling", visual_text(table()),
             '"width": 920.75', '"width": +250',
             {"reason": "unparseable_candidate"})

    # conversion matrix: trap settings x document side x candidate kind
    for trap in (True, False):
        _ctx.traps[_decimal.InvalidOperation] = trap
        try:
            raw_case(f"scoped huge exponent candidate generic trap {trap}",
                     visual_text(table()),
                     '"height": 300.5', f'"height": {huge}', conversion)
            raw_case(f"scoped huge exponent real generic trap {trap}",
                     visual_text(table()).replace(
                         '"height": 300.5', f'"height": {huge}'),
                     f'"height": {huge}', '"height": 301.5', conversion)
            raw_case(f"scoped huge exponent real scoped trap {trap}",
                     visual_text(table()).replace(
                         '"height": 300.5', f'"height": {huge}'),
                     [(f'"height": {huge}', '"height": 301.5'),
                      ('"width": 920.75', '"width": 250')], None, conversion)
            raw_case(f"scoped huge exponent candidate scoped trap {trap}",
                     visual_text(table()),
                     '"width": 920.75', f'"width": {huge}', conversion)
        finally:
            _ctx.traps[_decimal.InvalidOperation] = _was
    # exact numeric comparison: precision, underflow, overflow, equivalence
    raw_case("scoped close decimals bundled refuse",
             visual_text(table()).replace(
                 '"width": 920.75', '"width": 1.00000000000000001'),
             [('"width": 1.00000000000000001', '"width": 1.00000000000000002'),
              ('"height": 300.5', '"height": 301.5')], None, height)
    raw_case("scoped underflow width bundled refuse",
             visual_text(table()).replace('"width": 920.75', '"width": 1e-400'),
             [('"width": 1e-400', '"width": 0'),
              ('"height": 300.5', '"height": 301.5')], None, height)
    raw_case("scoped overflow width bundled refuse",
             visual_text(table()).replace('"width": 920.75', '"width": 1e400'),
             [('"width": 1e400', '"width": 2e400'),
              ('"height": 300.5', '"height": 301.5')], None, height)
    raw_case("scoped equivalent integer spelling bundled generic",
             visual_text(table()).replace('"width": 920.75', '"width": 250.0'),
             [('"width": 250.0', '"width": 250'),
              ('"height": 300.5', '"height": 301.5')], None, None)
    # validation precedence: schema mismatch keeps existing refusal
    raw_case("scoped schema mismatch boundary", visual_text(table()),
             'visualContainer/2.13.0/schema.json',
             'visualContainer/2.12.0/schema.json',
             {"paths": ["$schema"], "hint_contains": "$schema"})
    raw_case("scoped schema mismatch precedence over conversion", visual_text(table()),
             [('visualContainer/2.13.0/schema.json',
               'visualContainer/2.12.0/schema.json'),
              ('"width": 920.75', '"width": 1e1000000000000000000')], None,
             {"paths": ["$schema"], "hint_contains": "$schema"})

    # validation precedence: real document rejected by pbir.parse_json
    label = "scoped duplicate key real document boundary"
    dup_text = visual_text(table()).replace(
        '"position":',
        '"position": {"x": 1, "y": 2, "z": 3, "width": 100, "height": 50}, "position":', 1)
    with ledger_workspace({"k_tbl": dup_text}) as (root, ws, project):
        try:
            mirror.pull(ws, project)
            check(False, f"{label}: pull refuses the unparseable real document")
        except common.PbzError as err:
            check(err.code == "REFUSED" and "visual.json" in str(err),
                  f"{label}: pull refuses before the scoped guard: {err}")

    # real-side numeric token accepted by pbir.parse_json but rejected by
    # tokens.ASCII_NUMBER_RE (unicode digit in the raw token)
    raw_case("scoped unicode digit real width",
             visual_text(table()).replace('"width": 920.75', '"width": 1\u0662'),
             '"height": 300.5', '"height": 301.5',
             {"reason": "unparseable_candidate"})

    raw_case("scoped unicode digit real width replaced",
             visual_text(table()).replace('"width": 920.75', '"width": 1\u0662'),
             '"width": 1\u0662', '"width": 250',
             {"reason": "malformed_scoped_shape", "paths": ["visual"]})
    run_case("scoped selector null default grow bundled refuses",
             table([{"selector": None, "properties": {}}]),
             bundled(set_headers([{"selector": None,
                                   "properties": {"columnAdjustment": grow}}])),
             height)
    run_case("scoped ambiguous selector edit beside bundled refuses",
             table([grow_entry, n_entry, b_sel]),
             bundled(set_headers([grow_entry, n_entry,
                                  {"selector": {"metadata": "Ledger.Status"},
                                   "properties": {"wordWrap": lit("true")}}])),
             malformed)
    run_case("scoped M2 non-dict properties indexed",
             table([b_sel, {"properties": "junk"}]),
             set_headers([b_sel, grow_entry]),
             {"reason": "malformed_scoped_shape",
              "paths": ["visual.objects.columnHeaders.1.properties"]})

    raw_case("scoped identity close decimals raw different carrier generic",
             visual_text(table([carrier(111), b_sel])).replace(
                 '"tabOrder": 111', '"tabOrder": 1.00000000000000001'),
             [('      "columnHeaders": [\n        {\n          "properties": {',
               '      "columnHeaders": [\n        {\n'
               '          "selector": {"metadata": "Ledger.Account"},\n'
               '          "properties": {'),
              ('            "columnAdjustment": {\n'
               '              "expr": {\n'
               '                "Literal": {\n'
               '                  "Value": "\'growToFit\'"\n'
               '                }\n'
               '              }\n'
               '            },\n'
               '            "tabOrder": 1.00000000000000001',
               '            "tabOrder": 1.00000000000000002'),
              ('          "selector": {\n'
               '            "metadata": "Ledger.Status"\n'
               '          },\n'
               '          "properties": {\n'
               '            "wordWrap": {',
               '          "properties": {\n'
               '            "columnAdjustment": {\n'
               '              "expr": {\n'
               '                "Literal": {\n'
               '                  "Value": "\'growToFit\'"\n'
               '                }\n'
               '              }\n'
               '            },\n'
               '            "wordWrap": {'),
              ('"Value": "false"', '"Value": "true"')],
             None, None)

    label = "scoped internal guard error"
    with ledger_workspace({"k_tbl": visual_text(table())}) as (root, ws, project):
        mirror.pull(ws, project)
        doc = json.loads(published_visual(ws))
        doc["position"]["height"] = 301.5
        write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
        tree = read_tree(project.report_dir)
        with patch.object(mirror, "_scoped_py", side_effect=RuntimeError("forced"), create=True):
            pre = preflight_visual(ws, project, only=only)
            result = push_visual(ws, project)
        for step, outcome in (("preflight", pre), ("push", result)):
            check(outcome.get("result") == "UNSUPPORTED"
                  and outcome.get("reason") == "scoped_guard_internal"
                  and outcome.get("paths") == ["visual"]
                  and "could not verify" in outcome.get("hint", ""),
                  f"{label}: {step} refuses internal: {outcome}")
        check(read_tree(project.report_dir) == tree, f"{label}: real report unchanged")

    label = "scoped post-conversion value error"
    with ledger_workspace({"k_tbl": visual_text(table())}) as (root, ws, project):
        mirror.pull(ws, project)
        doc = json.loads(published_visual(ws))
        doc["position"]["height"] = 301.5
        write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
        tree = read_tree(project.report_dir)
        with patch.object(mirror, "_grow_changed", side_effect=ValueError("forced"), create=True):
            pre = preflight_visual(ws, project, only=only)
            result = push_visual(ws, project)
        for step, outcome in (("preflight", pre), ("push", result)):
            check(outcome.get("result") == "UNSUPPORTED"
                  and outcome.get("reason") == "scoped_guard_internal"
                  and outcome.get("paths") == ["visual"]
                  and "could not verify" in outcome.get("hint", ""),
                  f"{label}: {step} refuses internal: {outcome}")
        check(read_tree(project.report_dir) == tree, f"{label}: real report unchanged")


def test_scoped_edit_guard_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    scoped_edit_guard_scenarios(check)
    assert not failures, "\n".join(failures)


def test_grow_to_fit_scenarios():
    """Pytest entry point for the same scenarios the offline script runs."""
    failures = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    grow_to_fit_scenarios(check)
    assert not failures, "\n".join(failures)


class _UnsafeMirrorTestBase(unittest.TestCase):
    """Shared synthetic workspace and environment isolation for PKG-N-18 mirror tests."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-unsafe-mirror-")
        self.addCleanup(self.tmp.cleanup)
        env_updates = {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")}
        if os.name != "nt":
            env_updates["PBZ_FAKE_DPAPI"] = "1"
            env_updates["PBZ_TEST_HARNESS"] = "1"
        env_patch = patch.dict(os.environ, env_updates)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        had_unsafe = "PBZ_UNSAFE" in os.environ
        prev_unsafe = os.environ.pop("PBZ_UNSAFE", None)

        def _restore_unsafe():
            if had_unsafe:
                os.environ["PBZ_UNSAFE"] = prev_unsafe
            else:
                os.environ.pop("PBZ_UNSAFE", None)

        self.addCleanup(_restore_unsafe)

    def _pulled_mini(self, name="ws"):
        root = os.path.join(self.tmp.name, name)
        build(root)
        ws = common.Workspace(root)
        project = ws.project()
        mirror.pull(ws, project)
        return root, ws, project

    def _edit_model(self, ws, project, suffix="\n\t// model edit\n"):
        path = os.path.join(project.mirror_model, "definition", "tables", "Person.tmdl")
        with open(path, encoding="utf-8", newline="") as handle:
            text = handle.read()
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text.replace("formatString: #,0", "formatString: #,0.0") + suffix)

    def _edit_report(self, ws, project):
        path = os.path.join(project.mirror_report, "definition", "pages", "p1", "page.json")
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        doc["width"] = 1281
        write(path, json.dumps(doc, indent=2))

    def _run_cli(self, argv, *, human=True):
        from pbz import cli
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with patch("pbz.consent._human_terminal", return_value=human), \
             redirect_stdout(out_buf), \
             redirect_stderr(err_buf):
            try:
                rc = cli.main(list(argv))
            except SystemExit as exc:
                self.fail(f"cli.main({argv!r}) exited via SystemExit({exc.code}): stderr={err_buf.getvalue()!r}")
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()


class UnsafePushWaiverTests(_UnsafeMirrorTestBase):
    """PKG-N-18 chunk 2: push/preflight reason-level waivers and retained refusals."""

    def _require_unsafe_params(self):
        if "unsafe" not in inspect.signature(mirror.push).parameters:
            self.fail("mirror.push() does not accept unsafe parameter yet")
        if "unsafe" not in inspect.signature(mirror.preflight).parameters:
            self.fail("mirror.preflight() does not accept unsafe parameter yet")

    def test_desktop_open_waived_and_retained_desktop_pq_refusals(self):
        self._require_unsafe_params()
        cases = (
            ("safe-desktop-open", False, "model", {"unsaved": False}, False, False, "DESKTOP_OPEN", None),
            ("unsafe-desktop-open-waived", True, "model", {"unsaved": False}, False, False, "PUSHED", ["DESKTOP_OPEN"]),
            ("unsafe-desktop-closed-clean", True, "model", None, False, False, "PUSHED", None),
            ("unsafe-desktop-open-report-reload-clean", True, "report", {"unsaved": False}, True, False, "PUSHED", None),
            ("unsafe-desktop-dirty-model", True, "model", {"unsaved": True}, False, False, "DESKTOP_DIRTY", None),
            ("unsafe-desktop-unknown-dirty-model", True, "model", {"unsaved": None}, False, False, "DESKTOP_DIRTY", None),
            ("unsafe-desktop-unknown-dirty-report", True, "report", {"unsaved": None}, False, False, "DESKTOP_DIRTY", None),
            ("unsafe-desktop-missing-dirty-report", True, "report", {"pid": 1}, False, False, "DESKTOP_DIRTY", None),
            ("unsafe-desktop-dirty-report-reload", True, "report", {"unsaved": True}, True, False, "DESKTOP_DIRTY", None),
            ("unsafe-pending-pq-closed", True, "model", None, False, True, "PENDING_PQ_CHANGES", None),
            ("unsafe-pending-pq-also-open", True, "model", {"unsaved": False}, False, True, "PENDING_PQ_CHANGES", None),
        )
        for label, use_unsafe, edit_kind, inst, reload_flag, pending_pq, expected_res, expected_waivers in cases:
            with self.subTest(case=label):
                root, ws, project = self._pulled_mini(label)
                if edit_kind == "model":
                    self._edit_model(ws, project)
                else:
                    self._edit_report(ws, project)
                if pending_pq:
                    write(os.path.join(project.model_dir, ".pbi", "unappliedChanges.json"), "{}")
                before_real = read_tree(project.model_dir)
                before_report = read_tree(project.report_dir)
                with patch("pbz.mirror.desktop.find_instance", return_value=inst), \
                     patch("pbz.mirror.validate.run_stage", return_value=[]):
                    res = mirror.push(ws, project, reload=reload_flag, unsafe=use_unsafe)
                self.assertEqual(res.get("result"), expected_res, res)
                if expected_waivers is None:
                    self.assertNotIn("unsafe_waivers", res)
                else:
                    self.assertEqual(res.get("unsafe_waivers"), expected_waivers)
                if expected_res != "PUSHED":
                    self.assertEqual(read_tree(project.model_dir), before_real)
                    self.assertEqual(read_tree(project.report_dir), before_report)
                else:
                    if edit_kind == "model":
                        self.assertNotEqual(read_tree(project.model_dir), before_real)
                    else:
                        self.assertNotEqual(read_tree(project.report_dir), before_report)

    def test_scoped_extra_paths_waived_and_retained_scoped_and_push_refusals(self):
        self._require_unsafe_params()

        def _scoped_doc():
            return visual_text(ledger_visual())

        with self.subTest(case="safe-scoped-extra-paths-refuses"):
            with ledger_workspace({"k_tbl": _scoped_doc()}) as (root, ws, project):
                mirror.pull(ws, project)
                doc = json.loads(published_visual(ws))
                doc["position"]["width"] = 880.25
                doc["position"]["height"] = 301.5
                write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
                before = (root / scoped_rel()).read_bytes()
                res = push_visual(ws, project)
                self.assertEqual(res.get("result"), "UNSUPPORTED")
                self.assertEqual(res.get("paths"), ["position.height"])
                self.assertNotIn("unsafe_waivers", res)
                self.assertEqual((root / scoped_rel()).read_bytes(), before)

        for desktop_inst, expected_waivers in (
            (None, ["scoped_extra_paths"]),
            ({"unsaved": False}, ["DESKTOP_OPEN", "scoped_extra_paths"]),
        ):
            with self.subTest(case="unsafe-scoped-extra-paths-waived", open=bool(desktop_inst)):
                with ledger_workspace({"k_tbl": _scoped_doc()}) as (root, ws, project):
                    mirror.pull(ws, project)
                    doc = json.loads(published_visual(ws))
                    doc["position"]["width"] = 880.25
                    doc["position"]["height"] = 301.5
                    write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
                    with patch("pbz.mirror.desktop.find_instance", return_value=desktop_inst), \
                         patch("pbz.mirror.validate.run_stage", return_value=[]):
                        res = mirror.push(ws, project, unsafe=True)
                    self.assertEqual(res.get("result"), "PUSHED", res)
                    self.assertEqual(res.get("unsafe_waivers"), expected_waivers)
                    real_doc = json.loads((root / scoped_rel()).read_bytes().decode("utf-8"))
                    self.assertEqual(real_doc["position"]["width"], 880.25)
                    self.assertEqual(real_doc["position"]["height"], 301.5)

        with self.subTest(case="retained-malformed-scoped-shape"):
            bad_pos = ledger_visual()
            bad_pos["position"] = None
            with ledger_workspace({"k_tbl": visual_text(bad_pos)}) as (root, ws, project):
                mirror.pull(ws, project)
                doc = json.loads(published_visual(ws))
                doc["position"] = {"width": 250}
                write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
                before = (root / scoped_rel()).read_bytes()
                with patch("pbz.mirror.desktop.find_instance", return_value=None), \
                     patch("pbz.mirror.validate.run_stage", return_value=[]):
                    res = mirror.push(ws, project, unsafe=True)
                self.assertEqual(res.get("result"), "UNSUPPORTED")
                self.assertEqual(res.get("reason"), "malformed_scoped_shape")
                self.assertEqual((root / scoped_rel()).read_bytes(), before)

        with self.subTest(case="retained-scoped-guard-internal"):
            with ledger_workspace({"k_tbl": _scoped_doc()}) as (root, ws, project):
                mirror.pull(ws, project)
                doc = json.loads(published_visual(ws))
                doc["position"]["width"] = 880.25
                write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
                before = (root / scoped_rel()).read_bytes()
                with patch("pbz.mirror.desktop.find_instance", return_value=None), \
                     patch("pbz.mirror.validate.run_stage", return_value=[]), \
                     patch.object(mirror, "_scoped_py", side_effect=RuntimeError("forced")):
                    res = mirror.push(ws, project, unsafe=True)
                self.assertEqual(res.get("result"), "UNSUPPORTED")
                self.assertEqual(res.get("reason"), "scoped_guard_internal")
                self.assertEqual((root / scoped_rel()).read_bytes(), before)

        with self.subTest(case="retained-unparseable-and-schema-mismatch"):
            for kind in ("unparseable", "schema"):
                with ledger_workspace({"k_tbl": _scoped_doc()}) as (root, ws, project):
                    mirror.pull(ws, project)
                    pub = published_visual(ws)
                    mut = pub[:-1] if kind == "unparseable" else pub.replace("/2.13.0/", "/2.10.0/")
                    write(str(Path(ws.mirror) / scoped_rel()), mut)
                    before = (root / scoped_rel()).read_bytes()
                    with patch("pbz.mirror.desktop.find_instance", return_value=None), \
                         patch("pbz.mirror.validate.run_stage", return_value=[]):
                        res = mirror.push(ws, project, unsafe=True)
                    self.assertEqual(res.get("result"), "UNSUPPORTED")
                    if kind == "unparseable":
                        self.assertEqual(res.get("reason"), "unparseable_candidate")
                    else:
                        self.assertEqual(res.get("paths"), ["$schema"])
                    self.assertEqual((root / scoped_rel()).read_bytes(), before)

        for retained in ("conflict", "unknown_token", "added_exists", "staged_invalid"):
            with self.subTest(retained_push_refusal=retained):
                root, ws, project = self._pulled_mini(f"ret-{retained}")
                if retained == "conflict":
                    self._edit_model(ws, project)
                    real_p = os.path.join(project.model_dir, "definition", "tables", "Person.tmdl")
                    with open(real_p, "ab") as handle:
                        handle.write(b"\n")
                    expected = "CONFLICT"
                elif retained == "unknown_token":
                    self._edit_model(ws, project, suffix='\n\tmeasure Bad = "«unknown#99999»"\n')
                    expected = "UNKNOWN_TOKEN"
                elif retained == "added_exists":
                    rel = f"{project.name}.SemanticModel/definition/tables/Extra.tmdl"
                    write(os.path.join(ws.mirror, *rel.split("/")), "table Extra\n")
                    write(os.path.join(ws.root, *rel.split("/")), "table Extra\n")
                    expected = "CONFLICT"
                else:
                    self._edit_model(ws, project)
                    expected = "INVALID"
                findings = [{"severity": "error", "code": "TOM_BAD", "where": "model", "message": "bad"}] \
                    if retained == "staged_invalid" else []
                with patch("pbz.mirror.desktop.find_instance", return_value={"unsaved": False}), \
                     patch("pbz.mirror.validate.run_stage", return_value=findings):
                    res = mirror.push(ws, project, unsafe=True)
                self.assertEqual(res.get("result"), expected, res)

    def test_unsafe_preflight_parity_and_safe_preflight_unchanged(self):
        self._require_unsafe_params()
        safe_cases = (
            ("safe-open", {"unsaved": False}, False),
            ("safe-dirty", {"unsaved": True}, False),
            ("safe-pending-pq", None, True),
        )
        for label, inst, pq in safe_cases:
            with self.subTest(case=label):
                root, ws, project = self._pulled_mini(label)
                self._edit_model(ws, project)
                if pq:
                    write(os.path.join(project.model_dir, ".pbi", "unappliedChanges.json"), "{}")
                with patch("pbz.mirror.desktop.find_instance", return_value=inst), \
                     patch("pbz.mirror.validate.run_stage", return_value=[]):
                    res = mirror.preflight(ws, project, unsafe=False)
                self.assertEqual(res.get("result"), "PREFLIGHT_OK")
                self.assertNotIn("unsafe_waivers", res)
                self.assertNotIn("unsafe", res)

        unsafe_cases = (
            ("unsafe-closed-clean", None, False, "PREFLIGHT_OK", None),
            ("unsafe-open-waived", {"unsaved": False}, False, "PREFLIGHT_OK", ["DESKTOP_OPEN"]),
            ("unsafe-dirty-refuses", {"unsaved": True}, False, "DESKTOP_DIRTY", None),
            ("unsafe-pending-pq-closed-refuses", None, True, "PENDING_PQ_CHANGES", None),
            ("unsafe-pending-pq-open-refuses", {"unsaved": False}, True, "PENDING_PQ_CHANGES", None),
        )
        for label, inst, pq, expected_res, expected_waivers in unsafe_cases:
            with self.subTest(case=label):
                root, ws, project = self._pulled_mini(label)
                self._edit_model(ws, project)
                if pq:
                    write(os.path.join(project.model_dir, ".pbi", "unappliedChanges.json"), "{}")
                with patch("pbz.mirror.desktop.find_instance", return_value=inst), \
                     patch("pbz.mirror.validate.run_stage", return_value=[]):
                    res = mirror.preflight(ws, project, unsafe=True)
                self.assertEqual(res.get("result"), expected_res, res)
                if expected_res == "PREFLIGHT_OK":
                    self.assertIs(res.get("unsafe"), True)
                if expected_waivers is None:
                    self.assertNotIn("unsafe_waivers", res)
                else:
                    self.assertEqual(res.get("unsafe_waivers"), expected_waivers)
                self.assertFalse(os.path.exists(os.path.join(ws.pbz_dir, "evidence.jsonl")))
                self.assertFalse(os.path.exists(os.path.join(ws.pbz_dir, "push-log.jsonl")))

        for inst, expected_waivers in (
            (None, ["scoped_extra_paths"]),
            ({"unsaved": False}, ["DESKTOP_OPEN", "scoped_extra_paths"]),
        ):
            with self.subTest(case="unsafe-preflight-scoped-extra-paths", open=bool(inst)):
                with ledger_workspace({"k_tbl": visual_text(ledger_visual())}) as (_root, ws, project):
                    mirror.pull(ws, project)
                    doc = json.loads(published_visual(ws))
                    doc["position"]["width"] = 880.25
                    doc["position"]["height"] = 301.5
                    write(str(Path(ws.mirror) / scoped_rel()), json.dumps(doc, indent=2))
                    only = [str(scoped_rel("k_tbl")).replace("\\", "/")]
                    with patch("pbz.mirror.desktop.find_instance", return_value=inst), \
                         patch("pbz.mirror.validate.run_stage", return_value=[]):
                        res = mirror.preflight(ws, project, only=only, unsafe=True)
                    self.assertEqual(res.get("result"), "PREFLIGHT_OK", res)
                    self.assertIs(res.get("unsafe"), True)
                    self.assertEqual(res.get("unsafe_waivers"), expected_waivers)


class UnsafeProvenanceAndArtifactTests(_UnsafeMirrorTestBase):
    """PKG-N-18 chunk 2: push-log unsafe_waivers, handoff/docs readers, and persistence outcomes."""

    def test_handoff_and_docs_waived_absent_malformed_and_missing_log_readers(self):
        from pbz import docs, dpapi, evidence

        with self.subTest(case="valid-waived-entry-labeled-by-handoff-and-docs"):
            root, ws, project = self._pulled_mini("reader-valid")
            os.makedirs(ws.pbz_dir, exist_ok=True)
            with open(os.path.join(ws.pbz_dir, "push-log.jsonl"), "w", encoding="utf-8") as handle:
                handle.write(json.dumps({
                    "stamp": "20260101_000001_aaaaaaaa",
                    "project": project.name,
                    "objects": ["~ measure Owner Hours"],
                    "unsafe_waivers": ["DESKTOP_OPEN"],
                }) + "\n")
            ho = handoff.build(ws, project)
            self.assertIn("waived", ho["checklist"].lower())
            self.assertIn("DESKTOP_OPEN", ho["checklist"])
            doc = docs.collect(ws, project)
            self.assertEqual(doc["changelog_status"], "COMPLETE")
            self.assertEqual(len(doc["changelog"]), 1)
            self.assertEqual(doc["changelog"][0].get("unsafe_waivers"), ["DESKTOP_OPEN"])
            md = docs.render_md(doc)
            ht = docs.render_html(doc)
            self.assertIn("waived", md.lower())
            self.assertIn("DESKTOP_OPEN", md)
            self.assertIn("waived", ht.lower())
            self.assertIn("DESKTOP_OPEN", ht)

        with self.subTest(case="absent-field-neither-waived-nor-asserted-clean"):
            root, ws, project = self._pulled_mini("reader-absent")
            os.makedirs(ws.pbz_dir, exist_ok=True)
            with open(os.path.join(ws.pbz_dir, "push-log.jsonl"), "w", encoding="utf-8") as handle:
                handle.write(json.dumps({
                    "stamp": "20260101_000001_aaaaaaaa",
                    "project": project.name,
                    "objects": ["~ measure Owner Hours"],
                }) + "\n")
            ho = handoff.build(ws, project)
            self.assertNotIn("waived", ho["checklist"].lower())
            self.assertNotIn("clean", ho["checklist"].lower())
            doc = docs.collect(ws, project)
            self.assertEqual(doc["changelog_status"], "COMPLETE")
            self.assertNotIn("unsafe_waivers", doc["changelog"][0])
            self.assertNotIn("waived", docs.render_md(doc).lower())
            self.assertNotIn("clean", docs.render_md(doc).lower())

        malformed_cases = (
            ("empty-list", []),
            ("duplicates", ["DESKTOP_OPEN", "DESKTOP_OPEN"]),
            ("unsorted", ["scoped_extra_paths", "DESKTOP_OPEN"]),
            ("unknown-reason", ["DESKTOP_DIRTY"]),
            ("non-list-str", "DESKTOP_OPEN"),
            ("non-list-int", 42),
        )
        for label, bad_val in malformed_cases:
            with self.subTest(malformed_waivers=label):
                root, ws, project = self._pulled_mini(f"reader-bad-{label}")
                os.makedirs(ws.pbz_dir, exist_ok=True)
                with open(os.path.join(ws.pbz_dir, "push-log.jsonl"), "w", encoding="utf-8") as handle:
                    handle.write(json.dumps({
                        "stamp": "20260101_000002_bbbbbbbb",
                        "project": project.name,
                        "objects": ["~ measure Owner Hours"],
                        "unsafe_waivers": bad_val,
                    }) + "\n")
                with self.assertRaises(common.PbzError) as caught:
                    handoff.build(ws, project)
                self.assertEqual(caught.exception.code, "REFUSED")
                doc = docs.collect(ws, project)
                self.assertEqual(doc["changelog"], [])
                self.assertEqual(doc["changelog_status"], "INCOMPLETE")
                self.assertEqual(doc["changelog_skipped"], 1)
                self.assertNotIn("DESKTOP_DIRTY", docs.render_md(doc))
                self.assertNotIn("DESKTOP_DIRTY", docs.render_html(doc))

        with self.subTest(case="missing-log-beside-waived-bound-evidence"):
            root, ws, project = self._pulled_mini("reader-missing-log")
            os.makedirs(ws.pbz_dir, exist_ok=True)
            key = dpapi.load_key(ws.private)
            prev = evidence._anchor(ws)
            rec = {
                "ts": "2026-01-02T03:04:05",
                "project": project.name,
                "verb": "push",
                "mirror_rev": evidence.mirror_rev(ws, project),
                "real_rev": evidence.real_rev(ws, project),
                "stage": "BOUND",
                "scope": "push",
                "summary": {
                    "result": "PUSHED", "errors": 0, "tom": True,
                    "validation": {"tom": "PASS", "report_schema": "PASS"},
                    "outcome": "PASS", "unsafe_waivers": ["DESKTOP_OPEN"],
                },
                "chain_prev": prev,
            }
            rec["chain_mac"] = evidence._mac(key, prev, rec)
            with open(os.path.join(ws.pbz_dir, "evidence.jsonl"), "w", encoding="utf-8") as handle:
                handle.write(json.dumps(rec) + "\n")
            ho = handoff.build(ws, project)
            self.assertEqual(ho.get("result"), "NOTHING_NEW")
            self.assertNotIn("waived", json.dumps(ho).lower())
            self.assertNotIn("clean", json.dumps(ho).lower())

    def test_waived_push_writes_push_log_and_safe_readers_label_it(self):
        from pbz import docs
        if "unsafe" not in inspect.signature(mirror.push).parameters:
            self.fail("mirror.push() does not accept unsafe parameter yet")
        root, ws, project = self._pulled_mini("waived-e2e")
        self._edit_model(ws, project)
        with patch("pbz.mirror.desktop.find_instance", return_value={"unsaved": False}), \
             patch("pbz.mirror.validate.run_stage", return_value=[]):
            pushed = mirror.push(ws, project, unsafe=True)
        self.assertEqual(pushed.get("result"), "PUSHED")
        self.assertEqual(pushed.get("unsafe_waivers"), ["DESKTOP_OPEN"])
        log_path = os.path.join(ws.pbz_dir, "push-log.jsonl")
        with open(log_path, encoding="utf-8") as handle:
            entries = [json.loads(ln) for ln in handle if ln.strip()]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].get("unsafe_waivers"), ["DESKTOP_OPEN"])
        ho = handoff.build(ws, project)
        self.assertIn("waived", ho["checklist"].lower())
        self.assertIn("DESKTOP_OPEN", ho["checklist"])
        doc = docs.collect(ws, project)
        self.assertEqual(doc["changelog"][0].get("unsafe_waivers"), ["DESKTOP_OPEN"])
        self.assertIn("waived", docs.render_md(doc).lower())
        self.assertIn("waived", docs.render_html(doc).lower())

    def test_four_persistence_outcomes_and_cli_not_recorded(self):
        from pbz import evidence
        outcomes = (
            ("both-recorded", False, False),
            ("evidence-only-missing-log", True, False),
            ("log-only-evidence-not-recorded", False, True),
            ("both-missing", True, True),
        )
        for label, fail_log, fail_ev in outcomes:
            with self.subTest(outcome=label):
                root, ws, project = self._pulled_mini(f"cli-{label}")
                self._edit_model(ws, project)
                with ExitStack() as stack:
                    stack.enter_context(patch("pbz.mirror.desktop.find_instance", return_value={"unsaved": False}))
                    stack.enter_context(patch("pbz.mirror.validate.run_stage", return_value=[]))
                    if fail_log:
                        stack.enter_context(patch("pbz.mirror._log_push", side_effect=OSError("log fail")))
                    if fail_ev:
                        stack.enter_context(patch("pbz.evidence.record", side_effect=OSError("ev fail")))
                    rc, data, err = self._run_cli(["--unsafe", "--workspace", root, "push"], human=True)

                self.assertEqual(rc, 0, data)
                self.assertIn("UNSAFE", err)
                self.assertIs(data.get("unsafe"), True)
                self.assertEqual(data.get("result"), "PUSHED")
                self.assertEqual(data.get("unsafe_waivers"), ["DESKTOP_OPEN"])

                ev_path = os.path.join(ws.pbz_dir, "evidence.jsonl")
                log_path = os.path.join(ws.pbz_dir, "push-log.jsonl")
                if fail_log:
                    codes = [w.get("code") for w in data.get("warnings", [])]
                    self.assertIn("POST_COMMIT_HISTORY", codes)
                    self.assertFalse(os.path.exists(log_path))
                else:
                    self.assertTrue(os.path.exists(log_path))

                if fail_ev:
                    self.assertEqual(data.get("evidence_status"), "NOT_RECORDED")
                    self.assertFalse(os.path.exists(ev_path))
                else:
                    self.assertNotEqual(data.get("evidence_status"), "NOT_RECORDED")
                    self.assertTrue(os.path.exists(ev_path))
                    with open(ev_path, encoding="utf-8") as handle:
                        ev_lines = [json.loads(ln) for ln in handle if ln.strip()]
                    bound = [r for r in ev_lines if r.get("stage") == "BOUND"]
                    self.assertEqual(len(bound), 1)
                    self.assertEqual(bound[0]["summary"].get("unsafe_waivers"), ["DESKTOP_OPEN"])

                ho = handoff.build(ws, project)
                if fail_log:
                    self.assertEqual(ho.get("result"), "NOTHING_NEW")
                    self.assertNotIn("waived", json.dumps(ho).lower())
                    self.assertNotIn("clean", json.dumps(ho).lower())
                else:
                    self.assertIn("waived", ho["checklist"].lower())
                    self.assertIn("DESKTOP_OPEN", ho["checklist"])

                with patch("pbz.changes.run", return_value={"result": "NO_HISTORY"}), \
                     patch("pbz.consumers.load_registry", return_value={"consumers": []}), \
                     patch("pbz.handoff.write_packet", return_value="pbz-workspace/REVIEW.md"):
                    rev = evidence.review(ws, project)
                bound_stage = next(s for s in rev["evidence"] if s["stage"] == "BOUND")
                if fail_ev:
                    self.assertEqual(bound_stage["status"], "NOT_RUN")
                else:
                    self.assertEqual(bound_stage["status"], "CURRENT")


class UnsafeDiffRenderTests(_UnsafeMirrorTestBase):
    """PKG-N-18 chunk 2: unsafe diff patch detokenization, hygiene, and artifact redaction."""

    def test_unsafe_diff_patch_detokenizes_both_sides_missing_opaque_and_hygiene(self):
        if "unsafe" not in inspect.signature(mirror.diff).parameters:
            self.fail("mirror.diff() does not accept unsafe parameter yet")
        root, ws, project = self._pulled_mini("diff-render")
        pt = os.path.join(project.mirror_model, "definition", "tables", "Person.tmdl")
        with open(pt, encoding="utf-8", newline="") as handle:
            mirror_text = handle.read()
        tm = tokens.TokenMap(ws.private)
        jane_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "Jane Doe")
        zed_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "Zed Quill")
        payload_tok = next(t for t in tokens.TOKEN_RE.findall(mirror_text) if t.startswith("«payload:Person#"))
        opaque_tok = tm.opaque("Person[Name]", "ab" * 32)
        multi_val = "line1\n-FAKE_REMOVED\n+FAKE_ADDED\r\x1b[31m\x00end"
        multi_tok = tm.lit("Person[Name]", multi_val, "string", "tmdl", multi_val)
        tm.save()

        edited = mirror_text.replace(f'Person[Name] = "{jane_tok}"', f'Person[Name] = "{zed_tok}"', 1)
        edited += (
            f'\n\tmeasure ExtraDiff = "{opaque_tok}" & "{multi_tok}" & "«lit#999999»" & "{payload_tok}"\n'
            f'\t\tlineageTag: eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee\n'
        )
        with open(pt, "w", encoding="utf-8", newline="") as handle:
            handle.write(edited)

        safe = mirror.diff(ws, project, patch=True, unsafe=False)
        self.assertIn(jane_tok, safe["patch"])
        self.assertIn(zed_tok, safe["patch"])
        self.assertNotIn("Jane Doe", safe["patch"])
        self.assertNotIn("Zed Quill", safe["patch"])
        self.assertNotIn(BLOB, safe["patch"])

        un = mirror.diff(ws, project, patch=True, unsafe=True)
        patch_text = un["patch"]
        self.assertIn("Jane Doe", patch_text)
        self.assertIn("Zed Quill", patch_text)
        self.assertNotIn(jane_tok, patch_text)
        self.assertNotIn(zed_tok, patch_text)
        self.assertIn("«lit#999999»", patch_text)
        self.assertIn(opaque_tok, patch_text)
        self.assertIn(BLOB, patch_text)
        for line in patch_text.splitlines():
            self.assertFalse(line.startswith("-FAKE_REMOVED"), patch_text)
            self.assertFalse(line.startswith("+FAKE_ADDED"), patch_text)
        self.assertNotIn("\x1b", patch_text)
        self.assertNotIn("\x00", patch_text)
        self.assertNotIn("\r", patch_text)
        with open(pt, encoding="utf-8", newline="") as handle:
            disk_after = handle.read()
        self.assertIn(zed_tok, disk_after)
        self.assertNotIn("Zed Quill", disk_after)

    def test_persisted_artifacts_stay_redacted_after_unsafe_runs(self):
        root, ws, project = self._pulled_mini("persist-redacted")
        pt = os.path.join(project.mirror_model, "definition", "tables", "Person.tmdl")
        with open(pt, encoding="utf-8", newline="") as handle:
            mirror_text = handle.read()
        tm = tokens.TokenMap(ws.private)
        jane_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "Jane Doe")
        zed_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "Zed Quill")
        with open(pt, "w", encoding="utf-8", newline="") as handle:
            handle.write(mirror_text.replace(f'Person[Name] = "{jane_tok}"', f'Person[Name] = "{zed_tok}"', 1))

        with patch("pbz.mirror.desktop.find_instance", return_value={"unsaved": False}), \
             patch("pbz.mirror.validate.run_stage", return_value=[]):
            safe_val_rc, safe_val_data, safe_val_err = self._run_cli(
                ["--workspace", root, "validate"], human=True,
            )
            self.assertEqual(safe_val_err, "")
            cmds = (
                ["--unsafe", "--workspace", root, "diff", "--patch"],
                ["--unsafe", "--workspace", root, "describe", "[Owner Hours]"],
                ["--unsafe", "--workspace", root, "values", "Person[Name]"],
                ["--unsafe", "--workspace", root, "changes"],
                ["--unsafe", "--workspace", root, "validate"],
                ["--unsafe", "--workspace", root, "push"],
                ["--unsafe", "--workspace", root, "review", "--accept"],
                ["--unsafe", "--workspace", root, "handoff"],
                ["--unsafe", "--workspace", root, "docs", "--format", "json", "--dax"],
            )
            for argv in cmds:
                rc, data, err = self._run_cli(argv, human=True)
                self.assertIn("UNSAFE", err, argv)
                self.assertIs(data.get("unsafe"), True, argv)
                if argv[-1] == "validate":
                    self.assertEqual(rc, safe_val_rc, data)
                    self.assertEqual(
                        {k: v for k, v in data.items() if k not in ("unsafe", "unsafe_source")},
                        safe_val_data,
                    )
                else:
                    self.assertEqual(rc, 0, argv)

        for secret in ("Jane Doe", "Zed Quill", "Ana Ruiz", "jane.doe@example.invalid"):
            for base_dir in (ws.pbz_dir, ws.mirror):
                for cur, _dirs, files in os.walk(base_dir):
                    for fname in files:
                        fpath = os.path.join(cur, fname)
                        with open(fpath, encoding="utf-8", errors="replace") as handle:
                            content = handle.read()
                        self.assertNotIn(secret, content, f"canary {secret!r} leaked into {fpath}")



class PersistedLoaderShapeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = common.Workspace(os.path.join(tmp.name, "ws"))
        self.ws.private = os.path.join(tmp.name, "private")
        self.project = common.Project(self.ws, "Mini")
        os.makedirs(self.ws.mirror)
        self.manifest = mirror.manifest_path(self.ws, self.project)

    def test_load_manifest_refuses_malformed_content(self):
        for case, text in (
            ("invalid-json", "{not json"),
            ("array-root", "[1, 2]"),
            ("string-root", '"x"'),
            ("files-list", '{"files": []}'),
            ("entry-non-dict", '{"files": {"sample.tmdl": 42}}'),
            ("empty-entry", '{"files": {"sample.tmdl": {}}}'),
            ("mirror-missing", json.dumps({"files": {"sample.tmdl": {"real": common.sha(b"sample")}}})),
            ("real-wrong-type", '{"files": {"sample.tmdl": {"real": 42, "mirror": null}}}'),
        ):
            with self.subTest(case=case):
                write(self.manifest, text)
                with self.assertRaises(common.PbzError) as caught:
                    mirror.load_manifest(self.ws, self.project)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("REFUSED", "manifest is malformed"))

    def test_load_manifest_preserves_empty_and_missing(self):
        self.assertEqual(mirror.load_manifest(self.ws, self.project), {})
        write(self.manifest, "{}")
        self.assertEqual(mirror.load_manifest(self.ws, self.project), {})

    def test_load_manifest_accepts_mirror_only_entries(self):
        digest = common.sha(b"table Sample\n")
        for case, entry in (("real-absent", {"mirror": digest}),
                            ("real-null", {"real": None, "mirror": digest})):
            with self.subTest(case=case):
                manifest = {"files": {"sample.tmdl": entry}}
                write(self.manifest, json.dumps(manifest))
                self.assertEqual(mirror.load_manifest(self.ws, self.project), manifest)

    def test_load_manifest_refuses_excessive_json_nesting(self):
        depth = max(10_000, sys.getrecursionlimit() + 1)
        raw = '{"files": {}, "nested": ' + "[" * depth + "0" + "]" * depth + "}"
        with self.assertRaises(RecursionError):
            json.loads(raw)
        write(self.manifest, raw)
        path = Path(self.manifest)
        before = path.read_bytes()
        with self.assertRaises(common.PbzError) as caught:
            mirror.load_manifest(self.ws, self.project)
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ("REFUSED", "manifest is malformed"))
        self.assertEqual(path.read_bytes(), before)

    def test_mirror_changes_observed_validates_manifest_entries(self):
        rel = "Mini.SemanticModel/definition/tables/Sample.tmdl"
        path = Path(self.ws.mirror) / rel
        write(path, "table Sample\n")
        before = path.read_bytes()
        for case, entry in (
            ("empty-entry", {}),
            ("mirror-missing", {"real": common.sha(before)}),
            ("real-wrong-type", {"real": 42, "mirror": common.sha(before)}),
            ("lossy-wrong-type", {"mirror": common.sha(before), "lossy": "shape-probe"}),
        ):
            with self.subTest(case=case):
                manifest = {"files": {rel: entry}}
                original = json.dumps(manifest, sort_keys=True)
                with self.assertRaises(common.PbzError) as caught:
                    mirror._mirror_changes_observed(self.ws, self.project, manifest)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("REFUSED", "manifest is malformed"))
                self.assertEqual(json.dumps(manifest, sort_keys=True), original)
                self.assertEqual(path.read_bytes(), before)
        for manifest in ({"unexpected": True}, {"version": 1}):
            with self.subTest(manifest=manifest):
                with self.assertRaises(common.PbzError) as caught:
                    mirror._mirror_changes_observed(self.ws, self.project, manifest)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("REFUSED", "manifest is malformed"))
                self.assertEqual(path.read_bytes(), before)
        manifest = {}
        changes, _observed = mirror._mirror_changes_observed(self.ws, self.project, manifest)
        self.assertEqual(changes, {"changed": [], "added": [rel], "deleted": []})
        self.assertEqual(manifest, {})
        self.assertEqual(path.read_bytes(), before)

    def test_push_preview_accepts_changed_and_deleted_mirror_only_entries(self):
        rel = "Mini.SemanticModel/definition/tables/Sample.tmdl"
        path = Path(self.ws.mirror) / rel
        original = "table Sample\n"
        manifest = {"files": {rel: {"mirror": common.sha(original.encode("utf-8"))}}}
        write(self.manifest, json.dumps(manifest))
        for change in ("changed", "deleted"):
            with self.subTest(change=change):
                write(path, original)
                if change == "changed":
                    write(path, original + "\n\tmeasure Amount = 1\n")
                else:
                    path.unlink()
                for verb, result, preview in (
                    ("preflight", "PREFLIGHT_OK", preflight_visual),
                    ("push", "DRY_RUN_OK", lambda ws, project: push_visual(ws, project, dry_run=True)),
                ):
                    with self.subTest(verb=verb):
                        out = preview(self.ws, self.project)
                        self.assertEqual((out["verb"], out["project"], out["result"]),
                                         (verb, self.project.name, result))
                        self.assertIsInstance(out["objects"], list)
                        self.assertEqual(out["findings"], [])
                        if verb == "preflight":
                            self.assertEqual(out["scope"], "saved files plus selected mirror changes")

    def test_persisted_loaders_refuse_array_roots_and_nested_strings(self):
        from pbz import requirements, synthtest, unused

        ws, project = self.ws, self.project
        loaders = (
            ("mirror", self.manifest, "files", lambda: mirror.load_manifest(ws, project),
             ("REFUSED", "manifest is malformed")),
            ("unused", os.path.join(ws.mirror, unused.TRASH, "shape-probe", "manifest.json"),
             "files", lambda: unused.restore(ws, project, "shape-probe"),
             ("INVALID", "restore point is unreadable")),
            ("synth-test", synthtest._path(ws, "shape-probe"), "synth", lambda: synthtest.list_(ws), None),
            ("requirements", requirements._path(ws, project), "tasks", lambda: requirements.status(ws, project),
             ("REFUSED", "requirement ledger is malformed")),
        )
        for name, path, member, load, refusal in loaders:
            for case, doc in (("array-root", [{"shape": "probe"}]),
                              ("nested-string", {member: "shape-probe"})):
                with self.subTest(loader=name, case=case):
                    write(path, json.dumps(doc))
                    if refusal is None:
                        self.assertEqual(load(), {"verb": "synth-test", "action": "list",
                                                  "tests": [{"name": "shape-probe", "error": "unreadable"}]})
                    else:
                        with self.assertRaises(common.PbzError) as caught:
                            load()
                        self.assertEqual((caught.exception.code, caught.exception.detail), refusal)


class T310T2512WitnessTests(unittest.TestCase):
    def test_mirror_tests_avoid_chained_open_reads_and_writes(self):
        import ast

        paths = ("test_mirror.py", "test_mirror_alias_disclosure.py",
                 "test_mirror_writers_root.py")
        chained_calls = []
        for filename in paths:
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            for node in ast.walk(ast.parse(source)):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                receiver = node.func.value
                if (node.func.attr in {"read", "write"}
                        and isinstance(receiver, ast.Call)
                        and isinstance(receiver.func, ast.Name)
                        and receiver.func.id == "open"):
                    chained_calls.append(f"{filename}:{node.lineno}")
        self.assertEqual(len(chained_calls), 0, ", ".join(chained_calls))


if __name__ == "__main__":
    _witness = unittest.TestLoader().loadTestsFromTestCase(T310T2512WitnessTests)
    if not unittest.TextTestRunner(verbosity=1).run(_witness).wasSuccessful():
        sys.exit(1)
    sys.exit(main())
