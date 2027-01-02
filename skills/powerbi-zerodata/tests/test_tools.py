"""Tests for `pbz similar`, `pbz changes` and `pbz docs` on a synthetic mini project (no engine).

Run: python tests/test_tools.py
"""
from __future__ import annotations

import json
import ntpath
import os
import socket
import subprocess
import urllib.request
import shutil
import sys
import tempfile
import unittest
import urllib.request
from contextlib import contextmanager
from copy import copy, deepcopy
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import changes, common, desktop, docs, engine, mirror, pa, rename, similar, tmdl, validate  # noqa: E402

SECRETS = ["Zed Quill", "jane.doe@example.invalid", "CANARY-TOOLS-SECRET", "918273"]

LONG = ("CALCULATE(DIVIDE(SUM(Hours[Hours]), COUNTROWS(FILTER(Hours, Hours[Hours] {op} 0 && NOT ISBLANK(Hours[Person])"
        " && Hours[Kind] <> \"Admin\"))), REMOVEFILTERS(Hours[Kind]), KEEPFILTERS(Hours[Hours] < 1000))")

MODEL_TMDL = """model Model
\tculture: en-US

ref table Hours
ref table Person
ref table Date
"""

HOURS_TMDL = """table Hours
\tlineageTag: 10000000-0000-0000-0000-000000000001

\tmeasure 'Total Hours' = SUM(Hours[Hours])
\t\tformatString: #,0
\t\tlineageTag: 10000000-0000-0000-0000-000000000002

\tmeasure 'Total Hours Copy' = SUM ( Hours[Hours] )
\t\tformatString: #,0
\t\tlineageTag: 10000000-0000-0000-0000-000000000003

\tmeasure 'Hours Alias' = [Total Hours]
\t\tlineageTag: 10000000-0000-0000-0000-000000000004

\tmeasure 'Hours 2025' = CALCULATE([Total Hours], 'Date'[Year] = 2025, Hours[Kind] = "Project")
\t\tlineageTag: 10000000-0000-0000-0000-000000000005

\tmeasure 'Hours 2026' = CALCULATE([Total Hours], 'Date'[Year] = 2026, Hours[Kind] = "Project")
\t\tlineageTag: 10000000-0000-0000-0000-000000000006

\tmeasure 'Avg Hours' = """ + LONG.format(op=">") + """
\t\tformatString: 0.0
\t\tlineageTag: 10000000-0000-0000-0000-000000000007

\tmeasure 'Average Hours' = """ + LONG.format(op=">=") + """
\t\tformatString: 0.0
\t\tlineageTag: 10000000-0000-0000-0000-000000000008

\tmeasure 'Secret Hours' = CALCULATE([Total Hours], Person[Name] = "Zed Quill")
\t\tlineageTag: 10000000-0000-0000-0000-000000000009

\tmeasure Weird = VAR x = MAX(Hours[Hours]) RETURN x * 2
\t\tlineageTag: 10000000-0000-0000-0000-000000000010

\tmeasure 'Odd Ratio' = DIVIDE([Total Hours], [Hours Alias])
\t\tlineageTag: 10000000-0000-0000-0000-000000000011

\tcolumn Person
\t\tdataType: string
\t\tlineageTag: 10000000-0000-0000-0000-000000000012
\t\tsummarizeBy: none
\t\tsourceColumn: Person

\tcolumn Kind
\t\tdataType: string
\t\tlineageTag: 10000000-0000-0000-0000-000000000013
\t\tsummarizeBy: none
\t\tsourceColumn: Kind

\tcolumn Date
\t\tdataType: dateTime
\t\tlineageTag: 10000000-0000-0000-0000-000000000014
\t\tsummarizeBy: none
\t\tsourceColumn: Date

\tcolumn Hours
\t\tdataType: double
\t\tlineageTag: 10000000-0000-0000-0000-000000000015
\t\tsourceColumn: Hours

\tpartition Hours = m
\t\tmode: import
\t\tsource =
\t\t\t\tlet
\t\t\t\t    Source = #"Base Query",
\t\t\t\t    Typed = Table.TransformColumnTypes(Source, {{"Hours", type number}})
\t\t\t\tin
\t\t\t\t    Typed
"""

PERSON_TMDL = """table Person
\tlineageTag: 20000000-0000-0000-0000-000000000001

\tcolumn Name
\t\tdataType: string
\t\tlineageTag: 20000000-0000-0000-0000-000000000002
\t\tsummarizeBy: none
\t\tsourceColumn: Name

\tcolumn Email
\t\tdataType: string
\t\tlineageTag: 20000000-0000-0000-0000-000000000003
\t\tsummarizeBy: none
\t\tsourceColumn: Email

\tpartition Person = m
\t\tmode: import
\t\tsource =
\t\t\t\tlet
\t\t\t\t    Source = OData.Feed("https://example.invalid/odata/People", null, [Implementation="2.0"]),
\t\t\t\t    Kept = Table.SelectRows(Source, each [Email] <> "jane.doe@example.invalid")
\t\t\t\tin
\t\t\t\t    Kept
"""

DATE_TMDL = """table Date
\tlineageTag: 30000000-0000-0000-0000-000000000001
\tdataCategory: Time

\tcolumn Date
\t\tdataType: dateTime
\t\tisKey
\t\tlineageTag: 30000000-0000-0000-0000-000000000002
\t\tsummarizeBy: none
\t\tsourceColumn: [Date]

\tcolumn Year = YEAR('Date'[Date])
\t\tdataType: int64
\t\tlineageTag: 30000000-0000-0000-0000-000000000003
\t\tsummarizeBy: none

\tpartition Date = calculated
\t\tmode: import
\t\tsource = CALENDAR(DATE(2025, 1, 1), DATE(2026, 12, 31))
"""

REL_TMDL = """relationship 40000000-0000-0000-0000-000000000001
\tfromColumn: Hours.Person
\ttoColumn: Person.Name

relationship 40000000-0000-0000-0000-000000000002
\tfromColumn: Hours.Date
\ttoColumn: Date.Date
"""

EXPR_TMDL = """expression 'Base Query' =
\t\tlet
\t\t    Source = OData.Feed("https://example.invalid/odata/Hours", null, [Implementation="2.0"]),
\t\t    Rows = Table.SelectRows(Source, each [Hours] > 0)
\t\tin
\t\t    Rows
\tlineageTag: 50000000-0000-0000-0000-000000000001
"""

WRAP_TMDL = """table Calc
\tlineageTag: 60000000-0000-0000-0000-000000000001

\tmeasure Base = SUM(Calc[Amount])
\t\tlineageTag: 60000000-0000-0000-0000-000000000002

\tmeasure 'Plain Alias' = [Base]
\t\tlineageTag: 60000000-0000-0000-0000-000000000003

\tmeasure CalcWrap = CALCULATE([Base])
\t\tlineageTag: 60000000-0000-0000-0000-000000000004

\tmeasure 'Double Wrap' = CALCULATE(CALCULATE([Base]))
\t\tlineageTag: 60000000-0000-0000-0000-000000000005

\tmeasure 'Filtered Wrap' = CALCULATE([Base], Calc[Kind] = "A")
\t\tlineageTag: 60000000-0000-0000-0000-000000000006

\tcolumn Amount
\t\tdataType: double
\t\tlineageTag: 60000000-0000-0000-0000-000000000007
\t\tsourceColumn: Amount

\tcolumn Kind
\t\tdataType: string
\t\tlineageTag: 60000000-0000-0000-0000-000000000008
\t\tsummarizeBy: none
\t\tsourceColumn: Kind

\tpartition Calc = m
\t\tmode: import
\t\tsource =
\t\t\t\tlet
\t\t\t\t    Source = #table(type table [Amount = number, Kind = text], {})
\t\t\t\tin
\t\t\t\t    Source
"""

SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition"


def field(kind, entity, prop):
    return {kind: {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


PAGE = {
    "$schema": f"{SCHEMA}/page/2.1.0/schema.json", "name": "p1", "displayName": "Overview",
    "displayOption": "FitToPage", "height": 720, "width": 1280,
    "filterConfig": {"filters": [
        {"name": "f1", "field": field("Column", "Person", "Name"), "type": "Categorical",
         "filter": {"Version": 2, "From": [{"Name": "p", "Entity": "Person", "Type": 0}],
                    "Where": [{"Condition": {"In": {
                        "Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "p"}}, "Property": "Name"}}],
                        "Values": [[{"Literal": {"Value": "'CANARY-TOOLS-SECRET'"}}]]}}}]}}]},
}
PAGES = {"$schema": f"{SCHEMA}/pagesMetadata/1.1.0/schema.json", "pageOrder": ["p1"], "activePageName": "p1"}
CARD = {
    "$schema": f"{SCHEMA}/visualContainer/2.4.0/schema.json", "name": "card1",
    "position": {"x": 10, "y": 10, "z": 0, "width": 200, "height": 100},
    "visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
        {"field": field("Measure", "Hours", "Total Hours"), "queryRef": "Hours.Total Hours"}]}}}},
}
BAR = {
    "$schema": f"{SCHEMA}/visualContainer/2.4.0/schema.json", "name": "bar1",
    "position": {"x": 300, "y": 10, "z": 1, "width": 400, "height": 300},
    "visual": {"visualType": "clusteredBarChart", "query": {"queryState": {
        "Category": {"projections": [{"field": field("Column", "Person", "Name"), "queryRef": "Person.Name"}]},
        "Y": {"projections": [{"field": field("Measure", "Hours", "Hours 2025"), "queryRef": "Hours.Hours 2025"}]}}}},
}
TEXTBOX = {
    "$schema": f"{SCHEMA}/visualContainer/2.4.0/schema.json", "name": "tb1",
    "position": {"x": 10, "y": 400, "z": 2, "width": 300, "height": 60},
    "visual": {"visualType": "textbox", "objects": {"general": [{"properties": {"paragraphs": [
        {"textRuns": [{"value": "Budget code 918273 owner Zed Quill"}]}]}}]}},
}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def build(root):
    write(os.path.join(root, "Tools.pbip"), json.dumps({"version": "1.0", "artifacts": [{"report": {"path": "Tools.Report"}}]}))
    d = os.path.join(root, "Tools.SemanticModel", "definition")
    write(os.path.join(d, "model.tmdl"), MODEL_TMDL)
    write(os.path.join(d, "tables", "Hours.tmdl"), HOURS_TMDL)
    write(os.path.join(d, "tables", "Person.tmdl"), PERSON_TMDL)
    write(os.path.join(d, "tables", "Date.tmdl"), DATE_TMDL)
    write(os.path.join(d, "relationships.tmdl"), REL_TMDL)
    write(os.path.join(d, "expressions.tmdl"), EXPR_TMDL)
    write(os.path.join(root, "Tools.SemanticModel", "definition.pbism"), json.dumps({"version": "4.2", "settings": {}}))
    r = os.path.join(root, "Tools.Report", "definition")
    write(os.path.join(root, "Tools.Report", "definition.pbir"),
          json.dumps({"version": "4.0", "datasetReference": {"byPath": {"path": "../Tools.SemanticModel"}}}))
    write(os.path.join(r, "pages", "pages.json"), json.dumps(PAGES, indent=2))
    write(os.path.join(r, "pages", "p1", "page.json"), json.dumps(PAGE, indent=2))
    write(os.path.join(r, "pages", "p1", "visuals", "card1", "visual.json"), json.dumps(CARD, indent=2))
    write(os.path.join(r, "pages", "p1", "visuals", "bar1", "visual.json"), json.dumps(BAR, indent=2))
    write(os.path.join(r, "pages", "p1", "visuals", "tb1", "visual.json"), json.dumps(TEXTBOX, indent=2))


def build_wrap(root):
    write(os.path.join(root, "Wrap.pbip"), json.dumps({"version": "1.0", "artifacts": []}))
    d = os.path.join(root, "Wrap.SemanticModel", "definition")
    write(os.path.join(d, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Calc\n")
    write(os.path.join(d, "tables", "Calc.tmdl"), WRAP_TMDL)
    write(os.path.join(root, "Wrap.SemanticModel", "definition.pbism"), json.dumps({"version": "4.2", "settings": {}}))


def check_calculate_wrap_alias(tmp, check):
    """A-similar-2: a filterless CALCULATE([Base]) performs context transition, so it is not a strict
    alias of [Base]; only the plain [Base] body is."""
    root = os.path.join(tmp, "wrap")
    build_wrap(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "wrap-private")
    project = ws.project()
    res = mirror.pull(ws, project)
    check(not res["lossy_files"], f"wrap fixture: lossy files {res['lossy_files']}")
    sim = similar.run(ws, project)
    check(sim["aliases"] == [{"measure": "[Plain Alias]", "table": "Calc", "alias_of": "[Base]", "uncertain": False}],
          f"A-similar-2: aliases must be exactly the plain alias: {sim['aliases']}")
    check(not any({p["a"], p["b"]} == {"[CalcWrap]", "[Base]"} for p in sim["pairs"]),
          f"A-similar-2 pin: CalcWrap/Base listed as a fuzzy pair: {sim['pairs']}")


def check_pa_band_overflow(ws, project, tmp, check):
    """A-pa-4: an integer too large for float is UNAVAILABLE, not an escaping OverflowError."""

    def band(value):
        try:
            return pa._band(value)
        except Exception as e:  # noqa: BLE001
            return f"raised {type(e).__name__}"

    for value, want in ((10 ** 400, "UNAVAILABLE"), (-(10 ** 400), "UNAVAILABLE"),
                        (250, "100_500MS"), ("1e400", "UNAVAILABLE"), (True, "UNAVAILABLE"), (None, "UNAVAILABLE")):
        got = band(value)
        check(got == want, f"A-pa-4: _band({str(value)[:12]}) = {got}, want {want}")
    path = os.path.join(tmp, "pa-huge.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write('{"events": [{"visualId": "card1", "metrics": {"queryDuration": ' + "1" + "0" * 400
                + ', "renderDuration": 5}}]}')
    try:
        out = pa.load(ws, project, path)
    except Exception as e:  # noqa: BLE001
        check(False, f"A-pa-4: pa.load raised {type(e).__name__} on a 401-digit queryDuration")
        return
    check(out["visuals"] and out["visuals"][0]["query"] == "UNAVAILABLE",
          f"A-pa-4: 401-digit queryDuration band {out['visuals']}")


def edit(path, old, new):
    with open(path, encoding="utf-8", newline="") as handle:
        text = handle.read()
    assert old in text, f"edit anchor missing in {path}: {old!r}"
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text.replace(old, new, 1))


def impact_problems(w):
    if "impact" in w:
        visuals = w["impact"].get("visuals")
        if not (type(visuals) is int and visuals == 0):
            return ["impact.visuals is not an integer zero"]
    return []

def tools_hygiene_witness(check) -> None:
    """T44-1: validator stub scoped, workspace managed, handles with-open."""
    with open(os.path.abspath(__file__), encoding="utf-8") as handle:
        src = handle.read()
    check("validate.run_stage" + " =" not in src, "T44-1 witness: run_stage assigned directly")
    check("patch.object(validate, \"run_stage\"" in src, "T44-1 witness: run_stage not scoped")
    check("mkd" + "temp" not in src, "T44-1 witness: unmanaged temp dir")
    check("TemporaryDirectory" in src, "T44-1 witness: workspace unmanaged")


def check_body_matches():
    old = [changes.Rec("measure", "Items", name, "Items.tmdl", "", ("measure", name),
                       props={"formatString": "0"}) for name in ("Old A", "Old B")]
    new = [changes.Rec("measure", "Items", name, "Items.tmdl", "", ("measure", name),
                       props={"formatString": "0"}) for name in ("New A", "New B")]
    compared = changes._compare_model(old, new, None, None)
    assert {(r["status"], r["name"]) for r in compared} == {
        ("removed", "Old A"), ("removed", "Old B"), ("added", "New A"), ("added", "New B"),
    }, compared

    body_pass = [(changes.Rec.body, True)]
    for left, right in ((old, new), (old, new[:1]), (old[:1], new)):
        assert changes._match(left, right, body_pass) == ([], left, right)
    assert changes._match(old[:1], new[:1], body_pass) == ([(old[0], new[0])], [], [])


def apply_changes(ws, project):
    mdef = os.path.join(project.mirror_model, "definition")
    hours = os.path.join(mdef, "tables", "Hours.tmdl")
    edit(hours, "MAX(Hours[Hours]) RETURN x * 2", "MAX(Hours[Hours]) RETURN x * 3 + [Total Hours]")   # logic
    edit(hours, "'Date'[Year] = 2025", "'Date'[Year] = 2024")                                           # literal only
    edit(hours, "SUM ( Hours[Hours] )", "SUM (  Hours[Hours]  )")                                       # format only
    edit(hours, "formatString: 0.0\n\t\tlineageTag: 10000000-0000-0000-0000-000000000007",
         "formatString: 0.00\n\t\tlineageTag: 10000000-0000-0000-0000-000000000007")                   # property
    edit(hours, "Typed = Table.TransformColumnTypes(Source, {{\"Hours\", type number}})",
         "Typed = Table.TransformColumnTypes(Source, {{\"Hours\", type number}}),\n\t\t\t\t    Top = Table.FirstN(Typed, 10)")
    edit(hours, "in\n\t\t\t\t    Typed", "in\n\t\t\t\t    Top")                                             # M logic
    rename.rename(ws, project, "measure", "Odd Ratio", "Odd Ratio 2")                                   # rename
    rdef = os.path.join(project.mirror_report, "definition")
    edit(os.path.join(rdef, "pages", "p1", "visuals", "card1", "visual.json"), '"x": 10,', '"x": 20,')  # moved
    write(os.path.join(rdef, "pages", "p2", "page.json"),
          json.dumps({**{k: v for k, v in PAGE.items() if k != "filterConfig"}, "name": "p2", "displayName": "Detail"}, indent=2))
    edit(os.path.join(rdef, "pages", "pages.json"), '"p1"\n  ]', '"p1",\n    "p2"\n  ]')                 # added page


def push_changes(ws, project, check):
    # Synthetic fixture push assumes the project is closed.
    with patch.object(validate, "run_stage", return_value=[]), \
            patch.object(desktop, "find_instance", return_value=None):
        out = mirror.push(ws, project)
    check(out.get("result") == "PUSHED", f"push failed: {out}")


@contextmanager
def _offline_guard(case, *, expected_blocked=(), expected_allowed=()):
    blocked, allowed = [], []
    real_popen, real_run = subprocess.Popen, subprocess.run
    inside_run = False
    # Pin both launch paths to existing fixture files so existence checks
    # cannot bypass the launch boundary.
    fixture = Path(__file__).resolve().parent / "fixture" / "Canary.SemanticModel" / "definition"
    engine_exe, bridge = fixture / "model.tmdl", fixture / "database.tmdl"
    case.assertTrue(engine_exe.is_file())
    case.assertTrue(bridge.is_file())

    def deny(symbol):
        def blocked_call(*args, **kwargs):
            blocked.append(symbol)
            raise AssertionError(f"offline scenario called {symbol}")
        return blocked_call

    def guard_process(symbol, real):
        def invoke(*args, **kwargs):
            nonlocal inside_run
            command = args[0] if args else kwargs["args"]
            argv = (command,) if isinstance(command, (str, bytes, os.PathLike)) else tuple(command)
            executable = kwargs.get("executable") or argv[0]
            exe = os.path.normcase(os.path.abspath(os.fsdecode(executable)))
            shell = ntpath.basename(os.fsdecode(executable)).lower()
            is_probe = (shell in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}
                        and any(os.fsdecode(arg).lower() == "-noprofile" for arg in argv[1:]))
            if exe in {os.path.normcase(str(engine_exe)), os.path.normcase(str(bridge))} or is_probe:
                deny(symbol)()
            nested = inside_run
            if not nested:
                allowed.append((symbol, argv))
            inside_run = nested or symbol == "subprocess.run"
            try:
                return real(*args, **kwargs)
            finally:
                inside_run = nested
        return invoke

    try:
        with patch.object(engine, "ENGINE_EXE", engine_exe), patch.object(desktop, "BRIDGE", str(bridge)), \
                patch.object(subprocess, "Popen", guard_process("subprocess.Popen", real_popen)), \
                patch.object(subprocess, "run", guard_process("subprocess.run", real_run)), \
                patch.object(urllib.request, "urlopen", deny("urllib.request.urlopen")), \
                patch.object(urllib.request, "build_opener", deny("urllib.request.build_opener")), \
                patch.object(socket, "create_connection", deny("socket.create_connection")):
            yield
    finally:
        case.assertEqual(blocked, list(expected_blocked))
        case.assertEqual(allowed, list(expected_allowed))


class OfflineGuardTests(unittest.TestCase):
    def test_guard_blocks_all_five_boundaries(self):
        controls = {
            "subprocess.Popen": lambda: subprocess.Popen([engine.ENGINE_EXE]),
            "subprocess.run": lambda: subprocess.run([desktop.BRIDGE]),
            "urllib.request.urlopen": lambda: urllib.request.urlopen("https://example.invalid"),
            "urllib.request.build_opener": lambda: urllib.request.build_opener(),
            "socket.create_connection": lambda: socket.create_connection(("example.invalid", 443)),
        }
        for symbol, invoke in controls.items():
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    invoke()

    def test_guard_blocks_powershell_probe(self):
        for symbol, launch in (("subprocess.Popen", "Popen"), ("subprocess.run", "run")):
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    getattr(subprocess, launch)(["powershell.exe", "-NoProfile", "-Command", "exit"])

    def test_guard_allows_unrelated_subprocess_once(self):
        argv = (sys.executable, "-c", "print('synthetic control')")
        with _offline_guard(self, expected_allowed=(("subprocess.run", argv),)):
            result = subprocess.run(argv, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, "synthetic control\n")


class ToolsTests(unittest.TestCase):
    def setUp(self):
        tmp_dir = tempfile.TemporaryDirectory(prefix="pbztools-")
        self.addCleanup(tmp_dir.cleanup)
        self.tmp = tmp_dir.name
        self.root = os.path.join(self.tmp, "ws")
        build(self.root)
        self.ws = common.Workspace(self.root)
        self.ws.private = os.path.join(self.tmp, "private")  # keep test secrets out of the real store
        self.project = self.ws.project()
        self.fails = []
        self.outputs = []

        tools_hygiene_witness(self.check)
        res = mirror.pull(self.ws, self.project)
        self.check(not res["lossy_files"], f"lossy files: {res['lossy_files']}")
        blob = self._mirror_blob()
        for s in SECRETS:
            self.check(s not in blob, f"secret visible in mirror (test setup): {s!r}")

    def check(self, cond, msg):
        if not cond:
            self.fails.append(msg)

    def keep(self, obj):
        self.outputs.append(json.dumps(obj, ensure_ascii=False))
        return obj

    def _mirror_blob(self):
        return "\n".join(mirror.mirror_texts(self.ws, self.project).values())

    def _assert_checks(self):
        seen = "\n".join([*self.outputs, self._mirror_blob()])
        for s in SECRETS:
            self.check(s not in seen, f"SECRET LEAK: {s!r}")
        self.assertFalse(self.fails, "\n".join(self.fails))

    def _run_offline(self, call, *args, **kwargs):
        with _offline_guard(self):
            return call(*args, **kwargs)

    def _collect_similar(self):
        ws, project = self.ws, self.project
        check, keep = self.check, self.keep
        sim = keep(self._run_offline(similar.run, ws, project))
        ident = [set(g["measures"]) for g in sim["identical"]]
        check({"[Total Hours]", "[Total Hours Copy]"} in ident, f"identical group: {sim['identical']}")
        check({"measure": "[Hours Alias]", "table": "Hours", "alias_of": "[Total Hours]", "uncertain": False} in sim["aliases"],
              f"alias: {sim['aliases']}")
        shape = next((g for g in sim["same_shape"] if {"[Hours 2025]", "[Hours 2026]"} <= set(g["measures"])), None)
        check(shape is not None and any("literal differs" in d["slots"] for d in shape["differences"]),
              f"same shape: {sim['same_shape']}")
        near = next((p for p in sim["pairs"] if {p["a"], p["b"]} == {"[Avg Hours]", "[Average Hours]"}), None)
        check(near is not None and near["class"] == "near_duplicate", f"near duplicate: {sim['pairs']}")
        check(not any({p["a"], p["b"]} == {"[Total Hours]", "[Total Hours Copy]"} for p in sim["pairs"]),
              "identical measures also listed as a fuzzy pair")
        check(not any("[Odd Ratio]" in (p["a"], p["b"]) and "[Hours Alias]" in (p["a"], p["b"]) for p in sim["pairs"]),
              "dependent pair listed")
        self._run_offline(check_calculate_wrap_alias, self.tmp, check)

    def test_body_matches(self):
        check_body_matches()

    def test_similar(self):
        self._collect_similar()
        self._assert_checks()

    def test_pa_bands(self):
        check_pa_band_overflow(self.ws, self.project, self.tmp, self.check)
        self._assert_checks()

    def test_changes_lifecycle(self):
        ws, project = self.ws, self.project
        check, keep = self.check, self.keep

        # Nothing pending right after pull
        ch = keep(self._run_offline(changes.run, ws, project))
        check(ch.get("result") == "NO_CHANGES", f"fresh pull not clean: {ch}")

        apply_changes(ws, project)

        ch = keep(self._run_offline(changes.run, ws, project, "last", "mirror"))
        check(ch.get("result") == "CHANGED", f"changes result: {ch.get('result')}")
        model = {(r["kind"], r["name"]): r for r in ch.get("model", [])}
        report = ch.get("report", [])

        def expr_class(kind, name):
            r = model.get((kind, name), {})
            return [e.get("class") for e in r.get("expressions", [])], r

        cls, r = expr_class("measure", "Weird")
        check(cls == ["logic"] and "[Total Hours]" in r["expressions"][0].get("refs_added", []) and
              r["expressions"][0].get("literals_changed") == 1, f"logic change: {r}")
        cls, r = expr_class("measure", "Hours 2025")
        check(cls == ["literal_only"] and r["expressions"][0].get("literals_changed") == 1, f"literal-only change: {r}")
        cls, r = expr_class("measure", "Total Hours Copy")
        check(cls == ["format_only"], f"format-only change: {r}")
        r = model.get(("measure", "Avg Hours"), {})
        check({"prop": "formatString", "from": "0.0", "to": "0.00"} in r.get("props", []), f"property change: {r}")
        r = model.get(("measure", "Odd Ratio 2"), {})
        check(r.get("status") == "renamed" and r.get("renamed_from") == "Odd Ratio", f"rename: {r}")
        cls, r = expr_class("partition", "Hours")
        check(cls == ["logic"], f"M change: {r}")
        tot = model.get(("measure", "Total Hours"))
        check(tot is None, f"untouched measure reported: {tot}")
        w = model.get(("measure", "Weird"), {})
        check(not impact_problems(w), f"impact shape: {w}")
        w2 = {"impact": {"visuals": 5}}
        check(impact_problems(w2), "T44-12 witness: fabricated impact.visuals count must be flagged")
        check(impact_problems({"impact": {"visuals": False}}),
              "T44-12 witness: a boolean impact.visuals must be flagged")
        check(any(x["kind"] == "visual" and x["id"] == "card1" and x["status"] == "moved" for x in report),
              f"moved visual: {report}")
        check(any(x["kind"] == "page" and x["id"] == "Detail" and x["status"] == "added" for x in report),
              f"added page: {report}")
        check(any(x["kind"] == "page order" and x["status"] == "modified" for x in report), f"page order: {report}")
        r = model.get(("measure", "Hours 2025"), {})
        check(r.get("impact", {}).get("visuals") == 1, f"impact of a measure on one visual: {r}")

        # push, then the same changes appear between the pull and push snapshots
        # report validator needs a Desktop-made report; covered in e2e
        push_changes(ws, project, check)
        snaps = keep(self._run_offline(changes.list_snapshots, ws, project))["snapshots"]
        check([s["event"] for s in snaps][-2:] == ["pull", "push"], f"snapshots: {snaps}")
        ch2 = keep(self._run_offline(changes.run, ws, project, "previous", "last"))
        check({(r["kind"], r["name"], r["status"]) for r in ch2.get("model", [])} ==
              {(r["kind"], r["name"], r["status"]) for r in ch.get("model", [])}, "previous -> last differs from pending")

        def normalized(records, drop=()):
            return sorted(json.dumps({k: v for k, v in r.items() if k not in drop}, sort_keys=True, default=str)
                          for r in records)

        # changes.run attaches "impact" to model records only when the comparison target is
        # the live mirror (b_name == "mirror" in pbz/changes.py), so ch carries it and ch2
        # never does; that one field is excluded on model records. Every other field of
        # every record, and every report record in full, must match exactly, with
        # multiplicity preserved (sorted lists, not sets).
        check(normalized(ch2.get("model", []), {"impact"}) == normalized(ch.get("model", []), {"impact"}),
              "previous -> last model records differ from pending beyond impact")
        check(normalized(ch2.get("report", [])) == normalized(ch.get("report", [])),
              "previous -> last report records differ from pending")
        check(keep(self._run_offline(changes.run, ws, project))["result"] == "NO_CHANGES", "pending changes after push")
        self._assert_checks()

    def _collect_docs(self):
        ws, project = self.ws, self.project
        check, keep = self.check, self.keep
        root, outputs = self.root, self.outputs

        # Include the edited mirror and push changelog in the generated docs.
        apply_changes(ws, project)
        push_changes(ws, project, check)

        for fmt in ("md", "html", "json"):
            d = keep(self._run_offline(docs.run, ws, project, fmt))
            path = os.path.join(root, *d["file"].split("/"))
            check(os.path.exists(path), f"docs {fmt} not written")
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            outputs.append(text)
            check("«" not in text, f"token in docs without --dax ({fmt})")
            check("Total Hours" in text and "Overview" in text, f"docs {fmt} missing names")
            if fmt == "html":
                check("<script" not in text.lower() and "http" not in text.replace("http-equiv", ""),
                      "html docs has scripts or external links")
            if fmt == "md":
                check("erDiagram" in text and "OData.Feed" in text and "Kept" in text, "md docs missing ER diagram or M summary")
        d = keep(self._run_offline(docs.run, ws, project, "md", dax=True))
        with open(os.path.join(root, *d["file"].split("/")), encoding="utf-8") as handle:
            text = handle.read()
        outputs.append(text)
        check("SUM(Hours[Hours])" in text and "«" in text, "docs --dax missing DAX or tokens")

    def test_docs(self):
        self._collect_docs()
        self._assert_checks()

    def test_secret_redaction(self):
        # Scan similar and docs outputs collected in one workspace,
        # plus the mirror blob. Changes outputs are scanned in their
        # own case.
        self._collect_similar()
        self._collect_docs()
        self._assert_checks()


    def test_pa_retention_bounds(self):
        path = os.path.join(self.tmp, "pa-many.json")
        queries = [f'EVALUATE ROW("Synthetic", {i})' for i in range(10000)]
        write(path, json.dumps({"events": [
            {"visualId": "card1" if i % 2 == 0 else "missing", "queryText": query}
            for i, query in enumerate(queries)
        ]}))
        rows = [
            {"visual": "card1" if i % 2 == 0 else "UNMAPPED",
             "query": "UNAVAILABLE", "render": "UNAVAILABLE", "other": "UNAVAILABLE"}
            for i in range(200)
        ]
        expected = {"verb": "perf", "source": "performance-analyzer", "visuals": rows,
                    "total": 10000, "mapped": 5000, "truncated": True}
        for replay in (False, True):
            for track in (False, True):
                stats = {}
                with self.subTest(replay=replay, track=track), patch.object(
                    pa.perf, "run", return_value={"timing": "synthetic"}
                ) as run:
                    options = {"_stats": stats} if track else {}
                    out = pa.load(self.ws, self.project, path, replay=replay, human=replay, **options)
                    self.assertEqual(out, dict(expected, replay="synthetic") if replay else expected)
                    if replay:
                        run.assert_called_once_with(self.ws, self.project, queries[0])
                    else:
                        run.assert_not_called()
                    if track:
                        self.assertEqual(stats, {"peak_rows": 200, "peak_queries": int(replay)}, "A-pa-5")

    def test_changes_match_positions_across_passes(self):
        class Record:
            def __init__(self, group, primary, secondary):
                self.group = group
                self.primary = primary
                self.secondary = secondary

            def __eq__(self, other):
                return self.group == other.group

        right = [Record("same", key, key) for key in ("first", "second", "unused")]
        left = [Record("left", "second", None), Record("left", None, "first"),
                Record("left", None, "missing")]
        pairs, removed, added = self._run_offline(changes._match,
            left, right, [lambda row: row.primary, lambda row: row.secondary])
        with self.subTest("equal records retain unmatched positions"):
            self.assertEqual([(a.primary, a.secondary, b.primary) for a, b in pairs],
                             [("second", None, "second"), (None, "first", "first")], "A-changes-3")
            self.assertEqual(len(removed), 1)
            self.assertIs(removed[0], left[2])
            self.assertEqual(len(added), 1)
            self.assertIs(added[0], right[2])

        class Counting:
            calls = 0

            def __init__(self, key):
                self.key = key

            def __eq__(self, other):
                Counting.calls += 1
                return self.key == other.key

            def __hash__(self):
                return hash(self.key)

        Counting.calls = 0
        counted_left = [Counting(i) for i in reversed(range(50))]
        counted_right = [Counting(i) for i in range(50)]
        counted_pairs, counted_removed, counted_added = self._run_offline(changes._match,
            counted_left, counted_right, [lambda row: row.key])
        with self.subTest("matching performs no record equality scans"):
            self.assertEqual(len(counted_pairs), 50)
            self.assertEqual((counted_removed, counted_added), ([], []))
            self.assertEqual(Counting.calls, 0, "A-changes-3")

        left = [("dup", 1), ("dup", 2), ("solo", 3), ("crowded", 4), ("left-dup", 5), ("left-dup", 6)]
        right = [("dup", 7), ("dup", 8), ("solo", 9), ("crowded", 10), ("crowded", 11), ("left-dup", 12)]

        def key(record):
            return record[0]

        with self.subTest("unique pass followed by duplicate matching"):
            self.assertEqual(self._run_offline(changes._match, left, right, [(key, True)]),
                             ([(left[2], right[2])], left[:2] + left[3:], right[:2] + right[3:]))
            self.assertEqual(self._run_offline(changes._match, left, right, [(key, True), key]),
                             ([(left[2], right[2]), (left[0], right[0]), (left[1], right[1]),
                               (left[3], right[3]), (left[4], right[5])], [left[5]], [right[4]]))


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite(loader.loadTestsFromTestCase(case)
                               for case in (ToolsTests, ToolsDiscoverabilityProbeTests, OfflineGuardTests))
    result = unittest.TextTestRunner().run(suite)
    return 0 if result.wasSuccessful() else 1


class TmdlLookupTests(unittest.TestCase):
    def test_measure_lookup_preserves_precedence_and_is_bounded(self):
        model = tmdl.load_model("", texts={
            "tables/Sales.tmdl": "table Sales\n\tcolumn Qty\n\tmeasure Foo = 1\n\tmeasure foo = 2\n",
            "tables/sales.tmdl": "table sales\n\tcolumn qty2\n",
            "tables/Other.tmdl": "table Other\n\tmeasure FOO = 3\n\tmeasure Bar = 4\n",
        })
        sales = model.tables["Sales"]
        other = model.tables["Other"].measures["FOO"]
        self.assertIs(model.measure("foo"), sales.measures["foo"])
        self.assertIs(model.measure("FOO"), sales.measures["Foo"])
        self.assertIs(model.column("sales", "QTY2"), model.tables["sales"].columns["qty2"])
        self.assertIs(model.column("SALES", "qty"), sales.columns["Qty"])

        later_bar = model.tables["Other"].measures["Bar"]
        self.assertIs(model.measure("BAR"), later_bar)
        earlier_bar = tmdl.Measure("Sales", "bar")
        sales.measures |= {"bar": earlier_bar}
        self.assertIs(model.measure("BAR"), earlier_bar)
        shallow = copy(model)
        shallow.tables["Other"].measures |= {"shallowonly": tmdl.Measure("Other", "shallowonly")}
        self.assertIs(model.measure("SHALLOWONLY"), model.tables["Other"].measures["shallowonly"])
        self.assertIs(shallow.measure("SHALLOWONLY"), shallow.tables["Other"].measures["shallowonly"])
        cloned = deepcopy(model)
        self.assertIs(cloned.measure("BAR"), cloned.tables["Sales"].measures["bar"])
        self.assertIs(cloned.measure("foo"), cloned.tables["Sales"].measures["foo"])

        model.tables["Sales"] = tmdl.Table("Sales")
        self.assertIs(model.measure("foo"), other)
        self.assertIs(model.measure("BAR"), later_bar)
        model.tables |= {"Sales": sales}
        self.assertIs(model.measure("FOO"), sales.measures["Foo"])
        model.tables = {"Sales": sales}
        self.assertIs(model.measure("FOO"), sales.measures["Foo"])
        model.tables = {}
        self.assertIsNone(model.measure("FOO"))

        fresh = tmdl.load_model("", texts={
            "tables/Sales.tmdl": "table Sales\n\tcolumn Qty\n\tmeasure Foo = 1\n",
            "tables/Other.tmdl": "table Other\n\tmeasure FOO = 3\n",
        })
        fresh.tables["Sales"].measures = {}
        self.assertIs(fresh.measure("FOO"), fresh.tables["Other"].measures["FOO"])
        fresh.tables["Sales"].columns = {}
        self.assertIsNone(fresh.column("Sales", "qty"))
        fresh.tables["Sales"].measures = {"bar": tmdl.Measure("Sales", "bar")}
        fresh.tables["Other"].measures = {"Bar": tmdl.Measure("Other", "Bar")}
        self.assertIs(fresh.measure("BAR"), fresh.tables["Sales"].measures["bar"])

        definitions = {f"tables/T{i}.tmdl": f"table T{i}\n" for i in range(200)}
        definitions["tables/T199.tmdl"] += "\tmeasure Target = 1\n"
        model = tmdl.load_model("", texts=definitions)
        measure_code = tmdl.Model.measure.__code__
        lines = 0

        def trace(frame, event, arg):
            nonlocal lines
            if frame.f_code is measure_code:
                if event == "line":
                    lines += 1
                return trace

        previous = sys.gettrace()
        try:
            sys.settrace(trace)
            found = model.measure("target")
        finally:
            sys.settrace(previous)
        self.assertIs(found, model.tables["T199"].measures["Target"])
        self.assertLessEqual(lines, 12)


class ToolsDiscoverabilityProbeTests(unittest.TestCase):
    """T44-2 probe: test_tools cases are independently discoverable."""

    def test_named_cases_discoverable(self):
        loader = unittest.TestLoader()
        names = set()
        for suite in loader.loadTestsFromModule(sys.modules[__name__]):
            for case in suite:
                names.add(case._testMethodName)
        for required in ("test_similar", "test_pa_bands", "test_changes_lifecycle",
                         "test_docs", "test_secret_redaction"):
            self.assertIn(required, names)


if __name__ == "__main__":
    sys.exit(main())
