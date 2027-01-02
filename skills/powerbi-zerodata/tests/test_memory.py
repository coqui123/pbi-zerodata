#!/usr/bin/env python3
"""Tests for the engine verb `memory` and pbz/memory.py (stdlib + jsonschema, no pytest).

    python tests\\test_memory.py                        # offline: wrapper logic, closed bands, engine envelopes
    python tests\\test_memory.py --live --ws <folder>   # also the live verb on a copy of the Canary fixture that is
                                                        # already open in Power BI Desktop; run it with the same
                                                        # PBZ_PRIVATE_ROOT / PBZ_SYNTH_ROOT as the pbz session there

The live part queries only the Desktop instance that holds <folder>\\Canary.pbip, and only after `connect` shows the
fixture's tables. It asserts that every band comes from the closed set, that no output holds a JSON number or a string
outside the closed vocabulary (bands, enums, model object names), and that no canary listed in tests\\fixture\\CANARIES.md
appears in engine stdout/stderr, the wrapper result or the saved .pbz/memory.json. This file contains no canary literal.
"""
from __future__ import annotations

import ast
import inspect
import argparse
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from itertools import islice
from pathlib import Path

import jsonschema

S = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(S))
FIXTURE = S / "tests" / "fixture"
EXE = S / "engine" / "bin" / "pbz-engine.exe"
SCHEMA = json.loads((S / "engine" / "contract.schema.json").read_text("utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)

# canary lists, scan patterns and the fixture table set live in the engine test
_spec = importlib.util.spec_from_file_location("pbz_test_engine", S / "tests" / "test_engine.py")
TE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(TE)

from pbz import desktop, engine as engine_mod, memory, tmdl  # noqa: E402
from pbz.common import PbzError, Project, Workspace  # noqa: E402

SIZE = ("<1 MiB", "1-10 MiB", "10-100 MiB", "100-1000 MiB", ">=1000 MiB")
SHARE = ("<1%", "1-5%", "5-20%", ">=20%")
ENUMS = {"FULL", "PARTIAL", "OFF", "DONE", "memory"}
PRED_KEYS = {"time_part", "fractional", "long_text"}
PRED_OF_TYPE = {"dateTime": "time_part", "double": "fractional", "decimal": "fractional", "string": "long_text"}

RESULTS: list[tuple[str, bool]] = []
OUTPUTS: list[tuple[str, str]] = []  # agent-visible text, scanned for canaries at the end


def expect(name: str, cond, detail=None) -> bool:
    ok = bool(cond)
    RESULTS.append((name, ok))
    line = ("PASS " if ok else "FAIL ") + name
    if not ok and detail is not None:
        try:
            line += " :: " + TE.redact(json.dumps(detail, ensure_ascii=False, default=str))[:700]
        except Exception:
            line += " :: (detail not printable)"
    print(line, flush=True)
    return ok


def _run_section(name: str, fn) -> bool:
    # one section raising must not skip the rest; only the exception type is reported
    try:
        fn()
    except Exception as exc:
        expect(name + ": section completed without exception", False, {"error": type(exc).__name__})
        return False
    return True


def engine(req: dict | None, label: str, raw: bytes | None = None, timeout: int = 900) -> dict | None:
    payload = raw if raw is not None else json.dumps(req, ensure_ascii=False).encode("utf-8")
    p = subprocess.run([str(EXE), "memory"], input=payload, capture_output=True, timeout=timeout)
    OUTPUTS.append((label, p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")))
    resp = None
    try:
        resp = json.loads(p.stdout.decode("utf-8"))
    except ValueError:
        pass
    errors = [] if resp is None else [e.message[:120] for e in islice(VALIDATOR.iter_errors(resp), 3)]
    expect(f"[{label}] envelope: exit 0, no stderr, schema-valid",
           p.returncode == 0 and p.stderr == b"" and resp is not None and not errors,
           {"exit": p.returncode, "stderr_bytes": len(p.stderr), "schema": errors, "resp": resp})
    return resp


# --------------------------------------------------------------------------- closed-vocabulary helpers


def walk(node, path: str = ""):
    yield path, node
    if isinstance(node, dict):
        for k, v in node.items():
            yield from walk(v, f"{path}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, f"{path}/{i}")


def numbers(node) -> list[str]:
    return [p for p, v in walk(node) if isinstance(v, (int, float)) and not isinstance(v, bool)]


def bad_bands(node) -> list[str]:
    out = []
    for p, v in walk(node):
        if (p.endswith("/size_band") and v not in SIZE) or (p.endswith("/share_band") and v not in SHARE):
            out.append(p)
    return out


def stray_strings(node, allowed: set[str]) -> list[str]:
    return [p for p, v in walk(node) if isinstance(v, str) and v not in allowed]


def name_sorted(items: list[dict]) -> bool:
    names = [i.get("name", "") for i in items]
    return names == sorted(names, key=lambda n: (n.lower(), n))


def all_sorted(res: dict) -> bool:
    return (name_sorted(res.get("tables", [])) and name_sorted(res.get("relationships", []))
            and all(name_sorted(t.get("columns", [])) and name_sorted(t.get("hierarchies", [])) for t in res.get("tables", [])))


# --------------------------------------------------------------------------- offline


FAKE = {
    "ok": True, "verb": "memory",
    "model": {"size_band": "10-100 MiB", "bytes": 4242},
    "tables": [
        {"name": "Zeta", "size_band": "1-10 MiB", "share_band": "5-20%", "rows": 99,
         "columns": [{"name": "b", "size_band": "<1 MiB", "share_band": "<1%", "dictionary_heavy": True, "fractional": False, "raw": 5},
                     {"name": "a", "size_band": "2 MiB", "share_band": "<1%", "dictionary_heavy": "yes", "time_part": True}],
         "hierarchies": [{"name": "H", "size_band": "<1 MiB", "share_band": "<1%"}]},
        {"name": "alpha", "size_band": "<1 MiB", "share_band": "<1%", "columns": [], "hierarchies": []},
        {"name": 7, "columns": []},
    ],
    "relationships": [{"name": "r1", "from": "Zeta[b]", "to": "alpha[x]", "size_band": "<1 MiB", "segments": 3}],
    "other": {"size_band": "<1 MiB", "share_band": "<1%"},
    "auto_datetime": {"size_band": "<1 MiB"},
    "coverage": "MOSTLY", "predicates": "DONE", "debug": "raw text",
}

FAKE_CLOSED = {
    "model": {"size_band": "10-100 MiB"},
    "tables": [
        {"name": "alpha", "size_band": "<1 MiB", "share_band": "<1%", "columns": [], "hierarchies": []},
        {"name": "Zeta", "size_band": "1-10 MiB", "share_band": "5-20%",
         "columns": [{"name": "a", "share_band": "<1%", "time_part": True},
                     {"name": "b", "size_band": "<1 MiB", "share_band": "<1%", "dictionary_heavy": True, "fractional": False}],
         "hierarchies": [{"name": "H", "size_band": "<1 MiB"}]},
    ],
    "relationships": [{"name": "r1", "from": "Zeta[b]", "to": "alpha[x]", "size_band": "<1 MiB"}],
    "other": {"size_band": "<1 MiB", "share_band": "<1%"},
    "coverage": "PARTIAL", "predicates": "DONE",
}


def fixture_copy(tmp: Path, name: str) -> Workspace:
    ws_dir = tmp / name
    shutil.copytree(FIXTURE, ws_dir, ignore=shutil.ignore_patterns(".pbi", "pbz-workspace", ".pbz", "CANARIES.md"))
    ws = Workspace(str(ws_dir))
    ws.private = str(tmp / ("private-" + name) / ws.id)  # never the caller's private store
    return ws


def write_policy(ws: Workspace, pol: dict) -> None:
    os.makedirs(ws.pbz_dir, exist_ok=True)
    with open(ws.policy_path, "w", encoding="utf-8") as f:
        json.dump(pol, f)


def probes_used(ws: Workspace) -> int:
    """Probe counter from the private state.json; an absent file defaults to 0.

    Existing state must be a JSON object with a non-bool int "probes", which
    is returned unchanged; anything else is a ValueError. Any other OSError
    and malformed JSON (ValueError from json.load) propagate, so a broken
    state file cannot pass for an uncharged budget.
    """
    try:
        with open(os.path.join(ws.private, "state.json"), encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        return 0
    if not isinstance(doc, dict):
        raise ValueError("state.json is not a JSON object")
    if "probes" not in doc:
        raise ValueError("state.json has no probes counter")
    probes = doc["probes"]
    if isinstance(probes, bool) or not isinstance(probes, int):
        raise ValueError("state.json probes counter is not an integer")
    return probes


# PKG-T4-04 T45-17
def _saved_doc_problems(doc, project_name=None, disclosure="shape", body=FAKE_CLOSED) -> list:
    """Check the exact closed body and metadata of a saved memory document."""
    problems = []
    want_keys = set(body) | {"verb", "project", "saved_at", "mirror_rev", "disclosure"}
    if set(doc) != want_keys:
        problems.append("saved document keys are not the exact saved set")
    if doc.get("verb") != "memory":
        problems.append("verb is not memory")
    if project_name is not None and doc.get("project") != project_name:
        problems.append("project is not the fixture project")
    if {k: doc[k] for k in body if k in doc} != body:
        problems.append("closed body differs on the compared subset")
    try:
        saved_at = doc.get("saved_at")
        if not isinstance(saved_at, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", saved_at):
            raise ValueError
        datetime.fromisoformat(saved_at)
    except ValueError:
        problems.append("saved_at is not an ISO second stamp")
    mirror_rev = doc.get("mirror_rev")
    if not isinstance(mirror_rev, str) or not re.fullmatch(r"m[0-9a-f]{12}", mirror_rev):
        problems.append("mirror_rev is not a mirror revision")
    if doc.get("disclosure") != disclosure:
        problems.append(f"disclosure is not {disclosure}")
    if numbers(doc):
        problems.append("saved document holds a number")
    return problems


def unavailable_desktop_witness() -> bool:
    """T45-8: the unavailable-Desktop case must stub require_port before memory.run."""
    src = Path(__file__).read_text("utf-8")
    body = src[src.index("def test_offline(tmp"):]
    stub_at = body.find("desktop.require_port" + " =")
    run_at = body.find("memory.run(ws" + ", project)")
    return 0 <= stub_at < run_at


def test_offline(tmp: Path) -> None:
    expect("detectors: bad_bands flags FAKE", bad_bands(FAKE))
    expect("detectors: numbers flags FAKE", numbers(FAKE))
    expect("detectors: name_sorted flags unsorted input",
           not name_sorted([{"name": "Zeta"}, {"name": "Alpha"}]))
    expect("detectors: name_sorted accepts sorted input",
           name_sorted([{"name": "Alpha"}, {"name": "Zeta"}]))
    expect("detectors: all_sorted flags unsorted input",
           not all_sorted({"tables": [{"name": "Zeta", "columns": [], "hierarchies": []},
                                      {"name": "Alpha", "columns": [], "hierarchies": []}],
                           "relationships": []}))
    expect("detectors: all_sorted accepts sorted input",
           all_sorted({"tables": [{"name": "Alpha", "columns": [], "hierarchies": []},
                                  {"name": "Zeta", "columns": [], "hierarchies": []}],
                       "relationships": []}))
    defs = SCHEMA["$defs"]
    expect("bands: wrapper, contract schema and the fixed policy lists agree",
           memory.SIZE_BANDS == SIZE == tuple(defs["sizeBand"]["enum"])
           and memory.SHARE_BANDS == SHARE == tuple(defs["storageShareBand"]["enum"]))
    expect("schema: memory is a oneOf branch and a known verb",
           {"$ref": "#/$defs/memory"} in SCHEMA["oneOf"] and "memory" in defs["verb"]["enum"])
    expect("sanity: this test, the wrapper and the engine source hold no canary literal",
           all(TE.canary_hits(p.read_text("utf-8"), TE.FILE_PATTERNS) == 0
               for p in (Path(__file__), S / "pbz" / "memory.py", S / "engine" / "Memory.cs")))

    # PKG-T1-12 (E18-1): the contract forbids calendar-year fields in index and
    # probe column items, so the schema must not permit them either.
    idx = {"ok": True, "verb": "index",
           "tables": [{"table": "T", "columns": [{"column": "C", "type": "int64"}]}]}
    prb = {"ok": True, "verb": "probe", "table": "T",
           "columns": [{"column": "C", "type": "int64"}]}
    expect("schema (E18-1): conforming index and probe responses validate",
           not list(VALIDATOR.iter_errors(idx)) and not list(VALIDATOR.iter_errors(prb)))
    idx_year = copy.deepcopy(idx)
    idx_year["tables"][0]["columns"][0]["year_min"] = 1999
    prb_year = copy.deepcopy(prb)
    prb_year["columns"][0]["year_max"] = 2020
    expect("schema (E18-1): an index column carrying year_min is invalid",
           list(VALIDATOR.iter_errors(idx_year)) != [])
    expect("schema (E18-1): a probe column carrying year_max is invalid",
           list(VALIDATOR.iter_errors(prb_year)) != [])

    # PKG-T1-12 class-level: the same drift class, swept over every column-item
    # schema under $defs (permission = closure plus absence), plus a sweep for
    # definitions nothing references.
    def _all_schemas(node):
        yield node
        if isinstance(node, dict):
            for v in node.values():
                yield from _all_schemas(v)
        elif isinstance(node, list):
            for v in node:
                yield from _all_schemas(v)

    col_items = [n for n in _all_schemas(SCHEMA["$defs"])
                 if isinstance(n, dict) and isinstance(n.get("properties"), dict)
                 and {"column", "type"} <= n["properties"].keys()]
    expect("schema (class): the column-item sweep reaches the index and probe items",
           len(col_items) == 2, [sorted(n["properties"]) for n in col_items])
    expect("schema (class): no column item permits a calendar-year field",
           all(n.get("additionalProperties") is False
               and "year_min" not in n["properties"] and "year_max" not in n["properties"]
               for n in col_items),
           [sorted(n["properties"]) for n in col_items])
    refs = set()
    for _path, node in walk(SCHEMA):
        if isinstance(node, dict) and isinstance(node.get("$ref"), str) \
                and node["$ref"].startswith("#/$defs/"):
            refs.add(node["$ref"].split("/")[-1])
    expect("schema (class): the only unreferenced $defs entry is verb (read directly by the suites)",
           set(SCHEMA["$defs"]) - refs == {"verb"}, sorted(set(SCHEMA["$defs"]) - refs))

    # PKG-T1-12 (E03-1) wiring complement: RunIntegrity's three early exits and
    # its error path must reach the RI accumulator's Break()/Error() calls. The
    # behavioral witness is the engine boundary harness in hosted CI.
    mem_src = (S / "engine" / "Memory.cs").read_text("utf-8")
    ri_body = mem_src.split("static RiMaps RunIntegrity", 1)[1].split("\n    static ", 1)[0]
    expect("engine (E03-1): RunIntegrity marks every early exit incomplete (Break at least 3 times)",
           ri_body.count(".Break()") >= 3, ri_body.count(".Break()"))
    expect("engine (E03-1): RunIntegrity routes relationship errors through Error()",
           ri_body.count(".Error(") >= 1, ri_body.count(".Error("))
    # The deadline exit is the one exit that cannot call Break() at its own
    # site (the pinned loop-head statement form); completion is therefore
    # decided by the visited count: a scan that finishes the loop normally
    # keeps its aggregates even at or past the deadline, while a zero
    # allocation or a timeout still marks it incomplete, including on the
    # final relationship.
    expect("engine (E03-1): incompleteness is decided by the visited count, not the clock",
           "int visited = 0;" in ri_body
           and "if (clock.Elapsed.TotalSeconds >= deadline) break;\n            visited++;" in ri_body
           and ri_body.index("visited++;") < ri_body.index("continue")
           and "if (visited < ids.Relationships.Count) agg.Break();\n        agg.Finish();" in ri_body
           and "if (clock.Elapsed.TotalSeconds >= deadline) agg.Break();" not in ri_body,
           ri_body.count("visited"))

    # PKG-T2-03 (E03-5/E03-6) source pins: attribution and byte accumulation
    # move behind the MemoryCounting seam. The behavioral witness is the
    # baseline extraction harness receipt plus the hosted boundary cases;
    # these pins prove the prefix branch and the unchecked sites are gone
    # from Memory.cs and that Memory.cs delegates to the seam.
    expect("engine (E03-5): no RowNumber name-prefix branch remains in Memory.cs",
           'StartsWith("RowNumber"' not in mem_src,
           mem_src.count('StartsWith("RowNumber"'))
    expect("engine (E03-5): Memory.cs delegates attribution to MemoryCounting.Classify",
           "MemoryCounting.Classify(" in mem_src)
    expect("engine (E03-6): Memory.cs delegates accumulation to MemoryCounting.AddCap",
           "MemoryCounting.AddCap(" in mem_src)
    expect("engine (E03-6): Memory.cs delegates dictionary_heavy to MemoryCounting.DictionaryHeavy",
           "MemoryCounting.DictionaryHeavy(" in mem_src)
    expect("engine (E03-6): no unchecked += bytes accumulation remains in Memory.cs",
           "+= bytes" not in mem_src, mem_src.count("+= bytes"))
    expect("engine (E03-6): no unchecked map GetValueOrDefault(...) + bytes accumulation remains in Memory.cs",
           not re.search(r"GetValueOrDefault\([^)]*\) \+ bytes", mem_src),
           len(re.findall(r"GetValueOrDefault\([^)]*\) \+ bytes", mem_src)))
    expect("engine (E03-6): no dictionary_heavy * 2 >= comparison remains in Memory.cs",
           "* 2 >=" not in mem_src, mem_src.count("* 2 >="))
    # The Saturated flag is internal only (coverage degrades to PARTIAL); it
    # is never serialized. Scoped to Build plus AddCoverage, the two places
    # that construct the memory response.
    build_body = mem_src.split("static JsonObject Build", 1)[1].split("static TableMeta? Home", 1)[0]
    expect('engine (E03-6): Build output constructs no "saturated" response key',
           '"saturated"' not in build_body)

    # PKG-T1-12 (E07-1): both scrub passages must state the per-token rule.
    # Meaning-based markers, checked per passage so one correct passage cannot
    # mask the other.
    def _norm(text):
        return re.sub(r"\s+", " ", text.lower())

    def _rule3(text, marker=None):
        # The rule-3 lines of a numbered rule list, located by the rule
        # boundaries (a line starting "3." up to the line starting "4."), so a
        # legitimate rewording of the rule does not break the extraction.
        if marker is not None:
            text = text.split(marker, 1)[1].split("\n## ", 1)[0]
        kept, in3 = [], False
        for ln in text.splitlines():
            s = ln.replace("///", "").strip()
            if s.startswith("3."):
                in3 = True
            elif s.startswith("4."):
                break
            if in3:
                kept.append(s)
        return _norm("\n".join(kept))

    scrub_src = (S / "engine" / "Scrub.cs").read_text("utf-8")
    summary = scrub_src.split("/// <summary>", 1)[1].split("/// </summary>", 1)[0]
    header3 = _rule3(summary)
    contract = (S / "engine" / "CONTRACT.md").read_text("utf-8")
    rule3 = _rule3(contract, marker="### `message` fields")
    digit_only = ("entirely digit", "only digits", "solely of digits", "digit-only")
    for label, text in (("Scrub.cs header rule 3", header3), ("CONTRACT.md rule 3", rule3)):
        sentences = [s for s in re.split(r"[.;]", text) if s.strip()]
        n_ok = any(any(p in s for p in digit_only) and "«n»" in s for s in sentences)
        kept_ok = any("whole" in s and "digit" in s
                      and ("kept" in s or "allowlist" in s or "known" in s) for s in sentences)
        expect(f"docs (E07-1): the {label} states the per-token kept-token rule",
               "token" in text and n_ok and kept_ok, text[:240])

    # engine envelopes without Desktop
    pd = str(tmp / "pd")
    r = engine({"private_dir": pd, "port": 1}, "closed-port", timeout=180)
    expect("engine: closed port -> ENGINE_UNAVAILABLE, class and log id only",
           r and r.get("ok") is False and r.get("class") == "ENGINE_UNAVAILABLE" and set(r) <= {"ok", "verb", "class", "log_id"}, r)
    # T45-10: the key-set bound's marginal value over schema validation is excluding
    # "reason" on these cases (none is synth-provenance, so no reason may be echoed);
    # equality cannot be asserted because log_id is optional.
    r = engine({"private_dir": pd}, "no-port", timeout=180)
    expect("engine: missing port -> BAD_REQUEST, ok false, class and log id only",
           r and r.get("ok") is False and r.get("class") == "BAD_REQUEST" and set(r) <= {"ok", "verb", "class", "log_id"}, r)
    r = engine({"private_dir": pd, "port": 1, "predicates": "yes"}, "bad-predicates", timeout=180)
    expect("engine: non-boolean predicates -> BAD_REQUEST (before connecting), ok false, class and log id only",
           r and r.get("ok") is False and r.get("class") == "BAD_REQUEST" and set(r) <= {"ok", "verb", "class", "log_id"}, r)
    r = engine({"private_dir": pd, "port": 1, "disclosure": "loose"}, "bad-disclosure", timeout=180)
    expect("engine: unknown disclosure -> BAD_REQUEST, ok false, class and log id only",
           r and r.get("ok") is False and r.get("class") == "BAD_REQUEST" and set(r) <= {"ok", "verb", "class", "log_id"}, r)

    # closed(): only names, fixed bands, booleans and enums survive; lists sorted by name
    got = memory.closed(copy.deepcopy(FAKE))
    expect("closed(): drops numbers, unknown keys, bad bands and non-boolean flags; sorts by name", got == FAKE_CLOSED, got)
    expect("closed(): result holds no number", not numbers(got), numbers(got))
    expect("closed(): garbage input -> empty closed shape",
           memory.closed(None) == {"tables": [], "relationships": [], "coverage": "PARTIAL"})
    # Every valid coverage value survives closed(); an always-PARTIAL closed() fails on FULL.
    valid_coverage = ("FULL", "PARTIAL")  # written out from pbz/memory.py COVERAGE
    expect("closed(): the coverage vocabulary is the pinned one", set(memory.COVERAGE) == set(valid_coverage),
           memory.COVERAGE)
    for coverage in valid_coverage:
        got = memory.closed(dict(copy.deepcopy(FAKE), coverage=coverage))
        expect(f"closed(): coverage {coverage} is preserved", got.get("coverage") == coverage, got.get("coverage"))
        got = memory.closed({"coverage": coverage})
        expect(f"closed(): coverage {coverage} is preserved on an otherwise empty response",
               got == {"tables": [], "relationships": [], "coverage": coverage}, got)

    # PKG-T2-23 (T45-4): probes_used defaults to 0 for an absent state file
    # and returns a valid int counter unchanged; a corrupt, mistyped or
    # unreadable state file raises instead of passing for an uncharged budget.
    # Synthetic state on its own fixture copy.
    pws = fixture_copy(tmp, "probe-state")
    os.makedirs(pws.private, exist_ok=True)
    state_path = Path(pws.private) / "state.json"

    def _probes_raise(exc_type) -> bool:
        try:
            probes_used(pws)
        except exc_type:
            return True
        return False

    expect("probe-state (T45-4): absent state.json reads as 0 probes", probes_used(pws) == 0)
    state_path.write_text(json.dumps({"probes": 3}), "utf-8")
    expect("probe-state (T45-4): an int probes counter is returned as-is", probes_used(pws) == 3)
    for label, text in (("malformed JSON", "{not json"),
                        ("a string probes counter", json.dumps({"probes": "x"})),
                        ("a boolean probes counter", json.dumps({"probes": True})),
                        ("a non-object document", json.dumps([])),
                        ("a missing probes counter", json.dumps({}))):
        state_path.write_text(text, "utf-8")
        expect(f"probe-state (T45-4): {label} raises ValueError", _probes_raise(ValueError))
    state_path.unlink()
    state_path.mkdir()
    try:
        expect("probe-state (T45-4): state.json as a directory raises OSError", _probes_raise(OSError))
    finally:
        state_path.rmdir()

    # wrapper: a fixture copy that no Desktop holds -> ENGINE_UNAVAILABLE, nothing saved, nothing charged
    ws = fixture_copy(tmp, "ws")
    project = ws.project()
    _model, live_allowed = model_names(ws, project)
    live_allowed |= set(SIZE) | set(SHARE) | ENUMS
    expect("detectors: stray_strings flags FAKE", stray_strings(FAKE, live_allowed))
    real_require_port = desktop.require_port

    def _unavailable(project):
        raise PbzError("ENGINE_UNAVAILABLE", "synthetic unavailable Desktop")

    desktop.require_port = _unavailable
    try:
        memory.run(ws, project)
        expect("wrapper: Desktop not open -> PbzError ENGINE_UNAVAILABLE", False, {"raised": None})
    except PbzError as e:
        expect("wrapper: Desktop not open -> PbzError ENGINE_UNAVAILABLE", e.code == "ENGINE_UNAVAILABLE", {"code": e.code})
    finally:
        desktop.require_port = real_require_port
    saved_path = Path(ws.pbz_dir) / "memory.json"
    expect("wrapper: nothing saved and no probe budget charged when Desktop is not open",
           not saved_path.exists() and probes_used(ws) == 0)

    real_port, real_call, real_exe = desktop.require_port, memory.engine_call, engine_mod.ENGINE_EXE
    calls: list[tuple[str, dict]] = []

    def fake_call(verb, req, timeout=120):
        calls.append((verb, req))
        return copy.deepcopy(FAKE)

    try:
        desktop.require_port = lambda project: 1
        # engine missing -> ENGINE_UNAVAILABLE
        engine_mod.ENGINE_EXE = S / "engine" / "bin" / "missing-engine.exe"
        try:
            memory.run(ws, project)
            expect("wrapper: engine missing -> PbzError ENGINE_UNAVAILABLE", False, {"raised": None})
        except PbzError as e:
            expect("wrapper: engine missing -> PbzError ENGINE_UNAVAILABLE", e.code == "ENGINE_UNAVAILABLE", {"code": e.code})
        engine_mod.ENGINE_EXE = real_exe
        # PKG-T4-04 T45-17
        expect("wrapper: a missing engine charges one probe and saves nothing",
               probes_used(ws) == 1 and not saved_path.exists())

        memory.engine_call = fake_call
        out = memory.run(ws, project)
        OUTPUTS.append(("wrapper", json.dumps(out, ensure_ascii=False)))
        expect("wrapper run: verb, project, closed body, saved path",
               out == {"verb": "memory", "project": project.name, **FAKE_CLOSED, "saved": ".pbz/memory.json"}, out)
        req = calls[-1][1]
        expect("wrapper run: request carries private_dir, port, shape tier and predicates",
               calls[-1][0] == "memory" and req.get("private_dir") == ws.private and req.get("port") == 1
               and req.get("disclosure") == "shape" and req.get("predicates") is True, req)
        saved_text = saved_path.read_text("utf-8")
        OUTPUTS.append(("saved", saved_text))
        doc = json.loads(saved_text)
        # PKG-T4-04 T45-17
        problems = _saved_doc_problems(doc, project.name)
        expect("saved file: closed body plus saved_at, mirror_rev and disclosure; no numbers",
               not problems, problems)
        expect("saved file: mirror revision matches the current mirror",
               doc["mirror_rev"] == memory._rev(ws, project), doc["mirror_rev"])
        # PKG-T1-12 (T45-2): the offline wrapper result and the raw saved-file
        # text belong in the canary scan set, with their actual payloads, like
        # the live path registers them.
        expect("offline outputs: the wrapper result is registered for the canary scan",
               ("wrapper", json.dumps(out, ensure_ascii=False)) in OUTPUTS,
               [label for label, _text in OUTPUTS])
        expect("offline outputs: the saved file text is registered for the canary scan",
               ("saved", saved_text) in OUTPUTS, [label for label, _text in OUTPUTS])
        # PKG-T4-04 T45-17
        key_problem = "saved document keys are not the exact saved set"
        body_problem = "closed body differs on the compared subset"
        for label, tamper, expected in (
            ("extra key", lambda d: d.update(note="unexpected"), [key_problem]),
            ("missing key", lambda d: d.pop("model"), [key_problem, body_problem]),
            ("wrong verb", lambda d: d.update(verb="describe"), ["verb is not memory"]),
            ("wrong project", lambda d: d.update(project="Other"), ["project is not the fixture project"]),
            ("changed body", lambda d: d["model"].update(size_band="<1 MiB"), [body_problem]),
            ("impossible saved_at", lambda d: d.update(saved_at="2026-02-30T00:00:00"),
             ["saved_at is not an ISO second stamp"]),
            ("malformed mirror_rev", lambda d: d.update(mirror_rev="m-not-a-revision"),
             ["mirror_rev is not a mirror revision"]),
            ("wrong disclosure", lambda d: d.update(disclosure="strict"), ["disclosure is not shape"]),
            ("numeric value", lambda d: d.update(saved_at=42),
             ["saved_at is not an ISO second stamp", "saved document holds a number"]),
        ):
            tampered = copy.deepcopy(doc)
            tamper(tampered)
            problems = _saved_doc_problems(tampered, project.name)
            expect(f"saved file: rejects {label}", problems == expected, problems)
        loaded = memory.load(ws, project)
        expected_load = {
            "verb": "memory", "project": project.name, "disclosure": "shape", **FAKE_CLOSED,
            "saved_at": doc["saved_at"], "mirror_rev": doc["mirror_rev"],
            "stale": False, "saved": ".pbz/memory.json",
        }
        expect("load: exact fresh saved result", loaded == expected_load, loaded)
        mdef = Path(project.mirror_model) / "definition"
        mdef.mkdir(parents=True, exist_ok=True)
        (mdef / "model.tmdl").write_text("model Model\n", "utf-8")
        loaded = memory.load(ws, project)
        expect("load: a mirror edit after the run makes it stale", loaded and loaded.get("stale") is True, loaded)
        expect("load: another project's file -> None", memory.load(ws, Project(ws, "Other")) is None)

        memory.run(ws, project, predicates=False)
        expect("wrapper: predicates=False reaches the engine", calls[-1][1].get("predicates") is False, calls[-1][1])
        expect("load: a new run is current again", (memory.load(ws, project) or {}).get("stale") is False)
        # A-memory-1: a mirror change made DURING the engine call must not be
        # recorded as the revision the saved bands describe.
        rev_pre = memory._rev(ws, project)

        def midrun_call(verb, req, timeout=120):
            calls.append((verb, req))
            (mdef / "midrun.tmdl").write_text("table MidRun\n", "utf-8")
            return copy.deepcopy(FAKE)

        memory.engine_call = midrun_call
        memory.run(ws, project)
        memory.engine_call = fake_call
        rev_post = memory._rev(ws, project)
        expect("mid-run edit: the mirror revision provably moves during the call",
               rev_pre is not None and rev_post is not None and rev_pre != rev_post,
               {"pre": rev_pre, "post": rev_post})
        doc_mid = json.loads(saved_path.read_text("utf-8"))
        expect("mid-run edit: the saved revision is the one the run started from",
               doc_mid.get("mirror_rev") == rev_pre, doc_mid.get("mirror_rev"))
        loaded = memory.load(ws, project)
        expect("mid-run edit: load() reports the saved result stale",
               loaded and loaded.get("stale") is True, loaded)
        write_policy(ws, {"disclosure": "strict"})
        strict_out = memory.run(ws, project)
        expect("wrapper: strict policy -> strict request", calls[-1][1].get("disclosure") == "strict", calls[-1][1])

        def without_bands(node):
            if isinstance(node, dict):
                return {k: without_bands(v) for k, v in node.items() if k not in ("size_band", "share_band")}
            if isinstance(node, list):
                return [without_bands(v) for v in node]
            return node

        expected_body = without_bands(FAKE_CLOSED)
        expect("wrapper strict: stripping bands changes the closed body", expected_body != FAKE_CLOSED)
        expect("wrapper strict: returns the closed body with every band stripped",
               strict_out == {"verb": "memory", "project": project.name, **expected_body,
                              "saved": ".pbz/memory.json"}, strict_out)
        expect("wrapper strict: bad_bands finds no invalid band in the returned result", not bad_bands(strict_out),
               bad_bands(strict_out))
        strict_doc = json.loads(saved_path.read_text("utf-8"))
        # PKG-T4-04 T45-17
        problems = _saved_doc_problems(strict_doc, project.name, disclosure="strict", body=expected_body)
        expect("saved file strict: exact band-free body and valid strict metadata", not problems, problems)
        expect("saved file strict: bad_bands finds no invalid band in the saved file", not bad_bands(strict_doc),
               bad_bands(strict_doc))
        # Round 17: present unusable policy fails closed at load (REFUSED), not silent strict.
        write_policy(ws, {"disclosure": "loose"})
        n_calls, saved_before, probes_before = len(calls), saved_path.read_bytes(), probes_used(ws)
        refused = False
        try:
            memory.run(ws, project)
        except PbzError as err:
            refused = err.code == "REFUSED"
        expect("wrapper: malformed disclosure fails closed (REFUSED)", refused)
        expect("wrapper: malformed disclosure calls no engine", len(calls) == n_calls, calls[n_calls:])
        expect("wrapper: malformed disclosure leaves the saved result byte-identical",
               saved_path.read_bytes() == saved_before)
        expect("wrapper: malformed disclosure charges no probe budget", probes_used(ws) == probes_before,
               {"before": probes_before, "after": probes_used(ws)})
        write_policy(ws, {"disclosure": "shape"})
        saved_path.write_text("{not json", "utf-8")
        expect("load: corrupt file -> None", memory.load(ws, project) is None)

        # PKG-T4-04 T45-17
        ws2 = fixture_copy(tmp, "ws2")
        project2 = ws2.project()
        write_policy(ws2, {"budgets": {"probes_per_day": 1}})
        n = len(calls)
        first = memory.run(ws2, project2)
        expected_first = {"verb": "memory", "project": project2.name, **FAKE_CLOSED,
                          "saved": ".pbz/memory.json"}
        expect("budget: first response is the exact saved shape result", first == expected_first, first)
        budget_path = Path(ws2.pbz_dir) / "memory.json"
        saved_bytes = budget_path.read_bytes()
        budget_doc = json.loads(saved_bytes)
        second = memory.run(ws2, project2)
        expect("budget: second response is the exact refusal",
               second == {"verb": "memory", "status": "BUDGET",
                          "note": "daily probe budget reached; the user can reset it"}, second)
        expect("budget: both runs total one engine call and one probe",
               len(calls) == n + 1 and probes_used(ws2) == 1,
               {"calls": len(calls) - n, "probes": probes_used(ws2)})
        expect("budget: refusal preserves the saved bytes", budget_path.read_bytes() == saved_bytes)
        loaded = memory.load(ws2, project2)
        expect("budget: load still returns the first result and is not stale",
               loaded == {**expected_first, "disclosure": "shape", "stale": False,
                          "saved_at": budget_doc["saved_at"], "mirror_rev": budget_doc["mirror_rev"]},
               loaded)
    finally:
        desktop.require_port, memory.engine_call, engine_mod.ENGINE_EXE = real_port, real_call, real_exe


def test_unhashable_engine_class(tmp: Path) -> None:
    ws = fixture_copy(tmp, "invalid-class")
    real_port, real_call = desktop.require_port, memory.engine_call
    try:
        desktop.require_port = lambda project: 1
        memory.engine_call = lambda verb, req, timeout: {"ok": False, "class": []}
        try:
            memory.run(ws, ws.project())
        except PbzError as exc:
            code = exc.code
        except TypeError:
            code = "TypeError"
        else:
            code = None
        expect("wrapper: unhashable class gives ENGINE_UNAVAILABLE", code == "ENGINE_UNAVAILABLE", {"code": code})
    finally:
        desktop.require_port, memory.engine_call = real_port, real_call


def test_detector_census(tmp: Path) -> None:
    node_detectors = ("numbers", "bad_bands", "stray_strings")
    sorting_detectors = ("name_sorted", "all_sorted")
    namespace = globals()
    originals = {name: namespace[name] for name in (*node_detectors, *sorting_detectors)}
    calls = []

    dirty_inputs = {
        "name_sorted": [{"name": "Zeta"}, {"name": "Alpha"}],
        "all_sorted": {"tables": [{"name": "Zeta", "columns": [], "hierarchies": []},
                                  {"name": "Alpha", "columns": [], "hierarchies": []}],
                       "relationships": []},
    }

    def record(name, detector):
        def delegate(node, *args, **kwargs):
            outcome = detector(node, *args, **kwargs)
            if name in node_detectors:
                marker = node is FAKE
            else:
                marker = node == dirty_inputs[name]
            calls.append((name, marker, outcome))
            return outcome

        return delegate

    try:
        for name, detector in originals.items():
            namespace[name] = record(name, detector)
        test_offline(tmp / "detector-census")
    finally:
        namespace.update(originals)

    expect("detector census: TE.FILE_PATTERNS is non-empty", TE.FILE_PATTERNS)
    expect("detector census: TE.OUT_PATTERNS is non-empty", TE.OUT_PATTERNS)
    for name in node_detectors:
        expect(f"detector census: {name} flags FAKE",
               any(called == name and input_is_fake and outcome for called, input_is_fake, outcome in calls))
    for name in sorting_detectors:
        expect(f"detector census: {name} flags the designated unsorted input",
               any(called == name and marker and outcome is False
                   for called, marker, outcome in calls))


# --------------------------------------------------------------------------- live


def model_names(ws: Workspace, project: Project) -> tuple[tmdl.Model, set[str]]:
    """Object names of the fixture copy (from the mirror when present): the only strings memory may print."""
    mirror_def = Path(project.mirror_model) / "definition"
    model = tmdl.load_model(str(mirror_def if mirror_def.is_dir() else Path(project.model_dir) / "definition"))
    names = set(model.tables)
    for t in model.tables.values():
        names |= set(t.columns) | set(t.hierarchies)
        names |= {f"{t.name}[{c}]" for c in t.columns}
    names |= {r.name for r in model.relationships}
    return model, names


def test_live(ws_dir: Path, tmp: Path) -> None:
    ws = Workspace(str(ws_dir))
    project = ws.project()
    if not expect("live: the workspace is a copy of the Canary fixture", project.name == "Canary"):
        return
    inst = desktop.find_instance(project)
    port = desktop.engine_port(int(inst["pid"])) if inst and inst.get("pid") else None
    if not expect("live: a Desktop instance holds this copy and its engine port is known", port, inst):
        return
    model, allowed = model_names(ws, project)
    pd = str(tmp / "live-pd")
    p = subprocess.run([str(EXE), "connect"], input=json.dumps({"private_dir": pd, "port": port}).encode("utf-8"),
                       capture_output=True, timeout=300)
    OUTPUTS.append(("connect", p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")))
    conn = json.loads(p.stdout.decode("utf-8") or "{}")
    live_tables = set(conn.get("tables") or [])
    if not expect("live safety gate: TMSCHEMA tables are the fixture's (plus tables of this copy's model files)",
                  conn.get("ok") and TE.FIXTURE_TABLES <= live_tables <= set(model.tables), conn):
        return
    allowed |= set(SIZE) | set(SHARE) | ENUMS

    r = engine({"private_dir": pd, "port": port}, "memory") or {}
    tables = {t["name"]: t for t in r.get("tables", [])}
    cols = {(t["name"], c["name"]): c for t in r.get("tables", []) for c in t.get("columns", [])}
    expect("memory: ok, coverage FULL, predicates DONE, model band present",
           r.get("ok") and r.get("coverage") == "FULL" and r.get("predicates") == "DONE" and r.get("model", {}).get("size_band") in SIZE, r)
    expect("memory: every band is from the closed set", not bad_bands(r), bad_bands(r))
    expect("memory: no JSON number anywhere", not numbers(r), numbers(r))
    expect("memory: every string is a band, an enum or a model object name", not stray_strings(r, allowed),
           stray_strings(r, allowed))
    expect("memory: tables, columns, hierarchies and relationships are sorted by name", all_sorted(r))
    expect("memory: tables are exactly the user tables; each lists every column of the model",
           set(tables) == live_tables and all(set(c["name"] for c in tables[t]["columns"]) == set(model.tables[t].columns)
                                              for t in tables), sorted(tables))
    expect("memory: every table and column carries size and share bands; every column a dictionary_heavy boolean",
           all({"size_band", "share_band"} <= set(t) for t in tables.values())
           and all({"size_band", "share_band"} <= set(c) and isinstance(c.get("dictionary_heavy"), bool) for c in cols.values()))
    hier = {(t, h) for t, mt in model.tables.items() for h in mt.hierarchies}
    expect("memory: user hierarchies of the model are listed with a size band",
           hier == {(t["name"], h["name"]) for t in r.get("tables", []) for h in t.get("hierarchies", [])}
           and all("size_band" in h for t in r.get("tables", []) for h in t.get("hierarchies", [])),
           sorted(hier))
    rels = {(x.get("from"), x.get("to")) for x in r.get("relationships", [])}
    want = {(f"{m.from_table}[{m.from_column}]", f"{m.to_table}[{m.to_column}]") for m in model.relationships}
    expect("memory: every model relationship is listed with from / to and a size band",
           want and want == rels and all("size_band" in x for x in r.get("relationships", [])), sorted(rels))
    # predicates: the fixture is small, so every eligible column of an imported table has its boolean
    eligible = {(t, c): PRED_OF_TYPE.get(col.data_type) for t, mt in model.tables.items() for c, col in mt.columns.items()}
    missing = [k for k, key in eligible.items() if key and k in cols and key not in cols[k]]
    extra = [k for k, key in eligible.items() if k in cols and (set(cols[k]) & PRED_KEYS) - ({key} if key else set())]
    expect("predicates: every date/time, double/decimal and text column has exactly its own predicate; others none",
           not missing and not extra, {"missing": missing, "extra": extra})
    expect("predicates: planted decimals -> Hours[Hours] fractional; dates at midnight -> no time_part; short text",
           cols.get(("Hours", "Hours"), {}).get("fractional") is True
           and all(cols.get(k, {}).get("time_part") is False for k in (("Hours", "Date"), ("DimDate", "Date"), ("Project", "PlannedEnd")))
           and all(cols.get(k, {}).get("long_text") is False for k in (("Person", "Name"), ("Project", "Status"), ("ExceptionType", "Label"))),
           {k: cols.get(k) for k in (("Hours", "Hours"), ("Hours", "Date"), ("Person", "Name"))})

    r = engine({"private_dir": pd, "port": port, "disclosure": "strict"}, "memory-strict") or {}
    band_keys = [p for p, _ in walk(r) if p.endswith("_band") or p in ("/model", "/other", "/auto_datetime")]
    expect("memory strict: no band anywhere; names, dictionary_heavy, predicates and coverage stay",
           r.get("ok") and not band_keys and r.get("coverage") == "FULL" and r.get("predicates") == "DONE"
           and all(isinstance(c.get("dictionary_heavy"), bool) for t in r.get("tables", []) for c in t.get("columns", [])),
           band_keys)
    r = engine({"private_dir": pd, "port": port, "predicates": False}, "memory-nopred") or {}
    expect("memory predicates=false: predicates OFF and no predicate key",
           r.get("ok") and r.get("predicates") == "OFF"
           and not any(set(c) & PRED_KEYS for t in r.get("tables", []) for c in t.get("columns", [])), r.get("predicates"))

    # the wrapper on the same instance (charges one probe in this workspace's private store)
    try:
        out = memory.run(ws, project)
    except PbzError as e:
        expect("wrapper live: run succeeds", False, {"code": e.code})
        return
    OUTPUTS.append(("wrapper", json.dumps(out, ensure_ascii=False)))
    body = {k: v for k, v in out.items() if k not in ("verb", "project", "saved")}
    expect("wrapper live: verb, saved path, coverage FULL, closed bands, no numbers, no stray strings",
           out.get("verb") == "memory" and out.get("saved") == ".pbz/memory.json" and out.get("coverage") == "FULL"
           and not bad_bands(out) and not numbers(out) and not stray_strings(body, allowed),
           {"bands": bad_bands(out), "numbers": numbers(out), "stray": stray_strings(body, allowed)})
    saved = Path(ws.pbz_dir) / "memory.json"
    text = saved.read_text("utf-8") if saved.is_file() else ""
    OUTPUTS.append(("saved", text))
    doc = json.loads(text or "{}")
    meta = {k: doc.pop(k, None) for k in ("verb", "project", "saved_at", "mirror_rev", "disclosure")}
    expect("saved .pbz/memory.json: closed body plus timestamp and mirror revision",
           meta["verb"] == "memory" and meta["project"] == project.name and meta["disclosure"] in ("shape", "strict")
           and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", meta["saved_at"] or "")
           and re.fullmatch(r"m[0-9a-f]{12}", meta["mirror_rev"] or "")
           and not bad_bands(doc) and not numbers(doc) and not stray_strings(doc, allowed), meta)
    loaded = memory.load(ws, project)
    expect("load live: the fresh result is not stale", loaded and loaded.get("stale") is False, (loaded or {}).get("stale"))

    # the engine's private store for the direct calls: only DPAPI log lines
    bad = []
    for f in Path(pd).rglob("*"):
        if not f.is_file():
            continue
        if f.name == "engine.log":
            if not all(re.fullmatch(r"e-\d{8}-\d{4,}\t[A-Za-z0-9+/=]+", ln) for ln in f.read_text("utf-8").splitlines()):
                bad.append("engine.log format")
        elif TE.canary_hits(f.read_bytes().decode("latin-1"), TE.OUT_PATTERNS):
            bad.append(f.name)
    expect("live private_dir: nothing but DPAPI log lines", not bad, bad)


# --------------------------------------------------------------------------- main


def test_t45_16_engine_bounds() -> None:
    expect("T45-16 engine limits schema errors with islice", "islice(" in inspect.getsource(engine))
    timeout = inspect.signature(engine).parameters.get("timeout")
    expect("T45-16 engine timeout defaults to 900", timeout is not None and timeout.default == 900)
    calls = [node for node in ast.walk(ast.parse(inspect.getsource(test_offline)))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "engine"]
    bounded = [call for call in calls if any(
        kw.arg == "timeout" and isinstance(kw.value, ast.Constant) and kw.value.value == 180
        for kw in call.keywords)]
    expect("T45-16 four offline engine calls use timeout=180", len(calls) == len(bounded) == 4)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="also run the live verb (needs --ws)")
    ap.add_argument("--ws", help="workspace folder of a Canary fixture copy that is open in Power BI Desktop")
    test_t45_16_engine_bounds()
    args = ap.parse_args()
    if not EXE.is_file():
        print("FAIL engine not built: run dotnet publish (see engine/README.md)")
        return 2

    def _raise() -> None:
        raise RuntimeError("synthetic self-check failure")

    snapshot = list(RESULTS)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            raised_ok = _run_section("self-check", _raise)
        raised_added = RESULTS[len(snapshot):]
        mark = len(RESULTS)
        with contextlib.redirect_stdout(io.StringIO()):
            clean_ok = _run_section("self-check", lambda: None)
        clean_added = RESULTS[mark:]
    finally:
        RESULTS[:] = snapshot
    expect("self-check: a raising section returns False and records exactly one FAIL",
           raised_ok is False and len(raised_added) == 1 and raised_added[0][1] is False,
           {"returned": raised_ok, "added": raised_added})
    expect("self-check: a clean section returns True and records nothing",
           clean_ok is True and not clean_added, {"returned": clean_ok, "added": clean_added})

    tmp = Path(tempfile.mkdtemp(prefix="pbz-memory-test-"))

    def live() -> None:
        if not args.ws or not (Path(args.ws) / "Canary.pbip").is_file():
            expect("live: --ws points at a folder holding Canary.pbip", False, {"ws": args.ws})
        else:
            test_live(Path(args.ws).resolve(), tmp)

    def canary_scan() -> None:
        hits = [label for label, text in OUTPUTS if TE.canary_hits(text, TE.OUT_PATTERNS)]
        expect(f"canary scan: {len(OUTPUTS)} outputs (engine stdout/stderr, wrapper result, saved file) are clean",
               not hits, {"labels": hits})

    try:
        expect("T45-8 witness: require_port stubbed before first memory.run",
               unavailable_desktop_witness())
        _run_section("offline", lambda: test_offline(tmp))
        _run_section("unhashable engine class", lambda: test_unhashable_engine_class(tmp))
        _run_section("detector census", lambda: test_detector_census(tmp))
        if args.live:
            _run_section("live", live)
        _run_section("canary scan", canary_scan)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
