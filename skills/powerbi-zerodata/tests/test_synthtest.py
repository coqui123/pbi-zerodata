"""`pbz synth test`: measure regression tests on the synthetic model. Offline, with a stubbed query runner:
save (spec and measure shortcut), run SAME / DIFF (cells, missing and added rows), float tolerance,
errors, drift (seed or row count, mirror model change, stale synthetic copy), list / remove, refusals
(unknown test, name taken, bad names and specs, truncated results, not synthetic).

Run: python tests/test_synthtest.py
     python tests/test_synthtest.py --live   (also builds and opens the synthetic copy of the fixture in
                                              Desktop and runs a real save / refactor / run round trip)
"""
from __future__ import annotations

from collections import Counter
import datetime as dt
import json
import os
import shutil
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, desktop, mirror, synth, synthtest  # noqa: E402
from pbz.common import PbzError  # noqa: E402

FIXTURE = os.path.join(SKILL, "tests", "fixture")


class Stub:
    """Fake synth-query: answers by query shape; `grouped` / `single` / `fail` change between steps.

    Only the grouped measure query and the known single-row spec queries are answered; any other query
    raises AssertionError with its text. Every call's (ws, project, max_rows) is recorded in `bound`."""

    SINGLE = ('EVALUATE ROW("t", [Total Sales])', 'EVALUATE ROW("a", 1)')

    def __init__(self):
        self.grouped = [["Corporate", 10.0], ["Retail", 20.0]]
        self.single = [[30.0]]
        self.fail: dict[str, str] = {}
        self.truncated = False
        self.calls: list[str] = []
        self.bound: list[tuple] = []

    def __call__(self, ws, project, dax, max_rows):
        self.calls.append(dax)
        self.bound.append((ws, project, max_rows))
        for needle, code in self.fail.items():
            if needle in dax:
                raise PbzError(code, "stub")
        if dax.startswith("EVALUATE\nSUMMARIZECOLUMNS("):
            return {"columns": ["Customer[Segment]", "[Total Sales]"], "rows": [list(r) for r in self.grouped],
                    "truncated": self.truncated}
        if dax in self.SINGLE:
            return {"columns": ["[Total Sales]"], "rows": [list(r) for r in self.single], "truncated": False}
        raise AssertionError(f"unmatched stub query: {dax!r}")

    def bound_to(self, ws, project, max_rows) -> bool:
        """True when at least one call ran and every call got exactly this workspace, project and row cap."""
        return bool(self.bound) and all(w is ws and p is project and m == max_rows for w, p, m in self.bound)


_T29_1_WITNESS_ACTIVE = False


def _check_t29_1_cleanup(check) -> None:
    import test_synth

    global _T29_1_WITNESS_ACTIVE
    sentinel = "T29-1 synth root sentinel"
    sentinel_query = object()
    real_mkdtemp = tempfile.mkdtemp

    def pull_fixture(_ws, project):
        for source, target in ((project.model_dir, project.mirror_model),
                               (project.report_dir, project.mirror_report)):
            shutil.copytree(source, target)
            for path in Path(target).rglob("*"):
                if path.is_file():
                    original = path.read_text(encoding="utf-8")
                    scrubbed = original
                    for i, secret in enumerate(test_parity.SECRETS):
                        scrubbed = scrubbed.replace(secret, f"«Secret{i}#1»")
                    if scrubbed != original:
                        path.write_text(scrubbed, encoding="utf-8")

    @contextmanager
    def probe(prefix, *, is_live=False):
        allocated = []

        def track_tmp(*args, **kwargs):
            tmp = real_mkdtemp(*args, **kwargs)
            if kwargs.get("prefix", args[1] if len(args) > 1 else None) == prefix:
                allocated.append(tmp)
            return tmp

        try:
            with ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=sentinel))
                stack.enter_context(patch.object(tempfile, "mkdtemp", track_tmp))
                if is_live:
                    stack.enter_context(patch.object(mirror, "pull", return_value=None))
                else:
                    stack.enter_context(patch.object(synthtest, "QUERY", sentinel_query))
                    stack.enter_context(patch.object(mirror, "pull", side_effect=pull_fixture))
                yield allocated
        finally:
            for tmp in allocated:
                if os.path.exists(tmp):
                    shutil.rmtree(tmp)

    def saw_fault(run, inner_fails, *faults):
        try:
            run(inner_fails)
        except RuntimeError as exc:
            if exc not in faults:
                raise
            return True
        return False

    def check_env(label):
        check(os.environ.get("PBZ_SYNTH_ROOT") == sentinel,
              f"T29-1 {label}: PBZ_SYNTH_ROOT was not restored")

    def check_query(label):
        check(synthtest.QUERY is sentinel_query, f"T29-1 {label}: QUERY was not restored")

    def check_removed(label, allocated):
        check(bool(allocated) and all(not os.path.exists(tmp) for tmp in allocated),
              f"T29-1 {label}: temporary workspace was not removed")

    offline_fault = RuntimeError("T29-1 injected offline save failure")
    build_fault = RuntimeError("T29-1 injected live build failure")
    open_fault = RuntimeError("T29-1 injected live open failure")
    close_fault = RuntimeError("T29-1 injected Desktop close failure")

    _T29_1_WITNESS_ACTIVE = True
    try:
        inner_fails = []
        with probe("pbzsynthtest-") as allocated:
            offline(inner_fails)
            # Green guards on base.
            check(not inner_fails, f"T29-1 offline normal: inner checks failed: {inner_fails}")
            check_removed("offline normal", allocated)
            # RED on base.
            check_env("offline normal")
            check_query("offline normal")

        inner_fails = []
        with probe("pbzsynthtest-") as allocated, \
                patch.object(synthtest, "save", side_effect=offline_fault) as fault_site:
            propagated = saw_fault(offline, inner_fails, offline_fault)
            # Green guards on base.
            check(fault_site.called, "T29-1 offline exception: save fault was not reached")
            check(propagated, "T29-1 offline exception: save fault did not propagate")
            # RED on base.
            check_env("offline exception")
            check_query("offline exception")
            check_removed("offline exception", allocated)

        inner_fails = []
        shutdown_checks = []
        with probe("pbzsynthtestlive-", is_live=True) as allocated, \
                patch.object(synth, "build", side_effect=build_fault), \
                patch.object(desktop, "close", return_value=None) as close:
            def find_during_shutdown(_project):
                shutdown_checks.append(any(os.path.exists(tmp) for tmp in allocated))
                return None

            with patch.object(desktop, "find_instance", side_effect=find_during_shutdown):
                propagated = saw_fault(live, inner_fails, build_fault)
            # Green guards on base.
            check(propagated, "T29-1 live build: build fault did not propagate")
            check(any(shutdown_checks), "T29-1 live build: Desktop shutdown was not checked while workspace existed")
            check(not close.called, "T29-1 live build: Desktop close was called without an instance")
            # RED on base: the build exception also skips rmtree after finally.
            check_env("live build")
            check_removed("live build", allocated)

        inner_fails = []
        built = {"valid": True}
        with probe("pbzsynthtestlive-", is_live=True) as allocated, \
                patch.object(synth, "build", return_value=built), \
                patch.object(synth, "open_", side_effect=open_fault) as open_project, \
                patch.object(desktop, "find_instance", return_value={"pid": 1}), \
                patch.object(desktop, "close", side_effect=close_fault) as close, \
                patch.object(test_synth, "_kill", return_value=None):
            propagated = saw_fault(live, inner_fails, open_fault, close_fault)
            # Green guards on base.
            check(open_project.called, "T29-1 live open: open fault was not reached")
            check(close.called, "T29-1 live open: close fault was not reached")
            check(propagated, "T29-1 live open: neither open nor close fault propagated")
            check(not inner_fails, f"T29-1 live open: inner checks failed: {inner_fails}")
            # RED on base.
            check_env("live open")
            check_removed("live open", allocated)
    finally:
        _T29_1_WITNESS_ACTIVE = False


def offline(fails: list) -> None:
    def check(cond, msg):
        if not cond:
            fails.append(msg)

    if not _T29_1_WITNESS_ACTIVE:
        _check_t29_1_cleanup(check)

    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="pbzsynthtest-"))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        _offline_body(fails, tmp, stack)


def _offline_body(fails: list, tmp: str, stack: ExitStack) -> None:
    def check(cond, msg):
        if not cond:
            fails.append(msg)

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    # T29-3 probe: every UNSAFE refusal snapshots stub calls before it
    # and asserts the count unchanged immediately after it.
    import inspect
    lines = inspect.getsource(_offline_body).splitlines()
    for i, line in enumerate(lines):
        if 'code="UNSAFE"' in line and line.strip().startswith("refused("):
            before = "\n".join(lines[max(0, i - 2):i])
            after = "\n".join(lines[i + 1:i + 3])
            check("calls_before = len(stub.calls)" in before,
                  f"UNSAFE refusal at offline line {i} has no prior call snapshot")
            check("len(stub.calls) == calls_before" in after,
                  f"UNSAFE refusal at offline line {i} has no immediate no-query check")

    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    stub = Stub()
    stack.enter_context(patch.object(synthtest, "QUERY", stub))

    calls_before = len(stub.calls)
    refused(synthtest.save, ws, project, "before-build", measures=["[Total Sales]"], code="UNSAFE")
    check(len(stub.calls) == calls_before, "a query ran although the synthetic folder is not marked")
    sroot = synth.synth_project(ws, project).ws.root  # a stand-in synthetic folder (no Desktop offline)
    os.makedirs(os.path.join(sroot, ".pbz"))
    with open(os.path.join(sroot, ".pbz", "policy.json"), "w", encoding="utf-8") as f:
        json.dump({"synthetic": True}, f)
    info = {"source_project": "Parity", "built": dt.datetime.now().isoformat(timespec="seconds"), "rows": 200,
            "seed": 7, "tables": {"Sales": 200}}

    def write_info(**kw):
        with open(os.path.join(sroot, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
            json.dump(dict(info, **kw), f)

    write_info()

    # ---------------------------------------------------------------- save
    q = synthtest.measure_query(project, ["[Total Sales]"], ["'Customer'[Segment]"])
    check("SUMMARIZECOLUMNS" in q["dax"] and "'Customer'[Segment]" in q["dax"] and '"Total Sales", [Total Sales]' in q["dax"]
          and "ORDER BY 'Customer'[Segment]" in q["dax"] and q["keys"] == 1, f"measure query: {q}")
    single = synthtest.measure_query(project, ["Total Sales"])  # bare names work too
    check(single["dax"].startswith("EVALUATE ROW(") and single["keys"] == 0, f"ungrouped measure query: {single}")
    s = synthtest.save(ws, project, "sales", measures=["[Total Sales]"], by=["'Customer'[Segment]"],
                       spec={"queries": [{"id": "total", "dax": "EVALUATE ROW(\"t\", [Total Sales])"}]})
    check(s["queries"] == [{"id": "total", "rows": 1, "columns": 1},
                           {"id": "[Total Sales] by 'Customer'[Segment]", "rows": 2, "columns": 2}]
          and "warning" not in s and os.path.isfile(os.path.join(root, s["file"])), f"save: {s}")
    refused(synthtest.save, ws, project, "sales", measures=["[Total Sales]"], code="NAME_TAKEN")
    refused(synthtest.save, ws, project, "../escape", measures=["[Total Sales]"], code="BAD_REQUEST")
    refused(synthtest.save, ws, project, "x", measures=["[Nope]"], code="NOT_FOUND")
    refused(synthtest.save, ws, project, "x", measures=["[Total Sales]"], by=["'Customer'[Nope]"], code="NOT_FOUND")
    refused(synthtest.save, ws, project, "x", spec='{"queries": [{"id": "a", "dax": "SELECT 1"}]}', code="BAD_REQUEST")
    refused(synthtest.save, ws, project, "x", spec='{"queries": []}', code="BAD_REQUEST")
    refused(synthtest.save, ws, project, "x", by=["'Customer'[Segment]"], code="BAD_REQUEST")
    stub.truncated = True
    refused(synthtest.save, ws, project, "big", measures=["[Total Sales]"], by=["'Customer'[Segment]"], code="TOO_MANY_ROWS")
    stub.truncated = False

    # ---------------------------------------------------------------- run
    r = synthtest.run(ws, project, "sales")
    check(r["result"] == "SAME" and r["summary"] == {"SAME": 2} and "drift" not in r, f"run SAME: {r}")
    stub.grouped = [["Corporate", 10.0 + 1e-12], ["Retail", 20.0]]
    check(synthtest.run(ws, project, "sales")["result"] == "SAME", "float within tolerance reported as DIFF")
    stub.grouped = [["Corporate", 10.5], ["Retail", 20.0]]
    r = synthtest.run(ws, project, "sales")
    g = next(x for x in r["queries"] if x["id"].startswith("[Total Sales]"))
    check(r["result"] == "DIFF" and g["changed_cells"] == 1 and g["cells"] == [
        {"key": ["Corporate"], "column": "[Total Sales]", "was": 10.0, "now": 10.5}], f"cell DIFF: {g}")
    check(synthtest.run(ws, project, "sales", tol=0.1)["result"] == "SAME", "a looser tolerance still DIFF")
    stub.grouped = [["Corporate", 10.0], ["Wholesale", 5.0]]
    g = next(x for x in synthtest.run(ws, project, "sales")["queries"] if x["id"].startswith("[Total Sales]"))
    check(g.get("missing_rows") == [["Retail"]] and g.get("added_rows") == [["Wholesale"]], f"row DIFF: {g}")
    stub.grouped = [["Corporate", 10.0], ["Retail", 20.0]]
    stub.fail = {"ROW(\"t\"": "SYNTAX"}
    r = synthtest.run(ws, project, "sales")
    # T29-4: mixed case pins both outcomes and exact accounting: the total
    # query errors, the unaffected grouped query stays SAME.
    check(r["result"] == "ERROR" and r["summary"] == {"SAME": 1, "ERROR": 1}, f"error: {r}")
    check(Counter(x["id"] for x in r["queries"])
          == Counter({"total": 1, "[Total Sales] by 'Customer'[Segment]": 1}),
          f"mixed-case query ids: {[x['id'] for x in r['queries']]}")
    by_query = {x["id"]: x["result"] for x in r["queries"]}
    check(by_query == {"total": "ERROR:SYNTAX",
                       "[Total Sales] by 'Customer'[Segment]": "SAME"},
          f"mixed-case outcomes: {by_query}")
    stub.fail = {"ROW(\"t\"": "ENGINE_UNAVAILABLE"}
    refused(synthtest.run, ws, project, "sales", code="ENGINE_UNAVAILABLE")
    stub.fail = {}

    # ---------------------------------------------------------------- exact comparison
    def raises_value_error(fn):
        try:
            fn()
            return False
        except ValueError:
            return True

    check(synthtest._eq(2**53 + 1, 2**53, 0) is False, "_eq: distinct large ints at zero tolerance")
    check(synthtest._eq(2**53 + 1, 2**53, 1e-17) is False, "_eq: distinct large ints below float resolution")
    check(synthtest._eq(0, 1e-13, 0) is False, "_eq: zero tolerance is exact at zero")
    check(synthtest._eq(True, 1, 0) is False, "_eq: bool is not a number (True vs 1)")
    check(synthtest._eq(False, 0, 0) is False, "_eq: bool is not a number (False vs 0)")
    check(synthtest._eq(True, True, 0) is True, "_eq: equal bools")
    check(synthtest._eq(2**53 + 1, 2**53 + 1, 0) is True, "_eq: equal large ints")
    check(synthtest._eq(1.5, 1.5, 0) is True, "_eq: equal floats at zero tolerance")
    check(synthtest._eq(100.0, 100.05, 1e-3) is True, "_eq: relative tolerance retained")
    check(synthtest._eq(0.0, 1e-13, 1e-9) is True, "_eq: abs floor retained at positive tolerance")
    check(synthtest._eq("a", "a", 0) is True, "_eq: string fallback")
    check(synthtest._eq(None, None, 0) is True, "_eq: None fallback")
    # math.isclose contract kept: tolerance validation, NaN and infinite tolerance, non-finite operands.
    check(raises_value_error(lambda: synthtest._eq(1, 1, -1)), "_eq: negative tolerance raises (equal)")
    check(raises_value_error(lambda: synthtest._eq(1, 2, -1)), "_eq: negative tolerance raises (unequal)")
    check(raises_value_error(lambda: synthtest._eq(float("inf"), float("inf"), -1)),
          "_eq: negative tolerance raises (non-finite)")
    check(synthtest._eq(0.0, 1e-13, float("nan")) is True, "_eq: NaN tolerance, inside the absolute floor")
    check(synthtest._eq(0.0, 1e-11, float("nan")) is False, "_eq: NaN tolerance, outside the absolute floor")
    check(synthtest._eq(1.5, 2.5e300, float("inf")) is True, "_eq: infinite tolerance")
    check(synthtest._eq(float("inf"), float("inf"), 0) is True, "_eq: +inf identity")
    check(synthtest._eq(float("inf"), float("-inf"), 0) is False, "_eq: +inf vs -inf")
    check(synthtest._eq(float("nan"), float("nan"), 0) is False, "_eq: NaN vs NaN")
    # Intentional contract changes: exact arithmetic, where float isclose rounds or overflows to True.
    check(synthtest._eq(1e308, -1e308, 1.9) is False, "_eq: overflow boundary is exact")
    check(synthtest._eq(1.0, 3.0, 2 / 3) is False, "_eq: tolerance product is exact")
    check(synthtest._eq(1000000.0, 999999.0, 1e-6) is False, "_eq: tolerance value is exact")
    gold = {"columns": ["k", "v"], "rows": [["a", 2**53 + 1]], "keys": 1}
    now = {"columns": ["k", "v"], "rows": [["a", 2**53]], "keys": 1}
    check(synthtest.compare(gold, now, 0)["result"] == "DIFF", "compare: large-int cell difference is a DIFF at zero tolerance")
    # A golden saved before exact ulong output holds the double-rounded value (int token, or float spelling).
    gold2 = {"columns": ["k", "v"], "rows": [["a", 9007199254740992]], "keys": 1}
    now2 = {"columns": ["k", "v"], "rows": [["a", 9007199254740993]], "keys": 1}
    check(synthtest.compare(gold2, now2, 0)["result"] == "DIFF", "compare: old golden ulong value vs exact new value is a DIFF")
    gold3 = {"columns": ["k", "v"], "rows": [["a", 9007199254740992.0]], "keys": 1}
    check(synthtest.compare(gold3, now2, 0)["result"] == "DIFF",
          "compare: float-spelled old golden value vs exact new value is a DIFF")
    check(synthtest.compare(gold2, now2, 1e-9)["result"] == "SAME", "compare: golden difference inside the default tolerance")
    goldk = {"columns": ["k", "v"], "rows": [[5, "x"]], "keys": 1}
    nowk = {"columns": ["k", "v"], "rows": [[5.0, "x"]], "keys": 1}
    r = synthtest.compare(goldk, nowk, 0)
    check(r["result"] == "DIFF" and len(r.get("missing_rows", [])) == 1 and len(r.get("added_rows", [])) == 1
          and "changed_cells" not in r, "compare: int-spelled and float-spelled keys do not pair")

    # ---------------------------------------------------------------- drift
    write_info(seed=8)
    r = synthtest.run(ws, project, "sales")
    check(r["result"] == "NOT_COMPARABLE" and "seed 8" in r["drift"]["synth"], f"seed drift: {r}")
    write_info(built=(dt.datetime.now() - dt.timedelta(hours=2)).isoformat(timespec="seconds"))
    mdef = os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")
    with open(mdef, "a", encoding="utf-8", newline="") as f:
        f.write("\n\tmeasure 'Synth Test Added' = [Total Sales] * 2\n")
    r = synthtest.run(ws, project, "sales")
    check(r["result"] == "NOT_COMPARABLE" and "model" in r["drift"] and "synth_stale" in r["drift"]
          and "synth" not in r["drift"], f"model drift: {r}")
    stale_file = synthtest._path(ws, "stale")
    s = synthtest.save(ws, project, "stale", measures=["[Total Sales]"])
    check(s.get("result") == "NOT_COMPARABLE" and s.get("error") == "STALE_EVIDENCE"
          and not os.path.exists(stale_file), f"stale save must not write a file: {s}")
    write_info(built=(dt.datetime.now() + dt.timedelta(seconds=5)).isoformat(timespec="seconds"))  # rebuilt after the edit
    r = synthtest.run(ws, project, "sales")
    check("synth_stale" not in r.get("drift", {}) and "model" in r["drift"], f"fresh rebuild: {r}")

    # ---------------------------------------------------------------- keys, list, remove, not synthetic
    stub.single = [[30.0]]
    spec = {"queries": [{"id": "pos", "dax": "EVALUATE ROW(\"a\", 1)"}]}
    synthtest.save(ws, project, "positional", spec=spec)
    stub.single = [[31.0]]
    p = synthtest.run(ws, project, "positional")["queries"][0]
    check(p["result"] == "DIFF" and p["cells"][0]["key"] == 0, f"positional compare: {p}")
    lst = synthtest.list_(ws)
    check({t["name"] for t in lst["tests"]} == {"sales", "positional"}, f"list: {lst}")
    refused(synthtest.remove, ws, "stale", code="NOT_FOUND")
    check(synthtest.remove(ws, "positional")["result"] == "REMOVED", "remove")
    refused(synthtest.remove, ws, "positional", code="NOT_FOUND")
    refused(synthtest.run, ws, project, "nope", code="NOT_FOUND")
    os.remove(os.path.join(sroot, ".pbz", "policy.json"))
    calls_before = len(stub.calls)
    refused(synthtest.run, ws, project, "sales", code="UNSAFE")
    check(len(stub.calls) == calls_before, "a query ran although the synthetic folder is not marked")
    calls_before = len(stub.calls)
    refused(synthtest.save, ws, project, "again", measures=["[Total Sales]"], code="UNSAFE")
    check(len(stub.calls) == calls_before, "a query ran although the synthetic folder is not marked")
    check(len(stub.bound) == len(stub.calls) and stub.bound_to(ws, project, synthtest.MAX_ROWS),
          "a stubbed query got another workspace, project or row cap")


def _close_desktop(sp, kill) -> None:
    first_error = None
    try:
        if desktop.find_instance(sp):
            desktop.close(sp, wait=30)
    except BaseException as exc:
        first_error = exc
    try:
        if desktop.find_instance(sp):
            kill(sp.ws.root)
    except BaseException as exc:
        if first_error is None:
            first_error = exc
    if first_error is not None:
        raise first_error


def live(fails: list) -> None:
    from test_synth import _kill

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    sp = None
    stack = ExitStack()
    try:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(
            prefix="pbzsynthtestlive-", ignore_cleanup_errors=True))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        ws_dir = os.path.join(tmp, "ws")
        shutil.copytree(FIXTURE, ws_dir, ignore=shutil.ignore_patterns(".pbi", "pbz-workspace", ".pbz", "CANARIES.md"))
        ws = common.Workspace(ws_dir)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        sp = synth.synth_project(ws, project)
        mirror.pull(ws, project)
        check(synth.build(ws, project, rows=60, seed=11)["valid"], "synthetic build invalid")
        op = synth.open_(ws, project, wait=480)
        check(op.get("open") and op.get("engine") == "READY", f"synth open: {op}")
        s = synthtest.save(ws, project, "hours", measures=["[Total Hours]"], by=["'Project'[Status]"],
                           spec={"queries": [{"id": "count", "dax": "EVALUATE ROW(\"n\", COUNTROWS('Hours'))"}]})
        check(all("rows" in q for q in s["queries"]), f"live save: {s}")
        r = synthtest.run(ws, project, "hours")
        check(r["result"] == "SAME" and "drift" not in r, f"live rerun: {r}")
        # refactor the measure in the mirror, rebuild the synthetic copy with the same settings, rerun
        tdir = os.path.join(project.mirror_model, "definition", "tables")
        hit = None
        for fn in os.listdir(tdir):
            path = os.path.join(tdir, fn)
            text = open(path, encoding="utf-8").read()
            if "measure 'Total Hours'" in text:
                hit = path
                break
        check(hit is not None, "fixture measure [Total Hours] not found")
        if hit:
            text = open(hit, encoding="utf-8").read()
            start = text.index("measure 'Total Hours'")
            eq = text.index("=", start)
            line_end = text.index("\n", eq)
            new = text[:eq + 1] + " 2 * (" + text[eq + 1:line_end].strip() + ")" + text[line_end:]
            open(hit, "w", encoding="utf-8", newline="").write(new)
        r = synthtest.run(ws, project, "hours")
        check("synth_stale" in r.get("drift", {}) and "model" in r.get("drift", {}), f"stale copy not reported: {r}")
        desktop.close(sp, wait=30)
        if desktop.find_instance(sp):  # Desktop asks to save the recalculated copy: it is ours to discard
            _kill(sp.ws.root)
        check(synth.build(ws, project, rows=60, seed=11)["valid"], "rebuild invalid")
        op = synth.open_(ws, project, wait=480)
        check(op.get("open"), f"reopen: {op}")
        r = synthtest.run(ws, project, "hours")
        by = next((q for q in r["queries"] if q["id"].startswith("[Total Hours]")), {})
        cnt = next((q for q in r["queries"] if q["id"] == "count"), {})
        check(r["result"] == "DIFF" and by.get("result") == "DIFF" and by.get("changed_cells", 0) >= 1
              and cnt.get("result") == "SAME" and "synth" not in r.get("drift", {}), f"refactor DIFF: {r}")
        if by.get("cells"):
            c = by["cells"][0]
            check(abs(c["now"] - 2 * c["was"]) <= 1e-6 * max(1.0, abs(c["now"])), f"doubled measure: {c}")
    finally:
        try:
            if sp is not None:
                _close_desktop(sp, _kill)
                check(not desktop.find_instance(sp), "the synthetic Desktop instance stayed open")
        finally:
            stack.close()


def main() -> int:
    if "--live" in sys.argv:
        from test_synth import require_live
        require_live()
    fails: list[str] = []
    offline(fails)
    if "--live" in sys.argv:
        live(fails)
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
