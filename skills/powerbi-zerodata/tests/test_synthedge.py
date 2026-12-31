"""Edge-case synthetic data (`pbz synth build --edge`) and property checks with counterexamples on the
synthetic copy (`pbz synth check`). Offline: the edge rows (orphan and blank keys, keys without related
rows, duplicate and blank labels, zero / negative / blank amounts, blank text, boundary dates, a month
with no rows; sort-by columns and one-side keys untouched), the profile recorded and compared as drift,
and every check kind against a stubbed query runner (counterexamples, shrinking, token faking, refusals).

Run: python tests/test_synthedge.py
     python tests/test_synthedge.py --live   (builds the edge profile of the fixture, opens it in Desktop
                                              and runs real checks; fails while another Desktop runs)
"""
from __future__ import annotations

import copy
from collections import Counter
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, desktop, dpapi, mirror, synth, synthtest, tmdl  # noqa: E402
from pbz.common import PbzError  # noqa: E402

FIXTURE = os.path.join(SKILL, "tests", "fixture")


class Stub:
    """Fake synth-query: the most specific matching substring answers; errors raise like synth.query.

    An unmatched query, or two matching rules of the same longest length, raises AssertionError with the
    query text. Every call's (ws, project, max_rows) is recorded in `bound`."""

    def __init__(self, rules: list):
        self.rules = rules          # [(substring, rows | PbzError code)]
        self.calls: list[str] = []
        self.bound: list[tuple] = []

    def __call__(self, ws, project, dax, max_rows):
        self.calls.append(dax)
        self.bound.append((ws, project, max_rows))
        hits = [(s, r) for s, r in self.rules if s in dax]
        if not hits:
            raise AssertionError(f"unmatched stub query: {dax!r}")
        longest = max(len(s) for s, _r in hits)
        best = [h for h in hits if len(h[0]) == longest]
        if len(best) > 1:
            raise AssertionError(f"ambiguous stub rules {[s for s, _r in best]!r} for query: {dax!r}")
        _s, r = best[0]
        if isinstance(r, str):
            raise PbzError(r, "stub")
        return {"columns": [f"c{i}" for i in range(len(r[0]) if r else 1)], "rows": [list(x) for x in r], "truncated": False}

    def bound_to(self, ws, project, max_rows) -> bool:
        """True when at least one call ran and every call got exactly this workspace, project and row cap."""
        return bool(self.bound) and all(w is ws and p is project and m == max_rows for w, p, m in self.bound)


def _col(gen, table, column):
    cols, rows = gen[table]
    i = [n for n, _d in cols].index(column)
    return [r[i] for r in rows]


def _fake_table(name, cols):
    t = tmdl.Table(name=name)
    t.columns = {c.name: c for c in cols}
    return t


def _fake_col(table, name, dtype="string", sort_by=""):
    return tmdl.Column(table=table, name=name, data_type=dtype, sort_by=sort_by)


def _fake_gen(tables, rels, plan, rows=40, seed=7, pool_values=None,
              lo=dt.date(2024, 1, 1), hi=dt.date(2024, 1, 10)):
    model = tmdl.Model(tables={t.name: t for t in tables},
                       relationships=[tmdl.Relationship(f"r{i}", *r) for i, r in enumerate(rels)])
    pools = synth._Pools(model, lo, hi)
    for key, values in (pool_values or {}).items():
        pools.values[key] = list(values)
    return synth._generate(model, pools, rows, seed, plan)


def _generate_units(check) -> None:
    def functional(gen, table, sorted_col, sort_col):
        mapping = {}
        for a, b in zip(_col(gen, table, sorted_col), _col(gen, table, sort_col)):
            if mapping.setdefault(a, b) != b:
                return False
        return True

    # A-synth-2: dimension-to-dimension chains generate in dependency order.
    country = _fake_table("Country", [_fake_col("Country", "CountryKey", "int64"),
                                      _fake_col("Country", "Name")])
    city = _fake_table("City", [_fake_col("City", "CityKey", "int64"),
                                _fake_col("City", "CountryKey", "int64")])
    fact = _fake_table("Fact", [_fake_col("Fact", "CityKey", "int64"),
                                _fake_col("Fact", "Amount", "double")])
    gen = _fake_gen([city, country, fact],
                    [("City", "CountryKey", "Country", "CountryKey"),
                     ("Fact", "CityKey", "City", "CityKey")],
                    [city, country, fact])
    country_keys = set(_col(gen, "Country", "CountryKey"))
    city_fk = _col(gen, "City", "CountryKey")
    check(all(v in country_keys for v in city_fk),
          f"chain foreign keys are not parent keys: {city_fk} vs {sorted(country_keys)}")
    check(len(set(_col(gen, "City", "CityKey"))) == len(_col(gen, "City", "CityKey")),
          "chain dimension keys are not unique")
    # A-synth-2: a shared-key dimension takes its parent keys.
    dim = _fake_table("Dim", [_fake_col("Dim", "Key"), _fake_col("Dim", "Label")])
    sub = _fake_table("Sub", [_fake_col("Sub", "Key"), _fake_col("Sub", "Note")])
    fact2 = _fake_table("Fact", [_fake_col("Fact", "SubKey"), _fake_col("Fact", "Amount", "double")])
    gen = _fake_gen([sub, dim, fact2],
                    [("Sub", "Key", "Dim", "Key"), ("Fact", "SubKey", "Sub", "Key")],
                    [sub, dim, fact2], pool_values={("Dim", "Key"): ["Alpha", "Beta", "Gamma"]})
    check(_col(gen, "Sub", "Key") == _col(gen, "Dim", "Key"),
          f"shared keys differ: {_col(gen, 'Sub', 'Key')} vs {_col(gen, 'Dim', 'Key')}")
    # A-synth-2 guard: a plain fact-to-dimension model is deterministic.
    gen_a = _fake_gen([dim, fact2], [("Fact", "SubKey", "Dim", "Key")], [dim, fact2])
    gen_b = _fake_gen([dim, fact2], [("Fact", "SubKey", "Dim", "Key")], [dim, fact2])
    check(gen_a == gen_b, "plain dimension generation is not deterministic")
    # A-synth-2: an acyclic dependent of a cyclic component generates after the component.
    # Z is itself a dimension (W references it), so dimensions-first priority alone
    # would place Z before X and Y.
    x = _fake_table("X", [_fake_col("X", "Key", "int64"), _fake_col("X", "YKey", "int64")])
    y = _fake_table("Y", [_fake_col("Y", "Key", "int64"), _fake_col("Y", "XKey", "int64")])
    z = _fake_table("Z", [_fake_col("Z", "Key", "int64"), _fake_col("Z", "XKey", "int64")])
    w = _fake_table("W", [_fake_col("W", "ZKey", "int64"), _fake_col("W", "Amount", "double")])
    gen = _fake_gen([z, x, y, w],
                    [("X", "YKey", "Y", "Key"), ("Y", "XKey", "X", "Key"),
                     ("Z", "XKey", "X", "Key"), ("W", "ZKey", "Z", "Key")],
                    [z, x, y, w])
    check(set(gen) == {"X", "Y", "Z", "W"}, f"cyclic model tables: {sorted(gen)}")
    x_keys = set(_col(gen, "X", "Key"))
    check(all(v in x_keys for v in _col(gen, "Z", "XKey")),
          f"dependent of a cycle generated before its parent: {_col(gen, 'Z', 'XKey')} vs {sorted(x_keys)}")
    z_keys = set(_col(gen, "Z", "Key"))
    check(all(v in z_keys for v in _col(gen, "W", "ZKey")[:-2]),
          f"fact foreign keys are not dimension keys: {_col(gen, 'W', 'ZKey')}")
    # A-synth-3: one-side date keys stay unique past the calendar span.
    cal = _fake_table("Cal", [_fake_col("Cal", "Date", "dateTime"), _fake_col("Cal", "Label")])
    fact3 = _fake_table("Fact", [_fake_col("Fact", "Date", "dateTime"),
                                 _fake_col("Fact", "Amount", "double")])
    gen = _fake_gen([cal, fact3], [("Fact", "Date", "Cal", "Date")], [cal, fact3], rows=80)
    dates = _col(gen, "Cal", "Date")
    check(len(dates) == 20 and len(set(dates)) == 20, f"date keys repeat: {dates}")
    check(dates[0] == "2024-01-01" and dates[9] == "2024-01-10" and dates[19] == "2024-01-20",
          f"date keys are not consecutive from the range start: {dates}")
    # A-synth-3 guard: within the span, date keys stay inside it.
    gen = _fake_gen([cal, fact3], [("Fact", "Date", "Cal", "Date")], [cal, fact3], rows=40)
    dates = _col(gen, "Cal", "Date")
    check(len(set(dates)) == len(dates) and dates[-1] <= "2024-01-10",
          f"in-span date keys changed: {dates}")
    # A-synth-5: a sort-by mapping is functional, first-seen sort values preserved.
    months = _fake_table("Dim", [_fake_col("Dim", "Month", sort_by="MonthNumber"),
                                 _fake_col("Dim", "MonthNumber", "int64"),
                                 _fake_col("Dim", "Key", "int64")])
    fact4 = _fake_table("Fact", [_fake_col("Fact", "DimKey", "int64"),
                                 _fake_col("Fact", "Amount", "double")])
    gen = _fake_gen([months, fact4], [("Fact", "DimKey", "Dim", "Key")], [months, fact4],
                    pool_values={("Dim", "Month"): ["Jan", "Feb", "Mar"],
                                 ("Dim", "MonthNumber"): [1, 2, 3]})
    check(functional(gen, "Dim", "Month", "MonthNumber"),
          f"sort-by mapping is ambiguous: {list(zip(_col(gen, 'Dim', 'Month'), _col(gen, 'Dim', 'MonthNumber')))}")
    mapping = dict(zip(_col(gen, "Dim", "Month"), _col(gen, "Dim", "MonthNumber")))
    check(mapping.get("Jan") == 1 and mapping.get("Feb") == 2 and mapping.get("Mar") == 3,
          f"first-seen sort values not preserved: {mapping}")
    # A-synth-5: two columns sorted by one shared target both hold simultaneously.
    shared = _fake_table("Dim", [_fake_col("Dim", "A", sort_by="S"),
                                 _fake_col("Dim", "B", sort_by="S"),
                                 _fake_col("Dim", "S", "int64"),
                                 _fake_col("Dim", "Key", "int64")])
    gen = _fake_gen([shared, fact4], [("Fact", "DimKey", "Dim", "Key")], [shared, fact4],
                    pool_values={("Dim", "A"): ["a", "a", "b", "b", "c", "c", "d", "d"],
                                 ("Dim", "B"): ["p", "q", "q", "r", "r", "s", "s", "t"],
                                 ("Dim", "S"): [0, 1, 2, 3, 4, 5, 6, 7]})
    check(functional(gen, "Dim", "A", "S") and functional(gen, "Dim", "B", "S"),
          f"shared sort target mappings do not both hold: "
          f"{list(zip(_col(gen, 'Dim', 'A'), _col(gen, 'Dim', 'B'), _col(gen, 'Dim', 'S')))}")
    # A-synth-5: a sort-by chain settles with both mappings functional.
    chain = _fake_table("Dim", [_fake_col("Dim", "A", sort_by="B"),
                                _fake_col("Dim", "B", sort_by="C"),
                                _fake_col("Dim", "C", "int64"),
                                _fake_col("Dim", "Key", "int64")])
    gen = _fake_gen([chain, fact4], [("Fact", "DimKey", "Dim", "Key")], [chain, fact4],
                    pool_values={("Dim", "A"): ["a", "a", "b", "b"],
                                 ("Dim", "B"): ["p", "q", "r", "s"],
                                 ("Dim", "C"): [10, 20, 30, 40]})
    check(functional(gen, "Dim", "A", "B") and functional(gen, "Dim", "B", "C"),
          f"sort-by chain mappings do not both hold: "
          f"{list(zip(_col(gen, 'Dim', 'A'), _col(gen, 'Dim', 'B'), _col(gen, 'Dim', 'C')))}")
    # A-synth-5: a sort-by cycle settles with both mappings functional.
    cycle = _fake_table("Dim", [_fake_col("Dim", "A", sort_by="B"),
                                _fake_col("Dim", "B", sort_by="A"),
                                _fake_col("Dim", "Key", "int64")])
    gen = _fake_gen([cycle, fact4], [("Fact", "DimKey", "Dim", "Key")], [cycle, fact4],
                    pool_values={("Dim", "A"): ["a", "a", "b"], ("Dim", "B"): ["p", "q", "p"]})
    check(functional(gen, "Dim", "A", "B") and functional(gen, "Dim", "B", "A"),
          f"sort-by cycle mappings do not both hold: "
          f"{list(zip(_col(gen, 'Dim', 'A'), _col(gen, 'Dim', 'B')))}")
    # A-synth-5 guard: a key sort target is never rewritten.
    keyed = _fake_table("Dim", [_fake_col("Dim", "Label", sort_by="Key"),
                                _fake_col("Dim", "Key", "int64")])
    gen = _fake_gen([keyed, fact4], [("Fact", "DimKey", "Dim", "Key")], [keyed, fact4],
                    pool_values={("Dim", "Label"): ["x", "x", "y"]})
    check(_col(gen, "Dim", "Key") == list(range(1, 11)),
          f"key sort target was rewritten: {_col(gen, 'Dim', 'Key')}")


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
                    stack.enter_context(patch(f"{__name__}._desktop_running", return_value=False))
                else:
                    stack.enter_context(patch.object(synthtest, "QUERY", sentinel_query))
                    stack.enter_context(patch.object(mirror, "pull", side_effect=pull_fixture))
                    stack.enter_context(patch.object(synth, "engine_call", return_value={"ok": True}))
                    stack.enter_context(patch.object(desktop, "find_instance", return_value=None))
                    stack.enter_context(patch.object(desktop, "status", return_value={}))
                    stack.enter_context(patch.object(dpapi, "load_key", return_value=b"k" * 32))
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

    offline_fault = RuntimeError("T29-1 injected offline check failure")
    build_fault = RuntimeError("T29-1 injected live build failure")
    open_fault = RuntimeError("T29-1 injected live open failure")
    close_fault = RuntimeError("T29-1 injected Desktop close failure")

    _T29_1_WITNESS_ACTIVE = True
    try:
        inner_fails = []
        with probe("pbzsynthedge-") as allocated:
            offline(inner_fails)
            # Green guards on base.
            check(not inner_fails, f"T29-1 offline normal: inner checks failed: {inner_fails}")
            check_removed("offline normal", allocated)
            # RED on base.
            check_env("offline normal")
            check_query("offline normal")

        inner_fails = []
        renames = []
        real_rename = os.rename

        def track_rename(src, dst, *args, **kwargs):
            real_rename(src, dst, *args, **kwargs)
            renames.append((os.fspath(src), os.fspath(dst)))

        with probe("pbzsynthedge-") as allocated, \
                patch.object(synthtest, "check", side_effect=offline_fault) as fault_site, \
                patch.object(os, "rename", track_rename):
            propagated = saw_fault(offline, inner_fails, offline_fault)
            # Green guards on base.
            check(fault_site.called, "T29-1 offline exception: check fault was not reached")
            check(propagated, "T29-1 offline exception: check fault did not propagate")
            # RED on base.
            check_env("offline exception")
            check_query("offline exception")
            check_removed("offline exception", allocated)
            away = next(((src, dst) for src, dst in renames if dst.endswith("-gone")), None)
            check(away is not None and (away[1], away[0]) in renames,
                  "T29-1 offline exception: renamed synthetic directory was not restored")

        inner_fails = []
        shutdown_checks = []
        with probe("pbzsynthedgelive-", is_live=True) as allocated, \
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
        built = {"valid": True, "profile": "edge", "edge_cases": {"Hours": [1]}}
        with probe("pbzsynthedgelive-", is_live=True) as allocated, \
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
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="pbzsynthedge-"))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        _offline_body(fails, tmp, stack)


def _offline_body(fails: list, tmp: str, stack: ExitStack) -> None:
    def check(cond, msg):
        if not cond:
            fails.append(msg)

    _generate_units(check)

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")

    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    model = tmdl.load_model(os.path.join(project.mirror_model, "definition"))
    lo, hi = synth._date_range(model)
    pools = synth._collect_pools(
        model, synth._report_texts(synth._capture_source(project.mirror_report, ws.root)), lo, hi)
    plan = [t for t in model.tables.values() if synth._rewrite_table(t)]

    # ---------------------------------------------------------------- edge rows
    gen = synth._generate(model, pools, 80, 5, plan)
    again = synth._generate(model, pools, 80, 5, plan)
    check(gen == again, "the standard generator is not deterministic")
    frozen = copy.deepcopy(gen)
    edge, notes = synth._edge(model, gen, 5, lo, hi)
    check(gen == frozen, "the edge profile changed the standard rows in place")
    keys = _col(edge, "Customer", "CustomerKey")
    fk = _col(edge, "Sales", "CustomerKey")
    check({8888000, 8888001, 8888002} <= {x for x in fk if x not in keys and x is not None}, f"orphans: {fk}")
    check(None in fk, "no blank foreign key")
    check(not set(keys[-2:]) & set(fk), "the last customer keys still have sales")
    check(len(set(keys)) == len(keys) and None not in keys, "one-side keys were touched")
    check(keys == _col(frozen, "Customer", "CustomerKey"), "a one-side key column was touched")
    names = _col(edge, "Customer", "Name")
    check(names[1] == names[0] and names[2] is None, f"duplicate and blank label: {names[:3]}")
    check(_col(edge, "Customer", "Segment") == _col(frozen, "Customer", "Segment")
          and _col(edge, "Customer", "SortOrder") == _col(frozen, "Customer", "SortOrder"), "a sort-by column was touched")
    amount = _col(edge, "Sales", "Amount")
    check(amount[0] == 0.0 and amount[1] < 0 and amount[2] is None, f"amount edge values: {amount[:3]}")
    region = _col(edge, "Sales", "Region")
    check(region[0] is None and region[1] == "", f"blank and empty text: {region[:2]}")
    dates = _col(edge, "Sales", "DateKey")
    dnote = next((n for n in notes.get("Sales", []) if n.startswith("DateKey:")), "")
    gap = dnote.rsplit("no rows in ", 1)[-1] if "no rows in " in dnote else None
    check(dates[0] is None and lo.isoformat() in dates and hi.isoformat() in dates, f"boundary dates: {dates[:8]}")
    check(gap and not any(isinstance(d, str) and d[:7] == gap for d in dates), f"the sparse month {gap} still has rows: {dnote}")
    check(any("orphan" in n for n in notes.get("Sales", [])) and notes.get("Customer"), f"notes: {notes}")
    check(synth._fmt(None, "double") == "BLANK()" and synth._fmt(None, "string") == "BLANK()", "BLANK() literal")

    # ---------------------------------------------------------------- builds record the profile
    b = synth.build(ws, project, rows=80, seed=5)
    info = synth.build_info(ws, project)
    check(b["profile"] == "standard" and info.get("profile") == "standard" and "edge_cases" not in b, f"standard build: {b}")
    b = synth.build(ws, project, rows=80, seed=5, edge=True)
    check(b["profile"] == "edge" and b.get("edge_cases", {}).get("Sales") and b["valid"], f"edge build: {b}")
    check(synth.build_info(ws, project).get("profile") == "edge", "edge profile not recorded")
    sp = synth.synth_project(ws, project)
    sales = open(os.path.join(sp.model_dir, "definition", "tables", "Sales.tmdl"), encoding="utf-8").read()
    check("BLANK()" in sales and "8888000" in sales, "the edge rows did not reach the synthetic TMDL")

    # ---------------------------------------------------------------- profile drift in synth tests
    stub = Stub([("SUMMARIZECOLUMNS", [["Retail", 1.0]])])
    stack.enter_context(patch.object(synthtest, "QUERY", stub))
    sroot = sp.ws.root
    with open(os.path.join(sroot, ".pbz", "synth.json"), encoding="utf-8") as f:
        sj = json.load(f)
    sj["profile"] = "standard"
    with open(os.path.join(sroot, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
        json.dump(sj, f)
    synthtest.save(ws, project, "p", measures=["[Total Sales]"], by=["'Customer'[Segment]"])
    sj["profile"] = "edge"
    with open(os.path.join(sroot, ".pbz", "synth.json"), "w", encoding="utf-8") as f:
        json.dump(sj, f)
    r = synthtest.run(ws, project, "p")
    check(r["result"] == "NOT_COMPARABLE" and "profile" in r.get("drift", {}), f"profile drift: {r}")
    check(stub.bound_to(ws, project, synthtest.MAX_ROWS), f"profile drift stub arguments: {stub.bound}")

    # ---------------------------------------------------------------- synth check
    tok = "«Sales[Amount]#7»"
    stub = Stub([
        ("SUMMARIZECOLUMNS('Customer'[Segment], 'Date'[Year], \"__pbz_l\"", [["Retail", 2024, 10.0, 10.0], ["Corporate", 2024, 5.0, 6.0]]),
        ("SUMMARIZECOLUMNS('Customer'[Segment], \"__pbz_l\"", [["Retail", 10.0, 10.0], ["Corporate", 5.0, 6.0]]),
        ("SUMMARIZECOLUMNS('Date'[Year], \"__pbz_l\"", [[2024, 15.0, 15.0]]),
        ("ROW(\"v\", [Base Unused])", [[None]]),
        ("ROW(\"v\", NOT", "SYNTAX"),
        ("\"o\", COUNTROWS(FILTER(ADDCOLUMNS(DISTINCT('Customer'[Name])", [[50, 1]]),
        ("TOPN(10, FILTER(ADDCOLUMNS(DISTINCT('Customer'[Name])", [["Name 1", 2]]),
        ("COUNTROWS(EXCEPT(FILTER(DISTINCT('Sales'[CustomerKey])", [[30, 3]]),
        ("TOPN(10, EXCEPT(FILTER(DISTINCT('Sales'[CustomerKey])", [[8888000], [8888001], [8888002]]),
        ("ROW(\"v\", CALCULATE([Total Sales], 'Customer'[Segment] = \"Retail\"))", [[-4.5]]),
        ("DEFINE MEASURE", "UNKNOWN_OBJECT"),
        ("ROW(\"l\", [Total Sales], \"r\", [Total Sales] * 2)", [[10.0, 20.0]]),
        ("ROW(\"t\", [Total Sales])", [[100.0]]),
        ("SUMMARIZECOLUMNS('Customer'[Segment], \"__pbz_v\"", [["Retail", 60.0], ["Corporate", 30.0]]),
        ("CALCULATE(COUNTROWS('Sales'), KEEPFILTERS('Sales'[Region] = \"\"))", [[200, 2]]),
        ("TOPN(5, CALCULATETABLE('Sales', KEEPFILTERS('Sales'[Region] = \"\")))", [[1, "", 3.0]]),
        ("\"__pbz_r\", CALCULATE([Total Sales], REMOVEFILTERS('Customer'[Segment])))", [["Retail", 10.0, 30.0]]),
        ("ROW(\"n\", COUNTROWS('Orphan'))", [[0]]),
        ("ROW(\"v\", [Ship Sales])", [[12.5]]),
        ("'Sales'[Amount] > ", [[7.0]]),
    ])
    synthtest.QUERY = stub
    spec = {"checks": [
        {"id": "eq", "kind": "equal", "left": "[Total Sales]", "right": "SUM('Sales'[Amount])",
         "by": ["'Customer'[Segment]", "'Date'[Year]"]},
        {"id": "nb", "kind": "nonblank", "expr": "[Base Unused]"},
        {"id": "uq", "kind": "unique", "column": "'Customer'[Name]"},
        {"id": "fk", "kind": "no_orphans", "from": "'Sales'[CustomerKey]", "to": "'Customer'[CustomerKey]"},
        {"id": "sg", "kind": "sign", "expr": "[Total Sales]", "where": ["'Customer'[Segment] = \"Retail\""], "expect": ["POS"]},
        {"id": "cp", "kind": "compiles", "expr": "[Nope] + 1", "table": "Sales"},
        {"id": "df", "kind": "differs", "left": "[Total Sales]", "right": "[Total Sales] * 2"},
        {"id": "ad", "kind": "additive", "expr": "[Total Sales]", "by": ["'Customer'[Segment]"]},
        {"id": "bk", "kind": "no_blank_keys", "column": "'Sales'[Region]"},
        {"id": "fi", "kind": "filter_independent", "expr": "[Total Sales]", "column": "'Customer'[Segment]",
         "by": ["'Customer'[Segment]"]},
        {"id": "ne", "kind": "nonempty", "expr": "'Orphan'"},
        {"id": "ex", "kind": "executes", "expr": "[Ship Sales]"},
        {"id": "tk", "kind": "executes", "expr": "[Total Sales]", "where": [f"'Sales'[Amount] > {tok}"]},
        {"id": "bt", "kind": "between", "expr": "[Total Sales]"},
        {"id": "xx", "kind": "bogus"},
        {"id": "nc", "kind": "unique"}]}
    refused_root = sp.ws.root + "-gone"
    os.rename(sp.ws.root, refused_root)
    try:
        refused(synthtest.check, ws, project, spec, code="UNSAFE")
        check(not stub.calls, "a query ran before the synthetic folder was verified")
    finally:
        os.rename(refused_root, sp.ws.root)
    res = synthtest.check(ws, project, json.dumps(spec))
    # T29-4: complete accounting. Expected counts derived from the spec and
    # the per-id statuses pinned below: FAIL eq/nb/uq/fk/sg/ad/bk/fi/ne (9),
    # PASS df/ex/tk (3), ERROR cp/xx/nc (3), UNSUPPORTED bt (1); 16 total.
    check(Counter(r["id"] for r in res["results"]) == Counter(c["id"] for c in spec["checks"]),
          f"result ids not exactly the requested ids once each: {[r['id'] for r in res['results']]}")
    check(Counter(r["status"] for r in res["results"])
          == Counter({"FAIL": 9, "PASS": 3, "ERROR": 3, "UNSUPPORTED": 1}),
          f"status counts: {Counter(r['status'] for r in res['results'])}")
    check(res["summary"] == {"FAIL": 9, "PASS": 3, "ERROR": 3, "UNSUPPORTED": 1},
          f"summary not exact: {res['summary']}")
    check(res["summary"] == dict(Counter(r["status"] for r in res["results"])),
          f"summary disagrees with result statuses: {res['summary']}")
    by_id = {r["id"]: r for r in res["results"]}
    eq = by_id["eq"]
    check(eq["status"] == "FAIL" and eq["mismatch"] == "ONE" and eq["counterexample"] == [
        {"group": {"'Customer'[Segment]": "Corporate", "'Date'[Year]": 2024}, "left": 5.0, "right": 6.0}]
          and eq.get("fails_at_single_column") == ["'Customer'[Segment]"], f"equal: {eq}")
    check(by_id["nb"]["status"] == "FAIL" and by_id["nb"]["value"] is None, f"nonblank: {by_id['nb']}")
    check(by_id["uq"]["status"] == "FAIL" and by_id["uq"]["counterexample"] == [["Name 1", 2]], f"unique: {by_id['uq']}")
    check(by_id["fk"]["status"] == "FAIL" and by_id["fk"]["counterexample"] == [8888000, 8888001, 8888002], f"orphans: {by_id['fk']}")
    check(by_id["sg"]["status"] == "FAIL" and by_id["sg"]["sign"] == "NEG", f"sign: {by_id['sg']}")
    check(by_id["cp"]["status"] == "ERROR" and by_id["cp"]["class"] == "UNKNOWN_OBJECT", f"compiles: {by_id['cp']}")
    check(by_id["df"]["status"] == "PASS" and by_id["df"]["differences"] == {"left": 10.0, "right": 20.0}, f"differs: {by_id['df']}")
    check(by_id["ad"]["status"] == "FAIL" and by_id["ad"]["total"] == 100.0 and by_id["ad"]["sum_of_groups"] == 90.0, f"additive: {by_id['ad']}")
    check(by_id["bk"]["status"] == "FAIL" and by_id["bk"]["counterexample"]["blank_rows"] == 2, f"blank keys: {by_id['bk']}")
    check(by_id["fi"]["status"] == "FAIL" and by_id["fi"]["counterexample"][0]["right"] == 30.0, f"filter independent: {by_id['fi']}")
    check(by_id["ne"]["status"] == "FAIL" and by_id["ne"]["rows"] == 0, f"nonempty: {by_id['ne']}")
    check(by_id["ex"]["status"] == "PASS" and by_id["ex"]["value"] == 12.5, f"executes: {by_id['ex']}")
    check(by_id["tk"]["status"] == "PASS" and not any(tok in d for d in stub.calls)
          and any(str(synth.fake_int(tok)) in d for d in stub.calls), "a bare mirror token reached the query")
    check(by_id["bt"]["status"] == "UNSUPPORTED" and by_id["xx"]["status"] == "ERROR"
          and by_id["nc"]["status"] == "ERROR" and by_id["nc"]["class"] == "BAD_REQUEST", "refusals inside a spec")
    check(res["data"] == "synthetic" and res["profile"] == "edge", f"summary: {res['summary']}")
    check(stub.bound_to(ws, project, synthtest.MAX_ROWS), "a check query got another workspace, project or row cap")
    refused(synthtest.check, ws, project, '{"checks": []}', code="BAD_REQUEST")
    stub = Stub([("ROW(\"v\", [Ship Sales])", "ENGINE_UNAVAILABLE")])
    synthtest.QUERY = stub
    refused(synthtest.check, ws, project, {"checks": [{"id": "e", "kind": "executes", "expr": "[Ship Sales]"}]},
            code="ENGINE_UNAVAILABLE")
    check(stub.bound_to(ws, project, synthtest.MAX_ROWS), "the aborting query got another workspace, project or row cap")


def check_spec_shapes(fails: list) -> None:
    with tempfile.TemporaryDirectory(prefix="pbzsynthedge-shapes-") as root:
        ws = common.Workspace(root)
        project = common.Project(ws, "Shapes")
        os.makedirs(os.path.join(project.mirror_model, "definition"))
        info = {"profile": "edge", "built": dt.datetime.now().isoformat()}
        control = {"id": "valid-tol", "kind": "executes", "expr": "1", "tol": 0.1}
        control_result = {"id": "valid-tol", "kind": "executes", "status": "PASS", "value": 1}
        stub = Stub([('ROW("v", 1)', [[1]]), ('ROW("v", 2)', [[2]])])
        with patch.object(synthtest, "QUERY", stub), patch.object(synth, "build_info", return_value=info):
            try:
                result = synthtest.check(ws, project, {"checks": ["x"]})
            except PbzError as err:
                if err.code != "BAD_REQUEST":
                    fails.append(f"dropped-check: expected BAD_REQUEST, got {err.code}")
            else:
                fails.append(f"dropped-check: expected BAD_REQUEST, got {result}")
            if stub.calls:
                fails.append(f"dropped-check: unexpected queries {stub.calls}")

            out = synthtest.check(ws, project, {"checks": [control]})
            if (out["results"] != [control_result] or out["summary"] != {"PASS": 1}
                    or stub.calls != ['EVALUATE ROW("v", 1)']):
                fails.append(f"valid-tol: expected one passing check and query, got {out}, queries {stub.calls}")

            for cid, tol in (("string-tol", "0.1"), ("bool-tol", True), ("negative-tol", -1),
                             ("nan-tol", float("nan")), ("text-tol", "abc")):
                stub.calls.clear()
                invalid = {"id": cid, "kind": "executes", "expr": "2", "tol": tol}
                try:
                    out = synthtest.check(ws, project, {"checks": [invalid, control]})
                except ValueError as err:
                    fails.append(f"{cid}: expected a BAD_REQUEST result, got {err!r}")
                    continue
                results = [{k: v for k, v in r.items() if k != "note"} for r in out["results"]]
                expected = [{"id": cid, "kind": "executes", "status": "ERROR", "class": "BAD_REQUEST"},
                            control_result]
                if (results != expected or out["summary"] != {"ERROR": 1, "PASS": 1}
                        or stub.calls != ['EVALUATE ROW("v", 1)']):
                    fails.append(f"{cid}: expected BAD_REQUEST and one passing control, "
                                 f"got {out['results']}, {out['summary']}, queries {stub.calls}")


def _desktop_running() -> bool:
    try:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq PBIDesktop.exe", "/NH"], capture_output=True, text=True,
                             timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return True
    return "PBIDesktop.exe" in out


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

    if _desktop_running():
        raise RuntimeError("live tests require an idle Desktop session; refusing to skip")
    sp = None
    stack = ExitStack()
    try:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(
            prefix="pbzsynthedgelive-", ignore_cleanup_errors=True))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        ws_dir = os.path.join(tmp, "ws")
        shutil.copytree(FIXTURE, ws_dir, ignore=shutil.ignore_patterns(".pbi", "pbz-workspace", ".pbz", "CANARIES.md"))
        ws = common.Workspace(ws_dir)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        sp = synth.synth_project(ws, project)
        mirror.pull(ws, project)
        b = synth.build(ws, project, rows=60, seed=3, edge=True)
        check(b["valid"] and b["profile"] == "edge" and b.get("edge_cases", {}).get("Hours"), f"edge build: {b}")
        op = synth.open_(ws, project, wait=480)
        check(op.get("open") and op.get("engine") == "READY", f"synth open: {op}")
        q = synth.query(ws, project, "EVALUATE ROW(\"blanks\", COUNTROWS(FILTER('Hours', ISBLANK('Hours'[Hours]))))")
        check(q["rows"] and (q["rows"][0][0] or 0) >= 1, f"BLANK() rows did not load: {q}")
        spec = {"checks": [
            {"id": "fk", "kind": "no_orphans", "from": "'Hours'[ProjectID]", "to": "'Project'[ProjectID]"},
            {"id": "bk", "kind": "no_blank_keys", "column": "'Hours'[ProjectID]"},
            {"id": "pk", "kind": "unique", "column": "'Project'[ProjectID]"},
            {"id": "title", "kind": "unique", "column": "'Project'[Title]"},
            {"id": "sum", "kind": "equal", "left": "SUM('Hours'[Hours])", "right": "SUMX('Hours', 'Hours'[Hours])",
             "by": ["'Project'[Status]"]},
            {"id": "neg", "kind": "sign", "expr": "MIN('Hours'[Hours])", "expect": ["POS", "ZERO"]}]}
        res = synthtest.check(ws, project, spec)
        r = {x["id"]: x for x in res["results"]}
        check(r["fk"]["status"] == "FAIL" and 8888000 in (r["fk"].get("counterexample") or []), f"live orphans: {r['fk']}")
        check(r["bk"]["status"] == "FAIL", f"live blank key: {r['bk']}")
        check(r["pk"]["status"] == "PASS", f"live primary key: {r['pk']}")
        check(r["title"]["status"] == "FAIL" and r["title"].get("counterexample"), f"live duplicate label: {r['title']}")
        check(r["sum"]["status"] == "PASS", f"live equal: {r['sum']}")
        check(r["neg"]["status"] == "FAIL" and r["neg"]["sign"] == "NEG", f"live negative amount: {r['neg']}")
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
    check_spec_shapes(fails)
    offline(fails)
    if "--live" in sys.argv:
        live(fails)
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
