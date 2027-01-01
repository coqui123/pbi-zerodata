"""`pbz synth`: synthetic copy of the model with fake data, the marker that unlocks `synth-query`, and the
push-time refusal of that marker in real models.

Run: python tests/test_synth.py           (offline: build, TOM validation, keys, marker, refusals)
     python tests/test_synth.py --live    (also opens the synthetic model in Desktop and queries it)
     python tests/test_synth.py --provenance (Windows C# manifest and query-buffer acceptance fixtures)
"""
from __future__ import annotations

import inspect
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, desktop, dpapi, mirror, synth, tmdl, tokens, validate  # noqa: E402
from pbz.common import PbzError, engine_call  # noqa: E402

FIXTURE = os.path.join(SKILL, "tests", "fixture")


def _rows(text: str, table_col_names: list[str]) -> list[list[str]]:
    """Rows of the DATATABLE in a synthetic table file, as raw cell texts."""
    body = text[text.index("DATATABLE("):]
    rows = re.findall(r"^\t+ +\{(.*)\},?$", body, re.M)
    out = []
    for r in rows:
        cells = re.findall(r'"(?:[^"]|"")*"|[^,\s][^,]*', r)
        out.append([c.strip() for c in cells])
    return out


def _offline_query_refusal(ws, project, check) -> None:
    with (
        patch.object(synth.desktop, "find_instance", return_value=None) as discovery,
        patch.object(synth, "engine_call", return_value=None) as engine,
    ):
        try:
            synth.query(ws, project, "EVALUATE ROW(\"x\", 1)")
            check(False, "query without the synthetic model open must fail")
        except PbzError as e:
            check(e.code == "ENGINE_UNAVAILABLE", f"query refusal: {e.code}")
        check(discovery.called, "offline query refusal skipped Desktop discovery")
        check(engine.call_count == 0,
              f"offline query refusal reached the engine ({engine.call_count} call(s))")


T11_3_FAULTS = {
    "invalid-build": (60, r"TOM.valid|invalid build"),
    "missing-artifact": (60, r"model\.tmdl|generated artifact"),
    "missing-marker": (60, r"marker"),
    "missing-table-column": (60, r"CustomerKey|missing (?:table|column)"),
    "missing-response-field": (60, r"tables_faked|response field"),
}


def _check_t11_3_witnesses(check) -> None:
    for fault, (timeout, diagnostic) in T11_3_FAULTS.items():
        label = f"T11-3 {fault}"
        with tempfile.TemporaryDirectory(prefix="pbz-witness-") as sandbox:
            env = dict(os.environ, PBZ_T11_3_WITNESS="1", TMPDIR=sandbox, TEMP=sandbox, TMP=sandbox)
            try:
                child = subprocess.run(
                    [sys.executable, __file__, f"--t11-3-fault={fault}"],
                    env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                check(False, f"{label}: subprocess failed: {exc}")
                continue
            output = child.stdout + child.stderr
            check(child.returncode == 0 and "Traceback (most recent call last)" not in output,
                  f"{label}: offline raised or child failed (exit {child.returncode}): {output.strip()}")
            try:
                receipt = json.loads(child.stdout.splitlines()[-1])
            except (IndexError, ValueError):
                check(False, f"{label}: missing witness receipt: {output.strip()}")
                continue
            check(receipt["injected"], f"{label}: fault injection was not reached")
            check(any(re.search(diagnostic, msg, re.I) for msg in receipt["diagnostics"]),
                  f"{label}: expected prerequisite diagnostic, got {receipt['diagnostics']}")
            check(not receipt["dependents"], f"{label}: dependent checks ran: {receipt['dependents']}")
            check(receipt["independent_ran"], f"{label}: independent unmarked-folder refusal check did not run after injection")
            check(receipt["env_restored"], f"{label}: PBZ_SYNTH_ROOT was not restored")
            check(receipt["tmp_removed"], f"{label}: offline temporary directory was not removed")


def _run_t11_3_fault(fault: str) -> int:
    if fault not in T11_3_FAULTS:
        raise ValueError(f"unknown T11-3 fault: {fault}")
    fails: list[str] = []
    tmp_dirs: list[str] = []
    dependents: list[str] = []
    injected = False
    independent_ran = False
    build = synth.build
    load_model = tmdl.load_model
    mkdtemp = tempfile.mkdtemp
    original_root = os.path.join(tempfile.gettempdir(), "prior-synth-root")

    def track_tmp(*args, **kwargs):
        path = mkdtemp(*args, **kwargs)
        prefix = kwargs.get("prefix", args[1] if len(args) > 1 else None)
        if prefix == "pbzsynth-":
            tmp_dirs.append(path)
        return path

    def fault_build(ws, project, *args, **kwargs):
        nonlocal injected
        response = build(ws, project, *args, **kwargs)
        if fault == "invalid-build":
            response["valid"] = False
        elif fault == "missing-response-field":
            del response["tables_faked"]
        elif fault in {"missing-artifact", "missing-marker"}:
            model_file = Path(synth.synth_project(ws, project).model_dir) / "definition" / "model.tmdl"
            if fault == "missing-artifact":
                model_file.unlink()
            else:
                source = model_file.read_text(encoding="utf-8")
                source, removed = re.subn(r"(?m)^annotation PBZ_SYNTHETIC = \w+\n", "", source)
                if removed != 1:
                    raise RuntimeError("expected one synthetic annotation to remove")
                model_file.write_text(source, encoding="utf-8")
        if fault != "missing-table-column":
            injected = True
        return response

    def fault_load(definition_dir, *args, **kwargs):
        nonlocal injected
        synth_root = os.environ.get("PBZ_SYNTH_ROOT")
        synthetic = synth_root and definition_dir and Path(synth_root) in Path(definition_dir).parents
        if synthetic and fault in {"invalid-build", "missing-artifact"}:
            dependents.append("tmdl.load_model(synthetic definition)")
        model = load_model(definition_dir, *args, **kwargs)
        if synthetic and fault == "missing-table-column":
            del model.tables["Customer"].columns["CustomerKey"]
            injected = True
        return model

    independent_check = _check_unmarked_remove

    def track_independent(*args, **kwargs):
        nonlocal independent_ran
        after_injection = injected
        independent_check(*args, **kwargs)
        independent_ran = after_injection

    # Keep the actual fixture and build path. Replace only the external TOM boundary.
    with (
        patch.dict(os.environ, PBZ_T11_3_WITNESS="1", PBZ_SYNTH_ROOT=original_root),
        patch.object(tempfile, "mkdtemp", side_effect=track_tmp),
        patch.object(synth, "engine_call", return_value={"ok": True}),
        patch.object(validate, "engine_call", return_value={"ok": True}),
        patch.object(synth.desktop, "status", return_value={}),
        patch.object(synth.desktop, "find_instance", return_value=None),
        patch.object(synth, "build", side_effect=fault_build),
        patch.object(tmdl, "load_model", side_effect=fault_load),
        patch.object(validate, "run_mirror", wraps=validate.run_mirror) as mirror_check,
        patch.object(synth, "status", wraps=synth.status) as status_check,
        patch.object(sys.modules[__name__], "_rows", wraps=_rows) as rows_check,
        patch.object(sys.modules[__name__], "_offline_query_refusal", wraps=_offline_query_refusal) as query_check,
        patch.object(sys.modules[__name__], "_check_unmarked_remove", side_effect=track_independent),
    ):
        exit_code = 0
        try:
            offline(fails)
        except Exception:
            traceback.print_exc()
            exit_code = 1
        for selected_fault, spy, name in (
            ("missing-marker", mirror_check, "validate.run_mirror marker scenario"),
            ("missing-table-column", rows_check, "_rows key checks"),
            ("missing-response-field", status_check, "status checks"),
            ("missing-response-field", query_check, "query checks"),
        ):
            if fault == selected_fault and spy.called:
                dependents.append(name)
        print(json.dumps({
            "injected": injected,
            "diagnostics": fails,
            "dependents": dependents,
            "independent_ran": independent_ran,
            "env_restored": os.environ.get("PBZ_SYNTH_ROOT") == original_root,
            "tmp_removed": bool(tmp_dirs) and all(not os.path.exists(path) for path in tmp_dirs),
        }))
    return exit_code


def _check_unmarked_remove(ws, project, tmp, check):
    with patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "unmarked")):
        os.makedirs(os.path.join(synth.synth_project(ws, project).ws.root, "something"))
        try:
            synth.remove(ws, project)
            check(False, "remove must refuse an unmarked folder")
        except PbzError as exc:
            check(exc.code == "UNSAFE", f"remove refusal: {exc.code}")


_T11_2_WITNESS_ACTIVE = False


def _check_t11_2_cleanup(check) -> None:
    global _T11_2_WITNESS_ACTIVE
    if _T11_2_WITNESS_ACTIVE:
        return
    sentinel = "T11-2 synth root sentinel"
    original_author = validate.report_author
    real_mkdtemp = tempfile.mkdtemp
    original_remove_check = _check_unmarked_remove

    @contextmanager
    def probe(prefix, **env):
        allocated = []

        def track_tmp(*args, **kwargs):
            tmp = real_mkdtemp(*args, **kwargs)
            if kwargs.get("prefix", args[1] if len(args) > 1 else None) == prefix:
                allocated.append(tmp)
            return tmp

        try:
            with patch.dict(os.environ, PBZ_SYNTH_ROOT=sentinel, **env), \
                    patch.object(tempfile, "mkdtemp", track_tmp):
                yield allocated
        finally:
            validate.report_author = original_author
            for tmp in allocated:
                if os.path.exists(tmp):
                    shutil.rmtree(tmp)

    def saw_fault(run, inner_fails, *messages):
        try:
            run(inner_fails)
        except RuntimeError as exc:
            if str(exc) not in messages:
                raise
            return True
        return False

    def tmp_removed(allocated):
        return bool(allocated) and all(not os.path.exists(tmp) for tmp in allocated)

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

    mirror_marked = []

    def observe_remove_check(ws, project, tmp, inner_check):
        model = Path(project.mirror_model) / "definition" / "model.tmdl"
        mirror_marked.append("annotation PBZ_SYNTHETIC" in model.read_text(encoding="utf-8"))
        original_remove_check(ws, project, tmp, inner_check)

    stage_fault = "T11-2 injected offline stage failure"
    build_fault = "T11-2 injected live build failure"
    open_fault = "T11-2 injected live open failure"
    close_fault = "T11-2 injected Desktop close failure"
    _T11_2_WITNESS_ACTIVE = True
    try:
        inner_fails = []
        with probe("pbzsynth-", PBZ_T11_3_WITNESS="1") as allocated, \
                patch.object(mirror, "pull", side_effect=pull_fixture), \
                patch.object(synth, "engine_call", return_value={"ok": True}), \
                patch.object(validate, "engine_call", return_value={"ok": True}), \
                patch.object(synth.desktop, "status", return_value={}), \
                patch.object(synth.desktop, "find_instance", return_value=None), \
                patch.object(dpapi, "load_key", return_value=b"k" * 32), \
                patch.object(validate, "run_stage", side_effect=RuntimeError(stage_fault)) as stage, \
                patch.object(sys.modules[__name__], "_check_unmarked_remove", observe_remove_check):
            propagated = saw_fault(offline, inner_fails, stage_fault)
            # Green guards on base.
            check(stage.called, "T11-2 offline: stage fault was not reached")
            check(propagated, "T11-2 offline: stage fault did not propagate")
            check(not inner_fails, f"T11-2 offline: inner checks failed: {inner_fails}")
            check(os.environ.get("PBZ_SYNTH_ROOT") == sentinel, "T11-2 offline: PBZ_SYNTH_ROOT was not restored")
            check(validate.report_author is original_author, "T11-2 offline: report_author was not restored")
            check(tmp_removed(allocated), "T11-2 offline: temporary workspace was not removed")
            # Red on base: the mirror still carries the injected marker during cleanup.
            check(mirror_marked == [False], "T11-2 offline: mirror was not observed unmarked during cleanup")

        inner_fails = []
        shutdown_checks = []
        with probe("pbzsynthlive-") as allocated, \
                patch.object(mirror, "pull", return_value=None), \
                patch.object(synth, "build", side_effect=RuntimeError(build_fault)) as build, \
                patch.object(desktop, "close", return_value=None) as close:
            def find_during_build_cleanup(project):
                shutdown_checks.append((project.name, any(os.path.exists(tmp) for tmp in allocated)))
                return None

            with patch.object(desktop, "find_instance", side_effect=find_during_build_cleanup):
                propagated = saw_fault(live, inner_fails, build_fault)
            # Green guards on base.
            check(build.called, "T11-2 live build: build fault was not reached")
            check(propagated, "T11-2 live build: build fault did not propagate")
            check(not inner_fails, f"T11-2 live build: inner checks failed: {inner_fails}")
            check(not close.called, "T11-2 live build: Desktop close was called without an instance")
            check(validate.report_author is original_author, "T11-2 live build: report_author changed")
            # Red on base: build fails before the Desktop and workspace cleanup.
            check(os.environ.get("PBZ_SYNTH_ROOT") == sentinel, "T11-2 live build: PBZ_SYNTH_ROOT was not restored")
            check(tmp_removed(allocated), "T11-2 live build: temporary workspace was not removed")
            check(any(exists for _, exists in shutdown_checks),
                  "T11-2 live build: Desktop shutdown was not checked before temporary workspace removal")

        inner_fails = []
        with probe("pbzsynthlive-") as allocated, \
                patch.object(mirror, "pull", return_value=None), \
                patch.object(synth, "build", return_value={"valid": True}) as build, \
                patch.object(synth, "open_", side_effect=RuntimeError(open_fault)) as open_project, \
                patch.object(desktop, "find_instance", return_value={"pid": 1}), \
                patch.object(desktop, "close", side_effect=RuntimeError(close_fault)) as close, \
                patch.object(sys.modules[__name__], "_kill", return_value=None) as kill:
            propagated = saw_fault(live, inner_fails, open_fault, close_fault)
            # Green guards on base.
            check(open_project.called, "T11-2 live open: open fault was not reached")
            check(propagated, "T11-2 live open: neither open nor close fault propagated")
            check(not inner_fails, f"T11-2 live open: inner checks failed: {inner_fails}")
            # Red on base: the first Desktop close failure interrupts cleanup.
            close_names = {call.args[0].name for call in close.call_args_list}
            real_project = build.call_args.args[1]
            check({real_project.name, real_project.name + "Synth"} <= close_names,
                  "T11-2 live open: Desktop close was not attempted for both projects")
            check(kill.called, "T11-2 live open: kill escalation was not attempted after close fault")
            check(os.environ.get("PBZ_SYNTH_ROOT") == sentinel, "T11-2 live open: PBZ_SYNTH_ROOT was not restored")
            check(tmp_removed(allocated), "T11-2 live open: temporary workspace was not removed")
    finally:
        _T11_2_WITNESS_ACTIVE = False


def offline(fails: list) -> None:
    def check(cond, msg):
        if not cond:
            fails.append(msg)

    if not _T11_2_WITNESS_ACTIVE and "PBZ_T11_3_WITNESS" not in os.environ:
        _check_t11_2_cleanup(check)
    if not os.environ.get("PBZ_T11_3_WITNESS"):
        _check_t11_3_witnesses(check)
    _check_provenance_deadline(check)

    # PKG-T2-03 (E10-1) source pin: Provenance.Run must account explicitly
    # for zero-partition tables and delegate the verdict to the
    # ProvenanceVerdict seam. Scoped to the Provenance class: the
    # SyntheticProvenance class later in the same file already contains an
    # unrelated Partitions.Count == 0 check, which must not satisfy this pin.
    # The behavioral witness is the baseline extraction harness receipt plus
    # the hosted boundary cases.
    prov_src = open(os.path.join(SKILL, "engine", "Provenance.cs"), encoding="utf-8").read()
    prov_run = prov_src.split("public static class SyntheticProvenance", 1)[0]
    check("Partitions.Count == 0" in prov_run,
          "engine (E10-1): Provenance.Run does not account for zero-partition tables "
          "(no Partitions.Count == 0 in the Provenance class)")
    check("ProvenanceVerdict.Verdict" in prov_run,
          "engine (E10-1): Provenance.Run does not delegate to ProvenanceVerdict.Verdict")

    def read_artifact(path):
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            check(False, f"cannot read generated artifact {path}: {exc}")
            return None

    def parse_artifact_json(source, name):
        if source is not None:
            try:
                data = json.loads(source)
            except ValueError:
                data = None
            if isinstance(data, dict):
                return data
            check(False, f"invalid generated artifact: {name}")
        return None

    stack = ExitStack()
    fixture_ready = False
    try:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="pbzsynth-"))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        real_texts = "\n".join(open(os.path.join(cur, f), encoding="utf-8", errors="replace").read()
                               for base in (project.model_dir, project.report_dir)
                               for cur, _d, fs in os.walk(base) for f in fs)
        check(any(s in real_texts for s in test_parity.SECRETS), "sanity: secrets exist in the real files")

        fixture_ready = True
        try:
            res = synth.build(ws, project, rows=40, seed=3)
        except PbzError as exc:
            check(False, f"invalid build: {exc.code}: {exc}")
            return
        if not isinstance(res, dict) or "valid" not in res:
            check(False, "build response field missing: valid")
            return
        check(res["valid"] is True, f"synthetic TMDL is not TOM-valid: {res}")
        if res["valid"] is not True:
            return
        tables_faked = res.get("tables_faked")
        if not isinstance(tables_faked, dict):
            check(False, "build response field missing or invalid: tables_faked")
        else:
            check(set(tables_faked) == {"Sales", "Customer", "Orphan"}, f"faked tables: {tables_faked}")

        sp = synth.synth_project(ws, project)
        sdef = Path(sp.model_dir) / "definition"
        mt = read_artifact(sdef / "model.tmdl")
        if mt is None:
            return
        sales = read_artifact(sdef / "tables" / "Sales.tmdl")
        cust = read_artifact(sdef / "tables" / "Customer.tmdl")
        policy_text = read_artifact(Path(sp.ws.root) / ".pbz" / "policy.json")
        info_text = read_artifact(Path(sp.ws.root) / ".pbz" / "synth.json")
        try:
            smodel = tmdl.load_model(str(sdef))
        except (OSError, UnicodeError) as exc:
            check(False, f"cannot load generated artifacts: {exc}")
            return
        kinds = {t.name: sorted({k for _n, k, _e in t.partitions}) for t in smodel.tables.values()}
        check(all(set(k) <= {"calculated", "calculationgroup"} for k in kinds.values()), f"non-calculated partition: {kinds}")
        for table_name in ("Sales", "Customer", "Orphan"):
            if table_name not in smodel.tables:
                check(False, f"missing table: {table_name}")
        sales_table = smodel.tables.get("Sales")
        if sales_table is not None:
            for c in sales_table.columns.values():
                if not c.calculated:
                    check(c.source_column == f"[{c.name}]", f"sourceColumn not rewritten: Sales[{c.name}] {c.source_column}")
        mtags = {n.props.get("lineageTag", "").strip() for d in tmdl.load_model(os.path.join(project.mirror_model, "definition")).docs.values()
                 for n in d.nodes if n.props.get("lineageTag")}
        stags = {n.props.get("lineageTag", "").strip() for d in smodel.docs.values() for n in d.nodes if n.props.get("lineageTag")}
        check(stags and not (stags & mtags), "lineage tags were not regenerated")
        marker_match = re.search(r"(?m)^annotation PBZ_SYNTHETIC = (\w+)", mt)
        marker_ok = False
        if marker_match is None:
            check(False, "generated model.tmdl is missing the synthetic marker")
        else:
            tagged_tables = [t for t in smodel.tables.values() if not t.private and t.node is not None]
            tags = [t.node.props.get("lineageTag", "").strip() for t in tagged_tables]
            marker_ok = all(tags) and marker_match.group(1) == synth.marker_value(dpapi.load_key(ws.private), tags)
            check(marker_ok, "marker HMAC does not match")

        check(not (sdef / "expressions.tmdl").exists(), "shared M expressions kept")
        policy = parse_artifact_json(policy_text, "policy.json")
        info = parse_artifact_json(info_text, "synth.json")
        policy_ok = policy is not None and policy.get("synthetic") is True
        if policy is not None:
            check(policy_ok, "synthetic policy missing")

        # Keys depend on both generated tables and their non-calculated CustomerKey columns.
        key_columns = {}
        for table_name in ("Sales", "Customer"):
            table = smodel.tables.get(table_name)
            if table is not None:
                cols = [c.name for c in table.columns.values() if not c.calculated]
                if "CustomerKey" in cols:
                    key_columns[table_name] = cols
                else:
                    check(False, f"missing column: {table_name}[CustomerKey]")
        if len(key_columns) == 2 and sales is not None and cust is not None:
            if "DATATABLE(" not in sales or "DATATABLE(" not in cust:
                check(False, "generated table is missing DATATABLE rows")
            else:
                sales_cols = key_columns["Sales"]
                cust_cols = key_columns["Customer"]
                sales_rows = _rows(sales, sales_cols)
                cust_rows = _rows(cust, cust_cols)
                if any(len(row) != len(sales_cols) for row in sales_rows) or any(
                        len(row) != len(cust_cols) for row in cust_rows):
                    check(False, "generated DATATABLE row does not match its columns")
                else:
                    pk = {r[cust_cols.index("CustomerKey")] for r in cust_rows}
                    fk = [r[sales_cols.index("CustomerKey")] for r in sales_rows]
                    check(len(fk) == 40 and sum(v in pk for v in fk) == 38 and len(pk) == len(cust_rows),
                          f"key integrity: {sum(v in pk for v in fk)}/{len(fk)} match, {len(pk)} keys")
        if cust is not None:
            # Literals and tokens the DAX compares a column with appear in its fake values.
            mirror_sales = Path(project.mirror_model) / "definition" / "tables" / "Sales.tmdl"
            tok = re.search(r'Customer\[Name\] = "(«[^»]+»)"', mirror_sales.read_text(encoding="utf-8"))
            check(tok and tok.group(1) in cust, "the token a measure filters on is missing from the fake data")
        # nothing from the real files: their secrets never reach the synthetic copy
        blob = "\n".join(open(os.path.join(cur, f), encoding="utf-8", errors="replace").read()
                         for cur, _d, fs in os.walk(sp.ws.root) for f in fs)
        check(not any(s in blob for s in test_parity.SECRETS), "a real secret reached the synthetic copy")
        if isinstance(tables_faked, dict) and policy_ok and info is not None:
            status = synth.status(ws, project)
            if not isinstance(status, dict) or "built" not in status:
                check(False, "status response field missing: built")
            else:
                check(status["built"] is True, "status")
                if status["built"] is True:
                    _offline_query_refusal(ws, project, check)

        if marker_match is not None:
            # the marker can never be pushed into a real model
            mp = os.path.join(project.mirror_model, "definition", "model.tmdl")
            mtext = open(mp, encoding="utf-8", newline="").read()
            try:
                open(mp, "w", encoding="utf-8", newline="").write(mtext.replace("ref table Sales", f"annotation PBZ_SYNTHETIC = {marker_match.group(1)}\n\nref table Sales", 1))
                check(any(f.get("code") == "SYNTHETIC_MARKER_IN_REAL_MODEL" for f in validate.run_mirror(ws, project)), "validate misses the marker")
                stage = os.path.join(tmp, "stage")
                shutil.copytree(project.model_dir, os.path.join(stage, os.path.basename(project.model_dir)))
                smp = os.path.join(stage, os.path.basename(project.model_dir), "definition", "model.tmdl")
                staged_text = open(smp, encoding="utf-8").read()
                marker = f"\nannotation PBZ_SYNTHETIC = {marker_match.group(1)}\n"
                open(smp, "w", encoding="utf-8", newline="").write(staged_text + marker)
                check(open(smp, encoding="utf-8").read() == staged_text + marker, "staged model text changed during marker injection")
                with patch.object(validate, "report_author", return_value=[]):
                    found = validate.run_stage(ws, project, stage, tokens.TokenMap(ws.private))
                check(any(f.get("code") == "SYNTHETIC_MARKER_IN_REAL_MODEL" and f.get("severity") == "error" for f in found), "push stage misses the marker")
            finally:
                open(mp, "w", encoding="utf-8", newline="").write(mtext)

        if marker_ok and policy_ok and info is not None:
            removed = synth.remove(ws, project)
            if not isinstance(removed, dict) or "result" not in removed:
                check(False, "remove response field missing: result")
            else:
                check(removed["result"] == "REMOVED" and not os.path.exists(sp.ws.root), "remove")
    finally:
        try:
            if fixture_ready:
                _check_unmarked_remove(ws, project, tmp, check)
        finally:
            stack.close()


def _kill(path_fragment: str) -> None:
    """Test harness only: end Desktop instances whose command line holds this temp path (and their engines)."""
    frag = path_fragment.replace("'", "''")
    script = ("$procs = Get-CimInstance Win32_Process -Filter \"Name='PBIDesktop.exe'\" | Where-Object { $_.CommandLine -like '*"
              + frag + "*' }; foreach ($p in $procs) { Get-CimInstance Win32_Process -Filter \"Name='msmdsrv.exe'\" | "
              "Where-Object { $_.ParentProcessId -eq $p.ProcessId } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; "
              "Stop-Process -Id $p.ProcessId -Force }")
    for exe in ("pwsh", "powershell"):
        try:
            subprocess.run([exe, "-NoProfile", "-Command", script], capture_output=True, timeout=120)
            break
        except FileNotFoundError:
            continue
    time.sleep(3)


def _close_desktop_projects(projects) -> None:
    first_error = None
    for proj in projects:
        try:
            if desktop.find_instance(proj):
                desktop.close(proj, wait=30)
        except BaseException as exc:
            if first_error is None:
                first_error = exc
        try:
            if desktop.find_instance(proj):
                _kill(proj.ws.root)
        except BaseException as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error


def live(fails: list) -> None:
    def check(cond, msg):
        if not cond:
            fails.append(msg)

    stack = ExitStack()
    ws = project = None
    try:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="pbzsynthlive-", ignore_cleanup_errors=True))
        stack.enter_context(patch.dict(os.environ, PBZ_SYNTH_ROOT=os.path.join(tmp, "synth")))
        ws_dir = os.path.join(tmp, "ws")
        shutil.copytree(FIXTURE, ws_dir, ignore=shutil.ignore_patterns(".pbi", "pbz-workspace", ".pbz", "CANARIES.md"))
        ws = common.Workspace(ws_dir)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()
        mirror.pull(ws, project)
        res = synth.build(ws, project, rows=60, seed=11)
        check(res["valid"], f"canary synthetic build invalid: {res}")
        op = synth.open_(ws, project, wait=480)
        check(op.get("open") and op.get("engine") == "READY", f"synth open: {op}")
        q = synth.query(ws, project, "EVALUATE ROW(\"n\", COUNTROWS('Hours'))")
        check(q["rows"] == [[60]], f"row count query: {q}")
        q = synth.query(ws, project, "EVALUATE SUMMARIZECOLUMNS('Project'[Status], \"h\", [Total Hours])")
        check(len(q["rows"]) >= 2 and all(r[1] is not None for r in q["rows"]), f"measure by category: {q}")
        q = synth.query(ws, project, "EVALUATE ROW(\"x\", [Canary Person Hours])")
        check(q["rows"] and q["rows"][0][0] is not None, f"token-filtered measure returns a value on fake data: {q}")
        # the marker binds the key: another workspace key cannot unlock the same model
        sp = synth.synth_project(ws, project)
        port = desktop.engine_port(int(desktop.find_instance(sp)["pid"]))
        other = os.path.join(tmp, "other-private")
        r = engine_call("synth-query", {"private_dir": other, "port": port, "dax": "EVALUATE ROW(\"a\", 1)"})
        check(not r.get("ok") and r.get("class") == "BAD_REQUEST", f"marker with a different key: {r}")
        # a non-synthetic model (the fixture copy, with an M partition and no marker) is refused
        op = desktop.open_(project, 480)
        rport = desktop.require_port(project)
        r = engine_call("synth-query", {"private_dir": ws.private, "port": rport, "dax": "EVALUATE ROW(\"a\", 1)"})
        check(op.get("open") and not r.get("ok") and r.get("class") == "BAD_REQUEST" and "rows" not in r,
              f"non-synthetic model not refused: {r}")
    finally:
        try:
            if project is not None:
                _close_desktop_projects((synth.synth_project(ws, project), project))
                check(not desktop.find_instance(synth.synth_project(ws, project)) and not desktop.find_instance(project),
                      "a Desktop instance stayed open")
        finally:
            stack.close()


# These fixtures compile and execute the production C# manifest and buffering code on Windows.
# They are deliberately opt-in and fail if the SDK is unavailable; Linux cannot run DPAPI/TOM.
PROVENANCE_FIXTURES = r'''
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Text.Json.Nodes;
using Microsoft.AnalysisServices.Tabular;
using PbzEngine;
using P = PbzEngine.SyntheticProvenance;

class Fixtures
{
    // TOM creates RowNumber columns internally and the pinned AMO 19.118.3 exposes no
    // public RowNumberColumn constructor, so the fixture builds one through the
    // non-public constructor to exercise Provenance.Verify's RowNumber counting.
    static RowNumberColumn MakeRowNumber(string name)
    {
        try
        {
            var column = (RowNumberColumn)Activator.CreateInstance(typeof(RowNumberColumn),
                BindingFlags.Instance | BindingFlags.NonPublic, null, null, null)!;
            column.Name = name;
            return column;
        }
        catch (Exception ex)
        {
            throw new Exception("MakeRowNumber: RowNumberColumn has no usable non-public constructor in the pinned AMO 19.118.3", ex);
        }
    }

    static Model Build()
    {
        var database = new Database { Name = "Fixture", CompatibilityLevel = 1600 };
        var model = new Model();
        database.Model = model;
        foreach (var name in new[] { "T", "Other", "Private", "LocalDateTable_existing" })
        {
            var table = new Table { Name = name, LineageTag = "tag-" + name };
            if (name == "Private") { table.IsPrivate = true; table.LineageTag = null; }
            table.Columns.Add(new CalculatedTableColumn { Name = "X", SourceColumn = "[X]", DataType = DataType.Int64 });
            table.Partitions.Add(new Partition { Name = "P", Source = new CalculatedPartitionSource {
                Expression = "DATATABLE(\"X\", INTEGER, {{1}})" } });
            model.Tables.Add(table);
        }
        model.Tables["T"].Columns.Add(MakeRowNumber("RowNumber"));
        model.Tables["T"].Measures.Add(new Measure { Name = "M", Expression = "SUM('T'[X])", FormatString = "0" });
        model.Tables["T"].Columns.Add(new CalculatedColumn { Name = "C", Expression = "[X] + 1", DataType = DataType.Int64 });
        var group = new Table { Name = "CG", CalculationGroup = new CalculationGroup() };
        group.Partitions.Add(new Partition { Name = "CG", Source = new CalculationGroupSource() });
        group.CalculationGroup.CalculationItems.Add(new CalculationItem { Name = "Item", Expression = "SELECTEDMEASURE()" });
        model.Tables.Add(group);
        return model;
    }

    // E10-2: frozen transcription of the base SyntheticProvenance.Canonical and the
    // base Definition assembly, used as the byte-control oracle. Transcribed from
    // engine/Provenance.cs at the unit's base and frozen with these tests.
    static readonly HashSet<string> BaseRuntimeFields = new(StringComparer.Ordinal)
        { "modifiedTime", "structureModifiedTime", "refreshedTime", "state", "errorMessage" };

    static JsonNode? BaseCanonical(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            var result = new JsonObject();
            foreach (var entry in obj.OrderBy(e => e.Key, StringComparer.Ordinal))
                if (!BaseRuntimeFields.Contains(entry.Key)) result[entry.Key] = BaseCanonical(entry.Value);
            return result;
        }
        if (node is JsonArray array)
        {
            var result = new JsonArray();
            var values = array.Where(n => n is not JsonObject o || o["type"]?.ToString() != "rowNumber").ToList();
            if (values.All(n => n is JsonObject o && o["name"] != null))
                values = values.OrderBy(n => n!["name"]!.ToString(), StringComparer.Ordinal).ToList();
            foreach (var value in values) result.Add(BaseCanonical(value));
            return result;
        }
        return node?.DeepClone();
    }

    static string BaseDefinition(Model model)
    {
        foreach (var table in model.Tables)
        {
            if (table.Columns.Count(c => c.Type == ColumnType.RowNumber) > 1)
                throw new BadRequestException("SYNTH_DEFINITION_CHANGED: more than one RowNumber column in a table");
            if (table.Partitions.Count == 0 || table.Partitions.Any(p =>
                p.Source is not CalculatedPartitionSource && p.Source is not CalculationGroupSource))
                throw new BadRequestException("SYNTH_DATA_PARTITION: every table must have only calculated partitions");
        }
        var options = new SerializeOptions {
            IncludeRestrictedInformation = true, IgnoreChildren = false,
            IgnoreInferredObjects = false, IgnoreInferredProperties = true, IgnoreTimestamps = true
        };
        var database = model.Database;
        var json = JsonNode.Parse(database is null
            ? JsonSerializer.SerializeObject(model, options)
            : JsonSerializer.SerializeObject(model, options,
                database.CompatibilityLevel,
                database.CompatibilityMode == Microsoft.AnalysisServices.CompatibilityMode.Unknown
                    ? Microsoft.AnalysisServices.CompatibilityMode.PowerBI : database.CompatibilityMode))!.AsObject();
        if ((json["tables"] as JsonArray)?.Count != model.Tables.Count)
            throw new BadRequestException("SYNTH_VERIFICATION_UNAVAILABLE: incomplete table serialization");
        var definition = new JsonObject { ["version"] = 2 };
        foreach (var name in new[] { "tables", "relationships", "roles", "expressions", "functions", "cultures", "perspectives" })
            definition[name] = BaseCanonical(json[name]);
        return definition.ToJsonString();
    }

    static JsonNode? ProdCanonical(JsonNode? node)
    {
        var method = typeof(P).GetMethod("Canonical", BindingFlags.NonPublic | BindingFlags.Static, null, new[] { typeof(JsonNode) }, null)
            ?? throw new Exception("SyntheticProvenance.Canonical not found");
        return (JsonNode?)method.Invoke(null, new object?[] { node });
    }

    static int ChildValidate(string[] args)
    {
        var resultFile = args[7];
        try
        {
            var privateDir = args[2];
            var folder = args[3];
            var timeoutSec = int.Parse(args[4]);
            var gate = args[5];
            using var paused = EventWaitHandle.OpenExisting(args[6] + "-paused");
            using var resume = EventWaitHandle.OpenExisting(args[6] + "-resume");
            int calls = 0;
            void Pause() {
                if (Interlocked.Increment(ref calls) != 1) return;
                paused.Set();
                if (!resume.WaitOne(TimeSpan.FromSeconds(600)))
                    throw new Exception("child validation was not released");
            }
            if (gate == "copy")
                typeof(TmdlValidate).GetField("AfterCopyFileForTests", BindingFlags.Static | BindingFlags.NonPublic)!
                    .SetValue(null, (Action<string>)(_ => Pause()));
            else if (gate == "inventory")
                typeof(TmdlValidate).GetField("BeforeInventoryForTests", BindingFlags.Static | BindingFlags.NonPublic)!
                    .SetValue(null, (Action)Pause);
            else if (gate != "none") throw new Exception("unknown child gate: " + gate);
            var ctx = new Ctx("tmdl-validate");
            var request = Req.Parse(new JsonObject { ["private_dir"] = privateDir,
                ["folder"] = folder, ["timeout_s"] = timeoutSec }.ToJsonString());
            ctx.Init(request);
            var result = TmdlValidate.Run(request, ctx);
            File.WriteAllText(resultFile, new JsonObject { ["valid"] = result["valid"]!.GetValue<bool>() }.ToJsonString());
            return 0;
        }
        catch (Exception ex)
        {
            File.WriteAllText(resultFile, new JsonObject { ["error"] = ex.GetType().Name + ": " + ex.Message }.ToJsonString());
            return 2;
        }
    }

    static int Main(string[] args)
    {
        if (args.Length > 1 && args[1] == "child-validate")
            Environment.Exit(ChildValidate(args));
        var ctx = new Ctx("synth-query");
        ctx.Init(Req.Parse(new JsonObject { ["private_dir"] = args[0] }.ToJsonString()));
        var marker = new string('a', 64);
        var definition = P.Definition(Build());
        P.Save(ctx, marker, definition, "catalog-A");
        var good = new P.Snapshot(marker, "catalog-A", definition, "v1");
        int passed = 0;
        int failed = 0;
        void Check(string name, Action action, string? expectedReason)
        {
            Exception? caught = null;
            try { action(); }
            catch (Exception ex) { caught = ex; }
            string? failure = null;
            if (expectedReason == null)
            {
                if (caught != null)
                    failure = "unexpected " + caught.GetType().Name + ": " + caught.Message;
            }
            else if (caught == null)
            {
                failure = "accepted, expected refusal " + expectedReason;
            }
            else if (caught is not BadRequestException)
            {
                failure = "unexpected " + caught.GetType().Name + ", expected refusal " + expectedReason + ": " + caught.Message;
            }
            else if (!caught.Message.StartsWith(expectedReason + ":", StringComparison.Ordinal))
            {
                failure = "unexpected refusal reason: " + caught.Message;
            }
            if (failure == null)
            {
                passed++;
                Console.WriteLine("PASS " + name);
            }
            else
            {
                failed++;
                Console.WriteLine("FAIL " + name + ": " + failure);
            }
        }
        Check("passing manifest", () => P.Verify(ctx, good), null);
        // Counts-less definitions cover both offline and engine-maintained RowNumber shapes.
        var withoutRowNumber = Build();
        withoutRowNumber.Tables["T"].Columns.Remove("RowNumber");
        var withoutRowNumberDefinition = P.Definition(withoutRowNumber);
        Check("single RowNumber absent on live side", () => P.Verify(ctx,
            good with { DefinitionValue = withoutRowNumberDefinition }), null);
        var builtMarker = new string('c', 64);
        P.Save(ctx, builtMarker, withoutRowNumberDefinition);
        var builtLive = good with { MarkerValue = builtMarker };
        Check("single RowNumber present only on live side", () => P.Verify(ctx,
            builtLive, requireCatalog: false), null);
        Check("manifest without counts binds", () => {
            // The same verify/save sequence used by Bind, without requiring a live Desktop.
            P.Verify(ctx, builtLive, requireCatalog: false);
            P.Save(ctx, builtMarker, builtLive.DefinitionValue, builtLive.Catalog);
            P.Verify(ctx, builtLive);
        }, null);
        void Mutation(string name, Action<Model> mutate, string expectedReason = "SYNTH_DEFINITION_CHANGED")
        {
            var model = Build();
            var baseline = good with { DefinitionValue = P.Definition(model) };
            Check(name + " baseline", () => P.Verify(ctx, baseline), null);
            Check(name, () => {
                mutate(model);
                P.Buffered<int>(
                    () => baseline with { DefinitionValue = P.Definition(model) }, s => P.Verify(ctx, s),
                    () => throw new Exception("query ran on changed model"));
            }, expectedReason);
        }
        Mutation("changed measure", m => m.Tables["T"].Measures["M"].Expression = "42");
        Mutation("changed calculated table", m => ((CalculatedPartitionSource)m.Tables["T"].Partitions[0].Source).Expression = "ROW(\"X\", 1)");
        Mutation("edited DATATABLE row", m => ((CalculatedPartitionSource)m.Tables["T"].Partitions[0].Source).Expression = "DATATABLE(\"X\", INTEGER, {{123456}})");
        Mutation("added column", m => m.Tables["T"].Columns.Add(new CalculatedColumn { Name = "Added", Expression = "1", DataType = DataType.Int64 }));
        Mutation("second RowNumber column", m => m.Tables["T"].Columns.Add(MakeRowNumber("SecondRowNumber")));
        Table Extra(string name, bool data = false) {
            var t = new Table { Name = name };
            t.Partitions.Add(new Partition { Name = "P", Source = data ? new MPartitionSource { Expression = "secret" } : new CalculatedPartitionSource { Expression = "ROW(\"X\", 1)" } });
            return t;
        }
        Mutation("added untagged table", m => m.Tables.Add(Extra("U")));
        Mutation("private-prefixed table", m => m.Tables.Add(Extra("LocalDateTable_secret")));
        Mutation("private table with data partition", m => m.Tables["Private"].Partitions[0].Source = new MPartitionSource { Expression = "secret" }, "SYNTH_DATA_PARTITION");
        // Verify private and untagged tables present at signing remain covered, not just additions.
        Check("signed private table definition preserved", () => {
            var privateModel = Build(); var hidden = Extra("LocalDateTable_signed"); hidden.IsPrivate = true;
            privateModel.Tables.Add(hidden);
            var privateDefinition = P.Definition(privateModel);
            var signedPrivateTable = JsonNode.Parse(privateDefinition)!["tables"]!.AsArray()
                .SingleOrDefault(t => t?["name"]?.GetValue<string>() == "LocalDateTable_signed");
            if (signedPrivateTable == null) throw new Exception("private table omitted");
            if (signedPrivateTable["partitions"]![0]!["source"]!["expression"]!.GetValue<string>()
                != ((CalculatedPartitionSource)hidden.Partitions[0].Source).Expression)
                throw new Exception("private table partition definition omitted");
        }, null);
        Mutation("removed table", m => m.Tables.Remove("Other"));
        Mutation("calculated column expression", m => ((CalculatedColumn)m.Tables["T"].Columns["C"]).Expression = "42");
        Mutation("calculation item expression", m => m.Tables["CG"].CalculationGroup.CalculationItems["Item"].Expression = "42");
        Mutation("private table expression", m => ((CalculatedPartitionSource)m.Tables["Private"].Partitions[0].Source).Expression = "ROW(\"X\", 42)");
        Mutation("private-prefixed table expression", m => ((CalculatedPartitionSource)m.Tables["LocalDateTable_existing"].Partitions[0].Source).Expression = "ROW(\"X\", 42)");
        Mutation("format string", m => m.Tables["T"].Measures["M"].FormatString = "secret");
        Check("marker replay different catalog", () => P.Verify(ctx, good with { Catalog = "catalog-B" }), "SYNTH_CATALOG_MISMATCH");
        Check("missing marker", () => P.Verify(ctx, good with { MarkerValue = "" }), "SYNTH_NO_MARKER");
        var manifestPath = Path.Combine(args[0], "synth-manifest-" + marker + ".bin");
        var signed = JsonNode.Parse(System.Text.Encoding.UTF8.GetString(Dpapi.Unprotect(File.ReadAllBytes(manifestPath))))!.AsObject();
        signed["definition"] = "tampered";
        Vault.WriteProtected(manifestPath, signed.ToJsonString());
        Check("invalid manifest signature", () => P.Verify(ctx, good), "SYNTH_MANIFEST_SIGNATURE");
        P.Save(ctx, marker, definition, "catalog-A");
        int queries = 0;
        Check("verification unavailable", () => {
            queries = 0;
            try
            {
                P.Buffered(
                    () => good with { MarkerValue = new string('b', 64) }, s => P.Verify(ctx, s), () => ++queries);
            }
            finally
            {
                if (queries != 0) throw new Exception("query ran without verification");
            }
        }, "SYNTH_VERIFICATION_UNAVAILABLE");
        Check("live verification unavailable before query", () => {
            queries = 0;
            try
            {
                P.Buffered<int>(
                    () => throw new BadRequestException("SYNTH_VERIFICATION_UNAVAILABLE: live definition unavailable"),
                    s => P.Verify(ctx, s), () => ++queries);
            }
            finally
            {
                if (queries != 0) throw new Exception("query ran without live verification");
            }
        }, "SYNTH_VERIFICATION_UNAVAILABLE");
        int captures = 0;
        Check("edit between verification and execution", () => {
            queries = 0;
            captures = 0;
            try
            {
                P.Buffered(
                    () => ++captures == 1 ? good : good with { DefinitionValue = "edited" },
                    s => P.Verify(ctx, s), () => ++queries);
            }
            finally
            {
                if (queries != 1 || captures != 2) throw new Exception("race fixture did not execute both checks");
            }
        }, "SYNTH_DEFINITION_CHANGED");
        captures = 0;
        Check("version changed while definition restored", () => P.Buffered(
            () => ++captures == 1 ? good : good with { Version = "v2" },
            s => P.Verify(ctx, s), () => ++queries), "SYNTH_MODEL_CHANGED_DURING_QUERY");
        captures = 0;
        Check("live verification unavailable after query", () => P.Buffered(
            () => ++captures == 1 ? good : throw new BadRequestException("SYNTH_VERIFICATION_UNAVAILABLE: live definition unavailable"),
            s => P.Verify(ctx, s), () => ++queries), "SYNTH_VERIFICATION_UNAVAILABLE");
        Check("verified rows released", () => {
            if (P.Buffered(() => good, s => P.Verify(ctx, s), () => 7) != 7) throw new Exception("lost rows");
        }, null);
        var isInsideFolder = typeof(TmdlValidate).GetMethod("IsInsideFolder", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<string, string, bool>>();
        Check("drive root contains same-drive descendant", () => {
            if (!isInsideFolder(@"C:\private\tmdl-validate-fixture", @"C:\")) throw new Exception("root descendant missed");
        }, null);
        Check("ordinary folder contains descendant", () => {
            if (!isInsideFolder(@"C:\models\foo\tables", @"C:\models\foo")) throw new Exception("descendant missed");
        }, null);
        Check("folder prefix sibling is outside", () => {
            if (isInsideFolder(@"C:\models\foo2", @"C:\models\foo")) throw new Exception("sibling included");
        }, null);
        Check("folder itself is outside", () => {
            if (isInsideFolder(@"C:\models\foo", @"C:\models\foo") || isInsideFolder(@"C:\", @"C:\"))
                throw new Exception("folder itself included");
        }, null);
        var beforeInventory = typeof(TmdlValidate).GetField("BeforeInventoryForTests", BindingFlags.Static | BindingFlags.NonPublic)!;
        Check("validation copies only TMDL and cleans read-only snapshot", () => {
            var source = Path.Combine(args[0], "readonly-source");
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder((Microsoft.AnalysisServices.Tabular.Database)Build().Database, source);
            var readOnlyFile = Path.Combine(source, "tables", "T.tmdl");
            var originalAttributes = File.GetAttributes(readOnlyFile);
            File.SetAttributes(readOnlyFile, originalAttributes | FileAttributes.ReadOnly);
            File.WriteAllText(Path.Combine(source, "cache.abf"), "must not be copied");
            var snapshotPrivate = Path.Combine(args[0], "readonly-private");
            var snapshotCtx = new Ctx("tmdl-validate");
            var request = Req.Parse(new JsonObject { ["private_dir"] = snapshotPrivate,
                ["folder"] = source, ["timeout_s"] = 120 }.ToJsonString());
            snapshotCtx.Init(request);
            using var paused = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            Task<JsonObject>? validation = null;
            var deadline = DateTime.UtcNow.AddSeconds(120);
            beforeInventory.SetValue(null, (Action)(() => {
                paused.Set();
                if (!resume.Wait(TimeSpan.FromSeconds(120))) throw new Exception("snapshot fixture was not released");
            }));
            try
            {
                validation = Task.Run(() => TmdlValidate.Run(request, snapshotCtx));
                if (!paused.Wait(TimeSpan.FromTicks(Math.Max(0, (deadline - DateTime.UtcNow).Ticks))))
                    throw new Exception("no snapshot observed before inventory deadline");
                var snapshot = Directory.GetDirectories(snapshotPrivate, "tmdl-validate-*").Single();
                var files = Directory.GetFiles(snapshot, "*", SearchOption.AllDirectories);
                if (files.Any(f => !string.Equals(Path.GetExtension(f), ".tmdl", StringComparison.OrdinalIgnoreCase)))
                    throw new Exception("non-TMDL sentinel copied into snapshot");
                var expectedFiles = Directory.GetFiles(source, "*", SearchOption.AllDirectories)
                    .Where(f => string.Equals(Path.GetExtension(f), ".tmdl", StringComparison.OrdinalIgnoreCase))
                    .Select(f => Path.GetRelativePath(source, f)).OrderBy(f => f).ToArray();
                if (!expectedFiles.SequenceEqual(files.Select(f => Path.GetRelativePath(snapshot, f)).OrderBy(f => f)))
                    throw new Exception("snapshot TMDL files differ from source");
                if (!File.GetAttributes(Path.Combine(snapshot, "tables", "T.tmdl")).HasFlag(FileAttributes.ReadOnly))
                    throw new Exception("fixture did not exercise read-only snapshot cleanup");
                resume.Set();
                var result = validation.GetAwaiter().GetResult();
                if (result["valid"]?.GetValue<bool>() != true) throw new Exception("read-only snapshot validation failed");
                if (Directory.GetDirectories(snapshotPrivate, "tmdl-validate-*").Length != 0)
                    throw new Exception("read-only validation snapshot was not removed");
            }
            finally
            {
                resume.Set();
                try { if (validation != null) validation.GetAwaiter().GetResult(); }
                finally
                {
                    beforeInventory.SetValue(null, null);
                    File.SetAttributes(readOnlyFile, originalAttributes);
                }
            }
        }, null);
        Check("validation inventories and signs its snapshot", () => {
            var candidate = Build();
            var raceMarker = new string('d', 64);
            candidate.Annotations.Add(new Annotation { Name = "PBZ_SYNTHETIC", Value = raceMarker });
            var source = Path.Combine(args[0], "race-source");
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder((Microsoft.AnalysisServices.Tabular.Database)candidate.Database, source);
            var expected = P.Definition(Microsoft.AnalysisServices.Tabular.TmdlSerializer
                .DeserializeDatabaseFromFolder(source).Model);
            var racePrivate = Path.Combine(args[0], "race-private");
            var raceCtx = new Ctx("tmdl-validate");
            var request = Req.Parse(new JsonObject { ["private_dir"] = racePrivate,
                ["folder"] = source, ["synthetic_marker"] = raceMarker, ["timeout_s"] = 120 }.ToJsonString());
            raceCtx.Init(request);
            using var paused = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            Task<JsonObject>? validation = null;
            var deadline = DateTime.UtcNow.AddSeconds(120);
            beforeInventory.SetValue(null, (Action)(() => {
                paused.Set();
                if (!resume.Wait(TimeSpan.FromSeconds(120))) throw new Exception("race fixture was not released");
            }));
            try
            {
                validation = Task.Run(() => TmdlValidate.Run(request, raceCtx));
                if (!paused.Wait(TimeSpan.FromTicks(Math.Max(0, (deadline - DateTime.UtcNow).Ticks))))
                    throw new Exception("no snapshot observed before inventory deadline");
                File.Delete(Path.Combine(source, "tables", "T.tmdl"));
                resume.Set();
                var result = validation.GetAwaiter().GetResult();
                if (result["valid"]?.GetValue<bool>() != true || result["missing_refs"]!.AsArray().Count != 0
                    || result["orphan_files"]!.AsArray().Count != 0)
                    throw new Exception("source mutation changed snapshot validation: " + result.ToJsonString());
                if (P.Load(raceCtx, raceMarker)["definition"]!.GetValue<string>() != expected)
                    throw new Exception("validation did not sign the complete original model");
                if (Directory.EnumerateDirectories(racePrivate, "tmdl-validate-*").Any())
                    throw new Exception("validation snapshot was not cleaned up");
            }
            finally
            {
                resume.Set();
                try { if (validation != null) validation.GetAwaiter().GetResult(); }
                finally { beforeInventory.SetValue(null, null); }
            }
        }, null);
        Check("validation phases share one work budget (E05-4)", () => {
            // E05-4: one absolute deadline per Run. CollectNames, the deserialize and
            // Inventory draw on the SAME budget that starts when the run starts;
            // Guard's +10s is only an outer wait bound, never fresh budget to start
            // more work. Production members are probed by reflection so this fixture
            // compiles on the base and fails by assertion.
            var budgetSource = Path.Combine(args[0], "budget-source");
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder(
                (Microsoft.AnalysisServices.Tabular.Database)Build().Database, budgetSource);
            var seam = typeof(TmdlValidate).GetField("ElapsedSecondsForTests",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
            var beforeInv = typeof(TmdlValidate).GetField("BeforeInventoryForTests",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!;
            JsonObject RunBudget(string tag)
            {
                var priv = Path.Combine(args[0], "budget-private-" + tag);
                var c = new Ctx("tmdl-validate");
                var req = Req.Parse(new JsonObject { ["private_dir"] = priv,
                    ["folder"] = budgetSource, ["timeout_s"] = 30 }.ToJsonString());
                c.Init(req);
                return TmdlValidate.Run(req, c);
            }
            bool ThrowsTimeout(Action a)
            {
                try { a(); return false; }
                catch (TimeoutException) { return true; }
            }
            // Control baseline first: no seam installed (the production clock), so
            // the zero-clock control below can be compared field by field.
            var baseline = RunBudget("baseline");
            try
            {
                if (seam == null)
                    throw new Exception("ElapsedSecondsForTests seam is missing");
                // W2: the budget is already exhausted before the run starts.
                seam.SetValue(null, (Func<double>)(() => 10000.0));
                if (!ThrowsTimeout(() => RunBudget("exhausted")))
                    throw new Exception("W2: run completed with an exhausted budget");
                // W4: elapsed is past the work budget but inside Guard's +10 slack;
                // a fresh per-phase TimeoutSec + 10 would let this run complete.
                seam.SetValue(null, (Func<double>)(() => 35.0));
                if (!ThrowsTimeout(() => RunBudget("slack")))
                    throw new Exception("W4: run completed inside the +10 slack window");
                // W3: the clock crosses the budget exactly at the Inventory boundary,
                // after the earlier phases ran live: shared-budget accounting.
                double clock = 0.0;
                seam.SetValue(null, (Func<double>)(() => clock));
                beforeInv.SetValue(null, (Action)(() => { clock = 10000.0; }));
                try
                {
                    if (!ThrowsTimeout(() => RunBudget("inventory")))
                        throw new Exception("W3: run completed after the budget expired at Inventory");
                }
                finally { beforeInv.SetValue(null, null); }
                // Control: a live budget validates exactly as before — the complete
                // response matches the no-seam baseline in every content field.
                seam.SetValue(null, (Func<double>)(() => 0.0));
                var ok = RunBudget("control");
                if (ok["valid"]?.GetValue<bool>() != true)
                    throw new Exception("control: live-budget validation did not succeed: " + ok.ToJsonString());
                foreach (var field in new[] { "valid", "errors", "missing_refs", "orphan_files" })
                {
                    var a = baseline[field]?.ToJsonString();
                    var b = ok[field]?.ToJsonString();
                    if (a != b)
                        throw new Exception("control: zero-clock response differs from the baseline (" + field + "): " + b);
                }
            }
            finally { seam?.SetValue(null, null); beforeInv.SetValue(null, null); }
        }, null);
        Check("budget checks fire during traversal and indexing (E05-4)", () => {
            var budgetSource = Path.Combine(args[0], "budget-source");
            var seam = typeof(TmdlValidate).GetField("ElapsedSecondsForTests",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
            var budgetType = typeof(TmdlValidate).GetNestedType("Budget",
                BindingFlags.NonPublic | BindingFlags.Public);
            if (seam == null || budgetType == null)
                throw new Exception("budget seam or Budget type is missing");
            var budgetCtor = budgetType.GetConstructor(
                BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
                null, new[] { typeof(double) }, null);
            if (budgetCtor == null) throw new Exception("Budget(double) constructor is missing");
            object NewBudget() => budgetCtor.Invoke(new object[] { 30.0 });
            const BindingFlags SF = BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public;
            var collectBase = typeof(TmdlValidate).GetMethod("CollectNames", SF, null, new[] { typeof(string) }, null);
            var collectBudget = typeof(TmdlValidate).GetMethod("CollectNames", SF, null, new[] { typeof(string), budgetType }, null);
            var inventoryBase = typeof(TmdlValidate).GetMethod("Inventory", SF, null, new[] { typeof(string) }, null);
            var inventoryBudget = typeof(TmdlValidate).GetMethod("Inventory", SF, null, new[] { typeof(string), budgetType }, null);
            var enumerateBudget = typeof(TmdlValidate).GetMethod("EnumerateWithBudget", SF, null,
                new[] { typeof(Func<string, System.Collections.Generic.IEnumerable<string>>), typeof(string), budgetType }, null);
            if (collectBudget == null || inventoryBudget == null || enumerateBudget == null)
                throw new Exception("budget-aware CollectNames/Inventory/EnumerateWithBudget overloads are missing");
            Exception? Unwrap(Action a) { try { a(); return null; }
                catch (TargetInvocationException tie) { return tie.InnerException; }
                catch (Exception ex) { return ex; } }
            void Drain(object? enumerable)
            {
                foreach (var _ in (System.Collections.Generic.IEnumerable<string>)enumerable!) { }
            }
            try
            {
                // W1: an expired budget refuses each phase immediately; a live budget
                // returns exactly what the current overloads return.
                seam.SetValue(null, (Func<double>)(() => 10000.0));
                if (Unwrap(() => Drain(collectBudget.Invoke(null, new object[] { budgetSource, NewBudget() }))) is not TimeoutException)
                    throw new Exception("W1: CollectNames did not refuse an expired budget");
                if (Unwrap(() => inventoryBudget.Invoke(null, new object[] { budgetSource, NewBudget() })) is not TimeoutException)
                    throw new Exception("W1: Inventory did not refuse an expired budget");
                seam.SetValue(null, (Func<double>)(() => 0.0));
                var namesBase = new System.Collections.Generic.HashSet<string>(
                    (System.Collections.Generic.IEnumerable<string>)collectBase!.Invoke(null, new object[] { budgetSource })!,
                    StringComparer.OrdinalIgnoreCase);
                var namesBudget = new System.Collections.Generic.HashSet<string>(
                    (System.Collections.Generic.IEnumerable<string>)collectBudget.Invoke(null, new object[] { budgetSource, NewBudget() })!,
                    StringComparer.OrdinalIgnoreCase);
                if (!namesBase.SetEquals(namesBudget)) throw new Exception("W1: budgeted CollectNames differs from the current overload");
                var invBase = inventoryBase!.Invoke(null, new object[] { budgetSource })!;
                var invBudget = inventoryBudget.Invoke(null, new object[] { budgetSource, NewBudget() })!;
                foreach (var field in new[] { "Item1", "Item2" })
                {
                    var a = (System.Collections.Generic.List<string>)invBase.GetType().GetField(field)!.GetValue(invBase)!;
                    var b = (System.Collections.Generic.List<string>)invBudget.GetType().GetField(field)!.GetValue(invBudget)!;
                    if (!a.SequenceEqual(b)) throw new Exception("W1: budgeted Inventory differs from the current overload (" + field + ")");
                }
                // W5: dedicated deterministic fixtures. (a) Several small files: the
                // clock crosses the budget after two consultations, so a per-file
                // check stops mid-walk while a boundary-only check completes.
                var namesDir = Path.Combine(args[0], "budget-names");
                Directory.CreateDirectory(namesDir);
                for (int i = 0; i < 6; i++)
                    File.WriteAllText(Path.Combine(namesDir, "t" + i + ".tmdl"),
                        "table T" + i + "\n\tcolumn C\n\t\tdataType: int64\n");
                int calls = 0;
                seam.SetValue(null, (Func<double>)(() => { calls++; return calls <= 2 ? 0.0 : 10000.0; }));
                if (Unwrap(() => Drain(collectBudget.Invoke(null, new object[] { namesDir, NewBudget() }))) is not TimeoutException)
                    throw new Exception("W5a: CollectNames did not stop when the budget expired mid-traversal");
                // (b) One file with a few thousand declaration lines. The expiry
                // threshold is CALIBRATED by an otherwise identical short-file
                // control: count every clock consultation a live-clock run of the
                // short file performs (entry refusal, per-directory-entry and
                // per-file checks, and any first-block check are all included in
                // that count, since the two folders differ only in line count).
                // Expiring strictly after that many consultations means every
                // pre-reading and first-block check still passes on the big file,
                // so only a check during line reading (per 1024 lines) can stop
                // the walk; an implementation without one reads the whole file.
                var shortDir = Path.Combine(args[0], "budget-short");
                Directory.CreateDirectory(shortDir);
                File.WriteAllText(Path.Combine(shortDir, "big.tmdl"),
                    "table Big\n\tcolumn C0\n\t\tdataType: int64\n");
                int shortCalls = 0;
                seam.SetValue(null, (Func<double>)(() => { shortCalls++; return 0.0; }));
                Drain(collectBudget.Invoke(null, new object[] { shortDir, NewBudget() }));
                if (shortCalls < 1) throw new Exception("W5b: the short-file control consulted no clock");
                var bigDir = Path.Combine(args[0], "budget-big");
                Directory.CreateDirectory(bigDir);
                var big = new System.Text.StringBuilder("table Big\n");
                for (int i = 0; i < 4000; i++) big.Append("\tcolumn C").Append(i).Append('\n');
                File.WriteAllText(Path.Combine(bigDir, "big.tmdl"), big.ToString());
                calls = 0;
                int threshold = shortCalls;
                seam.SetValue(null, (Func<double>)(() => { calls++; return calls <= threshold ? 0.0 : 10000.0; }));
                if (Unwrap(() => Drain(collectBudget.Invoke(null, new object[] { bigDir, NewBudget() }))) is not TimeoutException)
                    throw new Exception("W5b: CollectNames did not stop when the budget expired during line reading");
                // W6: the budget-aware enumerator stops mid-enumeration (counting source).
                int yielded = 0;
                Func<string, System.Collections.Generic.IEnumerable<string>> counting = d => Enumerable.Range(0, 10)
                    .Select(i => { yielded++; return Path.Combine(d, "f" + i + ".tmdl"); });
                calls = 0;
                seam.SetValue(null, (Func<double>)(() => { calls++; return calls <= 3 ? 0.0 : 10000.0; }));
                var w6 = Unwrap(() => Drain(enumerateBudget.Invoke(null, new object[] { counting, budgetSource, NewBudget() })));
                if (w6 is not TimeoutException) throw new Exception("W6: enumerator did not stop when the budget expired mid-enumeration");
                if (yielded < 1 || yielded >= 10) throw new Exception("W6: enumerator yielded " + yielded + " of 10 entries");
                seam.SetValue(null, (Func<double>)(() => 0.0));
                yielded = 0;
                Drain(enumerateBudget.Invoke(null, new object[] { counting, budgetSource, NewBudget() }));
                if (yielded != 10) throw new Exception("W6 control: live-budget enumerator yielded " + yielded + " of 10");
            }
            finally { seam.SetValue(null, null); }
        }, null);
        Check("copy timeout retains ownership until worker finishes and recovers stale snapshots", () => {
            var source = Path.Combine(args[0], "timeout-source");
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder((Microsoft.AnalysisServices.Tabular.Database)Build().Database, source);
            var scratch = Path.Combine(args[0], "timeout-private");
            var timeoutCtx = new Ctx("tmdl-validate");
            var request = Req.Parse(new JsonObject { ["private_dir"] = scratch,
                ["folder"] = source, ["timeout_s"] = 1 }.ToJsonString());
            timeoutCtx.Init(request);
            var afterCopy = typeof(TmdlValidate).GetField("AfterCopyFileForTests", BindingFlags.Static | BindingFlags.NonPublic)!;
            var afterCleanup = typeof(TmdlValidate).GetField("AfterSnapshotCleanupForTests", BindingFlags.Static | BindingFlags.NonPublic)!;
            using var paused = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            using var cleaned = new ManualResetEventSlim();
            using var returned = new ManualResetEventSlim();
            Task<JsonObject>? validation = null;
            string? copiedFile = null;
            string? snapshot = null;
            int copies = 0;
            Exception? primary = null;
            string? teardownNote = null;
            try
            {
                afterCopy.SetValue(null, (Action<string>)(target => {
                    if (Interlocked.Increment(ref copies) != 1) return;
                    copiedFile = target;
                    paused.Set();
                    if (!resume.Wait(TimeSpan.FromSeconds(120))) throw new Exception("copy timeout fixture was not released");
                }));
                afterCleanup.SetValue(null, (Action<string>)(path => {
                    var snap = snapshot;
                    if (snap == null || string.IsNullOrEmpty(path)) return;
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(snap), StringComparison.OrdinalIgnoreCase)) cleaned.Set();
                }));
                validation = Task.Run(() => {
                    try { return TmdlValidate.Run(request, timeoutCtx); }
                    finally { returned.Set(); }
                });
                if (!paused.Wait(TimeSpan.FromSeconds(120))) throw new Exception("copier did not produce a partial snapshot");
                snapshot = Directory.GetDirectories(scratch, "tmdl-validate-*").Single();
                if (copiedFile == null || !File.Exists(copiedFile)) throw new Exception("copier paused before copying a file");
                if (!returned.Wait(TimeSpan.FromSeconds(120)))
                    throw new Exception("blocked copier prevented the deadline from surfacing");
                try
                {
                    validation.GetAwaiter().GetResult();
                    throw new Exception("blocked copy did not time out");
                }
                catch (TimeoutException) { }
                // Pins invariants 1 and 3: the deadline must return while the copier is
                // blocked, without traversing/deleting its partial output (the old race).
                if (!Directory.Exists(snapshot) || !File.Exists(copiedFile) || cleaned.IsSet)
                    throw new Exception("timeout cleanup touched a snapshot with a live copier");
                var stale = Path.Combine(scratch, "tmdl-validate-stale-fixture");
                Directory.CreateDirectory(stale);
                File.WriteAllText(Path.Combine(stale, "partial.tmdl"), "stale partial copy");
                // An abandoned engine snapshot has an ownership marker but no held lease.
                File.WriteAllText(stale + ".pbz-owner", "");
                var unowned = Path.Combine(scratch, "tmdl-validate-unowned-fixture");
                Directory.CreateDirectory(unowned);
                var unownedFile = Path.Combine(unowned, "partial.tmdl");
                var unownedBytes = new byte[] { 0, 1, 127, 255 };
                File.WriteAllBytes(unownedFile, unownedBytes);
                var recoveryCtx = new Ctx("tmdl-validate");
                var recoveryRequest = Req.Parse(new JsonObject { ["private_dir"] = scratch,
                    ["folder"] = source, ["timeout_s"] = 120 }.ToJsonString());
                recoveryCtx.Init(recoveryRequest);
                var recovered = TmdlValidate.Run(recoveryRequest, recoveryCtx);
                if (recovered["valid"]?.GetValue<bool>() != true || Directory.Exists(stale)
                    || File.Exists(stale + ".pbz-owner"))
                    throw new Exception("subsequent validation did not recover the stale snapshot");
                // Ownership invariant 1: a matching name alone never authorizes deletion.
                if (!Directory.Exists(unowned) || !File.ReadAllBytes(unownedFile).SequenceEqual(unownedBytes))
                    throw new Exception("stale sweep changed unowned matching content");
                if (!Directory.Exists(snapshot) || !File.Exists(copiedFile) || cleaned.IsSet)
                    throw new Exception("stale sweep touched a snapshot with a live copier");
                resume.Set();
                // Pins invariant 2: this signal follows actual worker completion and cleanup,
                // so the released worker can never recreate entries after the final assertion.
                if (!cleaned.Wait(TimeSpan.FromSeconds(120))) throw new Exception("released copy snapshot was not cleaned up");
                if (!Directory.EnumerateDirectories(scratch, "tmdl-validate-*").OrderBy(p => p)
                        .SequenceEqual(new[] { unowned })
                    || Directory.EnumerateFiles(scratch, "tmdl-validate-*.pbz-owner").Any())
                    throw new Exception("copy timeout left unaccounted validation snapshots");
            }
            catch (Exception ex) { primary = ex; }
            finally
            {
                try
                {
                    try
                    {
                        resume.Set();
                        if (validation != null)
                        {
                            try { validation.GetAwaiter().GetResult(); }
                            catch (TimeoutException) { }
                            catch (Exception ex) { teardownNote = ex.GetType().Name + ": " + ex.Message; }
                        }
                        if (snapshot != null && !cleaned.Wait(TimeSpan.FromSeconds(120)))
                            teardownNote = (teardownNote == null ? "" : teardownNote + "; ")
                                + "copy cleanup did not finish before resetting hooks (worker completion unconfirmed)";
                    }
                    finally
                    {
                        afterCopy.SetValue(null, null);
                        afterCleanup.SetValue(null, null);
                    }
                }
                catch (Exception ex)
                {
                    teardownNote = (teardownNote == null ? "" : teardownNote + "; ")
                        + ex.GetType().Name + ": " + ex.Message;
                }
            }
            if (primary != null)
            {
                if (teardownNote == null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(primary).Throw();
                throw new Exception(primary.GetType().Name + ": " + primary.Message + " [teardown: " + teardownNote + "]", primary);
            }
            if (teardownNote != null) throw new Exception(teardownNote);
        }, null);
        Check("validation preserves cross-process leases and matching candidate folders", () => {
            var scratch = Path.Combine(args[0], "cross-process-private");
            Directory.CreateDirectory(scratch);
            var live = Path.Combine(scratch, "tmdl-validate-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(live);
            var partial = Path.Combine(live, "partial.tmdl");
            var partialBytes = new byte[] { 112, 97, 114, 116, 105, 97, 108, 0, 255 };
            File.WriteAllBytes(partial, partialBytes);
            var liveMarker = live + ".pbz-owner";
            File.WriteAllText(liveMarker, "");
            using var lease = new FileStream(liveMarker, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var source = Path.Combine(scratch, "tmdl-validate-source");
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder((Microsoft.AnalysisServices.Tabular.Database)Build().Database, source);
            var sourceBytes = Directory.GetFiles(source, "*", SearchOption.AllDirectories)
                .ToDictionary(f => Path.GetRelativePath(source, f), File.ReadAllBytes);
            // Even an unleased marker must not override candidate protection (invariant 4).
            File.WriteAllText(source + ".pbz-owner", "");
            JsonObject Validate() {
                var request = Req.Parse(new JsonObject { ["private_dir"] = scratch,
                    ["folder"] = source, ["timeout_s"] = 120 }.ToJsonString());
                var validationCtx = new Ctx("tmdl-validate");
                validationCtx.Init(request);
                return TmdlValidate.Run(request, validationCtx);
            }
            using var paused = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            Task<JsonObject>? validation = null;
            beforeInventory.SetValue(null, (Action)(() => {
                paused.Set();
                if (!resume.Wait(TimeSpan.FromSeconds(120))) throw new Exception("lease fixture was not released");
            }));
            try
            {
                validation = Task.Run(Validate);
                if (!paused.Wait(TimeSpan.FromSeconds(120))) throw new Exception("lease fixture did not reach inventory");
                resume.Set();
                var result = validation.GetAwaiter().GetResult();
                // Invariants 1 and 3: the fixture-held exclusive lease is indistinguishable
                // from another process's live owner; its partial tree must survive verbatim.
                if (!Directory.Exists(live) || !File.ReadAllBytes(partial).SequenceEqual(partialBytes)
                    || !File.Exists(liveMarker))
                    throw new Exception("sweep changed another process's live snapshot");
                // Invariant 4: a candidate matching the sweep pattern must survive verbatim.
                if (!Directory.Exists(source)
                    || !Directory.GetFiles(source, "*", SearchOption.AllDirectories)
                        .Select(f => Path.GetRelativePath(source, f)).OrderBy(f => f)
                        .SequenceEqual(sourceBytes.Keys.OrderBy(f => f))
                    || sourceBytes.Any(kv => !File.ReadAllBytes(Path.Combine(source, kv.Key)).SequenceEqual(kv.Value)))
                    throw new Exception("sweep changed its matching candidate folder");
                // Candidate protection must allow the validation itself to finish successfully.
                if (result["valid"]?.GetValue<bool>() != true) throw new Exception("protected candidate validation failed");
            }
            finally
            {
                resume.Set();
                try { if (validation != null) validation.GetAwaiter().GetResult(); }
                finally { beforeInventory.SetValue(null, null); }
            }
            lease.Dispose(); // Process A has now exited; its ownership marker is abandoned.
            var recovered = Validate();
            // Invariants 1, 3 and 5: only after the lease ends may recovery delete tree and marker.
            if (Directory.Exists(live) || File.Exists(liveMarker))
                throw new Exception("abandoned cross-process snapshot was not recovered");
            if (recovered["valid"]?.GetValue<bool>() != true) throw new Exception("recovery validation failed");
        }, null);
        Check("validation owned by a separate process survives a peer sweep and is recovered after the owner dies", () => {
            var privateDir = Path.Combine(args[0], "two-process-private");
            var source = Path.Combine(args[0], "two-process-source");
            Directory.CreateDirectory(privateDir);
            Microsoft.AnalysisServices.Tabular.TmdlSerializer.SerializeDatabaseToFolder((Microsoft.AnalysisServices.Tabular.Database)Build().Database, source);
            System.Collections.Generic.Dictionary<string, byte[]> SnapshotBytes(string dir) =>
                Directory.GetFiles(dir, "*", SearchOption.AllDirectories)
                    .ToDictionary(f => Path.GetRelativePath(dir, f), File.ReadAllBytes);
            string Quote(string value) {
                // Windows command-line quoting, including quotes and trailing backslashes.
                var quoted = new System.Text.StringBuilder("\"");
                int slashes = 0;
                foreach (var ch in value)
                {
                    if (ch == '\\') { slashes++; continue; }
                    quoted.Append('\\', ch == '"' ? slashes * 2 + 1 : slashes);
                    quoted.Append(ch);
                    slashes = 0;
                }
                return quoted.Append('\\', slashes * 2).Append('"').ToString();
            }
            Process StartChild(string gate, int timeoutSec, string resultFile,
                out EventWaitHandle paused, out EventWaitHandle resume) {
                var prefix = "pbz-tmdl-" + Guid.NewGuid().ToString("N");
                paused = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "-paused");
                // The caller's finally owns both handles, including launch failures.
                resume = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "-resume");
                var childArgs = string.Join(" ", new[] { args[0], "child-validate", privateDir, source,
                    timeoutSec.ToString(System.Globalization.CultureInfo.InvariantCulture), gate, prefix, resultFile }.Select(Quote));
                var executable = Environment.ProcessPath;
                var useDotnet = executable == null || Path.GetFileName(executable).StartsWith("dotnet", StringComparison.OrdinalIgnoreCase);
                var info = new ProcessStartInfo {
                    FileName = useDotnet ? "dotnet" : executable!,
                    Arguments = (useDotnet ? "exec " + Quote(typeof(Fixtures).Assembly.Location) + " " : "") + childArgs,
                    UseShellExecute = false
                };
                return Process.Start(info) ?? throw new Exception("could not start child validation");
            }
            JsonObject ReadChildResult(string resultFile) => JsonNode.Parse(File.ReadAllText(resultFile))!.AsObject();
            void FinishChild(Process process, string resultFile) {
                if (!process.WaitForExit(120000)) throw new Exception("child validation did not exit before deadline");
                var result = ReadChildResult(resultFile);
                if (process.ExitCode != 0 || result.ContainsKey("error") || result["valid"]?.GetValue<bool>() != true)
                    throw new Exception("child validation failed: " + result.ToJsonString());
            }
            void DisposeChild(Process? process, EventWaitHandle? paused, EventWaitHandle? resume) {
                try
                {
                    resume?.Set();
                    if (process != null && !process.WaitForExit(60000))
                    {
                        process.Kill();
                        if (!process.WaitForExit(60000)) throw new Exception("child did not exit after termination");
                        throw new Exception("child required termination after cleanup deadline");
                    }
                }
                finally { process?.Dispose(); paused?.Dispose(); resume?.Dispose(); }
            }
            void AssertNoSnapshots() {
                if (Directory.GetDirectories(privateDir, "tmdl-validate-*").Any()
                    || Directory.GetFiles(privateDir, "tmdl-validate-*.pbz-owner").Any())
                    throw new Exception("child validation left snapshots or ownership markers");
            }
            void LiveOwnerPhase(string gate) {
                Process? owner = null, peer = null;
                EventWaitHandle? pausedA = null, resumeA = null, pausedB = null, resumeB = null;
                var ownerResult = Path.Combine(args[0], "two-process-" + gate + "-owner.json");
                var peerResult = Path.Combine(args[0], "two-process-" + gate + "-peer.json");
                try
                {
                    owner = StartChild(gate, 120, ownerResult, out pausedA, out resumeA);
                    if (!pausedA.WaitOne(TimeSpan.FromSeconds(90))) throw new Exception("owner did not pause at " + gate);
                    var snapshot = Directory.GetDirectories(privateDir, "tmdl-validate-*").Single();
                    if (!File.Exists(snapshot + ".pbz-owner")) throw new Exception("owner did not publish a lease");
                    var before = SnapshotBytes(snapshot);
                    if (before.Count == 0) throw new Exception("owner paused without copied files");
                    peer = StartChild("none", 120, peerResult, out pausedB, out resumeB);
                    FinishChild(peer, peerResult);
                    if (!Directory.Exists(snapshot) || !File.Exists(snapshot + ".pbz-owner"))
                        throw new Exception("peer sweep removed live owner snapshot or marker at " + gate);
                    var after = SnapshotBytes(snapshot);
                    if (!after.Keys.OrderBy(f => f).SequenceEqual(before.Keys.OrderBy(f => f))
                        || before.Any(kv => !after[kv.Key].SequenceEqual(kv.Value)))
                        throw new Exception("peer sweep changed live snapshot bytes at " + gate);
                    resumeA.Set();
                    FinishChild(owner, ownerResult);
                    if (Directory.Exists(snapshot) || File.Exists(snapshot + ".pbz-owner"))
                        throw new Exception("owner did not clean up its snapshot and marker");
                    AssertNoSnapshots();
                }
                finally
                {
                    try { DisposeChild(owner, pausedA, resumeA); }
                    finally { DisposeChild(peer, pausedB, resumeB); }
                }
            }
            // Phase 1 pins Run publishing and holding its lease during copying, and
            // prevents a peer sweep from deleting a live, partially copied snapshot.
            LiveOwnerPhase("copy");
            // Phase 2 pins lease ownership after copying finishes, through validation
            // and cleanup: releasing the lease before inventory lets the peer delete it.
            LiveOwnerPhase("inventory");
            // Phase 3 pins real Run lease publication and abandoned marked recovery.
            // Without a published lease, a killed owner's unmarked tree must be kept.
            Process? abandoned = null, recovery = null;
            EventWaitHandle? pausedC = null, resumeC = null, pausedD = null, resumeD = null;
            var abandonedResult = Path.Combine(args[0], "two-process-abandoned.json");
            var recoveryResult = Path.Combine(args[0], "two-process-recovery.json");
            try
            {
                abandoned = StartChild("copy", 120, abandonedResult, out pausedC, out resumeC);
                if (!pausedC.WaitOne(TimeSpan.FromSeconds(90))) throw new Exception("abandoned owner did not pause during copy");
                var snapshot = Directory.GetDirectories(privateDir, "tmdl-validate-*").Single();
                if (!File.Exists(snapshot + ".pbz-owner")) throw new Exception("abandoned owner did not publish a lease");
                var before = SnapshotBytes(snapshot);
                if (before.Count == 0) throw new Exception("abandoned owner did not copy any files");
                abandoned.Kill();
                if (!abandoned.WaitForExit(120000)) throw new Exception("killed owner did not exit before deadline");
                if (!Directory.Exists(snapshot) || !File.Exists(snapshot + ".pbz-owner"))
                    throw new Exception("killed owner did not leave its snapshot and marker");
                recovery = StartChild("none", 120, recoveryResult, out pausedD, out resumeD);
                FinishChild(recovery, recoveryResult);
                if (Directory.Exists(snapshot) || File.Exists(snapshot + ".pbz-owner"))
                    throw new Exception("peer sweep did not recover the killed owner's snapshot and marker");
                AssertNoSnapshots();
            }
            finally
            {
                try { DisposeChild(abandoned, pausedC, resumeC); }
                finally { DisposeChild(recovery, pausedD, resumeD); }
            }
        }, null);
        // E10-2: synthetic-definition canonicalization is scoped to the two payload
        // boundaries (extendedProperties values and linguisticMetadata content);
        // everything outside them keeps the base behavior exactly.
        void Assert(string name, bool ok)
        {
            if (ok) { passed++; Console.WriteLine("PASS " + name); }
            else { failed++; Console.WriteLine("FAIL " + name); }
        }
        static JsonObject Tree(string json) => JsonNode.Parse(json)!.AsObject();
        const string Payload = "{\"state\":\"on\",\"items\":[{\"name\":\"b\",\"kind\":\"x\"},{\"name\":\"a\"}],\"cols\":[{\"type\":\"rowNumber\",\"name\":\"RN\"}],\"modifiedTime\":\"t\"}";
        const string PayloadCanonical = "{\"cols\":[{\"name\":\"RN\",\"type\":\"rowNumber\"}],\"items\":[{\"kind\":\"x\",\"name\":\"b\"},{\"name\":\"a\"}],\"modifiedTime\":\"t\",\"state\":\"on\"}";
        var wrappedExt = Tree("{\"extendedProperties\":[{\"name\":\"x\",\"type\":\"json\",\"value\":" + Payload + "}]}");
        Assert("E10-2 reflection: an extended property payload is canonicalized only by ordinal key ordering (runtime fields, the rowNumber element, and array order survive)",
            ProdCanonical(wrappedExt)?.ToJsonString()
            == Tree("{\"extendedProperties\":[{\"name\":\"x\",\"type\":\"json\",\"value\":" + PayloadCanonical + "}]}").ToJsonString());
        var wrappedCulture = Tree("{\"cultures\":[{\"linguisticMetadata\":{\"content\":" + Payload + ",\"contentType\":\"json\"},\"name\":\"en-US\"}]}");
        Assert("E10-2 reflection: a linguisticMetadata content payload is canonicalized only by ordinal key ordering (runtime fields, the rowNumber element, and array order survive)",
            ProdCanonical(wrappedCulture)?.ToJsonString()
            == Tree("{\"cultures\":[{\"linguisticMetadata\":{\"content\":" + PayloadCanonical + ",\"contentType\":\"json\"},\"name\":\"en-US\"}]}").ToJsonString());
        Assert("E10-2 control: a table columns array still loses its rowNumber element",
            ProdCanonical(Tree("{\"tables\":[{\"columns\":[{\"name\":\"A\"},{\"name\":\"RN\",\"type\":\"rowNumber\"}],\"name\":\"T\"}]}"))?.ToJsonString()
            == Tree("{\"tables\":[{\"columns\":[{\"name\":\"A\"}],\"name\":\"T\"}]}").ToJsonString());
        Assert("E10-2 control: runtime fields are still removed from TOM objects",
            ProdCanonical(Tree("{\"tables\":[{\"name\":\"T\",\"state\":\"x\"}]}"))?.ToJsonString()
            == Tree("{\"tables\":[{\"name\":\"T\"}]}").ToJsonString());
        Assert("E10-2 control: an all-named array is still sorted by name",
            ProdCanonical(Tree("{\"measures\":[{\"name\":\"b\"},{\"name\":\"a\"}]}"))?.ToJsonString()
            == Tree("{\"measures\":[{\"name\":\"a\"},{\"name\":\"b\"}]}").ToJsonString());
        Assert("E10-2 control: numeric names sort by ToString ordinal (9 then 10 becomes 10 then 9)",
            ProdCanonical(Tree("{\"measures\":[{\"name\":9},{\"name\":10}]}"))?.ToJsonString()
            == Tree("{\"measures\":[{\"name\":10},{\"name\":9}]}").ToJsonString());
        Assert("E10-2 control: an array with a nameless element keeps its input order",
            ProdCanonical(Tree("{\"measures\":[{\"name\":\"b\"},{\"other\":1}]}"))?.ToJsonString()
            == Tree("{\"measures\":[{\"name\":\"b\"},{\"other\":1}]}").ToJsonString());
        Assert("E10-2 control: role members are not sorted (their elements carry no name)",
            ProdCanonical(Tree("{\"roles\":[{\"members\":[{\"memberName\":\"z\"},{\"memberName\":\"a\"}],\"name\":\"R\"}]}"))?.ToJsonString()
            == Tree("{\"roles\":[{\"members\":[{\"memberName\":\"z\"},{\"memberName\":\"a\"}],\"name\":\"R\"}]}").ToJsonString());

        // Production pairs: the emitted shape decides the branch, per the design's
        // three-outcome classification; the observed branch is printed for the receipts.
        static Model BuildWithPayload(string payloadJson)
        {
            var model = Build();
            model.Tables["T"].ExtendedProperties.Add(new JsonExtendedProperty { Name = "E102", Value = payloadJson });
            return model;
        }
        static (string Branch, string? Type, bool IsObject) EmittedValue(string definition)
        {
            var root = JsonNode.Parse(definition)!.AsObject();
            foreach (var t in root["tables"]!.AsArray())
            {
                var to = t!.AsObject();
                if (to["name"]?.GetValue<string>() != "T") continue;
                if (to["extendedProperties"] is not JsonArray ext) return ("missing", null, false);
                foreach (var e in ext)
                {
                    var eo = e!.AsObject();
                    if (eo["name"]?.GetValue<string>() != "E102") continue;
                    if (!eo.ContainsKey("value") || eo["value"] == null) return ("missing", null, false);
                    var v = eo["value"]!;
                    return (v is JsonObject or JsonArray ? "structured" : "opaque", eo["type"]?.GetValue<string>(), v is JsonObject);
                }
                return ("missing", null, false);
            }
            return ("missing", null, false);
        }
        bool extObject = false;
        void PairCase(string label, string payloadA, string payloadB)
        {
            var dA = P.Definition(BuildWithPayload(payloadA));
            var dB = P.Definition(BuildWithPayload(payloadB));
            var (branch, type, isObject) = EmittedValue(dA);
            if (isObject) extObject = true;
            Console.WriteLine($"E10-2 {label}: extended property branch = {branch}, emitted type = {type ?? "(none)"}, value is object = {isObject}");
            if (branch == "missing")
            {
                Assert($"E10-2 {label}: the extended property value reaches the emitted definition", false);
                return;
            }
            Assert($"E10-2 {label}: the emitted extended property type is json", type == "json");
            Assert($"E10-2 {label}: the two authored payloads produce different definitions", dA != dB);
        }
        PairCase("pair A (state field)", "{\"other\":1,\"state\":\"on\"}", "{\"other\":1,\"state\":\"off\"}");
        PairCase("pair B (nested array order)", "{\"items\":[{\"name\":\"b\"},{\"name\":\"a\"}]}", "{\"items\":[{\"name\":\"a\"},{\"name\":\"b\"}]}");

        static Model BuildWithCulture(string contentJson)
        {
            var model = Build();
            model.Cultures.Add(new Culture
            {
                Name = "en-US",
                LinguisticMetadata = new LinguisticMetadata { ContentType = ContentType.Json, Content = contentJson }
            });
            return model;
        }
        bool cultureObject = false;
        {
            var dA = P.Definition(BuildWithCulture("{\"state\":\"on\"}"));
            var dB = P.Definition(BuildWithCulture("{\"state\":\"off\"}"));
            var cultures = JsonNode.Parse(dA)!.AsObject()["cultures"] as JsonArray;
            var lm = cultures is { Count: > 0 } ? cultures[0]!.AsObject()["linguisticMetadata"] : null;
            string branch;
            string? contentType = null;
            if (lm == null) branch = "missing";
            else if (lm is not JsonObject lmObj) branch = "opaque";
            else if (!lmObj.ContainsKey("content") || lmObj["content"] == null) branch = "missing";
            else
            {
                contentType = lmObj["contentType"]?.GetValue<string>();
                branch = lmObj["content"] is JsonObject or JsonArray ? "structured" : "opaque";
                cultureObject = lmObj["content"] is JsonObject;
            }
            Console.WriteLine($"E10-2 culture pair: linguisticMetadata branch = {branch}, contentType = {contentType ?? "(none)"}, content is object = {cultureObject}");
            if (branch == "missing")
                Assert("E10-2 culture pair: the linguistic content reaches the emitted definition", false);
            else
            {
                if (branch == "structured")
                    Assert("E10-2 culture pair: the emitted contentType is json", contentType == "json");
                Assert("E10-2 culture pair: the two authored contents produce different definitions", dA != dB);
            }
        }
        Console.WriteLine($"E10-2 boundary reachability: extendedProperties reached as object = {extObject}, linguisticMetadata reached as object = {cultureObject}; the design's stop-before-green rule applies when both are false");

        Assert("E10-2 version: Definition carries version 3",
            JsonNode.Parse(P.Definition(Build()))!.AsObject()["version"]!.GetValue<int>() == 3);
        static string StripVersion(string definition)
        {
            var o = JsonNode.Parse(definition)!.AsObject();
            o.Remove("version");
            return o.ToJsonString();
        }
        Assert("E10-2 byte control: the frozen transcription carries version 2",
            JsonNode.Parse(BaseDefinition(Build()))!.AsObject()["version"]!.GetValue<int>() == 2);
        Assert("E10-2 byte control: Build() definition unchanged modulo the version token",
            StripVersion(BaseDefinition(Build())) == StripVersion(P.Definition(Build())));
        static Model BuildEnriched()
        {
            var model = Build();
            var role = new ModelRole { Name = "R1" };
            role.TablePermissions.Add(new TablePermission { Table = model.Tables["T"], FilterExpression = "1=1" });
            role.TablePermissions.Add(new TablePermission { Table = model.Tables["Other"], FilterExpression = "1=1" });
            model.Roles.Add(role);
            var perspective = new Perspective { Name = "P1" };
            perspective.PerspectiveTables.Add(new PerspectiveTable { Table = model.Tables["T"] });
            perspective.PerspectiveTables.Add(new PerspectiveTable { Table = model.Tables["Other"] });
            model.Perspectives.Add(perspective);
            model.Relationships.Add(new SingleColumnRelationship
            {
                Name = "Rel1",
                FromColumn = model.Tables["T"].Columns["X"], ToColumn = model.Tables["Other"].Columns["X"],
                FromCardinality = RelationshipEndCardinality.Many, ToCardinality = RelationshipEndCardinality.One
            });
            model.Tables["T"].Annotations.Add(new Annotation { Name = "A1", Value = "v" });
            return model;
        }
        var enriched = BuildEnriched();
        Assert("E10-2 byte control: the enriched model definition is unchanged modulo the version token",
            StripVersion(BaseDefinition(enriched)) == StripVersion(P.Definition(enriched)));

        // Recovery: a stale (version 2) manifest is refused, left byte-identical, and
        // verifies only after regeneration under the current canonicalization.
        var recoveryMarker = new string('e', 64);
        var oldDefinition = BaseDefinition(Build());
        var currentDefinition = P.Definition(Build());
        P.Save(ctx, recoveryMarker, oldDefinition);
        var manifestFiles = Directory.GetFiles(args[0], "synth-manifest-" + recoveryMarker + ".bin",
            SearchOption.AllDirectories);
        Assert("E10-2 recovery: the manifest file is located", manifestFiles.Length == 1);
        var manifestBefore = manifestFiles.Length == 1 ? File.ReadAllBytes(manifestFiles[0]) : Array.Empty<byte>();
        Check("E10-2 recovery: a stale definition is refused",
            () => P.Verify(ctx, new P.Snapshot(recoveryMarker, "", currentDefinition, "v1"), requireCatalog: false),
            "SYNTH_DEFINITION_CHANGED");
        Assert("E10-2 recovery: the manifest bytes are unchanged after the refusal",
            manifestFiles.Length == 1 && File.ReadAllBytes(manifestFiles[0]).SequenceEqual(manifestBefore));
        P.Save(ctx, recoveryMarker, currentDefinition);
        Check("E10-2 recovery: verification passes after regeneration",
            () => P.Verify(ctx, new P.Snapshot(recoveryMarker, "", currentDefinition, "v1"), requireCatalog: false), null);
        P.Save(ctx, recoveryMarker, currentDefinition, "catalog-A");
        Check("E10-2 recovery: the catalog check passes after the catalog save",
            () => P.Verify(ctx, new P.Snapshot(recoveryMarker, "catalog-A", currentDefinition, "v1")), null);

        Console.WriteLine($"{passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
'''


CONSTRUCTION_CHECK_FIXTURES = r'''
using System;
using System.Reflection;
using Microsoft.AnalysisServices.Tabular;
using PbzEngine;
using P = PbzEngine.SyntheticProvenance;

class Fixtures
{
    // TOM creates RowNumber columns internally and the pinned AMO 19.118.3 exposes no
    // public RowNumberColumn constructor, so the fixture builds one through the
    // non-public constructor to exercise Provenance.Verify's RowNumber counting.
    static RowNumberColumn MakeRowNumber(string name)
    {
        try
        {
            var column = (RowNumberColumn)Activator.CreateInstance(typeof(RowNumberColumn),
                BindingFlags.Instance | BindingFlags.NonPublic, null, null, null)!;
            column.Name = name;
            return column;
        }
        catch (Exception ex)
        {
            throw new Exception("MakeRowNumber: RowNumberColumn has no usable non-public constructor in the pinned AMO 19.118.3", ex);
        }
    }

    static Model Build()
    {
        var database = new Database { Name = "Fixture", CompatibilityLevel = 1600 };
        var model = new Model();
        database.Model = model;
        foreach (var name in new[] { "T", "Other", "Private", "LocalDateTable_existing" })
        {
            var table = new Table { Name = name, LineageTag = "tag-" + name };
            if (name == "Private") { table.IsPrivate = true; table.LineageTag = null; }
            table.Columns.Add(new CalculatedTableColumn { Name = "X", SourceColumn = "[X]", DataType = DataType.Int64 });
            table.Partitions.Add(new Partition { Name = "P", Source = new CalculatedPartitionSource {
                Expression = "DATATABLE(\"X\", INTEGER, {{1}})" } });
            model.Tables.Add(table);
        }
        model.Tables["T"].Columns.Add(MakeRowNumber("RowNumber"));
        model.Tables["T"].Measures.Add(new Measure { Name = "M", Expression = "SUM('T'[X])", FormatString = "0" });
        model.Tables["T"].Columns.Add(new CalculatedColumn { Name = "C", Expression = "[X] + 1", DataType = DataType.Int64 });
        var group = new Table { Name = "CG", CalculationGroup = new CalculationGroup() };
        group.Partitions.Add(new Partition { Name = "CG", Source = new CalculationGroupSource() });
        group.CalculationGroup.CalculationItems.Add(new CalculationItem { Name = "Item", Expression = "SELECTEDMEASURE()" });
        model.Tables.Add(group);
        return model;
    }

    static int Main()
    {
        static Model BuildWithCulture(string contentJson)
        {
            var model = Build();
            model.Cultures.Add(new Culture
            {
                Name = "en-US",
                LinguisticMetadata = new LinguisticMetadata { ContentType = ContentType.Json, Content = contentJson }
            });
            return model;
        }
        try
        {
            var dA = P.Definition(BuildWithCulture("{\"state\":\"on\"}"));
            var dB = P.Definition(BuildWithCulture("{\"state\":\"off\"}"));
            Console.WriteLine("E10-2 construction check: OK");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"E10-2 construction check: FAILED {ex.GetType().FullName}: {ex.Message}");
            return 1;
        }
    }
}
'''


def provenance_fixtures() -> int:
    if os.name != "nt" or not shutil.which("dotnet"):
        print("FAIL provenance fixtures require Windows DPAPI, TOM and the .NET 10 SDK")
        return 2
    from xml.sax.saxutils import escape
    try:
        with tempfile.TemporaryDirectory(prefix="pbz-provenance-check-") as check_dir:
            with open(os.path.join(check_dir, "Fixtures.csproj"), "w", encoding="utf-8") as f:
                f.write('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
                        '<TargetFramework>net10.0</TargetFramework><RuntimeIdentifier>win-x64</RuntimeIdentifier>'
                        '</PropertyGroup><ItemGroup><ProjectReference Include="'
                        + escape(os.path.join(SKILL, "engine", "PbzEngine.csproj"))
                        + '" /></ItemGroup></Project>')
            with open(os.path.join(check_dir, "Program.cs"), "w", encoding="utf-8") as f:
                f.write(CONSTRUCTION_CHECK_FIXTURES)
            check = subprocess.run(["dotnet", "run", "--project",
                                    os.path.join(check_dir, "Fixtures.csproj")],
                                   capture_output=True, timeout=300)
            check_out = check.stdout.decode("utf-8", "replace")
            sys.stdout.write(check_out)
            sys.stdout.write(check.stderr.decode("utf-8", "replace"))
            check_ok = (check.returncode == 0
                        and "E10-2 construction check: OK" in check_out.splitlines())
    except subprocess.TimeoutExpired:
        print("E10-2 construction check: FAILED (harness timeout); witness not run")
        return 1
    except OSError as e:
        print(f"E10-2 construction check: FAILED (harness error: {e}); witness not run")
        return 1
    if not check_ok:
        print("E10-2 construction check: FAILED (see output above); witness not run")
        return 1
    with tempfile.TemporaryDirectory(prefix="pbz-provenance-") as tmp:
        with open(os.path.join(tmp, "Fixtures.csproj"), "w", encoding="utf-8") as f:
            f.write('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
                    '<TargetFramework>net10.0</TargetFramework><RuntimeIdentifier>win-x64</RuntimeIdentifier>'
                    '</PropertyGroup><ItemGroup><ProjectReference Include="'
                    + escape(os.path.join(SKILL, "engine", "PbzEngine.csproj"))
                    + '" /></ItemGroup></Project>')
        with open(os.path.join(tmp, "Program.cs"), "w", encoding="utf-8") as f:
            f.write(PROVENANCE_FIXTURES)
        project = os.path.join(tmp, "Fixtures.csproj")
        build = subprocess.run(["dotnet", "build", project],
                               capture_output=True, timeout=300)
        print(f"E10-2 compile probe: build exit {build.returncode}")
        if build.returncode != 0:
            sys.stdout.write(build.stdout.decode("utf-8", "replace"))
            sys.stdout.write(build.stderr.decode("utf-8", "replace"))
            return build.returncode
        print("Provenance fixtures: running built fixture (900s timeout)", flush=True)
        windows = os.name == "nt"
        with tempfile.TemporaryFile(dir=tmp) as log:
            fixture = subprocess.Popen(
                ["dotnet", "run", "--no-build", "--project", project,
                 "--", os.path.join(tmp, "private")],
                stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
                start_new_session=not windows,
            )
            try:
                returncode = fixture.wait(timeout=900)
            except (subprocess.TimeoutExpired, OSError) as exc:
                print(f"FAIL provenance fixture wait (PID {fixture.pid}): {exc}", flush=True)
                tree_killed = False
                try:
                    if windows:
                        killed = subprocess.run(
                            ["taskkill", "/PID", str(fixture.pid), "/T", "/F"],
                            stdout=log, stderr=subprocess.STDOUT, timeout=60,
                        )
                        tree_killed = killed.returncode == 0
                    else:
                        os.killpg(fixture.pid, signal.SIGKILL)
                        tree_killed = True
                except (subprocess.TimeoutExpired, OSError) as kill_error:
                    print(f"FAIL provenance fixture tree termination: {kill_error}")
                for attempt in range(2):
                    if attempt or not tree_killed:
                        try:
                            fixture.kill()
                        except OSError as kill_error:
                            print(f"FAIL provenance fixture termination: {kill_error}")
                    try:
                        fixture.wait(timeout=60)
                        break
                    except (subprocess.TimeoutExpired, OSError) as wait_error:
                        print(f"FAIL provenance fixture reap: {wait_error}")
                log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
                sys.stdout.write(log.read(8192).decode("utf-8", "replace"))
                return 1
            log.seek(0)
            for line in log:
                sys.stdout.write(line.decode("utf-8", "replace"))
            return returncode


def _check_provenance_deadline(check) -> None:
    wrapper = inspect.getsource(provenance_fixtures)
    outer_timeout = int(re.search(
        r'fixture\.wait\(timeout=(\d+)\)',
        wrapper, re.S,
    )[1])
    finish_child = PROVENANCE_FIXTURES.split("void FinishChild(", 1)[1].split("void DisposeChild(", 1)[0]
    dispose_child = PROVENANCE_FIXTURES.split("void DisposeChild(", 1)[1].split("void AssertNoSnapshots(", 1)[0]
    live_owner = PROVENANCE_FIXTURES.split("void LiveOwnerPhase(", 1)[1].split('LiveOwnerPhase("copy")', 1)[0]
    pause_timeout = int(re.search(r"WaitOne\(TimeSpan\.FromSeconds\((\d+)\)\)", live_owner)[1])
    finish_timeout = int(re.search(r"WaitForExit\((\d+)\)", finish_child)[1]) / 1000
    dispose_timeout = sum(map(int, re.findall(r"WaitForExit\((\d+)\)", dispose_child))) / 1000
    # Even one live-owner phase can time out waiting for the peer, then dispose both children.
    phase_budget = pause_timeout + finish_timeout + 2 * dispose_timeout
    check(outer_timeout > phase_budget,
          f"T11-8: provenance fixture timeout {outer_timeout}s must exceed {phase_budget:g}s "
          "for one live-owner phase and child cleanup")


def require_live() -> None:
    from pbz.engine import ENGINE_EXE
    if os.name != "nt" or not ENGINE_EXE.is_file():
        raise RuntimeError("live tests require Windows, a built broker, and Power BI Desktop; refusing to skip")


def generation_reuse_witness(check):
    import datetime as dt
    import random
    from types import SimpleNamespace

    class Pool(list):
        visits = 0

        def __iter__(self):
            self.visits += 1
            return super().__iter__()

    def table(name, names, dtype, *, key=False):
        node = SimpleNamespace(flag=lambda _name: True) if key else None
        return SimpleNamespace(name=name, columns={
            c: SimpleNamespace(name=c, data_type=dtype, calculated=False, node=node, sort_by=None)
            for c in names})

    lo = dt.date(2024, 1, 1)
    pools = SimpleNamespace(lo=lo, hi=lo, values={})
    model = SimpleNamespace(relationships=[])
    labels = table("Labels", ["Label"], "string")
    empty = pools.values["Labels", "Label"] = Pool()
    seed = 314
    result = synth._generate(model, pools, 1000, seed, [labels])
    rng = random.Random(seed)
    alternatives = [f"Label {i}" for i in range(1, 6)]
    assert result == {"Labels": ([("Label", "string")], [[rng.choice(alternatives)] for _ in range(1000)])}
    check(empty.visits == 1, f"A-synth-4 choices built {empty.visits} times, expected 1")
    full = pools.values["Labels", "Label"] = Pool(["filled"] * 1000)
    assert synth._generate(model, pools, 1000, seed, [labels])["Labels"][1] == [["filled"]] * 1000
    check(full.visits == 0, f"A-synth-4 full pool built choices {full.visits} times, expected 0")

    keys = [f"K{i}" for i in range(10)]
    fks = [f"F{i}" for i in range(5)]
    dim, fact = table("Dim", keys, "int64", key=True), table("Fact", fks, "int64")
    model.relationships = [
        SimpleNamespace(from_table="fact", from_column=f, to_table="dIM", to_column=k.lower(), node=None)
        for f, k in zip(fks, keys)
    ]
    with patch.object(synth, "_pk", wraps=synth._pk) as pk:
        result = synth._generate(model, pools, 8, seed, [fact, dim])
    rng = random.Random(seed)
    fk_suffix = [[rng.choice(range(1, 6)) for _ in range(3)] for _ in fks]
    expected = {
        "Dim": ([(k, "int64") for k in keys], [[i] * 10 for i in range(1, 6)]),
        "Fact": ([(f, "int64") for f in fks], [[i] * 5 for i in range(1, 6)] +
                 [list(row) for row in zip(*fk_suffix)]),
    }
    check(json.dumps(result) == json.dumps(expected), "A-synth-4 seeded foreign key output changed")
    check(pk.call_count == 0, f"A-synth-4 _pk called {pk.call_count} times, expected 0")


def main() -> int:
    for arg in sys.argv[1:]:
        if arg.startswith("--t11-3-fault="):
            return _run_t11_3_fault(arg.split("=", 1)[1])
    if "--provenance" in sys.argv:
        return provenance_fixtures()
    if "--live" in sys.argv:
        require_live()
    fails: list[str] = []
    generation_reuse_witness(lambda ok, msg: fails.append(msg) if not ok else None)
    offline(fails)
    if "--live" in sys.argv:
        live(fails)
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
