"""Copying report pages and visuals (`pbz copy page|visual`) on the synthetic parity project: new page,
visual, group, binding, parameter and filter names, remapped interactions and group parents, links to
the copied page retargeted, sync groups kept or made independent, drillthrough and tooltip pages,
group copies across pages with consistent offsets, the integrity checks, a push, and Microsoft's
report validator on a copy of the Desktop-made fixture.

Run: python tests/test_components.py
"""
from __future__ import annotations

import json
import inspect
import hashlib
import os
import shutil
import sys
import tempfile
import types
import subprocess
import time
from pathlib import Path
from unittest import SkipTest, TestCase
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import _junction  # noqa: E402
import canary_scan  # noqa: E402
import test_parity  # noqa: E402
from pbz import author, common, components, filters, mirror, pbircheck, usage, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


_load_count = 0


def load(path):
    global _load_count
    _load_count += 1
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(path, doc):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)


def page_snapshot_witness():
    from pathlib import Path
    from unittest import TestCase

    case = TestCase()

    def literal(value):
        return {"expr": {"Literal": {"Value": f"'{value}'"}}}

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "Synthetic.Report"
        pages = report / "definition" / "pages"
        for i in range(20):
            page = pages / f"P{i}"
            page.mkdir(parents=True)
            (page / "page.json").write_text(json.dumps({"name": page.name, "displayName": f"Page {i}"}),
                                            encoding="utf-8")
        visual = pages / "P0" / "visuals" / "V" / "visual.json"
        visual.parent.mkdir(parents=True)
        body = {"name": "V", "position": {"x": 0, "y": 0, "width": 20, "height": 20}, "visual": {
            "visualContainerObjects": {"visualTooltip": [{"properties": {"section": literal("Page 1")}}]}}}

        def collect():
            loads = []

            def count(load):
                def wrapped(path):
                    if Path(path).name == "page.json":
                        loads.append(Path(path).parent.name)
                    return load(path)
                return wrapped

            with patch.object(pbircheck, "_load_outcome", count(pbircheck._load_outcome)), \
                    patch.object(pbircheck, "_doc", count(pbircheck._doc)):
                findings = pbircheck.run(str(report))
            return findings, loads

        visual.write_text(json.dumps(body), encoding="utf-8")
        no_links, without_link = collect()
        case.assertNotIn("TOOLTIP_PAGE_MISSING", {item["code"] for item in no_links})
        vco = body["visual"]["visualContainerObjects"]
        vco["visualLink"] = [{"properties": {"type": literal("Drillthrough"),
                                             "drillthroughSection": literal("P1")}}]
        visual.write_text(json.dumps(body), encoding="utf-8")
        links, with_link = collect()
        case.assertEqual([item for item in links if item["code"] != "PBIR_LINK_NOT_DRILLTHROUGH"], no_links)
        case.assertEqual([item["message"] for item in links if item["code"] == "PBIR_LINK_NOT_DRILLTHROUGH"],
                         ["drillthrough target P1 is not a drillthrough page"])
        (pages / "P1" / "page.json").unlink()
        (pages / "P2" / "page.json").write_text("{", encoding="utf-8")
        (pages / "P3" / "page.json").write_text("[]", encoding="utf-8")
        invalid, invalid_loads = collect()
        case.assertEqual({item["where"] for item in invalid if item["code"] == "PAGE_JSON_MISSING"},
                         {"definition/pages/P1", "definition/pages/P3"})
        case.assertIn("TOOLTIP_PAGE_MISSING", {item["code"] for item in invalid})
        case.assertEqual([len(loads) for loads in (with_link, without_link, invalid_loads)], [20, 20, 20])
        for loads in (with_link, without_link, invalid_loads):
            case.assertCountEqual(loads, [f"P{i}" for i in range(20)])

def live_validator_lane(check, tmp, required):
    fxroot = os.path.join(tmp, "fxroot")
    st = os.path.join(fxroot, "pbz-workspace")
    shutil.copytree(os.path.join(SKILL, "tests", "fixture"), st)
    fx = types.SimpleNamespace(name="Canary", mirror_report=os.path.join(st, "Canary.Report"),
                               mirror_model=os.path.join(st, "Canary.SemanticModel"))
    fws = types.SimpleNamespace(root=fxroot, mirror=st)
    base = validate.report_author(st, fx, lambda s: s)
    available = validate.validator_ran(base)
    check(validator_gate(base, required), f"required validator cannot run: {base}")
    fdir = os.path.join(fx.mirror_report, "definition", "pages")
    src_pid = next(p for p in sorted(os.listdir(fdir)) if os.path.isdir(os.path.join(fdir, p)))
    fvis = sorted(os.listdir(os.path.join(fdir, src_pid, "visuals")))
    components.copy_page(fws, fx, "Canary Page", "Canary Copy")
    dtp = author.add_page(fws, fx, "Canary Detail", drillthrough=["'Project'[Status]"])
    check(dtp.get("back_button"), "fixture drillthrough page")
    components.copy_page(fws, fx, "Canary Detail", "Canary Detail Copy")
    components.copy_visual(fws, fx, "Canary Page", fvis[0], to_page="Canary Copy")
    # Copy ids need no mapping: this lane requires a clean baseline. Any finding
    # on any source or copied object is a regression, including duplicate findings.
    meaningful = lambda fs: [f for f in fs if f.get("code") not in {"REPORT_SCHEMA_PASSED", "REPORT_SCHEMA_NOT_RUN"}]
    if validate.validator_attempted(base):
        check(not meaningful(base), f"validator baseline must be clean: {base}")
    if available:
        after = validate.report_author(st, fx, lambda s: s)
        check(validate.validator_ran(after), f"validator cannot run after copy: {after}")
        added = validate.diagnostic_counts(meaningful(after)) - validate.diagnostic_counts(meaningful(base))
        check(not added, f"Microsoft's validator rejects the copies: {added}")
        control_path = os.path.join(fdir, src_pid, "page.json")
        control = load(control_path)
        control.pop("displayName")
        save(control_path, control)
        invalid = validate.report_author(st, fx, lambda s: s, schema_only=True)
        check(validator_gate(invalid, required), f"required control validator cannot run: {invalid}")
        check(validate.invalid_control_rejected(invalid, src_pid), f"invalid control missing required displayName diagnostic: {invalid}")
    else:
        print("note: live vendor validation unavailable (required lane fails closed)")


def check_filter_document_reads(check):
    with tempfile.TemporaryDirectory() as tmp:
        ws = common.Workspace(tmp)
        project = common.Project(ws, "Synthetic")
        model = Path(project.mirror_model) / "definition"
        (model / "tables").mkdir(parents=True)
        (model / "tables/Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n", encoding="utf-8")
        definition = Path(project.mirror_report) / "definition"
        paths = ["report.json", "pages/p1/page.json", "pages/p2/page.json",
                 "pages/p1/visuals/v1/visual.json", "pages/p2/visuals/v2/visual.json"]
        for relative in paths:
            path = definition / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}", encoding="utf-8-sig" if relative == "report.json" else "utf-8")
        sibling = definition / paths[-1]
        sibling.write_text('{"filterConfig":{"filters":[{"name":"occupied"}]}}', encoding="utf-8")
        docs = sum(path.name in {"report.json", "page.json", "visual.json"}
                   for path in definition.rglob("*.json"))
        with patch.object(filters, "_id", side_effect=["occupied", "new_filter"]), \
                patch.object(filters, "read_text_checked", wraps=filters.read_text_checked) as read:
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        report = definition / "report.json"
        expected_result = {
            "verb": "filter", "action": "add", "scope": "report", "name": "new_filter",
            "field": "'Sales'[Region]", "type": "Categorical", "condition": "in ('North')",
            "next": "pbz validate, then pbz push --reload (report-only change)",
            "files": [report.relative_to(ws.mirror).as_posix()],
        }
        expected_filter = {
            "name": "new_filter",
            "field": {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Region"}},
            "type": "Categorical",
            "filter": {"Version": 2, "From": [{"Name": "s", "Entity": "Sales", "Type": 0}],
                       "Where": [{"Condition": {"In": {
                           "Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "s"}},
                                                       "Property": "Region"}}],
                           "Values": [[{"Literal": {"Value": "'North'"}}]],
                       }}}]},
            "howCreated": "User",
        }
        expected_doc = {"filterConfig": {"filters": [expected_filter]}}
        golden = (json.dumps(expected_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8-sig")
        check(result == expected_result, f"A-filters-3 exact result and sibling-name collision: {result}")
        check(report.read_bytes() == golden, "A-filters-3 exact report bytes and BOM")
        expected_reads = 2 * docs + 1 if os.name == "nt" else docs + 1
        check(read.call_count == expected_reads,
              f"A-filters-3 definition reads: {read.call_count} (want {expected_reads})")
        actual_paths = [Path(call.args[0]).relative_to(definition).as_posix() for call in read.call_args_list]
        final_reads = actual_paths[docs:]
        check(sorted(actual_paths[:docs]) == sorted(paths) and
              (sorted(final_reads[:-2]) == sorted(paths[1:]) and final_reads[-2:] == ["report.json"] * 2
               if os.name == "nt" else final_reads == ["report.json"]),
              f"A-filters-3 document read paths: {actual_paths}")

        build_filter = filters.build
        intervening_doc = {"marker": "intervening edit", "filterConfig": {"filters": [{"name": "intervening"}]}}
        intervening_text = json.dumps(intervening_doc)

        def build_after_edit(*args, **kwargs):
            report.write_text(intervening_text, encoding="utf-8-sig")
            return build_filter(*args, **kwargs)

        with patch.object(filters, "build", side_effect=build_after_edit), \
                patch.object(filters, "_id", side_effect=["new_filter", "invalid_edit_filter"]):
            report.write_text("{}", encoding="utf-8-sig")
            filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
            intervening_doc["filterConfig"]["filters"].append(expected_filter)
            check(json.loads(report.read_text(encoding="utf-8-sig")) == intervening_doc,
                  "A-filters-3 preserves intervening report content")

            intervening_text = "{"
            try:
                filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
            except json.JSONDecodeError:
                pass
            else:
                check(False, "A-filters-3 invalid intervening report accepted")
            check(report.read_text(encoding="utf-8-sig") == intervening_text,
                  "A-filters-3 invalid intervening report was overwritten")

        sibling_edit = '{"marker":"intervening edit","filterConfig":{"filters":[{"name":"new_filter"}]}}'

        def build_after_sibling_edit(*args, **kwargs):
            sibling.write_text(sibling_edit, encoding="utf-8")
            return build_filter(*args, **kwargs)

        report.write_text("{}", encoding="utf-8-sig")
        with patch.object(filters, "build", side_effect=build_after_sibling_edit), \
                patch.object(filters, "_id", side_effect=["new_filter", "replacement_filter"]):
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "replacement_filter", "A-filters-3 regenerates a collision added during build")
        check(sibling.read_bytes() == sibling_edit.encode("utf-8"), "A-filters-3 preserves intervening sibling bytes")
        check(json.loads(report.read_text(encoding="utf-8-sig")) ==
              {"filterConfig": {"filters": [dict(expected_filter, name="replacement_filter")]}},
              "A-filters-3 writes only the replacement name to avoid a duplicate")

        read_text = filters.read_text_checked
        late_report = {"marker": "edited during sibling reread",
                       "filterConfig": {"filters": [{"name": "target_name"}]}}

        def read_after_target_edit(path, *args, **kwargs):
            result = read_text(path, *args, **kwargs)
            if Path(path) == sibling and result[0] == sibling_edit:
                report.write_text(json.dumps(late_report), encoding="utf-8-sig")
            return result

        report.write_text("{}", encoding="utf-8-sig")
        sibling.write_text("{}", encoding="utf-8")
        with patch.object(filters, "build", side_effect=build_after_sibling_edit), \
                patch.object(filters, "read_text_checked", side_effect=read_after_target_edit), \
                patch.object(filters, "_id", side_effect=["new_filter", "target_name", "replacement_filter"]):
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "replacement_filter", "A-filters-3 avoids a name added during sibling reread")
        late_report["filterConfig"]["filters"].append(dict(expected_filter, name="replacement_filter"))
        check(json.loads(report.read_text(encoding="utf-8-sig")) == late_report,
              "A-filters-3 preserves target content added during sibling reread and appends the filter")

        def build_after_restored_mtime_edit(*args, **kwargs):
            before = sibling.stat()
            sibling.write_text(sibling_edit.replace("new_filter", "mtime_edit"), encoding="utf-8")
            os.utime(sibling, ns=(before.st_atime_ns, before.st_mtime_ns))
            after = sibling.stat()
            if os.name != "nt" and after.st_ctime_ns == before.st_ctime_ns:
                time.sleep(1.01)  # Allow coarse filesystem timestamps to advance.
                os.utime(sibling, ns=(before.st_atime_ns, before.st_mtime_ns))
                after = sibling.stat()
            check((after.st_mtime_ns, after.st_size, after.st_ino) ==
                  (before.st_mtime_ns, before.st_size, before.st_ino),
                  "A-filters-3 sibling edit retains mtime, size and inode")
            if os.name != "nt":
                check(after.st_ctime_ns != before.st_ctime_ns, "A-filters-3 sibling edit changes ctime")
            return build_filter(*args, **kwargs)

        report.write_text("{}", encoding="utf-8-sig")
        with patch.object(filters, "build", side_effect=build_after_restored_mtime_edit), \
                patch.object(filters, "_id", side_effect=["mtime_edit", "replacement_filter"]):
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "replacement_filter", "A-filters-3 regenerates a collision after mtime restoration")
        check(json.loads(sibling.read_text(encoding="utf-8"))["filterConfig"]["filters"] ==
              [{"name": "mtime_edit"}] and json.loads(report.read_text(encoding="utf-8-sig")) ==
              {"filterConfig": {"filters": [dict(expected_filter, name="replacement_filter")]}},
              "A-filters-3 avoids a persisted duplicate after mtime restoration")

        late_report = {"marker": "edited during name regeneration",
                       "filterConfig": {"filters": [{"name": "replacement_filter"}]}}
        candidates = iter(["mtime_edit", "replacement_filter", "final_filter"])

        def id_after_target_edit():
            name = next(candidates)
            if name == "replacement_filter":
                report.write_text(json.dumps(late_report), encoding="utf-8-sig")
            return name

        report.write_text("{}", encoding="utf-8-sig")
        with patch.object(filters, "_id", side_effect=id_after_target_edit):
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "final_filter", "A-filters-3 regenerates a collision added during replacement")
        late_report["filterConfig"]["filters"].append(dict(expected_filter, name="final_filter"))
        check(json.loads(report.read_text(encoding="utf-8-sig")) == late_report,
              "A-filters-3 preserves intervening target content and writes distinct names")

        created = definition / "pages/p3/page.json"
        created_text = '{"filterConfig":{"filters":[{"name":"created_name"}]}}'

        def build_after_sibling_creation(*args, **kwargs):
            created.parent.mkdir()
            created.write_text(created_text, encoding="utf-8")
            return build_filter(*args, **kwargs)

        report.write_text("{}", encoding="utf-8-sig")
        with patch.object(filters, "build", side_effect=build_after_sibling_creation), \
                patch.object(filters, "_id", side_effect=["created_name", "replacement_filter"]):
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "replacement_filter", "A-filters-3 regenerates a collision in a new sibling")
        check(created.read_bytes() == created_text.encode("utf-8"), "A-filters-3 preserves newly created sibling bytes")
        check(json.loads(report.read_text(encoding="utf-8-sig")) ==
              {"filterConfig": {"filters": [dict(expected_filter, name="replacement_filter")]}},
              "A-filters-3 writes the replacement name when a sibling is created")

        def build_after_sibling_deletion(*args, **kwargs):
            created.unlink()
            return build_filter(*args, **kwargs)

        report.write_text("{}", encoding="utf-8-sig")
        with patch.object(filters, "build", side_effect=build_after_sibling_deletion), \
                patch.object(filters, "_id", side_effect=["created_name"]), \
                patch.object(filters, "read_text_checked", wraps=filters.read_text_checked) as read:
            result = filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        check(result["name"] == "created_name", "A-filters-3 ignores names from deleted siblings")
        check(not created.exists(), "A-filters-3 leaves the deleted sibling absent")
        check(sum(Path(call.args[0]) == created for call in read.call_args_list) == 1,
              "A-filters-3 reads the deleted sibling only during preflight")

        report.write_bytes(golden)
        sibling.write_text("{", encoding="utf-8")
        try:
            filters.add(ws, project, "'Sales'[Region]", report=True, values_in=["North"])
        except PbzError as exc:
            expected = sibling.relative_to(ws.mirror).as_posix()
            check((exc.code, exc.detail) == ("REFUSED", expected), f"A-filters-3 bad sibling: {exc}")
        else:
            check(False, "A-filters-3 invalid sibling accepted")


def main() -> int:
    page_snapshot_witness()
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    check_filter_document_reads(check)

    def tree_snapshot():
        # Every file (by content hash) and every directory under the mirror and the real project, so an
        # orphan page or visual directory left by a refused copy shows up even when it is empty.
        snapshot = {}
        for directory in (project.mirror_report, project.mirror_model, project.report_dir, project.model_dir):
            for current, dirs, files in os.walk(directory):
                for name in dirs:
                    snapshot[os.path.relpath(os.path.join(current, name), ws.root)] = "<dir>"
                for name in files:
                    path = os.path.join(current, name)
                    with open(path, "rb") as f:
                        snapshot[os.path.relpath(path, ws.root)] = hashlib.sha256(f.read()).hexdigest()
        return snapshot

    def page_order():
        return load(os.path.join(project.mirror_report, "definition", "pages", "pages.json")).get("pageOrder")

    def refused(fn, *args, code, **kw):
        # Every refused copy must leave the mirror and the project byte-identical: no file changed,
        # added or removed, no orphan page or visual directory, and the page order unchanged.
        before, order = tree_snapshot(), page_order()
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {args[2:]} {kw} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} {e.detail} (want {code})")
        after = tree_snapshot()
        changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        check(not changed, f"refused {fn.__name__} {args[2:]} {kw} changed files: {changed}")
        check(page_order() == order, f"refused {fn.__name__} {args[2:]} {kw} changed the page order")

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzcomp-"); tmp = tmp_obj.name
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    mirror.pull(ws, project)
    real_author = validate.report_author
    pdir = os.path.join(project.mirror_report, "definition", "pages")
    vpath = lambda pid, vid: os.path.join(pdir, pid, "visuals", vid, "visual.json")  # noqa: E731

    # ---------------------------------------------------------------- enrich the source page
    group = {"$schema": load(vpath("p1", "v_card"))["$schema"], "name": "g_kpis",
             "position": {"x": 600, "y": 400, "z": 5000, "width": 400, "height": 150, "tabOrder": 5000},
             "visualGroup": {"displayName": "KPIs", "groupMode": "ScaleMode"}}
    os.makedirs(os.path.dirname(vpath("p1", "g_kpis")))
    save(vpath("p1", "g_kpis"), group)
    for vid, x in (("v_card", 610), ("v_rm", 810)):
        d = load(vpath("p1", vid))
        d["parentGroupName"] = "g_kpis"
        d["position"].update(x=x, y=410)
        save(vpath("p1", vid), d)
    d = load(vpath("p1", "v_slicer"))
    d["visual"]["syncGroup"] = {"groupName": "period", "fieldChanges": True, "filterChanges": True}
    save(vpath("p1", "v_slicer"), d)
    filters.interaction(ws, project, "Overview", "v_bar", "v_param", "highlight")
    filters.add(ws, project, "[Total Sales]", page="Overview", visual="v_param", where=["> 0"])
    author.link(ws, project, "Overview", "v_btn", to_page="Overview")  # a self-reference
    dt = author.add_page(ws, project, "Detail", drillthrough=["'Customer'[Segment]"])
    check(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"], "enriched fixture fails checks")

    # ---------------------------------------------------------------- copy a page
    before_names = filters._all_filter_names(project)
    r = components.copy_page(ws, project, "Overview", "Overview Copy")
    new = r["id"]
    meta = load(os.path.join(pdir, "pages.json"))
    check(meta["pageOrder"][meta["pageOrder"].index("p1") + 1] == new, f"copy not inserted after the source: {meta['pageOrder']}")
    src_v = sorted(os.listdir(os.path.join(pdir, "p1", "visuals")))
    dst_v = sorted(os.listdir(os.path.join(pdir, new, "visuals")))
    check(len(src_v) == len(dst_v) == r["visuals"] and not set(src_v) & set(dst_v), f"visual names: {src_v} {dst_v}")
    cp = load(os.path.join(pdir, new, "page.json"))
    check(cp["name"] == new and cp["displayName"] == "Overview Copy", "page identity")
    check({f["name"] for f in cp["filterConfig"]["filters"]}.isdisjoint(before_names), "page filters kept their names")
    names = []
    for root_, _d, fs in os.walk(os.path.join(project.mirror_report, "definition")):
        for f in fs:
            if f in ("page.json", "visual.json", "report.json"):
                names += [x["name"] for x in (load(os.path.join(root_, f)).get("filterConfig") or {}).get("filters", [])]
    check(len(names) == len(set(names)), f"filter names not unique across the report: {names}")
    copy_load_start = _load_count
    docs = {v: load(vpath(new, v)) for v in dst_v}
    copies = {doc.get("visual", {}).get("visualType", "group"): v for v, doc in docs.items()}
    gid = next(v for v, doc in docs.items() if "visualGroup" in doc)
    kids = [v for v, doc in docs.items() if doc.get("parentGroupName") == gid]
    check(len(kids) == 2, f"group children not re-parented: {kids}")
    inter = cp.get("visualInteractions") or []
    check(len(inter) == 1 and inter[0]["source"] in dst_v and inter[0]["target"] in dst_v
          and inter[0]["type"] == "HighlightFilter", f"interactions: {inter}")
    btn = docs[copies["actionButton"]]
    nav = btn["visual"]["visualContainerObjects"]["visualLink"][0]["properties"]["navigationSection"]["expr"]["Literal"]["Value"]
    check(nav == f"'{new}'" and r.get("links_to_copy") == 1, f"self link not retargeted: {nav} {r}")
    copy_loads_before_source = _load_count - copy_load_start
    orig = load(vpath("p1", "v_btn"))["visual"]["visualContainerObjects"]["visualLink"][0]["properties"]["navigationSection"]
    check(orig["expr"]["Literal"]["Value"] == "'p1'", "the original's link changed")
    copy_load_resume = _load_count
    sl = docs[copies["slicer"]]
    check(sl["visual"]["syncGroup"]["groupName"] == "period" and "kept" in r.get("sync_groups", ""), f"sync group kept: {r}")
    tb = docs[copies["tableEx"]]
    check(tb["filterConfig"]["filters"][0]["name"] not in before_names, "visual filter kept its name")
    copy_loads = copy_loads_before_source + _load_count - copy_load_resume
    check(copy_loads == len(dst_v),
          f"T40-8 copy-page loads: {copy_loads} (want {len(dst_v)}, group at {dst_v.index(gid) + 1})")
    check(any("bookmarks are not copied" in n for n in r["notes"]), f"notes: {r}")
    r2 = components.copy_page(ws, project, "Overview", "Overview Solo", independent_slicers=True, after="Detail")
    solo_order = os.listdir(os.path.join(pdir, r2["id"], "visuals"))
    solo_load_start = _load_count
    for v in solo_order:
        candidate = load(vpath(r2["id"], v))
        if candidate.get("visual", {}).get("visualType") == "slicer":
            sl2 = candidate
            break
    else:
        raise StopIteration
    solo_loads = _load_count - solo_load_start
    solo_expected = solo_order.index(sl2["name"]) + 1
    check(solo_loads == solo_expected, f"T40-8 slicer loads: {solo_loads} (want {solo_expected})")
    meta = load(os.path.join(pdir, "pages.json"))
    check(sl2["visual"]["syncGroup"]["groupName"] != "period" and meta["pageOrder"][meta["pageOrder"].index(dt["id"]) + 1] == r2["id"],
          f"independent slicers / after: {sl2['visual']['syncGroup']}")

    # ---------------------------------------------------------------- drillthrough and tooltip pages
    r3 = components.copy_page(ws, project, "Detail", "Detail Copy")
    src_pj, dst_pj = load(os.path.join(pdir, dt["id"], "page.json")), load(os.path.join(pdir, r3["id"], "page.json"))
    par, flt = dst_pj["pageBinding"]["parameters"][0], dst_pj["filterConfig"]["filters"][0]
    check(dst_pj["pageBinding"]["name"] != src_pj["pageBinding"]["name"] and par["name"] != src_pj["pageBinding"]["parameters"][0]["name"]
          and par["boundFilter"] == flt["name"] != src_pj["filterConfig"]["filters"][0]["name"]
          and flt["howCreated"] == "Drillthrough" and r3.get("binding") == "Drillthrough", f"drillthrough copy: {dst_pj}")
    r4 = components.copy_page(ws, project, "Tip", "Tip Copy")
    tp = load(os.path.join(pdir, r4["id"], "page.json"))
    check(tp["pageBinding"]["type"] == "Tooltip" and tp["pageBinding"]["name"] != "tt", f"tooltip copy: {tp}")
    refused(components.copy_page, ws, project, "Overview", "Detail", code="NAME_TAKEN")
    refused(components.copy_page, ws, project, "Nowhere", "X", code="NOT_FOUND")
    refused(components.copy_page, ws, project, "Overview", "Bad «lit#1»", code="BAD_REQUEST")

    # ---------------------------------------------------------------- copy visuals and groups
    v = components.copy_visual(ws, project, "Overview", "v_card")
    vc = load(vpath("p1", v["id"]))
    check("parentGroupName" not in vc and v["placement"] == "free_spot" and v.get("note"), f"grouped visual copied top-level: {v}")
    g = components.copy_visual(ws, project, "Overview", "g_kpis", to_page="Old Page")
    gdir = os.path.join(pdir, "p2", "visuals")
    gdoc = load(os.path.join(gdir, g["id"], "visual.json"))
    group_entries = os.listdir(gdir)
    group_load_start = _load_count
    ch = []
    for x in group_entries:
        candidate = load(os.path.join(gdir, x, "visual.json"))
        if candidate.get("parentGroupName") == g["id"]:
            ch.append(candidate)
    group_loads = _load_count - group_load_start
    group_expected = len(group_entries)
    check(group_loads == group_expected, f"T40-8 group loads: {group_loads} (want {group_expected})")
    offs = sorted((c["position"]["x"] - gdoc["position"]["x"], c["position"]["y"] - gdoc["position"]["y"]) for c in ch)
    check(g["copied"] == 3 and len(ch) == 2 and offs == [(10.0, 10.0), (210.0, 10.0)], f"group copy offsets: {g} {offs}")
    p = components.copy_visual(ws, project, "Overview", "v_bar", pos="20,500,300,200")
    check(p["box"] == [20, 500, 300, 200] and p["placement"] == "given", f"copy at position: {p}")
    refused(components.copy_visual, ws, project, "Overview", "zz", code="NOT_FOUND")
    refused(components.copy_visual, ws, project, "Overview", "v_bar", pos="1,2,3", code="BAD_REQUEST")
    refused(components.copy_visual, ws, project, "Overview", "g_kpis", pos="1,2,3,4", code="BAD_REQUEST")

    errs = [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"]
    check(not errs, f"copies fail the integrity checks: {errs}")
    check(not [f for f in validate.run_mirror(ws, project) if f["severity"] == "error"], "copies fail mirror validation")
    gr = usage.build(ws, project)
    check(len([u for us in gr.usages.values() for u in us if u.page == "Overview Copy"]) > 0, "usage graph does not see the copy")

    def project_snapshot():
        snapshot = {}
        for directory in (project.report_dir, project.model_dir):
            for current, _dirs, files in os.walk(directory):
                for name in files:
                    path = os.path.join(current, name)
                    with open(path, "rb") as f:
                        snapshot[os.path.relpath(path, ws.root)] = hashlib.sha256(f.read()).hexdigest()
        return snapshot

    before_push = project_snapshot()
    res = mirror.push(ws, project)
    perr = [f for f in res.get("findings", []) if f["severity"] == "error"]
    if os.path.exists(validate.REPORT_AUTHOR):
        check(res["result"] == "INVALID", f"Parity push should be invalid: {res.get('result')}")
        check(bool(perr) and all(f.get("code") == "PBIR" for f in perr), f"Parity push requires vendor errors: {perr}")
        check(project_snapshot() == before_push, "invalid Parity push changed the real project")
    else:
        check(res["result"] == "PUSHED" and not perr, f"push: {res.get('result')} {perr}")

    validate.report_author = real_author
    required = "--require-validator" in sys.argv
    live_validator_lane(check, tmp, required)

    # Independent real workspace: prove a valid Canary edit survives a staged push.
    canary_root = os.path.join(tmp, "canary-push")
    shutil.copytree(os.path.join(SKILL, "tests", "fixture"), canary_root)
    ws2 = common.Workspace(canary_root)
    ws2.private = os.path.join(tmp, "canary-private")
    cproject = ws2.project()
    mirror.pull(ws2, cproject)
    canary_base = validate.report_author(ws2.mirror, cproject, lambda s: s)
    canary_available = validate.validator_ran(canary_base)
    if required:
        check(validator_gate(canary_base, True), f"required Canary push validator cannot run: {canary_base}")
    canary_pages = os.path.join(cproject.mirror_report, "definition", "pages")
    canary_pid = next(p for p in sorted(os.listdir(canary_pages)) if os.path.isdir(os.path.join(canary_pages, p)))
    canary_page_path = os.path.join(canary_pages, canary_pid, "page.json")
    canary_page = load(canary_page_path)
    canary_name = "Canary Page Renamed"
    canary_page["displayName"] = canary_name
    save(canary_page_path, canary_page)
    staged_findings = []
    real_run_stage = validate.run_stage

    def capture_run_stage(*args, **kwargs):
        findings = real_run_stage(*args, **kwargs)
        staged_findings.extend(findings)
        return findings

    with patch.object(validate, "run_stage", side_effect=capture_run_stage):
        res = mirror.push(ws2, cproject)
    check(res["result"] == "PUSHED", f"Canary push: {res}")
    real_canary_page = os.path.join(cproject.report_dir, "definition", "pages", canary_pid, "page.json")
    check(load(real_canary_page)["displayName"] == canary_name, "Canary push did not update the real page")
    if canary_available:
        check(any(f.get("code") == "REPORT_SCHEMA_PASSED" for f in staged_findings),
              f"Canary push did not run schema validation: {staged_findings}")
    # ---------------------------------------------------------------- PKG-T1-02: geometry and bookmark gating
    # A-components-1: non-finite or overflowing geometry must refuse before any write.
    pages_dir = os.path.join(project.mirror_report, "definition", "pages")

    def visual_files():
        out = {}
        for cur, _d, fs in os.walk(pages_dir):
            for f in fs:
                p = os.path.join(cur, f)
                with open(p, "rb") as h:
                    out[os.path.relpath(p, pages_dir)] = h.read()
        return out

    def refused_gate(fn, *args, **kw):
        # Like refused(), but a non-PbzError escape (the base raises ValueError or
        # OverflowError after committing) is a failed check, not a crashed suite.
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} {kw} should fail with BAD_REQUEST")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"{fn.__name__}: {e.code} {e.detail} (want BAD_REQUEST)")
        except Exception as e:  # noqa: BLE001
            check(False, f"{fn.__name__} {kw} raised {type(e).__name__} instead of a BAD_REQUEST refusal: {e}")

    # Each case snapshots the page tree (paths and contents) immediately before its
    # own call, so one case's residue can never make a later case red.
    snap = visual_files()
    refused_gate(components.copy_visual, ws, project, "Overview", "v_card", pos="nan,0")
    check(visual_files() == snap, "copy_visual with --pos nan,0 wrote files before refusing")
    snap = visual_files()
    refused_gate(components.copy_visual, ws, project, "Overview", "v_card", pos="inf,0,300,200")
    check(visual_files() == snap, "copy_visual with --pos inf wrote files before refusing")
    card_path = vpath("p1", "v_card")
    card = load(card_path)
    orig_pos = dict(card["position"])
    card["position"]["width"] = float("inf")
    save(card_path, card)
    snap = visual_files()
    refused_gate(components.copy_visual, ws, project, "Overview", "v_card")
    check(visual_files() == snap, "copy_visual with a stored infinite width wrote files before refusing")
    card["position"] = dict(orig_pos, x=-1e308)
    save(card_path, card)
    snap = visual_files()
    refused_gate(components.copy_visual, ws, project, "Overview", "v_card", pos="1e308,0")
    check(visual_files() == snap, "copy_visual with an overflowing shift wrote files before refusing")
    card["position"] = orig_pos
    save(card_path, card)

    # A-components-2: bookmark inspection must not raise after (or before) the copy commits.
    bdir = os.path.join(project.mirror_report, "definition", "bookmarks")
    os.makedirs(bdir, exist_ok=True)
    with open(os.path.join(bdir, "Good.bookmark.json"), "w", encoding="utf-8") as f:
        json.dump({"explorationState": {"activeSection": "p1", "sections": {}}}, f)
    with open(os.path.join(bdir, "Bad.bookmark.json"), "w", encoding="utf-8") as f:
        f.write("[1, 2, 3]\n")
    os.makedirs(os.path.join(bdir, "Dir.bookmark.json"), exist_ok=True)
    try:
        rb = components.copy_page(ws, project, "Overview", "Bookmark Copy")
        check(any("bookmarks are not copied (3 on the source page)" in n for n in rb["notes"]),
              f"copy_page with malformed bookmarks: notes {rb.get('notes')}")
    except Exception as e:  # noqa: BLE001 - the base raises AttributeError/OSError after committing
        check(False, f"copy_page raised on malformed bookmarks after committing: {type(e).__name__} {e}")

    # ---------------------------------------------------------------- PKG-T2-31 A-components-3: independent slicer groups
    independent_group_name = getattr(components, "_independent_group_name", None)
    check(callable(independent_group_name), "components._independent_group_name is missing or not callable")
    if callable(independent_group_name):
        base_group = "period_abcd1234"
        for existing, expected in ((set(), base_group), ({base_group}, base_group + "_2"),
                                   ({base_group, base_group + "_2"}, base_group + "_3")):
            taken = existing.copy()
            try:
                result = independent_group_name("period", "abcd1234page0001", taken)
                check(result == expected, f"independent group name: got {result!r}, want {expected!r}")
                check(taken == existing | {expected}, f"independent group name did not reserve {expected!r}: {taken}")
            except Exception as e:  # noqa: BLE001
                check(False, f"independent group name raised {type(e).__name__}: {e}")

    def save_slicer(pid, vid, group_name):
        doc = load(vpath("p1", "v_slicer"))
        doc["name"] = vid
        doc["visual"]["syncGroup"]["groupName"] = group_name
        os.makedirs(os.path.dirname(vpath(pid, vid)), exist_ok=True)
        save(vpath(pid, vid), doc)

    def group_name(pid, vid):
        return load(vpath(pid, vid)).get("visual", {}).get("syncGroup", {}).get("groupName")

    def copied_groups(pid):
        return sorted(name for vid in os.listdir(os.path.join(pdir, pid, "visuals"))
                      if (name := group_name(pid, vid)) is not None)

    def copy_with_ids(name, pid, visual_prefix):
        def ids():
            yield pid
            for index in range(1, 100):
                yield f"{visual_prefix}{index:05d}x"

        with patch.object(components.author, "_id", side_effect=ids()):
            return components.copy_page(ws, project, "Overview", name, independent_slicers=True)

    try:
        save_slicer("p1", "v_slicer2", "period")
        save_slicer("p1", "v_slicer3", "region")
        save_slicer(dt["id"], "v_collision", "period_abcd1234")
        collision = copy_with_ids("Collision Copy", "abcd1234page0001", "vis")
        groups = copied_groups(collision["id"])
        check(groups == ["period_abcd1234_2", "period_abcd1234_2", "region_abcd1234"],
              f"Collision Copy sync groups: got {groups}, want two period_abcd1234_2 and one region_abcd1234")
        check([group_name("p1", vid) for vid in ("v_slicer", "v_slicer2", "v_slicer3")]
              == ["period", "period", "region"], "Collision Copy changed source sync groups")
        check(group_name(dt["id"], "v_collision") == "period_abcd1234",
              "Collision Copy changed the Detail sync group")
    except Exception as e:  # noqa: BLE001
        check(False, f"Collision Copy raised {type(e).__name__}: {e}")

    bad_visual = vpath(dt["id"], "v_bad")
    nondict_visual = vpath(dt["id"], "v_nondict")
    dir_visual = vpath(dt["id"], "v_dir")
    try:
        os.makedirs(os.path.dirname(bad_visual))
        with open(bad_visual, "w", encoding="utf-8") as f:
            f.write("{not json")
        os.makedirs(os.path.dirname(nondict_visual))
        with open(nondict_visual, "w", encoding="utf-8") as f:
            f.write("[]")
        os.makedirs(dir_visual)
        collected = components._sync_group_names(pdir)
        check('period_abcd1234' in collected, f'collector with non-dict visual.json: {sorted(collected)}')
        shutil.rmtree(os.path.dirname(nondict_visual))
        malformed = copy_with_ids("Malformed Visual Copy", "wxyz9876page0001", "guardvis")
        groups = copied_groups(malformed["id"])
        check(groups == ["period_wxyz9876", "period_wxyz9876", "region_wxyz9876"],
              f"Malformed Visual Copy sync groups: {groups}")
    except Exception as e:  # noqa: BLE001
        check(False, f"Malformed Visual Copy raised {type(e).__name__}: {e}")
    finally:
        for path in (bad_visual, nondict_visual, dir_visual):
            if os.path.isdir(os.path.dirname(path)):
                shutil.rmtree(os.path.dirname(path))

    linked_visual = os.path.dirname(vpath(dt["id"], "v_link"))
    try:
        outside_visual = os.path.join(tmp, "outside-visual")
        os.makedirs(outside_visual)
        save(os.path.join(outside_visual, "visual.json"), load(vpath("p1", "v_slicer")))
        try:
            os.symlink(outside_visual, linked_visual, target_is_directory=True)
        except OSError:
            from _junction import make_junction

            if not make_junction(None, linked_visual, outside_visual):
                raise
        components.copy_page(ws, project, "Overview", "Symlink Guard Copy", independent_slicers=True)
        check(False, "Symlink Guard Copy should fail with UNSAFE_PATH")
    except PbzError as e:
        check(e.code == "UNSAFE_PATH", f"Symlink Guard Copy: {e.code} {e.detail} (want UNSAFE_PATH)")
    except Exception as e:  # noqa: BLE001
        check(False, f"Symlink Guard Copy raised {type(e).__name__}: {e}")
    finally:
        if os.path.islink(linked_visual):
            os.unlink(linked_visual)
        elif os.path.lexists(linked_visual):
            os.rmdir(linked_visual)

    dangling_page = os.path.join(pdir, "p_dangle")
    dangling_visuals = os.path.join(dangling_page, "visuals")
    try:
        os.makedirs(dangling_page)
        try:
            os.symlink(os.path.join(tmp, "missing-visuals-target"), dangling_visuals, target_is_directory=True)
        except OSError:
            # A junction cannot dangle, so this fallback pins linked-visuals refusal.
            # The symlink path pins the dangling case.
            from _junction import make_junction

            if not make_junction(None, dangling_visuals, outside_visual):
                raise
        try:
            components._sync_group_names(pdir)
            check(False, 'collector should refuse dangling visuals link')
        except PbzError as e:
            check(e.code == 'UNSAFE_PATH', f'collector dangling visuals link: {e.code} {e.detail} (want UNSAFE_PATH)')
        components.copy_page(ws, project, "Overview", "Dangling Guard Copy", independent_slicers=True)
        check(False, "Dangling Guard Copy should fail with UNSAFE_PATH")
    except PbzError as e:
        check(e.code == "UNSAFE_PATH", f"Dangling Guard Copy: {e.code} {e.detail} (want UNSAFE_PATH)")
    except Exception as e:  # noqa: BLE001
        check(False, f"Dangling Guard Copy raised {type(e).__name__}: {e}")
    finally:
        if os.path.islink(dangling_visuals):
            os.unlink(dangling_visuals)
        elif os.path.lexists(dangling_visuals):
            os.rmdir(dangling_visuals)
        if os.path.isdir(dangling_page):
            os.rmdir(dangling_page)

    filelink_page = os.path.join(pdir, "p_filelink")
    filelink_visuals = os.path.join(filelink_page, "visuals")
    filelink_target = os.path.join(tmp, "visuals-file-target")
    try:
        os.makedirs(filelink_page)
        with open(filelink_target, "w", encoding="utf-8") as f:
            f.write("visuals file target")
        try:
            os.symlink(filelink_target, filelink_visuals)
        except OSError:
            print('SKIP symlink-to-file guard: symlink creation unavailable (junction cannot target a file)')
        else:
            try:
                components._sync_group_names(pdir)
                check(False, 'collector symlink-to-file visuals link should fail with UNSAFE_PATH')
            except PbzError as e:
                check(e.code == 'UNSAFE_PATH',
                      f'collector symlink-to-file visuals link: {e.code} {e.detail} (want UNSAFE_PATH)')
            except Exception as e:  # noqa: BLE001
                check(False, f'collector symlink-to-file visuals link raised {type(e).__name__}: {e}')
    finally:
        if os.path.islink(filelink_visuals):
            os.unlink(filelink_visuals)
        elif os.path.lexists(filelink_visuals):
            os.rmdir(filelink_visuals)
        if os.path.isdir(filelink_page):
            os.rmdir(filelink_page)

    try:
        shared = components.copy_page(ws, project, "Overview", "Shared Slicer Copy", independent_slicers=False)
        groups = copied_groups(shared["id"])
        check(groups == ["period", "period", "region"], f"Shared Slicer Copy sync groups: {groups}")
    except Exception as e:  # noqa: BLE001
        check(False, f"Shared Slicer Copy raised {type(e).__name__}: {e}")

    comparison_checks(check)

    if fails:
        print("\n".join("FAIL " + f for f in fails))
        return 1
    print("ok")
    return 0


def validator_gate(findings, required):
    return not required or (validate.validator_attempted(findings)
                            and not any(f.get("code") == "REPORT_SCHEMA_NOT_RUN" for f in findings))


def comparison_checks(check):
    check(callable(globals().get("live_validator_lane")), "T40-7 live-validator helper missing")
    suite_call = "main" + "()"
    check(suite_call not in inspect.getsource(comparison_checks), "T40-7 nested suite invocation")
    finding = {"severity": "error", "code": "SCHEMA", "where": "a/page.json", "message": "x" * 201}
    check(bool(validate.diagnostic_counts([finding, finding]) - validate.diagnostic_counts([finding])),
          "duplicate diagnostic disappeared")
    for sibling in ({**finding, "where": "b/page.json"}, {**finding, "message": "x" * 200 + "different"}):
        check(len(validate.diagnostic_counts([finding, sibling])) == 2, "full diagnostics collided")
    expected = {"severity": "error", "code": "PBIR", "where": "definition/pages/control/page.json",
                "message": "must have required property 'displayName'"}
    check(validate.invalid_control_rejected([expected], "control"), "expected control diagnostic rejected")
    A = {"severity": "error", "code": "PBIR", "where": "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\pbzcomp-r7w0dit7\\fxroot\\pbz-workspace\\Canary.Report\\definition\\pages\\530d248092b44ccf9450\\page.json", "message": "page.json missing \"displayName\": C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\pbzcomp-r7w0dit7\\fxroot\\pbz-workspace\\Canary.Report\\definition\\pages\\530d248092b44ccf9450\\page.json"}
    B = {"severity": "error", "code": "PBIR", "where": "/", "message": "Schema validation: / must have required property 'displayName': C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\pbzcomp-r7w0dit7\\fxroot\\pbz-workspace\\Canary.Report\\definition\\pages\\530d248092b44ccf9450\\page.json"}
    check(validate.invalid_control_rejected([A, B], "530d248092b44ccf9450"), "split vendor control diagnostics rejected")
    check(not validate.invalid_control_rejected([A], "530d248092b44ccf9450"), "path diagnostic alone accepted as control")
    check(not validate.invalid_control_rejected([B], "530d248092b44ccf9450"), "required property diagnostic alone accepted as control")
    check(validate.invalid_control_rejected([{**expected, "where": expected["where"].replace("/", "\\")}], "control"),
          "Windows control path rejected")
    check(not validate.invalid_control_rejected([{**expected, "where": expected["where"] + ".bak"}], "control"),
          "backup accepted as exact control file")
    check(validate.validator_attempted([expected]), "dirty validator baseline treated as unavailable")
    check(validator_gate([expected], True), "schema diagnostic failed availability gate")
    check(not validate.validator_attempted([]), "empty validator findings counted as attempted")
    check(not validate.invalid_control_rejected([{**expected, "message": "unrelated failure"}], "control"),
          "unrelated diagnostic accepted as control")
    for code in ("REPORT_VALIDATOR_MISSING", "REPORT_VALIDATOR_FAILED", "REPORT_VALIDATOR_RESPONSE"):
        findings = [{"severity": "error", "code": code}]
        check(not validate.validator_ran(findings), f"{code} counted as a run")
        check(not validate.validator_attempted(findings), f"{code} counted as attempted")
        check(not validate.invalid_control_rejected(findings + [expected], "control"), "crash accepted as invalid control")
    check(not validate.invalid_control_rejected([expected], "other"), "another page accepted as control")
    check(not validator_gate([], True), "empty findings passed required gate")
    for code in ("REPORT_VALIDATOR_MISSING", "REPORT_VALIDATOR_FAILED", "REPORT_SCHEMA_NOT_RUN"):
        check(not validator_gate([{"code": code}], True), f"required gate accepted {code}")
        check(validator_gate([{"code": code}], False), "optional gate failed")
    check(validator_gate([{"code": "REPORT_SCHEMA_PASSED"}], True), "schema-passed gate failed")
    check(not validator_gate([{"code": "REPORT_SCHEMA_PASSED"}, {"code": "REPORT_VALIDATOR_FAILED"}], True),
          "failure overrode gate incorrectly")
    project = types.SimpleNamespace(name="Canary")
    with patch.object(validate.os.path, "isdir", return_value=True), patch.object(validate.os.path, "exists", return_value=False):
        check(not validate.validator_ran(validate.report_author("unused", project, lambda s: s)), "missing validator passed")
        with patch.object(validate, "REPORT_AUTHOR", "missing-validator-binary"):
            findings = validate.report_author("unused", project, lambda s: s, schema_only=True)
        check([f["code"] for f in findings] == ["REPORT_VALIDATOR_FAILED"], "schema-only missing validator did not fail")
    for error in (OSError("crash"), subprocess.TimeoutExpired("validator", 600)):
        with patch.object(validate.os.path, "isdir", return_value=True), \
                patch.object(validate.os.path, "exists", return_value=True), \
                patch.object(validate.subprocess, "run", side_effect=error) as run:
            findings = validate.report_author("unused", project, lambda s: s)
            check(not validate.validator_ran(findings), "crash or timeout passed")
            check(run.call_count == 2, "both validator attempts must run")
            check([f["code"] for f in findings] == ["REPORT_VALIDATOR_FAILED"], "wrong crash finding")
    offline = types.SimpleNamespace(stdout=b'{"data":{"result":"succeeded"}}', returncode=0)
    errors = (OSError("crash"), subprocess.TimeoutExpired("validator", 600),
              types.SimpleNamespace(stdout=b'{"error":"schema unavailable"}', returncode=1),
              types.SimpleNamespace(stdout=b'not json', returncode=1))
    for error in errors:
        for schema_only in (False, True):
            with patch.object(validate.os.path, "isdir", return_value=True), \
                    patch.object(validate, "REPORT_AUTHOR", "validator"), \
                    patch.object(validate.os.path, "exists", return_value=True), \
                    patch.object(validate.subprocess, "run", side_effect=[error, offline]) as run:
                findings = validate.report_author("unused", project, lambda s: s, schema_only=schema_only)
                expected_code = "REPORT_VALIDATOR_FAILED" if schema_only else "REPORT_SCHEMA_NOT_RUN"
                check([f["code"] for f in findings] == [expected_code], "wrong schema-only/fallback findings")
                check(run.call_count == (1 if schema_only else 2), "wrong schema-only/fallback attempts")

    schema_availability_checks(check)

    # Exercise the live lane: optional availability must not skip control rejection
    # once a clean baseline and copy have run.
    def report_author(_root, _project, _redact, **kwargs):
        return [{"code": "REPORT_VALIDATOR_FAILED", "severity": "error"}] if kwargs.get("schema_only") else [
            {"code": "REPORT_SCHEMA_PASSED", "severity": "info"}]

    failures = []

    def record(cond, msg):
        if not cond:
            failures.append(f"FAIL {msg}")

    with tempfile.TemporaryDirectory(prefix="pbzcomp-scenario-") as scenario, \
            patch.object(validate, "report_author", side_effect=report_author) as runner:
        live_validator_lane(record, scenario, required=False)
    check(any(msg.startswith("FAIL invalid control missing required displayName diagnostic:") for msg in failures),
          "optional failed control escaped the live lane rejection assertion")
    check(any(call.kwargs.get("schema_only") for call in runner.call_args_list), "live lane never ran schema-only control")


def schema_availability_checks(check):
    # PKG-N-04: unavailable declared report schema is recorded distinctly
    # from malformed JSON and from a real violation, never as a pass.
    from pbz import tmdl as _tmdl
    url = ("https://developer.microsoft.com/json-schemas/fabric/item/report/"
           "definition/report/%s/schema.json")
    project = types.SimpleNamespace(name="Canary")
    clean = types.SimpleNamespace(stdout=b'{"data":{"result":"succeeded"}}', returncode=0)
    top_error = types.SimpleNamespace(stdout=b'{"error":"schema unavailable"}', returncode=1)

    def stage_with(report_bytes):
        tmp = tempfile.TemporaryDirectory(prefix="pbzn04-")
        rdir = os.path.join(tmp.name, "Canary.Report", "definition")
        os.makedirs(rdir)
        if report_bytes is not None:
            with open(os.path.join(rdir, "report.json"), "wb") as f:
                f.write(report_bytes)
        return tmp

    def declared(version):
        return json.dumps({"$schema": url % version}).encode()

    def run(report_bytes, side_effect, schema_only=False, scrub=lambda s: s):
        tmp = stage_with(report_bytes)
        try:
            with patch.object(validate, "REPORT_AUTHOR", "validator"), \
                    patch.object(validate.os.path, "exists", return_value=True), \
                    patch.object(validate.subprocess, "run", side_effect=side_effect) as runner:
                findings = validate.report_author(tmp.name, project, scrub,
                                                  schema_only=schema_only)
            return findings, runner.call_count
        finally:
            tmp.cleanup()

    def expect(name, report_bytes, side_effect, codes, severities, attempts,
               ran, attempted, schema_only=False, scrub=lambda s: s):
        findings, calls = run(report_bytes, side_effect, schema_only, scrub)
        check([f["code"] for f in findings] == codes,
              f"N04 {name}: codes {[f['code'] for f in findings]} != {codes}")
        check([f["severity"] for f in findings] == severities,
              f"N04 {name}: severities {[f['severity'] for f in findings]} != {severities}")
        check(calls == attempts, f"N04 {name}: attempts {calls} != {attempts}")
        check(validate.validator_ran(findings) is ran, f"N04 {name}: validator_ran")
        check(validate.validator_attempted(findings) is attempted,
              f"N04 {name}: validator_attempted")
        return findings

    unavail = "REPORT_SCHEMA_UNAVAILABLE"
    not_run = "REPORT_SCHEMA_NOT_RUN"
    failed = "REPORT_VALIDATOR_FAILED"
    d340 = declared("3.4.0")
    # RED case 1: unavailable + clean offline retry, exact message.
    findings = expect("case1", d340, [top_error, clean], [unavail, not_run],
                      ["warning", "info"], 2, False, True)
    check(findings and findings[0]["message"] ==
          "report schema 3.4.0 is recorded as unpublished in the compatibility "
          "inventory; the schema validation attempt reported an error and did "
          "not establish a schema pass (validator error: schema unavailable)",
          f"N04 case1: message {findings[0]['message'] if findings else None!r}")
    check(findings and findings[0]["where"] == "report", "N04 case1: where")
    # RED case 1b: explicitly unrelated top-level error, declared 3.4.0.
    unrelated = types.SimpleNamespace(
        stdout=b'{"error":"failed to initialize validator configuration"}', returncode=1)
    findings = expect("case1b", d340, [unrelated, clean], [unavail, not_run],
                      ["warning", "info"], 2, False, True)
    check(findings and "failed to initialize validator configuration" in findings[0]["message"],
          "N04 case1b: unrelated detail quoted")
    # RED case 1c: BOM-prefixed valid declaration.
    expect("case1c-bom", b"\xef\xbb\xbf" + d340, [top_error, clean],
           [unavail, not_run], ["warning", "info"], 2, False, True)
    # RED case 2: offline vendor error diagnostic preserved exactly.
    violation = types.SimpleNamespace(stdout=json.dumps({
        "data": {"result": "failed", "errorCount": 1},
        "diagnostics": [{"severity": "error", "code": "PBIR_SYNTHETIC",
                         "path": "definition/report.json",
                         "message": "synthetic violation"}]}).encode(), returncode=1)
    findings = expect("case2", d340, [top_error, violation],
                      [unavail, "PBIR_SYNTHETIC"], ["warning", "error"], 2, False, True)
    check(len(findings) == 2 and findings[1]["where"] == "definition/report.json"
          and findings[1]["message"] == "synthetic violation",
          "N04 case2: diagnostic preserved")
    # RED case 2b: offline warning-only diagnostic, succeeded summary.
    warn_only = types.SimpleNamespace(stdout=json.dumps({
        "data": {"result": "succeeded"},
        "diagnostics": [{"severity": "warning", "code": "PBIR_SYNTHETIC_WARN",
                         "path": "definition/report.json",
                         "message": "synthetic warning"}]}).encode(), returncode=0)
    expect("case2b", d340, [top_error, warn_only],
           [unavail, "PBIR_SYNTHETIC_WARN", not_run],
           ["warning", "warning", "info"], 2, False, True)
    # RED case 2c: offline unrecognized response.
    empty = types.SimpleNamespace(stdout=b'{"data":{}}', returncode=0)
    expect("case2c", d340, [top_error, empty],
           [unavail, "REPORT_VALIDATOR_RESPONSE"], ["warning", "error"],
           2, False, False)
    # RED case 2d: offline summary-only violation not suppressed.
    summary_only = types.SimpleNamespace(
        stdout=b'{"data":{"result":"failed","errorCount":2}}', returncode=1)
    findings = expect("case2d", d340, [top_error, summary_only],
                      [unavail, "PBIR_INVALID"], ["warning", "error"], 2, False, True)
    check(len(findings) == 2 and findings[1]["message"] == "2 error(s)",
          "N04 case2d: PBIR_INVALID message preserved")
    # RED case 3: schema_only top-level error.
    expect("case3", d340, [top_error], [unavail, failed],
           ["warning", "error"], 1, False, False, schema_only=True)
    # RED case 4: double failure, three offline failure kinds.
    for label, offline in (("oserror", OSError("crash")),
                           ("timeout", subprocess.TimeoutExpired("validator", 600)),
                           ("garbage", types.SimpleNamespace(stdout=b"not json",
                                                             returncode=1))):
        expect(f"case4-{label}", d340, [top_error, offline], [unavail, failed],
               ["warning", "error"], 2, False, False)
    # RED case 5: scrub before bound, boundary pair, coercion.
    marker_error = types.SimpleNamespace(stdout=json.dumps(
        {"error": "a" * 190 + "SECRET" + "b" * 50}).encode(), returncode=1)
    findings = expect("case5-order", d340, [marker_error, clean],
                      [unavail, not_run], ["warning", "info"], 2, False, True,
                      scrub=lambda s: s.replace("SECRET", "R" * 30))
    check(findings and findings[0]["message"].endswith(
        "(validator error: " + "a" * 190 + "R" * 10 + "...)"),
        "N04 case5-order: scrub-then-bound rendered detail")
    for label, detail, rendered in (("200", "x" * 200, "x" * 200),
                                    ("201", "y" * 201, "y" * 200 + "...")):
        stub = types.SimpleNamespace(
            stdout=json.dumps({"error": detail}).encode(), returncode=1)
        findings = expect(f"case5-bound{label}", d340, [stub, clean],
                          [unavail, not_run], ["warning", "info"], 2, False, True)
        check(findings and findings[0]["message"].endswith(
            f"(validator error: {rendered})"),
            f"N04 case5-bound{label}: rendered detail")
    dict_error = types.SimpleNamespace(
        stdout=b'{"error":{"z":1,"a":2}}', returncode=1)
    findings = expect("case5-coerce", d340, [dict_error, clean],
                      [unavail, not_run], ["warning", "info"], 2, False, True)
    check(findings and findings[0]["message"].endswith(
        '(validator error: {"a": 2, "z": 1})'),
        "N04 case5-coerce: sorted json coercion")
    # CONTROL case 6 companion: no declaration, severities and helpers.
    for label, first in (("oserror", OSError("crash")),
                         ("timeout", subprocess.TimeoutExpired("validator", 600)),
                         ("toperror", top_error),
                         ("garbage", types.SimpleNamespace(stdout=b"not json",
                                                           returncode=1))):
        expect(f"case6-{label}", None, [first, clean], [not_run], ["info"],
               2, False, True)
        expect(f"case6-{label}-only", None, [first], [failed], ["error"],
               1, False, False, schema_only=True)
    # CONTROL case 7: declared published version + top-level error.
    expect("case7", declared("3.3.0"), [top_error, clean], [not_run],
           ["info"], 2, False, True)
    # CONTROL case 8: declared 3.4.0 + clean schema attempt.
    expect("case8", d340, [clean], ["REPORT_SCHEMA_PASSED"], ["info"],
           1, True, True)
    # CONTROL case 9: declared 3.4.0 + crash/timeout/garbage.
    for label, first in (("oserror", OSError("crash")),
                         ("timeout", subprocess.TimeoutExpired("validator", 600)),
                         ("garbage", types.SimpleNamespace(stdout=b"not json",
                                                           returncode=1))):
        expect(f"case9-{label}", d340, [first, clean], [not_run], ["info"],
               2, False, True)
        expect(f"case9-{label}-only", d340, [first], [failed], ["error"],
               1, False, False, schema_only=True)
    # CONTROL case 10: pure violation and summary-only, declared 3.3.0.
    expect("case10-violation", declared("3.3.0"), [violation],
           ["PBIR_SYNTHETIC"], ["error"], 1, False, True)
    expect("case10-summary", declared("3.3.0"), [summary_only],
           ["PBIR_INVALID"], ["error"], 1, False, True)
    # CONTROL case 11: malformed JSON through field_refs.
    tmp = stage_with(b"{not json")
    try:
        findings = validate.field_refs(tmp.name, project, _tmdl.Model(),
                                       lambda s: s)
    finally:
        tmp.cleanup()
    check(findings == [{"severity": "error", "code": "BAD_JSON",
                        "where": "definition/report.json",
                        "message": "not valid JSON"}],
          f"N04 case11: malformed outcome {findings}")
    # CONTROL case 11b: declaration-reader branches through report_author.
    branches = (
        ("malformed", b'{"$schema": "' + (url % "3.4.0").encode() + b'",'),
        ("non-dict", b"[1, 2]"),
        ("absent-schema", b"{}"),
        ("non-string-schema", b'{"$schema": 340}'),
        ("near-miss-url", json.dumps({"$schema": (url % "3.4.0") + "\n"}).encode()),
        ("non-report-kind", json.dumps({"$schema":
            "https://developer.microsoft.com/json-schemas/fabric/item/report/"
            "definition/page/2.1.0/schema.json"}).encode()),
        ("unlisted", declared("9.9.9")),
        ("invalid-utf8", b'{"$schema": "' + (url % "3.4.0").encode()
         + b'", "x": "\xff"}'),
        ("deep-nesting", json.dumps(
            {"$schema": url % "3.4.0"}).encode()[:-1]
         + b', "deep": ' + b"[" * 200 + b"]" * 200 + b"}"),
    )
    for label, payload in branches:
        expect(f"case11b-{label}", payload, [top_error, clean], [not_run],
               ["info"], 2, False, True)
    # CONTROL case 12: invalid_control_rejected semantics pinned.
    pair = [{"severity": "error", "code": "PBIR",
             "where": "definition/pages/control/page.json",
             "message": "must have required property 'displayName'"}]
    warning = {"severity": "warning", "code": unavail, "where": "report",
               "message": "synthetic"}
    check(validate.invalid_control_rejected([warning] + pair, "control"),
          "N04 case12: warning does not block control rejection")
    check(not validate.invalid_control_rejected(
        [warning, {"severity": "error", "code": failed, "where": "report",
                   "message": "could not run"}] + pair, "control"),
        "N04 case12: terminal failure rejects despite qualifying pair")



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


# PKG-T4-05 E13-7: Opt-in health state summary contract and projection.
class HealthStateSummaryTests(TestCase):
    def setUp(self):
        from jsonschema import Draft202012Validator

        schema = load(Path(SKILL) / "engine" / "contract.schema.json")
        self.validator = Draft202012Validator(schema)
        self.legacy = {
            "ok": True,
            "verb": "health",
            "objects": {"tables": 1, "columns": 2, "measures": 1, "relationships": 0},
            "errors": [],
            "unprocessed_tables": [],
        }
        self.summary = {"measure": {"READY": 1}, "column": {"STATE_UNKNOWN": 2}}

    def test_legacy_response_is_valid(self):
        self.assertTrue(self.validator.is_valid(self.legacy))

    def test_opted_in_response_is_valid(self):
        self.assertTrue(self.validator.is_valid(dict(self.legacy, state_summary=self.summary)))

    def test_invalid_summaries_are_rejected(self):
        variants = {
            "bad kind": {"table": {"READY": 1}},
            "bad state name": {"measure": {"STATE_42": 1}},
            "negative count": {"measure": {"READY": -1}},
            "extra summary property": {**self.summary, "total": 3},
            "extra state property": {**self.summary, "measure": {"READY": 1, "total": 1}},
        }
        for label, summary in variants.items():
            with self.subTest(label=label):
                self.assertFalse(self.validator.is_valid(dict(self.legacy, state_summary=summary)))

    def test_projection_preserves_opted_in_response(self):
        from pbz.engine import _contract_project

        response = dict(self.legacy, state_summary=self.summary)
        self.assertEqual(_contract_project("health", response), response)


# PKG-T4-05 R05-9
class DiagnosticRedactionTests(TestCase):
    class FakeCase:
        def skipTest(self, message):
            raise SkipTest(message)

        def fail(self, message):
            raise AssertionError(message)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def assert_scan_error(self, result, reason, operation, error):
        self.assertFalse(result["completed"])
        failure = result["failures"][0]
        self.assertEqual(failure["reason"], reason)
        self.assertNotIn(error.strerror, json.dumps(result))
        expected = {
            "operation": operation,
            "error_type": type(error).__name__,
            "errno": error.errno,
        }
        if hasattr(error, "winerror"):
            expected["winerror"] = error.winerror
        self.assertEqual(failure.get("diagnostic"), expected)

    def test_canary_read_error(self):
        (self.root / "sample.txt").write_text("sample", encoding="utf-8")
        error = PermissionError(13, "secret-content-marker")

        def read(path):
            raise error

        result = canary_scan.scan([self.root], excluded=(), read=read)
        self.assert_scan_error(result, "read error", "read", error)

    def test_canary_enumeration_error(self):
        (self.root / "sample.txt").write_text("sample", encoding="utf-8")
        error = OSError(5, "enum-secret")

        def walk(root, *, onerror):
            onerror(error)
            return iter(())

        result = canary_scan.scan([self.root], excluded=(), walk=walk)
        self.assert_scan_error(result, "enumeration error", "enumerate", error)

    def test_canary_resolution_error(self):
        excluded = self.root / "sample.txt"
        excluded.write_text("sample", encoding="utf-8")
        error = OSError(22, "resolve-secret")
        original_resolve = Path.resolve

        def resolve(path, *args, **kwargs):
            if path == excluded:
                raise error
            return original_resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", resolve):
            result = canary_scan.scan([self.root], excluded=[excluded])
        self.assert_scan_error(result, "resolution error", "resolve", error)

    def make_junction(self):
        return _junction.make_junction(
            self.FakeCase(), str(self.root / "link"), str(self.root)
        )

    def test_junction_non_windows_skip(self):
        with patch.object(_junction.os, "name", "posix"):
            with patch.object(_junction.subprocess, "run") as run:
                with self.assertRaises(SkipTest) as raised:
                    self.make_junction()
        run.assert_not_called()
        self.assertEqual(
            str(raised.exception),
            "creating a junction is unavailable: non-Windows platform",
        )

    def test_junction_cmd_not_found_skip(self):
        with patch.object(_junction.os, "name", "nt"):
            with patch.object(_junction.subprocess, "run", side_effect=FileNotFoundError):
                with self.assertRaises(SkipTest) as raised:
                    self.make_junction()
        self.assertEqual(
            str(raised.exception), "creating a junction is unavailable: cmd not found"
        )

    def test_junction_launch_error(self):
        error = PermissionError(13, r"C:\secret\path")
        with patch.object(_junction.os, "name", "nt"):
            with patch.object(_junction.subprocess, "run", side_effect=error):
                with self.assertRaises(AssertionError) as raised:
                    self.make_junction()
        message = str(raised.exception)
        self.assertIn("PermissionError", message)
        self.assertIn("13", message)
        self.assertNotIn("secret", message)

    def test_junction_nonzero_exit(self):
        stdout = br"C:\secret\link alternate"
        stderr = b"sensitive-stderr"
        completed = subprocess.CompletedProcess(["cmd"], 5, stdout, stderr)
        with patch.object(_junction.os, "name", "nt"):
            with patch.object(_junction.subprocess, "run", return_value=completed):
                with self.assertRaises(AssertionError) as raised:
                    self.make_junction()
        message = str(raised.exception)
        self.assertIn("mklink exited 5", message)
        for payload in (stdout, stderr):
            with self.subTest(byte_count=len(payload)):
                self.assertRegex(message, rf"\b{len(payload)}\b")
        for private_text in ("secret", "sensitive", "alternate"):
            with self.subTest(private_text=private_text):
                self.assertNotIn(private_text, message)


if __name__ == "__main__":
    if "--comparison-only" in sys.argv:
        failures = []
        comparison_checks(lambda ok, msg: failures.append(msg) if not ok else None)
        for failure in failures:
            print("FAIL", failure)
        print("ok (validator comparison fixtures)" if not failures else f"{len(failures)} failure(s)")
        raise SystemExit(bool(failures))
    raise SystemExit(main())
