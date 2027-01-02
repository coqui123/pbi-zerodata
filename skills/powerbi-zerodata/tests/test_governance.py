"""Governance and safety verbs on the synthetic parity project: mirrored cultures (translations kept in
step by rename / move / remove), translate, perspective and role editors, incremental refresh policy,
selective push and revert, the strict literal policy and the disclosure ledger.

Run: python tests/test_governance.py
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import checks, common, deps, governance as gv, mirror, move, refreshpolicy as rp, rename, tmdl, unused, validate  # noqa: E402
from pbz import guard  # noqa: E402
from pbz.common import PbzError  # noqa: E402

SECRET_LING = "Zelda Quartermain"


def tom_evidence_ok(findings) -> bool:
    return any(f.get("code") == "TOM_PASSED" for f in findings)


def _push_problems(res) -> list[str]:
    problems: list[str] = []
    errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
    if not (res["result"] == "PUSHED" and not errs):
        problems.append(f"push after {{label}}: {res.get('result')} {errs}")
    if any(f["code"].startswith("TOM_") and f["code"] != "TOM_PASSED" for f in res.get("findings", [])):
        problems.append("TOM did not run after {label}")
    if not tom_evidence_ok(res.get("findings", [])):
        problems.append("push after {label}: no TOM_PASSED evidence")
    return problems


def check_translation_import_parse_count(check):
    with tempfile.TemporaryDirectory() as tmp:
        ws = common.Workspace(tmp)
        project = common.Project(ws, "Synthetic")
        root = Path(project.mirror_model) / "definition"
        (root / "cultures").mkdir(parents=True)
        (root / "tables").mkdir()
        (root / "model.tmdl").write_text("model Model\n", encoding="utf-8", newline="")
        (root / "tables/Sales.tmdl").write_text(
            "table Sales\n" + "".join(f"\tmeasure M{i} = 1\n" for i in range(24)),
            encoding="utf-8", newline="")
        model = tmdl.load_model(str(root))
        fr = root / "cultures/fr-FR.tmdl"
        header = "cultureInfo fr-FR\n\ttranslations\n\t\tmodel Model\n\t\t\ttable Sales\n"
        body = "".join(f"\t\t\t\tmeasure M{i}\n" for i in range(24))
        fr.write_text(header + body, encoding="utf-8", newline="")
        path = Path(tmp) / "translations.json"

        def row(i, value, prop="caption", culture="fr-FR"):
            return {"culture": culture, "objectType": "measure", "table": "Sales",
                    "object": f"M{i}", "property": prop, "value": value}

        def run(rows):
            path.write_text(json.dumps({"version": 1, "translations": rows}), encoding="utf-8")
            return gv.translation_import(ws, project, str(path))

        fence_value = "``` table Synthetic"
        values = [fence_value] + [f"Caption {i}" for i in range(1, 24)]
        with patch.object(gv, "_model", return_value=(str(root), model)):
            with patch.object(gv.tmdl, "parse", wraps=tmdl.parse) as parse:
                result = run([row(i, value) for i, value in enumerate(values)])
            golden = header + "".join(
                f"\t\t\t\tmeasure M{i}\n\t\t\t\t\tcaption: {value}\n"
                for i, value in enumerate(values))
            check(result["translations"] == 24 and fr.read_bytes() == golden.encode("utf-8"),
                  "A-gov-2 exact culture bytes including fence-like caption")
            doc = tmdl.parse("cultures/fr-FR.tmdl", fr.read_text(encoding="utf-8"))
            check(not doc.unclosed_fence and [(n.name, n.props.get("caption")) for n in doc.nodes
                                             if n.kind == "measure"] ==
                  [(f"M{i}", value) for i, value in enumerate(values)],
                  "A-gov-2 structure and captions after reparsing")
            check(parse.call_count == 1, f"A-gov-2 culture parses: {parse.call_count} (want 1)")

            de = root / "cultures/de-DE.tmdl"
            de_header = "cultureInfo de-DE\n\ttranslations\n\t\tmodel Model\n"
            de.write_text(de_header, encoding="utf-8", newline="")
            with patch.object(gv.tmdl, "parse", wraps=tmdl.parse) as parse_missing:
                run([row(0, "First"), row(1, "New object", culture="de-DE"),
                     row(0, "Description", prop="description"), row(0, "Last"),
                     row(1, values[1])])
            expected_fr = golden.replace(f"\t\t\t\t\tcaption: {fence_value}\n",
                                         "\t\t\t\t\tdescription: Description\n\t\t\t\t\tcaption: Last\n")
            expected_de = de_header + "\t\t\ttable Sales\n\t\t\t\tmeasure M1\n\t\t\t\t\tcaption: New object\n"
            check(fr.read_bytes() == expected_fr.encode("utf-8") and de.read_bytes() == expected_de.encode("utf-8"),
                  "A-gov-2 exact bytes for interleaved cultures, insertion order and duplicate row")
            check(parse_missing.call_count == 4,
                  f"A-gov-2 two cultures and two missing ancestors: {parse_missing.call_count} parses (want 4)")

            for caption, duplicates, expected in (
                ("", ("v ", "v"), "v "),
                ("\t\t\t\t\tcaption: v  \n", ("w", "v"), "v"),
                ("\t\t\t\t\tcaption\n", ("v ", "v"), "v "),
            ):
                measure = header + "\t\t\t\tmeasure M0\n"
                fr.write_bytes((measure + caption).encode("utf-8"))
                run([row(0, value) for value in duplicates])
                check(fr.read_bytes() == (measure + f"\t\t\t\t\tcaption: {expected}\n").encode("utf-8"),
                      f"A-gov-2 exact bytes for duplicate rows {duplicates!r} over {caption!r}")

            measure = header + "\t\t\t\tmeasure M0"
            caption = row(0, "Caption")
            description = row(0, "Description", prop="description")
            # Sequential insertion puts each new property immediately after the declaration.
            for newline, ending in (("\n", "\n"), ("\n", ""), ("\r\n", "\r\n")):
                declaration = measure.replace("\n", newline)
                for rows, properties in (
                    ([caption, description], ("description: Description", "caption: Caption")),
                    ([description, caption], ("caption: Caption", "description: Description")),
                ):
                    fr.write_bytes((declaration + ending).encode("utf-8"))
                    run(rows)
                    expected = declaration + newline + "".join(
                        f"\t\t\t\t\t{prop}{newline}" for prop in properties)
                    check(fr.read_bytes() == expected.encode("utf-8"),
                          f"A-gov-2 two inserted properties with {newline=!r}, {ending=!r}, "
                          f"first property {rows[0]['property']}")

            de.write_text("model Model\n", encoding="utf-8", newline="")
            broken_fr = header + body + "\t\t\t\tannotation Broken = ```\n"
            fr.write_text(broken_fr, encoding="utf-8", newline="")
            earlier = row(0, "Earlier refusal")
            later = row(1, "Later refusal", culture="de-DE")
            for rows, expected in (
                ([later], ("BAD_REQUEST", "culture de-DE has no cultureInfo declaration")),
                ([earlier, later], ("REFUSED", "unclosed TMDL expression fence")),
            ):
                tracked = (fr, de, root / "model.tmdl")
                before = [file.read_bytes() for file in tracked]
                try:
                    run(rows)
                except PbzError as exc:
                    check((exc.code, exc.detail) == expected, f"A-gov-2 competing errors: {exc}")
                else:
                    check(False, f"A-gov-2 expected translation refusal: {expected}")
                check([file.read_bytes() for file in tracked] == before,
                      "A-gov-2 refused import changed culture or model bytes")


def _unwind_patches(fn):
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        finally:
            while _ACTIVE_PATCHES:
                _ACTIVE_PATCHES.pop().stop()
    return wrapper


@_unwind_patches
def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    check_translation_import_parse_count(check)

    check(_push_problems({"result": "PUSHED", "findings": []}),
          "TOM witness: push accepted without TOM evidence")
    mixed = {"result": "PUSHED", "findings": [{"code": "TOM_PASSED", "severity": "info"},
                                              {"code": "UNRELATED", "severity": "error"}]}
    check(tom_evidence_ok(mixed["findings"]) and _push_problems(mixed),
          "TOM row (d): complete guard accepted TOM_PASSED with an unrelated error")
    check(not tom_evidence_ok([]),
          "TOM predicate row (a): empty findings must not be TOM evidence")
    check(tom_evidence_ok([{"code": "TOM_PASSED"}]),
          "TOM predicate row (b): TOM_PASSED alone must be TOM evidence")
    check(not tom_evidence_ok([{"code": "TOM_FAILED", "severity": "error"}]),
          "TOM predicate row (c): a lone TOM error must not be TOM evidence")
    check(tom_evidence_ok([{"code": "TOM_PASSED"}, {"code": "UNRELATED", "severity": "error"}]),
          "TOM predicate row (d): TOM_PASSED with an unrelated error is TOM evidence")

    def refused(fn, *args, code, **kw):
        try:
            fn(*args, **kw)
            check(False, f"{fn.__name__} should fail with {code}")
        except PbzError as e:
            check(e.code == code, f"{fn.__name__}: {e.code} (want {code})")

    def pushed(label, **kw):
        res = mirror.push(ws, project, **kw)
        for problem in _push_problems(res):
            fails.append(problem.replace("{label}", label, 1))
        return res

    tmp_obj = tempfile.TemporaryDirectory(prefix="pbzgov-"); tmp = tmp_obj.name
    root = os.path.join(tmp, "ws")
    test_parity.build(root)
    real_def = os.path.join(root, "Parity.SemanticModel", "definition")
    with open(os.path.join(real_def, "cultures", "en-US.tmdl"), "w", encoding="utf-8", newline="") as f:
        f.write("cultureInfo en-US\n\n\tlinguisticMetadata =\n\t\t\t{\n\t\t\t  \"Version\": \"1.0.0\",\n"
                f"\t\t\t  \"Entities\": {{\"{SECRET_LING}\": {{}}}}\n\t\t\t}}\n\t\tcontentType: json\n\n")
    with open(os.path.join(real_def, "model.tmdl"), "a", encoding="utf-8", newline="") as f:
        f.write("ref cultureInfo en-US\n")
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp, "private")
    project = ws.project()
    res = mirror.pull(ws, project)
    check(not res["lossy_files"], f"lossy: {res['lossy_files']}")
    _author_patch = patch.object(validate, "report_author", return_value=[]); _author_patch.start(); _ACTIVE_PATCHES.append(_author_patch); atexit.register(_author_patch.stop)  # schema validator needs a Desktop-made report; TOM still runs
    mdef = os.path.join(ws.mirror, "Parity.SemanticModel", "definition")
    cdir = os.path.join(mdef, "cultures")

    # ---------------------------------------------------------------- perspective move in a multi-perspective file
    # P1 lacks the destination table, so its move appends a block and shifts every later offset in the text.
    views = ("perspective P1\n\tperspectiveTable Sales\n\t\tperspectiveMeasure M\n\n"
             "perspective P2\n\tperspectiveTable Sales\n\t\tperspectiveMeasure M\n\tperspectiveTable Metrics\n")

    def members(text):
        return {p.name: {t.name: [m.name for m in t.children if m.kind == "perspectiveMeasure"]
                         for t in p.children if t.kind == "perspectiveTable"}
                for p in tmdl.parse("perspectives/Views.tmdl", text).nodes if p.kind == "perspective"}

    check(members(views) == {"P1": {"Sales": ["M"]}, "P2": {"Sales": ["M"], "Metrics": []}}, "perspective fixture")
    try:
        result = gv.perspective_move_texts(mdef, "Sales", "Metrics", "M", {"perspectives/Views.tmdl": views})
        moved = members(result["perspectives/Views.tmdl"])
    except Exception as e:  # a removal computed against stale offsets can destroy a later perspective
        moved = {}
        check(False, f"two-perspective move: {type(e).__name__} {e}")
    check(sorted(moved) == ["P1", "P2"], f"two-perspective move perspectives: {sorted(moved)}")
    for name, held in moved.items():
        check(held.get("Metrics") == ["M"] and "M" not in held.get("Sales", []), f"perspective {name} after move: {held}")

    # ---------------------------------------------------------------- cultures in the mirror
    en = open(os.path.join(cdir, "en-US.tmdl"), encoding="utf-8").read()
    check(SECRET_LING not in en and "«payload:linguisticMetadata#" in en, "linguistic schema not a payload")
    check(gv.cultures_mirrored(project), "cultures not mirrored")
    gv.culture_add(ws, project, "fr-FR")
    refused(gv.culture_add, ws, project, "fr-FR", code="NAME_TAKEN")
    refused(gv.culture_add, ws, project, "nope!", code="BAD_REQUEST")
    refused(gv.culture_add, ws, project, "de-DE\n", code="BAD_REQUEST")
    refused(gv.culture_add, ws, project, 123, code="BAD_REQUEST")
    import_path = os.path.join(root, "translations.json")
    with open(import_path, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "translations": [
            {"culture": "de-DE\n", "objectType": "table", "table": "Sales", "object": "Sales",
             "property": "caption", "value": "Verkauf"},
        ]}, fh)
    refused(gv.translation_import, ws, project, import_path, code="BAD_REQUEST")
    for tgt, kw in (("Sales", {"caption": "Ventes"}), ("[Total Sales]", {"caption": "Ventes totales", "folder": "Mesures"}),
                    ("'Sales'[Region]", {"caption": "Region FR"}), ("'Date'[Calendar]", {"caption": "Calendrier"}),
                    ("[Ship Sales]", {"caption": "Ventes expediees"})):
        gv.translate(ws, project, "fr-FR", tgt, **kw)
    gv.translate(ws, project, "fr-FR", "[Total Sales]", description="Somme des montants")
    refused(gv.translate, ws, project, "fr-FR", "[Nope]", caption="x", code="NOT_FOUND")
    refused(gv.translate, ws, project, "fr-FR", "Sales", caption="«lit#1»", code="BAD_REQUEST")
    lst = {c["culture"]: c for c in gv.culture_list(ws, project)["cultures"]}
    check(lst["fr-FR"]["captions"] == 5 and lst["en-US"]["linguistic_schema"], f"culture list: {lst}")
    miss = gv.culture_missing(ws, project, "fr-FR")
    check("Sales" not in miss["objects"] and "Customer" in miss["objects"], "culture missing list")
    pushed("translations")
    # rename / move keep translations in step
    rename.rename(ws, project, "measure", "Total Sales", "Total Revenue")
    rename.rename(ws, project, "table", "Sales", "Fact Sales")
    move.move_measure(ws, project, "Ship Sales", "Customer")
    fr = open(os.path.join(cdir, "fr-FR.tmdl"), encoding="utf-8").read()
    check("measure 'Total Revenue'" in fr and "table 'Fact Sales'" in fr and "Total Sales" not in fr, "culture rename")
    doc = tmdl.parse("cultures/fr-FR.tmdl", fr)
    ship = next(n for n in doc.nodes if n.kind == "measure" and n.name == "Ship Sales")
    check(ship.parent.name == "Customer", f"translation not moved with the measure: {ship.parent.name}")
    pushed("rename and move with translations")
    # removal prunes translations
    gv.translate(ws, project, "fr-FR", "[Sales Copy]", caption="Copie")
    out = unused.remove(ws, project, only=["measure"])
    check("measure [Sales Copy]" in out["removed"] and "Sales Copy" not in open(os.path.join(cdir, "fr-FR.tmdl"), encoding="utf-8").read(),
          "removal did not prune the translation")
    pushed("removal with translations")

    # ---------------------------------------------------------------- perspectives and roles
    gv.perspective_add(ws, project, "Exec")
    r = gv.perspective_edit(ws, project, "Exec", ["Customer", "[Total Revenue]", "Date.Calendar"], True)
    check("+ measure Fact Sales.Total Revenue" in r["changes"] and any(c.startswith("+ column Customer.") for c in r["changes"]),
          f"perspective include: {r['changes']}")
    r = gv.perspective_edit(ws, project, "Exec", ["'Customer'[Segment]"], False)
    check(r["changes"] == ["- column Customer.Segment"], f"perspective exclude: {r['changes']}")
    gv.role_add(ws, project, "Segment Reader")
    refused(gv.role_add, ws, project, "Segment Reader", code="NAME_TAKEN")
    check(gv.role_filter(ws, project, "Segment Reader", "Customer", '[Segment] = "Retail"')["references"] == ["Customer[Segment]"],
          "role filter")
    refused(gv.role_filter, ws, project, "Segment Reader", "Customer", "[Nope] = 1", code="UNKNOWN_REF")
    gv.role_member(ws, project, "Segment Reader", "add", "someone@example.invalid")
    pushed("perspective and role")
    mirror.pull(ws, project)
    role = open(os.path.join(mdef, "roles", "Segment Reader.tmdl"), encoding="utf-8").read()
    check("someone@example.invalid" not in role and "«pii#" in role, "role member not tokenized after pull")
    tok = next(x for x in role.split() if x.startswith("«pii#"))
    check(gv.role_member(ws, project, "Segment Reader", "remove", tok)["members"] == 0, "member removal by token")
    gv.role_filter(ws, project, "Segment Reader", "Customer", None)
    gv.perspective_remove(ws, project, "Exec")
    pushed("unfilter and removals")

    # ---------------------------------------------------------------- incremental refresh
    r = rp.set_policy(ws, project, "Fact Sales", "DateKey", 3, "year", 10, "day", detect="ShipDateKey", complete=True)
    check(r["filter_step"] == "ADDED" and r["parameters_created"] == ["RangeStart", "RangeEnd"], f"refresh policy: {r}")
    refused(rp.set_policy, ws, project, "Fact Sales", "DateKey", 3, "year", 10, "day", code="NAME_TAKEN")
    refused(rp.set_policy, ws, project, "Customer", "Name", 1, "year", 1, "day", code="UNSUPPORTED")
    shown = rp.show(ws, project)["policies"]
    check(shown and shown[0]["rollingWindowPeriods"] == "3" and shown[0]["change_detection"], f"show: {shown}")
    pushed("refresh policy")
    check(rp.remove_policy(ws, project, "Fact Sales")["action"] == "removed", "remove policy")
    pushed("refresh policy removal")

    # ---------------------------------------------------------- refresh polling layouts (A-refreshpolicy-1)
    # The polling expression must be built from the parsed let/in structure, so any
    # source layout (one-line, `in` sharing a line, trailing comment) yields a polling
    # query with the same steps, the change-detection step, and exactly one outer `in`.
    from pbz import lexers, mlineage

    def _ref(name):
        return name if name.replace("_", "").isalnum() and not name[0].isdigit() else f'#"{name}"'

    def _src_now():
        _m, mdl = rp._model(project)
        pp, reg = rp._partition(mdl, mdl.table("Fact Sales"))
        doc = mdl.docs[pp.file]
        return doc.text[reg.start:reg.end]

    def _src_set(new):
        mdef2, mdl = rp._model(project)
        pp, reg = rp._partition(mdl, mdl.table("Fact Sales"))
        doc = mdl.docs[pp.file]
        rp._write(mdef2, pp.file, doc.text[:reg.start] + new + doc.text[reg.end:])

    def _polling_text():
        _m, mdl = rp._model(project)
        tt = mdl.table("Fact Sales")
        rpn = next(ch for ch in tt.node.children if ch.kind == "refreshPolicy")
        doc = mdl.docs[rpn.file]
        reg = next(r for r in doc.regions if r.node is rpn and r.prop == "pollingExpression")
        return doc.text[reg.start:reg.end]

    def _dedent(text):
        return "\n".join(ln.strip() for ln in text.splitlines() if ln.strip())

    def _steps_of(src):
        st, res = mlineage.split_steps(src)
        return st, res, {n: src[t[0].start:t[-1].end] for n, t in st}

    def _layout(step_names, vals, result, style):
        body = [f"    {_ref(n)} = {vals[n]}" for n in step_names]
        if style == "oneline":
            text = "let " + ", ".join(f"{_ref(n)} = {vals[n]}" for n in step_names) + f" in {_ref(result)}"
        elif style == "in_with_step":
            text = "let\n" + ",\n".join(body) + " in\n" + f"    {_ref(result)}"
        elif style == "in_with_result":
            text = "let\n" + ",\n".join(body) + f"\nin {_ref(result)}"
        elif style == "comment":
            text = "let\n" + ",\n".join(body) + " // chosen columns\nin\n" + f"    {_ref(result)}"
        else:
            text = "let\n" + ",\n".join(body) + "\nin\n" + f"    {_ref(result)}"
        # The partition source region includes each line's four-tab TMDL indent;
        # without it the parser finds no M expression in the partition at all.
        return "\n".join("\t\t\t\t" + ln for ln in text.split("\n"))

    def _outer_in_count(text):
        toks = lexers.significant(lexers.lex_m(text))
        if not toks or toks[0].kind != "ident" or toks[0].text != "let":
            return 0
        depth, count = 0, 0
        for t in toks[1:]:
            if t.kind == "op" and t.text in "([{":
                depth += 1
            elif t.kind == "op" and t.text in ")]}":
                depth -= 1
            elif t.kind == "ident" and t.text == "let":
                depth += 1
            elif t.kind == "ident" and t.text == "in":
                if depth == 0:
                    count += 1
                else:
                    depth -= 1
        return count

    def _check_polling(label, want_steps, want_ref, comment=False):
        raw = _polling_text()
        poll = _dedent(raw)
        st, res = mlineage.split_steps(poll)
        check(st is not None and [n for n, _ in st] == want_steps and res == "pbz Change Detection",
              f"refresh polling {label}: steps/result {[n for n, _ in (st or [])]}/{res}")
        check(f"List.Max({want_ref}[ShipDateKey])" in poll,
              f"refresh polling {label}: change detection argument in {poll!r}")
        check(_outer_in_count(poll) == 1,
              f"refresh polling {label}: exactly one outer `in` in {poll!r}")
        if comment:
            check("// chosen columns" in raw,
                  f"refresh polling {label}: the trailing comment survives in {raw!r}")
            lines = poll.splitlines()
            at = next((i for i, ln in enumerate(lines) if "// chosen columns" in ln), -1)
            comma_first = at >= 0 and (lines[at].split("//", 1)[0].rstrip().endswith(",")
                                       or (at > 0 and lines[at - 1].rstrip().endswith(",")))
            check(comma_first,
                  f"refresh polling {label}: the separating comma precedes the comment in {poll!r}")

    orig_src = _src_now()
    sp_path = os.path.join(mdef, "tables", "Fact Sales.tmdl")
    with open(sp_path, encoding="utf-8", newline="") as fh:
        orig_file = fh.read()
    fsteps, fresult, fvals = _steps_of(orig_src)
    fnames = [n for n, _ in fsteps]
    try:
        # Control: the standard multi-line layout. The polling expression must equal
        # the (filtered) source expression's lines with the comma and the
        # change-detection step appended, byte for byte (raw region text, including
        # the four-tab line prefix; only the line separator follows the document).
        usteps = [n for n in fnames if n != "pbz Incremental Filter"]
        _src_set(_layout(usteps, fvals, "Kept", "standard"))
        rp.set_policy(ws, project, "Fact Sales", "DateKey", 3, "year", 10, "day",
                      detect="ShipDateKey", complete=True)
        src_lines = [ln.strip("\t") for ln in _src_now().splitlines() if ln.strip()]
        want = src_lines[:-2]
        want[-1] = want[-1] + ","
        want += [f'    #"pbz Change Detection" = List.Max({_ref(fresult)}[ShipDateKey])',
                 "in", '    #"pbz Change Detection"']
        raw_poll = _polling_text()
        eol = "\r\n" if "\r\n" in orig_file else "\n"
        check(raw_poll == eol.join("\t\t\t\t" + ln for ln in want),
              f"refresh polling standard layout changed: {raw_poll!r}")
        rp.remove_policy(ws, project, "Fact Sales")
        _src_set(orig_src)
        # Variants (a)-(d) run on both paths: the already-filtered source the section
        # started from (EXISTING) and the unfiltered source (filter step ADDED).
        for style in ("oneline", "in_with_step", "in_with_result", "comment"):
            for path, step_names, result, want_steps, want_ref in (
                ("existing", fnames, fresult, fnames + ["pbz Change Detection"], _ref(fresult)),
                ("added", usteps, "Kept",
                 usteps + ["pbz Incremental Filter", "pbz Change Detection"], '#"pbz Incremental Filter"'),
            ):
                label = f"{style}/{path}"
                try:
                    _src_set(_layout(step_names, fvals, result, style))
                    rp.set_policy(ws, project, "Fact Sales", "DateKey", 3, "year", 10, "day",
                                  detect="ShipDateKey", complete=True)
                    _check_polling(label, want_steps, want_ref, comment=(style == "comment"))
                except Exception as exc:  # a raised error is a failed layout, not a crash
                    check(False, f"refresh polling {label}: raised {type(exc).__name__}: {exc}")
                finally:
                    try:
                        rp.remove_policy(ws, project, "Fact Sales")
                    except PbzError:
                        pass
                    _src_set(orig_src)
    finally:
        # Restore the table file's exact saved bytes, whatever state the variants
        # left behind; the refreshPolicy block lives in the same file.
        with open(sp_path, "w", encoding="utf-8", newline="") as fh:
            fh.write(orig_file)

    # ---------------------------------------------------------------- selective push and revert
    sp = os.path.join(mdef, "tables", "Fact Sales.tmdl")
    text = open(sp, encoding="utf-8", newline="").read()
    open(sp, "w", encoding="utf-8", newline="").write(text.replace("SUM('Fact Sales'[Amount])", "SUM('Fact Sales'[Amount]) * 1"))
    gv.culture_add(ws, project, "es-ES")
    res = pushed("selective push", only=["*/cultures/*", "*/model.tmdl"])
    check(any("Fact Sales.tmdl" in h for h in res.get("held_back", [])), f"held back: {res.get('held_back')}")
    check(mirror.diff(ws, project)["changed"] == ["Parity.SemanticModel/definition/tables/Fact Sales.tmdl"], "held file not pending")
    check(mirror.revert(ws, project, obj="measure 'Fact Sales'[Total Revenue]")["result"] == "REVERTED", "object revert")
    check(not any(mirror.diff(ws, project)[k] for k in ("changed", "added", "deleted")), "revert left changes")

    # ---------------------------------------------------------------- strict literal policy
    check(guard.policy_loosened({"literals": "strict"}, {}) and not guard.policy_loosened({}, {"literals": "strict"}),
          "strict literal policy must only be removable by the user")
    root2 = os.path.join(tmp, "ws2")
    test_parity.build(root2)
    os.makedirs(os.path.join(root2, ".pbz"), exist_ok=True)
    json.dump({"literals": "strict"}, open(os.path.join(root2, ".pbz", "policy.json"), "w"))
    ws2 = common.Workspace(root2)
    ws2.private = os.path.join(tmp, "private2")
    p2 = ws2.project()
    res = mirror.pull(ws2, p2)
    blob = "\n".join(mirror.mirror_texts(ws2, p2).values())
    check(not res["lossy_files"] and "SalesDbSecret" not in blob and "FactSales" not in blob and "secret-host" not in blob,
          "strict policy left source literals visible")
    check('"MMM"' in blob and "\"Amount\"" in blob, "strict policy hid format codes or source column names")
    check(mirror.push(ws2, p2)["result"] == "NOTHING_TO_PUSH", "strict round trip not exact")

    # ---------------------------------------------------------------- disclosure ledger
    # One mirror edit installs the authored literal in [Base Unused] and inserts
    # [Wrapped] = [Base Unused] after the base measure's own lineageTag, so a
    # check on [Wrapped] must charge that literal transitively, one hop further
    # than the direct check on [Base Unused].
    text = open(sp, encoding="utf-8", newline="").read()
    eol = "\r\n" if "\r\n" in text else "\n"
    wrapped_tag = "10000000-0000-0000-0000-000000000099"
    old_block = ("measure 'Base Unused' = [Total Revenue] * 2" + eol
                 + "\t\tlineageTag: 10000000-0000-0000-0000-000000000004")
    new_block = ("measure 'Base Unused' = IF(SELECTEDVALUE(Customer[Segment]) = \"GuessOne\", 1, BLANK())" + eol
                 + "\t\tlineageTag: 10000000-0000-0000-0000-000000000004" + eol + eol
                 + "\tmeasure 'Wrapped' = [Base Unused]" + eol
                 + "\t\tlineageTag: " + wrapped_tag)
    check(text.count(old_block) == 1, "disclosure ledger fixture anchor is not present exactly once")
    check("measure 'Wrapped'" not in text
          and all(wrapped_tag not in t for t in mirror.mirror_texts(ws, project).values()),
          "disclosure ledger wrapper or its fresh lineageTag already exists in the mirror")
    text = text.replace(old_block, new_block)
    check(text.count(new_block) == 1 and old_block not in text,
          "disclosure ledger mirror edit did not install the base replacement and wrapper exactly once")
    open(sp, "w", encoding="utf-8", newline="").write(text)
    pushed("agent literal")
    mirror_text = open(sp, encoding="utf-8", newline="").read()
    real_text = open(os.path.join(real_def, "tables", "Fact Sales.tmdl"), encoding="utf-8", newline="").read()
    check(mirror_text.count(new_block) == 1 and mirror_text.count(wrapped_tag) == 1,
          "base replacement and wrapper did not survive push in the mirror")
    check(real_text.replace("\r\n", "\n").count(new_block.replace("\r\n", "\n")) == 1
          and real_text.count(wrapped_tag) == 1,
          "base replacement and wrapper did not survive push in the real model")
    model = tmdl.load_model(mdef)
    base_measure = model.measure("Base Unused")
    wrapped_measure = model.measure("Wrapped")
    check(base_measure is not None and wrapped_measure is not None
          and wrapped_measure.table == base_measure.table
          and wrapped_measure.expression.strip() == "[Base Unused]",
          "wrapper measure is not in the base measure's table with the base as its expression")
    wrapped_refs = (deps.dax(wrapped_measure.expression, wrapped_measure.table,
                             deps.Resolver(model)).refs
                    if wrapped_measure is not None else [])
    check(base_measure is not None
          and any(r.kind == "measure" and r.name == "Base Unused" and r.table == base_measure.table
                  for r in wrapped_refs),
          "wrapper reference does not resolve to the intended base measure")
    st = checks._load_state(ws)
    check(checks._h("GuessOne") in st["ledger"]["authored"], "pushed literal not recorded in the ledger")
    pol_path = os.path.join(root, ".pbz", "policy.json")
    os.makedirs(os.path.dirname(pol_path), exist_ok=True)
    json.dump({"budgets": {"constants_per_target": 0}}, open(pol_path, "w"))
    check("GuessOne" in mirror_text, "test setup: agent literal not in the mirror")
    patcher = patch.object(checks.desktop, "require_port", return_value=12345)
    patcher.start()
    atexit.register(patcher.stop)
    out = checks.run_checks(ws, project, {"checks": [{"id": "a", "kind": "nonblank", "expr": "[Base Unused] + 0"}]})
    check(out["results"][0]["status"] == "BUDGET",
          f"a literal reached through a measure was not charged: {out['results'][0].get('status')}")
    out = checks.run_checks(ws, project, {"checks": [{"id": "b", "kind": "nonblank", "expr": "[Wrapped] + 0"}]})
    check(out["results"][0]["status"] == "BUDGET",
          f"transitive literal charging through Wrapped was not charged: {out['results'][0].get('status')}")
    patcher.stop()
    st = checks._load_state(ws)
    check(checks._h("GuessOne") in st["ledger"]["authored"],
          "authored literal did not remain in the disclosure ledger")
    json.dump({"budgets": {"probes_per_day": 1}}, open(pol_path, "w"))
    check(checks.spend(ws, "probes") and not checks.spend(ws, "probes"), "daily probe budget")

    # ---------------------------------------------------------------- MCP argv for list positionals
    from pbz import mcp
    argv, _cwd = mcp.build_argv(mcp.BY_NAME["perspective"], {"action": "include", "name": "Exec",
                                                             "targets": ["[Total Revenue]", "Customer"]}, root, None)
    check(argv[-2:] == ["[Total Revenue]", "Customer"], f"MCP list positional: {argv}")
    argv, _cwd = mcp.build_argv(mcp.BY_NAME["role"], {"action": "filter", "name": "R", "args": ["Customer", "[Segment] = 1"]},
                                root, None)
    check(argv[-2:] == ["Customer", "[Segment] = 1"], f"MCP role args: {argv}")

    _author_patch.stop()
    tmp_obj.cleanup()
    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0




_ACTIVE_PATCHES = []




class MonolithHygieneProbeTests(__import__("unittest").TestCase):
    """T36-3 red probe: managed workspace, scoped validator, TestCase entry."""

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
    from ci_timing import instrument
    instrument()
    sys.exit(main())
