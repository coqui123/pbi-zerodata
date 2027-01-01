"""Refactoring and layout verbs on the synthetic parity project: rename table, move measure, layout map
and lint. Each edit is pushed through the full staged validation (TOM, PBIR integrity, field refs).

Run: python tests/test_refactor.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import bpa, common, fix, layout, mirror, move, rename, usage, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def states(ws, project, swap=None):
    g = usage.build(ws, project)
    out = set()
    for k, o in g.objects.items():
        name, table = o.name, o.table
        if swap:
            name = swap.get(name, name)
            table = swap.get(table, table)
        out.add((o.kind, table, name, g.state[k]))
    return out


class RefactorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mirror_helpers import ParityTemplate
        ParityTemplate.set_up_class(cls)

    @classmethod
    def tearDownClass(cls):
        from mirror_helpers import ParityTemplate
        ParityTemplate.verify()

    def fixture(self):
        from mirror_helpers import ParityTemplate
        ws, project, _tmp = ParityTemplate.instantiate(self, prefix="pbzrefactor-")
        return ws, project

    def _assert_pushed_matches_mirror(self, ws, project):
        # T47-11: the pushed source tree on disk, not only the result.
        for pushed_base, mirror_base in ((project.model_dir, project.mirror_model),
                                         (project.report_dir, project.mirror_report)):
            def rel_files(base):
                found = set()
                for cur, _dirs, files in os.walk(os.path.join(base, "definition")):
                    for name in files:
                        found.add(os.path.relpath(os.path.join(cur, name), base))
                return found

            self.assertEqual(rel_files(pushed_base), rel_files(mirror_base),
                             "pushed and mirror file sets differ")
            for cur, _dirs, files in os.walk(os.path.join(pushed_base, "definition")):
                for name in files:
                    pushed = os.path.join(cur, name)
                    rel = os.path.relpath(pushed, pushed_base)
                    with open(pushed, "rb") as handle:
                        pushed_bytes = handle.read()
                    with open(os.path.join(mirror_base, rel), "rb") as handle:
                        mirror_bytes = handle.read()
                    # Mirror is tokenized; pushed tree carries real values.
                    # Every literal segment outside a token must appear in
                    # the pushed bytes in order, and file sets must match.
                    segments = re.split(rb"\xc2\xab[^\xc2\xbb]*\xc2\xbb", mirror_bytes)
                    if len(segments) == 1:
                        self.assertEqual(pushed_bytes, mirror_bytes,
                                         f"pushed tree differs from mirror: {rel}")
                    else:
                        # Anchored: pushed bytes start and end with the
                        # literal segments, segments occur in order, each
                        # substituted span is nonempty and token-free.
                        self.assertNotIn(b"\xc2\xab", pushed_bytes,
                                         f"pushed tree retains a token: {rel}")
                        self.assertTrue(pushed_bytes.startswith(segments[0]),
                                        f"pushed tree prefix differs: {rel}")
                        self.assertTrue(pushed_bytes.endswith(segments[-1]),
                                        f"pushed tree suffix differs: {rel}")
                        pos = len(segments[0])
                        for segment in segments[1:-1]:
                            found = pushed_bytes.find(segment, pos) if segment else pos
                            self.assertGreater(found, pos,
                                               f"pushed tree segment order: {rel}")
                            pos = found + len(segment)
                        self.assertGreater(len(pushed_bytes) - len(segments[-1]), pos,
                                           f"pushed tree last span empty: {rel}")

    def setUp(self):
        # Schema validator needs a Desktop-made report; TOM still runs.
        author = patch.object(validate, "report_author", return_value=[])
        author.start()
        self.addCleanup(author.stop)

    def test_rename_table(self):
        ws, project = self.fixture()
        st0 = states(ws, project)
        r = rename.rename(ws, project, "table", "Customer", "Client Accounts")
        self.assertTrue(r.get("file_renamed") == {"from": "tables/Customer.tmdl", "to": "tables/Client Accounts.tmdl"}, f"file rename: {r}")
        mt = mirror.mirror_texts(ws, project)
        blob = "\n".join(t for rel, t in mt.items())
        plain = re.sub(r"«[^»]*»", "", blob)  # token labels keep the old name until the next pull
        self.assertTrue(not re.search(r"\bCustomer\b", plain), "old table name still referenced")
        model_t = mt["Parity.SemanticModel/definition/model.tmdl"]
        self.assertTrue("ref table 'Client Accounts'" in model_t, "model.tmdl ref not renamed")
        rels = mt["Parity.SemanticModel/definition/relationships.tmdl"]
        self.assertTrue("toColumn: 'Client Accounts'.CustomerKey" in rels, "relationship endpoint not renamed")
        self.assertTrue("tablePermission 'Client Accounts'" in mt["Parity.SemanticModel/definition/roles/Region Reader.tmdl"], "RLS table")
        self.assertTrue("partition 'Client Accounts' = m" in mt["Parity.SemanticModel/definition/tables/Client Accounts.tmdl"], "partition name")
        self.assertTrue("'Client Accounts'[Name]" in mt["Parity.SemanticModel/definition/tables/Sales.tmdl"], "DAX reference")
        self.assertIn('"Entity": "Client Accounts"', mt["Parity.Report/definition/pages/p1/visuals/v_bar/visual.json"])
        self.assertIn('"Entity": "Client Accounts"', mt["Parity.Report/definition/pages/p1/page.json"])
        self.assertTrue(states(ws, project, {"Client Accounts": "Customer"}) == st0, "usage states changed by the rename")
        self.assertTrue(not [f for f in validate.run_mirror(ws, project) if f["severity"] == "error"], "mirror invalid after rename")
        res = mirror.push(ws, project)
        self.assertEqual(res["result"], "PUSHED")
        self.assertFalse(any(f["severity"] == "error" for f in res.get("findings", [])),
              f"push after rename: {res.get('result')} {res.get('findings')}")
        self._assert_pushed_matches_mirror(ws, project)
        pushed_tables = os.path.join(project.model_dir, "definition", "tables")
        self.assertTrue(os.path.exists(os.path.join(pushed_tables, "Client Accounts.tmdl")))
        self.assertFalse(os.path.exists(os.path.join(pushed_tables, "Customer.tmdl")))
        mirror.pull(ws, project)
        pulled = "\n".join(mirror.mirror_texts(ws, project).values())
        self.assertIsNone(re.search(r"\u00ab[^\u00bb]*Customer", pulled),
                          "token labels still carry the old table name after pull")
        mirror_tables = os.path.join(project.mirror_model, "definition", "tables")
        self.assertTrue(os.path.exists(os.path.join(mirror_tables, "Client Accounts.tmdl")),
                        "renamed table missing in refreshed mirror")
        self.assertFalse(os.path.exists(os.path.join(mirror_tables, "Customer.tmdl")),
                         "old table file still in refreshed mirror")

    def test_rename_then_move(self):
        ws, project = self.fixture()
        r = rename.rename(ws, project, "table", "Customer", "Client Accounts")
        self.assertEqual(r.get("file_renamed"), {"from": "tables/Customer.tmdl", "to": "tables/Client Accounts.tmdl"})
        res = mirror.push(ws, project)
        self.assertEqual(res["result"], "PUSHED")
        self.assertFalse(any(f["severity"] == "error" for f in res.get("findings", [])))
        self._assert_pushed_matches_mirror(ws, project)
        sp = os.path.join(ws.mirror, "Parity.SemanticModel", "definition", "tables", "Sales.tmdl")
        with open(sp, encoding="utf-8", newline="") as f:
            text = f.read()
        self.assertIn("measure 'Base Unused' = [Total Sales] * 2", text)
        text = text.replace("measure 'Base Unused' = [Total Sales] * 2", "measure 'Base Unused' = Sales[Ship Sales] * 2")
        with open(sp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        r = move.move_measure(ws, project, "Ship Sales", "Client Accounts")
        self.assertEqual({k: r[k] for k in ("verb", "measure", "from", "to", "next")},
                         {"verb": "move", "measure": "Ship Sales", "from": "Sales",
                          "to": "Client Accounts",
                          "next": "pbz diff, pbz validate, then pbz push"})
        self.assertTrue(r["files"], f"move files: {r}")
        mt = mirror.mirror_texts(ws, project)
        sales = mt["Parity.SemanticModel/definition/tables/Sales.tmdl"]
        client = mt["Parity.SemanticModel/definition/tables/Client Accounts.tmdl"]
        self.assertNotIn("measure 'Ship Sales'", sales)
        self.assertIn("measure 'Ship Sales'", client)
        self.assertTrue("'Client Accounts'[Ship Sales] * 2" in sales, "qualified measure reference not updated")
        bar = json.loads(mt["Parity.Report/definition/pages/p1/visuals/v_bar/visual.json"])
        y = bar["visual"]["query"]["queryState"]["Y"]["projections"][0]["field"]["Measure"]["Expression"]["SourceRef"]["Entity"]
        self.assertTrue(y == "Client Accounts", f"visual entity after move: {y}")
        g = usage.build(ws, project)
        self.assertTrue(g.state.get(usage.key("measure", "Client Accounts", "Ship Sales")) == "used", "moved measure lost its usage")
        res = mirror.push(ws, project)
        self.assertEqual(res["result"], "PUSHED")
        self.assertFalse(any(f["severity"] == "error" for f in res.get("findings", [])),
              f"push after move: {res.get('result')} {res.get('findings')}")
        self._assert_pushed_matches_mirror(ws, project)

    def test_invalid_move(self):
        for bad, code in ((("Nope", "Sales"), "NOT_FOUND"), (("Total Sales", "Sales"), "BAD_REQUEST"),
                          (("Total Sales", "Missing"), "NOT_FOUND")):
            with self.subTest(bad=bad):
                ws, project = self.fixture()
                with self.assertRaises(PbzError) as ctx:
                    move.move_measure(ws, project, *bad)
                self.assertEqual(ctx.exception.code, code)

    def test_rename_collision(self):
        ws, project = self.fixture()
        with self.assertRaises(PbzError) as ctx:
            rename.rename(ws, project, "table", "Sales", "Orphan")
        self.assertEqual(ctx.exception.code, "NAME_TAKEN")

    def test_layout_map_and_overlap(self):
        ws, project = self.fixture()
        lay = layout.run(ws, project, "Overview")
        page = lay["pages"][0]
        self.assertTrue(page["map"][0].startswith("+"), "layout map border")
        self.assertEqual(len(page["map"]), layout.ROWS + 2, "layout map shape")
        self.assertTrue(any(f["code"] == "OVERLAP" for f in lay["findings"]), "overlap not detected")

    def test_layout_off_canvas_no_map(self):
        ws, project = self.fixture()
        vp = os.path.join(ws.mirror, "Parity.Report", "definition", "pages", "p1", "visuals", "v_card", "visual.json")
        with open(vp, encoding="utf-8") as f:
            v = json.load(f)
        v["position"].update(x=1250, width=200)
        with open(vp, "w", encoding="utf-8") as f:
            json.dump(v, f, indent=2)
        lay = layout.run(ws, project, "p1", show_map=False)
        self.assertTrue(any(f["code"] == "OFF_CANVAS" and f["visual"] == "v_card" for f in lay["findings"]), "off-canvas not detected")
        self.assertTrue("map" not in lay["pages"][0], "--no-map still drew the map")

    def test_bpa_fix_lifecycle(self):
        ws, project = self.fixture()
        fired = {f["rule"] for f in bpa.run(ws, project, "model")["findings"]}
        want = sorted(set(fix.FIXABLE) & fired)
        self.assertTrue({"HIDE_FOREIGN_KEYS", "NUMERIC_COLUMN_SUMMARIZE_BY"} <= set(want), f"fixable rules not firing: {want}")
        before = mirror.mirror_texts(ws, project)
        dry = fix.run(ws, project, want, dry_run=True)
        self.assertEqual(dry["result"], "DRY_RUN")
        self.assertTrue(dry["fixed"])
        self.assertEqual(mirror.mirror_texts(ws, project), before, "fix dry run wrote files")
        res = fix.run(ws, project, want)
        self.assertEqual(res["result"], "FIXED")
        self.assertEqual(res["fixed"], dry["fixed"])
        again = {f["rule"] for f in bpa.run(ws, project, "model")["findings"]}
        self.assertTrue(not ({"HIDE_FOREIGN_KEYS", "NUMERIC_COLUMN_SUMMARIZE_BY"} & again), "rules still fire after the fix")
        self.assertTrue(fix.run(ws, project, want)["result"] == "NOTHING_TO_FIX", "fix is not idempotent")
        res = mirror.push(ws, project)
        self.assertEqual(res["result"], "PUSHED")
        self.assertFalse(any(f["severity"] == "error" for f in res.get("findings", [])),
              f"push after fix: {res.get('result')} {res.get('findings')}")
        self._assert_pushed_matches_mirror(ws, project)

    def test_fix_unsupported(self):
        ws, project = self.fixture()
        with self.assertRaises(PbzError) as ctx:
            fix.run(ws, project, ["USE_THE_DIVIDE_FUNCTION_FOR_DIVISION"])
        self.assertEqual(ctx.exception.code, "UNSUPPORTED")


class RefactorFixtureGuardProbeTests(unittest.TestCase):
    """T47-10 red probe: fixture marker guarded, dead fragments removed."""

    def test_fixture_marker_is_guarded_and_dead_fragments_gone(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "test_refactor.py"), encoding="utf-8") as f:
            refactor_src = f.read()
        marker = "measure 'Base Unused' = [Total Sales] * 2"
        guard_at = refactor_src.find('assertIn("' + marker + '"')
        replace_at = refactor_src.find('text.replace("' + marker + '"')
        self.assertTrue(0 <= guard_at < replace_at,
                        "fixture marker must be asserted before replace")
        self.assertNotIn("Customer" + r"\b(?!Key)", refactor_src)
        with open(os.path.join(here, "test_rewrite_scopes.py"), encoding="utf-8") as f:
            scopes_src = f.read()
        self.assertNotIn("sys.path.insert(0, os.path.dirname(" + "__file__))", scopes_src)


class RefactorOutcomeProbeTests(unittest.TestCase):
    """T47-11 probe: captured results asserted, fixed items exact,
    token labels refreshed after pull, pushed tree checked."""

    def test_outcomes_are_asserted(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src.split("class RefactorOutcomeProbeTests")[0]
        self.assertIn('assertEqual(res["fixed"], dry["fixed"])', body)
        for field in ('"verb": "move"', '"measure": "Ship Sales"',
                      '"from": "Sales"', '"to": "Client Accounts"',
                      '"next": "pbz diff, pbz validate, then pbz push"',
                      'self.assertTrue(r["files"]'):
            self.assertIn(field, body)
        rename_case = body.split("def test_rename_table")[1].split("def test_")[0]
        self.assertLess(rename_case.index("mirror.push(ws, project)"),
                        rename_case.index("mirror.pull(ws, project)"),
                        "pull after push in rename case")
        self.assertEqual(body.count("self._assert_pushed_matches_mirror(ws, project)"), 4,
                         "pushed-tree comparison after each push")
        self.assertIn("project.model_dir", body)
        self.assertIn("project.report_dir", body)


class RefactorPrivateRootProbeTests(unittest.TestCase):
    # T47-1 checks fixture state and restoration of patched globals.
    def test_private_root_and_cleanup(self):
        sentinel = os.path.abspath("pbz-t47-1-sentinel")
        original_report_author = validate.report_author
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": sentinel}):
            case = RefactorTests()
            template_dir = None
            try:
                RefactorTests.setUpClass()
                from mirror_helpers import ParityTemplate
                template_dir = ParityTemplate._tmp.name
                try:
                    case.setUp()
                    with self.subTest(clause="stub report author"):
                        self.assertIsNot(validate.report_author, original_report_author)
                        self.assertEqual(validate.report_author(None, None, None), [])
                    ws, _ = case.fixture()
                    with self.subTest(clause="private root during fixture"):
                        self.assertEqual(os.environ["PBZ_PRIVATE_ROOT"], ws.private)
                finally:
                    case.doCleanups()
                with self.subTest(clause="restore sentinel"):
                    self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), sentinel)
                with self.subTest(clause="restore report author"):
                    self.assertIs(validate.report_author, original_report_author)
                with self.subTest(clause="remove fixture root"):
                    self.assertFalse(os.path.exists(ws.root))
            finally:
                try:
                    RefactorTests.tearDownClass()
                finally:
                    RefactorTests.doClassCleanups()
            with self.subTest(clause="remove template directory"):
                self.assertFalse(os.path.exists(template_dir))



class RefactorFixtureProbeTests(unittest.TestCase):
    """T47-14 probe: refactor fixture built once, copied per test."""

    def test_fixture_built_once_copied_per_test(self):
        from mirror_helpers import ParityTemplate
        ParityTemplate.reset()
        counts = {"build": 0, "pull": 0}
        orig_build, orig_pull = test_parity.build, mirror.pull

        def build(*args, **kw):
            counts["build"] += 1
            return orig_build(*args, **kw)

        def pull(*args, **kw):
            counts["pull"] += 1
            return orig_pull(*args, **kw)

        try:
            with patch.object(test_parity, "build", build), \
                    patch.object(mirror, "pull", pull):
                RefactorTests.setUpClass()
                try:
                    for _ in range(8):
                        case = RefactorTests()
                        try:
                            case.setUp()
                            case.fixture()
                        finally:
                            case.doCleanups()
                finally:
                    try:
                        RefactorTests.tearDownClass()
                    finally:
                        RefactorTests.doClassCleanups()
        finally:
            ParityTemplate.reset()
        self.assertEqual(counts, {"build": 1, "pull": 1})


if __name__ == "__main__":
    unittest.main()
