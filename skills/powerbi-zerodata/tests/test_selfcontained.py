"""Built-in replacements for external tools: three-way merge without git, PBIR integrity checks without
Microsoft's npm validator, and no runtime dependency on third-party binaries.

Run: python tests/test_selfcontained.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
import unittest.mock as mock

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz import pbircheck  # noqa: E402
from pbz.mirror import merge3  # noqa: E402


class MergeTests(unittest.TestCase):
    def test_merge3_clean_changes(self):
        base = "a\nb\nc\nd\ne\n"
        self.assertTrue(merge3(base, "A\nb\nc\nd\ne\n", "a\nb\nc\nd\nE\n") == ("A\nb\nc\nd\nE\n", True), "merge: both sides clean")
        self.assertTrue(merge3(base, "a\nB\nc\nd\ne\n", "a\nB\nc\nd\ne\n") == ("a\nB\nc\nd\ne\n", True), "merge: same change")

    def test_merge3_conflict(self):
        base = "a\nb\nc\nd\ne\n"
        m, clean = merge3(base, "a\nX\nc\nd\ne\n", "a\nY\nc\nd\ne\n")
        self.assertTrue(not clean and m == "a\n<<<<<<< mine\nX\n=======\nY\n>>>>>>> theirs\nc\nd\ne\n", f"merge: conflict {m!r}")

    def test_merge3_same_point_insertions(self):
        base = "a\nb\nc\nd\ne\n"
        m, clean = merge3(base, base + "m\n", base + "t\n")
        self.assertTrue(not clean and "<<<<<<< mine\nm\n=======\nt\n>>>>>>> theirs\n" in m, "merge: insertions at the same point")

    def test_merge3_deletion(self):
        base = "a\nb\nc\nd\ne\n"
        self.assertTrue(merge3(base, base, "a\nc\nd\ne\n") == ("a\nc\nd\ne\n", True), "merge: their deletion")

    def test_merge3_crlf(self):
        base = "a\nb\nc\nd\ne\n"
        m, clean = merge3("x\r\ny\r\n", "x\r\nY1\r\n", "x\r\nY2\r\n")
        self.assertTrue(not clean and "<<<<<<< mine\r\n" in m and m.endswith(">>>>>>> theirs\r\n"), "merge: CRLF markers")

    def test_merge3_no_final_newline(self):
        base = "a\nb\nc\nd\ne\n"
        m, clean = merge3("x\ny", "x\nP", "x\nQ")
        self.assertTrue(not clean and m == "x\n<<<<<<< mine\nP\n=======\nQ\n>>>>>>> theirs\n", f"merge: no final newline {m!r}")

class PbirIntegrityTests(unittest.TestCase):
    def setUp(self):
        import test_parity
        tmp = tempfile.TemporaryDirectory(prefix="pbzself-")
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        test_parity.build(root)
        self.rdir = os.path.join(root, "Parity.Report")
        self.d = os.path.join(self.rdir, "definition")

    def edit(self, rel, fn):
        p = os.path.join(self.d, *rel.split("/"))
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        fn(data)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def test_clean_report(self):
        clean_findings = [f for f in pbircheck.run(self.rdir) if f["severity"] == "error"]
        self.assertFalse(clean_findings, f"clean report flagged: {clean_findings}")

    def assert_defect(self, code, where, message):
        findings = pbircheck.run(self.rdir)
        self.assertTrue(any(f["severity"] == "error" and f["code"] == code
                            and f["where"] == "definition/" + where
                            and message in f["message"] for f in findings), findings)

    def test_page_order(self):
        self.edit("pages/pages.json", lambda j: j["pageOrder"].append("ghost"))
        self.assert_defect("PAGE_ORDER_MISSING_PAGE", "pages/pages.json", "pageOrder lists missing page ghost")

    def test_visual_name(self):
        self.edit("pages/p1/visuals/v_card/visual.json", lambda j: j.update(name="renamed"))
        self.assert_defect("VISUAL_NAME_MISMATCH", "pages/p1/visuals/v_card/visual.json", "visual name must equal its folder name (v_card)")

    def test_visual_position(self):
        self.edit("pages/p1/visuals/v_bar/visual.json", lambda j: j["position"].pop("width"))
        self.assert_defect("VISUAL_POSITION", "pages/p1/visuals/v_bar/visual.json", "position needs numeric x, y, width and height")

    def test_group_missing(self):
        self.edit("pages/p1/visuals/v_slicer/visual.json", lambda j: j.update(parentGroupName="noGroup"))
        self.assert_defect("GROUP_MISSING", "pages/p1/visuals/v_slicer/visual.json", "parentGroupName noGroup")

    def test_interaction(self):
        self.edit("pages/p1/page.json", lambda j: j.update(visualInteractions=[{"source": "v_bar", "target": "gone", "type": "NoFilter"}]))
        self.assert_defect("INTERACTION_MISSING_VISUAL", "pages/p1/page.json", "visual interaction target gone does not exist")

    def test_bookmark_file(self):
        self.edit("bookmarks/bookmarks.json", lambda j: j["items"].append({"name": "BmGone"}))
        self.assert_defect("BOOKMARK_MISSING_FILE", "bookmarks/bookmarks.json", "bookmark BmGone has no file")

    def test_bookmark_page(self):
        self.edit("bookmarks/BmUsed.bookmark.json", lambda j: j["explorationState"].update(activeSection="p9"))
        self.assert_defect("BOOKMARK_MISSING_PAGE", "bookmarks/BmUsed.bookmark.json", "activeSection p9 does not exist")

    def test_duplicate_report_measure(self):
        self.edit("reportExtensions.json", lambda j: j["entities"][0]["measures"].append(dict(j["entities"][0]["measures"][0])))
        self.assert_defect("DUPLICATE_REPORT_MEASURE", "reportExtensions.json", "report measure Report Margin defined twice")

    def test_page_json(self):
        os.makedirs(os.path.join(self.d, "pages", "p4"))
        self.assert_defect("PAGE_JSON_MISSING", "pages/p4", "page folder without page.json")

    def test_combined_defects(self):
        self.edit("pages/pages.json", lambda j: j["pageOrder"].append("ghost"))
        self.edit("pages/p1/visuals/v_card/visual.json", lambda j: j.update(name="renamed"))
        self.edit("pages/p1/visuals/v_bar/visual.json", lambda j: j["position"].pop("width"))
        self.edit("pages/p1/visuals/v_slicer/visual.json", lambda j: j.update(parentGroupName="noGroup"))
        self.edit("pages/p1/page.json", lambda j: j.update(visualInteractions=[{"source": "v_bar", "target": "gone", "type": "NoFilter"}]))
        self.edit("bookmarks/bookmarks.json", lambda j: j["items"].append({"name": "BmGone"}))
        self.edit("bookmarks/BmUsed.bookmark.json", lambda j: j["explorationState"].update(activeSection="p9"))
        self.edit("reportExtensions.json", lambda j: j["entities"][0]["measures"].append(dict(j["entities"][0]["measures"][0])))
        os.makedirs(os.path.join(self.d, "pages", "p4"))
        codes = {f["code"] for f in pbircheck.run(self.rdir) if f["severity"] == "error"}
        for want in ("PAGE_ORDER_MISSING_PAGE", "VISUAL_NAME_MISMATCH", "VISUAL_POSITION", "GROUP_MISSING",
                     "INTERACTION_MISSING_VISUAL", "BOOKMARK_MISSING_FILE", "BOOKMARK_MISSING_PAGE",
                     "DUPLICATE_REPORT_MEASURE", "PAGE_JSON_MISSING"):
            self.assertTrue(want in codes, f"PBIR check missed {want}: {sorted(codes)}")

    def test_traversal_outside_report(self):
        evil = r"..\..\outside"
        tmp = tempfile.TemporaryDirectory(prefix="pbztrav-")
        self.addCleanup(tmp.cleanup)
        trav_tmp = tmp.name
        rdir = os.path.join(trav_tmp, "Trav.Report")
        ddir = os.path.join(rdir, "definition")
        os.makedirs(os.path.join(rdir, "CustomVisuals"))
        os.makedirs(ddir)
        with open(os.path.join(rdir, "definition.pbir"), "w", encoding="utf-8") as f:
            json.dump({"version": "4.0", "datasetReference": {"byPath": {"path": "../model"}}}, f)
        with open(os.path.join(ddir, "report.json"), "w", encoding="utf-8") as f:
            json.dump({"resourcePackages": [{"name": evil, "type": "CustomVisual", "items": []}]}, f)
        report_norm = os.path.normpath(rdir)
        real_isfile = os.path.isfile
        probed_outside: list[str] = []

        def guarded_isfile(path):
            norm = os.path.normpath(path)
            try:
                inside = os.path.commonpath([norm, report_norm]) == report_norm
            except ValueError:
                inside = False
            if not inside:
                probed_outside.append(path)
            return real_isfile(path)

        with mock.patch("os.path.isfile", side_effect=guarded_isfile):
            trav_findings = pbircheck.run(rdir)
        self.assertTrue(not probed_outside, f"default has_package probed outside report: {probed_outside}")
        miss = [f for f in trav_findings if f["code"] == "PBIR_PRIVATE_VISUAL_PACKAGE_MISSING"]
        self.assertTrue(miss and evil in miss[0]["message"], f"traversal package name not flagged missing: {trav_findings}")


class RuntimeTests(unittest.TestCase):
    def test_external_executables(self):
        src = ""
        doctor_src = ""
        for f in sorted(os.listdir(os.path.join(SKILL, "pbz"))):
            if f.endswith(".py") and f != "guard.py":   # the guard names tools only to block them
                with open(os.path.join(SKILL, "pbz", f), encoding="utf-8") as source_file:
                    text = source_file.read()
                if f == "doctor.py":
                    doctor_src = text
                else:
                    src += text
        def odd_executables(source):
            calls = re.findall(r"subprocess\.run\(\s*\[([^\],]+)", source)
            allowed = {"exe", "str(exe)", "BRIDGE", "sys.executable", '"taskkill"'}
            # OS-shipped utilities are within the self-containment rule. taskkill is
            # the Windows process-tree kill; the stdlib has no Windows tree-kill.
            return [c.strip() for c in calls if c.strip() not in allowed and not c.strip().startswith(("REPORT_AUTHOR", "args"))]

        odd = odd_executables(src)
        doctor_calls = odd_executables(doctor_src)
        self.assertTrue(not odd, f"unexpected external executables: {odd}")
        self.assertTrue(doctor_calls == ['"git"', '"git"'], f"doctor may call git only: {doctor_calls}")
        with open(os.path.join(SKILL, "pbz", "mcp.py"), encoding="utf-8") as f:
            mcp_src = f.read()
        self.assertTrue(src.count('"taskkill"') == 1 and mcp_src.count('"taskkill"') == 1,
              "taskkill must occur exactly once, in mcp.py")
        self.assertTrue(odd_executables('subprocess.run(["eviltool", "x"])') == ['"eviltool"'],
              "external executable scan missed eviltool")
        self.assertTrue(not re.search(r"(?i)measure ?killer\.exe|tabulareditor\.exe|daxstudio|bravo\.exe|['\"]git['\"]", src),
              "a third-party binary is invoked")





class ScratchScriptWitnessTests(unittest.TestCase):
    def test_scratch_injected_failure_test_selfcontained(self):
        self.fail("scratch injected failure test_selfcontained")


if __name__ == "__main__":
    unittest.main()
