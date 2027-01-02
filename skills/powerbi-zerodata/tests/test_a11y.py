"""Accessibility audit, tab-order fix and phone layout on the synthetic parity project: alt text
(missing, token-only, too long, set through `pbz style`), hidden titles, reading-order tab order
with duplicates and hidden visuals, small fonts typed by the formatting catalog, WCAG contrast of
static colors, the no-phone-layout note, mobile.json placement / repositioning / removal, and a push.

Run: python tests/test_a11y.py
"""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import a11y, author, common, mirror, pbircheck, style, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def lit(v: str) -> dict:
    return {"expr": {"Literal": {"Value": v}}}


def synth_write(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(doc if isinstance(doc, str) else json.dumps(doc) + "\n")


def synth_card(**over):
    doc = {"name": "card1",
           "position": {"x": 0, "y": 0, "width": 200, "height": 100, "tabOrder": 0},
           "visual": {"visualType": "card"}}
    doc.update(over)
    return doc


class SyntheticAuditTests(unittest.TestCase):
    def test_synth_page_order_cannot_leave_mirror(self):
        with tempfile.TemporaryDirectory(prefix="pbz-a11y-order-") as td:
            report = os.path.join(td, "pbz-workspace", "Sales.Report")
            pages = os.path.join(report, "definition", "pages")
            outside = os.path.join(td, "outside", "Other.Report", "definition", "pages", "Secret")
            os.makedirs(pages)
            os.makedirs(outside)
            with open(os.path.join(outside, "page.json"), "w", encoding="utf-8") as handle:
                handle.write('{"displayName":"OUTSIDE"}')
            pid = os.path.relpath(outside, pages)
            with open(os.path.join(pages, "pages.json"), "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"pageOrder": [pid]}))
            got = a11y._pages(SimpleNamespace(mirror_report=report))
            self.assertTrue(not any(item[1] == "OUTSIDE" for item in got), f"pageOrder .. left the mirror: {got}")

    def synth(self, pages_json, page_docs=None, visual_docs=None, mobile_docs=None):
        root = self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-a11y-synth-"))
        ws2 = common.Workspace(root)
        synth_write(os.path.join(root, "Mini.pbip"), "{}")
        project2 = common.Project(ws2, "Mini")
        pages_dir = os.path.join(project2.mirror_report, "definition", "pages")
        synth_write(os.path.join(pages_dir, "pages.json"), pages_json)
        for pid in ("PageA", "PageB", "PageC"):
            if pid == "PageC" and not (page_docs and pid in page_docs):
                continue
            page_doc = (page_docs or {}).get(
                pid, {"name": pid, "displayName": pid, "width": 1280, "height": 720})
            synth_write(os.path.join(pages_dir, pid, "page.json"), page_doc)
            visual_doc = (visual_docs or {}).get(pid, synth_card())
            synth_write(os.path.join(pages_dir, pid, "visuals", "card1", "visual.json"),
                        visual_doc)
            if mobile_docs and pid in mobile_docs:
                synth_write(os.path.join(pages_dir, pid, "visuals", "card1", "mobile.json"),
                            mobile_docs[pid])
        return ws2, project2


    def synth_audit(self, pages_json, **kw):
        ws2, project2 = self.synth(pages_json, **kw)
        return a11y.audit(ws2, project2)


    def test_t235_exact_page_id_beats_display_name(self):
        ws2, project2 = self.synth(
            {"pageOrder": ["PageA", "PageB"]},
            page_docs={"PageA": {"name": "PageA", "displayName": "PageB", "width": 1280, "height": 720},
                       "PageB": {"name": "PageB", "displayName": "Other", "width": 1280, "height": 720}})
        pid, pname, _doc, _dir, _visuals = a11y._mutation_page(project2, "PageB")
        self.assertEqual(pid, "PageB", f"display-name page won over exact ID: {pid} ({pname})")

    def test_t235_case_insensitive_id_beats_display_name(self):
        ws2, project2 = self.synth(
            {"pageOrder": ["PageA", "PageB"]},
            page_docs={"PageA": {"name": "PageA", "displayName": "pageb", "width": 1280, "height": 720},
                       "PageB": {"name": "PageB", "displayName": "Other", "width": 1280, "height": 720}})
        pid, _pname, _doc, _dir, _visuals = a11y._mutation_page(project2, "pageb")
        self.assertEqual(pid, "PageB", f"display-name page won over case-insensitive ID: {pid}")

    def test_t235_duplicate_display_name_sorted_fallback(self):
        ws2, project2 = self.synth(
            {"pageOrder": ["PageA", "PageB"]},
            page_docs={"PageA": {"name": "PageA", "displayName": "Shared", "width": 1280, "height": 720},
                       "PageB": {"name": "PageB", "displayName": "Shared", "width": 1280, "height": 720}})
        pid, _pname, _doc, _dir, _visuals = a11y._mutation_page(project2, "Shared")
        self.assertEqual(pid, "PageA", f"duplicate display-name fallback not sorted-first: {pid}")

    def test_t235_unparseable_forced_page_still_raises(self):
        ws2, project2 = self.synth(
            {"pageOrder": ["PageA", "PageB"]},
            page_docs={"PageA": {"name": "PageA", "displayName": "PageB", "width": 1280, "height": 720},
                       "PageB": "{not json"})
        with self.assertRaises(PbzError):
            a11y._mutation_page(project2, "PageB")

    def test_t235_case_sensitive_id_beats_case_variant(self):
        # Requested "pageb" sorts after variant "PageB": red on base. No case-variant
        # directories: patch the listing, isdir/isfile, and page-file reads.
        docs = {"PageB": {"name": "PageB", "displayName": "Exact", "width": 1280, "height": 720},
                "pageb": {"name": "pageb", "displayName": "Variant", "width": 1280, "height": 720}}
        project2 = SimpleNamespace(mirror_report="/mirror/Canary.Report")

        def fake_require(_project, path):
            pid = os.path.basename(os.path.dirname(path))
            return docs[pid], json.dumps(docs[pid]), b""

        with mock.patch.object(a11y, "list_names", return_value=["PageB", "pageb"]), \
                mock.patch.object(a11y.os.path, "isdir", return_value=True), \
                mock.patch.object(a11y.os.path, "isfile", return_value=True), \
                mock.patch.object(a11y, "_require_json", side_effect=fake_require), \
                mock.patch.object(a11y, "_mutation_visuals", return_value=[]):
            pid, pname, _doc, _dir, _visuals = a11y._mutation_page(project2, "pageb")
        self.assertEqual((pid, pname), ("pageb", "Variant"),
                         f"case-sensitive ID did not win: {pid} ({pname})")

    def test_t235_unparseable_case_variant_still_raises(self):
        docs = {"PageB": {"name": "PageB", "displayName": "Exact", "width": 1280, "height": 720}}
        project2 = SimpleNamespace(mirror_report="/mirror/Canary.Report")

        def fake_require(_project, path):
            pid = os.path.basename(os.path.dirname(path))
            if pid not in docs:
                raise PbzError("REFUSED", "definition/pages/pageb/page.json")
            return docs[pid], json.dumps(docs[pid]), b""

        with mock.patch.object(a11y, "list_names", return_value=["PageB", "pageb"]), \
                mock.patch.object(a11y.os.path, "isdir", return_value=True), \
                mock.patch.object(a11y.os.path, "isfile", return_value=True), \
                mock.patch.object(a11y, "_require_json", side_effect=fake_require), \
                mock.patch.object(a11y, "_mutation_visuals", return_value=[]):
            with self.assertRaises(PbzError):
                a11y._mutation_page(project2, "PageB")

    def test_synth_page_order_int(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        got = self.synth_audit({"pageOrder": 5})
        self.assertTrue(got == valid, f"int pageOrder audit differs from valid: {got['summary']}")

    def test_synth_pages_json_list(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        got = self.synth_audit(["PageA"])
        self.assertTrue(got == valid, f"list pages.json audit differs from valid: {got['summary']}")

    def test_synth_page_json_list(self):
        got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                          page_docs={"PageB": ["PageB"]})
        self.assertTrue(got["pages"] == 1 and got["visuals"] == 1,
              f"list page.json not skipped: pages={got['pages']} visuals={got['visuals']}")
        self.assertTrue(all(f["page"] == "PageA" for f in got["findings"]),
              "list page.json: findings from the skipped page remain")

    def test_synth_visual_json_list(self):
        got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": ["card1"]})
        self.assertTrue(got["pages"] == 2 and got["visuals"] == 1,
              f"list visual.json not skipped: pages={got['pages']} visuals={got['visuals']}")
        self.assertTrue(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageA"
                  for f in got["findings"]),
              "list visual.json: PageA findings lost")

    def test_synth_page_binding_int(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                          page_docs={"PageA": {"name": "PageA", "displayName": "PageA",
                                               "width": 1280, "height": 720,
                                               "pageBinding": 5}})
        self.assertTrue(got == valid, f"int pageBinding audit differs from valid: {got['summary']}")

    def test_synth_valid_order_control(self):
        got = self.synth_audit({"pageOrder": ["PageB", "PageA"]})
        order = [f["page"] for f in got["findings"]
                 if f["code"] == "A11Y_ALT_TEXT_MISSING"]
        self.assertTrue(order == ["PageB", "PageA"], f"valid pageOrder not followed: {order}")

    def test_synth_string_page_order_control(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        got = self.synth_audit({"pageOrder": "PageBPageA"})
        self.assertTrue(got == valid, f"string pageOrder differs from directory order: {got['summary']}")

    def test_synth_dict_page_order_declared(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        got = self.synth_audit({"pageOrder": {"PageB": 1, "PageA": 1}})
        self.assertTrue(got == valid,
              f"dict pageOrder not normalized to directory order: {got['summary']}")

    def test_synth_repeated_page_id_declared(self):
        root = self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-a11y-synth-"))
        ws2 = common.Workspace(root)
        synth_write(os.path.join(root, "Mini.pbip"), "{}")
        project2 = common.Project(ws2, "Mini")
        pages_dir = os.path.join(project2.mirror_report, "definition", "pages")
        synth_write(os.path.join(pages_dir, "pages.json"), {"pageOrder": "AA"})
        synth_write(os.path.join(pages_dir, "A", "page.json"),
                    {"name": "A", "displayName": "A", "width": 1280, "height": 720})
        synth_write(os.path.join(pages_dir, "A", "visuals", "card1", "visual.json"),
                    synth_card())
        got = a11y.audit(ws2, project2)
        synth_write(os.path.join(pages_dir, "pages.json"), {"pageOrder": ["A"]})
        want = a11y.audit(ws2, project2)
        self.assertTrue(got == want and got["pages"] == 1 and got["visuals"] == 1,
              f"repeated page id audited more than once: pages={got['pages']} "
              f"visuals={got['visuals']} summary={got['summary']}")

    def test_synth_int_visual_type_control(self):
        card = synth_card()
        card["visual"]["visualType"] = 5
        got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                          visual_docs={"PageB": card})
        self.assertTrue(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageB"
                  for f in got["findings"]),
              "int visualType lost its alt-text finding")

    def test_synth_mobile_schema_tie(self):
        schema = ("https://developer.microsoft.com/json-schemas/fabric/item/report/"
                  "definition/visualContainerMobileState/{}/schema.json")
        ws2, project2 = self.synth(
            {"pageOrder": {"PageB": 1, "PageA": 1}},
            page_docs={"PageA": {"name": "PageA", "displayName": "PageA",
                                 "width": 1280, "height": 720},
                       "PageB": {"name": "PageB", "displayName": "PageB",
                                 "width": 1280, "height": 720},
                       "PageC": {"name": "PageC", "displayName": "PageC",
                                 "width": 1280, "height": 720}},
            mobile_docs={"PageA": {"$schema": schema.format("2.0.0"),
                                   "position": {"x": 0, "y": 0, "width": 320, "height": 100}},
                         "PageB": {"$schema": schema.format("2.1.0"),
                                   "position": {"x": 0, "y": 0, "width": 320, "height": 100}}})
        a11y.mobile(ws2, project2, "PageC", "all")
        written = os.path.join(project2.mirror_report, "definition", "pages", "PageC",
                               "visuals", "card1", "mobile.json")
        with open(written, encoding="utf-8") as handle:
            got_schema = json.load(handle)["$schema"]
        self.assertTrue(got_schema == schema.format("2.0.0"),
              f"mobile schema tie wrote {got_schema}, want the 2.0.0 schema")

    def test_synth_malformed_title(self):
        for title in ([5], [{"properties": 5}]):
            with self.subTest(title=title):
                card = synth_card()
                card["visual"]["visualContainerObjects"] = {"title": title}
                got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                                  visual_docs={"PageA": card})
                self.assertTrue(not any(f["code"] == "A11Y_TITLE_HIDDEN" for f in got["findings"]),
                      "malformed title produced A11Y_TITLE_HIDDEN")
                self.assertTrue(any(f["code"] == "A11Y_ALT_TEXT_MISSING" and f["page"] == "PageA"
                          for f in got["findings"]),
                      "malformed title: alt-text finding lost")

    def test_synth_malformed_visual_type(self):
        for vt in (["card"], {"t": "card"}):
            with self.subTest(vt=vt):
                card = synth_card()
                card["visual"]["visualType"] = vt
                got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                                  visual_docs={"PageB": card})
                self.assertTrue(got["visuals"] == 2, f"unhashable visualType not counted: {got['visuals']}")
                self.assertTrue(not any(f["page"] == "PageB" and f["code"].startswith("A11Y_ALT_TEXT")
                              for f in got["findings"]),
                      "unhashable visualType produced data-visual findings")

    def test_synth_malformed_parent_group(self):
        valid = self.synth_audit({"pageOrder": ["PageA", "PageB"]})
        for group in (["G"], {"id": "G"}):
            with self.subTest(group=group):
                card = synth_card(parentGroupName=group)
                got = self.synth_audit({"pageOrder": ["PageA", "PageB"]},
                                  visual_docs={"PageB": card})
                self.assertTrue(got == valid, f"unhashable parentGroupName differs from ungrouped: {got['summary']}")

    def test_synth_malformed_mobile(self):
        for pages_json, kw in (
            ({"pageOrder": 5}, {}),
            ({"pageOrder": ["PageA", "PageB"]}, {"page_docs": {"PageB": ["PageB"]}}),
            ({"pageOrder": ["PageA", "PageB"]}, {"visual_docs": {"PageB": ["card1"]}}),
        ):
            with self.subTest(pages_json=pages_json, documents=kw):
                ws2, project2 = self.synth(pages_json, **kw)
                out = a11y.mobile(ws2, project2, "PageA", "all")
                written = os.path.join(project2.mirror_report, "definition", "pages", "PageA",
                                       "visuals", "card1", "mobile.json")
                self.assertTrue(os.path.isfile(written) and out["placed"],
                      f"mobile placement wrote nothing: {out}")


class AccessibilityUnitTests(unittest.TestCase):
    def test_contrast_wcag_ratio(self):
        self.assertTrue(round(a11y.contrast("000000", "FFFFFF"), 1) == 21.0 and round(a11y.contrast("777777", "FFFFFF"), 2) == 4.48,
              "WCAG ratio formula")

    def test_reading_order_parent_cycle(self):
        got = a11y.reading_order([self.visual("R", None, 0), self.visual("A", "B", 100), self.visual("B", "A", 200)])
        self.assertTrue(got == ["R", "A", "B"], f"reading order omits a parent cycle: {got}")

    def test_reading_order_self_group(self):
        got = a11y.reading_order([self.visual("X", "X", 0)])
        self.assertTrue(got == ["X"], f"reading order omits a self-grouped visual: {got}")

    def test_reading_order_deep_chain(self):
        chain = [self.visual(f"G{i}", f"G{i - 1}" if i > 1 else None, (i - 1) * 100) for i in range(1, 11)]
        chain.append(self.visual("L", "G10", 1000))
        got = a11y.reading_order(chain)
        self.assertTrue(got == [f"G{i}" for i in range(1, 11)] + ["L"], f"reading order stops at a depth cap: {got}")

    def test_reading_order_complete_group(self):
        grouped = [self.visual("root", None, 0), self.visual("grp", None, 100), self.visual("m1", "grp", 200), self.visual("m2", "grp", 300)]
        got = a11y.reading_order(grouped)
        self.assertTrue(got == ["root", "grp", "m1", "m2"], f"reading order changed for a complete grouping: {got}")

    def test_reading_order_missing_parent(self):
        got = a11y.reading_order([self.visual("orphan", "ghost", 0), self.visual("plain", None, 100)])
        self.assertTrue(got == ["orphan", "plain"], f"a visual naming a nonexistent parent is not a root: {got}")

    def test_reading_order_row_tolerance(self):
        flat = [self.visual("b", None, 0, x=50), self.visual("a", None, 10, x=10), self.visual("c", None, 100, x=0)]
        got = a11y.reading_order(flat)
        self.assertTrue(got == ["a", "b", "c"], f"row tolerance or left-to-right order changed: {got}")

    def test_reading_order_leftover_preorder(self):
        pinned = [self.visual("R", None, 0), self.visual("A", "B", 100), self.visual("X", "X", 200), self.visual("C", "A", 300), self.visual("B", "A", 400)]
        got = a11y.reading_order(pinned)
        self.assertTrue(got == ["R", "A", "C", "B", "X"], f"leftover pass order is not start-then-pre-order: {got}")

    @staticmethod
    def visual(vid, group, y, x=0):
        return {"id": vid, "group": group, "pos": {"x": x, "y": y}}


class ParityAccessibilityTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbza11y-"))
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        self.ws = ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        self.project = project = ws.project()
        mirror.pull(ws, project)
        self.enterContext(mock.patch.object(validate, "report_author", return_value=[]))
        self.pg = pg = author.add_page(ws, project, "A11y Lab")["page"]
        self.ch = author.add_visual(ws, project, "clusteredColumnChart", pg, ["'Customer'[Segment]", "[Total Sales]"], pos="20,20,400,300")
        self.card = author.add_visual(ws, project, "card", pg, ["[Total Sales]"], pos="440,20,200,120")
        self.tb = author.add_visual(ws, project, "tableEx", pg, ["'Customer'[Name]", "[Total Sales]"], pos="20,340,620,300")
        self.txt = author.add_visual(ws, project, "textbox", pg, [], text="Notes", pos="660,20,200,60")

    def path(self, visual):
        return Path(self.ws.mirror, visual["files"][0])

    def codes(self, vid=None):
        return {f["code"] for f in a11y.audit(self.ws, self.project, self.pg)["findings"]
                if vid is None or f["visual"] == vid}

    def refused(self, fn, *args, code, **kw):
        with self.assertRaises(PbzError) as caught:
            fn(*args, **kw)
        error = caught.exception
        self.assertTrue(error.code == code, f"{fn.__name__}: {error.code} {error.detail} (want {code})")

    def test_alt_text_and_hidden_title(self):
        ws, project, pg = self.ws, self.project, self.pg
        ch, card, tb = self.ch, self.card, self.tb
        r = a11y.audit(ws, project, pg)
        missing = {f["visual"] for f in r["findings"] if f["code"] == "A11Y_ALT_TEXT_MISSING"}
        self.assertTrue(missing == {ch["id"], card["id"], tb["id"]}, f"alt text missing on data visuals only: {missing}")
        self.assertTrue(all("container.general.altText" in f.get("hint", "") for f in r["findings"] if f["code"] == "A11Y_ALT_TEXT_MISSING"),
              "alt-text hint")
        style.run(ws, project, pg, ch["id"], sets=["container.general.altText=Sales by customer segment"])
        gen = json.loads(self.path(ch).read_text(encoding="utf-8"))["visual"]["visualContainerObjects"]["general"]
        self.assertTrue(gen[0]["properties"]["altText"] == lit("'Sales by customer segment'"), f"style sets alt text: {gen}")
        self.assertTrue("A11Y_ALT_TEXT_MISSING" not in self.codes(ch["id"]), "alt text set through pbz style still reported")
        doc = json.loads(self.path(card).read_text(encoding="utf-8"))
        doc["visual"].setdefault("visualContainerObjects", {})["general"] = [{"properties": {"altText": lit("«lit#3»")}}]
        self.path(card).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        self.assertTrue("A11Y_ALT_TEXT_TOKEN" in self.codes(card["id"]), "token-only alt text not flagged")
        style.run(ws, project, pg, tb["id"], sets=["container.general.altText=" + "x" * 300])
        self.assertTrue("A11Y_ALT_TEXT_LONG" in self.codes(tb["id"]), "long alt text not flagged")
        style.run(ws, project, pg, tb["id"], sets=["container.general.altText=Customers and their sales", "container.title.show=false"])
        self.assertTrue("A11Y_TITLE_HIDDEN" in self.codes(tb["id"]), "hidden title not flagged")

    def test_font_and_contrast_findings(self):
        ws, project, pg = self.ws, self.project, self.pg
        ch = self.ch
        style.run(ws, project, pg, ch["id"], sets=["labels.fontSize=6", "container.title.fontSize=14"])
        small = [f for f in a11y.audit(ws, project, pg)["findings"] if f["code"] == "A11Y_SMALL_FONT"]
        self.assertTrue(len(small) == 1 and "labels.fontSize" in small[0]["message"], f"small font: {small}")
        style.run(ws, project, pg, ch["id"], sets=["container.title.fontColor=#777777", "container.title.background=#888888"])
        self.assertTrue("A11Y_LOW_CONTRAST" in self.codes(ch["id"]), "low contrast title not flagged")
        style.run(ws, project, pg, ch["id"], sets=["container.title.fontColor=#000000", "container.title.background=#FFFFFF"])
        self.assertTrue("A11Y_LOW_CONTRAST" not in self.codes(ch["id"]), "black on white flagged")

    # PKG-T4-04 A-a11y-5
    def contrast_findings(self, visual, section, obj, props, *, container_bg=None):
        path = self.path(visual)
        doc = json.loads(path.read_text(encoding="utf-8"))
        body = doc["visual"]
        for name in ("objects", "visualContainerObjects"):
            body[name] = {}
        body[section][obj] = [{"properties": props}]
        if container_bg is not None:
            body["visualContainerObjects"]["background"] = [{"properties": container_bg}]
        path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return [f for f in a11y.audit(self.ws, self.project, self.pg)["findings"]
                if f["visual"] == visual["id"] and f["code"] in
                {"A11Y_LOW_CONTRAST", "A11Y_CONTRAST_UNVERIFIED"}]

    def assert_contrast(self, findings, code, message=None):
        self.assertEqual([f["code"] for f in findings], [code] if code else [], findings)
        if code:
            self.assertEqual(findings[0]["severity"], "info" if code == "A11Y_CONTRAST_UNVERIFIED" else "warning")
        if message:
            self.assertIn(message, findings[0]["message"])

    def test_container_background_transparency(self):
        for percent, bg, fg, code, message in (
            (100, "#000000", "#000000", None, None),
            (50, "#FFFFFF", "#777777", "A11Y_CONTRAST_UNVERIFIED", "50%"),
            (0, "#FFFFFF", "#777777", "A11Y_LOW_CONTRAST", "4.48:1 (needs 4.5:1)"),
            (-5, "#FFFFFF", "#777777", "A11Y_LOW_CONTRAST", "4.48:1 (needs 4.5:1)"),
        ):
            with self.subTest(percent=percent):
                findings = self.contrast_findings(
                    self.ch, "visualContainerObjects", "title",
                    {"fontColor": lit(f"'{fg}'"), "fontSize": lit("10D")},
                    container_bg={"color": lit(f"'{bg}'"), "show": lit("true"),
                                  "transparency": lit(f"{percent}D")},
                )
                self.assert_contrast(findings, code, message)

    def test_same_object_background_transparency(self):
        low = "A11Y_LOW_CONTRAST"
        unverified = "A11Y_CONTRAST_UNVERIFIED"
        container = "visualContainerObjects"
        card = author.add_visual(self.ws, self.project, "cardVisual", self.pg, ["[Total Sales]"],
                                 pos="660,100,200,120")
        for case, visual, section, obj, fg, background, extra, code in (
            ("fillColor opaque", self.ch, container, "actionButtonSection", "textColor",
             "fillColor", {"fillTransparency": lit("0D")}, low),
            ("fillColor partial", self.ch, container, "actionButtonSection", "textColor",
             "fillColor", {"fillTransparency": lit("50D")}, unverified),
            ("fillColor invisible", self.ch, container, "actionButtonSection", "textColor",
             "fillColor", {"fillTransparency": lit("100D")}, None),
            ("fillColor falls through", self.ch, container, "actionButtonSection", "textColor",
             "fillColor", {"fillTransparency": lit("100D"), "backgroundColor": lit("'#FFFFFF'")}, None),
            ("backColor", self.tb, "objects", "columnHeaders", "fontColor",
             "backColor", {"backTransparency": lit("50D")}, unverified),
            ("fill", self.ch, "objects", "dataPoint", "defaultColor",
             "fill", {"fillTransparency": lit("50D")}, unverified),
            ("background invisible", self.ch, container, "title", "fontColor",
             "background", {"transparency": lit("100D")}, None),
            ("detailBackgroundColor", card, "objects", "referenceLabelDetail", "detailFontColor",
             "detailBackgroundColor", {"detailTransparency": lit("50D")}, unverified),
            ("themedBackground opaque", self.ch, container, "visualHeaderTooltip", "titleFontColor",
             "themedBackground", {}, low),
            ("themedBackground unknown", self.ch, container, "visualHeaderTooltip", "titleFontColor",
             "themedBackground", {"transparency": lit("50D")}, unverified),
            ("unclaimed backgroundTransparency", self.ch, container, "title", "fontColor",
             "background", {"backgroundTransparency": lit("50D")}, unverified),
            ("bare transparency wins", self.ch, container, "title", "fontColor",
             "background", {"backgroundTransparency": lit("50D"), "transparency": lit("100D")}, None),
            ("transparency claimed by fillColor", self.ch, container, "actionButtonSection", "textColor",
             "backgroundColor", {"fillColor": lit("'#FFFFFF'"), "fillTransparency": lit("0D")}, low),
            ("measure transparency", self.ch, container, "title", "fontColor", "background",
             {"transparency": {"expr": {"Measure": {
                 "Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Total Sales",
             }}}}, unverified),
        ):
            with self.subTest(case=case):
                findings = self.contrast_findings(
                    visual, section, obj, {fg: lit("'#000000'"), background: lit("'#000000'"), **extra},
                )
                self.assert_contrast(findings, code)

    def test_invisible_background_falls_through_to_low_contrast(self):
        for obj, props, container_bg in (
            ("actionButtonSection", {"textColor": lit("'#000000'"), "fillColor": lit("'#FFFFFF'"),
                                     "fillTransparency": lit("100D"), "backgroundColor": lit("'#000000'")}, None),
            ("title", {"fontColor": lit("'#000000'"), "background": lit("'#FFFFFF'"),
                       "transparency": lit("100D")}, {"color": lit("'#000000'"), "show": lit("true")}),
        ):
            with self.subTest(obj=obj):
                findings = self.contrast_findings(
                    self.ch, "visualContainerObjects", obj, props, container_bg=container_bg,
                )
                self.assert_contrast(findings, "A11Y_LOW_CONTRAST", "1.00:1 (needs 4.5:1)")

    def test_tab_order_flags_and_fix(self):
        ws, project, pg = self.ws, self.project, self.pg
        ch, card, tb, txt = self.ch, self.card, self.tb, self.txt
        order = [ch["id"], card["id"], txt["id"], tb["id"]]  # reading order: top row left to right, then the table
        self.assertTrue(a11y.reading_order(a11y._visuals(str(self.path(ch).parents[2]))) == order,
              "reading order")
        for i, v in enumerate((tb, txt, card, ch)):  # reversed keyboard order
            d = json.loads(self.path(v).read_text(encoding="utf-8"))
            d["position"]["tabOrder"] = i * 10
            self.path(v).write_text(json.dumps(d, indent=2), encoding="utf-8")
        self.assertTrue("A11Y_TAB_ORDER" in self.codes(), "wrong keyboard order not flagged")
        d = json.loads(self.path(card).read_text(encoding="utf-8"))
        d["position"]["tabOrder"] = 0
        self.path(card).write_text(json.dumps(d, indent=2), encoding="utf-8")
        self.assertTrue("A11Y_TAB_ORDER_DUPLICATE" in self.codes(), "duplicate tab order not flagged")
        r = a11y.fix_tab_order(ws, project, pg)
        self.assertTrue(r["order"] == order and r["changed"], f"fix tab order: {r}")
        self.assertTrue(not {"A11Y_TAB_ORDER", "A11Y_TAB_ORDER_DUPLICATE"} & self.codes(), "tab order still flagged after the fix")
        self.assertTrue(a11y.fix_tab_order(ws, project, pg)["changed"] == [], "tab order fix is not idempotent")
        d = json.loads(self.path(txt).read_text(encoding="utf-8"))
        d["isHidden"] = True
        self.path(txt).write_text(json.dumps(d, indent=2), encoding="utf-8")
        self.assertTrue("A11Y_HIDDEN_IN_TAB_ORDER" in self.codes(txt["id"]), "hidden visual in tab order not noted")
        self.assertTrue(a11y.fix_tab_order(ws, project, pg)["order"][-1] == txt["id"], "hidden visuals go last")

    def test_place_push_mobile_layout(self):
        ws, project, pg = self.ws, self.project, self.pg
        ch, card, tb, txt = self.ch, self.card, self.tb, self.txt
        style.run(ws, project, pg, ch["id"], sets=[
            "container.general.altText=Sales by customer segment", "labels.fontSize=6",
            "container.title.fontSize=14", "container.title.fontColor=#000000",
            "container.title.background=#FFFFFF",
        ])
        style.run(ws, project, pg, tb["id"], sets=[
            "container.general.altText=Customers and their sales", "container.title.show=false",
        ])
        doc = json.loads(self.path(card).read_text(encoding="utf-8"))
        doc["visual"].setdefault("visualContainerObjects", {})["general"] = [{"properties": {"altText": lit("«lit#3»")}}]
        self.path(card).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        doc = json.loads(self.path(txt).read_text(encoding="utf-8"))
        doc["isHidden"] = True
        self.path(txt).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        a11y.fix_tab_order(ws, project, pg)
        self.assertTrue("A11Y_NO_MOBILE_LAYOUT" in self.codes(), "missing phone layout not noted")
        r = a11y.mobile(ws, project, pg, "all")
        placed = {p["visual"]: p["box"] for p in r["placed"]}
        self.assertTrue(set(placed) == {ch["id"], card["id"], tb["id"]} and all(b[2] == a11y.PHONE_WIDTH for b in placed.values()),
              f"phone layout of the page: {r}")
        mj = json.loads(self.path(ch).with_name("mobile.json").read_text(encoding="utf-8"))
        self.assertTrue(mj["$schema"].startswith(a11y.MOBILE_SCHEMA + "/") and set(mj["position"]) >= {"x", "y", "width", "height"},
              f"mobile.json shape: {mj}")
        ys = sorted(b[1] for b in placed.values())
        self.assertTrue(ys[0] == 0 and all(b > a for a, b in zip(ys, ys[1:])), f"stacked placement: {ys}")
        self.assertTrue("A11Y_NO_MOBILE_LAYOUT" not in self.codes(), "phone layout still reported missing")
        a11y.mobile(ws, project, pg, card["id"], pos="10,500,150,90")
        mj = json.loads(self.path(card).with_name("mobile.json").read_text(encoding="utf-8"))
        self.assertTrue(mj["position"]["x"] == 10 and mj["position"]["width"] == 150, f"explicit phone position: {mj}")
        self.refused(a11y.mobile, ws, project, pg, card["id"], pos="10,500,-1,90", code="BAD_REQUEST")
        self.refused(a11y.mobile, ws, project, pg, "all", pos="0,0,10,10", code="BAD_REQUEST")
        self.refused(a11y.mobile, ws, project, pg, "nope", code="NOT_FOUND")
        r = a11y.mobile(ws, project, pg, card["id"], remove=True)
        self.assertTrue(r["removed"] == [card["id"]] and not self.path(card).with_name("mobile.json").exists(),
              f"remove phone position: {r}")
        self.assertTrue(not [f for f in pbircheck.run(project.mirror_report) if f["severity"] == "error"], "a11y edits fail PBIR checks")
        style.run(ws, project, pg, card["id"], sets=["container.general.altText=Total sales"])  # the planted token is not in the map
        calls = []

        def recording_author(*args, **kwargs):
            calls.append((args, kwargs))
            return []

        with mock.patch.object(validate, "report_author", recording_author):
            res = mirror.push(ws, project)
        self.assertTrue(calls, "push did not run the author validator")
        errs = [f for f in res.get("findings", []) if f["severity"] == "error"]
        self.assertTrue(res["result"] == "PUSHED" and not errs, f"push: {res.get('result')} {errs}")
        real = os.path.join(project.report_dir, os.path.relpath(os.path.dirname(self.path(ch)), project.mirror_report), "mobile.json")
        self.assertTrue(os.path.exists(real), "mobile.json not pushed to the real report")



class AuthorStubScopeProbeTests(unittest.TestCase):
    """T50-4 red probe: push runs under a recording validator, audit read closed."""

    def test_push_validator_is_recording_and_audit_read_closed(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            src = handle.read()
        body = src[src.index("def test_place_push_mobile_layout"):src.index("class AuthorStubScopeProbeTests")]
        self.assertTrue("recording" + "_author" in body, "push validator not recording")
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_audit.py"),
                  encoding="utf-8") as handle:
            audit_src = handle.read()
        self.assertFalse('saved = open(' in audit_src, "audit bare read remains")



class TabOrderAuditReuseProbeTests(unittest.TestCase):
    """T50-14 pin: post-fix absence check audits once for both tab-order codes.

    Already satisfied at base (single codes() call); this pin passes on base
    by design and claims no improvement.
    """

    def test_post_fix_absence_uses_one_codes_call(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for cls in tree.body:
            if not isinstance(cls, ast.ClassDef):
                continue
            for method in cls.body:
                if not (isinstance(method, ast.FunctionDef)
                        and method.name == "test_tab_order_flags_and_fix"):
                    continue
                for node in ast.walk(method):
                    if not (isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Attribute)
                            and node.func.attr == "assertTrue"):
                        continue
                    segment = ast.dump(node)
                    if "A11Y_TAB_ORDER_DUPLICATE" in segment and "still flagged" in segment:
                        calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)
                                 and isinstance(n.func, ast.Attribute)
                                 and n.func.attr == "codes"]
                        self.assertEqual(len(calls), 1)
                        self.assertIn("'A11Y_TAB_ORDER'", segment)
                        return
        self.fail("post-fix tab-order absence assertion not found")


if __name__ == "__main__":
    unittest.main()
