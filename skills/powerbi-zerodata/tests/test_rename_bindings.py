"""Offline regression tests for the shared rename bindings and atomic refusals."""
from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.sax.saxutils import quoteattr

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(__file__))

from pbz import consolidate, deps, describe, rename, tmdl, pbir, usage, unused
from pbz.common import PbzError
from pbz.tokens import apply_edits
import test_modeling_atomic as fixtures
from test_modeling_atomic import _bytes, _write


class RenameBindingsTests(unittest.TestCase):
    _project = fixtures.ModelingAtomicTests._project
    _column_project = fixtures.ModelingAtomicTests._column_project

    _describe_usage = {
        ("measure", "Sales", "Keep"): ["v1"],
        ("column", "Sales", "Amount"): ["v2"],
        ("column", "Other", "Alternate"): ["v3"],
    }

    def test_rename_splits_each_matching_document_once(self):
        class CountingText(str):
            splits = 0

            def splitlines(self, *args, **kwargs):
                self.splits += 1
                return super().splitlines(*args, **kwargs)

        ws, project, mdef = self._column_project()
        relative = "roles/Reader.tmdl"
        role = Path(mdef, relative)
        declaration = "\t\tcolumnPermission Amount\n"
        role_text = ("role Reader\n\ttablePermission Sales\n"
                     + (declaration + "\t\t\tmetadataPermission: none\n") * 100
                     + "\n" * 9798)
        self.assertEqual(len(role_text.splitlines()), 10_000)
        role.write_bytes(role_text.encode("utf-8"))
        model = tmdl.load_model(mdef)
        match = CountingText(model.docs[relative].text)
        unmatched = CountingText(model.docs["tables/Other.tmdl"].text)
        model.docs[relative].text = match
        model.docs["tables/Other.tmdl"].text = unmatched
        with patch.object(tmdl, "load_model", return_value=model), \
                patch.object(rename, "_verify_plan"), patch.object(rename, "apply_edits", wraps=apply_edits) as edits:
            rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        actual_edits = next(call.args[1] for call in edits.call_args_list if call.args[0] is match)
        expected = [(m.start(), m.end(), "Value") for m in re.finditer("Amount", str(match))]
        self.assertEqual(actual_edits, expected)
        self.assertEqual(role.read_bytes().decode("utf-8").replace("\r\n", "\n"), role_text.replace("Amount", "Value"))
        self.assertEqual((match.splits, unmatched.splits), (1, 0))

    def test_inventory_reuses_m_resolver(self):
        model = tmdl.Model()
        model.expressions["Query"] = None
        rel = "expressions.tmdl"
        doc = tmdl.parse(rel, "".join(f"expression E{i} = Query\n" for i in range(50)))
        model.docs[rel] = doc
        with patch.object(deps, "Resolver", wraps=deps.Resolver) as resolver:
            self.assertEqual(rename._inventory(model),
                             {(rel, "m", i, 0): ("table", "", "Query") for i in range(50)})
            self.assertEqual(resolver.call_count, 2)
            doc.regions.clear()
            resolver.reset_mock()
            self.assertEqual(rename._inventory(model), {})
            resolver.assert_called_once_with(model)

    def test_describe_usage_table(self):
        ws, project, _ = self._column_project()
        with patch.object(describe, "field_usage", return_value=self._describe_usage) as count:
            result = describe.describe(ws, project, "Sales")
        self.assertEqual(result, {
            "verb": "describe", "table": "Sales", "file": "tables/Sales.tmdl",
            "hidden": False, "calculated": False, "partitions": [],
            "rows_bucket": "unknown (run pbz index)",
            "columns": [{"column": "Sales[Amount]", "type": "int64", "class": "numeric",
                         "calculated": False, "hidden": False}],
            "measures": [{"name": "Keep", "folder": ""}],
            "hierarchies": {}, "relationships": [],
        })
        count.assert_not_called()

    def test_describe_usage_not_found(self):
        ws, project, _ = self._column_project()
        for target in ("[Missing]", "Sales[Missing]", "Missing", "Amount"):
            with self.subTest(target=target):
                with patch.object(describe, "field_usage", return_value=self._describe_usage) as count:
                    with self.assertRaises(PbzError) as caught:
                        describe.describe(ws, project, target)
                self.assertEqual(caught.exception.code, "NOT_FOUND")
                count.assert_not_called()

    def test_describe_usage_resolved_fields(self):
        ws, project, _ = self._column_project()
        for target, visual in (("[Keep]", "v1"), ("Sales[Amount]", "v2"), ("Alternate", "v3")):
            with self.subTest(target=target):
                with patch.object(describe, "field_usage", return_value=self._describe_usage) as count:
                    result = describe.describe(ws, project, target)
                self.assertEqual(result["used_by_visuals"], [visual])
                count.assert_called_once()

    def test_extension_entities_reads_per_rename(self):
        for kind, old, new in (("measure", "Keep", "Keep2"), ("column", "Amount", "Value"),
                               ("table", "Sales", "Sales2")):
            with self.subTest(kind=kind):
                ws, project, _ = self._column_project()
                before = _bytes(ws.mirror)
                with patch.object(rename, "_extension_entities", wraps=rename._extension_entities) as count:
                    result = rename.rename(ws, project, kind, old, new, table="Sales")
                if kind == "measure":
                    file = "Mini.SemanticModel/definition/tables/Sales.tmdl"
                    self.assertEqual(result["files"], [file])
                    key = os.path.normpath(file)
                    before[key] = before[key].replace(b"measure Keep =", b"measure Keep2 =")
                    self.assertEqual(_bytes(ws.mirror), before)
                self.assertEqual(count.call_count, 1)

    def test_extension_entities_early_refusal(self):
        ws, project, _ = self._column_project()
        _write(os.path.join(project.mirror_report, "definition", "reportExtensions.json"), "{")
        with patch.object(rename, "_extension_entities", wraps=rename._extension_entities) as count:
            self._assert_refused(ws, "NAME_TAKEN",
                                 lambda: rename.rename(ws, project, "measure", "Keep", "Elsewhere"))
        count.assert_not_called()

    def test_extension_entities_populated(self):
        ws, project, _ = self._column_project()
        _write(os.path.join(project.mirror_report, "definition", "reportExtensions.json"),
               json.dumps({"entities": [{"name": "Sales", "measures": [{"name": "Local", "expression": "1"}]}]}))
        with patch.object(rename, "_extension_entities", wraps=rename._extension_entities) as count:
            result = rename.rename(ws, project, "measure", "Keep", "Keep2")
        self.assertEqual(result["to"], "Keep2")
        self.assertEqual(count.call_count, 1)

    def test_extension_entities_fresh_between_operations(self):
        ws, project, _ = self._column_project()
        rename.rename(ws, project, "measure", "Keep", "Keep2")
        _write(os.path.join(project.mirror_report, "definition", "reportExtensions.json"),
               json.dumps({"entities": [{"name": "Other", "measures": [{"name": "Local", "expression": "1"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "measure", "Keep2", "Local"))

    def _assert_refused(self, ws, code, action):
        """Full refusal contract: `action()` raises `code`, commits nothing, and leaves the mirror byte-identical."""
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                action()
        self.assertEqual(caught.exception.code, code)
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)
        return caught.exception

    def _symlink_or_skip(self, link, target, **kwargs):
        """Create a symlink, skipping only for recognized privilege/platform unavailability.

        Windows ERROR_PRIVILEGE_NOT_HELD (winerror 1314), EPERM/EACCES on symlink
        creation, and NotImplementedError mean the host cannot grant the link, so
        the coverage is honestly reported as skipped. Any other setup error
        (for example ENOSPC) propagates and fails the test.
        """
        try:
            link.symlink_to(target, **kwargs)
        except NotImplementedError:
            self.skipTest("symlink creation is unavailable")
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314 or exc.errno in (errno.EPERM, errno.EACCES):
                self.skipTest("symlink creation is unavailable")
            raise

    def test_invalid_measure_and_column_destination_names(self):
        for kind, old in (("measure", "Keep"), ("column", "Amount")):
            for new in ("", "  ", " X", "X ", "X\nY", "X\tY"):
                with self.subTest(kind=kind, new=new):
                    ws, project, _ = self._column_project()
                    before = _bytes(ws.mirror)
                    try:
                        with self.assertRaises(PbzError) as caught:
                            rename.rename(ws, project, kind, old, new, table="Sales")
                        self.assertEqual(
                            (caught.exception.code, caught.exception.detail),
                            ("BAD_REQUEST", f"{kind} names cannot be blank, padded or contain control characters"),
                        )
                    finally:
                        self.assertEqual(_bytes(ws.mirror), before)

    def test_valid_measure_and_column_destination_names(self):
        for kind, old in (("measure", "Keep"), ("column", "Amount")):
            with self.subTest(kind=kind):
                ws, project, mdef = self._column_project()
                path = Path(mdef, "tables", "Sales.tmdl")
                result = rename.rename(ws, project, kind, old, "New Name", table="Sales")
                result["files"] = sorted(result["files"])
                self.assertEqual(result, {
                    "verb": "rename", "kind": kind, "table": "Sales", "from": old, "to": "New Name",
                    "files": (["Mini.SemanticModel/definition/tables/Sales.tmdl"] if kind == "measure" else [
                        "Mini.SemanticModel/definition/roles/Reader.tmdl",
                        "Mini.SemanticModel/definition/tables/Other.tmdl",
                        "Mini.SemanticModel/definition/tables/Sales.tmdl",
                    ]),
                    "next": "pbz diff, then pbz push",
                })
                self.assertIn(f"{kind} 'New Name'", path.read_text(encoding="utf-8"))

    def test_column_rename_to_other_tables_column_name_succeeds(self):
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": name},
             "queryRef": f"{table}.{name}", "nativeQueryRef": name}
            for table, name in (("Sales", "Region"), ("Other", "City"))]}
        ws, project, mdef, path = self._report_project(obj)
        sales, other = Path(mdef, "tables", "Sales.tmdl"), Path(mdef, "tables", "Other.tmdl")
        sales.write_text("table Sales\n\tcolumn Region\n\t\tdataType: string\n")
        other.write_text("table Other\n\tcolumn City\n\t\tdataType: string\n")
        before_other = other.read_bytes()
        result = rename.rename(ws, project, "column", "Region", "City", table="Sales")
        self.assertEqual(result["to"], "City")
        projections = json.loads(path.read_text())["projections"]
        self.assertEqual(projections[0]["queryRef"], "Sales.City")
        self.assertEqual(projections[0]["nativeQueryRef"], "City")
        self.assertEqual(projections[0]["Column"]["Property"], "City")
        self.assertEqual(projections[1], obj["projections"][1])
        self.assertEqual(other.read_bytes(), before_other)
        self.assertEqual(sales.read_text(), "table Sales\n\tcolumn City\n\t\tdataType: string\n")

    def test_column_rename_same_table_collision_refused(self):
        ws, project, mdef, _path = self._report_project({"refs": []})
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n\tcolumn City\n\t\tdataType: string\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Region", "City", table="Sales")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_measure_name_conflict_refused(self):
        ws, project, mdef, _path = self._report_project({"refs": []})
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n")
        other = Path(mdef, "tables", "Other.tmdl")
        other.write_text(other.read_text() + "\tmeasure City = 1\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Region", "City", table="Sales")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_variation_selector_metadata_follows(self):
        old = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        obj = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "OrderDate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old}],
            "objects": {"dataPoint": [{"selector": {"metadata": old}}]}}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
        after = json.loads(path.read_text())
        expected = "Sales.Order Date.Variation.Date Hierarchy.Year"
        self.assertEqual(after["projections"][0]["queryRef"], expected)
        self.assertEqual(after["objects"]["dataPoint"][0]["selector"]["metadata"], expected)
        pvs = after["projections"][0]["HierarchyLevel"]["Expression"]["Hierarchy"]["Expression"]["PropertyVariationSource"]
        self.assertEqual(pvs["Property"], "Order Date")
        self.assertEqual(Path(mdef, "tables", "Sales.tmdl").read_text(),
                         "table Sales\n\tcolumn 'Order Date'\n\t\tdataType: dateTime\n")

    def test_column_rename_destination_queryref_collision_refused(self):
        # Another table's projection already answers to the destination
        # queryRef text: rewriting the target's queryRef onto it would
        # leave the selector naming that string pointing at either one.
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Region"},
             "queryRef": "Sales.Region"},
            {"Column": {"Expression": {"SourceRef": {"Entity": "Geo"}}, "Property": "City"},
             "queryRef": "Sales.City"}],
            "objects": {"values": [{"selector": {"metadata": "Sales.City"}}]}}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n")
        Path(mdef, "tables", "Geo.tmdl").write_text(
            "table Geo\n\tcolumn City\n\t\tdataType: string\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Region", "City", table="Sales")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_queryref_collision_via_native_ref_refused(self):
        # A nativeQueryRef text must not confer queryRef ownership: the
        # arithmetic projection's unowned queryRef already reads "A.Y", so
        # rewriting A[X]'s queryRef onto it would strand the selector.
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "A"}}, "Property": "X"},
             "queryRef": "A.X", "nativeQueryRef": "A.Y"},
            {"Arithmetic": {"Left": {"Column": {"Expression": {"SourceRef": {"Entity": "B"}},
                                            "Property": "Y"}},
                            "Right": {"Literal": {"Value": "1L"}}, "Operator": 0},
             "queryRef": "A.Y"}],
            "selector": {"metadata": "A.Y"}}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "A.tmdl").write_text(
            "table A\n\tcolumn X\n\t\tdataType: int64\n")
        Path(mdef, "tables", "B.tmdl").write_text(
            "table B\n\tcolumn Y\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "X", "Y", table="A")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_same_field_queryref_merge_refused(self):
        # The same field projected twice under distinct queryRefs: rewriting
        # the canonical one onto the custom one would merge the identifiers
        # a formatting selector uses to tell the projections apart.
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "A"}}, "Property": "X"},
             "queryRef": "A.X"},
            {"Column": {"Expression": {"SourceRef": {"Entity": "A"}}, "Property": "X"},
             "queryRef": "A.Y"}],
            "objects": {"values": [{"selector": {"metadata": "A.Y"}}]}}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "A.tmdl").write_text(
            "table A\n\tcolumn X\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "X", "Y", table="A")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_dotted_name_path_collision_refused(self):
        # Renaming A[X] to "B.C" would give it the qualified path A.B.C,
        # already owned by column C of table "A.B": the destination path
        # ownership check refuses before any write, with or without an
        # additional dotted column present.
        for extra in ("", "\n\tcolumn 'B.C'\n\t\tdataType: int64\n"):
            ws, project, mdef, _path = self._report_project({"queryRef": "A.B.C"})
            Path(mdef, "tables", "A.tmdl").write_text(
                "table A\n\tcolumn X\n\t\tdataType: int64\n")
            Path(mdef, "tables", "A.B.tmdl").write_text(
                "table 'A.B'\n\tcolumn C\n\t\tdataType: int64\n" + extra)
            before = _bytes(ws.mirror)
            with patch("pbz.rename.commit_bytes") as commit:
                with self.assertRaises(PbzError) as caught:
                    rename.rename(ws, project, "column", "X", "B.C", table="A")
            self.assertEqual(caught.exception.code, "NAME_TAKEN")
            commit.assert_not_called()
            self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_wrapped_selector_destination_path_refused(self):
        # The wrapped selector Sum(A.X) would be rewritten to Sum(A.Y),
        # which is also the literal qualified path of column 'Y)' in the
        # table named 'Sum(A': the string rename refuses before any write.
        ws, project, mdef, _path = self._report_project({"selector": {"metadata": "Sum(A.X)"}})
        Path(mdef, "tables", "A.tmdl").write_text(
            "table A\n\tcolumn X\n\t\tdataType: int64\n")
        Path(mdef, "tables", "Sum(A.tmdl").write_text(
            "table 'Sum(A'\n\tcolumn Y\n\t\tdataType: int64\n\tcolumn 'Y)'\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "X", "Y", table="A")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_orphan_variation_selector_follows(self):
        # A variation selector in a file with no proven projection for it
        # (here a bookmark file) is a pure path extension of the target:
        # the target is its only possible owner, so it follows the rename
        # instead of being left pointing at the old path.
        old = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        new = "Sales.Order Date.Variation.Date Hierarchy.Year"
        obj = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "OrderDate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old}],
            "objects": {"dataPoint": [{"selector": {"metadata": old}}]}}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        bookmark = Path(project.mirror_report, "definition", "bookmarks", "Bm1.bookmark.json")
        bookmark.parent.mkdir(parents=True, exist_ok=True)
        bookmark.write_text(json.dumps({"objects": {"labels": [{"selector": {"metadata": old}}]}}))
        rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
        self.assertEqual(json.loads(path.read_text())["objects"]["dataPoint"][0]["selector"]["metadata"], new)
        self.assertEqual(json.loads(bookmark.read_text())["objects"]["labels"][0]["selector"]["metadata"], new)

    def test_column_rename_orphan_selector_claimed_by_other_projection_stays(self):
        # The bookmark selector's text is the queryRef of a projection
        # owned by Sales[ShipDate], even though it spells a path extension
        # of the renamed column: the claim leaves the selector with its
        # projection instead of following the rename away from it.
        old = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                          "Property": "ShipDate"}, "queryRef": old}]}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n"
            "\tcolumn ShipDate\n\t\tdataType: dateTime\n")
        bookmark = Path(project.mirror_report, "definition", "bookmarks", "Bm1.bookmark.json")
        bookmark.parent.mkdir(parents=True, exist_ok=True)
        bookmark.write_text(json.dumps({"selector": {"metadata": old}}))
        rename.rename(ws, project, "column", "OrderDate", "BookedDate", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], old)
        self.assertEqual(json.loads(bookmark.read_text())["selector"]["metadata"], old)

    def test_column_rename_cross_file_queryref_landing_refused(self):
        # A rewritten queryRef must not land on a queryRef another file's
        # projection answers to: here Sales[ShipDate]'s projection in a
        # second visual already reads "Sales.BookedDate", so renaming
        # OrderDate to BookedDate would leave two projections of different
        # fields sharing one identifier across the report.
        def proj(prop, qr):
            return {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                "Property": prop}, "queryRef": qr}]}
        ws, project, mdef, _path = self._report_project(proj("OrderDate", "Sales.OrderDate"))
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n"
            "\tcolumn ShipDate\n\t\tdataType: dateTime\n")
        report = Path(project.mirror_report, "definition")
        (report / "visual2.json").write_text(json.dumps(proj("ShipDate", "Sales.BookedDate")))
        bookmarks = report / "bookmarks"
        bookmarks.mkdir(parents=True, exist_ok=True)
        (bookmarks / "Bm1.bookmark.json").write_text(
            json.dumps({"selector": {"metadata": "Sales.OrderDate"}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "OrderDate", "BookedDate", table="Sales")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_selector_claimed_by_other_projection_stays(self):
        # The selector's text spells the renamed column's path, but the
        # only projection carrying that text as its queryRef is owned by
        # T[B] and does not move: the claim keeps the selector with its
        # projection instead of rewriting it away.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                          "Property": "B"}, "queryRef": "T.A"}]}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n\tcolumn B\n\t\tdataType: int64\n")
        other = Path(project.mirror_report, "definition", "other.json")
        other.write_text(json.dumps({"selector": {"metadata": "T.A"}}))
        rename.rename(ws, project, "column", "A", "C", table="T")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "T.A")
        self.assertEqual(json.loads(other.read_text())["selector"]["metadata"], "T.A")

    def test_column_rename_cross_file_same_field_queryref_merge_refused(self):
        # The same field projected in two files under distinct queryRefs:
        # rewriting the canonical one onto the custom one would merge the
        # identifiers across the report, just as in the one-file case.
        def proj(qr):
            return {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                                "Property": "A"}, "queryRef": qr}]}
        ws, project, mdef, _path = self._report_project(proj("T.A"))
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n")
        (Path(project.mirror_report, "definition", "visual2.json")).write_text(
            json.dumps(proj("T.C")))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "A", "C", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_selector_landing_on_other_queryref_refused(self):
        # The selector follows the rename onto "T.New", which is already
        # the unchanged queryRef of T[Keep]'s projection in the same
        # report: the selector would end up naming that projection.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                          "Property": "Keep"}, "queryRef": "T.New"}]}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn Old\n\t\tdataType: int64\n\tcolumn Keep\n\t\tdataType: int64\n")
        other = Path(project.mirror_report, "definition", "other.json")
        other.write_text(json.dumps({"selector": {"metadata": "T.Old"}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Old", "New", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_selector_claim_beats_local_candidate(self):
        # The selector's text "Old" is the queryRef of T[Keep]'s
        # projection in another file, so the claim keeps it there; the
        # target projection's own bound nativeQueryRef "Old" in the
        # selector's file must not supply a candidate that overrides it.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                          "Property": "Old"},
                                "queryRef": "T.Old", "nativeQueryRef": "Old"}],
               "objects": {"values": [{"selector": {"metadata": "Old"}}]}}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn Old\n\t\tdataType: int64\n\tcolumn Keep\n\t\tdataType: int64\n")
        visual_a = Path(project.mirror_report, "definition", "visualA.json")
        visual_a.write_text(json.dumps({"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "T"}}, "Property": "Keep"},
             "queryRef": "Old"}]}))
        rename.rename(ws, project, "column", "Old", "New", table="T")
        after = json.loads(path.read_text())
        self.assertEqual(after["objects"]["values"][0]["selector"]["metadata"], "Old")
        self.assertEqual(json.loads(visual_a.read_text())["projections"][0]["queryRef"], "Old")

    def test_column_rename_selector_must_land_with_claiming_projection(self):
        # The claiming projection's queryRef is a path-like identifier the
        # plain column rename does not rewrite, so a selector that
        # followed the path shape away from it would match nothing: the
        # verifier refuses before any write.
        old = "T.A.Date Hierarchy.Year"
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                          "Property": "A"}, "queryRef": old}]}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n")
        other = Path(project.mirror_report, "definition", "other.json")
        other.write_text(json.dumps({"selector": {"metadata": old}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "A", "B", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_case_only_orphan_variation_selector_follows(self):
        old = "Sales.orderdate.Variation.Date Hierarchy.Year"
        new = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        obj = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "orderdate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old}]}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn orderdate\n\t\tdataType: dateTime\n")
        bookmark = Path(project.mirror_report, "definition", "bookmarks", "b1.bookmark.json")
        bookmark.parent.mkdir(parents=True, exist_ok=True)
        bookmark.write_text(json.dumps({"selector": {"metadata": old}}))
        rename.rename(ws, project, "column", "orderdate", "OrderDate", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], new)
        self.assertEqual(json.loads(bookmark.read_text())["selector"]["metadata"], new)

    def test_column_rename_both_claims_unaffected_selector_succeeds(self):
        # The selector's text is claimed by a stale target queryRef in one
        # file and by its own other-field projection in its file, but
        # nothing in the rename would move the selector or either
        # claiming queryRef, so the contested claim alone does not refuse.
        def proj(prop, qr, sel=False):
            obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                               "Property": prop}, "queryRef": qr}]}
            if sel:
                obj["objects"] = {"values": [{"selector": {"metadata": qr}}]}
            return obj
        ws, project, mdef, _path = self._report_project(proj("Region", "Sales.Area"))
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n\tcolumn Area\n\t\tdataType: string\n")
        visual_b = Path(project.mirror_report, "definition", "visualB.json")
        visual_b.write_text(json.dumps(proj("Area", "Sales.Area", sel=True)))
        rename.rename(ws, project, "column", "Region", "Territory", table="Sales")
        after = json.loads(visual_b.read_text())
        self.assertEqual(after["objects"]["values"][0]["selector"]["metadata"], "Sales.Area")

    def test_column_rename_selector_left_behind_by_carrier_refused(self):
        # The selector's text is the wrapped queryRef of an aggregation
        # projection; the projection follows the rename while the
        # selector, whose string is also the literal path of an unrelated
        # column, would stay behind matching nothing.
        obj = {"projections": [{"Aggregation": {"Expression": {"Column": {
            "Expression": {"SourceRef": {"Entity": "T"}}, "Property": "A"}}, "Function": 0},
            "queryRef": "Sum(T.A)"}]}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n")
        Path(mdef, "tables", "Sum(T.tmdl").write_text(
            "table 'Sum(T'\n\tcolumn 'A)'\n\t\tdataType: int64\n")
        other = Path(project.mirror_report, "definition", "other.json")
        other.write_text(json.dumps({"selector": {"metadata": "Sum(T.A)"}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "A", "B", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_unowned_variation_queryref_follows(self):
        # An unowned queryRef carrying the variation path (a standalone
        # reference in a bookmark file) is a pure path extension of the
        # target: it follows the rename alongside the projections and
        # selectors naming the same text, in every combination.
        old = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        new = "Sales.Order Date.Variation.Date Hierarchy.Year"
        visual = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "OrderDate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old}],
            "objects": {"dataPoint": [{"selector": {"metadata": old}}]}}
        for bookmark_obj in ({"selector": {"metadata": old}, "queryRef": old},
                             {"queryRef": old}):
            ws, project, mdef, path = self._report_project(visual)
            Path(mdef, "tables", "Sales.tmdl").write_text(
                "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
            bookmark = Path(project.mirror_report, "definition", "bookmarks", "B1.bookmark.json")
            bookmark.parent.mkdir(parents=True, exist_ok=True)
            bookmark.write_text(json.dumps(bookmark_obj))
            rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
            after = json.loads(bookmark.read_text())
            self.assertEqual(after["queryRef"], new)
            if "selector" in bookmark_obj:
                self.assertEqual(after["selector"]["metadata"], new)
            self.assertEqual(json.loads(path.read_text())["objects"]["dataPoint"][0]["selector"]["metadata"], new)

    def test_column_rename_mixed_casing_sibling_selector_follows(self):
        # Two projections of the same field, one queryRef already at the
        # destination casing: the selector adopting the new casing lands
        # on the same field's text, not on a foreign projection.
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "orderdate"},
             "queryRef": "Sales.orderdate"},
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "orderdate"},
             "queryRef": "Sales.OrderDate"}],
            "selector": {"metadata": "Sales.orderdate"}}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn orderdate\n\t\tdataType: decimal\n")
        rename.rename(ws, project, "column", "orderdate", "OrderDate", table="Sales")
        after = json.loads(path.read_text())
        self.assertEqual(after["selector"]["metadata"], "Sales.OrderDate")
        self.assertEqual([p["queryRef"] for p in after["projections"]],
                         ["Sales.OrderDate", "Sales.OrderDate"])

    def test_column_rename_bookmark_queryref_link_split_refused(self):
        # A fieldless queryRef in a bookmark's explorationState names the
        # visual's only projection by its text "T.A"; that projection is
        # owned by U[X] and keeps the text, so the bookmark reference
        # must not follow the T[A] rename away from it.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "U"}},
                                          "Property": "X"}, "queryRef": "T.A"}]}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n")
        Path(mdef, "tables", "U.tmdl").write_text(
            "table U\n\tcolumn X\n\t\tdataType: int64\n")
        bookmark = Path(project.mirror_report, "definition", "bookmarks", "Bm1.bookmark.json")
        bookmark.parent.mkdir(parents=True, exist_ok=True)
        bookmark.write_text(json.dumps({"sections": {"p": {"visualContainers": {"v": {
            "singleVisual": {"projections": {"Values": [{"queryRef": "T.A"}]}}}}}}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "A", "B", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_table_rename_selector_link_split_refused(self):
        # On a table rename, a bookmark selector naming another table's
        # projection by its custom queryRef text must not be carried to
        # the new table prefix while its projection stays behind.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "U"}},
                                          "Property": "B"},
                                "queryRef": "S.A", "nativeQueryRef": "B"}]}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "S.tmdl").write_text(
            "table S\n\tcolumn A\n\t\tdataType: int64\n")
        Path(mdef, "tables", "U.tmdl").write_text(
            "table U\n\tcolumn B\n\t\tdataType: int64\n")
        bookmark = Path(project.mirror_report, "definition", "bookmarks", "Bm1.bookmark.json")
        bookmark.parent.mkdir(parents=True, exist_ok=True)
        bookmark.write_text(json.dumps({"selector": {"metadata": "S.A"}}))
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "table", "S", "T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_native_label_does_not_drag_selector(self):
        # The selector's text coincides with the target projection's
        # nativeQueryRef label and with the qualified path of the
        # untouched column U[C]; a native label is not a projection
        # identifier, so it must not supply the selector's candidate.
        obj = {"projections": [{"Column": {"Expression": {"SourceRef": {"Entity": "T"}},
                                          "Property": "U.C"},
                                "queryRef": "T.U.C", "nativeQueryRef": "U.C"}],
               "objects": {"dataPoint": [{"selector": {"metadata": "U.C"}, "properties": {}}]}}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn 'U.C'\n\t\tdataType: int64\n")
        Path(mdef, "tables", "U.tmdl").write_text(
            "table U\n\tcolumn C\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "U.C", "Fresh", table="T")
        after = json.loads(path.read_text())
        self.assertEqual(after["projections"][0]["queryRef"], "T.Fresh")
        self.assertEqual(after["projections"][0]["nativeQueryRef"], "Fresh")
        self.assertEqual(after["objects"]["dataPoint"][0]["selector"]["metadata"], "U.C")

    def test_column_rename_extension_shaped_literal_path_preserved(self):
        # The string is a pure path extension of T[A] and simultaneously
        # the literal qualified path of the sibling column named
        # "A.Variation.Date Hierarchy.Year": the literal owner wins, so a
        # selector and an unowned queryRef carrying it stay unchanged.
        text = "T.A.Variation.Date Hierarchy.Year"
        for obj in ({"selector": {"metadata": text}}, {"queryRef": text}):
            ws, project, mdef, path = self._report_project(obj)
            Path(mdef, "tables", "T.tmdl").write_text(
                "table T\n\tcolumn A\n\t\tdataType: int64\n"
                "\tcolumn 'A.Variation.Date Hierarchy.Year'\n\t\tdataType: int64\n")
            rename.rename(ws, project, "column", "A", "B", table="T")
            after = json.loads(path.read_text())
            got = after["selector"]["metadata"] if "selector" in obj else after["queryRef"]
            self.assertEqual(got, text)

    def test_column_rename_dotted_sibling_path_not_followed(self):
        # The bookmark string extends the path of the dotted sibling
        # column 'Order.Date' more specifically than the target's own
        # path, so it belongs to the sibling's variation and must not
        # follow the rename of Sales[Order], with or without the
        # sibling's projection present.
        text = "Sales.Order.Date.Variation.Date Hierarchy.Year"
        visual = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "Order.Date"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": text}]}
        for obj in (visual, {"projections": []}):
            ws, project, mdef, _path = self._report_project(obj)
            Path(mdef, "tables", "Sales.tmdl").write_text(
                "table Sales\n\tcolumn Order\n\t\tdataType: int64\n"
                "\tcolumn 'Order.Date'\n\t\tdataType: dateTime\n")
            bookmark = Path(project.mirror_report, "definition", "bookmarks", "B1.bookmark.json")
            bookmark.parent.mkdir(parents=True, exist_ok=True)
            bookmark.write_text(json.dumps({"queryRef": text}))
            rename.rename(ws, project, "column", "Order", "Ord", table="Sales")
            self.assertEqual(json.loads(bookmark.read_text())["queryRef"], text)
            declarations = Path(mdef, "tables", "Sales.tmdl").read_text(encoding="utf-8-sig").splitlines()
            self.assertIn('\tcolumn Ord', declarations, "rename destination missing")
            self.assertNotIn('\tcolumn Order', declarations)

    def test_column_rename_selector_aggregation_landing_refused(self):
        # The selector naming the plain column would follow the rename
        # onto "T.B", already the unchanged queryRef of the Sum
        # aggregation of the same column: an aggregation is a different
        # projection identity, so the landing refuses before writing.
        obj = {"projections": [{"Aggregation": {"Expression": {"Column": {
            "Expression": {"SourceRef": {"Entity": "T"}}, "Property": "A"}}, "Function": 0},
            "queryRef": "T.B"}],
            "objects": {"values": [{"selector": {"metadata": "T.A"}, "properties": {}}]}}
        ws, project, mdef, _path = self._report_project(obj)
        Path(mdef, "tables", "T.tmdl").write_text(
            "table T\n\tcolumn A\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "A", "B", table="T")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_bare_string_captured_by_new_qualified_path_refused(self):
        # The fieldless nativeQueryRef "A.Y" uniquely names the bare
        # column name of B's column 'A.Y'; renaming A[X] to Y would make
        # the same spelling the target's qualified path, giving the
        # unchanged string a second owner.
        ws, project, mdef, _path = self._report_project(
            {"explorationState": {"nativeQueryRef": "A.Y"}})
        Path(mdef, "tables", "A.tmdl").write_text(
            "table A\n\tcolumn X\n\t\tdataType: int64\n")
        Path(mdef, "tables", "B.tmdl").write_text(
            "table B\n\tcolumn Y\n\t\tdataType: int64\n\tcolumn 'A.Y'\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "X", "Y", table="A")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_dotted_new_name_capturing_qualified_ref_refused(self):
        # Renaming B[X] to the dotted name "A.Y" would give the unchanged
        # fieldless nativeQueryRef "A.Y" a second reading (the bare name
        # of the new column, beside the qualified path of A[Y] it already
        # names): the destination ownership check refuses before writing.
        ws, project, mdef, _path = self._report_project({"nativeQueryRef": "A.Y"})
        Path(mdef, "tables", "A.tmdl").write_text(
            "table A\n\tcolumn Y\n\t\tdataType: int64\n")
        Path(mdef, "tables", "B.tmdl").write_text(
            "table B\n\tcolumn X\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "X", "A.Y", table="B")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_column_rename_near_name_neighbor_untouched(self):
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Net"},
             "queryRef": "Sales.Net"},
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Net Margin"},
             "queryRef": "Sales.Net Margin"}]}
        ws, project, mdef, path = self._report_project(obj)
        sales = Path(mdef, "tables", "Sales.tmdl")
        sales.write_text("table Sales\n\tcolumn Net\n\t\tdataType: decimal\n"
                         "\tcolumn 'Net Margin'\n\t\tdataType: decimal\n")
        rename.rename(ws, project, "column", "Net", "Gross", table="Sales")
        projections = json.loads(path.read_text())["projections"]
        self.assertEqual([(p["Column"]["Property"], p["queryRef"]) for p in projections],
                         [("Gross", "Sales.Gross"), ("Net Margin", "Sales.Net Margin")])
        self.assertEqual(sales.read_text(),
                         "table Sales\n\tcolumn Gross\n\t\tdataType: decimal\n"
                         "\tcolumn 'Net Margin'\n\t\tdataType: decimal\n")

    def test_column_rename_wrong_owner_bare_ref_unchanged(self):
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Net"},
             "queryRef": "Sales.Net", "nativeQueryRef": "Net"},
            {"Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Net"},
             "queryRef": "Other.Net", "nativeQueryRef": "Net"}]}
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Net\n\t\tdataType: decimal\n")
        Path(mdef, "tables", "Other.tmdl").write_text(
            "table Other\n\tcolumn Net\n\t\tdataType: decimal\n")
        rename.rename(ws, project, "column", "Net", "Gross", table="Sales")
        projections = json.loads(path.read_text())["projections"]
        self.assertEqual(projections[0]["Column"]["Property"], "Gross")
        self.assertEqual(projections[0]["nativeQueryRef"], "Gross")
        self.assertEqual(projections[1], obj["projections"][1])

    def test_verifier_rejects_stale_selector_and_unrelated_change(self):
        old = "Sales.OrderDate.Variation.Date Hierarchy.Year"
        obj = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "OrderDate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old},
            {"Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"},
             "queryRef": "Other.Amount"}],
            "objects": {"dataPoint": [{"selector": {"metadata": old}}]}}
        ws1, project1, mdef1, _path1 = self._report_project(obj)
        Path(mdef1, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        captured = []
        with patch("pbz.rename.commit_bytes", side_effect=lambda ops, **kw: captured.extend(ops)):
            rename.rename(ws1, project1, "column", "OrderDate", "Order Date", table="Sales")
        self.assertTrue(captured)
        ws, project, mdef, path = self._report_project(obj)
        Path(mdef, "tables", "Sales.tmdl").write_text(Path(mdef1, "tables", "Sales.tmdl").read_text())
        model = tmdl.load_model(mdef)
        ops = [(op[0], str(Path(ws.mirror, Path(op[1]).relative_to(ws1.mirror))), *op[2:])
               for op in captured]
        before = _bytes(ws.mirror)
        for tamper in ("stale-selector", "unrelated", "missing-write", "good"):
            with self.subTest(tamper=tamper):
                candidate = []
                for op in ops:
                    if op[1] != str(path):
                        candidate.append(op)
                        continue
                    if tamper == "missing-write":
                        continue
                    report = json.loads(op[2])
                    if tamper == "stale-selector":
                        report["objects"]["dataPoint"][0]["selector"]["metadata"] = old
                    elif tamper == "unrelated":
                        report["projections"][1]["queryRef"] = "Other.Changed"
                    candidate.append((op[0], op[1], json.dumps(report), op[3]))
                with patch("pbz.rename._report_string_rename", side_effect=AssertionError("editor is not an oracle")), \
                        patch("pbz.rename._report_string_rename_inner", side_effect=AssertionError("editor is not an oracle")):
                    if tamper == "good":
                        rename._verify_plan(ws, project, model, mdef, candidate,
                                            "column", "Sales", "OrderDate", "Order Date")
                    else:
                        with self.assertRaises(PbzError) as caught:
                            rename._verify_plan(ws, project, model, mdef, candidate,
                                                "column", "Sales", "OrderDate", "Order Date")
                        self.assertEqual(caught.exception.code, "REFUSED")
                        self.assertIn("report string", str(caught.exception))
                self.assertEqual(_bytes(ws.mirror), before)

    def test_variation_selector_competition_and_document_scope(self):
        old, new = "Sales.OrderDate.Variation.Date Hierarchy.Year", "Sales.Order Date.Variation.Date Hierarchy.Year"
        for competitor in ("source", "destination", "ambiguous", "same-target", "separate-document"):
            with self.subTest(competitor=competitor):
                obj = {"projections": [{"HierarchyLevel": {"Expression": {"Hierarchy": {
                    "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                               "Property": "OrderDate"}},
                    "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old,
                    "queryName": old}], "objects": {"dataPoint": [{"selector": {"metadata": old}}]},
                    "unrelated": {"metadata": old}}
                other_field = {"Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"}}
                if competitor in ("source", "destination"):
                    obj["projections"].append(dict(other_field, queryRef=old if competitor == "source" else new))
                elif competitor == "ambiguous":
                    obj["mixed"] = {"left": other_field, "right": other_field, "queryRef": old}
                elif competitor == "same-target":
                    obj["projections"].append(dict(obj["projections"][0], queryRef=old.lower()))
                    obj["unbound"] = {"queryRef": "Sales.OrderDate"}
                ws, project, mdef, path = self._report_project(obj)
                Path(mdef, "tables", "Sales.tmdl").write_text(
                    "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
                if competitor == "ambiguous":
                    sites = rename._report_string_sites(pbir.parse_json(path.read_text()), tmdl.load_model(mdef))
                    self.assertIs(sites[("mixed", "queryRef")][1], rename._AMBIGUOUS)
                separate = path.with_name("other.json")
                separate.write_text(json.dumps({"selector": {"metadata": old}}))
                before, separate_before = _bytes(ws.mirror), separate.read_bytes()
                if competitor in ("same-target", "separate-document"):
                    rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
                    after = json.loads(path.read_text())
                    self.assertEqual(after["objects"]["dataPoint"][0]["selector"]["metadata"], new)
                    self.assertEqual(after["unrelated"]["metadata"], old)
                    self.assertEqual(after["projections"][0]["queryName"], old)
                    self.assertEqual(json.loads(separate.read_text())["selector"]["metadata"], new)
                else:
                    with patch("pbz.rename.commit_bytes") as commit:
                        with self.assertRaises(PbzError) as caught:
                            rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
                    self.assertEqual(caught.exception.code, "REFUSED")
                    commit.assert_not_called()
                    self.assertEqual(_bytes(ws.mirror), before)

    def test_cross_table_bare_capture_refused_qualified_allowed(self):
        for expression in ("SUM([Region])", "SUM([City])", "SUM(Sales[Region])"):
            with self.subTest(expression=expression):
                ws, project, mdef, _path = self._report_project({"refs": []})
                Path(mdef, "tables", "Sales.tmdl").write_text(
                    "table Sales\n\tcolumn Region\n\t\tdataType: string\n")
                Path(mdef, "tables", "Other.tmdl").write_text(
                    "table Other\n\tcolumn City\n\t\tdataType: string\n")
                ext = Path(project.mirror_report, "definition", "reportExtensions.json")
                ext.write_text(json.dumps({"entities": [{"name": "Other", "measures": [
                    {"name": "M", "expression": expression}]}]}))
                before = _bytes(ws.mirror)
                if expression == "SUM(Sales[Region])":
                    rename.rename(ws, project, "column", "Region", "City", table="Sales")
                    self.assertEqual(json.loads(ext.read_text())["entities"][0]["measures"][0]["expression"],
                                     "SUM(Sales[City])")
                else:
                    with patch("pbz.rename.commit_bytes") as commit:
                        with self.assertRaises(PbzError) as caught:
                            rename.rename(ws, project, "column", "Region", "City", table="Sales")
                    self.assertEqual(caught.exception.code, "NAME_TAKEN")
                    commit.assert_not_called()
                    self.assertEqual(_bytes(ws.mirror), before)

    def test_cross_table_unowned_bare_capture_in_unwritten_report_refused(self):
        for value in ("Region", "City"):
            with self.subTest(value=value):
                ws, project, mdef, path = self._report_project({"refs": []})
                Path(mdef, "tables", "Sales.tmdl").write_text(
                    "table Sales\n\tcolumn Region\n\t\tdataType: string\n")
                Path(mdef, "tables", "Other.tmdl").write_text(
                    "table Other\n\tcolumn City\n\t\tdataType: string\n")
                path.with_name("bare.json").write_text(json.dumps({"nativeQueryRef": value}))
                before = _bytes(ws.mirror)
                with patch("pbz.rename.commit_bytes") as commit:
                    with self.assertRaises(PbzError) as caught:
                        rename.rename(ws, project, "column", "Region", "City", table="Sales")
                self.assertEqual(caught.exception.code, "NAME_TAKEN")
                commit.assert_not_called()
                self.assertEqual(_bytes(ws.mirror), before)

    def test_exact_selector_competitor_refused_before_existing_rule_wins(self):
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": "Amount"},
             "queryRef": "Sales.Amount"} for table in ("Sales", "Other")],
            "objects": {"dataPoint": [{"selector": {"metadata": "Sales.Amount"}}]}}
        ws, project, _mdef, _path = self._report_project(obj)
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(caught.exception.code, "REFUSED")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_cross_table_tmdl_bare_destination_capture_refused(self):
        ws, project, mdef, _path = self._report_project({"refs": []})
        Path(mdef, "tables", "Sales.tmdl").write_text(
            "table Sales\n\tcolumn Region\n\t\tdataType: string\n\tmeasure M = SUM([City])\n")
        Path(mdef, "tables", "Other.tmdl").write_text(
            "table Other\n\tcolumn City\n\t\tdataType: string\n")
        before = _bytes(ws.mirror)
        with patch("pbz.rename.commit_bytes") as commit:
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Region", "City", table="Sales")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        commit.assert_not_called()
        self.assertEqual(_bytes(ws.mirror), before)

    def test_selector_destination_with_different_variation_level_refused(self):
        old, new = "Sales.OrderDate.Variation.Date Hierarchy.Year", "Sales.Order Date.Variation.Date Hierarchy.Year"
        projection = {"HierarchyLevel": {"Expression": {"Hierarchy": {
            "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                       "Property": "OrderDate"}},
            "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}, "queryRef": old}
        for identifier in (old, new):
            with self.subTest(identifier=identifier):
                other = json.loads(json.dumps(projection))
                other["HierarchyLevel"]["Level"] = "Month"
                other["queryRef"] = identifier
                ws, project, mdef, path = self._report_project({"projections": [projection, other],
                    "objects": {"dataPoint": [{"selector": {"metadata": old}}]}})
                Path(mdef, "tables", "Sales.tmdl").write_text(
                    "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
                before = _bytes(ws.mirror)
                with patch("pbz.rename.commit_bytes") as commit:
                    with self.assertRaises(PbzError) as caught:
                        rename.rename(ws, project, "column", "OrderDate", "Order Date", table="Sales")
                self.assertEqual(caught.exception.code, "REFUSED")
                commit.assert_not_called()
                self.assertEqual(_bytes(ws.mirror), before)
                report = json.loads(path.read_text())
                for proj in report["projections"]:
                    pvs = proj["HierarchyLevel"]["Expression"]["Hierarchy"]["Expression"]["PropertyVariationSource"]
                    pvs["Property"] = "Order Date"
                    proj["queryRef"] = new
                report["objects"]["dataPoint"][0]["selector"]["metadata"] = new
                sales = Path(mdef, "tables", "Sales.tmdl")
                candidate = [("write", str(sales), sales.read_text().replace("column OrderDate", "column 'Order Date'"), b""),
                             ("write", str(path), json.dumps(report), b"")]
                with self.assertRaises(PbzError) as caught:
                    rename._verify_plan(ws, project, tmdl.load_model(mdef), mdef, candidate,
                                        "column", "Sales", "OrderDate", "Order Date")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIn("report string", str(caught.exception))
                self.assertEqual(_bytes(ws.mirror), before)

    def test_selector_same_target_standalone_case_variant_follows(self):
        ws, project, _mdef, path = self._report_project({"projections": [{
            "Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"},
            "queryRef": "Sales.Amount"}], "reference": {"queryRef": "sales.amount"},
            "selector": {"metadata": "Sales.Amount"}})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        after = json.loads(path.read_text())
        self.assertEqual(after["projections"][0]["queryRef"], "Sales.Value")
        self.assertEqual(after["reference"]["queryRef"], "Sales.Value")
        self.assertEqual(after["selector"]["metadata"], "Sales.Value")

    def test_verifier_rejects_forward_bare_capture_candidate(self):
        ws, project, mdef, path = self._report_project({"nativeQueryRef": "Region"})
        sales = Path(mdef, "tables", "Sales.tmdl")
        sales.write_text("table Sales\n\tcolumn Region\n\t\tdataType: string\n")
        Path(mdef, "tables", "Other.tmdl").write_text(
            "table Other\n\tcolumn City\n\t\tdataType: string\n")
        model, before = tmdl.load_model(mdef), _bytes(ws.mirror)
        ops = [("write", str(sales), sales.read_text().replace("column Region", "column City"), b""),
               ("write", str(path), json.dumps({"nativeQueryRef": "City"}), b"")]
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, model, mdef, ops, "column", "Sales", "Region", "City")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("report string", str(caught.exception))
        self.assertEqual(_bytes(ws.mirror), before)

    def test_missed_metadata_bindings_refuse_without_writes(self):
        for seam in ("columnPermission", "baseColumn", "ref table"):
            with self.subTest(seam=seam):
                ws, project, _mdef = self._column_project()
                before = _bytes(ws.mirror)
                original = rename.apply_edits

                def omit(text, edits):
                    return original(text, [e for e in edits if not text[:e[0]].split("\n")[-1].lstrip().startswith(seam)])

                with patch("pbz.rename.apply_edits", side_effect=omit):
                    with self.assertRaises(PbzError) as caught:
                        if seam == "ref table":
                            rename.rename(ws, project, "table", "Sales", "Revenue")
                        else:
                            rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(_bytes(ws.mirror), before)

    def test_role_and_base_column_crlf_bytes(self):
        ws, project, mdef = self._column_project()
        role = Path(mdef, "roles", "Reader.tmdl")
        other = Path(mdef, "tables", "Other.tmdl")
        for path in (role, other):
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        role_before, other_before = role.read_bytes(), other.read_bytes()
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(role.read_bytes(), role_before.replace(b"columnPermission Amount", b"columnPermission Value", 1))
        self.assertEqual(other.read_bytes(), other_before.replace(b"baseColumn: Sales.Amount", b"baseColumn: Sales.Value"))

    def _report_project(self, obj):
        ws, project, mdef = self._column_project()
        path = Path(project.mirror_report, "definition", "report.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj))
        return ws, project, mdef, path

    @staticmethod
    def _valid_column_rename_ops(mdef):
        ops = []
        for rel, old, new in (("tables/Sales.tmdl", "Amount", "Value"),
                              ("tables/Other.tmdl", "Sales.Amount", "Sales.Value"),
                              ("roles/Reader.tmdl", "columnPermission Amount", "columnPermission Value")):
            model_path = Path(mdef, rel)
            text = model_path.read_text()
            changed = text.replace(old, new, 1) if rel.startswith("roles/") else text.replace(old, new)
            ops.append(("write", str(model_path), changed, b""))
        return ops

    def test_report_sibling_paths_and_missed_first_binding(self):
        field = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}
        ws, project, mdef, path = self._report_project({"projections": [field, field]})
        model = tmdl.load_model(mdef)
        paths = [site for _ref, site in pbir.walk_fields_with_path(pbir.parse_json(path.read_text()), model)]
        self.assertEqual(paths, [("projections", 0), ("projections", 1)])
        before = _bytes(ws.mirror)
        original = rename.pbir_ref_edits
        with patch("pbz.rename.pbir_ref_edits", side_effect=lambda *a, **k: original(*a, **k)[1:]):
            with self.assertRaises(PbzError) as caught:
                rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(_bytes(ws.mirror), before)
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(path.read_text().count('"Value"'), 2)

    def test_report_siblings_with_different_targets_rename_correctly(self):
        obj = {"projections": [
            {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": "Amount"}}
            for table in ("Sales", "Other")]}
        ws, project, _mdef, path = self._report_project(obj)
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        after = json.loads(path.read_text())["projections"]
        self.assertEqual([entry["Column"]["Property"] for entry in after], ["Value", "Amount"])

    def test_unrelated_report_string_change_refuses(self):
        ws, project, mdef, path = self._report_project({"queryRef": "Other.Amount"})
        model = tmdl.load_model(mdef)
        model_ops = self._valid_column_rename_ops(mdef)
        # Positive control: the valid column rename plan verifies cleanly
        # while the unrelated report string stays unchanged.
        rename._verify_plan(ws, project, model, mdef,
                            model_ops + [("write", str(path), '{"queryRef": "Other.Amount"}', b"")],
                            "column", "Sales", "Amount", "Value")
        before = _bytes(ws.mirror)
        # Violation changes only that unrelated string.
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, model, mdef,
                                model_ops + [("write", str(path), '{"queryRef": "Other.Value"}', b"")],
                                "column", "Sales", "Amount", "Value")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("report string", str(caught.exception))
        self.assertEqual(_bytes(ws.mirror), before)

    def test_standalone_report_string_substrings_unchanged(self):
        for value in ("Sales.Amount Margin", "Other Sales.Amount", "Sales.Amount-1"):
            with self.subTest(value=value):
                ws, project, _mdef, path = self._report_project({"refs": [{"queryRef": value}]})
                before = path.read_bytes()
                rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
                self.assertEqual(path.read_bytes(), before)

    def test_other_projection_native_query_ref_unchanged(self):
        obj = {"projections": [{
            "Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"},
            "nativeQueryRef": "Amount",
        }]}
        ws, project, mdef, path = self._report_project(obj)
        model = tmdl.load_model(mdef)
        self.assertIsNotNone(model.column("Other", "Amount"))
        fields = pbir.walk_fields_with_path(pbir.parse_json(path.read_text()), model)
        self.assertEqual([(ref.kind, ref.table, ref.name, site) for ref, site in fields],
                         [("column", "Other", "Amount", ("projections", 0))])
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        projection = json.loads(path.read_text())["projections"][0]
        self.assertEqual(projection["Column"]["Property"], "Amount")
        self.assertEqual(projection["nativeQueryRef"], "Amount")
        self.assertEqual(path.read_bytes(), before)

    def test_report_scope_violation_planned_write_refuses(self):
        for case, obj in (
            ("substring", {"refs": [{"queryRef": "Sales.Amount Margin"}]}),
            ("other_projection", {"projections": [{
                "Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"},
                "nativeQueryRef": "Amount",
            }]}),
        ):
            with self.subTest(case=case):
                ws, project, mdef, path = self._report_project({})
                model = tmdl.load_model(mdef)
                model_ops = self._valid_column_rename_ops(mdef)
                # Prove the model plan is valid before adding a report scope violation.
                rename._verify_plan(ws, project, model, mdef, model_ops,
                                    "column", "Sales", "Amount", "Value")
                original = json.dumps(obj)
                path.write_text(original)
                if case == "other_projection":
                    self.assertIsNotNone(model.column("Other", "Amount"))
                    fields = pbir.walk_fields_with_path(pbir.parse_json(original), model)
                    self.assertEqual([(ref.kind, ref.table, ref.name, site) for ref, site in fields],
                                     [("column", "Other", "Amount", ("projections", 0))])
                    changed = original.replace('"nativeQueryRef": "Amount"', '"nativeQueryRef": "Value"')
                else:
                    changed = original.replace("Sales.Amount Margin", "Sales.Value Margin")
                before = _bytes(ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    rename._verify_plan(ws, project, model, mdef,
                                        model_ops + [("write", str(path), changed, b"")],
                                        "column", "Sales", "Amount", "Value")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIn("report string", str(caught.exception))
                self.assertEqual(_bytes(ws.mirror), before)

    def test_exact_standalone_report_strings_follow_column_rename(self):
        ws, project, _mdef, path = self._report_project({"refs": [
            {"queryRef": "Sales.Amount"}, {"nativeQueryRef": "Amount"}, {"queryRef": "Other.Amount"},
        ]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text()), {"refs": [
            {"queryRef": "Sales.Value"}, {"nativeQueryRef": "Value"}, {"queryRef": "Other.Amount"},
        ]})

    def test_malformed_planned_report_refuses(self):
        ws, project, mdef, path = self._report_project({})
        model = tmdl.load_model(mdef)
        model_ops = self._valid_column_rename_ops(mdef)
        # Positive control: the valid column rename plan with a valid
        # report write verifies cleanly.
        rename._verify_plan(ws, project, model, mdef,
                            model_ops + [("write", str(path), '{}', b"")],
                            "column", "Sales", "Amount", "Value")
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, model, mdef,
                                model_ops + [("write", str(path), '{', b"")],
                                "column", "Sales", "Amount", "Value")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_report_kind_change_refuses(self):
        field = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"}}
        ws, project, mdef, path = self._report_project(field)
        model = tmdl.load_model(mdef)
        renamed = json.dumps(field).replace('"Amount"', '"Value"').replace('"Column"', '"Measure"')
        before = _bytes(ws.mirror)
        model_ops = self._valid_column_rename_ops(mdef)
        correct = json.dumps(field).replace('"Amount"', '"Value"')
        rename._verify_plan(ws, project, model, mdef,
                            model_ops + [("write", str(path), correct, b"")],
                            "column", "Sales", "Amount", "Value")
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, model, mdef, model_ops + [("write", str(path), renamed, b"")],
                                "column", "Sales", "Amount", "Value")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_missed_metadata_and_query_name_refuse(self):
        for kind, key, old, new in (("column", "metadata", "Amount", "Value"),
                                    ("table", "metadata", "Sales", "Revenue"),
                                    ("table", "queryName", "Sales", "Revenue")):
            with self.subTest(kind=kind, key=key):
                ws, project, _mdef, path = self._report_project({key: "Sales.Amount"})
                before = _bytes(ws.mirror)
                with patch("pbz.move.plan_pbir", return_value=[]):
                    with self.assertRaises(PbzError) as caught:
                        rename.rename(ws, project, kind, old, new, table="Sales")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(_bytes(ws.mirror), before)
                rename.rename(ws, project, kind, old, new, table="Sales")
                self.assertEqual(json.loads(path.read_text())[key],
                                 "Sales.Value" if kind == "column" else "Revenue.Amount")

    def test_column_query_name_is_outside_planner_scope(self):
        ws, project, _mdef, path = self._report_project({"queryName": "Sales.Amount"})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["queryName"], "Sales.Amount")

    def test_council_round_shapes(self):
        # Sibling string of a wrapper field for Other stays unchanged.
        obj = {"projections": [{"field": {"Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"}}, "nativeQueryRef": "Amount"}]}
        ws, project, _mdef, path = self._report_project(obj)
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["nativeQueryRef"], "Amount")
        # Standalone wrapped aggregation string follows a column rename.
        ws, project, _mdef, path = self._report_project({"objects": {"metadata": "Sum(Sales.Amount)"}})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["objects"]["metadata"], "Sum(Sales.Value)")
        # Descriptive metadata containing two wrapped terms is not one reference.
        ws, project, _mdef, path = self._report_project({"objects": {"metadata": "Sum(Sales.Amount) vs Sum(Other.Amount)"}})
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["objects"]["metadata"],
                         "Sum(Sales.Amount) vs Sum(Other.Amount)")
        # Case-variant standalone string follows.
        ws, project, _mdef, path = self._report_project({"refs": [{"queryRef": "sales.amount"}]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Sales.Value")

    def test_standalone_report_strings_verified(self):
        for kind, old, new, strings in (
            ("column", "Amount", "Value", ["Sales.Amount", "Other.Amount", "Amount"]),
            ("table", "Sales", "Revenue", ["Sales.Amount", "Other.Amount", "Sales"]),
        ):
            for missed in (True, False):
                with self.subTest(kind=kind, missed=missed):
                    obj = {"refs": [{"queryRef": v, "nativeQueryRef": v} for v in strings]}
                    ws, project, _mdef, path = self._report_project(obj)
                    before = _bytes(ws.mirror)
                    if missed:
                        with patch("pbz.move.plan_pbir", return_value=[]):
                            with self.assertRaises(PbzError) as caught:
                                rename.rename(ws, project, kind, old, new, table="Sales")
                        self.assertEqual(caught.exception.code, "REFUSED")
                        self.assertEqual(_bytes(ws.mirror), before)
                    else:
                        rename.rename(ws, project, kind, old, new, table="Sales")
                        after = json.loads(path.read_text())["refs"]
                        self.assertEqual(after[0]["queryRef"], "Revenue.Amount" if kind == "table" else "Sales.Value")
                        self.assertEqual(after[1], obj["refs"][1])
                        self.assertEqual(after[2]["nativeQueryRef"], "Sales" if kind == "table" else "Value")

    def test_table_rename_expression_metadata_unchanged(self):
        for value in ("Sales.Amount.Share IN { 2025 }", "Sales.Amount.Share % Sales.Total",
                      "Sales.Amount.Share || Sales.Amount", "Sales.Amount.Share AND Sales.Total",
                      "Sales.Amount.Share IN AllowedYears", "Sales.Amount.Share vs Other.Amount"):
            with self.subTest(value=value):
                ws, project, _mdef, path = self._report_project({"refs": [{"metadata": value}]})
                before = path.read_bytes()
                rename.rename(ws, project, "table", "Sales", "Revenue")
                self.assertEqual(path.read_bytes(), before)
        # A pure dotted extension of a qualified path still follows, including
        # a segment that merely ends in the table's name.
        for value, expected in (("Sales.Amount.Share", "Revenue.Amount.Share"),
                                ("Sales.Amount.Net Sales", "Revenue.Amount.Net Sales")):
            with self.subTest(value=value):
                ws, project, _mdef, path = self._report_project({"refs": [{"metadata": value}]})
                rename.rename(ws, project, "table", "Sales", "Revenue")
                self.assertEqual(json.loads(path.read_text())["refs"][0]["metadata"], expected)

    def test_nested_string_follows_owning_projection(self):
        def proj(entity):
            return {"field": {"Column": {"Expression": {"SourceRef": {"Entity": entity}},
                                         "Property": "Amount"}},
                    "details": {"nativeQueryRef": "Amount"}}
        ws, project, _mdef, path = self._report_project({"projections": [proj("Other"), proj("Sales")]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        after = json.loads(path.read_text())["projections"]
        self.assertEqual(after[0]["details"]["nativeQueryRef"], "Amount")
        self.assertEqual(after[1]["details"]["nativeQueryRef"], "Value")

    def test_string_ownership_scoped_to_containing_element(self):
        col = lambda e: {"Column": {"Expression": {"SourceRef": {"Entity": e}}, "Property": "Amount"}}
        # A standalone string in a sibling element does not inherit its field.
        ws, project, _mdef, path = self._report_project(
            {"projections": [col("Other"), {"queryRef": "Sales.Amount"}]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][1]["queryRef"], "Sales.Value")
        # A nearer unique field is not poisoned by the array's other elements.
        ws, project, _mdef, path = self._report_project({"projections": [
            col("Other"), col("Sales"),
            {"field": col("Sales"), "queryRef": "Sales.Amount",
             "details": {"nativeQueryRef": "Amount"}}]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        after = json.loads(path.read_text())["projections"]
        self.assertEqual(after[2]["queryRef"], "Sales.Value")
        self.assertEqual(after[2]["details"]["nativeQueryRef"], "Value")
        self.assertEqual(after[0]["Column"]["Property"], "Amount")

    def _colliding_project(self, obj):
        """A project where Sales has a column named 'Region.Amount' and a
        second table is named 'Sales.Region', plus a report holding obj."""
        ws, project, mdef = self._project()
        _write(os.path.join(mdef, "model.tmdl"),
               "model Model\n\tculture: en-US\n\nref table Sales\n\nref table 'Sales.Region'\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Amount'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        path = Path(project.mirror_report, "definition", "report.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj))
        return ws, project, mdef, path

    def _bound_colliding(self, query_ref):
        return {"projections": [{
            "field": {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                 "Property": "Region.Amount"}},
            "queryRef": query_ref}]}

    def test_table_rename_field_binding_beats_longer_table_prefix(self):
        ws, project, mdef, path = self._colliding_project(self._bound_colliding("Sales.Region.Amount"))
        rename.rename(ws, project, "table", "Sales", "Revenue")
        after = json.loads(path.read_text())["projections"][0]
        self.assertEqual(after["queryRef"], "Revenue.Region.Amount")
        self.assertEqual(after["field"]["Column"]["Expression"]["SourceRef"]["Entity"], "Revenue")
        # The same string with no binding stays untouched: the longer table owns it.
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Amount"}]})
        model = tmdl.load_model(mdef)
        self.assertIsNotNone(model.column("Sales", "Region.Amount"))
        self.assertIsNotNone(model.table("Sales.Region"))
        before = path.read_bytes()
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_other_table_keeps_bound_string(self):
        ws, project, mdef, path = self._colliding_project(self._bound_colliding("Sales.Region.Amount"))
        rename.rename(ws, project, "table", "Sales.Region", "Territory")
        after = json.loads(path.read_text())["projections"][0]
        self.assertEqual(after["queryRef"], "Sales.Region.Amount")
        self.assertEqual(after["field"]["Column"]["Expression"]["SourceRef"]["Entity"], "Sales")

    def test_table_rename_bound_wrapped_extension_follows(self):
        ws, project, mdef, path = self._colliding_project(
            self._bound_colliding("Sum(Sales.Region.Amount.Share)"))
        rename.rename(ws, project, "table", "Sales", "Revenue")
        after = json.loads(path.read_text())["projections"][0]
        self.assertEqual(after["queryRef"], "Sum(Revenue.Region.Amount.Share)")

    def test_column_rename_ambiguous_unbound_string_unchanged(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Amount"}]})
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Region.Amount", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)
        declarations = Path(mdef, "tables", "Sales.tmdl").read_text(encoding="utf-8-sig").splitlines()
        self.assertIn('\tcolumn Value', declarations, "rename destination missing")
        self.assertNotIn("\tcolumn 'Region.Amount'", declarations)

    def test_table_rename_casefold_length_mismatch(self):
        from types import SimpleNamespace as NS
        field = NS(table="İ", name="Amount", kind="column")
        out = rename._report_string_rename("queryRef", "i̇.Amount", "table", "", "İ", "Revenue",
                                           field=field, model=None)
        self.assertEqual(out, "Revenue.Amount")

    def test_table_rewrite_unicode_qualified_prefix_offsets(self):
        from types import SimpleNamespace as NS
        model = NS(tables={"İ": NS(name="İ")})
        qualified = {"İ.Amount".lower()}
        out = rename._table_rewrite("İ.Amount.X", "İ", "Revenue", qualified, NS(name="İ"), model)
        self.assertEqual(out, "Revenue.Amount.X")
        out = rename._table_rewrite("İ.Amount.% Share", "İ", "Revenue", qualified, NS(name="İ"), model)
        self.assertEqual(out, "İ.Amount.% Share")

    def test_column_rename_extension_owned_string_unchanged(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Ext"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Ext'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales.Region", "measures": [{"name": "Ext", "expression": "1"}]}]}))
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Region.Ext", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_column_rename_hierarchy_owned_string_unchanged(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Calendar.Year"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Calendar.Year'\n\t\tdataType: string\n")
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n\n\thierarchy Calendar\n\n\t\tlevel Year\n\t\t\tcolumn: Amount\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Region.Calendar.Year", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rewrite_unicode_equal_length_guard(self):
        from types import SimpleNamespace as NS
        t1, other = "i̇i̇", "İİ.X"
        tables = {t1: NS(name=t1, columns={"X.Amount": NS(name="X.Amount")}, measures={}, hierarchies={}),
                  other: NS(name=other, columns={"Amount": NS(name="Amount")}, measures={}, hierarchies={})}
        model = NS(tables=tables, table=lambda name: tables.get(name))
        qualified = {f"{t1}.X.Amount".lower(), f"{other}.Amount".lower()}
        out = rename._table_rewrite("İİ.X.Amount", t1, "Revenue", qualified, tables[t1], model)
        self.assertEqual(out, "İİ.X.Amount")

    def test_table_rename_longer_table_not_blocked_by_prefix_table(self):
        ws, project, mdef, path = self._colliding_project(
            {"refs": [{"queryRef": "Sales.Region.Amount"}, {"queryRef": "Sum(Sales.Region.Amount)"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Total\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales.Region", "Territory")
        refs = [r["queryRef"] for r in json.loads(path.read_text())["refs"]]
        self.assertEqual(refs, ["Territory.Amount", "Sum(Territory.Amount)"])

    def test_table_rename_exact_string_owned_by_shorter_table_stays(self):
        ws, project, mdef, path = self._colliding_project(
            {"refs": [{"queryRef": "Sales.Region.Amount"}, {"queryRef": "Sum(Sales.Region.Amount)"}]})
        before = path.read_bytes()
        rename.rename(ws, project, "table", "Sales.Region", "Territory")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_bound_string_of_other_table_unchanged(self):
        field = {"Column": {"Expression": {"SourceRef": {"Entity": "Other"}}, "Property": "Amount"},
                 "queryRef": "Sales.Amount"}
        ws, project, mdef, path = self._report_project({"projections": [field]})
        before = path.read_bytes()
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(path.read_bytes(), before)
        destination = Path(mdef, "tables", "Revenue.tmdl")
        self.assertTrue(destination.is_file(), "rename destination missing")
        self.assertFalse(Path(mdef, "tables", "Sales.tmdl").exists())
        declarations = destination.read_text(encoding="utf-8-sig").splitlines()
        self.assertIn("table Revenue", declarations)
        self.assertNotIn('table Sales', declarations)

    def test_column_rename_bare_native_query_ref_extension_measure_of_other(self):
        ws, project, mdef, path = self._report_project({"refs": [{"nativeQueryRef": "Other.Ext.Share"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Other.Ext.Share'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Other", "measures": [{"name": "Ext", "expression": "1"}]}]}))
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Other.Ext.Share", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_own_column_under_longer_prefix(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Budget"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Budget'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Revenue.Region.Budget")

    def test_column_rename_bare_native_query_ref_owned_by_other_table(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"nativeQueryRef": "Sales.Region.Amount"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Sales.Region.Amount'\n\t\tdataType: int64\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Sales.Region.Amount", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_extension_measure_on_longer_table_stays(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Ext"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Ext'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales.Region", "measures": [{"name": "Ext", "expression": "1"}]}]}))
        before = path.read_bytes()
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(path.read_bytes(), before)

    def test_column_rename_bare_native_query_ref_owned_by_unrelated_table(self):
        ws, project, mdef, path = self._report_project({"refs": [{"nativeQueryRef": "Other.Amount"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Other.Amount'\n\t\tdataType: int64\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Other.Amount", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_column_rename_owned_extension_string_unchanged(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Amount.Share"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Amount.Share'\n\t\tdataType: int64\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Region.Amount.Share", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_column_rename_bare_native_query_ref_extension_of_unrelated_table(self):
        ws, project, mdef, path = self._report_project({"refs": [{"nativeQueryRef": "Other.Amount.Share"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Other.Amount.Share'\n\t\tdataType: int64\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Other.Amount.Share", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_column_rename_prefix_table_extension_measure_does_not_block(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Amount.Share"}]})
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn 'Amount.Share'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales", "measures": [{"name": "Region.Amount", "expression": "1"}]}]}))
        rename.rename(ws, project, "column", "Amount.Share", "Value", table="Sales.Region")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Sales.Region.Value")

    def test_table_rename_extension_of_shorter_table_does_not_block(self):
        ws, project, mdef, path = self._colliding_project({"refs": [{"queryRef": "Sales.Region.Amount.Share"}]})
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn 'Amount.Share'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales.Region", "Revenue")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Revenue.Amount.Share")

    def test_table_rewrite_wrapper_does_not_bypass_exact_block(self):
        from types import SimpleNamespace as NS
        sales = NS(name="Sales", columns={"Amount": NS(name="Amount")}, measures={}, hierarchies={})
        weird = NS(name="Sum(Sales", columns={"Amount)": NS(name="Amount)")}, measures={}, hierarchies={})
        tables = {"Sales": sales, "Sum(Sales": weird}
        model = NS(tables=tables, table=lambda name: tables.get(name))
        out = rename._table_rewrite("Sum(Sales.Amount)", "Sales", "Revenue", {"sales.amount"}, sales, model)
        self.assertEqual(out, "Sum(Sales.Amount)")

    def test_table_rename_hierarchy_bound_query_ref_follows(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                              "Hierarchy": "Calendar"}}, "Level": "Year"},
              "queryRef": "Sales.Calendar.Year"}
        ws, project, mdef, path = self._report_project({"projections": [hl]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n\n\thierarchy Calendar\n\n\t\tlevel Year\n\t\t\tcolumn: OrderDate\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Revenue.Calendar.Year")

    def test_column_rename_wrapped_whole_string_owned_by_other_table(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sum(Sales.Amount)"}]})
        _write(os.path.join(mdef, "tables", "Sum(Sales.tmdl"),
               "table 'Sum(Sales'\n\tcolumn 'Amount)'\n\t\tdataType: int64\n")
        before = path.read_bytes()
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_bound_literal_path_that_looks_wrapped(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sum(Sales"}}, "Property": "Amount)"},
               "queryRef": "Sum(Sales.Amount)"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        _write(os.path.join(mdef, "tables", "Sum(Sales.tmdl"),
               "table 'Sum(Sales'\n\tcolumn 'Amount)'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sum(Sales", "Totals")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Totals.Amount)")

    def test_table_rename_ambiguous_site_unchanged(self):
        out = rename._report_string_rename("queryRef", "Sales.Amount", "table", "", "Sales", "Revenue",
                                           field=rename._AMBIGUOUS, model=None)
        self.assertEqual(out, "Sales.Amount")

    def test_table_rename_final_sigma_casefold(self):
        from types import SimpleNamespace as NS
        field = NS(table="İΟΣ", name="Amount", kind="column")
        out = rename._report_string_rename("queryRef", "i̇οσ.Amount", "table", "", "İΟΣ", "Revenue",
                                           field=field, model=None)
        self.assertEqual(out, "Revenue.Amount")
        self.assertEqual(rename._head_swap("i̇οσ.Amount", "İΟΣ", "Revenue"), "Revenue.Amount")

    def test_column_rename_bound_wrapped_query_ref_follows(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"},
               "queryRef": "Sum(Sales.Amount)"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Sum(Sales.Value)")

    def test_table_rename_medial_sigma_entity_and_string_follow(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "οσ"}}, "Property": "Amount"},
               "queryRef": "οσ.Amount"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        _write(os.path.join(mdef, "tables", "ΟΣ.tmdl"),
               "table 'ΟΣ'\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "ΟΣ", "Revenue")
        proj = json.loads(path.read_text())["projections"][0]
        self.assertEqual(proj["Column"]["Expression"]["SourceRef"]["Entity"], "Revenue")
        self.assertEqual(proj["queryRef"], "Revenue.Amount")

    def test_column_rename_sharp_s_names_stay_distinct(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Masse"},
               "queryRef": "Sales.Masse"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        sales_path = os.path.join(mdef, "tables", "Sales.tmdl")
        _write(sales_path,
               "table Sales\n\tcolumn 'Maße'\n\t\tdataType: int64\n\tcolumn Masse\n\t\tdataType: int64\n\tmeasure Use = SUM(Sales[Masse])\n")
        rename.rename(ws, project, "column", "Maße", "Value", table="Sales")
        proj = json.loads(path.read_text())["projections"][0]
        self.assertEqual(proj["queryRef"], "Sales.Masse")
        sales = open(sales_path).read()
        self.assertIn("SUM(Sales[Masse])", sales)
        self.assertIn("column Value", sales)

    def test_column_rename_to_fold_collision_refused(self):
        ws, project, mdef = self._column_project()
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn 'ΟΣ'\n\t\tdataType: int64\n")
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, "column", "Amount", "οσ", table="Sales")
        self.assertEqual(caught.exception.code, "NAME_TAKEN")
        self.assertEqual(_bytes(ws.mirror), before)

    def test_table_rename_fresh_reference_to_extension_entity_stays(self):
        ws, project, mdef, path = self._report_project({"refs": [{"metadata": "Sales.Amount.Share vs Local.Total"}]})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Local", "measures": [{"name": "Total", "expression": "1"}]}]}))
        before = path.read_bytes()
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(path.read_bytes(), before)

    def test_table_rename_translated_sigma_name_refused(self):
        ws, project, mdef = self._column_project()
        _write(os.path.join(mdef, "tables", "ΟΣ.tmdl"),
               "table 'ΟΣ'\n\tcolumn Amount\n\t\tdataType: int64\n")
        with patch("pbz.rename.translated_names", return_value={"ος"}):
            self._assert_refused(ws, "UNSUPPORTED", lambda: rename.rename(ws, project, "table", "ΟΣ", "Revenue"))

    def test_table_rename_into_extension_entity_name_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales", "measures": [{"name": "A", "expression": "1"}]},
            {"name": "Revenue", "measures": [{"name": "B", "expression": "2"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "Sales", "Revenue"))

    def test_table_rename_source_lookup_folds_sigma(self):
        ws, project, mdef = self._column_project()
        _write(os.path.join(mdef, "tables", "ΟΣ.tmdl"),
               "table 'ΟΣ'\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "οσ", "Revenue")
        self.assertTrue(os.path.isfile(os.path.join(mdef, "tables", "Revenue.tmdl")))

    def test_table_rename_query_order_folds_sigma(self):
        ws, project, mdef = self._column_project()
        _write(os.path.join(mdef, "tables", "ΟΣ.tmdl"),
               "table 'ΟΣ'\n\tcolumn Amount\n\t\tdataType: int64\n")
        model_path = Path(mdef, "model.tmdl")
        model_path.write_text(model_path.read_text(encoding="utf-8") + '\nannotation PBI_QueryOrder = ["οσ"]\n',
                              encoding="utf-8")
        rename.rename(ws, project, "table", "ΟΣ", "Revenue")
        self.assertIn('"Revenue"', model_path.read_text(encoding="utf-8"))

    def test_column_rename_variation_hierarchy_follows(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {
                "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                           "Property": "OrderDate"}},
                "Hierarchy": "Date Hierarchy"}}, "Level": "Year"},
              "queryRef": "Sales.OrderDate.Date Hierarchy.Year"}
        ws, project, mdef, path = self._report_project({"projections": [hl]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        rename.rename(ws, project, "column", "OrderDate", "BookedDate", table="Sales")
        proj = json.loads(path.read_text())["projections"][0]
        self.assertEqual(proj["queryRef"], "Sales.BookedDate.Date Hierarchy.Year")
        pvs = proj["HierarchyLevel"]["Expression"]["Hierarchy"]["Expression"]["PropertyVariationSource"]
        self.assertEqual(pvs["Property"], "BookedDate")

    def test_column_rename_variation_wrapped_and_bare_follow(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {
                "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                           "Property": "OrderDate"}},
                "Hierarchy": "Date Hierarchy"}}, "Level": "Year"}}
        for key, given, expected in (("queryRef", "Min(Sales.OrderDate)", "Min(Sales.BookedDate)"),
                                     ("nativeQueryRef", "OrderDate", "BookedDate"),
                                     ("queryRef", "Sales.OrderDate.OrderDate.Year",
                                      "Sales.BookedDate.OrderDate.Year")):
            with self.subTest(given=given):
                ws, project, mdef, path = self._report_project({"projections": [dict(hl, **{key: given})]})
                _write(os.path.join(mdef, "tables", "Sales.tmdl"),
                       "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
                rename.rename(ws, project, "column", "OrderDate", "BookedDate", table="Sales")
                self.assertEqual(json.loads(path.read_text())["projections"][0][key], expected)

    def test_measure_rename_fold_spelling_keeps_culture(self):
        ws, project, mdef = self._column_project()
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure 'ΟΣ' = 1\n")
        cult = Path(mdef, "cultures", "en-US.tmdl")
        cult.parent.mkdir(parents=True, exist_ok=True)
        cult.write_text("cultureInfo en-US\n\ttranslations\n\t\ttable Sales\n\t\t\tmeasure 'ΟΣ'\n\t\t\t\tcaption: Sigma\n",
                        encoding="utf-8")
        rename.rename(ws, project, "measure", "οσ", "Total")
        self.assertNotIn("ΟΣ", cult.read_text(encoding="utf-8"))
        self.assertIn("Total", cult.read_text(encoding="utf-8"))

    def test_measure_rename_into_extension_measure_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sales.Net"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure Net = 1\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales", "measures": [{"name": "Total", "expression": "2"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "measure", "Net", "Total"))

    def test_table_rename_report_extension_measure_follows(self):
        ws, project, _mdef, path = self._report_project({"refs": [{"queryRef": "Sales.Ext"}]})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales", "measures": [{"name": "Ext", "expression": "SUM(Sales[Amount])"}]}]}))
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Revenue.Ext")
        self.assertEqual(json.loads(ext_path.read_text())["entities"][0]["name"], "Revenue")
        self.assertEqual(json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"],
                         "SUM(Revenue[Amount])")

    def test_table_rename_qualified_native_query_ref_follows(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"},
               "nativeQueryRef": "Sales.Amount"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["nativeQueryRef"], "Revenue.Amount")

    def test_table_rename_case_variant_hierarchy_entity_not_refused(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {"Expression": {"SourceRef": {"Entity": "sales"}},
                                                              "Hierarchy": "Geo"}}, "Level": "City"},
              "queryRef": "Sales.Geo.City"}
        ws, project, mdef, path = self._report_project({"projections": [hl]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn CityName\n\t\tdataType: string\n\n\thierarchy Geo\n\n\t\tlevel City\n\t\t\tcolumn: CityName\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Revenue.Geo.City")

    def test_column_rename_extension_measure_bare_ref_not_retargeted(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"},
                                            {"name": "Twice", "expression": "2 * [Amount]"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        twice = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(twice, "2 * [Amount]")

    def test_table_rename_extension_qualified_ref_follows_qualifier(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"},
                                            {"name": "Twice", "expression": "2 * 'Budget'[Amount]"}]}]}))
        rename.rename(ws, project, "table", "Budget", "Plan")
        twice = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(twice, "2 * 'Plan'[Amount]")

    def test_table_rename_extension_table_ref_not_shadowed_by_measure_name(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Sales", "expression": "1"},
                                            {"name": "Rows", "expression": "COUNTROWS('Sales')"}]}]}))
        rename.rename(ws, project, "table", "Sales", "Revenue")
        rows = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(rows, "COUNTROWS('Revenue')")

    def test_column_rename_extension_row_context_ref_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"},
                                            {"name": "Total", "expression": "SUMX('Sales', [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        tot = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(tot, "SUMX('Sales', [Net])")

    def test_column_rename_variation_under_group_ref_follows(self):
        grp = {"GroupRef": {"Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                                      "Name": "Variation",
                                                                      "Property": "OrderDate"}},
                            "Property": "Year"},
               "queryRef": "Sales.OrderDate.Variation.Year"}
        ws, project, mdef, path = self._report_project({"refs": [grp]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        rename.rename(ws, project, "column", "OrderDate", "BookedDate", table="Sales")
        pvs = json.loads(path.read_text())["refs"][0]["GroupRef"]["Expression"]["PropertyVariationSource"]
        self.assertEqual(pvs["Property"], "BookedDate")

    def test_column_rename_unrelated_expression_object_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        other = Path(project.mirror_report, "definition", "other.json")
        other.write_text(json.dumps({"name": "example", "expression": "'Sales'[Amount]"}))
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        self.assertEqual(json.loads(other.read_text())["expression"], "'Sales'[Amount]")

    def test_column_rename_into_extension_measure_name_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Net", "expression": "7"},
                                            {"name": "Total", "expression": "SUMX('Sales', [Net])"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Net", table="Sales"))

    def test_measure_rename_into_column_on_other_table_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tmeasure Margin = 1\n")
        _write(os.path.join(mdef, "tables", "Other.tmdl"),
               "table Other\n\tcolumn Net\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Total", "expression": "SUMX('Other', [Margin])"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "measure", "Margin", "Net"))

    def test_column_rename_destination_string_owned_by_longer_table_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sales.Amount"}]})
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Value\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Region.Value", table="Sales"))

    def test_table_rename_destination_string_owned_by_longer_table_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sales.Region.Amount"}]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Region.Amount'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Revenue.Region.tmdl"),
               "table 'Revenue.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "Sales", "Revenue"))

    def test_column_rename_destination_extending_extension_path_allowed(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales", "measures": [{"name": "Region.Fee", "expression": "1"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Fee.Share", table="Sales.Region")
        declarations = Path(mdef, "tables", "Sales.Region.tmdl").read_text(encoding="utf-8-sig").splitlines()
        self.assertIn("\tcolumn 'Fee.Share'", declarations, "rename destination missing")
        self.assertNotIn('\tcolumn Amount', declarations)

    def test_column_rename_bare_destination_owned_by_other_table_refused(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"},
               "nativeQueryRef": "Amount"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        _write(os.path.join(mdef, "tables", "Other.tmdl"),
               "table Other\n\tcolumn Amount\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Other.Amount", table="Sales"))

    def test_column_rename_bare_destination_extending_other_path_refused(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Amount"},
               "nativeQueryRef": "Amount"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        _write(os.path.join(mdef, "tables", "Other.tmdl"),
               "table Other\n\tcolumn Metric\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Other.Metric.Level", table="Sales"))

    def test_table_rename_destination_extending_new_namespace_path_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Orders.Region.Amount.Level"}]})
        _write(os.path.join(mdef, "tables", "Orders.tmdl"),
               "table Orders\n\tcolumn 'Region.Amount.Level'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "Orders", "Sales"))

    def test_table_rename_retained_suffix_destination_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "A.X.Level"}]})
        _write(os.path.join(mdef, "tables", "A.tmdl"),
               "table A\n\tcolumn X\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "B.X.tmdl"),
               "table 'B.X'\n\tcolumn Level\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "A", "B"))

    def test_column_rename_wrapped_destination_owned_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sum(Sales.Amount)"}]})
        _write(os.path.join(mdef, "tables", "Odd.tmdl"),
               "table 'Sum(Sales'\n\tcolumn 'Revenue)'\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Revenue", table="Sales"))

    def test_table_rename_destination_extending_new_entity_extension_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "A.X.Y.Level"}]})
        _write(os.path.join(mdef, "tables", "A.tmdl"),
               "table A\n\tcolumn 'X.Y.Level'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "B.X", "measures": [{"name": "Y", "expression": "1"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "A", "B"))

    def test_table_rename_wrapped_destination_inner_path_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sum(A.X.Level)"}]})
        _write(os.path.join(mdef, "tables", "A.tmdl"),
               "table A\n\tcolumn X\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "B.X.tmdl"),
               "table 'B.X'\n\tcolumn Level\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "A", "B"))

    def test_table_rename_to_shorter_name_own_extension_path_follows(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sales.Region.Total.Level"}]})
        os.remove(os.path.join(mdef, "tables", "Sales.tmdl"))
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales.Region", "measures": [{"name": "Total", "expression": "1"}]}]}))
        rename.rename(ws, project, "table", "Sales.Region", "Sales")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "Sales.Total.Level")

    def test_success_cases_reject_noop_rename(self):
        def noop(ws, project, kind, old, new, table=None):
            next_step = "pbz diff, then pbz push"
            result = {"verb": "rename", "kind": kind, "from": old, "to": new, "files": []}
            if kind == "column":
                result["table"] = table
            else:
                next_step = "pbz diff, pbz validate, then pbz push"
            return {**result, "next": next_step}

        for test, kind, old, new, table in (
            (self.test_table_rename_to_shorter_name_no_self_preflight_block, "table", "Sales.Region", "Sales", None),
            (self.test_column_rename_destination_extending_extension_path_allowed, "column", "Amount", "Fee.Share", 'Sales.Region'),
            (self.test_column_rename_ambiguous_unbound_string_unchanged, "column", "Region.Amount", "Value", 'Sales'),
            (self.test_table_rename_bound_string_of_other_table_unchanged, "table", "Sales", "Revenue", None),
            (self.test_column_rename_dotted_sibling_path_not_followed, "column", "Order", "Ord", 'Sales'),
        ):
            with self.subTest(test=test.__name__), patch.object(rename, "rename", side_effect=noop) as stub:
                try:
                    with self.assertRaisesRegex(AssertionError, "rename destination missing"):
                        test()
                finally:
                    stub.assert_called()
                    for call in stub.call_args_list:
                        self.assertEqual(call.args[2:], (kind, old, new))
                        self.assertEqual(call.kwargs.get("table"), table)

    def test_table_rename_to_shorter_name_no_self_preflight_block(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        os.remove(os.path.join(mdef, "tables", "Sales.tmdl"))
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn 'Region.Total'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Sales.Region", "measures": [{"name": "Total", "expression": "1"}]}]}))
        rename.rename(ws, project, "table", "Sales.Region", "Sales")
        destination = Path(mdef, "tables", "Sales.tmdl")
        self.assertTrue(destination.is_file(), "rename destination missing")
        self.assertFalse(Path(mdef, "tables", "Sales.Region.tmdl").exists())
        declarations = destination.read_text(encoding="utf-8-sig").splitlines()
        self.assertIn("table Sales", declarations)
        self.assertNotIn("table 'Sales.Region'", declarations)

    def test_table_rename_shorter_source_not_blocked_by_destination_set(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "A.B.C.X"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "ABC.tmdl"),
               "table 'A.B.C'\n\tcolumn X\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "A.B", "measures": [{"name": "C", "expression": "1"}]}]}))
        rename.rename(ws, project, "table", "A.B.C", "A")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "A.X")

    def test_table_rename_longer_destination_extending_shorter_entity_allowed(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "A.X"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "A.tmdl"),
               "table A\n\tcolumn X\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "A.B", "measures": [{"name": "C", "expression": "1"}]}]}))
        rename.rename(ws, project, "table", "A", "A.B.C")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["queryRef"], "A.B.C.X")

    def test_table_rename_destination_suffix_classified_post_rename(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Old.Sub.X.Old.Level"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Old.tmdl"),
               "table Old\n\tcolumn 'Sub.X.Old.Level'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Dest.Sub.tmdl"),
               "table 'Dest.Sub'\n\tcolumn X\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Old", "measures": [{"name": "M", "expression": "1"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "Old", "Dest"))

    def test_table_rename_emitting_unrecognizable_variation_path_refused(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {
                "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                           "Property": "OrderDate"}},
                "Hierarchy": "Calendar"}}, "Level": "Year"},
              "queryRef": "Sales.OrderDate.Calendar.Year"}
        ws, project, mdef, path = self._report_project({"projections": [hl]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n")
        self._assert_refused(ws, "AMBIGUOUS", lambda: rename.rename(ws, project, "table", "Sales", "Calendar"))

    def test_table_rename_unrecognizable_path_not_masked_by_longer_column(self):
        hl = {"HierarchyLevel": {"Expression": {"Hierarchy": {
                "Expression": {"PropertyVariationSource": {"Expression": {"SourceRef": {"Entity": "Sales"}},
                                                           "Property": "OrderDate"}},
                "Hierarchy": "Calendar"}}, "Level": "Year"},
              "queryRef": "Sales.OrderDate.Calendar.Year"}
        ws, project, mdef, path = self._report_project({"projections": [hl]})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn OrderDate\n\t\tdataType: dateTime\n\tcolumn 'OrderDate.Calendar'\n\t\tdataType: string\n")
        self._assert_refused(ws, "AMBIGUOUS", lambda: rename.rename(ws, project, "table", "Sales", "Calendar"))

    def test_table_rename_unrecognizable_extension_path_unicode_name_refused(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "İ.M.Calendar.Year"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "I.tmdl"),
               "table 'İ'\n\tcolumn X\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "İ", "measures": [{"name": "M", "expression": "1"}]}]}))
        self._assert_refused(ws, "AMBIGUOUS", lambda: rename.rename(ws, project, "table", "İ", "Calendar"))

    def test_table_rename_literal_destination_not_reparsed_as_wrapper(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Totals"}}, "Property": "Amount)"},
               "queryRef": "Totals.Amount)"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Totals.tmdl"),
               "table Totals\n\tcolumn 'Amount)'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Totals", "Sum(Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Sum(Sales.Amount)")

    def test_table_rename_literal_paths_looking_like_wrappers_follow(self):
        fld = {"Column": {"Expression": {"SourceRef": {"Entity": "Sum(Old"}}, "Property": "Amount)"},
               "queryRef": "Sum(Old.Amount)"}
        ws, project, mdef, path = self._report_project({"projections": [fld]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "SumOld.tmdl"),
               "table 'Sum(Old'\n\tcolumn 'Amount)'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "New.tmdl"),
               "table New\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sum(Old", "Sum(New")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["queryRef"], "Sum(New.Amount)")

    def test_table_rename_wrapped_emission_recognizability_on_inner_path(self):
        ws, project, mdef, path = self._report_project({"refs": [{"metadata": "Sum(Sales.Amount.Level)"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "SumRevenue.tmdl"),
               "table 'Sum(Revenue'\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        self.assertEqual(json.loads(path.read_text())["refs"][0]["metadata"], "Sum(Revenue.Amount.Level)")

    def test_table_rename_recognizability_picks_most_consuming_base(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sales.İİİ.X.Y"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        col1 = "i\u0307" * 3
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn '" + col1 + "'\n\t\tdataType: string\n\tcolumn 'İİİ.X'\n\t\tdataType: string\n")
        rename.rename(ws, project, "table", "Sales", "X")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["refs"][0]["queryRef"], "X.İİİ.X.Y")

    def test_column_rename_destination_extension_spelling_invariant(self):
        for new_name in ("Region.Amount.\u0130", "Region.Amount.i\u0307"):
            ws, project, mdef, path = self._report_project({"refs": []})
            _write(os.path.join(mdef, "tables", "Sales.tmdl"),
                   "table Sales\n\tcolumn Cost\n\t\tdataType: int64\n")
            _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
                   "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
            self._assert_refused(ws, "NAME_TAKEN",
                                 lambda: rename.rename(ws, project, "column", "Cost", new_name, table="Sales"))

    def test_column_rename_destination_extension_with_mark_inside_name_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Cost\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Sales.Region.tmdl"),
               "table 'Sales.Region'\n\tcolumn Amount\n\t\tdataType: int64\n")
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(
            ws, project, "column", "Cost", "Region.Amount.İSales.Year", table="Sales"))

    def test_column_rename_extension_bare_and_spaced_refs_stay_row_context_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"},
                                            {"name": "Twice", "expression": "2 * [Amount]"},
                                            {"name": "Total", "expression": "SUMX('Sales', Budget [Amount])"},
                                            {"name": "Ctx", "expression": "SUMX('Sales', [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        ms = {m["name"]: m["expression"]
              for m in json.loads(ext_path.read_text())["entities"][0]["measures"]}
        self.assertEqual(ms["Twice"], "2 * [Amount]")
        self.assertEqual(ms["Total"], "SUMX('Sales', Budget [Amount])")
        self.assertEqual(ms["Ctx"], "SUMX('Sales', [Net])")

    def test_column_rename_into_column_on_other_table_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn Total\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "M", "expression": "SUM([Amount])"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN",
                             lambda: rename.rename(ws, project, "column", "Amount", "Total", table="Sales"))

    def test_table_rename_capturing_extension_var_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "VAR Batch = 1 RETURN COUNTROWS(Sales)"}]}]}))
        self._assert_refused(ws, "AMBIGUOUS", lambda: rename.rename(ws, project, "table", "Sales", "Batch"))

    def test_column_rename_return_keyword_not_a_spaced_qualifier(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Return", "measures": [{"name": "Amount", "expression": "7"}]},
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "SUMX(Sales, VAR x = 1 RETURN [Amount] + x)"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        ms = json.loads(ext_path.read_text())["entities"][1]["measures"]
        self.assertEqual(ms[0]["expression"], "SUMX(Sales, VAR x = 1 RETURN [Net] + x)")

    def test_table_rename_keyword_qualifier_untouched_quoted_follows(self):
        def fresh(expr):
            ws, project, mdef, path = self._report_project({"refs": []})
            for f in os.listdir(os.path.join(mdef, "tables")):
                os.remove(os.path.join(mdef, "tables", f))
            _write(os.path.join(mdef, "tables", "Sales.tmdl"),
                   "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
            _write(os.path.join(mdef, "tables", "Return.tmdl"),
                   "table Return\n\tcolumn Code\n\t\tdataType: string\n")
            ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
            ext_path.write_text(json.dumps({"name": "extension", "entities": [
                {"name": "Return", "measures": [{"name": "Amount", "expression": "7"}]},
                {"name": "Budget", "measures": [{"name": "M", "expression": expr}]}]}))
            return ws, project, ext_path

        ws, project, ext_path = fresh("SUMX(Sales, VAR x = 1 RETURN [Amount] + x)")
        rename.rename(ws, project, "table", "Return", "Archive")
        m = json.loads(ext_path.read_text())["entities"][1]["measures"][0]["expression"]
        self.assertEqual(m, "SUMX(Sales, VAR x = 1 RETURN [Amount] + x)")

        ws, project, ext_path = fresh("SUM('Return' [Amount])")
        rename.rename(ws, project, "table", "Return", "Archive")
        m = json.loads(ext_path.read_text())["entities"][1]["measures"][0]["expression"]
        self.assertEqual(m, "SUM('Archive' [Amount])")

    def test_column_rename_keyword_qualifier_row_context_still_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Return.tmdl"),
               "table Return\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Return", "measures": [{"name": "Amount", "expression": "7"}]},
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "SUMX(Sales, VAR x = 1 RETURN [Amount] + x)"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        ms = json.loads(ext_path.read_text())["entities"][1]["measures"]
        self.assertEqual(ms[0]["expression"], "SUMX(Sales, VAR x = 1 RETURN [Net] + x)")

    def test_unanchored_bare_native_query_ref_with_two_owners_stays(self):
        ws, project, mdef, path = self._report_project({"projections": [{"nativeQueryRef": "Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "NetAmount", table="Sales")
        self.assertEqual(json.loads(path.read_text()),
                         {"projections": [{"nativeQueryRef": "Amount"}]})

    def test_table_rename_return_keyword_standalone_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Return.tmdl"),
               "table Return\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "M", "expression": "VAR x = 1 RETURN x"}]}]}))
        rename.rename(ws, project, "table", "Return", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "VAR x = 1 RETURN x")

    def test_unanchored_bare_native_query_ref_vs_extension_measure_stays(self):
        ws, project, mdef, path = self._report_project({"projections": [{"nativeQueryRef": "Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"}]}]}))
        rename.rename(ws, project, "column", "Amount", "NetTotal", table="Sales")
        self.assertEqual(json.loads(path.read_text()),
                         {"projections": [{"nativeQueryRef": "Amount"}]})

    def test_unanchored_bare_native_query_ref_dotted_name_two_owners_stays(self):
        ws, project, mdef, path = self._report_project({"projections": [{"nativeQueryRef": "Net.Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Net.Amount'\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn 'Net.Amount'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Net.Amount", "NetTotal", table="Sales")
        self.assertEqual(json.loads(path.read_text()),
                         {"projections": [{"nativeQueryRef": "Net.Amount"}]})

    def test_unanchored_bare_ref_dotted_extension_measure_blocks_plain_does_not(self):
        ws, project, mdef, path = self._report_project({"projections": [{"nativeQueryRef": "Net.Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn 'Net.Amount'\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Net.Amount", "expression": "7"}]}]}))
        rename.rename(ws, project, "column", "Net.Amount", "Revised", table="Sales")
        self.assertEqual(json.loads(path.read_text()),
                         {"projections": [{"nativeQueryRef": "Net.Amount"}]})

        ws, project, mdef, path = self._report_project({"projections": [{"nativeQueryRef": "Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Net.Amount", "expression": "7"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Revised", table="Sales")
        self.assertEqual(json.loads(path.read_text()),
                         {"projections": [{"nativeQueryRef": "Revised"}]})

    def test_wrapped_query_ref_emission_ignores_bare_name_collision(self):
        ws, project, mdef, path = self._report_project({"refs": [{"queryRef": "Sum(Sales.Amount)"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn 'Sum(Sales.Total)'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "Total", table="Sales")
        self.assertEqual(json.loads(path.read_text()), {"refs": [{"queryRef": "Sum(Sales.Total)"}]})

    def test_table_rename_to_keyword_name_quotes_and_renames_on(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "M", "expression": "COUNTROWS(Sales)"}]}]}))
        rename.rename(ws, project, "table", "Sales", "Return")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS('Return')")
        rename.rename(ws, project, "table", "Return", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS('Archive')")

    def test_bare_ref_ambiguous_between_model_and_extension_measure_stays(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure M = 1\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "M", "expression": "7"}]},
            {"name": "Forecast", "measures": [{"name": "F", "expression": "[M]"}]}]}))
        rename.rename(ws, project, "measure", "M", "Net", table="Sales")
        f = json.loads(ext_path.read_text())["entities"][1]["measures"][0]["expression"]
        self.assertEqual(f, "[M]")

    def test_column_rename_keyword_mask_keeps_row_context(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Return.tmdl"),
               "table Return\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "SUMX(Sales, VAR x = Budget RETURN [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "SUMX(Sales, VAR x = Budget RETURN [Net])")

    def test_table_rename_sort_keyword_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Asc.tmdl"),
               "table Asc\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "RANKX(Sales, Sales[Amount], , ASC)"},
                {"name": "N", "expression": "COUNTROWS('Asc')"}]}]}))
        rename.rename(ws, project, "table", "Asc", "Archive")
        ms = {m["name"]: m["expression"]
              for m in json.loads(ext_path.read_text())["entities"][0]["measures"]}
        self.assertEqual(ms["M"], "RANKX(Sales, Sales[Amount], , ASC)")
        self.assertEqual(ms["N"], "COUNTROWS('Archive')")

    def test_table_rename_dense_ties_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Dense.tmdl"),
               "table Dense\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "RANKX(Sales, Sales[Amount], , DESC, DENSE)"},
                {"name": "N", "expression": "COUNTROWS('Dense')"}]}]}))
        rename.rename(ws, project, "table", "Dense", "Archive")
        ms = {m["name"]: m["expression"]
              for m in json.loads(ext_path.read_text())["entities"][0]["measures"]}
        self.assertEqual(ms["M"], "RANKX(Sales, Sales[Amount], , DESC, DENSE)")
        self.assertEqual(ms["N"], "COUNTROWS('Archive')")

    def test_table_rename_to_reserved_keyword_destination_quoted(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "M", "expression": "COUNTROWS(Sales)"}]}]}))
        rename.rename(ws, project, "table", "Sales", "Evaluate")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS('Evaluate')")

    def test_table_rename_interval_argument_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Calendar.tmdl"),
               "table Calendar\n\tcolumn Date\n\t\tdataType: dateTime\n")
        _write(os.path.join(mdef, "tables", "Year.tmdl"),
               "table Year\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATEADD('Calendar'[Date], -1, YEAR)) + COUNTROWS('Year')"}]}]}))
        rename.rename(ws, project, "table", "Year", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATEADD('Calendar'[Date], -1, YEAR)) + COUNTROWS('Archive')")

    def test_table_rename_datediff_interval_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Hour.tmdl"),
               "table Hour\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "DATEDIFF(DATE(2024,1,1), DATE(2024,1,2), HOUR) + COUNTROWS('Hour')"}]}]}))
        rename.rename(ws, project, "table", "Hour", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "DATEDIFF(DATE(2024,1,1), DATE(2024,1,2), HOUR) + COUNTROWS('Archive')")

    def test_column_rename_keyword_row_context_poison_masked(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Return.tmdl"),
               "table Return\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "SUMX(VAR x = 1 RETURN Sales, [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "SUMX(VAR x = 1 RETURN Sales, [Net])")

    def test_table_rename_crossfilter_direction_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn ProductKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Product.tmdl"),
               "table Product\n\tcolumn ProductKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Both.tmdl"),
               "table Both\n\tcolumn Code\n\t\tdataType: string\n")
        _write(os.path.join(mdef, "tables", "relationships.tmdl"),
               "relationship rel1\n\tfromColumn: Sales.ProductKey\n\ttoColumn: Product.ProductKey\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "CALCULATE(COUNTROWS('Both'), CROSSFILTER(Sales[ProductKey], Product[ProductKey], BOTH))"}]}]}))
        rename.rename(ws, project, "table", "Both", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "CALCULATE(COUNTROWS('Archive'), CROSSFILTER(Sales[ProductKey], Product[ProductKey], BOTH))")

    def test_table_rename_crossfilter_directional_spelling_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "A.tmdl"),
               "table A\n\tcolumn K\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "B.tmdl"),
               "table B\n\tcolumn K\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "OneWay_LeftFiltersRight.tmdl"),
               "table OneWay_LeftFiltersRight\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "CALCULATE(COUNTROWS('OneWay_LeftFiltersRight'), CROSSFILTER(A[K], B[K], OneWay_LeftFiltersRight))"}]}]}))
        rename.rename(ws, project, "table", "OneWay_LeftFiltersRight", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "CALCULATE(COUNTROWS('Archive'), CROSSFILTER(A[K], B[K], OneWay_LeftFiltersRight))")

    def test_column_rename_keyword_touching_bracket_still_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "7"},
                                            {"name": "M", "expression": "SUMX(Sales, VAR x = 1 RETURN[Amount] + x)"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, "SUMX(Sales, VAR x = 1 RETURN[Net] + x)")

    def test_table_rename_window_boundary_modes_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Abs.tmdl"),
               "table Abs\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(WINDOW(1, ABS, 0, REL, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC)))"},
                {"name": "N", "expression": "SUM('Abs'[Amount])"}]}]}))
        rename.rename(ws, project, "table", "Abs", "Archive")
        ms = {m["name"]: m["expression"]
              for m in json.loads(ext_path.read_text())["entities"][0]["measures"]}
        self.assertEqual(ms["M"], "COUNTROWS(WINDOW(1, ABS, 0, REL, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC)))")
        self.assertEqual(ms["N"], "SUM('Archive'[Amount])")

    def test_table_rename_rank_blank_option_untouched_quoted_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Last.tmdl"),
               "table Last\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "RANK(DENSE, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC), LAST) + COUNTROWS('Last')"}]}]}))
        rename.rename(ws, project, "table", "Last", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "RANK(DENSE, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC), LAST) + COUNTROWS('Archive')")

    def test_table_rename_blanks_and_convert_type_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Blanks.tmdl"),
               "table Blanks\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "RANK(DENSE, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC BLANKS LAST))"}]}]}))
        rename.rename(ws, project, "table", "Blanks", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "RANK(DENSE, ALL(Sales[Amount]), ORDERBY(Sales[Amount], ASC BLANKS LAST))")

        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Integer.tmdl"),
               "table Integer\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "CONVERT(1, INTEGER) + COUNTROWS('Integer')"}]}]}))
        rename.rename(ws, project, "table", "Integer", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "CONVERT(1, INTEGER) + COUNTROWS('Archive')")

    def test_table_rename_datatable_type_and_precise_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Int64.tmdl"),
               "table Int64\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATATABLE(\"K\", INT64, {{1}})) + COUNTROWS('Int64')"}]}]}))
        rename.rename(ws, project, "table", "Int64", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATATABLE(\"K\", INT64, {{1}})) + COUNTROWS('Archive')")

        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "FiscalCalendar.tmdl"),
               "table FiscalCalendar\n\tcolumn Date\n\t\tdataType: dateTime\n")
        _write(os.path.join(mdef, "tables", "Precise.tmdl"),
               "table Precise\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, PRECISE)) + COUNTROWS('Precise')"}]}]}))
        rename.rename(ws, project, "table", "Precise", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, PRECISE)) + COUNTROWS('Archive')")

    def test_table_rename_dateadd_extending_option_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "FiscalCalendar.tmdl"),
               "table FiscalCalendar\n\tcolumn Date\n\t\tdataType: dateTime\n")
        _write(os.path.join(mdef, "tables", "Extending.tmdl"),
               "table Extending\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, EXTENDING)) + COUNTROWS('Extending')"}]}]}))
        rename.rename(ws, project, "table", "Extending", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, EXTENDING)) + COUNTROWS('Archive')")

    def test_table_rename_dateadd_anchored_option_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "FiscalCalendar.tmdl"),
               "table FiscalCalendar\n\tcolumn Date\n\t\tdataType: dateTime\n")
        _write(os.path.join(mdef, "tables", "Anchored.tmdl"),
               "table Anchored\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATEADD(FiscalCalendar, -1, MONTH, PRECISE, ANCHORED)) + COUNTROWS('Anchored')"}]}]}))
        rename.rename(ws, project, "table", "Anchored", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATEADD(FiscalCalendar, -1, MONTH, PRECISE, ANCHORED)) + COUNTROWS('Archive')")

    def test_table_rename_endaligned_and_text_type_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "FiscalCalendar.tmdl"),
               "table FiscalCalendar\n\tcolumn Date\n\t\tdataType: dateTime\n")
        _write(os.path.join(mdef, "tables", "EndAligned.tmdl"),
               "table EndAligned\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, ENDALIGNED)) + COUNTROWS('EndAligned')"}]}]}))
        rename.rename(ws, project, "table", "EndAligned", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATEADD(FiscalCalendar, 1, MONTH, ENDALIGNED)) + COUNTROWS('Archive')")

        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Text.tmdl"),
               "table Text\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATATABLE(\"K\", TEXT, {{\"x\"}})) + COUNTROWS('Text')"}]}]}))
        rename.rename(ws, project, "table", "Text", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATATABLE(\"K\", TEXT, {{\"x\"}})) + COUNTROWS('Archive')")

    def test_table_rename_datatable_decimal_alias_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Decimal.tmdl"),
               "table Decimal\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATATABLE(\"K\", DECIMAL, {{1}})) + COUNTROWS('Decimal')"}]}]}))
        rename.rename(ws, project, "table", "Decimal", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATATABLE(\"K\", DECIMAL, {{1}})) + COUNTROWS('Archive')")

    def test_column_rename_extension_ref_does_not_poison_row_inference(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn SortKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Decoy.tmdl"),
               "table Decoy\n\tcolumn Limit\n\t\tdataType: int64\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Limit", "expression": "3"}]},
            {"name": "Decoy", "measures": [
                {"name": "M", "expression": "SUMX(TOPN(Budget [Limit], Sales, Sales[SortKey]), [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][1]["measures"][0]["expression"]
        self.assertEqual(m, "SUMX(TOPN(Budget [Limit], Sales, Sales[SortKey]), [Net])")

    def test_bare_extension_measure_does_not_poison_row_inference(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn SortKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Decoy.tmdl"),
               "table Decoy\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn Limit\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Limit", "expression": "3"},
                                            {"name": "M", "expression": "SUMX(TOPN([Limit], Sales, Sales[SortKey]), [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Decoy")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, "SUMX(TOPN([Limit], Sales, Sales[SortKey]), [Amount])")

    def test_anchor_in_select_name_counts_for_bare_native_query_ref(self):
        ws, project, mdef, path = self._report_project({
            "Select": [{"Name": "Sales.Amount", "Expression": "Sales[Amount]"}],
            "projections": [{"nativeQueryRef": "Amount"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        self.assertEqual(json.loads(path.read_text())["projections"][0]["nativeQueryRef"], "Net")

    def test_table_rename_datatable_logical_alias_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Logical.tmdl"),
               "table Logical\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "M", "expression": "COUNTROWS(DATATABLE(\"Flag\", LOGICAL, {{TRUE()}})) + COUNTROWS('Logical')"}]}]}))
        rename.rename(ws, project, "table", "Logical", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["expression"]
        self.assertEqual(m, "COUNTROWS(DATATABLE(\"Flag\", LOGICAL, {{TRUE()}})) + COUNTROWS('Archive')")

    def test_column_rename_model_table_extension_ref_does_not_poison_row_inference(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn SortKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Decoy.tmdl"),
               "table Decoy\n\tcolumn Limit\n\t\tdataType: int64\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Decoy", "measures": [{"name": "Limit", "expression": "3"},
                                           {"name": "M", "expression": "SUMX(TOPN(Decoy [Limit], Sales, Sales[SortKey]), [Amount])"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, "SUMX(TOPN(Decoy [Limit], Sales, Sales[SortKey]), [Net])")

    def test_table_rename_extension_ref_qualifier_still_follows(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Decoy.tmdl"),
               "table Decoy\n\tcolumn Limit\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Decoy", "measures": [{"name": "Limit", "expression": "3"},
                                           {"name": "M", "expression": "Decoy [Limit] + COUNTROWS(Decoy)"}]}]}))
        rename.rename(ws, project, "table", "Decoy", "Plan")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, "Plan [Limit] + COUNTROWS(Plan)")

    def test_table_rename_mask_glue_phantom_untouched(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "RETURN111111.tmdl"),
               "table RETURN111111\n\tcolumn Code\n\t\tdataType: string\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "B", "measures": [{"name": "M", "expression": "3"},
                                       {"name": "N", "expression": "VAR x = 1 RETURN'B'[M]"}]}]}))
        rename.rename(ws, project, "table", "RETURN111111", "Archive")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, "VAR x = 1 RETURN'B'[M]")

    def test_column_rename_mask_glue_does_not_steer_row_inference(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tcolumn SortKey\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "RETURN111111.tmdl"),
               "table RETURN111111\n\tcolumn Amount\n\t\tdataType: int64\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        expr = "SUMX(TOPN(VAR x = 1 RETURN'B'[M], Sales, Sales[SortKey]), [Amount])"
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "B", "measures": [{"name": "M", "expression": "3"},
                                       {"name": "N", "expression": expr}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="RETURN111111")
        m = json.loads(ext_path.read_text())["entities"][0]["measures"][1]["expression"]
        self.assertEqual(m, expr)

    def test_table_rename_nested_entities_array_untouched(self):
        doc = {"payload": {"entities": [{"name": "Sales", "measures": [
            {"name": "Local", "expression": "1"},
            {"name": "UseLocal", "expression": "Sales[Local]"}]}]}}
        ws, project, mdef, path = self._report_project(doc)
        rename.rename(ws, project, "table", "Sales", "Revenue")
        got = json.loads(path.read_text())
        ent = got["payload"]["entities"][0]
        self.assertEqual(ent["name"], "Sales")
        self.assertEqual(ent["measures"][1]["expression"], "Sales[Local]")

    def test_table_rename_empty_key_entities_array_untouched(self):
        doc = {"": {"entities": [{"name": "Sales", "measures": [
            {"name": "Local", "expression": "1"},
            {"name": "UseLocal", "expression": "Sales[Local]"}]}]}}
        ws, project, mdef, path = self._report_project(doc)
        rename.rename(ws, project, "table", "Sales", "Revenue")
        got = json.loads(path.read_text())
        ent = got[""]["entities"][0]
        self.assertEqual(ent["name"], "Sales")
        self.assertEqual(ent["measures"][1]["expression"], "Sales[Local]")

    def test_column_rename_duplicate_entity_entries_union(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Amount", "expression": "1"}]},
            {"name": "Budget", "measures": [{"name": "Forecast", "expression": "2"}]},
            {"name": "Sales", "measures": [{"name": "UseIt", "expression": "Budget [Amount]"}]}]}))
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        m = json.loads(ext_path.read_text())["entities"][2]["measures"][0]["expression"]
        self.assertEqual(m, "Budget [Amount]")

    def test_column_case_only_rename_allowed_with_same_named_column_elsewhere(self):
        # A case-only rename changes nothing in folded space, so the
        # cross-table destination check does not fire: the base suite
        # pins this in test_modeling_atomic.test_case_only_column_rename
        # (Other.Amount present). The qualified reference follows and
        # the other table's column is untouched.
        ws, project, mdef, path = self._report_project(
            {"refs": [{"queryRef": "Sales.Amount"}]})
        rename.rename(ws, project, "column", "Amount", "AMOUNT", table="Sales")
        got = json.loads(path.read_text())["refs"][0]["queryRef"]
        self.assertEqual(got, "Sales.AMOUNT")
        other = Path(mdef, "tables", "Other.tmdl").read_text()
        self.assertIn("column Amount", other)

    def test_column_rename_wrapper_spelling_fold_consistent(self):
        for wrap in ("A\u0130", "Ai\u0307"):
            ws, project, mdef, path = self._report_project(
                {"refs": [{"queryRef": f"{wrap}(Sales.Amount)"}]})
            rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
            got = json.loads(path.read_text(encoding="utf-8"))["refs"][0]["queryRef"]
            self.assertEqual(got, f"{wrap}(Sales.Net)")

    def test_nearer_ambiguous_container_stops_field_inheritance(self):
        def fld(entity):
            return {"Column": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": "Amount"}}
        doc = {"projections": [{
            **fld("Sales"),
            "details": {"left": fld("Budget"), "right": fld("Forecast"),
                        "nativeQueryRef": "Amount"}}]}
        ws, project, mdef, path = self._report_project(doc)
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        for name in ("Sales", "Budget", "Forecast"):
            _write(os.path.join(mdef, "tables", f"{name}.tmdl"),
                   f"table {name}\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        got = json.loads(path.read_text())["projections"][0]["details"]["nativeQueryRef"]
        self.assertEqual(got, "Amount")

    def test_nearer_ambiguous_container_stops_inheritance_through_nested_array(self):
        def fld(entity):
            return {"Column": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": "Amount"}}
        doc = {"projections": [{
            **fld("Sales"),
            "details": {"left": fld("Budget"), "right": fld("Forecast"),
                        "refs": [{"nativeQueryRef": "Amount"}]}}]}
        ws, project, mdef, path = self._report_project(doc)
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        for name in ("Sales", "Budget", "Forecast"):
            _write(os.path.join(mdef, "tables", f"{name}.tmdl"),
                   f"table {name}\n\tcolumn Amount\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "Net", table="Sales")
        got = json.loads(path.read_text())["projections"][0]["details"]["refs"][0]["nativeQueryRef"]
        self.assertEqual(got, "Amount")

    def test_two_calls_are_not_one_wrapper(self):
        ws, project, mdef, path = self._report_project(
            {"refs": [{"metadata": "SUM(Sales.A) + SUM(Sales.B)"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn A\n\t\tdataType: int64\n\tcolumn B\n\t\tdataType: int64\n"
               "\tcolumn 'A) + SUM(Sales.B'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "A) + SUM(Sales.B", "Net", table="Sales")
        got = json.loads(path.read_text())["refs"][0]["metadata"]
        self.assertEqual(got, "SUM(Sales.A) + SUM(Sales.B)")

    def test_table_rename_breaking_wrapper_refused(self):
        ws, project, mdef, path = self._report_project(
            {"refs": [{"queryRef": "Sum(Sales.Amount)"}]})
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "table", "Sales", "Sales("))
        got = json.loads(path.read_text())["refs"][0]["queryRef"]
        self.assertEqual(got, "Sum(Sales.Amount)")

    def _references_project(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n\tmeasure Net = 1\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [
                {"name": "UseNet", "expression": "Sales[Net]",
                 "references": {"measures": [{"entity": "Sales", "name": "Net"},
                                             {"entity": "Sales", "name": "Net", "schema": "extension"}]}}]}]}))
        return ws, project, ext_path

    def test_measure_rename_references_record_follows(self):
        ws, project, ext_path = self._references_project()
        rename.rename(ws, project, "measure", "Net", "Margin")
        ent = json.loads(ext_path.read_text())["entities"][0]["measures"][0]
        self.assertEqual(ent["expression"], "Sales[Margin]")
        recs = ent["references"]["measures"]
        self.assertEqual(recs[0]["name"], "Margin")
        self.assertEqual(recs[1]["name"], "Net")

    def test_table_rename_references_record_entity_follows(self):
        ws, project, ext_path = self._references_project()
        rename.rename(ws, project, "table", "Sales", "Revenue")
        recs = json.loads(ext_path.read_text())["entities"][0]["measures"][0]["references"]["measures"]
        self.assertEqual(recs[0]["entity"], "Revenue")
        self.assertEqual(recs[1]["entity"], "Sales")

    def test_extension_inventory_symlink_escape_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        outside = Path(tmp.name) / "outside-ext.json"
        outside.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Margin", "expression": "1"}]}]}))
        self._symlink_or_skip(ext_path, outside)
        self.addCleanup(ext_path.unlink, missing_ok=True)
        self._assert_refused(ws, "UNSAFE_PATH", lambda: rename.rename(ws, project, "measure", "Keep", "Margin"))

    def test_extension_inventory_broken_path_refuses(self):
        import shutil
        ws, project, mdef, path = self._report_project({"refs": []})
        d = Path(project.mirror_report, "definition")
        shutil.rmtree(d)
        d.write_text("not a directory")
        with self.assertRaises(PbzError):
            rename._extension_entities(project.mirror_report)

    def test_extension_inventory_unparseable_refuses(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text("{")
        with self.assertRaises(PbzError):
            rename._extension_entities(project.mirror_report)

    def test_extension_inventory_definition_link_refused(self):
        import shutil
        ws, project, mdef, path = self._report_project({"refs": []})
        d = Path(project.mirror_report, "definition")
        shutil.rmtree(d)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self._symlink_or_skip(d, Path(tmp.name), target_is_directory=True)
        self.addCleanup(d.unlink, missing_ok=True)
        with self.assertRaises(PbzError) as ctx:
            rename._extension_entities(project.mirror_report)
        self.assertEqual(ctx.exception.code, "UNSAFE_PATH")

    def test_extension_inventory_dangling_report_link_refused(self):
        import shutil
        ws, project, mdef, path = self._report_project({"refs": []})
        rd = Path(project.mirror_report)
        shutil.rmtree(rd)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self._symlink_or_skip(rd, Path(tmp.name) / "missing-target", target_is_directory=True)
        self.addCleanup(rd.unlink, missing_ok=True)
        with self.assertRaises(PbzError) as ctx:
            rename._extension_entities(str(rd))
        self.assertEqual(ctx.exception.code, "UNSAFE_PATH")

    def test_symlink_unavailability_is_explicit_skip_not_pass(self):
        # Forced-error witness, recognized direction: a privilege failure during
        # symlink creation must record a skip with the stable reason, never a pass.
        names = ("test_extension_inventory_symlink_escape_refused",
                 "test_extension_inventory_definition_link_refused",
                 "test_extension_inventory_dangling_report_link_refused")
        for name in names:
            with self.subTest(name=name):
                denied = OSError(errno.EPERM, "privilege not held")
                denied.winerror = 1314
                # Local result bypassing ci_suite's class-level addSkip patch,
                # so forced skips never reach skip telemetry as real skips.
                class LocalResult(unittest.TestResult):
                    def addSkip(self, test, reason):
                        self.skipped.append((test, reason))
                result = LocalResult()
                with patch.object(Path, "symlink_to", side_effect=denied):
                    RenameBindingsTests(name).run(result)
                self.assertEqual(result.testsRun, 1)
                self.assertEqual(len(result.skipped), 1)
                self.assertEqual(result.skipped[0][1], "symlink creation is unavailable")
                self.assertEqual(result.failures, [])
                self.assertEqual(result.errors, [])

    def test_symlink_unexpected_setup_error_still_fails(self):
        # Forced-error witness, unexpected direction: a non-privilege setup
        # error (ENOSPC) must remain a failure, not be swallowed as a skip.
        names = ("test_extension_inventory_symlink_escape_refused",
                 "test_extension_inventory_definition_link_refused",
                 "test_extension_inventory_dangling_report_link_refused")
        for name in names:
            with self.subTest(name=name):
                result = unittest.TestResult()
                with patch.object(Path, "symlink_to",
                                  side_effect=OSError(errno.ENOSPC, "no space left on device")):
                    RenameBindingsTests(name).run(result)
                self.assertEqual(result.testsRun, 1)
                self.assertEqual(result.skipped, [])
                self.assertFalse(result.wasSuccessful())
                self.assertEqual(len(result.errors), 1)

    def test_symlink_external_temp_directories_are_cleaned_up(self):
        names = ("test_extension_inventory_symlink_escape_refused",
                 "test_extension_inventory_definition_link_refused",
                 "test_extension_inventory_dangling_report_link_refused")

        # Keep nested skips out of ci_suite's skip telemetry.
        class LocalResult(unittest.TestResult):
            def addSkip(self, test, reason):
                self.skipped.append((test, reason))

        def run_tests():
            results = []
            for name in names:
                result = LocalResult()
                RenameBindingsTests(name).run(result)
                results.append(result)
            return results

        real_mkdtemp = tempfile.mkdtemp
        for mode in ("normal", "forced-denied", "forced-error"):
            with self.subTest(mode=mode):
                recorded = []

                def recording_mkdtemp(*args, **kwargs):
                    path = real_mkdtemp(*args, **kwargs)
                    recorded.append(path)
                    return path

                try:
                    with patch.object(tempfile, "mkdtemp", recording_mkdtemp):
                        if mode == "normal":
                            results = run_tests()
                        elif mode == "forced-denied":
                            denied = OSError(errno.EPERM, "privilege not held")
                            denied.winerror = 1314
                            with patch.object(Path, "symlink_to", side_effect=denied):
                                results = run_tests()
                        else:
                            with patch.object(Path, "symlink_to",
                                              side_effect=OSError(errno.ENOSPC, "no space left on device")):
                                results = run_tests()

                    self.assertGreaterEqual(len(recorded), 3)
                    for result in results:
                        if mode == "forced-error":
                            self.assertEqual(len(result.errors), 1)
                            self.assertEqual(result.skipped, [])
                        else:
                            self.assertEqual(result.failures, [])
                            self.assertEqual(result.errors, [])
                            if mode == "forced-denied" or result.skipped:
                                self.assertEqual(len(result.skipped), 1)
                                self.assertEqual(result.skipped[0][1], "symlink creation is unavailable")

                    leaked = [p for p in recorded if os.path.exists(p)]
                    self.assertEqual(leaked, [], f"leaked temp directories in {mode} mode: {leaked}")
                finally:
                    for p in recorded:
                        shutil.rmtree(p, ignore_errors=True)

    def test_extension_inventory_report_dir_file_refused(self):
        import shutil
        ws, project, mdef, path = self._report_project({"refs": []})
        rd = Path(project.mirror_report)
        shutil.rmtree(rd)
        rd.write_text("not a directory")
        with self.assertRaises(PbzError):
            rename._extension_entities(str(rd))

    def test_extension_inventory_missing_definition_is_empty(self):
        import shutil
        ws, project, mdef, path = self._report_project({"refs": []})
        shutil.rmtree(Path(project.mirror_report, "definition"))
        self.assertEqual(rename._extension_entities(project.mirror_report), [])

    def test_bare_native_query_ref_wrapper_shaped_field_name_blocks_retry(self):
        ws, project, mdef, path = self._report_project(
            {"projections": [{"nativeQueryRef": "Sum(Sales.Amount)"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn 'Sum(Sales.Amount)'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "column", "Amount", "Value", table="Sales")
        got = json.loads(path.read_text())["projections"][0]["nativeQueryRef"]
        self.assertEqual(got, "Sum(Sales.Amount)")

    def test_extension_inventory_entities_not_array_refuses(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"entities": {"name": "Budget", "measures": [{"name": "Net"}]}}))
        with self.assertRaises(PbzError):
            rename._extension_entities(project.mirror_report)

    def test_table_rename_bare_native_query_ref_wrapper_shaped_field_stays(self):
        ws, project, mdef, path = self._report_project(
            {"projections": [{"nativeQueryRef": "Sum(Sales.Amount)"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn 'Sum(Sales.Amount)'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        got = json.loads(path.read_text())["projections"][0]["nativeQueryRef"]
        self.assertEqual(got, "Sum(Sales.Amount)")

    def test_extension_inventory_measures_not_array_refuses(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"entities": [{"name": "Budget", "measures": {"name": "Total", "expression": "2"}}]}))
        with self.assertRaises(PbzError):
            rename._extension_entities(project.mirror_report)

    def test_extension_inventory_unnamed_entity_measures_not_array_refuses(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"entities": [{"measures": {"name": "Total", "expression": "2"}}]}))
        with self.assertRaises(PbzError):
            rename._extension_entities(project.mirror_report)

    def test_table_rename_extension_measure_named_like_wrapper_string_stays(self):
        ws, project, mdef, path = self._report_project(
            {"projections": [{"nativeQueryRef": "Sum(Sales.Amount)"}]})
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Sum(Sales.Amount)", "expression": "1"}]}]}))
        rename.rename(ws, project, "table", "Sales", "Revenue")
        got = json.loads(path.read_text())["projections"][0]["nativeQueryRef"]
        self.assertEqual(got, "Sum(Sales.Amount)")

    def test_table_rename_bare_native_query_ref_dotted_field_name_stays(self):
        ws, project, mdef, path = self._report_project(
            {"projections": [{"nativeQueryRef": "Sales.Amount.Year"}]})
        for f in os.listdir(os.path.join(mdef, "tables")):
            os.remove(os.path.join(mdef, "tables", f))
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tcolumn Amount\n\t\tdataType: int64\n")
        _write(os.path.join(mdef, "tables", "Budget.tmdl"),
               "table Budget\n\tcolumn 'Sales.Amount.Year'\n\t\tdataType: int64\n")
        rename.rename(ws, project, "table", "Sales", "Revenue")
        got = json.loads(path.read_text())["projections"][0]["nativeQueryRef"]
        self.assertEqual(got, "Sales.Amount.Year")

    def test_measure_rename_into_extension_measure_on_other_entity_refused(self):
        ws, project, mdef, path = self._report_project({"refs": []})
        _write(os.path.join(mdef, "tables", "Sales.tmdl"),
               "table Sales\n\tmeasure Net = 1\n")
        ext_path = Path(project.mirror_report, "definition", "reportExtensions.json")
        ext_path.write_text(json.dumps({"name": "extension", "entities": [
            {"name": "Budget", "measures": [{"name": "Total", "expression": "2"}]}]}))
        self._assert_refused(ws, "NAME_TAKEN", lambda: rename.rename(ws, project, "measure", "Net", "Total"))

    def test_verify_report_parse_failure_refuses_and_pbzerror_passes_through(self):
        ws, project, mdef, _path = self._report_project({})
        model = tmdl.load_model(mdef)
        for error in (pbir.JsonError("bad json"), PbzError("UNSUPPORTED", "sentinel")):
            before = _bytes(ws.mirror)
            with patch("pbz.pbir.parse_json", side_effect=error):
                with self.assertRaises(PbzError) as caught:
                    rename._verify_plan(ws, project, model, mdef, [], "column", "Sales", "Absent", "New")
            self.assertEqual(caught.exception.code, "UNSUPPORTED" if isinstance(error, PbzError) else "REFUSED")
            if isinstance(error, PbzError):
                self.assertIs(caught.exception, error)
            self.assertEqual(_bytes(ws.mirror), before)

    def test_measure_rename_end_to_end_written_qualifier(self):
        ws, project, mdef = self._project()
        path = Path(mdef, 'tables', 'Sales.tmdl')
        path.write_text('table Sales\n\tmeasure M = 1\n'
                        '\tmeasure Use = [M] + Sales[M] + Other[M]\n')
        _write(str(Path(mdef, 'tables', 'Other.tmdl')), 'table Other\n\tcolumn X\n')
        rename.rename(ws, project, 'measure', 'M', 'New')
        self.assertIn('measure New = 1', path.read_text())
        self.assertIn('[New] + Sales[New] + Other[M]', path.read_text())

    def test_golden_offsets_measure_and_empty_preview(self):
        model = tmdl.load_model('', texts={
            'tables/Home.tmdl': 'table Home\n\tmeasure M = 1\n',
            'tables/Other.tmdl': 'table Other\n\tcolumn X\n',
        })
        for marked in ('Other[M] + Home<<[M]>> + <<[M]>>', "'hOmE'<<[M]>>", 'Other[M]'):
            text, expected = '', []
            while marked:
                if marked.startswith('<<'):
                    end = marked.index('>>')
                    val = marked[2:end]
                    expected.append((7 + len(text), 7 + len(text) + len(val), '[New]'))
                    text += val
                    marked = marked[end + 2:]
                else:
                    text += marked[0]
                    marked = marked[1:]
            with self.subTest(text=text):
                edits = rename.dax_ref_edits('prefix!' + text, 7, 7 + len(text), 'measure',
                                             'Home', 'M', 'New', 'Home', res=deps.Resolver(model))
                self.assertEqual(edits, expected)
                if not expected:
                    self.assertEqual(apply_edits(text, edits), text)

    def test_column_rename_rls_and_uncertain_candidate_atomicity(self):
        ws, project, mdef = self._column_project()
        role = Path(mdef, 'roles', 'Reader.tmdl')
        role.write_text(role.read_text() + '\ttablePermission Sales = [Amount] > 0\n')
        rename.rename(ws, project, 'column', 'Amount', 'Value', table='Sales')
        self.assertIn('tablePermission Sales = [Value]', role.read_text())
        sales = Path(mdef, 'tables', 'Sales.tmdl')
        sales.write_text(sales.read_text() + '\tmeasure Uncertain = Missing[Value]\n')
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, 'column', 'Value', 'Next', table='Sales')
        self.assertEqual(caught.exception.code, 'AMBIGUOUS')
        self.assertEqual(_bytes(ws.mirror), before)

    def test_spaced_bare_after_keyword_is_certain_and_home_rename_succeeds(self):
        for expr, name in (('VAR x = 1 RETURN [Total]', 'Total'), ('NOT [Flag]', 'Flag')):
            with self.subTest(expr=expr):
                ws, project, mdef = self._project()
                path = Path(mdef, 'tables', 'Sales.tmdl')
                path.write_text(f'table Sales\n\tmeasure {name} = 1\n\tmeasure Use = {expr}\n')
                bindings = deps.dax_bindings(expr, 'Sales', deps.Resolver(tmdl.load_model(mdef))).bindings
                self.assertEqual([b.ref for b in bindings], [deps.Ref('measure', 'Sales', name)])
                self.assertFalse(bindings[0].uncertain)
                rename.rename(ws, project, 'table', 'Sales', 'Revenue')
                path = Path(mdef, 'tables', 'Revenue.tmdl')
                self.assertIn('measure Use = ' + expr, path.read_text())
                rename.rename(ws, project, 'measure', name, 'New')
                self.assertIn(expr.replace(f'[{name}]', '[New]'), path.read_text())

    def test_bare_after_identifier_refuses_rename(self):
        ws, project, mdef = self._project()
        Path(mdef, 'tables', 'Sales.tmdl').write_text(
            'table Sales\n\tmeasure Total = 1\n\tmeasure Use = VAR x = 1 RETURN[Total]\n')
        bindings = deps.dax_bindings('VAR x = 1 RETURN[Total]', 'Sales',
                                     deps.Resolver(tmdl.load_model(mdef))).bindings
        self.assertEqual([b.ref for b in bindings], [deps.Ref('measure', 'Sales', 'Total')])
        self.assertTrue(bindings[0].uncertain)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, 'measure', 'Total', 'New')
        self.assertEqual(caught.exception.code, 'AMBIGUOUS')
        self.assertEqual(_bytes(ws.mirror), before)

    def test_iterator_context_precedes_home_then_falls_back(self):
        for other_columns, expected in (('\tcolumn Qty\n', 'Other'), ('\tcolumn X\n', 'Sales')):
            with self.subTest(expected=expected):
                model = tmdl.load_model('', texts={
                    'tables/Sales.tmdl': 'table Sales\n\tcolumn Qty\n',
                    'tables/Measures.tmdl': 'table Measures\n\tmeasure Qty = 1\n',
                    'tables/Other.tmdl': 'table Other\n' + other_columns,
                })
                refs = deps.dax_bindings('SUMX(Other, [Qty])', 'Sales', deps.Resolver(model), row_home=True).refs
                self.assertIn(deps.Ref('column', expected, 'Qty'), refs)
        # Iterator row contexts also precede measures when there is no home row context.
        self.assertIn(deps.Ref('column', 'Other', 'Qty'), deps.dax_bindings(
            'SUMX(Other, [Qty])', 'Sales', deps.Resolver(tmdl.load_model('', texts={
                'tables/Sales.tmdl': 'table Sales\n\tmeasure Qty = 1\n',
                'tables/Other.tmdl': 'table Other\n\tcolumn Qty\n',
            }))).refs)

    def test_m_shared_source_and_literal_types_rename(self):
        for expr, expected in (
            ('#shared[Sales]', '#shared[Revenue]'),
            ('#shared[ Sales ]', '#shared[ Revenue ]'),
            ('Table.TransformColumnTypes(Sales, {{"A", type text}})',
             'Table.TransformColumnTypes(Revenue, {{"A", type text}})'),
            ('#date(2026,1,1) & Sales', '#date(2026,1,1) & Revenue'),
        ):
            with self.subTest(expr=expr):
                ws, project, mdef = self._project()
                path = Path(mdef, 'tables', 'Sales.tmdl')
                path.write_text('table Sales\n\tpartition Sales = m\n\t\tsource = ' + expr + '\n')
                rename.rename(ws, project, 'table', 'Sales', 'Revenue')
                self.assertIn('source = ' + expected, Path(mdef, 'tables', 'Revenue.tmdl').read_text())

    _M_SHARED_SELECTOR_CASES = (
        ('#shared[/* note */ Sales]', 'Revenue', '#shared[/* note */ Revenue]', b'Revenue', b'Revenue'),
        ('#shared[ /* before */ Sales /* after */ ]', 'Revenue',
         '#shared[ /* before */ Revenue /* after */ ]', b'Revenue', b'Revenue'),
        ('#shared[// note\n Sales // end\n]', 'Revenue',
         '#shared[// note\n Revenue // end\n]', b'Revenue', b'Revenue'),
        ('#shared[#"Sales"]', 'New Sales', '#shared[#"New Sales"]', b"'New Sales'", b'#"New Sales"'),
    )

    def _check_m_shared_selector_case(self, expr, target, expected, decl_name, m_token):
        ws, project, mdef = self._project()
        path = Path(mdef, 'tables', 'Sales.tmdl')
        source = '\n'.join('\t\t\t\t' + line for line in expr.splitlines())
        path.write_text('table Sales\n\tpartition Sales = m\n\t\tsource =\n' + source + '\n')
        res = deps.Resolver(tmdl.load_model(mdef))
        res.expressions.update({name: name for name in res.model.tables})
        bindings = deps.m_bindings(expr, res, base=7)
        self.assertEqual([b.ref for b in bindings], [deps.Ref('m_query', '', 'Sales', 'm')])
        self.assertFalse(bindings[0].uncertain)
        token = '#"Sales"' if '#"Sales"' in expr else 'Sales'
        start = 7 + expr.index(token)
        self.assertEqual((bindings[0].start, bindings[0].end), (start, start + len(token)))
        before = path.read_bytes()
        rename.rename(ws, project, 'table', 'Sales', target)
        renamed = Path(mdef, 'tables', target + '.tmdl').read_bytes()
        # All non-name bytes, including comments, survive the real rename.
        expected_bytes = before.replace(b'table Sales', b'table ' + decl_name).replace(
            b'partition Sales', b'partition ' + decl_name).replace(
            b'#"Sales"' if token.startswith('#') else b'Sales',
            m_token)
        self.assertEqual(renamed, expected_bytes, "selector rename bytes differ")
        self.assertIn(expected.splitlines()[0], renamed.decode())

    def test_m_shared_selector_trivia_and_quoted_name(self):
        for case in self._M_SHARED_SELECTOR_CASES:
            with self.subTest(expr=case[0]):
                self._check_m_shared_selector_case(*case)

        ws, project, mdef = self._project()
        path = Path(mdef, 'tables', 'Sales.tmdl')
        expr = '#shared[Sales Total]'
        path.write_text("table 'Sales Total'\n\tpartition 'Sales Total' = m\n\t\tsource = " + expr + '\n')
        model_path = Path(mdef, 'model.tmdl')
        model_path.write_text(model_path.read_text().replace('ref table Sales', "ref table 'Sales Total'"))
        res = deps.Resolver(tmdl.load_model(mdef))
        res.expressions.update({name: name for name in res.model.tables})
        bindings = deps.m_bindings(expr, res, base=7)
        self.assertEqual([b.ref for b in bindings], [deps.Ref('m_query', '', 'Sales Total', 'm')])
        self.assertFalse(bindings[0].uncertain)
        start = 7 + expr.index('Sales Total')
        self.assertEqual((bindings[0].start, bindings[0].end), (start, start + len('Sales Total')))
        rename.rename(ws, project, 'table', 'Sales Total', 'Revenue')
        self.assertIn('source = #shared[Revenue]', path.read_text())

    def test_m_shared_selector_oracle_rejects_quoting_drift(self):
        case, = (case for case in self._M_SHARED_SELECTOR_CASES if case[0].startswith("#shared[//"))
        written = []
        real_rename = rename.rename

        def record_success(ws, project, kind, old, new):
            result = real_rename(ws, project, kind, old, new)
            model = Path(project.mirror_model, "definition", "tables")
            written.append((model / "Revenue.tmdl").read_bytes())
            return result

        with patch.object(rename, "_m_ident", return_value='#"Revenue"') as spelling, \
                patch.object(rename, "rename", side_effect=record_success):
            try:
                with self.assertRaisesRegex(AssertionError, "selector rename bytes differ"):
                    self._check_m_shared_selector_case(*case)
            finally:
                spelling.assert_called_with("Revenue")
                self.assertEqual(len(written), 1)
                self.assertIn(b'#"Revenue" // end', written[0])

    def test_m_shared_selector_only_dependency_is_used(self):
        from test_unused_atomic import UnusedAtomicTests, SALES

        for selector in ('#shared[/* note */ Sales]', '#shared[#"Sales"]'):
            with self.subTest(selector=selector):
                ws, project = UnusedAtomicTests._project(self)
                mdef = Path(project.mirror_model, 'definition')
                (mdef / 'expressions.tmdl').write_text(
                    'expression Sales = 1\n\nexpression GenuinelyUnused = 1\n')
                (mdef / 'tables' / 'Sales.tmdl').write_text(
                    SALES + '\tpartition Sales = m\n\t\tsource = ' + selector + '\n')
                graph = usage.build(ws, project)
                used = usage.key('m_query', '', 'Sales')
                dead = usage.key('m_query', '', 'GenuinelyUnused')
                self.assertIn(used, [e.dst for e in graph.out[usage.key('table', '', 'Sales')]])
                self.assertEqual(graph.state[used], 'used')
                self.assertEqual(graph.state[dead], 'unused')
                self.assertEqual(unused.remove(ws, project, only=['m_query'])['result'], 'REMOVED')
                self.assertEqual(set(tmdl.load_model(str(mdef)).expressions), {'Sales'})

        ws, project = UnusedAtomicTests._project(self)
        mdef = Path(project.mirror_model, 'definition')
        (mdef / 'expressions.tmdl').write_text(
            "expression 'Sales Total' = 1\n\nexpression GenuinelyUnused = 1\n")
        (mdef / 'tables' / 'Sales.tmdl').write_text(
            SALES + '\tpartition Sales = m\n\t\tsource = #shared[Sales Total]\n')
        graph = usage.build(ws, project)
        used = usage.key('m_query', '', 'Sales Total')
        dead = usage.key('m_query', '', 'GenuinelyUnused')
        self.assertIn(used, [e.dst for e in graph.out.get(usage.key('table', '', 'Sales'), [])])
        self.assertEqual(graph.state[used], 'used')
        self.assertEqual(graph.state[dead], 'unused')
        self.assertEqual(unused.remove(ws, project, only=['m_query'])['result'], 'REMOVED')
        self.assertEqual(set(tmdl.load_model(str(mdef)).expressions), {'Sales Total'})

    def test_m_shared_selector_non_ident_is_uncertain(self):
        model = tmdl.Model()
        model.expressions = dict.fromkeys(('Sales + Total', 'Other'))
        bindings = deps.m_bindings('{#shared[Sales + Total], Other}', deps.Resolver(model))
        self.assertTrue(all(b.uncertain for b in bindings))
        self.assertEqual({b.ref.name for b in bindings}, {'Sales + Total', 'Other'})

    def test_m_shared_selector_fallback_merges_decoded_binding(self):
        from test_unused_atomic import UnusedAtomicTests, SALES

        expr = 'try #shared[/* note */ Sales] otherwise 0'
        ws, project = UnusedAtomicTests._project(self)
        mdef = Path(project.mirror_model, 'definition')
        (mdef / 'tables' / 'Sales.tmdl').write_text(
            SALES + '\tpartition Sales = m\n\t\tsource = ' + expr + '\n')
        res = deps.Resolver(tmdl.load_model(str(mdef)))
        res.expressions.update({name: name for name in res.model.tables})
        bindings = deps.m_bindings(expr, res, base=7)
        self.assertEqual([b.ref for b in bindings], [deps.Ref('m_query', '', 'Sales', 'm')])
        self.assertTrue(bindings[0].uncertain)
        start = 7 + expr.index('Sales')
        self.assertEqual((bindings[0].start, bindings[0].end), (start, start + len('Sales')))
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, 'table', 'Sales', 'Revenue')
        self.assertEqual(caught.exception.code, 'AMBIGUOUS')
        self.assertEqual(_bytes(ws.mirror), before)
        (mdef / 'expressions.tmdl').write_text(
            'expression Sales = 1\n\nexpression GenuinelyUnused = 1\n')
        graph = usage.build(ws, project)
        used = usage.key('m_query', '', 'Sales')
        dead = usage.key('m_query', '', 'GenuinelyUnused')
        self.assertIn(used, [e.dst for e in graph.out[usage.key('table', '', 'Sales')]])
        self.assertEqual(graph.state[dead], 'unused')
        self.assertEqual(unused.remove(ws, project, only=['m_query'])['result'], 'REMOVED')
        self.assertEqual(set(tmdl.load_model(str(mdef)).expressions), {'Sales'})

    def test_m_type_scan_stops_before_expression_operators(self):
        expressions = ['(Value.Type(1) = type number and Sales)',
                       '(Value.Type(1) = type number = Sales)']
        for expr in expressions:
            with self.subTest(expr=expr):
                ws, project, mdef = self._project()
                path = Path(mdef, 'tables', 'Sales.tmdl')
                path.write_text('table Sales\n\tpartition Sales = m\n\t\tsource = ' + expr + '\n')
                model = tmdl.Model()
                model.expressions = {'Sales': None}
                bindings = deps.m_bindings(expr, deps.Resolver(model))
                self.assertEqual([b.ref.name for b in bindings], ['Sales'])
                self.assertFalse(bindings[0].uncertain)
                rename.rename(ws, project, 'table', 'Sales', 'Revenue')
                self.assertIn(expr.replace('Sales', 'Revenue'),
                              Path(mdef, 'tables', 'Revenue.tmdl').read_text())

    def test_m_capture_and_type_query_refuse_without_writes(self):
        for expr in ('let Revenue = 1 in Sales',
                     'let r = [Revenue = 1] in Sales',
                     'let r = [#"Revenue" = 1] in Sales',
                     'let f = (Revenue) => Revenue in Sales',
                     'let f = (x as type Sales) => x in Sales',
                     'let f = (x as Sales) => x in Sales',
                     'type Sales'):
            with self.subTest(expr=expr):
                ws, project, mdef = self._project()
                Path(mdef, 'tables', 'Sales.tmdl').write_text(
                    'table Sales\n\tpartition Sales = m\n\t\tsource = ' + expr + '\n')
                before = _bytes(ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    rename.rename(ws, project, 'table', 'Sales', 'Revenue')
                self.assertEqual(caught.exception.code, 'AMBIGUOUS')
                self.assertEqual(_bytes(ws.mirror), before)

    def test_m_tracker_brackets_uncertainty_and_defined_names(self):
        model = tmdl.Model()
        model.expressions = dict.fromkeys(('Sales', 'Other', 'Revenue', '_'))
        res = deps.Resolver(model)
        self.assertEqual([b.ref.name for b in deps.m_bindings('Other[Sales]', res)], ['Other'])
        shared = deps.m_bindings('#shared[Sales]', res, base=4)
        self.assertEqual([(b.start, b.end, b.uncertain) for b in shared], [(12, 17, False)])
        uncertain = deps.m_bindings('try Other[Sales] otherwise 1', res)
        self.assertEqual([b.ref.name for b in uncertain], ['Other', 'Sales'])
        self.assertEqual([('try Other[Sales] otherwise 1')[b.start:b.end] for b in uncertain], ['Other', 'Sales'])
        self.assertTrue(all(b.uncertain for b in uncertain))
        self.assertEqual(deps.m_bindings('try Sales otherwise #shared[Sales]', res, own='Sales'), [])
        self.assertEqual(deps.m_defined_names('let r = [Revenue = 1], f = (Sales) => Sales in each _'),
                         {'r', 'Revenue', 'f', 'Sales', '_'})
        for expr in ('{type {text}, Sales}', '{type table [A = text], Sales}',
                     '{type function (x as text) as text, Sales}', '#time(1,2,3) & Sales',
                     '#datetime(2026,1,1,0,0,0) & Sales', '#datetimezone(2026,1,1,0,0,0,0,0) & Sales',
                     '#duration(1,0,0,0) & Sales', '#table({}, {}) & Sales', '#binary({}) & Sales'):
            bindings = deps.m_bindings(expr, res)
            self.assertEqual([b.ref.name for b in bindings], ['Sales'], expr)
            self.assertFalse(any(b.uncertain for b in bindings), expr)
        for expr in ('type Sales', 'type [A = Sales]', 'type {Sales}', 'type table [A = Sales]',
                     'try Sales otherwise 1', '#unknown() & Sales', 'Sales meta []', '@Sales', 'shared Sales'):
            bindings = deps.m_bindings(expr, res)
            self.assertIn('Sales', [b.ref.name for b in bindings], expr)
            self.assertTrue(all(b.uncertain for b in bindings), expr)

    def test_table_dax_qualifiers_and_unbindable_refusal(self):
        ws, project, mdef = self._column_project()
        rename.rename(ws, project, 'column', 'Amount', 'Value', table='Sales')
        path = Path(mdef, 'tables', 'Sales.tmdl')
        self.assertIn('SUM(Sales[Value])', path.read_text())
        rename.rename(ws, project, 'table', 'Sales', 'Revenue')
        path = Path(mdef, 'tables', 'Revenue.tmdl')
        self.assertIn('SUM(Revenue[Value])', path.read_text())
        path.write_text(path.read_text() + '\tmeasure Bad = Revenue[Missing]\n')
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            rename.rename(ws, project, 'table', 'Revenue', 'Next')
        self.assertEqual(caught.exception.code, 'AMBIGUOUS')
        self.assertEqual(_bytes(ws.mirror), before)

    def test_consolidate_cross_table_qualifiers_use_original_text(self):
        ws, project, mdef = self._project()
        path = Path(mdef, 'tables', 'Sales.tmdl')
        path.write_text('table Sales\n\tmeasure Dup = 1\n'
                        '\tmeasure Use = Sales[Dup] + Sales[Target] + [Dup]\n')
        _write(str(Path(mdef, 'tables', 'Other.tmdl')), 'table Other\n\tmeasure Target = 1\n')
        consolidate.merge(ws, project, 'Dup', 'Target')
        self.assertIn("'Other'[Target] + Sales[Target] + [Target]", path.read_text())

    def test_consolidate_bare_nonunique_home_column(self):
        ws, project, mdef = self._project()
        Path(mdef, 'tables', 'Sales.tmdl').write_text(
            'table Sales\n\tcolumn Qty\n\tmeasure Dup = [Qty]\n\tmeasure Target = [Qty]\n'
            '\tmeasure Use = [Dup] + [Qty]\n')
        _write(str(Path(mdef, 'tables', 'Other.tmdl')), 'table Other\n\tcolumn Qty\n')
        bound = []
        original_bind = deps.dax_bindings

        def capture(*args, **kwargs):
            result = original_bind(*args, **kwargs)
            if '[Qty]' in args[0]:
                bound.extend(b for b in result.bindings if b.ref.name == 'Qty')
            return result

        with patch('pbz.deps.dax_bindings', side_effect=capture):
            consolidate.merge(ws, project, 'Dup', 'Target')
        self.assertTrue(bound)
        self.assertTrue(all(b.ref == deps.Ref('column', 'Sales', 'Qty') and not b.uncertain for b in bound))
        text = Path(mdef, 'tables', 'Sales.tmdl').read_text()
        self.assertNotIn('measure Dup', text)
        self.assertIn('measure Use = [Target] + [Qty]', text)
        from types import SimpleNamespace
        bound.clear()
        with patch('pbz.deps.dax_bindings', side_effect=capture):
            retargeted = consolidate._retarget_dax('[Dup] + [Qty]',
                         SimpleNamespace(table='Sales', name='Dup'), SimpleNamespace(table='Sales', name='Target'),
                         deps.Resolver(tmdl.load_model('', texts={
                             'tables/Sales.tmdl': 'table Sales\n\tcolumn Qty\n\tmeasure Dup = 1\n',
                             'tables/Other.tmdl': 'table Other\n\tcolumn Qty\n',
                         })))
        self.assertEqual(retargeted, ('[Target] + [Qty]', 1, True))
        self.assertEqual([b.ref for b in bound], [deps.Ref('column', 'Sales', 'Qty')])


class RenameResidualContainerTests(unittest.TestCase):
    _project = fixtures.ModelingAtomicTests._project
    _column_project = fixtures.ModelingAtomicTests._column_project

    def _column_rename_ops(self, mdef, other_transform=None):
        sales_path = Path(mdef, 'tables', 'Sales.tmdl')
        other_path = Path(mdef, 'tables', 'Other.tmdl')
        reader_path = Path(mdef, 'roles', 'Reader.tmdl')
        sales = sales_path.read_text().replace('column Amount', 'column Value')
        sales = sales.replace('SUM(Sales[Amount])', 'SUM(Sales[Value])')
        other = other_path.read_text().replace('baseColumn: Sales.Amount', 'baseColumn: Sales.Value')
        if other_transform is not None:
            other = other_transform(other)
        reader = reader_path.read_text().replace('columnPermission Amount', 'columnPermission Value', 1)
        return [
            ('write', str(sales_path), sales, b''),
            ('write', str(other_path), other, b''),
            ('write', str(reader_path), reader, b''),
        ]

    def test_verify_plan_legitimate_column_ops_pass(self):
        ws, project, mdef = self._column_project()
        ops = self._column_rename_ops(mdef)
        rename._verify_plan(ws, project, tmdl.load_model(mdef), mdef, ops,
                            'column', 'Sales', 'Amount', 'Value')

    def test_verify_plan_non_target_binding_corruption_refused(self):
        ws, project, mdef = self._column_project()
        ops = self._column_rename_ops(
            mdef, lambda text: text.replace('SUM(Other[Amount])', 'SUM(Other[Value])'),
        )
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, tmdl.load_model(mdef), mdef, ops,
                                'column', 'Sales', 'Amount', 'Value')
        self.assertEqual(caught.exception.code, 'REFUSED')

    def test_verify_plan_non_target_binding_removal_refused(self):
        ws, project, mdef = self._column_project()
        ops = self._column_rename_ops(
            mdef, lambda text: text.replace('SUM(Other[Amount])', '1'),
        )
        with self.assertRaises(PbzError) as caught:
            rename._verify_plan(ws, project, tmdl.load_model(mdef), mdef, ops,
                                'column', 'Sales', 'Amount', 'Value')
        self.assertEqual(caught.exception.code, 'REFUSED')

    def test_table_rename_parent_identity_retained(self):
        ws, project, mdef = self._column_project()
        rename.rename(ws, project, 'table', 'Sales', 'Revenue')
        revenue = Path(mdef, 'tables', 'Revenue.tmdl').read_text()
        other = Path(mdef, 'tables', 'Other.tmdl').read_text()
        self.assertIn('column Amount', revenue)
        self.assertIn('SUM(Revenue[Amount])', revenue)
        self.assertIn('baseColumn: Revenue.Amount', other)
        self.assertIn('SUM(Other[Amount])', other)

    def test_measure_rename_foreign_qualifier_retained(self):
        ws, project, mdef = self._column_project()
        other_path = Path(mdef, 'tables', 'Other.tmdl')
        with other_path.open('a') as other_file:
            other_file.write('\n\tmeasure Foreign = Other[Keep]\n')
        rename.rename(ws, project, 'measure', 'Keep', 'Held', table='Sales')
        self.assertIn('measure Held', Path(mdef, 'tables', 'Sales.tmdl').read_text())
        self.assertIn('Other[Keep]', other_path.read_text())

    def test_query_order_non_string_entries_preserved(self):
        ws, project, mdef = self._project()
        model_path = Path(mdef, 'model.tmdl')
        model_path.write_text(model_path.read_text() +
                              '\nannotation PBI_QueryOrder = [123, "Sales", null, true]\n')
        rename.rename(ws, project, 'table', 'Sales', 'Revenue')
        query_order = model_path.read_text().split('PBI_QueryOrder = ', 1)[1].splitlines()[0]
        self.assertEqual(json.loads(query_order), [123, 'Revenue', None, True])
        self.assertTrue(Path(mdef, 'tables', 'Revenue.tmdl').exists())

    def test_file_collision_case_differing_sibling_refused(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            mdef = Path(temp_dir) / 'mdef'
            tables = mdef / 'tables'
            tables.mkdir(parents=True)
            (tables / 'Sales.tmdl').touch()
            (tables / 'REVENUE.tmdl').touch()

            with self.assertRaises(PbzError) as caught:
                rename._refuse_file_collision(mdef, 'tables/Sales.tmdl', 'Revenue')
            self.assertEqual(caught.exception.code, 'NAME_TAKEN')

    def test_file_collision_case_only_destination_sibling_refused(self):
        with patch('pbz.rename.os.listdir', return_value=['Sales.tmdl']):
            self.assertIsNone(rename._refuse_file_collision('mdef', 'tables/Sales.tmdl', 'SALES'))

        with patch('pbz.rename.os.listdir', return_value=['Sales.tmdl', 'SALES.tmdl']):
            for new in ('SALES', 'sales'):
                with self.subTest(new=new):
                    with self.assertRaises(PbzError) as caught:
                        rename._refuse_file_collision('mdef', 'tables/Sales.tmdl', new)
                    self.assertEqual(caught.exception.code, 'NAME_TAKEN')

    def test_file_collision_guards(self):
        cases = (
            ('no sibling', 'Sales.tmdl', 'Revenue', None),
            ('exact destination sibling', 'Sales.tmdl', 'Revenue', 'Revenue.tmdl'),
            ('destination identical to source', 'Sales.tmdl', 'Sales', None),
            ('sanitized destination sibling', 'Sales.tmdl', 'A/B', 'A_B.tmdl'),
            ('sanitized destination identical to source', 'A_B.tmdl', 'A:B', None),
        )
        for label, source, new, sibling in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temp_dir:
                mdef = Path(temp_dir) / 'mdef'
                tables = mdef / 'tables'
                tables.mkdir(parents=True)
                (tables / source).touch()
                table_file = f'tables/{source}'

                if sibling is None:
                    self.assertIsNone(rename._refuse_file_collision(mdef, table_file, new))
                else:
                    (tables / sibling).touch()
                    with self.assertRaises(PbzError) as caught:
                        rename._refuse_file_collision(mdef, table_file, new)
                    self.assertEqual(caught.exception.code, 'NAME_TAKEN')


class TmdlValidationBoundaryTests(unittest.TestCase):
    def test_validation_boundaries(self):
        dotnet = shutil.which("dotnet")
        if os.name != "nt" or not dotnet:
            self.skipTest("requires Windows and the .NET 10 SDK")

        with tempfile.TemporaryDirectory(prefix="pbz-tmdl-boundaries-") as tmp:
            root = Path(tmp)
            engine = Path(SKILL, "engine", "PbzEngine.csproj")
            project = root / "Boundary.csproj"
            project.write_text(
                '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
                '<TargetFramework>net10.0</TargetFramework><RuntimeIdentifier>win-x64</RuntimeIdentifier>'
                '<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
                '</PropertyGroup><ItemGroup><ProjectReference Include=' + quoteattr(str(engine))
                + ' /></ItemGroup></Project>', encoding="utf-8")
            fixture = Path(SKILL, "tests", "fixture", "Canary.SemanticModel", "definition")
            for name in ("valid", "syntax", "multiple"):
                shutil.copytree(fixture, root / name)

            syntax = root / "syntax" / "tables" / "Person.tmdl"
            source = syntax.read_text(encoding="utf-8")
            self.assertIn("sourceColumn: [Email]", source)
            syntax.write_text(source.replace("sourceColumn: [Email]", "Email === broken", 1),
                              encoding="utf-8")
            relationships = root / "multiple" / "relationships.tmdl"
            source = relationships.read_text(encoding="utf-8")
            for old, new in (("Person.Name", "Person.MissingOne"), ("Project.ProjectID", "Project.MissingTwo")):
                self.assertIn("toColumn: " + old, source)
                source = source.replace("toColumn: " + old, "toColumn: " + new, 1)
            relationships.write_text(source, encoding="utf-8")

            (root / "Program.cs").write_text(_TMDL_BOUNDARY_HARNESS, encoding="utf-8")
            result = subprocess.run([dotnet, "run", "--project", str(project), "--", str(root)],
                                    capture_output=True, text=True, timeout=300)
            print(result.stdout, end="")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


_TMDL_BOUNDARY_HARNESS = r"""
using System.Diagnostics;
using System.Reflection;
using System.Text.Json.Nodes;
using PbzEngine;

var root = args[0];
const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
var type = typeof(TmdlValidate);
FieldInfo Hook(string name) => type.GetField(name, flags)
    ?? throw new Exception("Missing harness hook: " + name);
var collect = Hook("CollectNamesForTests");
var faultHook = Hook("CollectNamesFaultForTests");
var attributeWrite = Hook("AttributeWriteForTests");
var clear = type.GetMethod("ClearReadOnly", flags)
    ?? throw new Exception("Missing ClearReadOnly");
var failures = new List<string>();
void Check(bool ok, string label)
{
    if (!ok) failures.Add(label);
}

int collects = 0;
var writes = new List<string>();
var injected = new IOException("Injected CollectNames fault");
collect.SetValue(null, (Action)(() => collects++));
attributeWrite.SetValue(null, (Action<string>)writes.Add);

JsonObject Run(string name)
{
    collects = 0;
    var req = Req.Parse(new JsonObject {
        ["folder"] = Path.Combine(root, name),
        ["private_dir"] = Path.Combine(root, "private"),
        ["timeout_s"] = 60,
    }.ToJsonString());
    var ctx = new Ctx("tmdl-validate");
    ctx.Init(req);
    return TmdlValidate.Run(req, ctx);
}

var valid = Run("valid");
Check(valid["ok"]!.GetValue<bool>() && valid["valid"]!.GetValue<bool>(), "valid fixture");
Check(collects == 0, $"valid CollectNames count: {collects}, expected 0");

foreach (var name in new[] { "syntax", "multiple" })
{
    var result = Run(name);
    var entries = result["errors"]!.AsArray();
    Console.WriteLine($"ENTRIES_JSON {name} {entries.ToJsonString()}");
    Check(!result["valid"]!.GetValue<bool>(), name + " must be invalid");
    Check(collects == 1, $"{name} CollectNames count: {collects}, expected 1");
    if (name == "syntax")
    {
        Check(entries.ToJsonString() == "[{\"file\":\"tables/Person.tmdl\",\"line\":18,\"class\":\"SYNTAX\",\"message\":\"TMDL Format Error: Parsing error type - UnknownKeyword Detailed error - The keyword \\u0027Email\\u0027 is neither a property nor an object in the current context!\"}]",
            "syntax entries must match the instrumentation baseline exactly");
    }
    else
    {
        Check(entries.ToJsonString() == "[{\"file\":\"relationships.tmdl\",\"class\":\"UNKNOWN_OBJECT\",\"message\":\"Property ToColumn of object \\u00ABq\\u00BB refers to an object which cannot be found\"},{\"file\":\"relationships.tmdl\",\"class\":\"UNKNOWN_OBJECT\",\"message\":\"Property ToColumn of object \\u00ABq\\u00BB refers to an object which cannot be found\"}]"
            && result["resolution_errors_total"]?.GetValue<int>() == entries.Count,
            "multiple entries must match the instrumentation baseline exactly");
    }
}

faultHook.SetValue(null, (Func<Exception?>)(() => injected));
try
{
    Run("syntax");
    Check(false, "syntax with CollectNames fault returned a result");
}
catch (IOException ex) when (ReferenceEquals(ex, injected))
{
    Check(collects == 1, $"syntax fault CollectNames count: {collects}, expected 1");
}
try
{
    Check(Run("valid")["valid"]!.GetValue<bool>(), "valid fixture with fault hook");
}
catch (IOException ex) when (ReferenceEquals(ex, injected))
{
    Check(false, "valid fixture triggered CollectNames fault");
}
Check(collects == 0, $"valid fault CollectNames count: {collects}, expected 0");
faultHook.SetValue(null, null);

writes.Clear();
var tree = Directory.CreateDirectory(Path.Combine(root, "mixed")).FullName;
var readOnlyDir = Directory.CreateDirectory(Path.Combine(tree, "read-only")).FullName;
var nested = Directory.CreateDirectory(Path.Combine(readOnlyDir, "writable")).FullName;
var writable = Path.Combine(tree, "writable.txt");
var readOnly = Path.Combine(nested, "read-only.txt");
File.WriteAllText(writable, "synthetic");
File.WriteAllText(readOnly, "synthetic");
var outside = Directory.CreateDirectory(Path.Combine(root, "junction-target")).FullName;
var outsideFile = Path.Combine(outside, "untouched.txt");
File.WriteAllText(outsideFile, "synthetic");
var junction = Path.Combine(tree, "junction");
var paths = new[] { tree, readOnlyDir, nested, writable, readOnly };
try
{
    foreach (var path in new[] { readOnlyDir, readOnly, outsideFile })
        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
    var before = paths.ToDictionary(path => path, File.GetAttributes);
    var outsideBefore = File.GetAttributes(outsideFile);
    var command = new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{junction}\" \"{outside}\"")
    {
        UseShellExecute = false,
    };
    using var link = Process.Start(command) ?? throw new Exception("Could not start mklink");
    link.WaitForExit();
    if (link.ExitCode != 0) throw new Exception("Could not create fixture junction");
    var junctionBefore = File.GetAttributes(junction);

    clear.Invoke(null, new object[] { tree });
    var expectedWrites = new[] { readOnlyDir, readOnly };
    Check(writes.Order().SequenceEqual(expectedWrites.Order()),
        $"attribute writes: {writes.Count}, expected only the {expectedWrites.Length} read-only entries");
    foreach (var path in paths)
        Check(File.GetAttributes(path) == (before[path] & ~FileAttributes.ReadOnly),
            "attributes after traversal: " + path);
    Check(File.GetAttributes(outsideFile) == outsideBefore
        && File.GetAttributes(junction) == junctionBefore, "junction and target attributes must be preserved");
}
finally
{
    if (Directory.Exists(junction)) Directory.Delete(junction);
    foreach (var path in new[] { readOnlyDir, readOnly, outsideFile })
        File.SetAttributes(path, File.GetAttributes(path) & ~FileAttributes.ReadOnly);
}

foreach (var failure in failures) Console.Error.WriteLine("FAIL: " + failure);
return failures.Count == 0 ? 0 : 1;
"""


if __name__ == '__main__':
    unittest.main()
