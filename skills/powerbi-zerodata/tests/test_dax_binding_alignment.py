"""Offline controls for conservative shared DAX bindings and duplicate reporting."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))
from pbz import common, consolidate, deps, rename, rewrite, similar, tmdl
from pbz.common import PbzError

E1 = "VAR v = Product RETURN SUMX(Sales, SUMX(v, [Price]))"
E2 = "SUMX(Sales, SUMX(TOPN(MAX(Sales[Qty]), Product), [Price]))"
CONTROL = "SUMX(Sales, [Price])"
WITNESSES = (
    "SUMX(Sales, SUMX(TOPN(Sales[Qty], Product), [Price]))",
    "VAR v = Product RETURN SUMX(Sales, SUMX(FILTER(v, Sales[Qty] > 0), [Price]))",
    "VAR v = Product RETURN SUMX(FILTER(v, [Qty] > 0), [Price])",
    "VAR v = Product RETURN SUMX(CALCULATETABLE(v, Sales[Qty] > 0), [Price])",
)


def texts(measures=None):
    measures = measures or {"Dax A": E1, "Dax B": E1, "Control": CONTROL}
    return {
        "tables/Sales.tmdl": "table Sales\n\n" + "".join(
            f"\tmeasure '{name}' = {expr}\n\n" for name, expr in measures.items()
        ) + "\tmeasure 'Total Sales' = SUM(Sales[Qty])\n\n"
        "\tcolumn Price\n\t\tdataType: int64\n\n"
        "\tcolumn Qty\n\t\tdataType: int64\n\n"
        "\tcolumn Discount\n\t\tdataType: int64\n",
        "tables/Product.tmdl": "table Product\n\n\tcolumn Price\n\t\tdataType: int64\n\n\tcolumn Other\n\t\tdataType: int64\n",
        "tables/Dates.tmdl": "table Dates\n\n\tcolumn Date\n\t\tdataType: dateTime\n",
    }


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.model = tmdl.load_model("", texts=texts())
        self.res = deps.Resolver(self.model)

    def test_sumx_bare_columns_share_row_table_list(self):
        bare_full = deps._bare_full
        retained = []

        def record(name, home, res, row_home, row_tables, extension):
            retained.append(row_tables)
            return bare_full(name, home, res, row_home, row_tables, extension)

        expr = "SUMX(Sales, [Qty] + [Price] + [Qty])"
        with patch.object(deps, "_bare_full", side_effect=record):
            bound = deps.dax_bindings(expr, "Sales", self.res)
        qty = deps.Ref("column", "Sales", "Qty")
        price = deps.Ref("column", "Sales", "Price")
        self.assertEqual([b.ref for b in bound.bindings if b.ref.kind == "column"], [qty, price, qty])
        self.assertEqual({ref for ref in bound.refs if ref.kind == "column"}, {qty, price})
        self.assertGreaterEqual(len(retained), 3)
        self.assertEqual(len({id(row_tables) for row_tables in retained}), 1)

    def assert_applied(self, expr, edits, expected_edits, expected_expr):
        # T13-1: pin exact occurrence spans and replacement strings
        # (order-independent) and the complete resulting expression,
        # including every unchanged reference, not just the edit count.
        self.assertEqual(sorted(edits), sorted(expected_edits))
        applied = expr
        for start, end, replacement in sorted(edits, reverse=True):
            applied = applied[:start] + replacement + applied[end:]
        self.assertEqual(applied, expected_expr)

    def price(self, expr, home="Sales", row_home=False):
        return [b for b in deps.dax_bindings(expr, home, self.res, row_home).bindings
                if expr[b.start:b.end] == "[Price]" and b.qualifier is None][-1]

    def last(self, expr, token, home="Sales", res=None, unqualified=False):
        res = self.res if res is None else res
        return [b for b in deps.dax_bindings(expr, home, res).bindings
                if expr[b.start:b.end] == token and (not unqualified or b.qualifier is None)][-1]

    def edits(self, expr, kind, table, name="Price", new="NewPrice", cur="Sales", res=None, **kw):
        return rename.dax_ref_edits(expr, 0, len(expr), kind, table, name, new, cur=cur,
                                    res=self.res if res is None else res, **kw)

    def assert_ambiguous(self, expr, kind, table, **kw):
        with self.assertRaises(PbzError) as ctx:
            self.edits(expr, kind, table, **kw)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def assert_qualify_noop(self, expr, model=None):
        model = self.model if model is None else model
        self.assertEqual(rewrite._qualify(expr, model.measure("Control"), model), expr)

    def test_e1_keeps_ref_but_is_uncertain(self):
        b = self.price(E1)
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)

    def test_e2_keeps_home_ref_but_is_uncertain(self):
        # Council round 2 revised the round 1 Product outcome: the existing
        # similar_scope poison pairs pin this shape to the home ref with an
        # uncertain flag, and the brief requires only that no editor acts on
        # an occurrence whose owner cannot be established.
        b = self.price(E2)
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)
        self.assertTrue(similar.canon(E2, "Sales", self.res).uncertain)

    def test_qualify_no_ops(self):
        for expr in (E1, E2, *WITNESSES):
            with self.subTest(expr=expr):
                self.assertEqual(rewrite._qualify(expr, self.model.measure("Control"), self.model), expr)

    def test_control_qualifies_and_is_idempotent(self):
        m = self.model.measure("Control")
        result = rewrite._qualify(CONTROL, m, self.model)
        self.assertEqual(result, "SUMX(Sales, Sales[Price])")
        self.assertEqual(rewrite._qualify(result, m, self.model), result)
        self.assertFalse(self.price(CONTROL).uncertain)

    def test_d1_supplier_boundaries(self):
        for expr, table, uncertain in (
            ("VAR v = Sales RETURN SUMX(Product, SUMX(v, [Price]))", "Product", True),
            ("VAR v = Product RETURN SUMX(v, SUMX(Sales, [Price]))", "Sales", False),
            ("SUMX(FILTER(Sales, [Qty] > 0), [Price])", "Sales", False),
            ("SUMX(VALUES(Sales[Price]), [Price])", "Sales", False),
            ("VAR n = MAX(Sales[Qty]) RETURN SUMX(Sales, [Price] * n)", "Sales", False),
            ("[Price] * 2", "Sales", False),
        ):
            with self.subTest(expr=expr):
                b = self.price(expr, row_home=True)
                self.assertEqual(b.ref, deps.Ref("column", table, "Price"))
                self.assertEqual(b.uncertain, uncertain)

    def test_relatedtable_preserves_calculated_column_binding(self):
        b = self.price("SUMX(RELATEDTABLE(Sales), [Price])", "Product", True)
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertFalse(b.uncertain)

    def test_datesinperiod_measure_control(self):
        expr = "AVERAGEX(DATESINPERIOD(Dates[Date], MAX(Dates[Date]), -7, DAY), [Total Sales])"
        b = deps.dax_bindings(expr, "Sales", self.res).bindings[-1]
        self.assertEqual(b.ref, deps.Ref("measure", "Sales", "Total Sales"))
        self.assertFalse(b.uncertain)

    def test_composite_sources_keep_base_binding_decisions(self):
        # Composite and projected source provenance is canon's domain (the
        # similar_scope controls depend on it); deps decisions for sources in
        # the table-operand position stay exactly at their base values.
        # Proven ownership for CROSSJOIN is tested separately in
        # test_crossjoin_proven_ownership_qualify_and_rename.
        for source, table in (
            ("VALUES(Sales[Qty])", "Sales"), ("ALL(Sales[Qty])", "Sales"),
            ('SELECTCOLUMNS(Sales, "P", Sales[Price])', "Sales"),
            ("SUMMARIZE(Sales, Sales[Qty])", "Sales"),
            ("TREATAS(VALUES(Product[Price]), Sales[Qty])", "Product"),
            ("UNION(Sales, Sales)", "Sales"), ("GENERATE(Sales, Product)", "Sales"),
        ):
            with self.subTest(source=source):
                b = self.price(f"SUMX({source}, [Price])")
                self.assertEqual(b.ref, deps.Ref("column", table, "Price"))
                self.assertFalse(b.uncertain)

    def test_crossjoin_proven_ownership_qualify_and_rename(self):
        expr = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price])"
        # 1. Price is proven to come from Product, not Sales
        b = self.price(expr)
        self.assertEqual(b.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b.uncertain)
        # 2. Qty is proven to come from Sales
        b_qty = [x for x in deps.dax_bindings(expr, "Sales", self.res).bindings
                 if expr[x.start:x.end] == "[Qty]"][-1]
        self.assertEqual(b_qty.ref, deps.Ref("column", "Sales", "Qty"))
        self.assertFalse(b_qty.uncertain)
        # 3. Qualify leaves [Price] unqualified because it belongs to Product, not home table Sales
        m = self.model.measure("Control")  # measure in Sales
        self.assertEqual(rewrite._qualify(expr, m, self.model), expr)
        # 4. Renaming Product[Price] updates both the projection and the usage
        edits_prod = rename.dax_ref_edits(expr, 0, len(expr), "column", "Product", "Price", "NewPrice",
                                          cur="Sales", res=self.res)
        self.assert_applied(expr, edits_prod,
                            [(49, 56, "[NewPrice]"), (60, 67, "[NewPrice]")],
                            "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[NewPrice])), [NewPrice])")
        # 5. Renaming Sales[Price] leaves Product's Price untouched
        edits_sales = rename.dax_ref_edits(expr, 0, len(expr), "column", "Sales", "Price", "NewPrice",
                                           cur="Sales", res=self.res)
        self.assert_applied(expr, edits_sales, [], expr)

        # 6. Usage sites for both [Qty] and [Price] in iterator body
        expr_both = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Qty] + [Price])"
        bindings_both = deps.dax_bindings(expr_both, "Sales", self.res).bindings
        b_qty_use = [x for x in bindings_both if expr_both[x.start:x.end] == "[Qty]"][-1]
        b_price_use = [x for x in bindings_both if expr_both[x.start:x.end] == "[Price]"][-1]
        self.assertEqual(b_qty_use.ref, deps.Ref("column", "Sales", "Qty"))
        self.assertFalse(b_qty_use.uncertain)
        self.assertEqual(b_price_use.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_price_use.uncertain)

        # 7. Outer untaught iterator competing with inner proven CROSSJOIN binding forces uncertainty/refusal
        expr_untaught = "SUMX(VarTable, SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price]))"
        b_untaught = self.price(expr_untaught)
        self.assertEqual(b_untaught.ref, deps.Ref("column", "Product", "Price"))
        self.assertTrue(b_untaught.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_untaught, 0, len(expr_untaught), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

        # 8. Outer iterator resolution when inner CROSSJOIN does not project the column
        expr_outer = "SUMX(Product, SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), [Price]))"
        b_outer = self.price(expr_outer)
        self.assertEqual(b_outer.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_outer.uncertain)

    # T13-2: the former monolithic CROSSJOIN control is split into named
    # cases below; subTest loops only where shapes are genuine variants.

    def test_crossjoin_ambiguous_projected_columns_refuse_rename(self):
        # Both Sales and Product project Price -> uncertain=True in both operand orders
        expr_ambig = "SUMX(CROSSJOIN(VALUES(Sales[Price]), VALUES(Product[Price])), [Price])"
        expr_ambig_rev = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Sales[Price])), [Price])"
        self.assert_qualify_noop(expr_ambig)
        for expr in (expr_ambig, expr_ambig_rev):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)
                # Both rename targets refuse with AMBIGUOUS
                self.assert_ambiguous(expr, "column", "Sales")
                self.assert_ambiguous(expr, "column", "Product")

    def test_crossjoin_whole_table_operand_refuses_rename(self):
        # Whole-table operands covering Price: ALL(Sales) and VALUES(Product[Price]) in both
        # orders, and mixed whole-table Sales with VALUES(Product[Price])
        expr_all = "SUMX(CROSSJOIN(ALL(Sales), VALUES(Product[Price])), [Price])"
        for expr in (expr_all,
                     "SUMX(CROSSJOIN(VALUES(Product[Price]), ALL(Sales)), [Price])",
                     "SUMX(CROSSJOIN(Sales, VALUES(Product[Price])), [Price])"):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)
        self.assert_ambiguous(expr_all, "column", "Sales")
        self.assert_ambiguous(expr_all, "column", "Product")

    def test_crossjoin_opaque_wrapper_forces_uncertainty(self):
        # Non-whitelisted (DISTINCT) and non-transparent (TOPN, GENERATE) wrappers around CROSSJOIN force cj_opaque
        for expr in (
            "SUMX(DISTINCT(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price]))), [Price])",
            "SUMX(TOPN(1, CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price]))), [Price])",
            "SUMX(TOPN(1, CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), Sales[Qty]), [Price])",
            "SUMX(GENERATE(Dates, CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price]))), [Price])",
        ):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)

    def test_crossjoin_nested_iterator_shadowing_binds_inner_table(self):
        # Inner iterator over Dates with column Date shadows outer CROSSJOIN
        expr_nested = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), SUMX(Dates, [Date]))"
        b_date = self.last(expr_nested, "[Date]")
        self.assertEqual(b_date.ref, deps.Ref("column", "Dates", "Date"))
        self.assertFalse(b_date.uncertain)

    def test_crossjoin_opaque_aliased_operand_forces_uncertainty(self):
        for expr in (
            # Unsupported/aliased operand alongside known projection
            'SUMX(CROSSJOIN(SELECTCOLUMNS(Sales, "Price", Sales[Qty]), VALUES(Product[Price])), [Price])',
            # Opaque operand inside transparent FILTER wrapper propagates cj_opaque
            'SUMX(FILTER(CROSSJOIN(SELECTCOLUMNS(Sales, "Price", Sales[Qty]), VALUES(Product[Price])), TRUE()), [Price])',
            # Non-whitelisted wrapper inside FILTER operand marks frame opaque
            'SUMX(CROSSJOIN(FILTER(SELECTCOLUMNS(Dates, "Price", 1), TRUE()), VALUES(Product[Price])), [Price])',
        ):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)

    def test_crossjoin_duplicate_same_table_column_is_uncertain(self):
        # Same table contributing duplicate column names across operands
        expr_same_tab = "SUMX(CROSSJOIN(VALUES(Sales[Price]), ALL(Sales[Price])), [Price])"
        self.assertTrue(self.price(expr_same_tab).uncertain)

    def test_crossjoin_wrapper_predicate_does_not_reteach_row_table(self):
        for expr in (
            # Column ref in wrapper predicate after CROSSJOIN popped does not re-teach row_table
            "SUMX(CALCULATETABLE(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), Sales[Price] > 0), [Price])",
            # Pop handler sets has_crossjoin on empty ref joins, preventing predicate re-teaching
            "SUMX(CALCULATETABLE(CROSSJOIN(VarA, VarB), Sales[Price] > 0), [Price])",
        ):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)

    def test_crossjoin_nested_in_filter_predicate_does_not_leak(self):
        # Nested CROSSJOIN inside a filter predicate does not leak to outer iterator
        expr_nested_cj = "SUMX(FILTER(Sales, COUNTROWS(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date]))) > 0), [Price])"
        b_nested_cj = self.price(expr_nested_cj)
        self.assertEqual(b_nested_cj.ref, deps.Ref("column", "Sales", "Price"))
        self.assertFalse(b_nested_cj.uncertain)

    def test_crossjoin_var_operand_is_opaque(self):
        # VAR definition inside CROSSJOIN operand marks operand opaque
        expr_var_operand = 'SUMX(CROSSJOIN(VAR P = VALUES(Product[Price]) RETURN ROW("Price", 1), VALUES(Sales[Qty])), [Price])'
        self.assertTrue(self.price(expr_var_operand).uncertain)

    def test_crossjoin_predicate_join_does_not_pollute_source_join(self):
        # Predicate join with more operands does not pollute outer source join
        expr_pred_join = 'SUMX(FILTER(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), COUNTROWS(CROSSJOIN(ROW("A", 1), ROW("B", 1), ROW("C", 1))) > 0), [Price])'
        b_pred_join = self.price(expr_pred_join)
        self.assertEqual(b_pred_join.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_pred_join.uncertain)

    def test_crossjoin_multi_column_all_operand_refuses_rename(self):
        # Multi-column ALL operand marks join opaque, refusing ambiguous edit
        expr_all_multi = "SUMX(CROSSJOIN(ALL(Sales[Qty], Sales[Price]), VALUES(Product[Price])), [Price])"
        self.assertTrue(self.price(expr_all_multi).uncertain)
        self.assert_ambiguous(expr_all_multi, "column", "Product")

    def test_crossjoin_var_in_table_operand_is_uncertain(self):
        # VAR definitions in table operand force uncertainty on body resolution
        for expr in (
            "SUMX(VAR t = CROSSJOIN(VALUES(Dates[Date]), VALUES(Product[Price])) RETURN Sales, [Price])",
            'SUMX(VAR t = CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])) RETURN SELECTCOLUMNS(t, "Price", 1), [Price])',
        ):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)

    def test_crossjoin_var_row_output_refuses_rename(self):
        for expr in (
            # Source-level VAR expression with constructed ROW output forces uncertainty
            'SUMX(VAR J = CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])) RETURN ROW("Price", 1), [Price])',
            # Parenthesized VAR expression cannot bypass opacity
            'SUMX((VAR J = CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])) RETURN ROW("Price", 1)), [Price])',
            # FILTER-wrapped VAR expression cannot bypass opacity
            'SUMX(FILTER(VAR J = CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])) RETURN ROW("Price", 1), TRUE()), [Price])',
            # Nested VAR definition retains opacity through multiple RETURNs
            'SUMX(VAR A = VAR X = 1 RETURN CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])) RETURN ROW("Price", 1), [Price])',
        ):
            with self.subTest(expr=expr):
                self.assertTrue(self.price(expr).uncertain)
                self.assert_qualify_noop(expr)
                self.assert_ambiguous(expr, "column", "Product")
                self.assert_ambiguous(expr, "column", "Sales")

    def test_crossjoin_predicate_local_var_preserves_provenance(self):
        # Predicate-local VAR taint stops at predicate boundary and preserves outer provenance
        expr_pred_var = "SUMX(CROSSJOIN(FILTER(Sales, VAR N = 1 RETURN N = 1), VALUES(Dates[Date])), [Price])"
        b_pred_var = self.price(expr_pred_var)
        self.assertEqual(b_pred_var.ref, deps.Ref("column", "Sales", "Price"))
        self.assertFalse(b_pred_var.uncertain)

    def test_crossjoin_operand_predicate_column_refs_rename(self):
        # Operand predicate with real column references does not over-refuse source table
        expr_operand_pred = "SUMX(CROSSJOIN(FILTER(Sales, Sales[Qty] > 0), VALUES(Dates[Date])), [Qty])"
        b_operand_pred = self.last(expr_operand_pred, "[Qty]", unqualified=True)
        self.assertEqual(b_operand_pred.ref, deps.Ref("column", "Sales", "Qty"))
        self.assertFalse(b_operand_pred.uncertain)
        edits_pred = self.edits(expr_operand_pred, "column", "Sales", name="Qty", new="NewQty")
        self.assert_applied(expr_operand_pred, edits_pred,
                            [(34, 39, "[NewQty]"), (68, 73, "[NewQty]")],
                            "SUMX(CROSSJOIN(FILTER(Sales, Sales[NewQty] > 0), VALUES(Dates[Date])), [NewQty])")

    def test_crossjoin_measure_collision_refuses_rename(self):
        # Measure collision with CROSSJOIN column forces uncertainty/refusal (own model)
        m_coll = tmdl.load_model("", texts=texts(measures={"Price": "1", "Control": CONTROL}))
        res_coll = deps.Resolver(m_coll)
        expr_meas_coll = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price])"
        b_meas_coll = self.last(expr_meas_coll, "[Price]", res=res_coll, unqualified=True)
        self.assertTrue(b_meas_coll.uncertain)
        self.assert_qualify_noop(expr_meas_coll, m_coll)
        self.assert_ambiguous(expr_meas_coll, "column", "Product", res=res_coll)
        self.assert_ambiguous(expr_meas_coll, "measure", "Sales", res=res_coll)

    def test_crossjoin_inner_extension_is_not_rebound(self):
        # Extension column inside CROSSJOIN is preserved and not rebound
        expr_ext_inner = 'SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), SUMX(ADDCOLUMNS(Dates, "Amt", 1), [Amt]))'
        b_ext_inner = self.last(expr_ext_inner, "[Amt]")
        self.assertEqual(b_ext_inner.ref, deps.Ref("extension", "", "Amt"))
        # Renaming Product[Price] edits only the projection in VALUES, not the inner extension usage
        edits_ext = self.edits(expr_ext_inner, "column", "Product")
        self.assert_applied(expr_ext_inner, edits_ext,
                            [(49, 56, "[NewPrice]")],
                            'SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[NewPrice])), SUMX(ADDCOLUMNS(Dates, "Amt", 1), [Amt]))')

    def test_crossjoin_competing_outer_extension_refuses_rename(self):
        # Competing outer extension with same name forces uncertainty regardless of home table
        expr_ext_outer = 'SUMX(ADDCOLUMNS(Dates, "Price", 1), SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price]))'
        b_ext_sales = self.price(expr_ext_outer, home="Sales")
        self.assertEqual(b_ext_sales.ref, deps.Ref("column", "Product", "Price"))
        self.assertTrue(b_ext_sales.uncertain)
        self.assert_qualify_noop(expr_ext_outer)
        self.assert_ambiguous(expr_ext_outer, "column", "Product")
        self.assert_ambiguous(expr_ext_outer, "column", "Sales")

        b_ext_dates = self.last(expr_ext_outer, "[Price]", home="Dates")
        self.assertEqual(b_ext_dates.ref, deps.Ref("column", "Product", "Price"))
        self.assertTrue(b_ext_dates.uncertain)
        self.assert_ambiguous(expr_ext_outer, "column", "Product", cur="Dates")

    def test_crossjoin_competing_outer_model_table_refuses_rename(self):
        # Outer model table competing with inner CROSSJOIN forces uncertainty/AMBIGUOUS refusal
        expr_outer_model = 'SUMX(Product, SUMX(CROSSJOIN(VALUES(Sales[Price]), VALUES(Dates[Date])), [Price]))'
        b_outer_model = self.price(expr_outer_model)
        self.assertEqual(b_outer_model.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b_outer_model.uncertain)
        self.assert_qualify_noop(expr_outer_model)
        self.assert_ambiguous(expr_outer_model, "column", "Sales")
        self.assert_ambiguous(expr_outer_model, "column", "Product")

    def test_crossjoin_opaque_inner_with_outer_extension_refuses_rename(self):
        # Opaque inner CROSSJOIN with outer extension forces uncertainty/AMBIGUOUS refusal
        expr_opaque_inner_ext = 'SUMX(ADDCOLUMNS(Dates, "Price", 1), SUMX(CROSSJOIN(TOPN(1, Product), VALUES(Sales[Qty])), [Price]))'
        b_opaque_ext = self.price(expr_opaque_inner_ext)
        self.assertTrue(b_opaque_ext.uncertain)
        self.assert_qualify_noop(expr_opaque_inner_ext)
        self.assert_ambiguous(expr_opaque_inner_ext, "column", "Product")

    def test_crossjoin_orderby_bare_ref_refuses_rename(self):
        # Bare reference in TOPN and SAMPLE order-by over CROSSJOIN is uncertain and refuses rename
        for fn in ("TOPN", "SAMPLE"):
            with self.subTest(fn=fn):
                expr_fn_orderby = f"{fn}(1, CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price])"
                b_fn = self.last(expr_fn_orderby, "[Price]")
                self.assertTrue(b_fn.uncertain)
                self.assert_ambiguous(expr_fn_orderby, "column", "Sales")
                self.assert_ambiguous(expr_fn_orderby, "column", "Product")

    def test_crossjoin_inner_projection_preserves_outer_binding(self):
        # 18e. Astra counterexample: inner single-column projection does not supply other columns
        expr_astra = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), SUMX(VALUES(Sales[Qty]), [Price]))"
        b_astra = self.price(expr_astra)
        self.assertEqual(b_astra.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_astra.uncertain)
        # Renaming Product[Price] updates both the outer projection and the inner usage
        edits_astra_prod = rename.dax_ref_edits(expr_astra, 0, len(expr_astra), "column", "Product", "Price", "NewPrice",
                                                cur="Sales", res=self.res)
        self.assert_applied(expr_astra, edits_astra_prod,
                            [(29, 36, "[NewPrice]"), (86, 93, "[NewPrice]")],
                            "SUMX(CROSSJOIN(VALUES(Product[NewPrice]), VALUES(Dates[Date])), SUMX(VALUES(Sales[Qty]), [NewPrice]))")
        # Renaming Sales[Price] produces 0 edits because Sales[Qty] does not project Price
        edits_astra_sales = rename.dax_ref_edits(expr_astra, 0, len(expr_astra), "column", "Sales", "Price", "NewPrice",
                                                 cur="Sales", res=self.res)
        self.assert_applied(expr_astra, edits_astra_sales, [], expr_astra)

    def test_crossjoin_whole_table_competes_with_outer_projection(self):
        # Paired control: whole-table Sales DOES supply Price, competing with outer CROSSJOIN
        expr_astra_ctrl = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), SUMX(Sales, [Price]))"
        b_astra_ctrl = self.price(expr_astra_ctrl)
        self.assertEqual(b_astra_ctrl.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b_astra_ctrl.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_astra_ctrl, 0, len(expr_astra_ctrl), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_calculated_column_home_collision(self):
        # 18f. Calculated column (row_home=True): implicit home row context competes with inner CROSSJOIN
        expr_calc_col = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), [Price])"
        b_calc_col = self.price(expr_calc_col, home="Sales", row_home=True)
        self.assertEqual(b_calc_col.ref, deps.Ref("column", "Product", "Price"))
        self.assertTrue(b_calc_col.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_calc_col, 0, len(expr_calc_col), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=self.res, row_home=True)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_calculated_column_home_noncollision(self):
        # When inner CROSSJOIN does not supply the column, outer row_home column is certain
        expr_calc_col_non_colliding = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), [Price])"
        b_non_colliding = self.price(expr_calc_col_non_colliding, home="Sales", row_home=True)
        self.assertEqual(b_non_colliding.ref, deps.Ref("column", "Sales", "Price"))
        self.assertFalse(b_non_colliding.uncertain)

    def test_crossjoin_calculated_column_same_owner(self):
        # Fable non-compete: when inner CROSSJOIN and outer row_home resolve to the exact same column, it is certain
        expr_calc_col_same = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), [Price])"
        b_same = self.price(expr_calc_col_same, home="Product", row_home=True)
        self.assertEqual(b_same.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_same.uncertain)
        edits_same = rename.dax_ref_edits(expr_calc_col_same, 0, len(expr_calc_col_same), "column", "Product", "Price", "NewPrice",
                                          cur="Product", res=self.res, row_home=True)
        self.assert_applied(expr_calc_col_same, edits_same,
                            [(29, 36, "[NewPrice]"), (61, 68, "[NewPrice]")],
                            "SUMX(CROSSJOIN(VALUES(Product[NewPrice]), VALUES(Dates[Date])), [NewPrice])")

    def test_crossjoin_outer_whole_table_supplier(self):
        # 18g. Outer whole-table supplier correctly replaces stale single-column inner binding
        expr_outer_whole = "SUMX(Product, SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), SUMX(VALUES(Sales[Qty]), [Price])))"
        b_outer_whole = self.price(expr_outer_whole)
        self.assertEqual(b_outer_whole.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_outer_whole.uncertain)
        self.assertEqual(rewrite._qualify(expr_outer_whole, self.model.measure("Control"), self.model), expr_outer_whole)
        # Renaming Product[Price] produces exactly 1 edit, at the final bare [Price]
        edits_whole_prod = rename.dax_ref_edits(expr_outer_whole, 0, len(expr_outer_whole), "column", "Product", "Price", "NewPrice",
                                                cur="Sales", res=self.res)
        self.assert_applied(expr_outer_whole, edits_whole_prod,
                            [(96, 103, "[NewPrice]")],
                            "SUMX(Product, SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), SUMX(VALUES(Sales[Qty]), [NewPrice])))")
        # Renaming Sales[Price] produces 0 edits
        edits_whole_sales = rename.dax_ref_edits(expr_outer_whole, 0, len(expr_outer_whole), "column", "Sales", "Price", "NewPrice",
                                                 cur="Sales", res=self.res)
        self.assert_applied(expr_outer_whole, edits_whole_sales, [], expr_outer_whole)

    def test_crossjoin_reversed_operand_outer_supplier(self):
        # Operand-order reversed CROSSJOIN produces identical proven ownership
        expr_outer_whole_rev = "SUMX(Product, SUMX(CROSSJOIN(VALUES(Dates[Date]), VALUES(Sales[Qty])), SUMX(VALUES(Sales[Qty]), [Price])))"
        b_outer_whole_rev = self.price(expr_outer_whole_rev)
        self.assertEqual(b_outer_whole_rev.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_outer_whole_rev.uncertain)

    def test_crossjoin_inner_multi_column_all_collision(self):
        # 18h. Multi-column ALL supplies multiple columns, competing with outer CROSSJOIN
        expr_all_multi_inner = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), SUMX(ALL(Sales[Qty], Sales[Price]), [Price]))"
        b_all_multi = self.price(expr_all_multi_inner)
        self.assertEqual(b_all_multi.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b_all_multi.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_all_multi_inner, 0, len(expr_all_multi_inner), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_all_multi_inner, 0, len(expr_all_multi_inner), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_row_table_measure_collision(self):
        # 18i. Ordinary row-table branch marks uncertain when model measure collides
        m_rt_coll = tmdl.load_model("", texts=texts(measures={"Price": "1", "Control": CONTROL}))
        res_rt_coll = deps.Resolver(m_rt_coll)
        expr_rt_meas_coll = "SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), SUMX(Product, [Price]))"
        b_rt_meas_coll = [b for b in deps.dax_bindings(expr_rt_meas_coll, "Sales", res_rt_coll).bindings
                          if expr_rt_meas_coll[b.start:b.end] == "[Price]" and b.qualifier is None][-1]
        self.assertTrue(b_rt_meas_coll.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_rt_meas_coll, 0, len(expr_rt_meas_coll), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=res_rt_coll)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_row_table_extension_collision(self):
        # 18j. Ordinary row-table branch marks uncertain when extension column collides
        expr_rt_ext_coll = 'SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Dates[Date])), SUMX(ADDCOLUMNS(Product, "Price", 1), [Price]))'
        b_rt_ext_coll = self.price(expr_rt_ext_coll)
        self.assertTrue(b_rt_ext_coll.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_rt_ext_coll, 0, len(expr_rt_ext_coll), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_inner_projection_omits_price(self):
        # 18k. Astra regression: inner multi-column projection omitting Price does not supply Price
        expr_astra_discount = "SUMX(CROSSJOIN(VALUES(Product[Price]), VALUES(Dates[Date])), SUMX(ALL(Sales[Qty], Sales[Discount]), [Price]))"
        b_astra_disc = self.price(expr_astra_discount)
        self.assertEqual(b_astra_disc.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_astra_disc.uncertain)
        edits_disc_prod = rename.dax_ref_edits(expr_astra_discount, 0, len(expr_astra_discount), "column", "Product", "Price", "NewPrice",
                                               cur="Sales", res=self.res)
        self.assert_applied(expr_astra_discount, edits_disc_prod,
                            [(29, 36, "[NewPrice]"), (100, 107, "[NewPrice]")],
                            "SUMX(CROSSJOIN(VALUES(Product[NewPrice]), VALUES(Dates[Date])), SUMX(ALL(Sales[Qty], Sales[Discount]), [NewPrice]))")
        edits_disc_sales = rename.dax_ref_edits(expr_astra_discount, 0, len(expr_astra_discount), "column", "Sales", "Price", "NewPrice",
                                                cur="Sales", res=self.res)
        self.assert_applied(expr_astra_discount, edits_disc_sales, [], expr_astra_discount)

    def test_crossjoin_neither_scope_supplies_price(self):
        # Astra negative control: neither scope supplies Price, cannot select Sales without taint
        expr_astra_other = "SUMX(CROSSJOIN(VALUES(Product[Other]), VALUES(Dates[Date])), SUMX(ALL(Sales[Qty], Sales[Discount]), [Price]))"
        b_astra_other = self.price(expr_astra_other)
        self.assertTrue(b_astra_other.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_astra_other, 0, len(expr_astra_other), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_calculatetable_whole_table_collision(self):
        # 18l. Explicit schema classification: unproven shapes (SELECTCOLUMNS, DISTINCT) and CALCULATETABLE
        # Fable CALCULATETABLE: whole-table Product in arg 0 is not downgraded by Sales[Qty] in filter arg
        expr_calc_table_whole = "SUMX(CROSSJOIN(VALUES(Sales[Price]), VALUES(Dates[Date])), SUMX(CALCULATETABLE(Product, VALUES(Sales[Qty])), [Price]))"
        b_calc_whole = self.price(expr_calc_table_whole)
        self.assertTrue(b_calc_whole.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_calc_table_whole, 0, len(expr_calc_table_whole), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_calc_table_whole, 0, len(expr_calc_table_whole), "column", "Product", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_distinct_wrapper_uncertain(self):
        # Astra DISTINCT: unproven wrapper around VALUES cannot authorize lookup of Sales[Price]
        expr_distinct_values = "SUMX(CROSSJOIN(VALUES(Product[Other]), VALUES(Dates[Date])), SUMX(DISTINCT(VALUES(Sales[Qty])), [Price]))"
        b_distinct = self.price(expr_distinct_values)
        self.assertTrue(b_distinct.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_distinct_values, 0, len(expr_distinct_values), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")

    def test_crossjoin_selectcolumns_wrapper_uncertain(self):
        # Neon SELECTCOLUMNS: unproven projection replacement cannot authorize lookup of Sales[Price]
        expr_selectcolumns = 'SUMX(CROSSJOIN(VALUES(Product[Other]), VALUES(Dates[Date])), SUMX(SELECTCOLUMNS(Sales, "OnlyQty", Sales[Qty]), [Price]))'
        b_selcols = self.price(expr_selectcolumns)
        self.assertTrue(b_selcols.uncertain)
        with self.assertRaises(PbzError) as ctx:
            rename.dax_ref_edits(expr_selectcolumns, 0, len(expr_selectcolumns), "column", "Sales", "Price", "NewPrice",
                                 cur="Sales", res=self.res)
        self.assertEqual(ctx.exception.code, "AMBIGUOUS")


    def test_crossjoin_sibling_var_does_not_pollute(self):
        # 19. Sibling multi-declaration VAR expression does not pollute subsequent CROSSJOIN iterator
        expr_multi_var = "SUMX(Dates, VAR A = 1 VAR B = 2 RETURN A + B) + SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[Price])), [Price])"
        b_multi_var = self.price(expr_multi_var)
        self.assertEqual(b_multi_var.ref, deps.Ref("column", "Product", "Price"))
        self.assertFalse(b_multi_var.uncertain)
        edits_multi = rename.dax_ref_edits(expr_multi_var, 0, len(expr_multi_var), "column", "Product", "Price", "NewPrice",
                                           cur="Sales", res=self.res)
        self.assert_applied(expr_multi_var, edits_multi,
                            [(97, 104, "[NewPrice]"), (108, 115, "[NewPrice]")],
                            "SUMX(Dates, VAR A = 1 VAR B = 2 RETURN A + B) + SUMX(CROSSJOIN(VALUES(Sales[Qty]), VALUES(Product[NewPrice])), [NewPrice])")

    def test_parentheses_preserve_source_argument_role(self):
        b = self.price("SUMX(TOPN((Sales[Qty]), (Product)), [Price])")
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)
        expr = "VAR v = Product RETURN SUMX(FILTER((v), (Sales[Qty] > 0)), [Price])"
        self.assertTrue(self.price(expr).uncertain)

    def test_unknown_var_and_measure_fallback_are_conservative(self):
        self.assertTrue(self.price("VAR t = Sales RETURN SUMX(t, [Price])").uncertain)
        expr = "VAR t = Product RETURN SUMX(t, [Total Sales])"
        b = deps.dax_bindings(expr, "Sales", self.res).bindings[-1]
        self.assertEqual(b.ref.kind, "measure")
        self.assertTrue(b.uncertain)

    def test_nested_predicate_and_orderby_refs_do_not_teach(self):
        # Council round 2 (Neon): a table ref nested inside a predicate
        # function and a column ref in a TOPN order-by argument are the same
        # leak species as the brief's scalar witnesses.
        b = self.price("VAR v = Product RETURN SUMX(FILTER(v, NOT ISEMPTY(Sales)), [Price])")
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)
        b = self.price("VAR v = Product RETURN SUMX(TOPN(5, v, Sales[Price]), [Price])")
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)

    def test_nested_topn_contest_is_recorded_for_every_frame(self):
        # Diff council (Astra): contest recording must not depend on veto
        # order; the inner TOPN's scalar witness is Sales, so its Product
        # operand must not certify the occurrence.
        b = self.price("SUMX(TOPN(COUNTROWS(Product), TOPN(COUNTROWS(Sales), Product)), [Price])")
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)

    def test_extension_fallback_under_unknown_frame_is_uncertain(self):
        expr = 'VAR t = ADDCOLUMNS(Sales, "Amt", 1) RETURN SUMX(t, [Amt])'
        b = deps.dax_bindings(expr, "Sales", self.res).bindings[-1]
        self.assertEqual(b.ref.kind, "extension")
        self.assertTrue(b.uncertain)

    def test_var_shadowing_is_scope_aware(self):
        # A-deps-1: a VAR name shadows a model table only inside its scope:
        # later initializers of the same block and the RETURN expression,
        # never its own initializer, before the block, or after it closes.
        def refs(expr, **kw):
            return [(b.ref.kind, b.ref.table, b.ref.name)
                    for b in deps.dax_bindings(expr, "Sales", self.res, **kw).bindings]

        column = [("column", "Sales", "Qty")]
        for expr in (
            "VAR Sales = SUM(Sales[Qty]) RETURN Sales",
            "(VAR Sales = 1 RETURN Sales) + SUM(Sales[Qty])",
            "SUM(Sales[Qty]) + (VAR Sales = 1 RETURN Sales)",
            "VAR x = VAR Sales = 1 RETURN Sales RETURN SUM(Sales[Qty])",
            "VAR Sales = VAR x = SUM(Sales[Qty]) RETURN x RETURN Sales",
            "IF(TRUE(), VAR Sales = 1 RETURN Sales, SUM(Sales[Qty]))",
            "SUMX(VAR Sales = 1, Sales[Qty])",
        ):
            with self.subTest(expr=expr):
                self.assertEqual(refs(expr), column)
        self.assertEqual(refs("(VAR Sales = 1 RETURN Sales) + COUNTROWS(Sales)"),
                         [("table", "Sales", "Sales")])
        # Guards: in-scope VAR tables and qualified VAR columns keep working,
        # later initializers see earlier names, UDF parameters shadow the body.
        self.assertEqual(refs("VAR t = Sales RETURN SUMX(t, [Qty])"),
                         [("table", "Sales", "Sales"), ("column", "Sales", "Qty")])
        self.assertEqual(refs("VAR t = Sales RETURN t[Qty]"),
                         [("table", "Sales", "Sales"), ("extension", "t", "Qty")])
        self.assertEqual(refs("VAR a = Sales VAR b = SUMX(a, [Qty]) RETURN b"),
                         [("table", "Sales", "Sales"), ("column", "Sales", "Qty")])
        self.assertEqual(refs("(Sales) => SUM(Sales[Qty])", function=True),
                         [("extension", "Sales", "Qty")])

    def test_extension_columns_come_from_name_positions_only(self):
        # A-deps-2: only a string in a column-name argument of a
        # column-defining function creates an extension column; unrelated
        # and value-position strings leave the bare name unresolved.
        def refs(expr):
            return [(b.ref.kind, b.ref.table, b.ref.name)
                    for b in deps.dax_bindings(expr, "Sales", self.res).bindings]

        unresolved = ("unresolved", "", "Nope")
        self.assertEqual(refs('"Nope" & [Nope]'), [unresolved])
        self.assertEqual(refs('SUMX(ADDCOLUMNS(Sales, "Amt", "Nope"), [Nope])'),
                         [("table", "Sales", "Sales"), unresolved])
        self.assertEqual(refs('SUMX(SUMMARIZE(Sales, Sales[Qty], "Amt", "Nope" & "x"), [Nope])'),
                         [("table", "Sales", "Sales"), ("column", "Sales", "Qty"), unresolved])
        self.assertEqual(refs('SUMX(DATATABLE("Amt", STRING, {{"Nope"}}), [Nope])'), [unresolved])
        extension = ("extension", "", "Amt")
        for expr, expected in (
            ('SUMX(SELECTCOLUMNS(Sales, "Amt", Sales[Qty]), [Amt])',
             [("table", "Sales", "Sales"), ("column", "Sales", "Qty"), extension]),
            ('SUMX(SUMMARIZE(Sales, Sales[Qty], "Amt", SUM(Sales[Qty])), [Amt])',
             [("table", "Sales", "Sales"), ("column", "Sales", "Qty"),
              ("column", "Sales", "Qty"), extension]),
            ('SUMX(SUMMARIZECOLUMNS(Sales[Qty], "Amt", SUM(Sales[Qty])), [Amt])',
             [("column", "Sales", "Qty"), ("column", "Sales", "Qty"), extension]),
            ('SUMX(GROUPBY(Sales, Sales[Qty], "Amt", SUMX(CURRENTGROUP(), Sales[Qty])), [Amt])',
             [("table", "Sales", "Sales"), ("column", "Sales", "Qty"),
              ("column", "Sales", "Qty"), extension]),
            ('SUMX(ROW("Amt", 1), [Amt])', [extension]),
            ('SUMX(DATATABLE("Amt", STRING, {{1}}), [Amt])', [extension]),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(refs(expr), expected)

    def test_index_omitted_relation_is_conservative(self):
        # Whether an omitted INDEX relation is defined by its ORDERBY
        # columns is engine semantics pbz does not prove; fail closed.
        b = self.price("MAXX(INDEX(1, , ORDERBY(Product[Price], DESC)), [Price])")
        self.assertEqual(b.ref, deps.Ref("column", "Sales", "Price"))
        self.assertTrue(b.uncertain)

    def test_direct_filter_table_keeps_pinned_decision(self):
        # The similar_scope CalcA poison pair pins a bare table ref used
        # directly as a CALCULATETABLE filter argument as the frame's
        # teacher; canon marks the pair uncertain and merge refuses it.
        # Recorded as a deferred residual in the item report.
        texts_with_other = dict(texts())
        texts_with_other["tables/Other.tmdl"] = (
            "table Other\n\n\tcolumn Price\n\t\tdataType: int64\n")
        res = deps.Resolver(tmdl.load_model("", texts=texts_with_other))
        expr = "SUMX(CALCULATETABLE({ 1, 2 }, Other), [Price])"
        b = [x for x in deps.dax_bindings(expr, "Sales", res).bindings
             if expr[x.start:x.end] == "[Price]" and x.qualifier is None][-1]
        self.assertEqual(b.ref, deps.Ref("column", "Other", "Price"))
        self.assertFalse(b.uncertain)


class PublicTests(unittest.TestCase):
    def project(self, measures=None):
        tmp = tempfile.TemporaryDirectory(prefix="pbz-binding-")
        self.addCleanup(tmp.cleanup)
        ws = common.Workspace(tmp.name)
        ws.private = os.path.join(tmp.name, "private")
        Path(ws.private).mkdir()
        Path(tmp.name, "Mini.pbip").write_text("{}")
        project = common.Project(ws, "Mini")
        mdef = Path(project.mirror_model, "definition")
        for rel, text in texts(measures).items():
            path = mdef / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (mdef / "model.tmdl").write_text("model Model\n\tculture: en-US\n\nref table Sales\nref table Product\nref table Dates\n")
        (mdef / "database.tmdl").write_text("database\n\tcompatibilityLevel: 1600\n")
        Path(project.model_dir).mkdir(parents=True, exist_ok=True)
        return ws, project

    def snapshot(self, ws):
        return {str(p.relative_to(ws.mirror)): p.read_bytes()
                for p in Path(ws.mirror).rglob("*") if p.is_file()}

    def test_public_qualify_no_op_leaves_bytes(self):
        for expr in (E1, E2, *WITNESSES):
            with self.subTest(expr=expr):
                ws, project = self.project({"Target": expr})
                before = self.snapshot(ws)
                out = rewrite.run(ws, project, "qualify", "[Target]")
                self.assertEqual(out["result"], "NOTHING_TO_CHANGE")
                self.assertEqual(self.snapshot(ws), before)

    def test_public_control_persists_qualified_expression(self):
        ws, project = self.project({"Target": CONTROL})
        with patch("pbz.desktop.require_port", side_effect=PbzError("ENGINE_UNAVAILABLE", "closed")):
            out = rewrite.run(ws, project, "qualify", "[Target]")
        self.assertEqual(out["result"], "CHANGED")
        model = tmdl.load_model(str(Path(project.mirror_model, "definition")))
        self.assertEqual(model.measure("Target").expression.strip(), "SUMX(Sales, Sales[Price])")
        self.assertEqual(rewrite.run(ws, project, "qualify", "[Target]")["result"], "NOTHING_TO_CHANGE")

    def test_uncertain_pair_reported_once(self):
        for expr in (E1, E2):
            with self.subTest(expr=expr):
                ws, project = self.project({"Dax A": expr, "Dax B": expr})
                out = similar.run(ws, project, threshold=0)
                pair = {"[Dax A]", "[Dax B]"}
                for bucket in ("identical", "same_shape"):
                    self.assertFalse(any(pair <= set(g["measures"]) for g in out[bucket]))
                self.assertEqual([set(g["measures"]) for g in out["identical_uncertain"]], [pair])
                self.assertFalse(any({p["a"], p["b"]} == pair for p in out["pairs"]))

    def test_ordinary_uncertain_merge_stays_refused_without_writes(self):
        for expr in (E1, E2):
            with self.subTest(expr=expr):
                ws, project = self.project({"Dax A": expr, "Dax B": expr})
                before = self.snapshot(ws)
                with self.assertRaises(PbzError) as caught:
                    consolidate.merge(ws, project, "Dax B", "Dax A")
                self.assertEqual(caught.exception.code, "NOT_EQUIVALENT")
                self.assertEqual(self.snapshot(ws), before)

    def test_certain_identical_and_different_hash_patterns_preserved(self):
        ws, project = self.project({"A": CONTROL, "B": CONTROL,
                                    "C": CONTROL + " + 1", "D": CONTROL + " + 2"})
        out = similar.run(ws, project)
        self.assertIn({"[A]", "[B]"}, [set(g["measures"]) for g in out["identical"]])
        self.assertEqual(out["identical_uncertain"], [])
        self.assertTrue(any({"[C]", "[D]"} <= set(g["measures"]) for g in out["same_shape"]))

    def test_uncertain_different_hash_pattern_hints_preserved(self):
        ws, project = self.project({"A": E1 + " + 1", "B": E1 + " + 2"})
        out = similar.run(ws, project)
        self.assertTrue(any({"[A]", "[B]"} <= set(g["measures"]) for g in out["same_shape"]))

    def test_mixed_certainty_raw_hash_group_is_wholly_uncertain(self):
        expr_b = "SUMX(Sales,[Price])"
        ws, project = self.project({"A": CONTROL, "B": expr_b})
        real = similar.canon
        all_measures = tmdl.Model.all_measures

        for order in (("A", "B"), ("B", "A")):
            with self.subTest(order=order):
                uncertainty = {}

                def mixed(expr, home, res):
                    canon = real(expr, home, res)
                    if (expr, home) == (expr_b, "Sales"):
                        canon.uncertain = True
                    uncertainty[expr, home] = canon.uncertain
                    return canon

                def first_member_first(model):
                    return sorted(all_measures(model), key=lambda measure: measure.name != order[0])

                with patch.object(tmdl.Model, "all_measures", first_member_first):
                    with patch.object(similar, "canon", side_effect=mixed):
                        out = similar.run(ws, project)
                self.assertIs(uncertainty[CONTROL, "Sales"], False)
                self.assertIs(uncertainty[expr_b, "Sales"], True)
                self.assertEqual(out["identical"], [])
                self.assertEqual([g["measures"] for g in out["identical_uncertain"]],
                                 [[f"[{name}]" for name in order]])
                self.assertEqual(out["same_shape"], [])
                self.assertEqual(out["pairs"], [])

    def test_public_rename_unknown_source_refuses_without_writes(self):
        for expr in (E1, WITNESSES[1], WITNESSES[2], WITNESSES[3],
                     "VAR t = Sales RETURN SUMX(t, [Price])"):
            with self.subTest(expr=expr):
                ws, project = self.project({"Target": expr})
                before = self.snapshot(ws)
                with self.assertRaises(PbzError) as caught:
                    rename.rename(ws, project, "column", "Price", "New Price", table="Sales")
                self.assertEqual(caught.exception.code, "AMBIGUOUS")
                self.assertEqual(self.snapshot(ws), before)


if __name__ == "__main__":
    unittest.main()
