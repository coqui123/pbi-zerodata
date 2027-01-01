"""Best practice analysis tests on two synthetic projects (no engine, heuristic classification).

Every model and report rule gets a planted positive and a near-miss negative; then suppression
annotations, the overlay file, opinion rules, the score formula and grade cutoffs, and a secret scan.
Run: python tests/test_bpa.py
"""
from __future__ import annotations

import hashlib
import inspect
import io
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import bpa, common, mirror, tmdl  # noqa: E402

SECRETS = ["Zed Quill", "jane.doe@example.invalid", "918273"]
SCHEMA_R = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/report/3.3.0/schema.json"
SCHEMA_V = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.4.0/schema.json"
SCHEMA_P = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json"
SCHEMA_B = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/bookmark/1.4.0/schema.json"


def col(name, dtype, *props, source=True, expr=None):
    head = f"\tcolumn {name}" + (f" = {expr}" if expr else "")
    lines = [head, f"\t\tdataType: {dtype}", *[f"\t\t{p}" for p in props]]
    if source and not expr:
        lines.append(f"\t\tsourceColumn: {name.strip(chr(39))}")
    return "\n".join(lines) + "\n\n"


def meas(name, expr, *props):
    return "\n".join([f"\tmeasure {name} = {expr}", *[f"\t\t{p}" for p in props]]) + "\n\n"


def m_part(table):
    return (f"\tpartition {table} = m\n\t\tmode: import\n\t\tsource =\n\t\t\t\tlet\n"
            f"\t\t\t\t    Source = #table(type table [x = text], {{}})\n\t\t\t\tin\n\t\t\t\t    Source\n")


def table(name, body, part=None):
    suffix = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return f"table {name}\n\tlineageTag: 00000000-0000-0000-0000-{suffix}\n\n" + body + \
        (part if part is not None else m_part(name))


SALES = table("Sales", "".join([
    meas("'Total Amount'", "SUM(Sales[Amount])", "formatString: #,0"),
    "\t/// Quantity sold.\n" + meas("'Total Qty'", "SUM(Sales[Qty])", "formatString: #,0"),
    meas("'Qty Copy'", "sum( Sales[Qty] )", "formatString: #,0"),
    meas("'Amount Ratio'", "[Total Amount] / [Total Qty]", "formatString: 0.00"),
    meas("'Amount Pct'", "DIVIDE([Total Amount], [Total Qty])", "formatString: 0.0%"),
    meas("'Half Amount'", "[Total Amount] / 2", "formatString: #,0"),
    meas("'Safe Amount'", "IFERROR([Total Amount], 0)", "formatString: #,0"),
    meas("'Log Amount'", "EVALUATEANDLOG([Total Amount])", "formatString: #,0"),
    meas("'Intersect Amount'", "CALCULATE([Total Amount], INTERSECT(VALUES(Sales[CustomerKey]), VALUES(Customer[CustomerKey])))", "formatString: #,0"),
    meas("'Unqualified Col'", "SUMX(Sales, [Amount])", "formatString: #,0"),
    meas("'Qualified Measure'", "Sales[Total Amount] * 2", "formatString: #,0"),
    meas("'Alias Amount'", "[Total Amount]", "formatString: #,0"),
    meas("'Filtered Amount'", "CALCULATE([Total Amount], FILTER(Sales, Sales[Qty] > 1))", "formatString: #,0"),
    meas("'Measure Filter'", "CALCULATE([Total Qty], FILTER(Customer, [Total Amount] > 100))", "formatString: #,0"),
    meas("'Filter All'", "CALCULATE([Total Amount], FILTER(ALL(Sales[Qty]), Sales[Qty] > 1))", "formatString: #,0"),
    meas("'Text Sum'", "SUM(Customer[City])", "formatString: #,0"),
    meas("'Plus Zero'", "[Total Amount] + 0", "formatString: #,0"),
    meas("'Label Text'", '"Total: " & FORMAT([Total Amount], "#,0")'),
    meas("'No Format'", "[Total Amount] * 1.1"),
    meas("'One Minus'", "1 - ([Total Qty] / [Total Amount])", "formatString: 0.0%"),
    meas("'Rel Measure'", "CALCULATE([Total Amount], USERELATIONSHIP(Sales[ShipDate], 'Date'[Date]))", "formatString: #,0"),
    meas("'Alt Customer Amount'", "CALCULATE([Total Amount], USERELATIONSHIP(Sales[AltCustomerKey], Customer[CustomerKey]))", "formatString: #,0"),
    meas("'Secret Measure'", 'CALCULATE([Total Amount], Customer[Name] = "Zed Quill", Sales[CustomerKey] = 918273)', "formatString: #,0"),
    meas("'Ignored Ratio'", "[Total Amount] / [Total Qty]", "formatString: 0.00", "",
         'annotation BestPracticeAnalyzer_IgnoreRules = {"RuleIDs":["USE_THE_DIVIDE_FUNCTION_FOR_DIVISION"]}'),
    meas("'Old Measure'", "[Total Amount] * 3", "formatString: #,0", "isHidden"),
    meas("'Helper Measure'", "[Total Amount] * 4", "formatString: #,0", "isHidden"),
    meas("'Uses Helper'", "[Helper Measure] + [Total Qty]", "formatString: #,0"),
    meas("'Dynamic Format'", "[Total Amount] * 5", "", 'formatStringDefinition = "#,0"'),
    meas("'Trailing '", "[Total Amount] * 6", "formatString: #,0"),
    meas("Broken", "SUM(Sales[NoSuchCol])", "formatString: #,0"),
    col("SaleID", "int64", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("CustomerKey", "int64", "summarizeBy: none"),
    col("AltCustomerKey", "int64", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("ProductKey", "string", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("StoreKey", "int64", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("OrderDate", "dateTime", "isHidden", "formatString: Short Date", "summarizeBy: none", "isAvailableInMdx: false",
        "", "variation Variation", "\tisDefault", "\trelationship: aaaa0009", "\tdefaultHierarchy: LocalDateTable_1a2b.'Date Hierarchy'"),
    col("ShipDate", "dateTime", "isHidden", "formatString: Short Date", "summarizeBy: none", "isAvailableInMdx: false"),
    col("DueDate", "dateTime", "isHidden", "formatString: Short Date", "summarizeBy: none", "isAvailableInMdx: false"),
    col("Amount", "double", "summarizeBy: sum"),
    col("Qty", "int64", "summarizeBy: none"),
    col("Discount", "decimal"),
    col("Notes", "string", "isHidden", "summarizeBy: none"),
    col("Margin", "decimal", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("Orphan", "string", "summarizeBy: none", source=False),
    col("'Customer City'", "string", "summarizeBy: none", expr="RELATED(Customer[City])"),
    col("'Amount x2'", "double", "isHidden", "summarizeBy: none", "isAvailableInMdx: false", expr="Sales[Amount] * 2"),
]))
SALES = "/// Owner jane.doe@example.invalid\n" + SALES

CUSTOMER = table("Customer", "".join([
    col("CustomerKey", "int64", "summarizeBy: none"),
    col("Name", "string", "summarizeBy: none"),
    col("City", "string", "summarizeBy: none"),
    col("'Capacity Band'", "string", "summarizeBy: none"),
    col("'Postal Code'", "string", "summarizeBy: none", "dataCategory: PostalCode"),
    col("RegionKey", "int64", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
]))
REGION = table("Region", col("RegionKey", "int64", "summarizeBy: none") + col("'Region Name'", "string", "summarizeBy: none"))
PRODUCT = table("Product", col("ProductKey", "string", "summarizeBy: none") + col("Category", "string", "summarizeBy: none"))
STORE = table("Store", col("StoreKey", "string", "summarizeBy: none") + col("'Store Name'", "string", "summarizeBy: none"))
DATE = table("Date", "\tdataCategory: Time\n\n" + "".join([
    col("Date", "dateTime", "isKey", "formatString: Short Date", "summarizeBy: none"),
    col("Year", "int64", "formatString: 0", "summarizeBy: none", expr="YEAR('Date'[Date])"),
    col("'Month Name'", "string", "summarizeBy: none", "sortByColumn: 'Month Number'", expr="FORMAT('Date'[Date], \"MMMM\")"),
    col("'Month Number'", "int64", "isHidden", "summarizeBy: none", expr="MONTH('Date'[Date])"),
    col("'Month Short'", "string", "summarizeBy: none", expr="LEFT('Date'[Month Name], 3)"),
    col("'Months Since'", "string", "summarizeBy: none", expr='"x"'),
]), "\tpartition Date = calculated\n\t\tmode: import\n\t\tsource = CALENDAR(DATE(2025, 1, 1), DATE(2026, 12, 31))\n")
UPDATES = table("Updates", col("'Changed On'", "dateTime", "formatString: General Date", "summarizeBy: none")
                + col("Item", "string", "summarizeBy: none"))
HOLIDAY = table("'Holiday Calendar'", col("Day", "dateTime", "isHidden", "formatString: Short Date", "summarizeBy: none",
                                          "isAvailableInMdx: false") + col("Holiday", "string", "summarizeBy: none"))
MEASURES = table("Measures", meas("'Margin Total'", "SUM(Sales[Margin])", "formatString: #,0")
                 + col("Column1", "string", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"))
FIELDS = table("Fields", "".join([
    col("Fields", "string", "summarizeBy: none", "sortByColumn: 'Fields Order'"),
    col("'Fields Fields'", "string", "isHidden", "summarizeBy: none", "isAvailableInMdx: false"),
    col("'Fields Order'", "int64", "isHidden", "summarizeBy: none"),
]), "\tpartition Fields = calculated\n\t\tmode: import\n\t\tsource =\n\t\t\t\t{\n"
    "\t\t\t\t    (\"Amount\", NAMEOF('Sales'[Total Amount]), 0),\n\t\t\t\t    (\"Qty\", NAMEOF('Sales'[Total Qty]), 1)\n\t\t\t\t}\n")
WHATIF = table("'Discount Param'", meas("'Discount Param Value'", "SELECTEDVALUE('Discount Param'[Discount Param], 0)", "formatString: 0.00")
               + col("'Discount Param'", "decimal", "formatString: 0.00", "summarizeBy: none"),
               "\tpartition 'Discount Param' = calculated\n\t\tmode: import\n\t\tsource = GENERATESERIES(0, 1, 0.05)\n")
CALCGROUP = table("'Time Calc'", "\tcalculationGroup\n\t\tprecedence: 1\n\n\t\tcalculationItem Current = SELECTEDMEASURE()\n\n"
                  "\t\tcalculationItem 'Prior Year' = CALCULATE(SELECTEDMEASURE(), SAMEPERIODLASTYEAR('Date'[Date]))\n\n"
                  + col("Name", "string", "summarizeBy: none", "sortByColumn: Ordinal")
                  + col("Ordinal", "int64", "isHidden", "summarizeBy: none"),
                  "\tpartition 'Time Calc' = calculationGroup\n\t\tmode: import\n")
LOCAL = ("table LocalDateTable_1a2b\n\tisHidden\n\tshowAsVariationsOnly\n\n"
         + col("Date", "dateTime", "isHidden", "summarizeBy: none")
         + col("Year", "int64", "isHidden", "summarizeBy: none", expr="YEAR([Date])")
         + "\thierarchy 'Date Hierarchy'\n\n\t\tlevel Year\n\t\t\tcolumn: Year\n\n"
         + "\tpartition LocalDateTable_1a2b = calculated\n\t\tmode: import\n"
           "\t\tsource = Calendar(Date(2025, 1, 1), Date(2026, 12, 31))\n")


def rel(rid, frm, to, *props):
    return "\n".join([f"relationship {rid}", *[f"\t{p}" for p in props], f"\tfromColumn: {frm}", f"\ttoColumn: {to}"]) + "\n\n"


RELS = "".join([
    rel("aaaa0001", "Sales.CustomerKey", "Customer.CustomerKey"),
    rel("aaaa0002", "Sales.AltCustomerKey", "Customer.CustomerKey", "isActive: false"),
    rel("aaaa0003", "Sales.ProductKey", "Product.ProductKey"),
    rel("aaaa0004", "Sales.StoreKey", "Store.StoreKey"),
    rel("aaaa0005", "Sales.OrderDate", "Date.Date"),
    rel("aaaa0006", "Sales.ShipDate", "Date.Date", "isActive: false"),
    rel("aaaa0007", "Sales.DueDate", "Date.Date", "isActive: false"),
    rel("aaaa0008", "Customer.RegionKey", "Region.RegionKey"),
    rel("aaaa0009", "Sales.OrderDate", "LocalDateTable_1a2b.Date", "joinOnDateBehavior: datePartOnly"),
    rel("aaaa0010", "'Holiday Calendar'.Day", "Date.Date"),
])
ROLES = {"Readers": "role Readers\n\tmodelPermission: read\n\n\ttablePermission Customer = UPPER(Customer[Name]) = USERPRINCIPALNAME()\n",
         "Simple": "role Simple\n\tmodelPermission: read\n\n\ttablePermission Region = Region[RegionKey] = 1\n"}
PERSPECTIVE = "perspective 'Sales View'\n\n\tperspectiveTable Sales\n\n\t\tperspectiveMeasure 'Total Amount'\n"

LITE = {
    "model.tmdl": 'model Model\n\tculture: en-US\n\nannotation BestPracticeAnalyzer_IgnoreRules = {"RuleIDs":["AVOID_FLOATING_POINT_DATA_TYPES"]}\n',
    "tables/A.tmdl": table("A", col("k", "int64") + col("j", "int64") + col("d", "dateTime", "formatString: Short Date")
                           + col("v", "double", "summarizeBy: none")),
    "tables/B.tmdl": table("B", col("k", "int64", "summarizeBy: none")),
    "tables/C.tmdl": table("C", col("j", "int64", "summarizeBy: none")),
    "tables/D.tmdl": table("D", col("id", "int64", "summarizeBy: none")),
    "tables/E.tmdl": table("E", col("id", "int64", "summarizeBy: none")),
    "tables/Empty Group.tmdl": table("'Empty Group'", "\tcalculationGroup\n\t\tprecedence: 2\n\n"
                                     + col("Name", "string", "summarizeBy: none"),
                                     "\tpartition 'Empty Group' = calculationGroup\n\t\tmode: import\n"),
    "relationships.tmdl": rel("bbbb0001", "A.k", "B.k", "crossFilteringBehavior: bothDirections")
                          + rel("bbbb0002", "A.j", "C.j", "toCardinality: many", "crossFilteringBehavior: bothDirections")
                          + rel("bbbb0003", "D.id", "E.id", "fromCardinality: one"),
    "perspectives/Empty.tmdl": "perspective Empty\n",
}


# ---------------------------------------------------------------- report


def mref(entity, prop, schema=None):
    sr = {"Entity": entity} if not schema else {"Schema": schema, "Entity": entity}
    return {"Measure": {"Expression": {"SourceRef": sr}, "Property": prop}}


def cref(entity, prop):
    return {"Column": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


def proj(field):
    return {"field": field, "queryRef": "x"}


def visual(vid, vtype, roles=None, z=0, **extra):
    v = {"visualType": vtype}
    if roles:
        v["query"] = {"queryState": {r: {"projections": [proj(f) for f in fs]} for r, fs in roles.items()}}
    v.update(extra.pop("visual_extra", {}))
    out = {"$schema": SCHEMA_V, "name": vid, "position": {"x": 0, "y": 0, "z": z, "width": 100, "height": 100}, "visual": v}
    out.update(extra)
    return out


def fconf(*filters):
    return {"filterConfig": {"filters": list(filters)}}


def topn(name):
    return {"name": name, "field": cref("Product", "Category"), "type": "TopN"}


def mfilter(name, prop="Total Amount"):
    return {"name": name, "field": mref("Sales", prop), "type": "Advanced"}


SLICER_FILTER = {"filter": {"Version": 2, "From": [{"Name": "c", "Entity": "Customer", "Type": 0}],
                            "Where": [{"Condition": {"In": {"Expressions": [{"Column": {"Expression": {"SourceRef": {"Source": "c"}}, "Property": "Name"}}],
                                                            "Values": [[{"Literal": {"Value": "'Zed Quill'"}}]]}}}]}}
OVERVIEW = [
    visual("v_card", "card", {"Values": [mref("Sales", "Total Amount")]},
           visual_extra={"visualContainerObjects": {"general": [{"properties": {"altText": {"expr": {"Literal": {"Value": "'Sales card'"}}}}}]}},
           **fconf(mfilter("mf1"))),
    visual("v_pie", "pieChart", {"Category": [cref("Customer", "City")], "Y": [mref("Sales", "Total Amount")]}, **fconf(topn("t1"))),
    visual("v_table", "tableEx", {"Values": [cref("Customer", "City"), cref("Customer", "Name"), cref("Product", "Category"),
                                             mref("Sales", "Total Amount"), mref("Sales", "Total Qty"), mref("Sales", "Amount Pct"),
                                             mref("Sales", "Half Amount"), mref("Measures", "Margin Total")]}, **fconf(mfilter("mf2"))),
    visual("v_col", "clusteredColumnChart", {"Category": [cref("Product", "Category")],
                                             "Y": [mref("Sales", m) for m in ("Total Amount", "Total Qty", "Amount Pct",
                                                                               "Half Amount", "Safe Amount", "Log Amount")]},
           **fconf(topn("t2"))),
    visual("v_line", "lineChart", {"Category": [cref("Date", "Year")],
                                   "Y": [{"Aggregation": {"Expression": cref("Sales", "Amount"), "Function": 0}}]}, **fconf(topn("t3"))),
    visual("v_showall", "barChart", {"Category": [cref("Product", "Category")], "Y": [mref("Sales", "Uses Helper")]},
           visual_extra={"query": {"queryState": {"Category": {"projections": [proj(cref("Product", "Category"))], "showAll": True},
                                                  "Y": {"projections": [proj(mref("Sales", "Uses Helper"))]}}}}),
    visual("v_red", "clusteredBarChart", {"Category": [cref("Product", "Category")], "Y": [mref("Sales", "Total Qty")]},
           visual_extra={"objects": {"dataPoint": [{"properties": {"fill": {"solid": {"color": {"expr": {"Literal": {"Value": "'#FF0000'"}}}}}}}]}},
           **fconf(mfilter("mf3"))),
    visual("v_theme", "clusteredBarChart", {"Category": [cref("Product", "Category")], "Y": [mref("Sales", "Total Qty")]},
           visual_extra={"objects": {"dataPoint": [{"properties": {"fill": {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": 2, "Percent": 0}}}}}}}]}}),
    visual("v_hidden1", "card", {"Values": [mref("Sales", "Total Qty")]}, isHidden=True),
    visual("v_hidden2", "card", {"Values": [mref("Sales", "Total Qty")]}, isHidden=True),
    visual("v_ghost", "card", {"Values": [mref("Sales", "Ghost Measure")]}),
    visual("v_slicer", "slicer", {"Values": [cref("Customer", "Name")]},
           visual_extra={"objects": {"general": [{"properties": {"filter": SLICER_FILTER}}]}}),
    visual("v_custom", "usedVisual5678", {"Values": [mref("Sales", "Total Qty")]}),
    visual("v_button", "actionButton", visual_extra={"objects": {"visualLink": [{"properties": {
        "show": {"expr": {"Literal": {"Value": "true"}}}, "type": {"expr": {"Literal": {"Value": "'PageNavigation'"}}},
        "navigationSection": {"expr": {"Literal": {"Value": "'p_linked'"}}}}}]}}),
    visual("v_rmeasure", "card", {"Values": [mref("Sales", "Report Measure", schema="extension")]}),
]
PAGES = {
    "p_over": ({"displayName": "Overview"}, OVERVIEW),
    "p_page1": ({"displayName": "Page 1", "height": 2400}, [visual("t_p1", "textbox")]),
    "p_tip": ({"displayName": "Tooltip Detail", "pageBinding": {"name": "pb1", "type": "Tooltip", "parameters": []}},
              [visual("v_tip", "card", {"Values": [mref("Sales", "Total Qty")]})]),
    "p_drill": ({"displayName": "Drill", "visibility": "HiddenInViewMode",
                 "pageBinding": {"name": "pb2", "type": "Drillthrough", "parameters": []}},
                [visual("v_drill", "card", {"Values": [mref("Sales", "Total Qty")]})]),
    "p_old": ({"displayName": "Old Hidden", "visibility": "HiddenInViewMode"}, [visual("t_old", "textbox")]),
    "p_linked": ({"displayName": "Linked Hidden", "visibility": "HiddenInViewMode"}, [visual("t_linked", "textbox")]),
    "p_busy": ({"displayName": "Busy"}, [visual(f"t_busy{i:02d}", "textbox", z=i) for i in range(22)]),
}
BOOKMARKS = {
    "bm_show": {"displayName": "Show Hidden", "options": {"targetVisualNames": ["v_hidden2"]},
                "explorationState": {"version": "1.3", "activeSection": "p_over", "sections": {"p_over": {
                    "visualContainers": {"v_hidden2": {"singleVisual": {"visualType": "card", "display": {"mode": "visible"}}}}}}}},
    "bm_dead": {"displayName": "Dead", "explorationState": {"version": "1.3", "activeSection": "p_missing"}},
    "bm_badvis": {"displayName": "Bad Visual", "options": {"targetVisualNames": ["v_nope"]},
                  "explorationState": {"version": "1.3", "activeSection": "p_over"}},
}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def wjson(path, obj):
    write(path, json.dumps(obj, indent=2))


def build(root):
    write(os.path.join(root, "Bpa.pbip"), json.dumps({"version": "1.0", "artifacts": [{"report": {"path": "Bpa.Report"}}]}))
    d = os.path.join(root, "Bpa.SemanticModel", "definition")
    write(os.path.join(root, "Bpa.SemanticModel", "definition.pbism"), json.dumps({"version": "4.2", "settings": {}}))
    write(os.path.join(d, "model.tmdl"), "model Model\n\tculture: en-US\n")
    for name, text in (("Sales", SALES), ("Customer", CUSTOMER), ("Region", REGION), ("Product", PRODUCT),
                       ("Store", STORE), ("Date", DATE), ("Updates", UPDATES), ("Holiday Calendar", HOLIDAY),
                       ("Measures", MEASURES), ("Fields", FIELDS), ("Discount Param", WHATIF), ("Time Calc", CALCGROUP),
                       ("LocalDateTable_1a2b", LOCAL)):
        write(os.path.join(d, "tables", f"{name}.tmdl"), text)
    write(os.path.join(d, "relationships.tmdl"), RELS)
    for name, text in ROLES.items():
        write(os.path.join(d, "roles", f"{name}.tmdl"), text)
    write(os.path.join(d, "perspectives", "Sales View.tmdl"), PERSPECTIVE)
    r = os.path.join(root, "Bpa.Report")
    wjson(os.path.join(r, "definition.pbir"), {"version": "4.0", "datasetReference": {"byPath": {"path": "../Bpa.SemanticModel"}}})
    rd = os.path.join(r, "definition")
    wjson(os.path.join(rd, "report.json"), {"$schema": SCHEMA_R, "publicCustomVisuals": ["fakeVisual1234", "usedVisual5678"]})
    wjson(os.path.join(rd, "reportExtensions.json"), {"name": "extension", "entities": [
        {"name": "Sales", "measures": [{"name": "Report Measure", "dataType": "Double", "expression": "[Total Amount] * 2"}]}]})
    wjson(os.path.join(rd, "pages", "pages.json"), {"pageOrder": list(PAGES), "activePageName": "p_over"})
    for pid, (props, visuals) in PAGES.items():
        page = {"$schema": SCHEMA_P, "name": pid, "displayOption": "FitToPage", "height": 720, "width": 1280}
        page.update(props)
        wjson(os.path.join(rd, "pages", pid, "page.json"), page)
        for v in visuals:
            wjson(os.path.join(rd, "pages", pid, "visuals", v["name"], "visual.json"), v)
    for bid, bm in BOOKMARKS.items():
        wjson(os.path.join(rd, "bookmarks", f"{bid}.bookmark.json"), {"$schema": SCHEMA_B, "name": bid, **bm})
    wjson(os.path.join(rd, "bookmarks", "bookmarks.json"), {"items": [{"name": b} for b in BOOKMARKS]})
    # second project: model-level positives (no report)
    write(os.path.join(root, "Lite.pbip"), json.dumps({"version": "1.0", "artifacts": []}))
    write(os.path.join(root, "Lite.SemanticModel", "definition.pbism"), json.dumps({"version": "4.2", "settings": {}}))
    for rel, text in LITE.items():
        write(os.path.join(root, "Lite.SemanticModel", "definition", *rel.split("/")), text)


# ---------------------------------------------------------------- checks


def check_omitted_probes(check):
    """A missing memory key is not examined and is not a clean pass."""

    class Rel:
        def __init__(self, both):
            self.name = "SalesCustomer"
            self.from_table = "Sales"
            self.from_column = "CustomerKey"
            self.to_table = "Customer"
            self.to_column = "CustomerKey"
            self.both = both
            self.node = None

    class StandIn:
        def __init__(self, both, doc):
            self.rels = [Rel(both)]
            self._memory_doc = doc

    def ri_doc(ri=None):
        item = {"name": "SalesCustomer", "from": "Sales[CustomerKey]", "to": "Customer[CustomerKey]"}
        if ri is not None:
            item["ri"] = ri
        return {"relationships": [item]}

    def band_doc(size=None):
        column = {"name": "CustomerKey"}
        if size is not None:
            column["size_band"] = size
        return {"tables": [
            {"name": "Sales", "columns": [column]},
            {"name": "Customer", "columns": [{"name": "CustomerKey"}]},
        ]}

    examined, hits = bpa._ri_violations(StandIn(False, ri_doc()), {})
    check(examined == 0 and not hits, "relationship with no ri key was examined or hit")
    examined, hits = bpa._ri_violations(StandIn(False, ri_doc("RI_VIOLATION")), {})
    check(examined == 1 and len(hits) == 1, "RI_VIOLATION was not one examined hit")
    examined, hits = bpa._ri_violations(StandIn(False, ri_doc("RI_OK")), {})
    check(examined == 1 and not hits, "RI_OK was not examined clean")

    def both_small():
        return {"tables": [
            {"name": "Sales", "columns": [{"name": "CustomerKey", "size_band": "<1 MiB"}]},
            {"name": "Customer", "columns": [{"name": "CustomerKey", "size_band": "<1 MiB"}]},
        ]}

    examined, hits = bpa._bi_high_card(StandIn(True, band_doc()), {})
    check(examined == 0 and not hits, "bidirectional relationship with no size_band was examined or hit")
    examined, hits = bpa._bi_high_card(StandIn(True, band_doc("<1 MiB")), {})
    check(examined == 0 and not hits, "one measured small column passed an unmeasured end")
    examined, hits = bpa._bi_high_card(StandIn(True, both_small()), {})
    check(examined == 1 and not hits, "both small columns were not examined clean")
    examined, hits = bpa._bi_high_card(StandIn(True, band_doc("10-100 MiB")), {})
    check(examined == 1 and len(hits) == 1, "bidirectional high-cardinality column was not one examined hit")
    examined, hits = bpa._bi_high_card(StandIn(False, band_doc("10-100 MiB")), {})
    check(examined == 0 and not hits, "one-direction relationship was examined")


def check_regex_compile_refusal(check):
    """A-ruleset-2: a supported rule whose pattern passes the length and _HEAVY screens but does not
    compile is refused inside evaluate(): it adds to neither executed nor findings."""
    from pbz import ruleset, tmdl
    tmp = tempfile.mkdtemp(prefix="pbzbpa-regex-")
    try:
        mdef = os.path.join(tmp, "definition")
        write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1600\n")
        write(os.path.join(mdef, "tables", "Sales.tmdl"),
              "table Sales\n\tmeasure 'Sales Amount' = 1\n\tmeasure Total = 2\n"
              "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        model = tmdl.load_model(mdef)
        names = sorted(m.name for t in model.tables.values() for m in t.measures.values())
        check(names == ["Sales Amount", "Total"], f"regex witness fixture: in-scope measures {names}")
        document = ruleset.load_document(json.dumps({"Rules": [
            {"ID": "BAD_RX", "Name": "bad rx", "Scope": "Measure", "Expression": 'Regex.IsMatch(Name, "^Sales(")'},
            {"ID": "TOTAL", "Name": "total", "Scope": "Measure", "Expression": 'Name = "Total"'},
        ]}))
        check([r["status"] for r in document["rules"]] == ["SUPPORTED", "SUPPORTED"],
              f"regex witness: rules not supported: {document['rules']}")
        try:
            result = ruleset.evaluate(model, document)
        except Exception as e:  # noqa: BLE001
            check(False, f"A-ruleset-2: evaluate() raised {type(e).__name__} for an uncompilable pattern")
            return
        check(result["executed"] == 1, f"A-ruleset-2: executed {result['executed']} (the refused rule must not count)")
        check(not any(f["rule"] == "BAD_RX" for f in result["findings"]),
              f"A-ruleset-2: refused rule produced findings {result['findings']}")
        check([(f["rule"], f["object"]) for f in result["findings"]] == [("TOTAL", "Total")],
              f"A-ruleset-2: control rule findings {result['findings']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_ruleset_flags(check):
    """A-ruleset-4: ruleset views honor explicit false and bare or true TMDL flags."""
    from pbz import ruleset, tmdl
    tmp = tempfile.mkdtemp(prefix="pbzbpa-flags-")
    try:
        mdef = os.path.join(tmp, "definition")
        write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1600\n")
        write(os.path.join(mdef, "tables", "Sales.tmdl"),
              table("Sales", meas("Shown", "1", "isHidden: false") + meas("Hidden", "2", "isHidden: true")
                    + col("NonKey", "int64", "isKey: false") + col("Key", "int64", "isKey")))
        model = tmdl.load_model(mdef)
        document = ruleset.load_document(json.dumps({"Rules": [
            {"ID": "NON_KEY", "Name": "non-key column", "Scope": "Column", "Expression": "IsKey = false"},
            {"ID": "KEY", "Name": "key column", "Scope": "Column", "Expression": "IsKey = true"},
            {"ID": "SHOWN", "Name": "visible measure", "Scope": "Measure", "Expression": "IsHidden = false"},
            {"ID": "HIDDEN", "Name": "hidden measure", "Scope": "Measure", "Expression": "IsHidden = true"},
        ]}))
        result = ruleset.evaluate(model, document)
        check(result["executed"] == 4, f"A-ruleset-4: executed {result['executed']} rules")
        check([(f["rule"], f["object"]) for f in result["findings"]]
              == [("NON_KEY", "NonKey"), ("KEY", "Key"), ("SHOWN", "Shown"), ("HIDDEN", "Hidden")],
              f"A-ruleset-4: flag findings {result['findings']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_nonascii_literals(check):
    """A-ruleset-1: string literals in rule expressions keep their non-ASCII characters
    (the lexer must not reinterpret UTF-8 bytes as code points), ASCII escapes decode
    exactly as before, and malformed escapes are refused as BAD_ESCAPE."""
    from pbz import ruleset, tmdl

    def strs(expr):
        return [v for k, v in ruleset._lex(expr) if k == "str"]

    got = strs('Name = "café"')
    check(got == ["café"], f"A-ruleset-1: café literal decoded as {got}")
    check(strs('Name = "日本語"') == ["日本語"], "A-ruleset-1: Japanese literal not preserved")
    check(strs('Name = "café\\n"') == ["café\n"], "A-ruleset-1: mixed literal café + newline decoded wrongly")
    escapes = [
        ("\\n", "\n"), ("\\t", "\t"), ("\\r", "\r"), ("\\a", "\a"), ("\\b", "\b"),
        ("\\f", "\f"), ("\\v", "\v"), ("\\\\", "\\"), ("\\x41", "A"), ("\\'", "'"),
        ('\\"', '"'), ("\\u0041", "A"), ("\\U0001F600", "\U0001F600"),
        ("\\101", "A"), ("\\N{LATIN CAPITAL LETTER A}", "A"), ("\\q", "\\q"),
    ]
    for raw, expected in escapes:
        got = strs(f'Name = "a{raw}b"')
        check(got == [f"a{expected}b"], f"A-ruleset-1: escape {raw!r} decoded as {got!r}, expected a{expected!r}b")
    for bad in ('Name = "a\\x4"', 'Name = "a\\U00110000"', 'Name = "a\\N{KEYCAP DIGIT ONE}"'):
        try:
            result = ruleset.classify(bad)
        except Exception as e:  # noqa: BLE001
            check(False, f"A-ruleset-1: classify({bad!r}) raised {type(e).__name__} instead of refusing BAD_ESCAPE")
            continue
        check(result == ("REFUSED", "BAD_ESCAPE"), f"A-ruleset-1: classify({bad!r}) == {result}, expected BAD_ESCAPE refusal")
    tmp = tempfile.mkdtemp(prefix="pbzbpa-nonascii-")
    try:
        mdef = os.path.join(tmp, "definition")
        write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Sales\n")
        write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1600\n")
        write(os.path.join(mdef, "tables", "Sales.tmdl"),
              "table Sales\n\tmeasure 'Café' = 1\n\tmeasure Total = 2\n"
              "\tpartition Sales = m\n\t\tmode: import\n\t\tsource = let x = 1 in x\n")
        model = tmdl.load_model(mdef)
        document = ruleset.load_document(json.dumps({"Rules": [
            {"ID": "CAFE", "Name": "cafe", "Scope": "Measure", "Expression": 'Name = "Café"'},
        ]}))
        result = ruleset.evaluate(model, document)
        check([(f["rule"], f["object"]) for f in result["findings"]] == [("CAFE", "Café")],
              f"A-ruleset-1: evaluate findings {result['findings']} (the Café rule must match the Café measure)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_threshold_bounds(check):
    """A-bpa-2: an explicit zero threshold takes effect in the excessive rule, and invalid
    thresholds for the excessive and tall rules are refused as BAD_REQUEST when the rule's
    check runs. A disabled rule's override is never evaluated."""
    excessive = "AVOID_EXCESSIVE_BI-DIRECTIONAL_OR_MANY-TO-MANY_RELATIONSHIPS"
    tall = "AVOID_TALL_PAGES"
    exc_msg = f"{excessive} threshold must be a non-negative number"
    tall_msg = "AVOID_TALL_PAGES threshold must be positive"
    tmp = tempfile.mkdtemp(prefix="pbzbpa2-")
    try:
        root = os.path.join(tmp, "ws")

        def model_project(name, tables, rels_text):
            write(os.path.join(root, f"{name}.pbip"), json.dumps({"version": "1.0", "artifacts": []}))
            write(os.path.join(root, f"{name}.SemanticModel", "definition.pbism"),
                  json.dumps({"version": "4.2", "settings": {}}))
            d = os.path.join(root, f"{name}.SemanticModel", "definition")
            write(os.path.join(d, "model.tmdl"), "model Model\n\tculture: en-US\n")
            for tname, text in tables.items():
                write(os.path.join(d, "tables", f"{tname}.tmdl"), text)
            write(os.path.join(d, "relationships.tmdl"), rels_text)

        abc = {"A": table("A", col("k", "int64") + col("j", "int64")),
               "B": table("B", col("k", "int64")),
               "C": table("C", col("j", "int64")),
               "D": table("D", col("id", "int64")),
               "E": table("E", col("id", "int64"))}
        both = "crossFilteringBehavior: bothDirections"
        # Share: 1 bad of 4 relationships (share 0.25). Clean: 0 bad of 4. Bad: 1 bad of 2 (share 0.5).
        model_project("Share", abc, rel("s1", "A.k", "B.k", both) + rel("s2", "A.j", "C.j")
                      + rel("s3", "D.id", "E.id", "fromCardinality: one") + rel("s4", "B.k", "C.j"))
        model_project("Clean", abc, rel("c1", "A.k", "B.k") + rel("c2", "A.j", "C.j")
                      + rel("c3", "D.id", "E.id", "fromCardinality: one") + rel("c4", "B.k", "C.j"))
        model_project("Bad", abc, rel("b1", "A.k", "B.k", both) + rel("b2", "A.j", "C.j"))
        model_project("Empty", {"A": table("A", col("k", "int64"))}, "")

        def report_project(name, heights):
            write(os.path.join(root, f"{name}.pbip"),
                  json.dumps({"version": "1.0", "artifacts": [{"report": {"path": f"{name}.Report"}}]}))
            write(os.path.join(root, f"{name}.SemanticModel", "definition.pbism"),
                  json.dumps({"version": "4.2", "settings": {}}))
            d = os.path.join(root, f"{name}.SemanticModel", "definition")
            write(os.path.join(d, "model.tmdl"), "model Model\n\tculture: en-US\n")
            write(os.path.join(d, "tables", "T.tmdl"), table("T", col("id", "int64")))
            r = os.path.join(root, f"{name}.Report")
            wjson(os.path.join(r, "definition.pbir"),
                  {"version": "4.0", "datasetReference": {"byPath": {"path": f"../{name}.SemanticModel"}}})
            rd = os.path.join(r, "definition")
            wjson(os.path.join(rd, "report.json"), {"$schema": SCHEMA_R})
            wjson(os.path.join(rd, "pages", "pages.json"),
                  {"pageOrder": [f"pg{i}" for i in range(len(heights))], "activePageName": "pg0"})
            for i, h in enumerate(heights):
                pid = f"pg{i}"
                wjson(os.path.join(rd, "pages", pid, "page.json"),
                      {"$schema": SCHEMA_P, "name": pid, "displayName": f"Data page {i}",
                       "displayOption": "FitToPage", "height": h, "width": 1280})
                v = visual(f"t{i}", "textbox")
                wjson(os.path.join(rd, "pages", pid, "visuals", v["name"], "visual.json"), v)

        report_project("Tall", [3000, 100])
        report_project("Flat", [0])

        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        projects = {}
        for name in ("Share", "Clean", "Bad", "Empty", "Tall", "Flat"):
            p = ws.project(name)
            res = mirror.pull(ws, p)
            check(not res["lossy_files"], f"A-bpa-2 {name}: lossy files {res['lossy_files']}")
            projects[name] = p

        counter = [0]

        def run_with(project, scope, payload=None):
            kw = {}
            if payload is not None:
                counter[0] += 1
                path = os.path.join(tmp, f"overlay{counter[0]}.json")
                write(path, payload if isinstance(payload, str) else json.dumps(payload))
                kw["rules_path"] = path
            return bpa.run(ws, project, scope=scope, **kw)

        def hits(out, rule):
            return [f for f in out["findings"] if f["rule"] == rule]

        def expect_refusal(fn, message, label):
            try:
                fn()
            except common.PbzError as e:
                check(e.code == "BAD_REQUEST" and e.detail == message,
                      f"A-bpa-2 {label}: wrong refusal {e.code}: {e.detail}")
                return
            except Exception as e:  # noqa: BLE001
                check(False, f"A-bpa-2 {label}: raised {type(e).__name__} instead of PbzError BAD_REQUEST")
                return
            check(False, f"A-bpa-2 {label}: completed without the BAD_REQUEST refusal")

        # (1) excessive, explicit zero, bad share 0.25 in (0, 0.3]: a hit once zero is honored
        out = run_with(projects["Share"], "model", {"thresholds": {excessive: 0}})
        check(bool(hits(out, excessive)), "A-bpa-2 (1) excessive zero threshold: expected a hit at share 0.25")
        # (2) tall, zero threshold, a page of positive height: refusal, not ZeroDivisionError
        expect_refusal(lambda: run_with(projects["Tall"], "report", {"thresholds": {tall: 0}}),
                       tall_msg, "(2) tall zero threshold")
        # (3) tall, negative threshold: refusal, not garbage hits
        expect_refusal(lambda: run_with(projects["Tall"], "report", {"thresholds": {tall: -1080}}),
                       tall_msg, "(3) tall negative threshold")
        # (4) excessive, negative threshold: refusal
        expect_refusal(lambda: run_with(projects["Share"], "model", {"thresholds": {excessive: -1}}),
                       exc_msg, "(4) excessive negative threshold")
        # (5) excessive, negative threshold, no relationships: refusal precedes the empty return
        expect_refusal(lambda: run_with(projects["Empty"], "model", {"thresholds": {excessive: -1}}),
                       exc_msg, "(5) excessive negative threshold, no relationships")
        # (6) tall, zero threshold, only a height-0 page: refusal precedes page evaluation
        expect_refusal(lambda: run_with(projects["Flat"], "report", {"thresholds": {tall: 0}}),
                       tall_msg, "(6) tall zero threshold, flat pages")
        # (7) NaN threshold for each rule: refusal
        expect_refusal(lambda: run_with(projects["Share"], "model", '{"thresholds": {"' + excessive + '": NaN}}'),
                       exc_msg, "(7) excessive NaN threshold")
        expect_refusal(lambda: run_with(projects["Tall"], "report", '{"thresholds": {"AVOID_TALL_PAGES": NaN}}'),
                       tall_msg, "(7) tall NaN threshold")
        # (a) excessive, explicit zero, no bad relationships: no hit
        out = run_with(projects["Clean"], "model", {"thresholds": {excessive: 0}})
        check(not hits(out, excessive), "A-bpa-2 (a) excessive zero threshold, no bad relationships: unexpected hit")
        # (b) excessive, unstated threshold: 0.3 applies (share 0.25 no hit, share 0.5 hit)
        out = run_with(projects["Share"], "model")
        check(not hits(out, excessive), "A-bpa-2 (b) excessive unstated threshold: unexpected hit at share 0.25")
        out = run_with(projects["Bad"], "model")
        check(bool(hits(out, excessive)), "A-bpa-2 (b) excessive unstated threshold: expected a hit at share 0.5")
        # (c) tall, unstated threshold: exact excess and an unchanged report score
        out = run_with(projects["Tall"], "report")
        check(any(f.get("excess") == 1 and f.get("id") == "pg0" for f in hits(out, tall)),
              "A-bpa-2 (c) tall unstated threshold: expected the pg0 hit with excess 1")
        raw = sum(f["severity"] * (1 + f.get("excess", 0)) for f in out["findings"] if f["scope"] == "report")
        check(_report_score_matches(out["report"]["score"], raw),
              "A-bpa-2 (c) tall unstated threshold: report score does not match the formula")
        # (d) a height-0 page at the unstated positive threshold: no hit
        out = run_with(projects["Flat"], "report")
        check(not hits(out, tall), "A-bpa-2 (d) height-0 page at the unstated threshold: unexpected hit")
        # (e) tall disabled with a zero override: the run completes and the rule is reported disabled
        out = run_with(projects["Tall"], "report", {"disable": [tall], "thresholds": {tall: 0}})
        check(tall in out["coverage"]["disabled"] and not hits(out, tall),
              "A-bpa-2 (e) disabled tall rule with a zero override: expected a completed run with the rule disabled")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_excessive_union(check):
    """A-bpa-1: the excessive-relationships bad count is a union count.

    A relationship that is both bidirectional and many-to-many counts once,
    not once per flag. The bad count is only observable through the finding
    detail when the rule fires, so a zero threshold is used to force the
    detail out where the default (or a higher) threshold suppresses it;
    the firing decision at the suppressing threshold is asserted separately.
    """
    from itertools import product

    class Node:
        def __init__(self, props):
            self.props = props

    class Rel:
        def __init__(self, both, m2m):
            self.both = both
            self.node = Node({"fromCardinality": "many",
                              "toCardinality": "many" if m2m else "one"})

    class Cx:
        def __init__(self, rels, limit):
            self.rels = rels
            self._limit = limit
            self.model = type("M", (), {"model_node": None})()

        def threshold(self, rule):
            return self._limit

    def run(flags, limit):
        rels = [Rel(both, m2m) for both, m2m in flags]
        _examined, hits = bpa._excessive(Cx(rels, limit), {})
        return hits

    def detail(flags, limit):
        hits = run(flags, limit)
        return hits[0].detail if hits else None

    # Overlap: one relationship with both flags is "1 of 1", never "2 of 1".
    check(detail([(True, True)], None) == "1 of 1",
          f"A-bpa-1 overlap: detail {detail([(True, True)], None)!r}, expected '1 of 1'")
    # Threshold: 1 bad of 4 is a 0.25 share, under the 0.3 default, so the
    # rule does not fire; the zero threshold exposes the underlying count.
    flags = [(True, True), (False, False), (False, False), (False, False)]
    check(run(flags, None) == [],
          f"A-bpa-1 threshold: 1 bad of 4 fired at the default limit, detail {detail(flags, None)!r}")
    check(detail(flags, 0) == "1 of 4",
          f"A-bpa-1 threshold: zero-limit detail {detail(flags, 0)!r}, expected '1 of 4'")

    # Class-level sweep: every flag combination of two relationships. The
    # expected bad count is the union cardinality from fixture membership.
    for combo in product([(False, False), (True, False), (False, True), (True, True)], repeat=2):
        n = len(combo)
        bad = sum(1 for both, m2m in combo if both or m2m)
        label = f"A-bpa-1 sweep {combo}"
        # Diagnostic decision where a threshold suppresses the finding:
        # at limit 0.6 a single bad relationship (share 0.5) is suppressed,
        # two bad (share 1.0) fire; the default 0.3 fires from one bad.
        check(bool(run(list(combo), 0.6)) == (bad / n > 0.6),
              f"{label}: wrong firing decision at limit 0.6 for bad={bad}")
        check(bool(run(list(combo), None)) == (bad / n > 0.3),
              f"{label}: wrong firing decision at the default limit for bad={bad}")
        # Bad count itself, forced out with a zero threshold (no hit at a
        # zero threshold means bad is exactly 0).
        forced = detail(list(combo), 0)
        observed = int(forced.split(" of ")[0]) if forced is not None else 0
        check(observed == bad, f"{label}: bad count {observed}, expected union {bad}")
        check(0 <= observed <= n, f"{label}: bad count {observed} outside 0..{n}")
        if forced is not None:
            check(forced == f"{bad} of {n}", f"{label}: detail {forced!r}, expected '{bad} of {n}'")


def check_explicit_is_hidden(check):
    """A-tmdl-1: an explicit `isHidden: false` on a table or a column loads as not
    hidden; the bare flag and `isHidden: true` load as hidden, and no property at
    all loads as not hidden."""
    from pbz import tmdl
    tmp = tempfile.mkdtemp(prefix="pbzbpa-ishidden-")
    try:
        mdef = os.path.join(tmp, "definition")
        write(os.path.join(mdef, "model.tmdl"), "model Model\n\tculture: en-US\n\nref table Vis\nref table Plain\n")
        write(os.path.join(mdef, "database.tmdl"), "database\n\tcompatibilityLevel: 1600\n")
        write(os.path.join(mdef, "tables", "Vis.tmdl"),
              "table Vis\n\tisHidden: false\n\tlineageTag: 00000000-0000-0000-0000-000000000001\n\n"
              + col("ShownKey", "int64", "isHidden: false", "summarizeBy: none")
              + col("BareKey", "int64", "isHidden", "summarizeBy: none")
              + col("TrueKey", "int64", "isHidden: true", "summarizeBy: none")
              + col("PlainKey", "int64", "summarizeBy: none")
              + m_part("Vis"))
        write(os.path.join(mdef, "tables", "Plain.tmdl"),
              table("Plain", col("OnlyKey", "int64", "summarizeBy: none")))
        model = tmdl.load_model(mdef)
        vis = model.tables["Vis"]
        check(vis.hidden is False, f"A-tmdl-1: table with isHidden: false loaded hidden={vis.hidden}")
        cols = vis.columns
        check(cols["ShownKey"].hidden is False,
              f"A-tmdl-1: column with isHidden: false loaded hidden={cols['ShownKey'].hidden}")
        check(cols["BareKey"].hidden is True,
              f"A-tmdl-1: column with a bare isHidden flag loaded hidden={cols['BareKey'].hidden}")
        check(cols["TrueKey"].hidden is True,
              f"A-tmdl-1: column with isHidden: true loaded hidden={cols['TrueKey'].hidden}")
        check(cols["PlainKey"].hidden is False,
              f"A-tmdl-1: column with no isHidden loaded hidden={cols['PlainKey'].hidden}")
        plain = model.tables["Plain"]
        check(plain.hidden is False, f"A-tmdl-1: table with no isHidden loaded hidden={plain.hidden}")
        check(plain.columns["OnlyKey"].hidden is False,
              f"A-tmdl-1: Plain column loaded hidden={plain.columns['OnlyKey'].hidden}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _model_score_matches(reported, raw, n):
    return reported == round(raw * math.log10(n), 1)


def _report_score_matches(reported, raw):
    return reported == round(raw, 1)


def check_report_bindings(check, root):
    model = tmdl.load_model(os.path.join(root, "Bpa.SemanticModel", "definition"))
    declared_measures = {(table.name, measure.name) for table in model.tables.values()
                         for measure in table.measures.values()}
    table_visual = next(v for v in OVERVIEW if v["name"] == "v_table")
    for projection in table_visual["visual"]["query"]["queryState"]["Values"]["projections"]:
        measure = projection["field"].get("Measure")
        if measure is not None:
            binding = (measure["Expression"]["SourceRef"]["Entity"], measure["Property"])
            check(binding in declared_measures, f"v_table binds undeclared measure {binding!r}")


def hits(out, rule):
    return [f for f in out["findings"] if f["rule"] == rule]


def _overlay_problems(base, ov):
    problems = []
    overlay_hits = hits(ov, "HIDE_FOREIGN_KEYS")
    if not all(f["severity"] == 3 for f in overlay_hits):
        problems.append("overlay severity")
    overlay_ids = sorted((f["object"], f.get("id")) for f in overlay_hits)
    base_ids = sorted((f["object"], f.get("id")) for f in hits(base, "HIDE_FOREIGN_KEYS"))
    if overlay_ids != base_ids:
        problems.append("overlay HIDE_FOREIGN_KEYS identities")
    return problems


def has(out, rule, obj=None, id=None):
    return any((obj is None or f["object"] == obj) and (id is None or f.get("id") == id) for f in hits(out, rule))


def check_model_rules(check, run, main_p):
    out = run(main_p)
    yes = lambda rule, obj=None, id=None: check(has(out, rule, obj, id), f"expected {rule} on {obj or id}")
    no = lambda rule, obj=None, id=None: check(not has(out, rule, obj, id), f"unexpected {rule} on {obj or id}")

    yes("REMOVE_AUTO-DATE_TABLE", "LocalDateTable_1a2b")
    no("REMOVE_AUTO-DATE_TABLE", "Date")
    yes("DATE/CALENDAR_TABLES_SHOULD_BE_MARKED_AS_A_DATE_TABLE", "Holiday Calendar")
    no("DATE/CALENDAR_TABLES_SHOULD_BE_MARKED_AS_A_DATE_TABLE", "Updates")      # word boundary: up-dates
    no("DATE/CALENDAR_TABLES_SHOULD_BE_MARKED_AS_A_DATE_TABLE", "Date")         # marked
    no("DATE/CALENDAR_TABLES_SHOULD_BE_MARKED_AS_A_DATE_TABLE", "LocalDateTable_1a2b")
    no("MODEL_SHOULD_HAVE_A_DATE_TABLE")
    yes("AVOID_FLOATING_POINT_DATA_TYPES", "Sales[Amount]")
    no("AVOID_FLOATING_POINT_DATA_TYPES", "Sales[Margin]")                      # decimal
    yes("NUMERIC_COLUMN_SUMMARIZE_BY", "Sales[Amount]")
    yes("NUMERIC_COLUMN_SUMMARIZE_BY", "Sales[Discount]")                  # summarizeBy omitted = default
    no("NUMERIC_COLUMN_SUMMARIZE_BY", "Sales[Qty]")
    no("NUMERIC_COLUMN_SUMMARIZE_BY", "Sales[SaleID]")                     # hidden
    yes("HIDE_FOREIGN_KEYS", "Sales[CustomerKey]")
    no("HIDE_FOREIGN_KEYS", "Sales[OrderDate]")                                 # hidden
    no("HIDE_FOREIGN_KEYS", "Customer[CustomerKey]")                            # one side
    yes("RELATIONSHIP_COLUMNS_SHOULD_BE_OF_INTEGER_DATA_TYPE", "Sales[ProductKey] -> Product[ProductKey]")
    no("RELATIONSHIP_COLUMNS_SHOULD_BE_OF_INTEGER_DATA_TYPE", "Sales[OrderDate] -> Date[Date]")
    no("RELATIONSHIP_COLUMNS_SHOULD_BE_OF_INTEGER_DATA_TYPE", "Sales[CustomerKey] -> Customer[CustomerKey]")
    yes("RELATIONSHIP_COLUMNS_SAME_DATA_TYPE", "Sales[StoreKey] -> Store[StoreKey]")
    no("RELATIONSHIP_COLUMNS_SAME_DATA_TYPE", "Sales[ProductKey] -> Product[ProductKey]")
    no("AVOID_EXCESSIVE_BI-DIRECTIONAL_OR_MANY-TO-MANY_RELATIONSHIPS")
    yes("INACTIVE_RELATIONSHIPS_THAT_ARE_NEVER_ACTIVATED", "Sales[DueDate] -> Date[Date]")
    no("INACTIVE_RELATIONSHIPS_THAT_ARE_NEVER_ACTIVATED", "Sales[ShipDate] -> Date[Date]")
    no("INACTIVE_RELATIONSHIPS_THAT_ARE_NEVER_ACTIVATED", "Sales[AltCustomerKey] -> Customer[CustomerKey]")
    yes("ENSURE_TABLES_HAVE_RELATIONSHIPS", "Updates")
    for t in ("Measures", "Fields", "Discount Param", "Time Calc", "LocalDateTable_1a2b", "Sales"):
        no("ENSURE_TABLES_HAVE_RELATIONSHIPS", t)
    yes("SNOWFLAKE_SCHEMA_ARCHITECTURE", "Customer")
    no("SNOWFLAKE_SCHEMA_ARCHITECTURE", "Sales")
    no("SNOWFLAKE_SCHEMA_ARCHITECTURE", "Region")
    yes("UNNECESSARY_COLUMNS", "Sales[Notes]")
    no("UNNECESSARY_COLUMNS", "Sales[Margin]")                           # used through a used measure
    no("UNNECESSARY_COLUMNS", "Sales[Qty]")                              # visible
    yes("UNNECESSARY_MEASURES", "[Old Measure]")
    no("UNNECESSARY_MEASURES", "[Helper Measure]")                       # used by a used measure
    yes("REDUCE_USAGE_OF_CALCULATED_COLUMNS_THAT_USE_THE_RELATED_FUNCTION", "Sales[Customer City]")
    no("REDUCE_USAGE_OF_CALCULATED_COLUMNS_THAT_USE_THE_RELATED_FUNCTION", "Sales[Amount x2]")
    yes("REDUCE_USAGE_OF_CALCULATED_TABLES", "Date")
    for t in ("Fields", "Discount Param", "Time Calc", "LocalDateTable_1a2b", "Measures"):
        no("REDUCE_USAGE_OF_CALCULATED_TABLES", t)
    yes("USE_THE_DIVIDE_FUNCTION_FOR_DIVISION", "[Amount Ratio]")
    no("USE_THE_DIVIDE_FUNCTION_FOR_DIVISION", "[Amount Pct]")
    no("USE_THE_DIVIDE_FUNCTION_FOR_DIVISION", "[Half Amount]")                 # constant divisor
    no("USE_THE_DIVIDE_FUNCTION_FOR_DIVISION", "[Ignored Ratio]")               # suppressed
    check(any(s["rule"] == "USE_THE_DIVIDE_FUNCTION_FOR_DIVISION" and s["object"] == "[Ignored Ratio]"
              and s["by"] == "object annotation" for s in out.get("suppressed", [])), "object annotation not honored")
    yes("AVOID_USING_THE_IFERROR_FUNCTION", "[Safe Amount]")
    no("AVOID_USING_THE_IFERROR_FUNCTION", "[Amount Pct]")
    yes("USE_THE_TREATAS_FUNCTION_INSTEAD_OF_INTERSECT", "[Intersect Amount]")
    yes("EVALUATEANDLOG_SHOULD_NOT_BE_USED_IN_PRODUCTION_MODELS", "[Log Amount]")
    yes("DAX_COLUMNS_FULLY_QUALIFIED", "[Unqualified Col]")
    no("DAX_COLUMNS_FULLY_QUALIFIED", "[Total Amount]")
    no("DAX_COLUMNS_FULLY_QUALIFIED", "[Alias Amount]")                         # bare measure reference is fine
    yes("DAX_MEASURES_UNQUALIFIED", "[Qualified Measure]")
    no("DAX_MEASURES_UNQUALIFIED", "[Total Amount]")                            # qualified column is fine
    yes("AVOID_DUPLICATE_MEASURES", "[Total Qty]")
    yes("AVOID_DUPLICATE_MEASURES", "[Qty Copy]")
    no("AVOID_DUPLICATE_MEASURES", "[Total Amount]")
    yes("MEASURES_SHOULD_NOT_BE_DIRECT_REFERENCES_OF_OTHER_MEASURES", "[Alias Amount]")
    no("MEASURES_SHOULD_NOT_BE_DIRECT_REFERENCES_OF_OTHER_MEASURES", "[Plus Zero]")
    yes("FILTER_COLUMN_VALUES", "[Filtered Amount]")
    no("FILTER_COLUMN_VALUES", "[Filter All]")
    no("FILTER_COLUMN_VALUES", "[Measure Filter]")
    yes("FILTER_MEASURE_VALUES_BY_COLUMNS", "[Measure Filter]")
    no("FILTER_MEASURE_VALUES_BY_COLUMNS", "[Filtered Amount]")
    yes("AVOID_ADDING_0_TO_A_MEASURE", "[Plus Zero]")
    no("AVOID_ADDING_0_TO_A_MEASURE", "[Safe Amount]")
    yes("AVOID_USING_'1-(X/Y)'_SYNTAX", "[One Minus]")
    no("AVOID_USING_'1-(X/Y)'_SYNTAX", "[Amount Ratio]")
    yes("AVOID_AGGREGATING_TEXT_COLUMNS", "[Text Sum]")
    no("AVOID_AGGREGATING_TEXT_COLUMNS", "[Total Qty]")
    yes("LIMIT_ROW_LEVEL_SECURITY_(RLS)_LOGIC", "Readers on Customer")
    no("LIMIT_ROW_LEVEL_SECURITY_(RLS)_LOGIC", "Simple on Region")
    yes("AVOID_THE_USERELATIONSHIP_FUNCTION_AND_RLS_AGAINST_THE_SAME_TABLE", "[Alt Customer Amount]")
    no("AVOID_THE_USERELATIONSHIP_FUNCTION_AND_RLS_AGAINST_THE_SAME_TABLE", "[Rel Measure]")
    yes("ISAVAILABLEINMDX_FALSE_NONATTRIBUTE_COLUMNS", "Sales[Notes]")          # default isAvailableInMdx = true
    no("ISAVAILABLEINMDX_FALSE_NONATTRIBUTE_COLUMNS", "Sales[SaleID]")          # already false
    no("ISAVAILABLEINMDX_FALSE_NONATTRIBUTE_COLUMNS", "Date[Month Number]")     # sort-by target
    no("ISAVAILABLEINMDX_FALSE_NONATTRIBUTE_COLUMNS", "Time Calc[Ordinal]")
    yes("MONTH_(AS_A_STRING)_MUST_BE_SORTED", "Date[Month Short]")
    no("MONTH_(AS_A_STRING)_MUST_BE_SORTED", "Date[Month Name]")
    no("MONTH_(AS_A_STRING)_MUST_BE_SORTED", "Date[Months Since]")
    yes("PROVIDE_FORMAT_STRING_FOR_MEASURES", "[No Format]")
    no("PROVIDE_FORMAT_STRING_FOR_MEASURES", "[Label Text]")                    # text measure
    no("PROVIDE_FORMAT_STRING_FOR_MEASURES", "[Dynamic Format]")
    no("PROVIDE_FORMAT_STRING_FOR_MEASURES", "[Total Amount]")
    yes("OBJECTS_SHOULD_NOT_START_OR_END_WITH_A_SPACE", "[Trailing ]")
    no("OBJECTS_SHOULD_NOT_START_OR_END_WITH_A_SPACE", "[Total Amount]")
    yes("EXPRESSIONS_WITH_UNRESOLVED_REFERENCES", "[Broken]")
    no("EXPRESSIONS_WITH_UNRESOLVED_REFERENCES", "[Total Amount]")
    yes("DATA_COLUMNS_MUST_HAVE_A_SOURCE_COLUMN", "Sales[Orphan]")
    no("DATA_COLUMNS_MUST_HAVE_A_SOURCE_COLUMN", "Sales[Amount]")
    no("DATA_COLUMNS_MUST_HAVE_A_SOURCE_COLUMN", "Sales[Customer City]")        # calculated
    no("CALCULATION_GROUPS_WITH_NO_CALCULATION_ITEMS", "Time Calc")
    no("PERSPECTIVES_WITH_NO_OBJECTS", "Sales View")
    yes("ADD_DATA_CATEGORY_FOR_COLUMNS", "Customer[City]")
    no("ADD_DATA_CATEGORY_FOR_COLUMNS", "Customer[Capacity Band]")              # word boundary: capa-city
    no("ADD_DATA_CATEGORY_FOR_COLUMNS", "Customer[Postal Code]")                # has a category
    for opinion_rule in ("MARK_PRIMARY_KEYS", "INTEGER_FORMATTING", "PERCENTAGE_FORMATTING", "DATECOLUMN_FORMATSTRING",
                         "FIRST_LETTER_OF_OBJECTS_MUST_BE_CAPITALIZED", "OBJECTS_WITH_NO_DESCRIPTION"):
        check(not hits(out, opinion_rule), f"opinion rule on by default: {opinion_rule}")
        check(opinion_rule in out["coverage"]["disabled"], f"opinion rule not listed as disabled: {opinion_rule}")
    for data_rule in ("SPLIT_DATE_AND_TIME", "LARGE_TABLES_SHOULD_BE_PARTITIONED", "FIX_REFERENTIAL_INTEGRITY_VIOLATIONS"):
        check(data_rule in out["coverage"]["skipped_data_rules"] and not hits(out, data_rule), f"data rule ran: {data_rule}")


def check_report_rules(check, run, main_p):
    out = run(main_p)
    yes = lambda rule, obj=None, id=None: check(has(out, rule, obj, id), f"expected {rule} on {obj or id}")
    no = lambda rule, obj=None, id=None: check(not has(out, rule, obj, id), f"unexpected {rule} on {obj or id}")

    no("REDUCE_PAGES")
    no("REDUCE_BOOKMARKS")
    yes("REDUCE_VISUALS_ON_PAGE", id="p_busy")
    no("REDUCE_VISUALS_ON_PAGE", id="p_over")
    check(any(f.get("excess") == 2 for f in hits(out, "REDUCE_VISUALS_ON_PAGE")), "visuals per page excess")
    yes("REDUCE_OBJECTS_WITHIN_VISUALS", id="v_col")
    no("REDUCE_OBJECTS_WITHIN_VISUALS", id="v_table")                           # tables may be wide
    yes("REDUCE_TOPN_FILTERS", id="p_over")
    no("REDUCE_ADVANCED_FILTERS", id="p_over")                                  # exactly at the limit
    yes("REDUCE_MEASURE_FILTERS", id="p_over")
    yes("AVOID_SHOW_ITEMS_WITH_NO_DATA", id="v_showall")
    no("AVOID_SHOW_ITEMS_WITH_NO_DATA", id="v_col")
    yes("HIDE_TOOLTIP_DRILLTHROUGH_PAGES", id="p_tip")
    no("HIDE_TOOLTIP_DRILLTHROUGH_PAGES", id="p_drill")
    yes("AVOID_TALL_PAGES", id="p_page1")
    no("AVOID_TALL_PAGES", id="p_over")
    yes("REMOVE_UNUSED_CUSTOM_VISUALS", id="fakeVisual1234")
    no("REMOVE_UNUSED_CUSTOM_VISUALS", id="usedVisual5678")
    yes("AVOID_HARD_CODED_COLORS", id="v_red")
    no("AVOID_HARD_CODED_COLORS", id="v_theme")
    yes("AVOID_IMPLICIT_MEASURES", id="v_line")
    no("AVOID_IMPLICIT_MEASURES", id="v_card")
    check(any("Ghost Measure" in f["object"] for f in hits(out, "FIX_INVALID_REFERENCES")), "invalid reference not found")
    check(not any("Report Measure" in f["object"] for f in hits(out, "FIX_INVALID_REFERENCES")), "report measure flagged invalid")
    check(not any("Margin Total" in f["object"] for f in hits(out, "FIX_INVALID_REFERENCES")), "Margin Total flagged invalid")
    yes("AVOID_REPORT_LEVEL_MEASURES", id="Report Measure")
    yes("REMOVE_INVALID_BOOKMARKS", id="bm_dead")
    yes("REMOVE_INVALID_BOOKMARKS", id="bm_badvis")
    no("REMOVE_INVALID_BOOKMARKS", id="bm_show")
    yes("REMOVE_HIDDEN_VISUALS_NEVER_SHOWN", id="v_hidden1")
    no("REMOVE_HIDDEN_VISUALS_NEVER_SHOWN", id="v_hidden2")
    yes("REMOVE_UNREFERENCED_HIDDEN_PAGES", id="p_old")
    no("REMOVE_UNREFERENCED_HIDDEN_PAGES", id="p_linked")
    no("REMOVE_UNREFERENCED_HIDDEN_PAGES", id="p_drill")
    yes("AVOID_PIE_CHARTS", id="v_pie")
    no("AVOID_PIE_CHARTS", id="v_col")
    yes("GIVE_VISIBLE_PAGES_MEANINGFUL_NAMES", id="p_page1")
    no("GIVE_VISIBLE_PAGES_MEANINGFUL_NAMES", id="p_over")
    check(not hits(out, "ENSURE_ALTTEXT"), "alt text rule on by default")


def check_lite_rules(check, run, lite_p):
    lite = run(lite_p, scope="model")
    lyes = lambda rule, obj=None: check(has(lite, rule, obj), f"Lite: expected {rule} on {obj}")
    lno = lambda rule, obj=None: check(not has(lite, rule, obj), f"Lite: unexpected {rule} on {obj}")
    lyes("MODEL_SHOULD_HAVE_A_DATE_TABLE")
    lyes("AVOID_EXCESSIVE_BI-DIRECTIONAL_OR_MANY-TO-MANY_RELATIONSHIPS")
    lyes("MANY-TO-MANY_RELATIONSHIPS_SHOULD_BE_SINGLE-DIRECTION", "A[j] -> C[j]")
    lno("MANY-TO-MANY_RELATIONSHIPS_SHOULD_BE_SINGLE-DIRECTION", "A[k] -> B[k]")
    lno("HIDE_FOREIGN_KEYS", "D[id]")                                           # one-to-one: no many side
    lyes("HIDE_FOREIGN_KEYS", "A[k]")
    lyes("CALCULATION_GROUPS_WITH_NO_CALCULATION_ITEMS", "Empty Group")
    lyes("PERSPECTIVES_WITH_NO_OBJECTS", "Empty")
    lno("AVOID_FLOATING_POINT_DATA_TYPES", "A[v]")
    check(any(s["rule"] == "AVOID_FLOATING_POINT_DATA_TYPES" and s["by"] == "model annotation"
              for s in lite.get("suppressed", [])), "model annotation not honored")
    check("report" not in lite, "model scope printed a report score")


def check_opinion_rules(check, run, main_p, lite_p):
    op = run(main_p, opinion=True, scope="model")
    check(has(op, "MARK_PRIMARY_KEYS", "Customer[CustomerKey]"), "opinion: MARK_PRIMARY_KEYS")
    check(not has(op, "MARK_PRIMARY_KEYS", "Date[Date]"), "opinion: isKey honored")
    check(has(op, "INTEGER_FORMATTING", "Date[Year]") and not has(op, "INTEGER_FORMATTING", "[Total Amount]"), "opinion: integer format")
    check(has(op, "PERCENTAGE_FORMATTING", "[Amount Pct]"), "opinion: percentage format")
    check(has(op, "DATECOLUMN_FORMATSTRING", "Updates[Changed On]") and not has(op, "DATECOLUMN_FORMATSTRING", "Date[Date]"),
          "opinion: date format")
    check(has(op, "OBJECTS_WITH_NO_DESCRIPTION", "[Total Amount]"), "opinion: description missing")
    check(not has(op, "OBJECTS_WITH_NO_DESCRIPTION", "[Total Qty]"), "opinion: /// description honored")
    check(not has(op, "OBJECTS_WITH_NO_DESCRIPTION", "[Old Measure]"), "opinion: hidden measure needs no description")
    check(not has(op, "OBJECTS_WITH_NO_DESCRIPTION", "Sales"), "opinion: table description honored")
    check(not has(op, "FIRST_LETTER_OF_OBJECTS_MUST_BE_CAPITALIZED", "[Plus Zero]"), "opinion: capitalized name flagged")
    lop = run(lite_p, scope="model", opinion=True)
    check(has(lop, "FIRST_LETTER_OF_OBJECTS_MUST_BE_CAPITALIZED", "A[k]")
          and not has(lop, "FIRST_LETTER_OF_OBJECTS_MUST_BE_CAPITALIZED", "A"), "opinion: lowercase name")
    check(op["ruleset"] != run(main_p, scope="model")["ruleset"], "ruleset hash ignores the opinion switch")


def write_overlay(tmp):
    ov_path = os.path.join(tmp, "overlay.json")
    with open(ov_path, "w", encoding="utf-8") as f:
        json.dump({"disable": ["AVOID_PIE_CHARTS"], "enable": ["ENSURE_ALTTEXT"], "severity": {"HIDE_FOREIGN_KEYS": 3},
                   "thresholds": {"REDUCE_PAGES": 5}}, f)
    return ov_path


def check_overlay(check, run, main_p, tmp):
    out = run(main_p)
    ov = run(main_p, rules_path=write_overlay(tmp))
    check(not hits(ov, "AVOID_PIE_CHARTS") and "AVOID_PIE_CHARTS" in ov["coverage"]["disabled"], "overlay disable")
    check(has(ov, "ENSURE_ALTTEXT", id="v_pie") and not has(ov, "ENSURE_ALTTEXT", id="v_card")
          and not has(ov, "ENSURE_ALTTEXT", id="t_p1"), "overlay enable (alt text)")
    check(not _overlay_problems(out, ov), "overlay severity")
    check(any(f.get("excess") == 2 for f in hits(ov, "REDUCE_PAGES")), "overlay threshold (7 pages, limit 5)")
    check(ov["ruleset"] != out["ruleset"], "ruleset hash ignores the overlay")

    ov2 = dict(ov, findings=[f for f in ov["findings"] if f["rule"] != "HIDE_FOREIGN_KEYS"])
    check(_overlay_problems(out, ov2), "T16-2 witness: overlay drops HIDE_FOREIGN_KEYS findings")
    baseline_object = hits(out, "HIDE_FOREIGN_KEYS")[0]["object"]
    ov3 = dict(ov, findings=[
        dict(f, object="Sales[ReplacementKey]", severity=3)
        if f["rule"] == "HIDE_FOREIGN_KEYS" and f["object"] == baseline_object else f
        for f in ov["findings"]
    ])
    check(_overlay_problems(out, ov3), "T16-2 witness: overlay replaces HIDE_FOREIGN_KEYS finding")


def check_scores(check, run, main_p, tmp):
    out = run(main_p)
    ov = run(main_p, rules_path=write_overlay(tmp))
    for o, label in ((out, "default"), (ov, "overlay")):
        n = o["model"]["objects"]
        model_raw = sum(f["severity"] for f in o["findings"] if f["scope"] == "model")
        check(_model_score_matches(o["model"]["score"], model_raw, n), f"model score formula ({label})")
        report_raw = sum(f["severity"] * (1 + f.get("excess", 0)) for f in o["findings"] if f["scope"] == "report")
        check(_report_score_matches(o["report"]["score"], report_raw), f"report score formula ({label})")
        check(not _model_score_matches(o["model"]["score"] + 0.1, model_raw, n), f"model score check rejects +0.1 ({label})")
        check(not _model_score_matches(o["model"]["score"] - 0.1, model_raw, n), f"model score check rejects -0.1 ({label})")
        check(not _report_score_matches(o["report"]["score"] + 0.1, report_raw), f"report score check rejects +0.1 ({label})")
        check(not _report_score_matches(o["report"]["score"] - 0.1, report_raw), f"report score check rejects -0.1 ({label})")
        check(0 <= o["model"]["rate"] <= 100 and 0 <= o["report"]["rate"] <= 100, f"rate range ({label})")
        check(o["model"]["grade"] == bpa.grade(o["model"]["score"], "model"), f"model grade ({label})")
    hfk = len(hits(out, "HIDE_FOREIGN_KEYS"))
    check(abs(ov["model"]["score"] - out["model"]["score"] - hfk * math.log10(out["model"]["objects"])) < 0.25,
          "severity overlay does not move the score by severity x violations x log10(objects)")
    for score, scope, want in ((0, "model", "A"), (74.9, "model", "A"), (75, "model", "B"), (299.9, "model", "B"),
                               (300, "model", "C"), (600, "model", "D"), (900, "model", "E"), (1199.9, "model", "E"),
                               (1200, "model", "F"), (49.9, "report", "A"), (50, "report", "B"), (100, "report", "C"),
                               (150, "report", "D"), (250, "report", "E"), (300, "report", "F")):
        check(bpa.grade(score, scope) == want, f"grade({score}, {scope}) != {want}")
    check(bpa.grade(10, "model", "measure-killer") == "Power BI Pro"
          and bpa.grade(5000, "model", "measure-killer") == "Power BI Criminal", "measure-killer labels")
    mk = run(main_p, labels="measure-killer", scope="report")
    check(mk["report"]["grade"] in bpa.LABELS["measure-killer"] and "model" not in mk, "labels / scope output")


def check_imported_rules(check, run, ws, main_p, tmp):
    # --- A-bpa-6: imported (Tabular Editor) rules evaluate model views only, so a report-only scope
    # refuses them instead of emitting scoped-out model findings
    te_path = os.path.join(tmp, "te_rules.json")
    with open(te_path, "w", encoding="utf-8") as f:
        json.dump({"Rules": [{"ID": "CUSTOM1", "Name": "custom one", "Scope": "Measure", "Severity": 2,
                              "Expression": 'Name = "Total Amount"'}]}, f)
    try:
        rep = bpa.run(ws, main_p, scope="report", import_rules=te_path)
    except common.PbzError as e:
        check(e.code == "BAD_REQUEST", f"A-bpa-6: report scope with imported rules raised {e.code}, not BAD_REQUEST")
    else:
        check(False, "A-bpa-6: report scope with imported rules was not refused; findings "
              f"{[(f['rule'], f['scope']) for f in rep['findings'] if f['category'] == 'custom']}")
    imp = run(main_p, scope="model", import_rules=te_path)
    check(any(f["rule"] == "CUSTOM1" and f["object"] == "Total Amount" and f["scope"] == "model"
              for f in imp["findings"]), "A-bpa-6 control: model scope lost the custom finding")
    check(imp["model"]["by_rule"].get("CUSTOM1") == 1, f"A-bpa-6 control: model.by_rule {imp['model']['by_rule']}")


def check_catalog(check):
    check(bpa.words("DimDate") == ["dim", "date"] and bpa.words("Updates") == ["updates"]
          and bpa.words("FYMonth") == ["fy", "month"] and "city" not in bpa.words("Capacity"), "word splitting")
    ids = [r["id"] for r in bpa.catalog()]
    check(len(ids) == len(set(ids)), "duplicate rule ids")
    for r in bpa.catalog():
        check(r["evidence"] == "data" or r["id"] in bpa.CHECKS, f"rule without a predicate: {r['id']}")
        check({"id", "category", "object", "severity", "evidence", "opinion", "message", "fix", "source"} <= set(r),
              f"catalog entry incomplete: {r['id']}")
        check(r["severity"] in (1, 2, 3), f"severity out of range: {r['id']}")


def main() -> int:
    fails: list[str] = []

    def check(cond, msg):
        if not cond:
            fails.append(msg)

    with tempfile.TemporaryDirectory(prefix="pbzbpa-") as tmp:
        root = os.path.join(tmp, "ws")
        build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        main_p, lite_p = ws.project("Bpa"), ws.project("Lite")

        def run(project, **kw):
            out = bpa.run(ws, project, **kw)
            text = json.dumps(out, ensure_ascii=False)
            for secret in SECRETS:
                check(secret not in text, f"secret in bpa output for {project.name} options {kw!r}: {secret!r}")
            del text
            return out

        def check_mirror(check, project):
            res = mirror.pull(ws, project)
            check(not res["lossy_files"], f"lossy files in {project.name}: {res['lossy_files']}")

        scenarios = (
            ("report bindings", check_report_bindings, (root,)),
            ("omitted probes", check_omitted_probes, ()),
            ("regex compile refusal", check_regex_compile_refusal, ()),
            ("ruleset flags", check_ruleset_flags, ()),
            ("non-ASCII literals", check_nonascii_literals, ()),
            ("threshold bounds", check_threshold_bounds, ()),
            ("excessive relationship union", check_excessive_union, ()),
            ("explicit isHidden", check_explicit_is_hidden, ()),
            ("Bpa mirror", check_mirror, (main_p,)),
            ("Lite mirror", check_mirror, (lite_p,)),
            ("Bpa model rules", check_model_rules, (run, main_p)),
            ("Bpa report rules", check_report_rules, (run, main_p)),
            ("Lite model rules", check_lite_rules, (run, lite_p)),
            ("opinion rules", check_opinion_rules, (run, main_p, lite_p)),
            ("overlay", check_overlay, (run, main_p, tmp)),
            ("scores and grades", check_scores, (run, main_p, tmp)),
            ("imported rules", check_imported_rules, (run, ws, main_p, tmp)),
            ("catalog", check_catalog, ()),
        )
        for label, scenario, args in scenarios:
            def scenario_check(cond, msg):
                check(cond, f"{label}: {msg}")

            try:
                scenario(scenario_check, *args)
            except Exception as exc:
                scenario_check(False, f"{type(exc).__name__}: {exc}")

    for f in fails:
        print("FAIL", f)
    print("ok" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


def test_table_lineage_tag_is_stable_across_hash_seeds():
    probe = """
import json
import runpy
import sys
import uuid

table = runpy.run_path(sys.argv[1])["table"]
def tag(name):
    return table(name, "").splitlines()[1].split(": ", 1)[1]

name = "Sales"
sales, other = tag(name), tag("Other")
assert str(uuid.UUID(sales)) == sales
assert str(uuid.UUID(other)) == other
assert sales != other
print(json.dumps([name, hash(name), sales]))
"""
    first, second = [
        json.loads(subprocess.check_output(
            [sys.executable, "-B", "-c", probe, os.path.abspath(__file__)],
            env=dict(os.environ, PYTHONHASHSEED=seed), text=True))
        for seed in ("1", "2")
    ]
    assert first[0] == second[0] == "Sales"
    assert first[1] != second[1], "hash seeds did not change the hash of Sales"
    assert first[2] == second[2], f"T16-5 lineage tags differ across hash seeds: {first[2]}, {second[2]}"


def test_main_isolates_analysis_failure():
    error = RuntimeError("T16-4 injected BPA analysis failure")
    real_run = bpa.run
    workspace = None
    lite_ran = False

    def run(ws, project, **kwargs):
        nonlocal workspace, lite_ran
        if project.name == "Bpa" and not kwargs and workspace is None:
            workspace = os.path.dirname(ws.root)
            raise error
        result = real_run(ws, project, **kwargs)
        if workspace is not None and project.name == "Lite":
            lite_ran = True
        return result

    status = None
    failures = []
    with tempfile.TemporaryDirectory(prefix="pbzbpa-isolation-") as parent:
        with patch.object(tempfile, "tempdir", parent), patch.object(bpa, "run", run), redirect_stdout(io.StringIO()):
            try:
                status = main()
            except RuntimeError as exc:
                if exc is not error:
                    raise
                failures.append(f"main() propagated {type(exc).__name__}: {exc}")
        if workspace is None:
            failures.append("Bpa analysis never reached the injected failure")
        elif os.path.exists(workspace):
            failures.append("main() left its temporary workspace behind")
        if not lite_ran:
            failures.append("later Lite analysis did not run")
        if status != 1:
            failures.append(f"main() expected to return 1, got {status!r}")
    assert not failures, "\n".join(failures)


def test_secret_scan_names_each_project_and_options():
    real_run = bpa.run
    expected = []

    def run(ws, project, **kwargs):
        result = real_run(ws, project, **kwargs)
        # Only main()'s nested run() scans; direct bpa.run calls in other
        # scenarios use their own projects and were never in the retained set.
        if project.name in ("Bpa", "Lite"):
            expected.append(f"FAIL secret in bpa output for {project.name} options {kwargs!r}: 'Zed Quill'")
        return {**result, "leak": "Zed Quill"}

    with patch.object(bpa, "run", run), redirect_stdout(io.StringIO()) as stdout:
        status = main()

    assert status == 1
    lines = [line for line in stdout.getvalue().splitlines()
             if line.startswith("FAIL ") and "secret in bpa output" in line]
    source = inspect.getsource(main)
    failures = []
    if len(lines) != 12 or sorted(lines) != sorted(expected):
        failures.append(f"Expected 12 named secret FAIL lines, got {len(lines)}: {lines!r}")
    for name in ("outputs", "blob"):
        if name in source:
            failures.append(f"main source contains {name!r}")
    assert not failures, "\n".join(failures)


class BpaCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        root = os.path.join(tmp, "ws")
        build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(tmp, "private")
        self.project = self.ws.project("Bpa")

    # PKG-T4-03 T16-6
    def test_dax_call_rules_ignore_literals_and_non_calls(self):
        treatas = "USE_THE_TREATAS_FUNCTION_INSTEAD_OF_INTERSECT"
        logging = "EVALUATEANDLOG_SHOULD_NOT_BE_USED_IN_PRODUCTION_MODELS"
        variants = (
            ("Actual Intersect", "CALCULATE([Total Amount], INTERSECT(VALUES(Sales[CustomerKey]), VALUES(Customer[CustomerKey])))"),
            ("Use Treatas", "CALCULATE([Total Amount], TREATAS(VALUES(Customer[CustomerKey]), Sales[CustomerKey]))"),
            ("Plain Amount", "[Total Amount]"),
            ("Literal Intersect", '"INTERSECT(VALUES(Sales[CustomerKey]), VALUES(Customer[CustomerKey]))"'),
            ("Literal Log", '"EVALUATEANDLOG([Total Amount])"'),
        )
        sales = os.path.join(self.project.model_dir, "definition", "tables", "Sales.tmdl")
        added = "".join(meas(f"'{name}'", expr) for name, expr in variants)
        write(sales, SALES.replace("\tpartition Sales", added + "\tpartition Sales", 1))
        mirror.pull(self.ws, self.project)
        out = bpa.run(self.ws, self.project, scope="model")
        self.assertTrue(has(out, treatas, "[Actual Intersect]"))
        self.assertTrue(has(out, logging, "[Log Amount]"))
        for name in ("Use Treatas", "Literal Intersect"):
            self.assertFalse(has(out, treatas, f"[{name}]"), name)
        for name in ("Plain Amount", "Literal Log"):
            self.assertFalse(has(out, logging, f"[{name}]"), name)

    # PKG-T4-03 T16-6
    def test_report_level_measure_rule_ignores_model_measure_bindings(self):
        rule = "AVOID_REPORT_LEVEL_MEASURES"
        os.remove(os.path.join(self.project.report_dir, "definition", "reportExtensions.json"))
        os.unlink(os.path.join(self.project.report_dir, "definition", "pages", "p_over",
                               "visuals", "v_rmeasure", "visual.json"))
        mirror.pull(self.ws, self.project)
        report = bpa.run(self.ws, self.project, scope="report")
        self.assertEqual(hits(report, rule), [])

    # PKG-T4-03 T16-6
    def test_report_count_rules_at_below_and_above_limit(self):
        definition = os.path.join(self.project.report_dir, "definition")
        busy = os.path.join(definition, "pages", "p_busy", "visuals")
        bookmarks = os.path.join(definition, "bookmarks")
        # Observable counts on untouched fixture targets. Vary their limits
        # with an overlay, including Advanced's default of 3 lowered to 2.
        overlay_targets = {
            "REDUCE_PAGES": (7, None),
            "REDUCE_OBJECTS_WITHIN_VISUALS": (7, "v_col"),
            "REDUCE_TOPN_FILTERS": (3, "p_over"),
            "REDUCE_ADVANCED_FILTERS": (3, "p_over"),
            "REDUCE_MEASURE_FILTERS": (3, "p_over"),
        }
        # Drive these two through their default limits using actual objects.
        shutil.rmtree(busy)
        for delta in (-1, 0, 1):
            with self.subTest(delta=delta):
                for index in range(20 + delta):
                    vid = f"boundary{index:02d}"
                    wjson(os.path.join(busy, vid, "visual.json"), visual(vid, "textbox"))
                names = list(BOOKMARKS)
                for index in range(25 + delta - len(BOOKMARKS)):
                    bid = f"bm_boundary{index:02d}"
                    names.append(bid)
                    wjson(os.path.join(bookmarks, f"{bid}.bookmark.json"),
                          {"$schema": SCHEMA_B, "name": bid, "displayName": bid,
                           "explorationState": {"version": "1.3", "activeSection": "p_over"}})
                wjson(os.path.join(bookmarks, "bookmarks.json"), {"items": [{"name": bid} for bid in names]})
                mirror.pull(self.ws, self.project)
                overlay = json.dumps({"thresholds": {rule: count - delta
                                                      for rule, (count, _target) in overlay_targets.items()}})
                out = bpa.run(self.ws, self.project, scope="report", rules_path=overlay)
                targets = {rule: target for rule, (_count, target) in overlay_targets.items()}
                targets.update(REDUCE_VISUALS_ON_PAGE="p_busy", REDUCE_BOOKMARKS=None)
                for rule, target in targets.items():
                    with self.subTest(rule=rule):
                        findings = [hit for hit in hits(out, rule) if target is None or hit.get("id") == target]
                        self.assertEqual([hit["excess"] for hit in findings], [1] if delta == 1 else [])


if __name__ == "__main__":
    status = main()
    if status == 0:
        test_main_isolates_analysis_failure()
        test_table_lineage_tag_is_stable_across_hash_seeds()
        test_secret_scan_names_each_project_and_options()
        coverage = unittest.defaultTestLoader.loadTestsFromTestCase(BpaCoverageTests)
        status = int(not unittest.TextTestRunner().run(coverage).wasSuccessful())
    sys.exit(status)
