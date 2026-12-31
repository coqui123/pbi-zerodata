"""`pbz audit`: efficiency and consolidation findings on the synthetic parity project with planted patterns,
bucketed evidence (index buckets, memory bands), baselines, waivers and the CI gate.

Run: python tests/test_audit.py
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import audit, common, dpapi, index_store, mirror, policy  # noqa: E402
from pbz.common import PbzError  # noqa: E402

T = "\t"
SALES_EXTRA = """
\tmeasure 'Iter Call' = SUMX(Sales, [Total Sales])
\t\tlineageTag: 20000000-0000-0000-0000-000000000001

\tmeasure 'Inner X' = SUMX(Sales, Sales[Amount] * 2)
\t\tlineageTag: 20000000-0000-0000-0000-000000000002

\tmeasure 'Nested Iter' = SUMX(Sales, [Inner X])
\t\tlineageTag: 20000000-0000-0000-0000-000000000003

\tmeasure 'Summ Ext' = SUMX(SUMMARIZE(Sales, Sales[CustomerKey], "Amt", SUM(Sales[Amount])), [Amt])
\t\tlineageTag: 20000000-0000-0000-0000-000000000004

\tmeasure 'Line Total' = SUM(Sales[Line Amount])
\t\tlineageTag: 20000000-0000-0000-0000-000000000005

\tmeasure 'Seg A' = CALCULATE([Total Sales], Customer[Segment] = "A")
\t\tlineageTag: 20000000-0000-0000-0000-000000000006

\tmeasure 'Seg B' = CALCULATE([Total Sales], Customer[Segment] = "B")
\t\tlineageTag: 20000000-0000-0000-0000-000000000007

\tmeasure 'Seg C' = CALCULATE([Total Sales], Customer[Segment] = "C")
\t\tlineageTag: 20000000-0000-0000-0000-000000000008

\tmeasure 'Big Cust' = CALCULATE(DISTINCTCOUNT(Sales[CustomerKey]), Sales[Amount] > 100)
\t\tlineageTag: 20000000-0000-0000-0000-000000000009

\tmeasure 'Big Dates' = CALCULATE(DISTINCTCOUNT(Sales[DateKey]), Sales[Amount] > 100)
\t\tlineageTag: 20000000-0000-0000-0000-000000000010

\tmeasure 'Big Ship' = CALCULATE(DISTINCTCOUNT(Sales[ShipDateKey]), Sales[Amount] > 100)
\t\tlineageTag: 20000000-0000-0000-0000-000000000011

\tmeasure 'Share 1' = DIVIDE(CALCULATE(SUM(Sales[Amount]), Customer[Segment] = "A"), CALCULATE(SUM(Sales[Amount]), ALL(Customer))) * 100
\t\tlineageTag: 20000000-0000-0000-0000-000000000012

\tmeasure 'Share 2' = DIVIDE(CALCULATE(SUM(Sales[Amount]), Customer[Segment] = "A"), CALCULATE(SUM(Sales[Amount]), ALL(Customer))) + 1
\t\tlineageTag: 20000000-0000-0000-0000-000000000013

\tmeasure 'Share 3' = IF(DIVIDE(CALCULATE(SUM(Sales[Amount]), Customer[Segment] = "A"), CALCULATE(SUM(Sales[Amount]), ALL(Customer))) > 0.5, 1, 0)
\t\tlineageTag: 20000000-0000-0000-0000-000000000014

\tmeasure 'Total Sales YTD' = CALCULATE([Total Sales], DATESYTD('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000030

\tmeasure 'Inner X YTD' = CALCULATE([Inner X], DATESYTD('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000031

\tmeasure 'Line Total YTD' = CALCULATE([Line Total], DATESYTD('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000032

\tmeasure 'Total Sales PY' = CALCULATE([Total Sales], SAMEPERIODLASTYEAR('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000033

\tmeasure 'Inner X PY' = CALCULATE([Inner X], SAMEPERIODLASTYEAR('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000034

\tmeasure 'Line Total PY' = CALCULATE([Line Total], SAMEPERIODLASTYEAR('Date'[Date]))
\t\tlineageTag: 20000000-0000-0000-0000-000000000035

\tcolumn 'Line Amount' = Sales[Amount] * 2
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000020
\t\tsummarizeBy: sum

\tcolumn 'Cust Segment' = RELATED(Customer[Segment])
\t\tdataType: string
\t\tlineageTag: 20000000-0000-0000-0000-000000000021
\t\tsummarizeBy: none

\tcolumn 'Amount Copy' = [Amount]
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000022
\t\tsummarizeBy: sum

\tcolumn 'Region Upper' = UPPER([Region])
\t\tdataType: string
\t\tlineageTag: 20000000-0000-0000-0000-000000000023
\t\tsummarizeBy: none
"""


def m_table(name: str, tag: str, steps: str, mode: str = "import", col: str = "Region", dtype: str = "string") -> str:
    body = "\n".join("\t\t\t\t" + ln for ln in steps.strip("\n").splitlines())
    return (f"table '{name}'\n\tlineageTag: {tag}\n\n\tcolumn {col}\n\t\tdataType: {dtype}\n"
            f"\t\tlineageTag: {tag[:-2]}99\n\t\tsummarizeBy: none\n\t\tsourceColumn: {col}\n\n"
            f"\tpartition '{name}' = m\n\t\tmode: {mode}\n\t\tsource =\n{body}\n")


REGION_STEPS = """let
    Source = Csv.Document(File.Contents("C:/data/regions.csv")),
    Promoted = Table.PromoteHeaders(Source),
    Typed = Table.TransformColumnTypes(Promoted, {{"Region", type text}})
in
    Typed"""
BUFFER_STEPS = """let
    Source = Csv.Document(File.Contents("C:/data/other.csv")),
    Buffered = Table.Buffer(Source),
    Filtered = Table.SelectRows(Buffered, each [Region] <> null)
in
    Filtered"""
DQ_STEPS = """let
    Source = Sql.Database("srv", "db"),
    Facts = Source{[Schema="dbo",Item="Facts"]}[Data]
in
    Facts"""
SHIP_CAL = """table 'Ship Calendar'
\tlineageTag: 20000000-0000-0000-0000-000000000300

\tcolumn Date
\t\tdataType: dateTime
\t\tlineageTag: 20000000-0000-0000-0000-000000000301
\t\tsummarizeBy: none
\t\tsourceColumn: [Date]

\tpartition 'Ship Calendar' = calculated
\t\tmode: import
\t\tsource = CALENDAR(DATE(2024, 1, 1), DATE(2024, 12, 31))
"""


MEM = {"tables": [{"name": "Sales", "size_band": "100-1000 MiB", "share_band": ">=20%", "columns": [
    {"name": "Comment", "size_band": "100-1000 MiB", "share_band": ">=20%", "dictionary_heavy": True, "long_text": True},
    {"name": "DueDateKey", "size_band": "10-100 MiB", "share_band": "5-20%", "time_part": True},
    {"name": "Amount", "size_band": "1-10 MiB", "share_band": "1-5%", "fractional": False},
    {"name": "Region", "size_band": "10-100 MiB", "share_band": "1-5%", "dictionary_heavy": True}]}]}
ITER_CALL = "\tmeasure 'Iter Call' = SUMX(Sales, [Total Sales])\n\t\tlineageTag: 20000000-0000-0000-0000-000000000001\n"
ITER_CALL_2 = ("\n\tmeasure 'Iter Call 2' = SUMX(Sales, [Total Sales] + 1)\n"
               "\t\tlineageTag: 20000000-0000-0000-0000-000000000040\n")
TOUCH = "\n\tmeasure 'Touch' = 1\n\t\tlineageTag: 20000000-0000-0000-0000-000000000041\n"


def rules_of(res):
    return {(f["rule"], f["object"]) for f in res["findings"]}


def find(res, rule, obj=None):
    return [f for f in res["findings"] if f["rule"] == rule and (obj is None or obj in f["object"])]


def _iter_entry(entries):
    return [x for x in entries if x["rule"] == "ITERATOR_MEASURE_CALL" and x["object"] == "[Iter Call]"]


class AuditTests(test_parity.CheckCase):
    """Every test plants the audit patterns on a fresh pulled copy of the parity
    project, then rebuilds the earlier-stage state (index buckets, mirror
    edits, baseline b1) that its stage of the old main() ran on."""

    def setUp(self):
        super().setUp()
        tmp = tempfile.mkdtemp(prefix="pbzaudit-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = os.path.join(tmp, "ws")
        test_parity.build(root)
        ws = self.ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = self.project = ws.project()
        mirror.pull(ws, project)
        mdef = self.mdef = os.path.join(project.mirror_model, "definition")
        tdir = os.path.join(mdef, "tables")
        self.append("tables/Sales.tmdl", SALES_EXTRA)
        common.write_text(os.path.join(tdir, "Region A.tmdl"), m_table("Region A", "20000000-0000-0000-0000-000000000100", REGION_STEPS), b"")
        common.write_text(os.path.join(tdir, "Region B.tmdl"), m_table("Region B", "20000000-0000-0000-0000-000000000200", REGION_STEPS), b"")
        common.write_text(os.path.join(tdir, "Buffered.tmdl"), m_table("Buffered", "20000000-0000-0000-0000-000000000400", BUFFER_STEPS), b"")
        common.write_text(os.path.join(tdir, "DQ Facts.tmdl"), m_table("DQ Facts", "20000000-0000-0000-0000-000000000500", DQ_STEPS,
                                                                       mode="directQuery", col="CustomerKey", dtype="int64"), b"")
        common.write_text(os.path.join(tdir, "Ship Calendar.tmdl"), SHIP_CAL, b"")
        rel_path = os.path.join(mdef, "relationships.tmdl")
        rels, bom = common.read_text(rel_path)
        rels = rels.replace("relationship r1\n", "relationship r1\n\tcrossFilteringBehavior: bothDirections\n", 1)
        rels = rels.rstrip("\n") + "\n\nrelationship r9\n\tfromColumn: 'DQ Facts'.CustomerKey\n\ttoColumn: Customer.CustomerKey\n"
        common.write_text(rel_path, rels, bom)

    # ---------------------------------------------------------------- helpers and stage prerequisites
    def append(self, rel, text):
        path = os.path.join(self.mdef, *rel.split("/"))
        old, bom = common.read_text(path) if os.path.exists(path) else ("", b"")
        common.write_text(path, old.rstrip("\n") + "\n" + text, bom)

    def find_one(self, res, rule, obj=None):
        hits = find(res, rule, obj)
        self.assertTrue(hits, f"no {rule} finding{'' if obj is None else ' on ' + obj}: {sorted(rules_of(res))}")
        return hits[0]

    def strict_disclosure(self):
        """Switch the policy to strict disclosure; the loaded policy is saved back when the test ends."""
        pol = policy.load(self.ws)
        self.addCleanup(policy.save, self.ws, pol)
        policy.save(self.ws, dict(pol, disclosure="strict"))

    def publish_index(self):
        ws, project = self.ws, self.project
        os.makedirs(ws.private, exist_ok=True)
        with open(os.path.join(ws.private, "index-summary.json"), "w", encoding="utf-8") as f:
            json.dump({"project": project.name, "tables": [{"table": "Sales", "rows_bucket": "10k+",
                                   "columns": [{"column": "Amount Copy", "card_bucket": "10k+"}]},
                                  {"table": "Customer", "rows_bucket": "1k-9k",
                                   "columns": [{"column": "CustomerKey", "card_bucket": "10k+"}]}]}, f)
        with open(os.path.join(ws.private, "index.json"), "w", encoding="utf-8") as f:
            json.dump({"columns": {}}, f)
        dpapi.write_protected(os.path.join(ws.private, "categories.bin"), b"{}")
        with open(os.path.join(ws.private, "index-summary.json"), encoding="utf-8") as f:
            index_store.publish(ws.private, project.name, json.load(f))

    def baseline_stage(self):
        """State the baseline stage ran on: index published, the 'Touch' mirror edit made."""
        self.publish_index()
        self.append("tables/Sales.tmdl", TOUCH)

    def save_b1(self):
        base = audit.run(self.ws, self.project, save_baseline="b1")
        self.assertEqual(base.get("baseline_saved"), "b1", "prerequisite: baseline b1 was not saved")
        return base

    def remove_iter_call(self):
        path = os.path.join(self.mdef, "tables", "Sales.tmdl")
        text, bom = common.read_text(path)
        self.assertIn(ITER_CALL, text, "prerequisite: [Iter Call] is not in the mirror")
        common.write_text(path, text.replace(ITER_CALL, ""), bom)

    # ---------------------------------------------------------------- static only
    def test_static_rule_hits(self):
        r = audit.run(self.ws, self.project)
        got = rules_of(r)
        for rule, obj in [("ITERATOR_MEASURE_CALL", "[Iter Call]"), ("NESTED_ITERATOR", "[Nested Iter]"),
                          ("SUMMARIZE_EXTENSION_COLUMNS", "[Summ Ext]"), ("CALC_COLUMN_AS_MEASURE", "'Sales'[Line Amount]"),
                          ("RELATED_COPY_COLUMN", "'Sales'[Cust Segment]"), ("COPY_COLUMN", "'Sales'[Amount Copy]"),
                          ("CALC_COLUMN_UPSTREAM", "'Sales'[Region Upper]"), ("MIXED_STORAGE_DIMENSION", "Customer"),
                          ("M_BUFFER_BEFORE_FILTER", "Buffered"), ("DUPLICATE_TABLE", "Region A, Region B"),
                          ("M_SHARED_STEPS", "Region A, Region B"), ("DUPLICATE_MEASURE", "[Total Sales], [Sales Copy]")]:
            self.check((rule, obj) in got, f"{rule} on {obj} missing: {sorted(x for x in got if x[0] == rule)}")

    def test_static_rule_families(self):
        check = self.check
        r = audit.run(self.ws, self.project)
        filtered = self.find_one(r, "FILTERED_FAMILY")
        check(set(filtered["members"]) == {"[Seg A]", "[Seg B]", "[Seg C]"},
              f"filtered family: {find(r, 'FILTERED_FAMILY')}")
        parameterized = self.find_one(r, "PARAMETERIZED_FAMILY")
        check(set(parameterized["members"])
              == {"[Big Cust]", "[Big Dates]", "[Big Ship]"}, f"parameterized family: {find(r, 'PARAMETERIZED_FAMILY')}")
        sub = find(r, "REPEATED_SUBEXPRESSION")
        check(any(set(f["members"]) == {"[Share 1]", "[Share 2]", "[Share 3]"} for f in sub)
              and len([f for f in sub if set(f["members"]) == {"[Share 1]", "[Share 2]", "[Share 3]"}]) == 1,
              f"repeated subexpression reported once at its largest span: {sub}")
        check(any("helper measure is safe" in f["message"] for f in sub if "[Share 1]" in f["members"]),
              "top-level subexpression: helper measure is safe")
        fam = find(r, "CALC_GROUP_FAMILY")
        check(len(fam) == 1 and len(fam[0]["members"]) == 6 and fam[0]["severity"] == "medium"
              and fam[0]["confidence"] == "high" and "--family " in fam[0]["fix"],
              f"calculation-group family (YTD, PY over three bases): {fam}")
        check(not any(set(f["members"]) & {"[Total Sales YTD]", "[Inner X PY]"} for f in find(r, "PARAMETERIZED_FAMILY")),
              "family members are not reported again as parameterized")

    def test_copy_column_exact_shape(self):
        self.append("tables/Sales.tmdl", """
\tcolumn Flag
\t\tdataType: boolean
\t\tlineageTag: 20000000-0000-0000-0000-000000000050
\t\tsummarizeBy: none
\t\tsourceColumn: Flag

\tcolumn 'Copy Paren' = ([Amount])
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000051
\t\tsummarizeBy: none

\tcolumn 'Copy Qual' = 'Sales'[Amount]
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000052
\t\tsummarizeBy: none

\tcolumn 'Copy Paren Qual' = ('Sales'[Amount])
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000053
\t\tsummarizeBy: none

\tcolumn 'Neg Amount' = -[Amount]
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000054
\t\tsummarizeBy: none

\tcolumn 'Pos Amount' = +[Amount]
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000055
\t\tsummarizeBy: none

\tcolumn 'Not Flag' = NOT [Flag]
\t\tdataType: boolean
\t\tlineageTag: 20000000-0000-0000-0000-000000000056
\t\tsummarizeBy: none

\tcolumn 'Neg Paren' = -([Amount])
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000057
\t\tsummarizeBy: none

\tcolumn 'Plus Zero' = [Amount] + 0
\t\tdataType: double
\t\tlineageTag: 20000000-0000-0000-0000-000000000058
\t\tsummarizeBy: none
""")
        r = audit.run(self.ws, self.project)
        got = {obj for rule, obj in rules_of(r) if rule == "COPY_COLUMN"}
        # A-audit-5 signed/NOT forms are not pure copies.
        self.assertEqual(got, {"'Sales'[Amount Copy]", "'Sales'[Copy Paren]",
                               "'Sales'[Copy Qual]", "'Sales'[Copy Paren Qual]"})

    def test_static_design_rules(self):
        check = self.check
        r = audit.run(self.ws, self.project)
        check(find(r, "UNFOLDERED_MEASURES", "Sales") and not find(r, "MEASURES_SCATTERED"),
              "design: Sales has more than 10 loose measures; measures live in too few tables to be scattered")
        dates = self.find_one(r, "MULTIPLE_DATE_TABLES")
        check(set(dates["members"]) == {"Date", "Ship Calendar"}, f"date tables: {dates}")

    def test_static_bucket_rules_silent_without_evidence(self):
        check = self.check
        r = audit.run(self.ws, self.project)
        check(not find(r, "HIGH_CARDINALITY_BIDIRECTIONAL") and not find(r, "UNUSED_HIGH_CARDINALITY")
              and not find(r, "MEMORY_HOTSPOT"), "bucket rules stay silent without evidence")
        cov = {c["rule"]: c["status"] for c in r.get("coverage", [])}
        check(cov.get("MEMORY_HOTSPOT", "").startswith("skipped") and "pbz index" in cov.get("HIGH_CARDINALITY_BIDIRECTIONAL", ""),
              f"coverage names the missing evidence: {cov}")
        check(r["evidence"] == {"static": True, "index": False, "memory": "none"}, f"evidence: {r['evidence']}")

    def test_iterator_without_index_is_low_severity(self):
        r = audit.run(self.ws, self.project)
        it = self.find_one(r, "ITERATOR_MEASURE_CALL", "[Iter Call]")
        self.check(it["severity"] == "low" and "rows unknown" in it["evidence"][0], f"no buckets, low severity: {it}")

    def test_iterator_without_index_strict_reports_unknown_rows(self):
        self.strict_disclosure()
        no_index_strict = audit.run(self.ws, self.project, rules=["ITERATOR_MEASURE_CALL", "NESTED_ITERATOR"])
        self.check(rules_of(no_index_strict) == {("ITERATOR_MEASURE_CALL", "[Iter Call]"), ("NESTED_ITERATOR", "[Nested Iter]")},
                   f"strict no-index iterator identities: {rules_of(no_index_strict)}")
        for finding in no_index_strict["findings"]:
            self.check(finding["evidence"] == ["static (rows unknown: run pbz index)"],
                       f"strict iterator without an index reports unknown rows: {finding}")

    def test_static_nested_iterator_and_calc_column_messages(self):
        check = self.check
        r = audit.run(self.ws, self.project)
        nest = self.find_one(r, "NESTED_ITERATOR", "[Nested Iter]")
        check("via [Inner X]" in nest["message"], f"nested through a measure: {nest}")
        calc = self.find_one(r, "CALC_COLUMN_AS_MEASURE")
        check(calc["members"] == ["[Line Total]"] and "SUMX('Sales'" in calc["message"], f"calc column as measure: {calc}")

    def test_static_fingerprints_and_no_literals(self):
        check = self.check
        r = audit.run(self.ws, self.project)
        check(all(f["id"].startswith("a") and len(f["id"]) == 12 for f in r["findings"]), "fingerprints")
        check(len({f["id"] for f in r["findings"]}) == len(r["findings"]), "fingerprints unique")
        blob = json.dumps(r)
        check("Jane Doe" not in blob and "regions.csv" not in blob and "srv" not in blob,
              "audit output carries names only, no literals")

    def test_rule_and_category_filters(self):
        ws, project, check = self.ws, self.project, self.check
        only = audit.run(ws, project, category="consolidation")
        check(only["findings"] and all(f["category"] == "consolidation" for f in only["findings"]), "category filter")
        one = audit.run(ws, project, rules=["COPY_COLUMN"])
        check({f["rule"] for f in one["findings"]} == {"COPY_COLUMN"}, "rule filter")

    def test_rule_unknown_is_refused(self):
        check = self.check
        try:
            audit.run(self.ws, self.project, rules=["NOPE"])
            check(False, "unknown rule should fail")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"unknown rule: {e.code}")

    def test_rule_full_coverage_list(self):
        full = audit.run(self.ws, self.project, coverage=True)
        self.check(len(full["coverage"]) == len(audit.RULES) and all("source" in c for c in full["coverage"]), "full coverage list")

    # ---------------------------------------------------------------- index buckets
    def test_index_bucket_evidence_raises_severity(self):
        check = self.check
        self.publish_index()
        r = audit.run(self.ws, self.project)
        it = self.find_one(r, "ITERATOR_MEASURE_CALL", "[Iter Call]")
        check(it["severity"] == "medium" and it["evidence"] == ["rows: 10k+ (index)"], f"row bucket raises severity: {it}")
        check(find(r, "HIGH_CARDINALITY_BIDIRECTIONAL"), "bidirectional relationship on a 10k+ key")
        check(find(r, "UNUSED_HIGH_CARDINALITY", "'Sales'[Amount Copy]"), "unused high-cardinality column")
        check(r["evidence"]["index"] is True, "index evidence flagged")

    def test_index_bucket_strict_disclosure_withholds_bands(self):
        ws, project, check = self.ws, self.project, self.check
        self.publish_index()
        r = audit.run(ws, project)
        shape_findings = {(f["rule"], f["object"]): f for f in r["findings"]}
        self.strict_disclosure()
        strict = audit.run(ws, project)
        strict_findings = {(f["rule"], f["object"]): f for f in strict["findings"]}
        check({k: f["severity"] for k, f in shape_findings.items()}
              == {k: f["severity"] for k, f in strict_findings.items()},
              "same populated generation has identical severity under shape and strict")
        for rule in ("NESTED_ITERATOR", "ITERATOR_MEASURE_CALL", "HIGH_CARDINALITY_BIDIRECTIONAL", "UNUSED_HIGH_CARDINALITY"):
            check(bool(find(strict, rule)), f"strict retains band-driven rule {rule}")
        check({("NESTED_ITERATOR", "[Nested Iter]"), ("ITERATOR_MEASURE_CALL", "[Iter Call]")} <= rules_of(strict),
              f"strict iterator identities: {rules_of(strict)}")
        band_rules = ("NESTED_ITERATOR", "ITERATOR_MEASURE_CALL", "HIGH_CARDINALITY_BIDIRECTIONAL",
                      "UNUSED_HIGH_CARDINALITY")
        for rule in band_rules:
            for finding in find(strict, rule):
                rendered = json.dumps({key: finding.get(key) for key in ("message", "evidence", "fix", "verify")})
                check(all(band not in rendered for band in ("10k+", "1k-9k", "(index)")),
                      f"strict complete finding withholds stored bands: {rendered}")
                if rule in ("NESTED_ITERATOR", "ITERATOR_MEASURE_CALL"):
                    check("run pbz index" not in rendered and "rows withheld: strict disclosure" in rendered,
                          f"indexed strict iterator explains withheld rows: {rendered}")
        check("10k+" in json.dumps(find(r, "HIGH_CARDINALITY_BIDIRECTIONAL")),
              "shape bidirectional finding retains band text")
        check("10k+" not in json.dumps([f["evidence"] for f in strict["findings"]]),
              "strict evidence withholds index bands")

    # ---------------------------------------------------------------- memory bands (ran after the index stage)
    def test_memory_band_rules(self):
        check = self.check
        self.publish_index()
        with mock.patch.object(audit, "_memory", lambda ws_, project_: dict(MEM, stale=False)):
            r = audit.run(self.ws, self.project)
        for rule, obj in [("MEMORY_HOTSPOT", "'Sales'[Comment]"), ("LONG_TEXT", "'Sales'[Comment]"),
                          ("MEMORY_HOTSPOT", "'Sales'[DueDateKey]"), ("DATETIME_TIME_PART", "'Sales'[DueDateKey]"),
                          ("DOUBLE_WITHOUT_FRACTIONS", "'Sales'[Amount]"), ("DICTIONARY_HEAVY", "'Sales'[Region]")]:
            check((rule, obj) in rules_of(r), f"memory rule {rule} on {obj}")
        check(not find(r, "DICTIONARY_HEAVY", "'Sales'[Comment]"), "hotspot not repeated as dictionary-heavy")
        check(r["evidence"]["memory"] == "fresh" and r["findings"][0]["severity"] == "high", "memory evidence sorts first")

    def test_memory_band_variants(self):
        check = self.check
        self.publish_index()
        # a tiny model under shape policy: shares say nothing worth fixing; a bandless DueDateKey under strict and
        # then shape policy: no bands either way, the time-part predicate still counts, and the policy shows on
        # the index evidence of UNUSED_HIGH_CARDINALITY (distinct bucket under shape only)
        tiny = {"model": {"size_band": "1-10 MiB"}, "tables": [{"name": "Sales", "columns": [
            {"name": "Comment", "size_band": "1-10 MiB", "share_band": ">=20%", "dictionary_heavy": True}]}]}
        bandless = {"tables": [{"name": "Sales", "columns": [{"name": "DueDateKey", "dictionary_heavy": False, "time_part": True}]}]}
        pol = policy.load(self.ws)
        try:
            for disclosure, variant, want, unwanted in [
                    ("shape", tiny, [("UNUSED_HIGH_CARDINALITY", "'Sales'[Amount Copy]")],
                     [("MEMORY_HOTSPOT", None), ("UNUSED_HIGH_CARDINALITY", "'Sales'[Comment]")]),
                    ("strict", bandless, [("DATETIME_TIME_PART", "'Sales'[DueDateKey]")], [("MEMORY_HOTSPOT", None)]),
                    ("shape", bandless, [("DATETIME_TIME_PART", "'Sales'[DueDateKey]")], [("MEMORY_HOTSPOT", None)])]:
                with self.subTest(variant=sorted(variant), disclosure=disclosure):
                    policy.save(self.ws, dict(pol, disclosure=disclosure))
                    with mock.patch.object(audit, "_memory", lambda ws_, project_, v=variant: dict(v, stale=False)):
                        rv = audit.run(self.ws, self.project)
                    got = rules_of(rv)
                    check(all(w in got for w in want)
                          and not any(find(rv, rule) if obj is None else (rule, obj) in got for rule, obj in unwanted),
                          f"memory variant {sorted(variant)} ({disclosure}): {[(f['rule'], f['object']) for f in rv['findings'] if 'memory' in str(f['evidence'])]}")
                    if ("DATETIME_TIME_PART", "'Sales'[DueDateKey]") in want:
                        tp = self.find_one(rv, "DATETIME_TIME_PART", "'Sales'[DueDateKey]")
                        copy = self.find_one(rv, "UNUSED_HIGH_CARDINALITY", "'Sales'[Amount Copy]")
                        if disclosure == "strict":
                            check(tp["severity"] == "low" and "withheld" in tp["evidence"][0], f"strict bands withheld: {tp}")
                            check(not any("10k+" in e or "(index)" in e for e in copy["evidence"]),
                                  f"strict policy withholds the distinct bucket: {copy['evidence']}")
                        else:
                            check(tp["severity"] == "low" and "predicate: time part present" in tp["evidence"]
                                  and not any("MiB" in e or "10k+" in e for e in tp["evidence"]),
                                  f"shape predicate counts without band values: {tp}")
                            check("distinct: 10k+ (index)" in copy["evidence"],
                                  f"shape policy keeps the distinct bucket: {copy['evidence']}")
        finally:
            policy.save(self.ws, pol)

    def test_memory_saved_file_fresh_until_mirror_edit(self):
        ws, project, check = self.ws, self.project, self.check
        self.publish_index()
        # the saved file of `pbz audit memory`: fresh until the mirror changes
        from pbz import evidence
        saved = {"verb": "memory", "project": project.name, "saved_at": "2026-11-05T00:00:00",
                 "mirror_rev": evidence.mirror_rev(ws, project), "disclosure": "shape",
                 "model": {"size_band": "100-1000 MiB"}, "tables": [],
                 "relationships": [{"name": "r1", "from": "Sales[CustomerKey]", "to": "Customer[CustomerKey]",
                                    "size_band": "10-100 MiB"}],
                 "auto_datetime": {"size_band": "10-100 MiB", "share_band": "5-20%"}, "coverage": "FULL", "predicates": "DONE"}
        mem_file = os.path.join(ws.pbz_dir, "memory.json")
        os.makedirs(ws.pbz_dir, exist_ok=True)
        with open(mem_file, "w", encoding="utf-8") as f:
            json.dump(saved, f)
        r = audit.run(ws, project)
        auto_datetime = self.find_one(r, "AUTO_DATETIME_STORAGE")
        check(r["evidence"]["memory"] == "fresh" and find(r, "LARGE_RELATIONSHIP", "Sales[CustomerKey]")
              and auto_datetime["severity"] == "medium",
              f"saved memory bands: {r['evidence']} {[f['rule'] for f in r['findings'] if 'memory' in str(f['evidence'])]}")
        self.append("tables/Sales.tmdl", TOUCH)
        r = audit.run(ws, project)
        check(r["evidence"]["memory"] == "stale" and any("stale" in c["status"] for c in r.get("coverage", [])),
              f"mirror edit marks bands stale: {r['evidence']}")

    # ---------------------------------------------------------------- baselines, waivers, gate
    def test_baseline_saved_holds_names_only(self):
        ws, check = self.ws, self.check
        self.baseline_stage()
        base = audit.run(ws, self.project, save_baseline="b1")
        check(base.get("baseline_saved") == "b1" and os.path.isfile(os.path.join(ws.pbz_dir, "audit", "baselines", "b1.json")),
              "baseline saved")
        with open(os.path.join(ws.pbz_dir, "audit", "baselines", "b1.json"), encoding="utf-8") as handle:
            saved = handle.read()
        check("Jane Doe" not in saved and "SUMX" not in saved, "baseline holds fingerprints and names only")

    def test_filtered_audit_step_selection(self):
        self.save_b1()
        steps = ("iterators", "summarize", "calc_columns", "relationships", "memory", "unused_columns",
                 "power_query", "duplicates_and_families", "subexpressions", "tables", "design")
        for options, expected in (
            ({"rules": ["REPEATED_SUBEXPRESSION"]}, ("subexpressions",)),
            ({"category": "design"}, ("design",)),
            ({"rules": ["REPEATED_SUBEXPRESSION"], "since": "b1"}, steps),
        ):
            with self.subTest(options=options), ExitStack() as stack:
                calls = {name: stack.enter_context(mock.patch.object(audit.Audit, name)) for name in steps}
                audit.run(self.ws, self.project, **options)
                self.assertEqual({name: call.call_count for name, call in calls.items() if call.called},
                                 dict.fromkeys(expected, 1), "A-audit-2")

    def test_baseline_filtered_audit_keeps_present_finding_unresolved(self):
        # A-audit-1: a filter must not make a still-produced baseline finding look resolved
        self.baseline_stage()
        self.save_b1()
        for label, kw in [("rule filter", {"rules": ["NESTED_ITERATOR"]}),
                          ("severity filter", {"min_severity": "high"}),
                          ("category filter", {"category": "design"})]:
            with self.subTest(label=label):
                r = audit.run(self.ws, self.project, since="b1", **kw)
                self.check(not _iter_entry(r["baseline"]["resolved"]) and not _iter_entry(r["baseline"].get("not_rechecked", [])),
                           f"filtered audit ({label}): present-but-filtered baseline finding is not resolved: {r['baseline']}")

    def test_baseline_new_finding_waiver_gate_and_resolution(self):
        """Ordered: save b1, add a finding, the gate fails, waive it, the gate
        passes, bad waivers are refused, the original finding resolves, unwaive."""
        ws, project, check = self.ws, self.project, self.check
        self.baseline_stage()
        self.save_b1()
        self.append("tables/Sales.tmdl", ITER_CALL_2)
        r = audit.run(ws, project, since="b1", fail_on="new")
        new = [f for f in r["findings"] if f.get("status") == "new"]
        check(r["gate"] == "FAIL" and r["baseline"]["new"] == 1 and len(new) == 1 and new[0]["object"] == "[Iter Call 2]",
              f"one new finding fails the gate: {r.get('baseline')} {[f['object'] for f in new]}")
        self.assertTrue(new, "prerequisite: no new finding to waive")
        w = audit.waive(ws, project, new[0]["id"], "accepted until the rewrite", expires="2099-01-01")
        check(w["result"] == "WAIVED", f"waive: {w}")
        r = audit.run(ws, project, since="b1", fail_on="new")
        check(r["gate"] == "PASS" and r["summary"]["waived"] == 1 and r["waived"][0]["id"] == new[0]["id"],
              f"waived finding passes the gate: {r.get('gate')} {r.get('waived')}")
        for args, code in [((new[0]["id"], ""), "BAD_REQUEST"), (("a00000000000", "x"), "NOT_FOUND")]:
            try:
                audit.waive(ws, project, *args)
                check(False, f"waive {args} should fail")
            except PbzError as e:
                check(e.code == code, f"waive {args}: {e.code}")
        try:
            audit.waive(ws, project, new[0]["id"], "x", expires="next week")
            check(False, "bad expiry should fail")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"bad expiry: {e.code}")
        self.remove_iter_call()
        r = audit.run(ws, project, since="b1")
        check(any(x["rule"] == "ITERATOR_MEASURE_CALL" and x["object"] == "[Iter Call]" for x in r["baseline"]["resolved"]),
              f"resolved finding listed: {r['baseline']['resolved']}")
        r = audit.run(ws, project, since="b1", rules=["NESTED_ITERATOR"])
        check(any(x["rule"] == "ITERATOR_MEASURE_CALL" and x["object"] == "[Iter Call]" for x in r["baseline"]["resolved"]),
              f"filtered audit: removed baseline finding is still resolved: {r['baseline']['resolved']}")
        check(audit.waive(ws, project, new[0]["id"], None, remove=True)["result"] == "REMOVED", "unwaive")

    def test_gate_fail_on_new_needs_since(self):
        check = self.check
        self.baseline_stage()
        try:
            audit.run(self.ws, self.project, fail_on="new")
            check(False, "--fail-on new needs --since")
        except PbzError as e:
            check(e.code == "BAD_REQUEST", f"fail-on new without since: {e.code}")

    def test_gate_fail_on_high_passes_without_memory_evidence(self):
        # Same mirror as the end of the old baseline sequence: [Iter Call 2] added, [Iter Call] removed.
        self.baseline_stage()
        self.append("tables/Sales.tmdl", ITER_CALL_2)
        self.remove_iter_call()
        g = audit.run(self.ws, self.project, fail_on="high")
        self.check(g["gate"] == "PASS", f"no high findings without memory evidence: {g.get('gate_findings')}")


class NormStepsTests(unittest.TestCase):
    def test_case_distinct_steps_keep_distinct_indices(self):
        # A-audit-3: M identifiers are case-sensitive; Source and source are different steps.
        out = audit._norm_steps("let Source = 1, source = Source in source")
        self.assertEqual(out, ["1", "$0"])
        out = audit._norm_steps("let Source = 1, source = 2, x = Source + source in x")
        self.assertEqual(out, ["1", "2", "$0 + $1"])

    def test_quoted_and_plain_spellings_share_exact_key(self):
        out = audit._norm_steps('let #"Source" = 1, x = Source in x')
        self.assertEqual(out, ["1", "$0"])

    def test_differently_cased_reference_left_literal(self):
        out = audit._norm_steps("let Source = 1, x = SOURCE in x")
        self.assertEqual(out, ["1", "SOURCE"])


class BaselinePartsTests(unittest.TestCase):
    def test_exact_file_names(self):
        # A-audit-4: each baseline name gets its own file name, also on case-insensitive and Windows file systems.
        for name, want in [("abc-1_x", "abc-1_x.json"),  # guard: plain names keep their spelling
                           ("a/b", "a%2Fb.json"), ("", "%.json"), ("%", "%25.json"),
                           ("-x", "%2Dx.json"), ("_x", "%5Fx.json"), ("v1.2", "v1%2E2.json"),
                           ("Sales", "%53ales.json"), ("CON", "%43%4F%4E.json"), ("Con", "%43on.json"),
                           ("con", "%63on.json"), ("nul", "%6Eul.json"), ("prn", "%70rn.json"),
                           ("aux", "%61ux.json"), ("com0", "%63om0.json"), ("com1", "%63om1.json"),
                           ("lpt0", "%6Cpt0.json"), ("lpt9", "%6Cpt9.json"),
                           # guards: near-miss device names keep their spelling
                           ("console", "console.json"), ("com10", "com10.json"), ("con-1", "con-1.json"),
                           ("caf\u00e9", "caf%C3%A9.json"), ("a\\b", "a%5Cb.json"), ("..", "%2E%2E.json"),
                           ("\ud800", "%ED%A0%80.json")]:
            with self.subTest(name=name):
                self.assertEqual(audit._baseline_parts(name), ("audit", "baselines", want))

    def test_distinct_names_get_distinct_files(self):
        # compared case-folded: Windows and macOS file systems ignore case by default
        # the caf\u00e9 pair is a guard: base already keeps them distinct, exact row above is the red
        for a, b in [("a/b", "ab"), ("", "baseline"), ("Sales", "sales"), ("caf\u00e9", "cafe")]:
            with self.subTest(a=a, b=b):
                self.assertNotEqual(audit._baseline_parts(a)[2].casefold(), audit._baseline_parts(b)[2].casefold())

    def test_long_name_is_hashed(self):
        # exact digest of the UTF-8 surrogatepass bytes, not just the shape
        for name in ("A" * 300, "\ud800" + "A" * 100):
            with self.subTest(name=name[:8], length=len(name)):
                want = "%h" + hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest() + ".json"
                self.assertEqual(audit._baseline_parts(name), ("audit", "baselines", want))
        self.assertNotEqual(audit._baseline_parts("A" * 300)[2].casefold(),
                            audit._baseline_parts("A" * 301)[2].casefold())

    def test_encoded_length_boundary(self):
        # the limit counts the encoded component, not the input and not ".json"
        self.assertEqual(audit._baseline_parts("a" * 180)[2], "a" * 180 + ".json")  # guard
        with self.subTest(length=60):
            self.assertEqual(audit._baseline_parts("A" * 60)[2], "%41" * 60 + ".json")
        for name in ("a" * 181, "A" * 61):
            with self.subTest(length=len(name)):
                want = "%h" + hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest() + ".json"
                self.assertEqual(audit._baseline_parts(name)[2], want)


if __name__ == "__main__":
    unittest.main()
