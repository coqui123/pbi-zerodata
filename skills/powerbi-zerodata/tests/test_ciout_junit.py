"""Tests for PR 5: JUnit fingerprinting, versioning, legacy detection, and boundary conditions."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz import ciout, common  # noqa: E402


class CioutJUnitFingerprintingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = common.Workspace(self.tmp.name)
        os.makedirs(os.path.join(self.ws.root, ".pbz", "baselines"), exist_ok=True)

    def _sample_findings(self, count: int) -> list[dict]:
        return [
            {
                "rule": f"RULE_{i:04d}",
                "code": f"C_{i:04d}",
                "object": f"Table[Measure_{i:04d}]",
                "where": f"tables/Table_{i:04d}.tmdl",
                "severity": 2,
            }
            for i in range(count)
        ]

    def test_boundary_matrix_counts(self):
        """Mandatory boundary counts: 0, 1, 499, 500, 501, 502, 700."""
        cases = [
            (0, 1, 0, False, 0, 0),
            (1, 1, 1, False, 1, 0),
            (499, 499, 499, False, 499, 0),
            (500, 500, 500, False, 500, 0),
            (501, 501, 501, True, 500, 1),
            (502, 501, 501, True, 500, 2),
            (700, 501, 501, True, 500, 200),
        ]
        for count, exp_tests, exp_fails, exp_trunc, exp_emitted, exp_omitted in cases:
            with self.subTest(count=count):
                report_path = os.path.join(self.ws.root, f"report_{count}.xml")
                findings = self._sample_findings(count)
                ciout._write_report("junit", report_path, findings, self.ws.root)
                tree = ET.parse(report_path)
                root = tree.getroot()
                self.assertEqual(root.tag, "testsuite")
                self.assertEqual(root.get("tests"), str(exp_tests))
                self.assertEqual(root.get("failures"), str(exp_fails))

                testcases = root.findall("testcase")
                self.assertEqual(len(testcases), exp_tests)
                failures = root.findall("testcase/failure")
                self.assertEqual(len(failures), exp_fails)

                # Suite properties
                suite_props = {p.get("name"): p.get("value") for p in root.findall("properties/property")}
                self.assertEqual(suite_props.get("pbz.fingerprint_version"), "1")
                self.assertEqual(suite_props.get("pbz.truncated"), "true" if exp_trunc else "false")
                self.assertEqual(suite_props.get("pbz.total_findings"), str(count))
                self.assertEqual(suite_props.get("pbz.emitted_findings"), str(exp_emitted))
                self.assertEqual(suite_props.get("pbz.omitted_findings"), str(exp_omitted))

                # Sentinel check
                sentinels = [tc for tc in testcases if tc.get("name") == "pbz.truncated"]
                if exp_trunc:
                    self.assertEqual(len(sentinels), 1)
                    fail = sentinels[0].find("failure")
                    self.assertIsNotNone(fail)
                    self.assertEqual(fail.get("type"), "TRUNCATED")
                else:
                    self.assertEqual(len(sentinels), 0)

    def test_fingerprint_properties_in_junit(self):
        findings = self._sample_findings(5)
        report_path = os.path.join(self.ws.root, "report.xml")
        ciout._write_report("junit", report_path, findings, self.ws.root)
        tree = ET.parse(report_path)
        root = tree.getroot()

        pattern = re.compile(r"^v1:[0-9a-f]{64}\Z")
        for tc in root.findall("testcase"):
            fp_prop = tc.find("properties/property[@name='pbz.fingerprint']")
            self.assertIsNotNone(fp_prop, f"testcase {tc.get('name')} missing pbz.fingerprint")
            val = fp_prop.get("value")
            self.assertIsNotNone(pattern.fullmatch(val), f"invalid fingerprint format: {val}")

    def test_collision_resistance_beyond_300_and_pipe_injection(self):
        """Fixes 300-char truncation collisions and pipe delimiter collisions."""
        long_prefix = "A" * 320
        f1 = {"rule": "R", "code": "C", "object": long_prefix + "1", "where": "w"}
        f2 = {"rule": "R", "code": "C", "object": long_prefix + "2", "where": "w"}
        self.assertNotEqual(ciout._fp(f1), ciout._fp(f2))

        # Pipe injection
        f3 = {"rule": "a|b", "code": "c", "object": "o", "where": "w"}
        f4 = {"rule": "a", "code": "b|c", "object": "o", "where": "w"}
        self.assertNotEqual(ciout._fp(f3), ciout._fp(f4))

    def test_file_fallback_when_where_missing(self):
        """A missing where uses file. where wins when both are set."""
        left = {"rule": "R", "code": "C", "object": "O", "file": "tables/" + ("A" * 320) + ".tmdl"}
        right = {"rule": "R", "code": "C", "object": "O", "file": "tables/" + ("A" * 320) + "Z.tmdl"}
        self.assertNotEqual(ciout._fp(left), ciout._fp(right))
        via_where = {"rule": "R", "code": "C", "object": "O", "where": left["file"]}
        self.assertEqual(ciout._fp(left), ciout._fp(via_where))
        prefers_where = {"rule": "R", "code": "C", "object": "O", "where": left["file"], "file": "other.tmdl"}
        self.assertEqual(ciout._fp(prefers_where), ciout._fp(via_where))

    def test_golden_vector(self):
        """Pin canonical golden vector so fingerprint computation cannot drift."""
        finding = {
            "rule": "R",
            "code": "C",
            "object": "T[M]",
            "where": "tables/T.tmdl",
        }
        expected = "v1:d34ccbce7de762925f8ed2b412b0067e33b438e6897686a3eabafc3123806f8c"
        self.assertEqual(ciout._fp(finding), expected)

    def test_xml_safety_round_trip(self):
        """XML special characters, valid supplementary characters, and stripped invalid XML chars."""
        raw_finding = {
            "rule": "RULE <&> \"quote\" 'single' \n\t\r 🚀 \x00\x0b\x1f\ud800\ufffe\uffff",
            "code": "C_XML",
            "object": "Table[Col < 5 & > 1 \"x\" 'y' \x00\x0b\x1f\ud800\ufffe\uffff]",
            "where": "tables/T.tmdl",
            "severity": 2,
        }
        report_path = os.path.join(self.ws.root, "xml_safe_report.xml")
        ciout._write_report("junit", report_path, [raw_finding], self.ws.root)

        # File must parse cleanly with standard XML parser
        tree = ET.parse(report_path)
        root = tree.getroot()
        case = root.find("testcase")
        self.assertIsNotNone(case)

        case_name = case.get("name")
        case_class = case.get("classname")
        failure_msg = case.find("failure").get("message")

        # Invalid XML chars were stripped
        for bad_ch in ("\x00", "\x0b", "\x1f", "\ud800", "\ufffe", "\uffff"):
            self.assertNotIn(bad_ch, case_name)
            self.assertNotIn(bad_ch, case_class)
            self.assertNotIn(bad_ch, failure_msg)

        # Valid characters and non-BMP survived
        self.assertIn("🚀", case_name)
        self.assertIn("RULE", case_name)

        # Fingerprint in XML must match raw un-sanitized finding, and differ from sanitized finding
        xml_fp = case.find("properties/property[@name='pbz.fingerprint']").get("value")
        self.assertEqual(xml_fp, ciout._fp_v1(raw_finding))
        sanitized_finding = {**raw_finding, "rule": case_name, "object": case_class}
        self.assertNotEqual(xml_fp, ciout._fp_v1(sanitized_finding))

        # Empty-collapsing rule falls back to "pbz"
        bad_rule_finding = {"rule": "\x00\x0b", "code": "", "object": "Obj", "where": "w"}
        bad_report_path = os.path.join(self.ws.root, "bad_rule_report.xml")
        ciout._write_report("junit", bad_report_path, [bad_rule_finding], self.ws.root)
        bad_tree = ET.parse(bad_report_path)
        self.assertEqual(bad_tree.getroot().find("testcase").get("name"), "pbz")

    def test_invalid_options_leave_no_baseline(self):
        for index, options in enumerate(({"fail_on": "new"}, {"fail_on": "typo"}, {"ci": "unknown"},
                                         {"fmt": "junit"}, {"fmt": "unknown", "report": "out.xml"})):
            with self.subTest(options=options):
                name = f"invalid-{index}"
                with self.assertRaises(common.PbzError) as caught:
                    ciout.attach(self.ws, {}, self._sample_findings(1), save=name, **options)
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertFalse(os.path.exists(ciout._baseline_path(self.ws, name)))

    def test_selected_refuses_unknown_fail_on(self):
        with self.assertRaises(common.PbzError) as caught:
            ciout._selected(self._sample_findings(1), "typo", None)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")

    def test_baseline_size_boundary_and_preservation(self):
        """Save refuses baselines > 1,000,000 bytes and preserves existing baseline on refusal."""
        # Baseline with exactly 14,084 fingerprints serializes to 1,000,000 bytes
        doc_14084 = [{"rule": f"R_{i:05d}", "code": "C", "object": f"O_{i:05d}", "where": "w"} for i in range(14084)]
        ciout.save_baseline(self.ws, "boundary", doc_14084)
        boundary_path = ciout._baseline_path(self.ws, "boundary")
        self.assertEqual(os.path.getsize(boundary_path), ciout.MAX_BASELINE_BYTES)
        loaded = ciout.load_baseline(self.ws, "boundary")
        self.assertEqual(len(loaded), 14084)
        with open(boundary_path, "rb") as handle:
            bytes_before = handle.read()

        # Baseline with 14,085 fingerprints serializes to 1,000,071 bytes (> 1,000,000)
        doc_14085 = [{"rule": f"R_{i:05d}", "code": "C", "object": f"O_{i:05d}", "where": "w"} for i in range(14085)]
        with self.assertRaises(common.PbzError) as cm:
            ciout.save_baseline(self.ws, "boundary", doc_14085)
        self.assertEqual(cm.exception.code, "REFUSED")

        # Prior existing baseline remains intact and loadable, byte for byte
        with open(boundary_path, "rb") as handle:
            self.assertEqual(handle.read(), bytes_before)
        reloaded = ciout.load_baseline(self.ws, "boundary")
        self.assertEqual(len(reloaded), 14084)
        self.assertEqual(reloaded, loaded)

    def test_baseline_versioning_and_legacy_detection(self):
        findings = self._sample_findings(3)
        saved = ciout.save_baseline(self.ws, "current", findings)
        self.assertEqual(saved["baseline"], "current")
        self.assertEqual(saved["fingerprints"], 3)

        path = ciout._baseline_path(self.ws, "current")
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc.get("fingerprint_version"), 1)
        self.assertEqual(len(doc.get("ids", [])), 3)
        self.assertTrue(all(id_.startswith("v1:") for id_ in doc["ids"]))

        # Load current versioned baseline
        loaded_ids = ciout.load_baseline(self.ws, "current")
        self.assertEqual(len(loaded_ids), 3)

        # Legacy baseline (unversioned {"ids": [...]})
        legacy_path = ciout._baseline_path(self.ws, "legacy")
        legacy_fp = ciout._fp_v0(findings[0])
        with open(legacy_path, "w", encoding="utf-8") as f:
            json.dump({"ids": [legacy_fp]}, f)

        # attach() with legacy baseline flags baseline_legacy
        out = {}
        attached = ciout.attach(self.ws, out, findings, fail_on="new", since="legacy")
        self.assertTrue(attached.get("baseline_legacy"))
        # Since finding 0 matched legacy, gate_count should be 2 new findings
        self.assertEqual(attached.get("gate_count"), 2)

    def test_gating_behavior(self):
        """Test gating round-trip, truncation independence, and missing since requirement."""
        findings = self._sample_findings(505)

        # Save baseline with first 500 findings
        ciout.save_baseline(self.ws, "base500", findings[:500])

        # Attach with identical 500 findings -> PASS
        out_pass = {}
        ciout.attach(self.ws, out_pass, findings[:500], fail_on="new", since="base500")
        self.assertEqual(out_pass.get("gate"), "PASS")
        self.assertEqual(out_pass.get("gate_count"), 0)

        # Attach with all 505 findings -> FAIL with 5 new findings (past 500 boundary)
        out_fail = {}
        ciout.attach(self.ws, out_fail, findings, fail_on="new", since="base500")
        self.assertEqual(out_fail.get("gate"), "FAIL")
        self.assertEqual(out_fail.get("gate_count"), 5)

        # --fail-on new without --since raises BAD_REQUEST
        with self.assertRaises(common.PbzError) as cm:
            ciout.attach(self.ws, {}, findings, fail_on="new")
        self.assertEqual(cm.exception.code, "BAD_REQUEST")

    def test_fail_closed_baseline_validation(self):
        """Invalid baseline files must raise REFUSED."""
        valid_hash = "a" * 64
        bad_cases = [
            ("bad_version_str", {"fingerprint_version": "1", "ids": []}),
            ("bad_version_bool", {"fingerprint_version": True, "ids": []}),
            ("bad_version_unknown", {"fingerprint_version": 99, "ids": []}),
            ("bad_ids_type", {"fingerprint_version": 1, "ids": "not_a_list"}),
            ("bad_ids_entry", {"fingerprint_version": 1, "ids": [123]}),
            ("bad_ids_token", {"fingerprint_version": 1, "ids": ["c0-badtoken"]}),
            ("bad_ids_prefix_only", {"fingerprint_version": 1, "ids": ["v1:"]}),
            ("bad_ids_not_a_hash", {"fingerprint_version": 1, "ids": ["v1:not-a-hash"]}),
            ("bad_ids_short_hex", {"fingerprint_version": 1, "ids": ["v1:" + "a" * 63]}),
            ("bad_ids_long_hex", {"fingerprint_version": 1, "ids": ["v1:" + "a" * 65]}),
            ("bad_ids_uppercase_hex", {"fingerprint_version": 1, "ids": ["v1:" + "A" * 64]}),
            ("bad_ids_non_hex", {"fingerprint_version": 1, "ids": ["v1:" + "g" * 64]}),
            ("bad_ids_trailing_space", {"fingerprint_version": 1, "ids": ["v1:" + valid_hash + " "]}),
            ("bad_ids_trailing_newline", {"fingerprint_version": 1, "ids": ["v1:" + valid_hash + "\n"]}),
            ("bad_ids_leading_newline", {"fingerprint_version": 1, "ids": ["\nv1:" + valid_hash]}),
            ("bad_list_doc", ["not_a_dict"]),
            ("bad_null_ids", {"ids": None}),
            ("bad_empty_doc", {}),
        ]
        for name, doc in bad_cases:
            path = ciout._baseline_path(self.ws, name)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc, f)
            with self.subTest(name=name):
                with self.assertRaises(common.PbzError) as cm:
                    ciout.load_baseline(self.ws, name)
                self.assertEqual(cm.exception.code, "REFUSED")

    def test_zero_data_canaries(self):
        """Sensitive non-identity fields never enter XML or alter fingerprints."""
        canary = "CONFIDENTIAL_PAYROLL_2026"
        base_finding = {
            "rule": "RULE_1",
            "code": "C_1",
            "object": "Table[Col]",
            "where": "tables/T.tmdl",
        }
        enriched_finding = {
            **base_finding,
            "value": canary,
            "expression": f"EVALUATE '{canary}'",
            "query": canary,
            "sample": canary,
        }
        # Fingerprints must be completely identical regardless of non-identity data fields
        self.assertEqual(ciout._fp(base_finding), ciout._fp(enriched_finding))

        # Canary text must not appear anywhere in JUnit report XML
        report_path = os.path.join(self.ws.root, "canary_report.xml")
        ciout._write_report("junit", report_path, [enriched_finding], self.ws.root)
        with open(report_path, "r", encoding="utf-8") as f:
            xml_text = f.read()
        self.assertNotIn(canary, xml_text)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_all_local(root, name: str) -> list:
    return [el for el in root.iter() if _local(el.tag) == name]


def _child_local(el, name: str):
    return next((c for c in el if _local(c.tag) == name), None)


def _norm(value) -> str:
    return str(value).lower()


class CioutTruncationAndSeverityDisclosureTests(unittest.TestCase):
    """A-ciout-3: severity levels in annotations and SARIF, annotation and report truncation disclosed."""

    SEVERITY_CASES = [
        (3, "error", "error"),
        ("error", "error", "error"),
        (2, "warning", "warning"),
        ("warning", "warning", "warning"),
        (1, "notice", "note"),
        ("informational", "notice", "note"),
        (None, "error", "error"),
        ("bogus", "error", "error"),
        (7, "error", "error"),
    ]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = common.Workspace(self.tmp.name)
        os.makedirs(os.path.join(self.ws.root, ".pbz", "baselines"), exist_ok=True)

    def _findings(self, count: int, severity=2) -> list[dict]:
        return [{"rule": f"RULE_{i:04d}", "code": f"C_{i:04d}", "object": f"Table[Measure_{i:04d}]",
                 "where": f"tables/Table_{i:04d}.tmdl", "severity": severity} for i in range(count)]

    def _attach_ci(self, findings, kind="github", **kw):
        buf = io.StringIO()
        with redirect_stderr(buf):
            out = ciout.attach(self.ws, {}, findings, ci=kind, **kw)
        lines = [ln for ln in buf.getvalue().split("\n") if ln]
        return out, lines

    # --- control: JUnit bytes for fixed inputs must not move ---

    def test_junit_bytes_are_unchanged_control(self):
        one = {"rule": "R", "code": "C", "object": "T[M]", "where": "tables/T.tmdl", "severity": 1}
        fp = "v1:d34ccbce7de762925f8ed2b412b0067e33b438e6897686a3eabafc3123806f8c"
        expected_one = (
            '<testsuite name="pbz" tests="1" failures="1" errors="0" skipped="0"><properties>'
            '<property name="pbz.fingerprint_version" value="1" />'
            '<property name="pbz.total_findings" value="1" />'
            '<property name="pbz.emitted_findings" value="1" />'
            '<property name="pbz.omitted_findings" value="0" />'
            '<property name="pbz.truncated" value="false" /></properties>'
            '<testcase name="R" classname="T[M]"><properties>'
            f'<property name="pbz.fingerprint" value="{fp}" />'
            '<property name="pbz.fingerprint_version" value="1" /></properties>'
            '<failure message="T[M]" /></testcase></testsuite>'
        ).encode("utf-8")
        expected_zero = (
            '<testsuite name="pbz" tests="1" failures="0" errors="0" skipped="0"><properties>'
            '<property name="pbz.fingerprint_version" value="1" />'
            '<property name="pbz.total_findings" value="0" />'
            '<property name="pbz.emitted_findings" value="0" />'
            '<property name="pbz.omitted_findings" value="0" />'
            '<property name="pbz.truncated" value="false" /></properties>'
            '<testcase name="pbz" /></testsuite>'
        ).encode("utf-8")
        for name, findings, expected in (("one", [one], expected_one), ("zero", [], expected_zero)):
            with self.subTest(case=name):
                path = os.path.join(self.ws.root, f"control_{name}.xml")
                ciout._write_report("junit", path, findings, self.ws.root)
                with open(path, "rb") as handle:
                    self.assertEqual(handle.read(), expected)
        # Over the 500 cap (truncated path: omission properties and the sentinel testcase),
        # the bytes are pinned by length and hash, taken from the base implementation.
        path = os.path.join(self.ws.root, "control_over.xml")
        ciout._write_report("junit", path, self._findings(501), self.ws.root)
        with open(path, "rb") as handle:
            data = handle.read()
        self.assertEqual(len(data), 150639)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "2f31545bb1033cbb34a42fec9455540693a6adccc08419a32ad61bbce7b7c6a3")

    # --- annotation severity levels ---

    def test_github_annotation_level_follows_severity(self):
        for severity, gh_level, _sarif in self.SEVERITY_CASES:
            with self.subTest(severity=severity):
                finding = {"rule": "R", "object": "T[M]", "where": "tables/T.tmdl", "severity": severity}
                lines = ciout._ci_lines("github", [finding])
                self.assertEqual(len(lines), 1)
                self.assertTrue(lines[0].startswith(f"::{gh_level} file="), lines[0])

    def test_azdo_annotation_level_follows_severity(self):
        # Azure has no notice level: informational emits type=warning (gated design D4).
        for severity, gh_level, _sarif in self.SEVERITY_CASES:
            az_level = "warning" if gh_level in ("warning", "notice") else "error"
            with self.subTest(severity=severity):
                finding = {"rule": "R", "object": "T[M]", "where": "tables/T.tmdl", "severity": severity}
                lines = ciout._ci_lines("azdo", [finding])
                self.assertEqual(len(lines), 1)
                self.assertIn(f"type={az_level};", lines[0], lines[0])

    # --- annotation truncation disclosure ---

    def test_ci_lines_disclose_annotations_past_200(self):
        for kind in ("github", "azdo"):
            for count, extra in ((199, 0), (200, 0), (201, 1), (250, 50)):
                with self.subTest(kind=kind, count=count):
                    lines = ciout._ci_lines(kind, self._findings(count))
                    if not extra:
                        self.assertEqual(len(lines), count)
                        continue
                    self.assertEqual(len(lines), 201, "one disclosure line past the 200 annotations")
                    disclosure = lines[-1]
                    self.assertIn(str(extra), disclosure)
                    self.assertNotIn("Measure_", disclosure)
                    if kind == "github":
                        self.assertTrue(disclosure.startswith("::warning"), disclosure)
                    else:
                        self.assertIn("type=warning", disclosure, disclosure)

    def test_attach_reports_annotation_total_and_truncation(self):
        out, lines = self._attach_ci(self._findings(250))
        self.assertEqual(len(out["annotations"]), 200)
        self.assertEqual(out.get("annotations_total"), 250)
        self.assertIs(out.get("annotations_truncated"), True)
        self.assertEqual(len(lines), 201)
        self.assertIn("50", lines[-1])

        out, lines = self._attach_ci(self._findings(200))
        self.assertEqual(len(out["annotations"]), 200)
        self.assertEqual(out.get("annotations_total"), 200)
        self.assertIs(out.get("annotations_truncated"), False)
        self.assertEqual(len(lines), 200)

        # With a gate, the totals describe the gated set that was annotated.
        mixed = self._findings(230, severity=3) + self._findings(40, severity=1)
        out, lines = self._attach_ci(mixed, fail_on="high")
        self.assertEqual(out["gate_count"], 230)
        self.assertEqual(out.get("annotations_total"), 230)
        self.assertIs(out.get("annotations_truncated"), True)
        self.assertEqual(len(lines), 201)
        self.assertIn("30", lines[-1])

    # --- SARIF ---

    def _sarif(self, findings) -> dict:
        path = os.path.join(self.ws.root, "report.sarif")
        ciout._write_report("sarif", path, findings, self.ws.root)
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)

    def test_sarif_results_carry_level(self):
        findings = [{"rule": f"R{i}", "object": f"T[M{i}]", "where": "tables/T.tmdl", "severity": sev}
                    for i, (sev, _gh, _sarif) in enumerate(self.SEVERITY_CASES)]
        results = self._sarif(findings)["runs"][0]["results"]
        self.assertEqual(len(results), len(self.SEVERITY_CASES))
        for result, (severity, _gh, sarif_level) in zip(results, self.SEVERITY_CASES):
            with self.subTest(severity=severity):
                self.assertEqual(result.get("level"), sarif_level)

    def test_sarif_run_properties_disclose_truncation(self):
        for count, emitted, omitted, truncated in ((0, 0, 0, False), (3, 3, 0, False), (500, 500, 0, False),
                                                   (501, 500, 1, True), (700, 500, 200, True)):
            with self.subTest(count=count):
                run = self._sarif(self._findings(count))["runs"][0]
                self.assertEqual(len(run["results"]), emitted)
                props = run.get("properties") or {}
                self.assertEqual(_norm(props.get("pbz.total_findings")), str(count))
                self.assertEqual(_norm(props.get("pbz.emitted_findings")), str(emitted))
                self.assertEqual(_norm(props.get("pbz.omitted_findings")), str(omitted))
                self.assertEqual(_norm(props.get("pbz.truncated")), "true" if truncated else "false")

    # --- TRX ---

    def _trx(self, findings):
        path = os.path.join(self.ws.root, "report.trx")
        ciout._write_report("trx", path, findings, self.ws.root)
        return ET.parse(path).getroot()

    def test_trx_counters_and_truncation_sentinel(self):
        # Counters total/executed/failed each equal the emitted UnitTestResult count,
        # including the sentinel when truncated (501), per the gated design.
        for count, results, truncated in ((0, 0, False), (3, 3, False), (500, 500, False),
                                          (501, 501, True), (700, 501, True)):
            failed = results
            with self.subTest(count=count):
                root = self._trx(self._findings(count))
                units = _find_all_local(root, "UnitTestResult")
                self.assertEqual(len(units), results)
                self.assertEqual(sum(1 for u in units if u.get("outcome") == "Failed"), failed)
                summaries = _find_all_local(root, "ResultSummary")
                self.assertEqual(len(summaries), 1, "TRX needs a ResultSummary")
                counters = _child_local(summaries[0], "Counters")
                self.assertIsNotNone(counters, "ResultSummary needs Counters")
                self.assertEqual(counters.get("total"), str(results))
                self.assertEqual(counters.get("executed"), str(results))
                self.assertEqual(counters.get("failed"), str(failed))
                sentinels = [u for u in units if u.get("testName") == "pbz.truncated"]
                if not truncated:
                    self.assertEqual(sentinels, [])
                    continue
                self.assertEqual(len(sentinels), 1)
                self.assertEqual(sentinels[0].get("outcome"), "Failed")
                output = _child_local(sentinels[0], "Output")
                info = _child_local(output, "ErrorInfo") if output is not None else None
                message = _child_local(info, "Message") if info is not None else None
                self.assertIsNotNone(message, "sentinel needs Output/ErrorInfo/Message")
                self.assertEqual(message.text,
                                 f"Report truncated: 500 of {count} findings shown ({count - 500} omitted)")


    def test_trx_test_name_xml_sanitized(self):
        cases = [
            ({"rule": "RULE\x01\x02X"}, "RULEX"),
            ({"rule": "\x01\x02"}, "pbz"),
            ({"code": "CO\x0bDE"}, "CODE"),
        ]
        for finding, expected in cases:
            with self.subTest(finding=finding):
                root = self._trx([finding])
                units = _find_all_local(root, "UnitTestResult")
                self.assertEqual([unit.get("testName") for unit in units], [expected])


class CioutBaselineNameEncodingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = common.Workspace(self.tmp.name)
        os.makedirs(os.path.join(self.ws.root, ".pbz", "baselines"), exist_ok=True)

    def _stem(self, name: str) -> str:
        return os.path.basename(ciout._baseline_path(self.ws, name)).removesuffix(".json")

    def test_distinct_names_distinct_stems(self):
        self.assertEqual(len({self._stem(name) for name in ("a/b", "a?b", "a-b")}), 3)
        self.assertNotEqual(self._stem("a~2fb"), self._stem("a/b"))
        self.assertNotEqual(self._stem("~63on"), self._stem("con"))

    def test_exact_encodings(self):
        cases = [
            ("Current", "~43urrent"),
            ("~", "~7e"),
            ("\u00e9", "~c3~a9"),
            ("a/b", "a~2fb"),
            ("con", "~63on"),
            ("com1", "~63om1"),
            ("\udcff", "~ed~b3~bf"),
        ]
        for name, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(self._stem(name), expected)

    def test_casefold_and_normalization_distinct(self):
        self.assertNotEqual(self._stem("Current").casefold(), self._stem("current").casefold())
        self.assertNotEqual(self._stem("\u00c9").casefold(), self._stem("\u00e9").casefold())
        self.assertNotEqual(self._stem("\u00e9"), self._stem("e\u0301"))
        names = [
            "Current", "current", "\u00c9", "\u00e9", "e\u0301", "a/b", "a?b",
            "con", "a" * 100, "~", "naïve name",
        ]
        for name in names:
            with self.subTest(name=name):
                stem = self._stem(name)
                self.assertIsNotNone(re.fullmatch(r"[a-z0-9_~-]+", stem))
                self.assertLessEqual(len(stem), 80)

    def test_reserved_stems_escaped(self):
        names = ["con", "prn", "aux", "nul"]
        names += [f"com{i}" for i in range(10)] + [f"lpt{i}" for i in range(10)]
        reserved = set(names) | {"conin$", "conout$"}
        stems = set()
        for name in names:
            with self.subTest(name=name):
                stem = self._stem(name)
                self.assertNotIn(stem, reserved)
                self.assertNotIn(stem, stems)
                stems.add(stem)

    def test_long_name_boundary(self):
        self.assertEqual(self._stem("a" * 80), "a" * 80)
        name = "a" * 81
        stem = self._stem(name)
        self.assertEqual(stem, "a" * 14 + "~h" + hashlib.sha256(name.encode()).hexdigest())
        self.assertEqual(len(stem), 80)
        self.assertNotEqual(self._stem("x" * 90 + "1"), self._stem("x" * 90 + "2"))

    def test_save_load_round_trip_no_overwrite(self):
        first = {"rule": "R1", "object": "T[M]", "where": "tables/T.tmdl", "severity": 2}
        second = {"rule": "R2", "object": "T[N]", "where": "tables/T.tmdl", "severity": 2}
        ciout.save_baseline(self.ws, "a/b", [first])
        ciout.save_baseline(self.ws, "a?b", [second])
        for name, finding in (("a/b", first), ("a?b", second)):
            with self.subTest(name=name):
                self.assertEqual(ciout.load_baseline(self.ws, name), {ciout._fp_v1(finding)})

    def test_compatibility_pins(self):
        """Compatibility pins that pass on the base implementation."""
        self.assertEqual(self._stem("current"), "current")
        self.assertEqual(self._stem("base-500_x"), "base-500_x")
        with self.assertRaises(common.PbzError) as caught:
            self._stem("")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")


class BaselinePreservationProbeTests(unittest.TestCase):
    """T48-3: preservation compares exact bytes and contents, not length."""

    def test_preservation_asserts_exact_bytes_and_contents(self):
        import inspect
        source = inspect.getsource(
            CioutJUnitFingerprintingTests.test_baseline_size_boundary_and_preservation)
        self.assertIn("bytes_before", source)
        self.assertIn("assertEqual(reloaded, loaded)", source)


class T310T4810WitnessTests(unittest.TestCase):
    def test_baseline_boundary_builds_entries_once(self):
        import ast
        import inspect
        import textwrap

        source = inspect.getsource(CioutJUnitFingerprintingTests.test_baseline_size_boundary_and_preservation)
        boundary_ranges = [
            node.args[0].value
            for node in ast.walk(ast.parse(textwrap.dedent(source)))
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "range"
            and len(node.args) == 1
            and not node.keywords
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value in (14084, 14085)
        ]
        self.assertEqual(boundary_ranges, [14084])


if __name__ == "__main__":
    unittest.main()
