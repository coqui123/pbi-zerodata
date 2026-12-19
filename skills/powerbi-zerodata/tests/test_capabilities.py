"""Offline checks for the closed `pbz capabilities` matrix.

Run: python tests/test_capabilities.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import capabilities, cli, validate  # noqa: E402

EXPECTED_STATUSES = {"supported", "static_only", "approximate", "unavailable", "unknown", "checklist_only", "available"}


class CapabilitiesTests(unittest.TestCase):
    def test_statuses_are_closed_and_native_interactions_unavailable(self):
        out = capabilities.matrix()
        allowed = set(capabilities.STATUSES)
        self.assertEqual(set(out["statuses"]), allowed)
        seen = set()
        for name, rec in out["features"].items():
            self.assertIn(rec["status"], allowed, name)
            seen.add(rec["status"])
            self.assertIn(name, out["buckets"][rec["status"]])
        self.assertTrue(seen <= allowed)
        native = out["features"]["native_interactions"]
        self.assertEqual(native["status"], "unavailable")
        self.assertEqual(native["source"], "interactiontest")
        self.assertIn("native_interactions", out["buckets"]["unavailable"])
        # Metadata edits, static contracts, and native execution stay different claims.
        self.assertEqual(out["features"]["interaction"]["status"], "supported")
        self.assertEqual(out["features"]["interactions"]["status"], "static_only")
        self.assertEqual(out["features"]["interactions"]["source"], "interactiontest")
        self.assertNotEqual(out["features"]["interaction"], out["features"]["interactions"])
        self.assertEqual(out["features"]["smoke"]["status"], "approximate")
        self.assertEqual(out["features"]["preview"]["status"], "approximate")
        self.assertIn(out["features"]["freshness_publication"]["status"], {"unavailable", "unknown"})
        self.assertEqual(out["features"]["doctor"]["status"], "checklist_only")
        self.assertEqual(out["features"]["isolation"]["status"], "checklist_only")

        # Independent oracle: the closed vocabulary written out, not derived from the module.
        self.assertEqual(len(capabilities.STATUSES), len(EXPECTED_STATUSES))
        self.assertEqual(set(capabilities.STATUSES), EXPECTED_STATUSES)
        self.assertEqual(len(out["statuses"]), len(set(out["statuses"])), out["statuses"])
        self.assertEqual(set(out["statuses"]), EXPECTED_STATUSES)
        self.assertTrue(set(out["buckets"]) <= EXPECTED_STATUSES, sorted(out["buckets"]))
        entries = [name for names in out["buckets"].values() for name in names]
        self.assertEqual(len(entries), len(set(entries)), "a feature is listed in more than one bucket")
        self.assertEqual(set(entries), set(out["features"]))
        for status, names in out["buckets"].items():
            for name in names:
                self.assertIn(name, out["features"])
                self.assertEqual(out["features"][name]["status"], status, name)

    def test_report_validator_matches_validate_detection(self):
        present = "available" if os.path.isfile(validate.REPORT_AUTHOR) else "unavailable"
        self.assertEqual(capabilities.matrix()["features"]["report_validator"]["status"], present)
        for validator_isfile, expected in ((True, "available"), (False, "unavailable")):
            queried = []

            def fake_isfile(path):
                queried.append(path)
                return validator_isfile and path == capabilities.REPORT_AUTHOR

            with patch("pbz.capabilities.os.path.isfile", side_effect=fake_isfile):
                out = capabilities.matrix()
            status = out["features"]["report_validator"]["status"]
            self.assertEqual(status, expected)
            if validator_isfile:
                self.assertEqual(set(queried), {capabilities.REPORT_AUTHOR})
            for bucket in ("available", "unavailable"):
                self.assertEqual("report_validator" in out["buckets"].get(bucket, []), status == bucket)

    def test_validator_directory_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory, patch("pbz.capabilities.REPORT_AUTHOR", directory):
            out = capabilities.matrix()
        self.assertEqual(out["features"]["report_validator"]["status"], "unavailable")
        self.assertIn("report_validator", out["buckets"]["unavailable"])
        self.assertNotIn("report_validator", out["buckets"].get("available", []))

    def test_report_validator_relocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            validator = Path(tmp) / "validator"
            validator.touch()
            with patch("pbz.capabilities.REPORT_AUTHOR", str(validator)):
                self.assertEqual(capabilities.matrix()["features"]["report_validator"]["status"], "available")
            with patch("pbz.capabilities.REPORT_AUTHOR", str(validator.with_name("missing"))):
                self.assertEqual(capabilities.matrix()["features"]["report_validator"]["status"], "unavailable")

    def test_validator_wrong_path_is_detectable(self):
        real_matrix = capabilities.matrix

        def wrong_path_matrix():
            out = real_matrix()
            out["features"]["report_validator"]["status"] = (
                "available" if capabilities.os.path.isfile("/nonexistent/unrelated-validator-path") else "unavailable"
            )
            return out

        self._assert_validator_test_detects(wrong_path_matrix)

    def test_validator_stale_bucket_is_detectable(self):
        real_matrix = capabilities.matrix

        def stale_bucket_matrix():
            out = real_matrix()
            buckets = out["buckets"]
            name = "report_validator"
            for source, target in (("available", "unavailable"), ("unavailable", "available")):
                if name in buckets.get(source, []):
                    buckets[source].remove(name)
                    buckets.setdefault(target, []).append(name)
                    break
            else:
                buckets.setdefault("unavailable", []).append(name)
            return out

        self._assert_validator_test_detects(stale_bucket_matrix)

    def _assert_validator_test_detects(self, matrix):
        case = CapabilitiesTests("test_report_validator_matches_validate_detection")
        with patch("pbz.capabilities.matrix", side_effect=matrix):
            case.setUp()
            try:
                with self.assertRaises(AssertionError):
                    case.test_report_validator_matches_validate_detection()
            finally:
                case.tearDown()

    def test_cli_envelope_without_workspace(self):
        with patch("pbz.cli.find_workspace", side_effect=AssertionError("workspace discovery should not run")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["capabilities"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["verb"], "capabilities")
        self.assertEqual(out["outcome"]["status"], "SUCCEEDED")
        self.assertEqual(out["outcome"]["exit_code"], 0)
        self.assertEqual(out["features"]["native_interactions"]["status"], "unavailable")
        for rec in out["features"].values():
            self.assertIn(rec["status"], capabilities.STATUSES)


if __name__ == "__main__":
    unittest.main()
