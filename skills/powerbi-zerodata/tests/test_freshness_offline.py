"""Offline provenance labels. Engine payloads are mocked; timestamps stay out of closed fields."""
from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from pbz import freshness  # noqa: E402
from pbz.common import PbzError  # noqa: E402


class FreshnessOfflineTests(unittest.TestCase):
    def setUp(self):
        self.ws = SimpleNamespace(private="synthetic-private")
        self.project = SimpleNamespace(name="Synthetic")
        self.now = dt.datetime(2026, 6, 1, 12, 0, tzinfo=dt.timezone.utc)

    def capture(self, payload):
        with patch("pbz.freshness.desktop.require_port", return_value=1), \
             patch("pbz.freshness.engine_call", return_value=payload):
            return freshness.capture(self.ws, self.project, now=self.now)

    def test_missing_partitions_are_unknown(self):
        secret = "1999-01-01T00:00:00Z"
        out = self.capture({"ok": True, "partitions": [], "refresh": "FRESH", "captured": secret,
                            "table": "SecretTable"})
        self.assertEqual(out["refresh"], "UNKNOWN")
        self.assertEqual(out["coverage"], "PARTIAL")
        self.assertEqual(out["source_publication"], "UNKNOWN")
        self.assertNotIn(secret, json.dumps(out))
        self.assertNotIn("SecretTable", json.dumps(out))
        missing = self.capture({"ok": True, "partitions": [{"table": "SecretTable", "refreshed": None}]})
        self.assertEqual(missing["refresh"], "UNKNOWN")
        self.assertEqual(missing["coverage"], "PARTIAL")
        self.assertNotIn("SecretTable", json.dumps(missing))

    def test_boundary_timestamp_is_fresh_and_not_echoed(self):
        edge = (self.now - dt.timedelta(hours=24)).isoformat()
        over = (self.now - dt.timedelta(hours=24, seconds=1)).isoformat()
        fresh = self.capture({"ok": True, "partitions": [{"partition": "SecretPart", "refreshed": edge}],
                              "refreshed": edge})
        self.assertEqual(fresh["refresh"], "FRESH")
        self.assertEqual(fresh["coverage"], "COMPLETE")
        self.assertNotIn(edge, json.dumps(fresh))
        self.assertNotIn("SecretPart", json.dumps(fresh))
        stale = self.capture({"ok": True, "partitions": [{"refreshed": over}]})
        self.assertEqual(stale["refresh"], "STALE")
        self.assertEqual(stale["coverage"], "COMPLETE")
        self.assertNotIn(over, json.dumps(stale))

    # PKG-T4-04 A-freshness-3
    def test_capture_partition_counts(self):
        mixed = [
            {"refreshed": (self.now - dt.timedelta(hours=24)).isoformat()},
            {"refreshed": (self.now - dt.timedelta(hours=25)).isoformat()},
            {"refreshed": (self.now - dt.timedelta(hours=48)).isoformat()},
            {"refreshed": None},
            {"refreshed": (self.now + dt.timedelta(hours=1)).isoformat()},
        ]
        for partitions, refresh, counts in (
            (mixed, "STALE", {"total": 5, "fresh": 1, "stale": 2, "unknown": 2}),
            ([], "UNKNOWN", {"total": 0, "fresh": 0, "stale": 0, "unknown": 0}),
        ):
            with self.subTest(refresh=refresh):
                out = self.capture({"ok": True, "partitions": partitions})
                self.assertEqual((out["refresh"], out["coverage"]), (refresh, "PARTIAL"))
                self.assertEqual(out.get("partition_counts"), counts)

    def test_labels_only_omits_partition_counts(self):
        out = self.capture({"ok": True, "refresh": "FRESH", "coverage": "COMPLETE"})
        self.assertEqual((out["refresh"], out["coverage"]), ("FRESH", "COMPLETE"))
        self.assertNotIn("partition_counts", out)

    def test_engine_failure_stays_closed(self):
        secret = "1999-01-01T00:00:00Z"
        with self.assertRaises(PbzError) as caught:
            self.capture({"ok": False, "class": "ENGINE_UNAVAILABLE", "message": secret})
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertNotIn(secret, caught.exception.detail)
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(PbzError) as caught:
            self.capture({"ok": False, "class": secret})
        self.assertEqual(caught.exception.code, "PROTOCOL_ERROR")
        self.assertNotIn(secret, caught.exception.detail)
        with self.assertRaises(PbzError) as caught:
            self.capture({"ok": False, "class": "OTHER", "message": secret})
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertNotIn(secret, caught.exception.detail)
        from pbz.outcomes import envelope
        wrapped, rc = envelope({"ok": False, "error": "ENGINE_UNAVAILABLE"})
        self.assertEqual(wrapped["outcome"]["status"], "UNAVAILABLE")
        self.assertEqual(wrapped["outcome"]["code"], "ENGINE_UNAVAILABLE")
        self.assertEqual(rc, 4)

    def test_malformed_capture_envelope_is_protocol_error(self):
        for case, payload in (
            ("list", []),
            ("string-ok", {"ok": "false"}),
            ("integer-ok", {"ok": 1}),
            ("missing-ok", {"class": "ENGINE_UNAVAILABLE"}),
        ):
            with self.subTest(case=case):
                with self.assertRaises(PbzError) as caught:
                    self.capture(payload)
                self.assertEqual(caught.exception.code, "PROTOCOL_ERROR")

    def test_publication_stays_unknown(self):
        secret = "1999-01-01T00:00:00Z"
        out = self.capture({"ok": True, "refresh": "FRESH", "coverage": "COMPLETE",
                            "source_publication": secret})
        self.assertEqual(out["refresh"], "FRESH")
        self.assertEqual(out["coverage"], "COMPLETE")
        self.assertEqual(out["source_publication"], "UNKNOWN")
        self.assertNotIn(secret, json.dumps(out))
        self.assertEqual(set(out), {"ok", "verb", "refresh", "source_publication", "coverage", "note"})

    def test_naive_timestamps_are_unknown(self):
        # A-freshness-1: a timezone-naive refreshed timestamp is not classifiable;
        # it must not be silently read as UTC.
        recent_naive = (self.now - dt.timedelta(hours=1)).replace(tzinfo=None).isoformat()
        out = freshness.classify_partitions([{"refreshed": recent_naive}], now=self.now, max_age_hours=24)
        self.assertEqual(out["refresh"], "UNKNOWN")
        self.assertEqual(out["coverage"], "PARTIAL")
        old_naive = (self.now - dt.timedelta(hours=72)).replace(tzinfo=None).isoformat()
        out = freshness.classify_partitions([{"refreshed": old_naive}], now=self.now, max_age_hours=24)
        self.assertEqual(out["refresh"], "UNKNOWN")
        self.assertEqual(out["coverage"], "PARTIAL")

    def test_aware_classifications_unchanged(self):
        # Controls for A-freshness-1: aware outcomes and the naive-cutoff refusal
        # are exactly as on base.
        recent = (self.now - dt.timedelta(hours=1)).isoformat()
        out = freshness.classify_partitions([{"refreshed": recent}], now=self.now, max_age_hours=24)
        self.assertEqual((out["refresh"], out["coverage"]), ("FRESH", "COMPLETE"))
        old = (self.now - dt.timedelta(hours=72)).isoformat()
        out = freshness.classify_partitions([{"refreshed": old}], now=self.now, max_age_hours=24)
        self.assertEqual((out["refresh"], out["coverage"]), ("STALE", "COMPLETE"))
        out = freshness.classify_partitions([{"refreshed": None}], now=self.now, max_age_hours=24)
        self.assertEqual((out["refresh"], out["coverage"]), ("UNKNOWN", "PARTIAL"))
        future = (self.now + dt.timedelta(hours=1)).isoformat()
        out = freshness.classify_partitions([{"refreshed": future}], now=self.now, max_age_hours=24)
        self.assertEqual((out["refresh"], out["coverage"]), ("UNKNOWN", "PARTIAL"))
        with self.assertRaises(PbzError) as caught:
            freshness._instant("2026-06-01T11:00:00")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")

    def test_malformed_closed_fields_stay_closed(self):
        out = self.capture({"ok": True, "refresh": [], "coverage": "COMPLETE"})
        self.assertEqual(out["refresh"], "UNKNOWN")
        self.assertEqual(out["coverage"], "PARTIAL")
        self.assertEqual(out["source_publication"], "UNKNOWN")
        bad_cov = self.capture({"ok": True, "refresh": "FRESH", "coverage": {"x": 1}})
        self.assertEqual(bad_cov["refresh"], "FRESH")
        self.assertEqual(bad_cov["coverage"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
