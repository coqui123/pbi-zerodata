"""Offline checks for pbz doctor and the narrow fail-closed input gate."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import subprocess
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from pbz import audit, checks, cli, common, describe, dpapi, index_store, lexers, mirror, pbir, tmdl, tokens, unused  # noqa: E402
from pbz.common import PbzError  # noqa: E402
from pbz.classify import Classifier, looks_like_phone  # noqa: E402
from _junction import make_junction  # noqa: E402
from pbz.outcomes import envelope  # noqa: E402
from test_mirror import (  # noqa: E402
    ANNOTATION_CANARY, BLOB, LEDGER_CANARY, LEDGER_URI, MEMBER_CANARIES, layout,
    ledger_field, ledger_filter, ledger_literal, ledger_visual, ledger_workspace,
    published_visual, scoped_rel, scoped_style, visual_rows, visual_text,
)


class _Heuristic:
    """Approves every free-text span as visible. The gate must not trust that for unknown slots."""

    mode = "heuristic"

    def free_text(self, text, numbers=False):
        return []

    def literal(self, value, vtype, column):
        return None

    def label(self, table, column):
        return f"{table}[{column}]"

    def column_class(self, table, column):
        return "unknown"

    def _specific(self, value):
        return False


class DoctorTests(unittest.TestCase):
    def test_five_closed_statuses(self):
        out, rc = envelope(cli.cmd_doctor())
        self.assertEqual(out["verb"], "doctor")
        self.assertEqual(rc, 0)
        self.assertEqual(len(out["isolation"]), 5)
        ids = [item["id"] for item in out["isolation"]]
        self.assertEqual(ids, ["account", "ntfs", "broker", "network", "disposable"])
        self.assertTrue(all(item["status"] in {"configured", "unverified", "failed"} for item in out["isolation"]))
        self.assertIn("heuristic mode is not OS-isolated", out["note"])
        self.assertEqual(out["outcome"]["status"], "SUCCEEDED")


class InputGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tm = tokens.TokenMap(self.tmp.name)
        self.clf = _Heuristic()

    def test_lit_preserves_distinct_spellings(self):
        first = self.tm.lit("lit", 1.0, "number", "tmdl", "1.0")
        second = self.tm.lit("lit", 1.0, "number", "tmdl", "1e0")
        self.assertNotEqual(first, second)
        self.assertEqual(tokens.detokenize_tmdl(f"{first} + {second}", self.tm), ("1.0 + 1e0", []))
        self.assertEqual(self.tm.lit("lit", 1.0, "number", "tmdl", "1.0"), first)
        self.assertEqual(self.tm.lit("lit", 1.0, "number", "other", "1.0"), first)
        self.assertEqual(self.tm.get(first)["raws"]["other"], "1.0")

    def _legacy_lit(self, tm, raws):
        legacy = "«lit#1»"
        tm.data["keys"]["lit\0lit\0number\0" + "1.0"] = legacy
        tm.data["tokens"][legacy] = {
            "label": "lit", "kind": "lit", "value": 1.0, "vtype": "number", "raws": raws,
        }
        tm.data["next"]["lit"] = 1
        return legacy

    def test_lit_reuses_legacy_token_for_matching_spelling(self):
        for contexts in (("tmdl", "other"), ("other", "tmdl")):
            with self.subTest(contexts=contexts):
                tm = tokens.TokenMap(self.tmp.name)
                legacy = self._legacy_lit(tm, {"tmdl": "1.0"})
                for ctx in contexts:
                    self.assertEqual(tm.lit("lit", 1.0, "number", ctx, "1.0"), legacy)
                    self.assertEqual(tm.get(legacy)["raws"][ctx], "1.0")
                self.assertEqual(tm.data["keys"][tm.lit_key("lit", 1.0, "number", "1.0")], legacy)
                self.assertNotEqual(tm.lit("lit", 1.0, "number", "tmdl", "1e0"), legacy)

    def test_lit_keeps_mixed_legacy_token_out_of_new_keys(self):
        for spellings in (("1.0", "1e0"), ("1e0", "1.0")):
            with self.subTest(spellings=spellings):
                tm = tokens.TokenMap(self.tmp.name)
                legacy = self._legacy_lit(tm, {"tmdl": "1.0", "other": "1e0"})
                first, second = [tm.lit("lit", 1.0, "number", "tmdl", raw) for raw in spellings]
                self.assertEqual(len({legacy, first, second}), 3)
                for raw, tok in zip(spellings, (first, second)):
                    self.assertEqual(tokens.detokenize_tmdl(tok, tm), (raw, []))
                    self.assertEqual(tm.lit("lit", 1.0, "number", "tmdl", raw), tok)
                self.assertEqual(tm.get(legacy)["raws"], {"tmdl": "1.0", "other": "1e0"})

    def test_unknown_tmdl_property_is_not_left_visible(self):
        text = "\ttable Sales\n\t\tdataType: string\n\t\tnote: salary note for the team\n"
        out = tokens.tokenize_tmdl(text, "tables/Sales.tmdl", None, self.clf, self.tm)
        self.assertIn("dataType: string", out)
        self.assertNotIn("salary note", out)
        self.assertIn("«lit#", out)
        back, unknown = tokens.detokenize_tmdl(out, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(back, text)

    def test_unknown_pbir_schema_tokenizes_payload(self):
        body = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/9.9.9/schema.json",
            "name": "p1",
            "displayName": "SECRET PAYLOAD",
        }
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, "definition/pages/p1/page.json", None, self.clf, self.tm)
        self.assertNotIn("SECRET PAYLOAD", out)
        self.assertNotIn('"p1"', out)
        self.assertIn("$schema", out)
        self.assertIn("«payload:schema#", out)
        back, unknown = tokens.detokenize_pbir(out, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(json.loads(back)["displayName"], "SECRET PAYLOAD")
        self.assertEqual(back, text)

    def test_unmodeled_visual_container_schema_reads_generically(self):
        # PKG-N-16: a recognized visualContainer declaration takes the standard walk
        # whatever its version, so an unmodeled version keeps its structure readable
        # (screened like any known version) instead of masking the whole object.
        body = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/9.9.9/schema.json",
            "name": "v1",
            "visual": {"visualType": "card", "title": "SECRET PAYLOAD"},
        }
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, "definition/pages/p/visuals/v/visual.json", None, self.clf, self.tm)
        self.assertIn('"card"', out)
        self.assertIn('"v1"', out)
        self.assertNotIn("«payload:schema#", out)
        back, unknown = tokens.detokenize_pbir(out, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(back, text)

    def test_schema_members_are_independent(self):
        text = '{"$schema":918273,"$schema":true,"title":"CANARY-NAME"}'
        with self.assertRaises(PbzError) as caught:
            tokens.tokenize_pbir(text, "definition/pages/p1/page.json", None, self.clf, self.tm)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotIn("CANARY-NAME", str(caught.exception))

    def test_unknown_tmdl_short_and_word_values_are_tokenized(self):
        text = "\ttable Sales\n\t\tnote: Confidential\n\t\tcode: 123456\n\t\tcc: US\n"
        out = tokens.tokenize_tmdl(text, "tables/Sales.tmdl", None, self.clf, self.tm)
        self.assertNotIn("Confidential", out)
        self.assertNotIn("123456", out)
        self.assertNotIn(": US", out)
        back, unknown = tokens.detokenize_tmdl(out, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(back, text)

    def test_known_pbir_schema_keeps_structural_text(self):
        body = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json",
            "name": "p1",
            "displayName": "Canary Page",
            "displayOption": "FitToPage",
        }
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, "definition/pages/p1/page.json", None, self.clf, self.tm)
        self.assertIn("Canary Page", out)
        self.assertNotIn("payload:schema", out)
        preserved = json.loads(out)
        self.assertEqual(preserved["name"], body["name"])
        self.assertEqual(preserved["displayOption"], body["displayOption"])

    def test_spoofed_pbir_schema_host_is_fail_closed(self):
        body = {
            "$schema": "https://example.invalid/definition/page/2.1.0/schema.json",
            "name": "p1",
            "displayName": "SECRET PAGE",
        }
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, "definition/pages/p1/page.json", None, self.clf, self.tm)
        self.assertNotIn("SECRET PAGE", out)
        self.assertIn("«payload:schema#", out)
        self.assertEqual(tokens.detokenize_pbir(out, self.tm), (text, []))

    def test_malformed_deneb_is_opaque(self):
        raw = "'{\"data\":{\"values\":[{\"name\":\"CANARY-DENEB\"}'"
        body = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.4.0/schema.json",
            "visual": {"objects": {"vc": [{"properties": {"spec": {"expr": {"Literal": {"Value": raw}}}}}]}}
        }
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, "definition/pages/p/visuals/v/visual.json", None, self.clf, self.tm)
        self.assertNotIn("CANARY-DENEB", out)
        self.assertIn("payload:deneb", out)
        self.assertEqual(tokens.detokenize_pbir(out, self.tm), (text, []))


class IndexMatchTests(unittest.TestCase):
    def setUp(self):
        self.clf = Classifier(None, None, {})
        self.clf.key = b"k" * 32
        self.clf.mode = "index"
        self.col = "People[Owner]"
        self.clf.col_kind[self.col] = "person"

    def _index(self, value):
        self.clf.hmac_to_col[dpapi.hmac_hex(self.clf.key, value)] = self.col

    def test_nonlatin_exact_match_and_phone_shape(self):
        cyr = "Иван Петров"
        cjk = "山田太郎"
        self._index(cyr)
        self._index(cjk)
        self.assertEqual(self.clf.hmac_column(cyr), self.col)
        self.assertEqual(self.clf.hmac_column(cjk), self.col)
        self.assertEqual(self.clf.hmac_column("иван петров"), self.col)
        self.assertIsNone(self.clf.hmac_column("обычная метка"))
        note = f"note {cyr} end"
        spans = self.clf.free_text(note)
        self.assertTrue(any(note[s:e] == cyr for s, e, _lab in spans))
        self.assertTrue(looks_like_phone("+1 (415) 555-1212"))
        self.assertTrue(looks_like_phone("415.555.1212"))
        self.assertFalse(looks_like_phone("2024-01-01"))
        self.assertFalse(looks_like_phone("1234567890.12"))
        self.assertIsNone(self.clf.literal("2024-01-01", "string", None))
        self.assertEqual(self.clf.literal("+1 (415) 555-1212", "string", None), "pii")

    def test_overlapping_number_does_not_uncover_indexed_tail(self):
        token = "12345-ABC"
        self._index(token)
        text = "-" + token
        spans = self.clf.free_text(text, numbers=True)
        covered = {position for start, end, _lab in spans for position in range(start, end)}
        token_start = text.index(token)
        missing = set(range(token_start, token_start + len(token))) - covered
        self.assertFalse(missing, f"Uncovered token positions: {sorted(missing)}")

    def test_t05_3_rejects_tail_only_coverage_of_indexed_token(self):
        with patch.object(self.clf, "free_text", return_value=[(7, 10, "pii")]) as mutant:
            try:
                with self.assertRaises(AssertionError, msg="target accepted ABC-only coverage"):
                    self.test_overlapping_number_does_not_uncover_indexed_tail()
            finally:
                mutant.assert_called_once_with("-12345-ABC", numbers=True)


# A-tokens-4: load identifier entries through the published index and match exact text.
class IndexedIdentifierTests(unittest.TestCase):
    def _load(self, label, dtype, values):
        key = b"k" * 32
        entry = {"type": dtype, "class": "high",
                 "hmacs": [dpapi.hmac_hex(key, value) for value in values]}
        with tempfile.TemporaryDirectory() as private:
            index = Path(private) / "index.json"
            index.write_text(json.dumps({"columns": {label: entry}}), encoding="utf-8")
            index_store.publish(private, "Synth", {}, blobs={
                "index.json": index.read_bytes(), "categories.bin": b"{}",
            })
            with patch.object(dpapi, "unprotect", return_value=b"{}"), \
                    patch.object(dpapi, "load_key", return_value=key):
                return Classifier(None, private, {}, "Synth")

    def test_text_identifiers_match_exact_index_entries(self):
        label = "Orders[Record Code]"
        values = ("123456", "AB123456", "0123456", "123-456")
        clf = self._load(label, "string", values)
        self.assertEqual(clf.mode, "index")
        self.assertEqual(clf.col_kind.get(label), "identifier")
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(clf.hmac_column(value), label)

    def test_text_identifier_rejects_disallowed_and_absent_values(self):
        clf = self._load("Orders[Record Code]", "string",
                         ("123456", "0123456", "12345", "-123456", "123456.0"))
        for value in ("12345", "123456.0", "-123456", "654321", "012345", "123-456"):
            with self.subTest(value=value):
                self.assertIsNone(clf.hmac_column(value))

    def test_numeric_identifier_matches_loaded_hmac(self):
        label = "Orders[Record ID]"
        clf = self._load(label, "int64", ("123456",))
        self.assertEqual(clf.col_kind.get(label), "identifier")
        self.assertIsNone(clf.hmac_column("0123456"))
        self.assertEqual(clf.hmac_column("123456"), label)

    def test_person_column_retains_existing_gate(self):
        label = "People[Owner]"
        clf = self._load(label, "string", ("123456", "Ada Jones"))
        self.assertEqual(clf.hmac_column("Ada Jones"), label)
        self.assertIsNone(clf.hmac_column("123456"))


_VISUAL_SCHEMA = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/"
    "visualContainer/2.4.0/schema.json")


class PrivateDisclosureLoadTests(unittest.TestCase):
    def setUp(self):
        self.private = self.enterContext(tempfile.TemporaryDirectory())

    def test_malformed_token_maps_are_refused(self):
        token = "«pii#1»"
        record = {"label": "pii", "kind": "raw", "raws": {"pbir_full": "synthetic"}}
        valid = {"version": 1, "next": {"pii": 1}, "keys": {"fixture": token},
                 "tokens": {token: record}}
        cases = [
            ("invalid-json", b"{"),
            ("invalid-utf8", b"\xff"),
        ]
        malformed = [
            ("list-root", []), ("string-root", "map"), ("null-root", None),
            ("missing-version", {key: valid[key] for key in ("next", "tokens", "keys")}),
            ("missing-keys", {key: valid[key] for key in ("version", "next", "tokens")}),
            ("bad-next", dict(valid, next=[])),
            ("bad-tokens", dict(valid, tokens=[])),
            ("bad-keys", dict(valid, keys=[])),
            ("key-value", dict(valid, keys={"fixture": 1})),
            ("non-dict-record", dict(valid, tokens={token: "record"})),
            ("record-label", dict(valid, tokens={token: dict(record, label=1)})),
            ("record-kind", dict(valid, tokens={token: dict(record, kind=None)})),
            ("non-dict-raws", dict(valid, tokens={token: dict(record, raws=[])})),
            ("raw-value", dict(valid, tokens={token: dict(record, raws={"pbir_full": 1})})),
        ]
        for version in (None, True, "1", 1.0, 2):
            malformed.append((f"version-{version!r}", dict(valid, version=version)))
        for counter in (True, "1", 1.0, -1, 0):
            malformed.append((f"counter-{counter!r}", dict(valid, next={"pii": counter})))
        cases.extend((case, json.dumps(data).encode("utf-8")) for case, data in malformed)
        with patch.object(dpapi, "read_protected",
                          return_value=json.dumps(valid).encode("utf-8")):
            loaded = tokens.TokenMap(self.private)
            self.assertEqual(loaded.data, valid)
        for case, raw in cases:
            with self.subTest(case=case), patch.object(dpapi, "read_protected", return_value=raw):
                with self.assertRaises(PbzError) as caught:
                    tokens.TokenMap(self.private)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "token map could not be read")

    def test_malformed_classifier_records_are_refused(self):
        col = "People[Owner]"
        valid = {"type": "string", "class": "sensitive", "hmacs": [], "word_hmacs": []}
        cases = (
            ("non-dict-record", "record"),
            ("non-string-type", dict(valid, type=1)),
            ("non-string-class", dict(valid, **{"class": True})),
            ("string-hmacs", dict(valid, hmacs="abc")),
            ("non-string-hmac", dict(valid, hmacs=[1])),
            ("string-word-hmacs", dict(valid, word_hmacs="abc")),
            ("non-string-word-hmac", dict(valid, word_hmacs=[1])),
        )
        stored = {"index.json": json.dumps({"columns": {col: valid}}).encode("utf-8"),
                  "categories.bin": b"{}"}
        with patch.object(dpapi, "unprotect", return_value=b"{}"), \
                patch.object(dpapi, "load_key", return_value=b"k" * 32):
            loaded = Classifier(None, self.private, {"sensitive_columns": [col]}, stored=stored)
            self.assertEqual(loaded.index["columns"], {col: valid})
        for case, record in cases:
            stored = {"index.json": json.dumps({"columns": {col: record}}).encode("utf-8"),
                      "categories.bin": b"{}"}
            with self.subTest(case=case), \
                    patch.object(dpapi, "unprotect", return_value=b"{}"), \
                    patch.object(dpapi, "load_key", return_value=b"k" * 32):
                with self.assertRaises(PbzError) as caught:
                    Classifier(None, self.private, {"sensitive_columns": [col]}, stored=stored)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "private index could not be read")


class Round15ClassifierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tm = tokens.TokenMap(self.tmp.name)
        self.clf = Classifier(None, None, {})

    def test_long_digits_phones_dates_decimals(self):
        self.assertEqual(self.clf.literal("4111111111111111", "string", None), "pii")
        self.assertEqual(self.clf.literal("4111 1111 1111 1111", "string", None), "pii")
        self.assertTrue(looks_like_phone("4155551212"))
        self.assertIsNone(self.clf.literal("2024-01-01", "string", None))
        self.assertIsNone(self.clf.literal("12/31/2024", "string", None))
        self.assertIsNone(self.clf.literal("1234567890.12", "string", None))
        self.assertIsNone(self.clf.literal("1.25", "string", None))
        note = "card 4111 1111 1111 1111 on 2024-01-01"
        hidden = [note[s:e] for s, e, _lab in self.clf.free_text(note)]
        self.assertIn("4111 1111 1111 1111", hidden)
        self.assertNotIn("2024-01-01", hidden)
        phone = "tel:\n415 555 1212"
        exact = [phone[s:e] for s, e, _lab in self.clf.free_text(phone)]
        self.assertEqual([span for span in exact if "415" in span], ["415 555 1212"])

    def test_sentence_phones_and_emails_in_tmdl_and_pbir(self):
        sentence = "reach ada@example.com or +1 (415) 555-1212 today"
        spans = [sentence[s:e] for s, e, _lab in self.clf.free_text(sentence)]
        self.assertIn("ada@example.com", spans)
        self.assertIn("+1 (415) 555-1212", spans)
        text = "\ttable Sales\n\t\tmeasure M = 1\n\t\t\tdescription: " + sentence + "\n"
        out = tokens.tokenize_tmdl(text, "tables/Sales.tmdl", None, self.clf, self.tm)
        self.assertNotIn("ada@example.com", out)
        self.assertNotIn("415) 555-1212", out)
        back, unknown = tokens.detokenize_tmdl(out, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(back, text)

        raw = "'reach o''brien@example.com or 415-555-1212'"
        body = {
            "$schema": _VISUAL_SCHEMA,
            "visual": {"objects": {"vc": [{"properties": {"t": {"expr": {"Literal": {"Value": raw}}}}}]}}
        }
        pbir = json.dumps(body)
        # Force a JSON unicode escape so the offset map cannot assume 1:1 bytes.
        pbir = pbir.replace("brien@example", "brien\\u0040example")
        pout = tokens.tokenize_pbir(pbir, "definition/pages/p/visuals/v/visual.json", None, self.clf, self.tm)
        self.assertNotIn("brien@example.com", pout)
        self.assertNotIn("brien\\u0040example.com", pout)
        self.assertNotIn("415-555-1212", pout)
        pback, unknown = tokens.detokenize_pbir(pout, self.tm)
        self.assertEqual(unknown, [])
        self.assertEqual(pback, pbir)

    def test_short_nonlatin_exact_index_only(self):
        self.clf.key = b"k" * 32
        self.clf.mode = "index"
        col = "People[Owner]"
        self.clf.col_kind[col] = "person"
        self.clf.hmac_to_col[dpapi.hmac_hex(self.clf.key, "李明")] = col
        self.assertEqual(self.clf.hmac_column("李明"), col)
        self.assertIsNone(self.clf.hmac_column("普通"))
        note = "see 李明 here"
        self.assertTrue(any(note[s:e] == "李明" for s, e, _lab in self.clf.free_text(note)))
        plain = "label 普通 stays"
        self.assertFalse(any("普通" == plain[s:e] for s, e, _lab in self.clf.free_text(plain)))

    def test_non_object_pbir_roots_are_refused(self):
        from pbz.common import PbzError
        for raw, rel in (
            ("[918273, true]", "definition/pages/p1/page.json"),
            ("918273", "definition/pages/p/visuals/v/visual.json"),
            ("true", "definition/report.json"),
        ):
            with self.assertRaises(PbzError) as caught:
                tokens.tokenize_pbir(raw, rel, None, self.clf, self.tm)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertNotIn("918273", str(caught.exception))


class IndexLinkTests(unittest.TestCase):
    def test_index_junction_is_unsafe(self):
        private = tempfile.TemporaryDirectory()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.addCleanup(outside.cleanup)
        link = os.path.join(private.name, "index.json")
        link_detection = nullcontext()
        native = make_junction(None, link, outside.name)
        if native:
            self.addCleanup(os.rmdir, link)
        else:
            Path(link).mkdir()
            real_reparse = common._reparse_link
            link_detection = patch("pbz.classify._reparse_link",
                                   side_effect=lambda path: Path(path) == Path(link) or real_reparse(path))
        with link_detection, self.assertRaises(PbzError) as caught:
            Classifier(None, private.name, {})
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        print(f"PBZ_LINK_BRANCH={'native' if native else 'synthetic'}")

    def test_missing_index_stays_heuristic(self):
        bare = tempfile.TemporaryDirectory()
        self.addCleanup(bare.cleanup)
        heuristic = Classifier(None, bare.name, {})
        self.assertEqual(heuristic.mode, "heuristic")
        self.assertIsNone(heuristic.index)


class _EmptyScandir:
    """Empty os.scandir result supporting iteration and context manager."""

    def __iter__(self):
        return iter(())

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

class IndexGenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = SimpleNamespace(private=self.tmp.name)
        self.a = SimpleNamespace(name="A", mirror_model=self.tmp.name, mirror_report=self.tmp.name)
        self.b = SimpleNamespace(name="B", mirror_model=self.tmp.name)
        self.pol = {"disclosure": "shape"}
        self.cls = "category"
        self.engine_calls = []
        self.model = tmdl.Model()
        definition = Path(self.tmp.name) / "definition"
        (definition / "tables").mkdir(parents=True)
        (definition / "tables" / "T.tmdl").write_text(
            "table T\n\tcolumn Status\n\t\tdataType: string\n\tcolumn Owner\n\t\tdataType: string\n")
        self.model = tmdl.load_model(str(definition))

    def engine(self, verb, payload, timeout=30):
        self.engine_calls.append((verb, payload, timeout))
        cols = {"T[Status]": {"type": "string", "class": self.cls},
                "T[Owner]": {"type": "string", "class": "category"}}
        (Path(self.ws.private) / "index.json").write_text(json.dumps({"columns": cols}))
        dpapi.load_key(self.ws.private)
        cats = {"T[Owner]": ["Ada Jones"]}
        if self.cls == "category":
            cats["T[Status]"] = ["Shared", "Member"]
        dpapi.write_protected(str(Path(self.ws.private) / "categories.bin"), json.dumps(cats).encode())
        return {"ok": True, "tables": [{"table": "T", "rows_bucket": "1-9", "columns": [
            {"column": "Status", "class": self.cls, "card_bucket": "1-9"},
            {"column": "Owner", "class": "category", "card_bucket": "1-9"}]}]}

    def run_index(self, project):
        with patch("pbz.checks.policy_mod.load", return_value=self.pol), \
                patch("pbz.checks.desktop.require_port", return_value=1), \
                patch("pbz.checks.engine_call", self.engine):
            return checks.index(self.ws, project)

    # PKG-T4-03 T05-12
    def test_index_engine_call_contract(self):
        self.run_index(self.a)
        self.assertEqual(self.engine_calls, [
            ("index", {"private_dir": self.ws.private, "port": 1, "category_max": 50,
                       "value_cap": 50000, "disclosure": "shape"}, 1800),
        ])

    def test_project_b_after_index_a_last_and_membership(self):
        self.cls = "high"
        self.run_index(self.b)
        self.cls = "category"
        self.run_index(self.a)  # Pin the order: A overwrites the shared staging store last.
        a = Classifier(self.model, self.ws.private, {}, "A")
        b = Classifier(self.model, self.ws.private, {}, "B")
        self.assertEqual(a.category_values("T", "Status"), ["Shared", "Member"])
        self.assertIsNone(a.literal("Member", "string", ("T", "Status")))
        self.assertEqual(a.literal("New", "string", ("T", "Status")), "T[Status]")
        self.assertIsNone(b.category_values("T", "Status"))
        # Shared is a member in A: rejecting it in B requires identity, not membership.
        self.assertEqual(b.literal("Shared", "string", ("T", "Status")), "T[Status]")
        self.assertEqual(b.literal("Other", "string", ("T", "Status")), "T[Status]")
        with patch("pbz.describe.policy_mod.load", return_value={}):
            self.assertEqual(describe.values(self.ws, self.a, "T[Status]")["values"], ["Shared", "Member"])
            labels_b = describe.values(self.ws, self.b, "T[Status]")
        self.assertNotIn("values", labels_b)
        self.assertNotIn("Shared", json.dumps(labels_b))


    def test_removed_column_cannot_use_stored_membership(self):
        self.run_index(self.a)
        missing = tmdl.Model()
        clf = Classifier(missing, self.ws.private, {}, "A")
        self.assertIsNone(clf.category_values("T", "Status"))
        self.assertEqual(clf.column_class("T", "Status"), "sensitive")
        self.assertEqual(Classifier(None, self.ws.private, {}, "A").category_values("T", "Status"),
                         ["Shared", "Member"])

    def test_publish_hash_mismatch_keeps_previous_generation(self):
        self.run_index(self.a)
        before = index_store.load(self.ws.private, "A")
        self.assertIsNotNone(before)
        manifest = (Path(self.ws.private) / "index-current.json").read_bytes()
        directories = sorted(p for p in Path(self.ws.private).glob("index-*")
                             if p.name != "index-publish.lock")
        for name in ("index.json", "categories.bin"):
            with self.subTest(file=name), self.assertRaises(PbzError) as raised:
                index_store.publish(self.ws.private, "A", {}, expected={name: "0" * 64})
            self.assertEqual(raised.exception.code, "REFUSED")
            self.assertEqual((Path(self.ws.private) / "index-current.json").read_bytes(), manifest)
            self.assertEqual(
                sorted(p for p in Path(self.ws.private).glob("index-*")
                       if p.name != "index-publish.lock"),
                directories,
            )
            self.assertEqual(index_store.load(self.ws.private, "A"), before)

    def test_index_pins_artifacts_before_rebuilding_summary(self):
        rebuild = checks._rebuild_summary
        for name in ("categories.bin", "index.json"):
            with self.subTest(file=name):
                snapshot = {}

                def replace_staging(private_dir, tables, idx=None):
                    for artifact in ("index.json", "categories.bin"):
                        snapshot[artifact] = (Path(private_dir) / artifact).read_bytes()
                    # Replace before rebuilding: both classes and published bytes must be pinned.
                    (Path(private_dir) / name).write_bytes(b'{"columns": {"T[Owner]": {"class": "category"}}}')
                    return rebuild(private_dir, tables, idx=idx)

                with patch("pbz.checks._rebuild_summary", replace_staging):
                    self.run_index(self.a)
                stored = index_store.load(self.ws.private, "A")
                self.assertIsNotNone(stored)
                manifest = json.loads((Path(self.ws.private) / "index-current.json").read_bytes())
                for artifact, raw in snapshot.items():
                    self.assertEqual(stored[artifact], raw)
                    self.assertEqual(manifest["sha256"][artifact], hashlib.sha256(raw).hexdigest())
                summary = json.loads(stored["index-summary.json"])
                self.assertEqual(summary["tables"][0]["columns"][1]["class"], "high")
                self.assertEqual(json.loads(stored["index.json"])["columns"]["T[Owner]"]["class"], "high")
                self.assertNotIn("T[Owner]", json.loads(dpapi.unprotect(stored["categories.bin"])))

    def test_index_publishes_hardener_bytes_after_staging_replacement(self):
        harden = checks.harden_index
        snapshot = {}

        def replace_staging(ws, pol):
            result = harden(ws, pol)
            snapshot.update(result[1])
            path = Path(ws.private) / "index.json"
            idx = json.loads(path.read_bytes())
            idx["columns"]["T[Owner]"]["class"] = "category"
            path.write_bytes(json.dumps(idx).encode("utf-8"))
            return result

        with patch("pbz.checks.harden_index", replace_staging):
            self.run_index(self.a)
        stored = index_store.load(self.ws.private, "A")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["index.json"], snapshot["index.json"])
        self.assertEqual(json.loads(stored["index.json"])["columns"]["T[Owner]"]["class"], "high")
        manifest = json.loads((Path(self.ws.private) / "index-current.json").read_bytes())
        self.assertEqual((Path(self.ws.private) / manifest["generation"] / "index.json").read_bytes(),
                         snapshot["index.json"])

    def test_prune_enumeration_failure_keeps_committed_publication(self):
        for mid_iteration in (False, True):
            with self.subTest(mid_iteration=mid_iteration):
                self.cls = "category"
                self.run_index(self.a)
                path = Path(self.ws.private) / "index-current.json"
                first = json.loads(path.read_bytes())["generation"]
                self.cls = "high"

                def broken_scan(*args):
                    if mid_iteration:
                        yield SimpleNamespace(name="unrelated")
                    raise OSError("enumeration failed")

                kwargs = ({"side_effect": broken_scan} if mid_iteration else
                          {"side_effect": OSError("enumeration failed")})
                with patch("pbz.index_store.os.scandir", **kwargs):
                    self.run_index(self.a)
                manifest = json.loads(path.read_bytes())
                self.assertNotEqual(manifest["generation"], first)
                stored = index_store.load(self.ws.private, "A")
                self.assertIsNotNone(stored)
                self.assertEqual(json.loads(stored["index.json"])["columns"]["T[Status]"]["class"], "high")
                for name, raw in stored.items():
                    self.assertEqual((Path(self.ws.private) / manifest["generation"] / name).read_bytes(), raw)

    def test_category_values_require_matching_known_type(self):
        self.run_index(self.a)
        col = self.model.column("T", "Status")
        for dtype, expected in (("STRING", ["Shared", "Member"]), ("binary", None),
                                ("", ["Shared", "Member"])):
            with self.subTest(dtype=dtype):
                col.data_type = dtype
                clf = Classifier(self.model, self.ws.private, {}, "A")
                self.assertEqual(clf.category_values("T", "Status"), expected)

    def test_prune_failure_does_not_undo_committed_publication(self):
        self.run_index(self.a)
        path = Path(self.ws.private) / "index-current.json"
        first = json.loads(path.read_bytes())["generation"]
        self.cls = "high"
        with patch("pbz.index_store.shutil.rmtree", side_effect=OSError("open handle")):
            self.run_index(self.a)
        manifest = json.loads(path.read_bytes())
        self.assertNotEqual(manifest["generation"], first)
        self.assertTrue((Path(self.ws.private) / first).is_dir())
        stored = index_store.load(self.ws.private, "A")
        self.assertEqual(json.loads(stored["index.json"])["columns"]["T[Status]"]["class"], "high")
        self.assertEqual((Path(self.ws.private) / manifest["generation"] / "index.json").read_bytes(),
                         stored["index.json"])

    def test_prune_reparse_point_is_unlinked_and_unlink_failure_is_harmless(self):
        # T05-9: path-filtered wrappers instead of process-wide call counts.
        # Protected scope for unlink/rmtree: the generation tree root (the
        # private dir holding every generation), everything inside it, and
        # every ancestor of the root, paths normalized (absolute, realpath of
        # the existing prefix) before matching. For scandir the protected
        # scope is the old generation tree itself (root and inside): the
        # prune legitimately enumerates the private dir, but must never
        # traverse the reparse point. Unrelated paths delegate uncounted.
        self.run_index(self.a)
        path = Path(self.ws.private) / "index-current.json"
        first = json.loads(path.read_bytes())["generation"]
        old = Path(self.ws.private) / first
        real_reparse = index_store._reparse_link
        real_unlink, real_rmtree, real_scandir = os.unlink, shutil.rmtree, os.scandir

        def normalized(target):
            absolute = Path(os.path.abspath(str(target)))
            prefix, rest = absolute, []
            while not prefix.exists() and prefix.parent != prefix:
                rest.append(prefix.name)
                prefix = prefix.parent
            resolved = Path(os.path.realpath(prefix))
            for part in reversed(rest):
                resolved = resolved / part
            return Path(os.path.normcase(str(resolved)))

        root = normalized(self.ws.private)
        old_norm = normalized(old)

        def in_scope(target):
            norm = normalized(target)
            return norm == root or root in norm.parents or norm in root.parents

        def in_old_tree(target):
            norm = normalized(target)
            return norm == old_norm or old_norm in norm.parents

        unlinks, rmtrees, scandirs = [], [], []

        def unlink(target, *args, **kwargs):
            if not in_scope(target):
                return real_unlink(target, *args, **kwargs)
            unlinks.append(normalized(target))
            if normalized(target) == old_norm:
                raise OSError("open junction")
            return None  # recorded; do not actually delete a wrong target

        def rmtree(target, *args, **kwargs):
            if not in_scope(target):
                return real_rmtree(target, *args, **kwargs)
            rmtrees.append(normalized(target))
            return None  # recorded; must not traverse the junction

        def scandir(target=None, *args, **kwargs):
            if target is None or not in_old_tree(target):
                return real_scandir(target, *args, **kwargs) if target is not None else real_scandir()
            scandirs.append(normalized(target))
            return _EmptyScandir()

        def reparse(filename):
            return Path(filename) == old or real_reparse(filename)

        with patch("pbz.index_store._reparse_link", reparse), \
                patch("pbz.index_store.os.unlink", unlink), \
                patch("pbz.index_store.os.scandir", scandir), \
                patch("pbz.index_store.shutil.rmtree", rmtree):
            self.run_index(self.a)
        self.assertEqual(unlinks, [old_norm])
        self.assertEqual(rmtrees, [])
        self.assertEqual(scandirs, [])
        self.assertNotEqual(json.loads(path.read_bytes())["generation"], first)
        self.assertIsNotNone(index_store.load(self.ws.private, "A"))

    def test_load_retries_if_manifest_generation_was_pruned(self):
        self.run_index(self.a)
        path = Path(self.ws.private) / "index-current.json"
        stale = path.read_bytes()
        self.cls = "high"
        self.run_index(self.a)
        expected = index_store.load(self.ws.private, "A")
        real_read = index_store.read_checked
        reads = []

        def racing_read(filename, **kwargs):
            if Path(filename) == path:
                reads.append(filename)
                if len(reads) == 1:
                    return stale
            return real_read(filename, **kwargs)

        with patch("pbz.index_store.read_checked", racing_read):
            self.assertEqual(index_store.load(self.ws.private, "A"), expected)
        self.assertEqual(len(reads), 2)

    def test_strict_load_refuses_damaged_project_identity(self):
        self.run_index(self.a)
        self.assertIsNone(index_store.load_strict(self.ws.private, "B"))
        self.assertIsNone(Classifier(self.model, self.ws.private, {}, "B").index)
        for damaged in ({}, {"project": 123}):
            (Path(self.ws.private) / "index-current.json").write_text(json.dumps(damaged))
            for read in (lambda: index_store.load_strict(self.ws.private, "A"),
                         lambda: Classifier(self.model, self.ws.private, {}, "A")):
                with self.subTest(manifest=damaged), self.assertRaises(PbzError) as raised:
                    read()
                self.assertEqual(raised.exception.code, "REFUSED")
                self.assertEqual(str(raised.exception), "REFUSED: private index could not be read")

    def test_audit_and_unused_receive_project_summary(self):
        self.run_index(self.a)
        with patch("pbz.describe.policy_mod.load", return_value={"disclosure": "shape"}):
            self.assertEqual(audit._index(self.ws, self.a)["t"]["cols"]["status"], "1-9")
            self.assertEqual(unused._index_summary(self.ws, self.a)["T"]["rows_bucket"], "1-9")
        with patch("pbz.describe._index_summary", return_value={"T": {}, "U": {
                "columns": [None, 4, {}, {"column": "Status", "card_bucket": "1-9"}]}}):
            summary = audit._index(self.ws, self.a)
        self.assertEqual(summary["t"]["cols"], {})
        self.assertEqual(summary["u"]["cols"], {"status": "1-9"})

    def test_publish_old_generation_pruning(self):
        self.run_index(self.a)
        first = json.loads((Path(self.ws.private) / "index-current.json").read_text())["generation"]
        self.cls = "high"
        self.run_index(self.a)
        directories = [p for p in Path(self.ws.private).glob("index-*") if p.is_dir()]
        self.assertEqual(len(directories), 1)
        self.assertNotEqual(directories[0].name, first)
        stored = index_store.load(self.ws.private, "A")
        self.assertIsNotNone(stored)
        self.assertEqual(json.loads(stored["index.json"])["columns"]["T[Status]"]["class"], "high")

    def test_publish_prunes_symlinks_safely(self):
        self.run_index(self.a)
        target = Path(self.tmp.name) / "keep"
        target.mkdir()
        (target / "marker").write_text("keep")
        link = Path(self.ws.private) / ("index-" + "f" * 32)
        link_detection = nullcontext()
        native = True
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            native = make_junction(None, str(link), str(target))
            if not native:
                # A file stands in for the link so only the unlink branch removes it.
                link.touch()
                real_reparse = index_store._reparse_link
                link_detection = patch.object(index_store, "_reparse_link",
                                              side_effect=lambda path: Path(path) == link or real_reparse(path))
        self.cls = "high"
        with link_detection:
            self.run_index(self.a)
        self.assertFalse(link.is_symlink())
        self.assertFalse(os.path.lexists(link))
        self.assertEqual((target / "marker").read_text(), "keep")
        print(f"PBZ_LINK_BRANCH={'native' if native else 'synthetic'}")

    def test_strict_load_refuses_missing_generation_files(self):
        self.assertIsNone(index_store.load_strict(self.ws.private, "A"))
        self.run_index(self.a)
        self.assertIsNone(index_store.load_strict(self.ws.private, "B"))
        manifest = json.loads((Path(self.ws.private) / "index-current.json").read_text())
        (Path(self.ws.private) / manifest["generation"] / "index.json").unlink()
        self.assertIsNone(index_store.load(self.ws.private, "A"))
        with self.assertRaises(PbzError) as raised:
            index_store.load_strict(self.ws.private, "A")
        self.assertEqual(raised.exception.code, "REFUSED")

    def test_describe_readers_pin_one_generation(self):
        self.run_index(self.a)
        stored = index_store.load(self.ws.private, "A")
        for read in (lambda: describe.describe(self.ws, self.a, "T"),
                     lambda: describe.values(self.ws, self.a, "T[Owner]")):
            with self.subTest(read=read), patch("pbz.index_store.load", return_value=stored) as load, \
                    patch("pbz.index_store.load_strict", side_effect=AssertionError("unexpected reload")), \
                    patch("pbz.describe.policy_mod.load", return_value={}):
                read()
                load.assert_called_once_with(self.ws.private, "A")
        with patch("pbz.index_store.load_strict", side_effect=AssertionError("unexpected reload")):
            self.assertIsNone(Classifier(self.model, self.ws.private, {}, "A", stored=None).index)
        with patch("pbz.index_store.load", side_effect=AssertionError("unexpected reload")):
            self.assertEqual(describe._index_summary(self.ws, self.a, stored=None), {})

    def test_hardened_summary_and_all_artifacts_are_one_generation(self):
        out = self.run_index(self.a)
        stored = index_store.load(self.ws.private, "A")
        idx = json.loads(stored["index.json"])
        cats = json.loads(dpapi.unprotect(stored["categories.bin"]))
        summary = json.loads(stored["index-summary.json"])
        self.assertEqual(out["personal_or_id_columns_hashed"], 1)
        self.assertEqual(idx["columns"]["T[Owner]"]["class"], "high")
        self.assertNotIn("T[Owner]", cats)
        self.assertEqual(summary["tables"][0]["columns"][1]["class"], "high")
        manifest = json.loads((Path(self.ws.private) / "index-current.json").read_text())
        path = Path(self.ws.private) / manifest["generation"] / "categories.bin"
        path.write_bytes(b"mixed generation")
        self.assertIsNone(index_store.load(self.ws.private, "A"))
        with self.assertRaises(PbzError) as raised:
            Classifier(self.model, self.ws.private, {}, "A")
        self.assertEqual(raised.exception.code, "REFUSED")
        self.assertEqual(describe._index_summary(self.ws, self.a), {})
        self.assertEqual(audit._index(self.ws, self.a), {})
        self.assertEqual(unused._index_summary(self.ws, self.a), {})

    def test_kill_before_hardening_never_publishes_personal_category(self):
        # A real child dies after the engine writes a low-cardinality PERSONAL column,
        # before hardening. This fixture would move Owner to high if allowed to finish.
        script = r"""
import json, os, signal, sys
from types import SimpleNamespace
from unittest.mock import patch
from pbz import checks, dpapi
ws = SimpleNamespace(private=sys.argv[1])
def engine(*args, **kwargs):
    with open(os.path.join(ws.private, "index.json"), "w") as f:
        json.dump({"columns": {"T[Owner]": {"type": "string", "class": "category"}}}, f)
    dpapi.load_key(ws.private)
    dpapi.write_protected(os.path.join(ws.private, "categories.bin"), b'{"T[Owner]":["Ada Jones"]}')
    return {"ok": True, "tables": [{"table": "T", "columns": [{"column": "Owner", "class": "category"}]}]}
def kill(*args):
    with open(sys.argv[2], "w") as marker:
        marker.write("harden hook reached")
    os.kill(os.getpid(), signal.SIGTERM)
with patch("pbz.checks.policy_mod.load", return_value={}), patch("pbz.checks.desktop.require_port", return_value=1), patch("pbz.checks.engine_call", engine), patch("pbz.checks.harden_index", kill):
    checks.index(ws, SimpleNamespace(name="A"))
"""
        marker = Path(self.tmp.name) / "harden-reached"
        proc = subprocess.run([sys.executable, "-c", script, self.ws.private, str(marker)], cwd=SKILL,
                              capture_output=True, timeout=30)
        self.assertNotEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertTrue(marker.is_file())
        staged = json.loads((Path(self.ws.private) / "index.json").read_text())
        self.assertEqual(staged["columns"]["T[Owner]"]["class"], "category")
        self.assertIsNone(index_store.load(self.ws.private, "A"))
        self.assertIsNone(Classifier(self.model, self.ws.private, {}, "A").category_values("T", "Owner"))
        self.assertEqual(describe._index_summary(self.ws, self.a), {})
        self.assertEqual(audit._index(self.ws, self.a), {})
        self.assertEqual(unused._index_summary(self.ws, self.a), {})

    def test_failed_reindex_keeps_previous_completed_generation(self):
        self.run_index(self.a)
        before = index_store.load(self.ws.private, "A")
        self.assertIsNotNone(before)
        with patch("pbz.checks.harden_index", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                self.run_index(self.b)
        self.assertEqual(index_store.load(self.ws.private, "A"), before)
        self.assertIsNone(index_store.load(self.ws.private, "B"))


class IndexPublishLockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.private = Path(tmp.name)
        self.lock = self.private / "index-publish.lock"
        self.manifest = self.private / "index-current.json"
        self.blobs = {"index.json": b"{}", "categories.bin": b"cats"}
        self.worker_blobs = {"index.json": b'{"columns": {}}', "categories.bin": b"other cats"}
        self.worker = None
        self.worker_errors = []

    def publish(self, **kwargs):
        kwargs.setdefault("blobs", self.blobs)
        return index_store.publish(str(self.private), "A", {}, **kwargs)

    def test_a_index_2_publish_reuses_verified_digests(self):
        summary = {"tables": []}
        raw = dict(self.blobs, **{"index-summary.json": json.dumps(summary).encode("utf-8")})
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in raw.items()}
        generation = "index-" + "1" * 32
        manifest = {"complete": True, "generation": generation, "project": "A",
                    "sha256": {name: expected[name] for name in index_store.FILES}}
        with patch.object(index_store.uuid, "uuid4", return_value=SimpleNamespace(hex="1" * 32)):
            with self.assertRaises(PbzError) as caught:
                index_store.publish(str(self.private), "A", summary,
                                    expected={"categories.bin": "0" * 64}, blobs=self.blobs)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertFalse(self.manifest.exists())
            self.assertFalse(any(p.is_dir() for p in self.private.iterdir()))
            for pins in (expected, {"categories.bin": expected["categories.bin"]}, None):
                with self.subTest(pins=pins):
                    with patch.object(index_store.hashlib, "sha256", wraps=hashlib.sha256) as digest:
                        index_store.publish(str(self.private), "A", summary, expected=pins, blobs=self.blobs)
                    self.assertEqual(self.manifest.read_bytes(), json.dumps(manifest).encode("utf-8"))
                    for name, data in raw.items():
                        self.assertEqual((self.private / generation / name).read_bytes(), data)
                    shutil.rmtree(self.private / generation)
                    self.assertEqual(digest.call_count, 3)

    def stage_blobs(self):
        for name, raw in self.blobs.items():
            (self.private / name).write_bytes(raw)

    def start_worker(self):
        def run():
            try:
                self.publish(blobs=self.worker_blobs)
            except Exception as exc:
                self.worker_errors.append(exc)

        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()
        self.addCleanup(self.worker.join, 2)

    def worker_finished_during_hook(self):
        self.start_worker()
        self.worker.join(1)
        return not self.worker.is_alive()

    def assert_worker_completed(self):
        self.assertIsNotNone(self.worker, "The competing publisher was never started")
        self.worker.join(2)
        self.assertFalse(self.worker.is_alive(), "The competing publisher did not finish")
        self.assertEqual(self.worker_errors, [])

    def assert_current_generation_exists(self):
        generation = json.loads(self.manifest.read_text(encoding="utf-8"))["generation"]
        self.assertTrue((self.private / generation).is_dir(), generation)

    def test_lock_held_through_manifest_write(self):
        write_text = index_store.write_text
        finished = []

        def write_with_competitor(*args, **kwargs):
            if self.worker is None:
                finished.append(self.worker_finished_during_hook())
            return write_text(*args, **kwargs)

        with patch.object(index_store, "write_text", side_effect=write_with_competitor):
            self.publish()

        self.assert_worker_completed()
        self.assertEqual(finished, [False], "Second publish finished during the manifest hook")
        self.assert_current_generation_exists()
        self.assertEqual(index_store.load(str(self.private), "A"),
                         {**self.worker_blobs, "index-summary.json": b"{}"})
        self.assertTrue(self.lock.is_file())

    def test_lock_acquired_before_staging_reads(self):
        self.stage_blobs()
        read_checked = index_store.read_checked
        finished = []

        def read_with_competitor(*args, **kwargs):
            if self.worker is None:
                finished.append(self.worker_finished_during_hook())
            return read_checked(*args, **kwargs)

        with patch.object(index_store, "read_checked", side_effect=read_with_competitor):
            self.publish(blobs=None)

        self.assert_worker_completed()
        self.assertEqual(finished, [False], "Second publish finished during the staging read hook")
        self.assertTrue(self.lock.is_file())

    def test_lock_held_through_cleanup(self):
        self.publish()
        rmtree = index_store.shutil.rmtree
        finished = []

        def remove_with_competitor(*args, **kwargs):
            if self.worker is None:
                finished.append(self.worker_finished_during_hook())
            return rmtree(*args, **kwargs)

        with patch.object(index_store.shutil, "rmtree", side_effect=remove_with_competitor):
            self.publish()

        self.assert_worker_completed()
        self.assertEqual(finished, [False], "Third publish finished during the cleanup hook")
        self.assert_current_generation_exists()
        self.assertTrue(self.lock.is_file())

    def test_acquire_failure_never_enters_publish_body(self):
        self.lock.mkdir()
        self.stage_blobs()

        with patch.object(index_store, "read_checked", wraps=index_store.read_checked) as read_checked:
            with self.assertRaises((OSError, PbzError)):
                self.publish(blobs=None)

        read_checked.assert_not_called()
        self.assertFalse(self.manifest.exists())
        self.assertEqual([path for path in self.private.glob("index-*")
                          if path.is_dir() and path != self.lock], [])

    def test_release_guard_after_success_and_failure_keeps_lock_file(self):
        self.publish()
        self.assertTrue(self.lock.is_file())

        with self.assertRaises(PbzError) as refused:
            self.publish(expected={"index.json": hashlib.sha256(b'{"changed": true}').hexdigest()})
        self.assertEqual(refused.exception.code, "REFUSED")
        self.assertTrue(self.lock.is_file())

        self.start_worker()
        self.assert_worker_completed()
        self.assertTrue(self.lock.is_file())


class IndexPortabilityTests(unittest.TestCase):
    def test_t05_1_index_guarantees_run_without_link_creation(self):
        classifier_init = Classifier.__init__
        publish = index_store.publish
        observed = set()

        def track_classifier(self, model, private_dir, policy, *args, **kwargs):
            missing_index = private_dir and os.path.isdir(private_dir) and not any(
                os.path.lexists(os.path.join(private_dir, name))
                for name in ("index.json", "index-current.json")
            )
            classifier_init(self, model, private_dir, policy, *args, **kwargs)
            if missing_index and self.mode == "heuristic" and self.index is None:
                observed.add("missing-index heuristic construction")

        def track_publish(private_dir, *args, **kwargs):
            manifest = Path(private_dir) / "index-current.json"
            previous = None
            if manifest.is_file():
                previous = manifest.parent / json.loads(manifest.read_text())["generation"]
            had_previous = previous is not None and previous.is_dir()
            result = publish(private_dir, *args, **kwargs)
            if had_previous and not os.path.lexists(previous):
                observed.add("old-generation pruning")
            return result

        targets = (
            (IndexLinkTests("test_index_junction_is_unsafe"), "PBZ_LINK_BRANCH=synthetic"),
            (IndexLinkTests("test_missing_index_stays_heuristic"), "missing-index heuristic construction"),
            (IndexGenerationTests("test_publish_prunes_symlinks_safely"), "PBZ_LINK_BRANCH=synthetic"),
        )
        for target, guarantee in targets:
            with self.subTest(target=target.id()):
                observed.clear()
                output = StringIO()
                with patch(f"{__name__}.make_junction", return_value=False), \
                        patch.object(os, "symlink", side_effect=OSError("symlink creation unavailable")), \
                        patch.object(Classifier, "__init__", track_classifier), \
                        patch.object(index_store, "publish", side_effect=track_publish), \
                        redirect_stdout(output):
                    result = target.run(unittest.TestResult())
                self.assertEqual(result.testsRun, 1)
                self.assertTrue(result.wasSuccessful(), result.errors + result.failures + result.unexpectedSuccesses)
                self.assertFalse(result.skipped, result.skipped)
                self.assertFalse(result.expectedFailures, result.expectedFailures)
                self.assertIn(guarantee, observed | set(output.getvalue().splitlines()))
                if isinstance(target, IndexGenerationTests):
                    self.assertIn("old-generation pruning", observed)


class TypedSensitivityTests(unittest.TestCase):
    _m2_pull_cache = {}

    @classmethod
    def setUpClass(cls):
        cls._m2_pull_cache = {}

    @classmethod
    def tearDownClass(cls):
        cls._m2_pull_cache.clear()

    _m2_page_path = Path("Mini.Report/definition/pages/p1/page.json")
    _m2_visual_path = _m2_page_path.parent / "visuals/v1/visual.json"
    _m2_definition = Path("Mini.SemanticModel/definition")
    _m2_policy = {
        "sensitive_columns": [
            "Events[SecretDate]", "Events[SecretStamp]", "Events[SecretFlag]", "Events[Name]",
        ],
        "category_columns": ["Events[KindFlag]"],
    }
    _m2_sites = (
        ("SecretDate", "datetime'2024-03-05T00:00:00'"),
        ("SecretDate", "datetime'2024-04-01T00:00:00'", True),
        ("SecretStamp", "datetime'2024-03-05T06:30:00'"),
        ("SecretStamp", "datetimeoffset'2024-03-05T06:30:00'"),
        ("SecretFlag", "true"),
        ("SecretFlag", "false"),
        ("Name", "'Canary Person'"),
        ("OpenDate", "datetime'2025-01-15T00:00:00'"),
        ("OpenFlag", "false"),
        ("KindFlag", "true"),
        ("OpenFlag", "datetime'2025-02-02T00:00:00'"),
        ("OpenDate", "false"),
    )
    _m2_titles = ("true", "datetime'2025-06-01T00:00:00'")

    def _m2_page(self, sites):
        filters = []
        for index, (column, value, *in_site) in enumerate(sites, 1):
            field = {"Column": {
                "Expression": {"SourceRef": {"Entity": "Events"}}, "Property": column,
            }}
            left = {"Column": {
                "Expression": {"SourceRef": {"Source": "e"}}, "Property": column,
            }}
            literal = {"Literal": {"Value": value}}
            if in_site:
                condition = {"In": {"Expressions": [left], "Values": [[literal]]}}
            else:
                condition = {"Comparison": {"ComparisonKind": 0, "Left": left, "Right": literal}}
            filters.append({
                "name": f"f{index}", "field": field, "type": "Categorical",
                "filter": {
                    "Version": 2, "From": [{"Name": "e", "Entity": "Events", "Type": 0}],
                    "Where": [{"Condition": condition}],
                },
            })
        return {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json",
            "name": "p1", "displayName": "Overview", "filterConfig": {"filters": filters},
        }

    def _m2_values(self, page):
        sites = []
        for entry in page["filterConfig"]["filters"]:
            column = entry["field"]["Column"]["Property"]
            condition = entry["filter"]["Where"][0]["Condition"]
            if "Comparison" in condition:
                literal = condition["Comparison"]["Right"]
            else:
                literal = condition["In"]["Values"][0][0]
            sites.append((column, literal["Literal"]["Value"]))
        return sites

    def _m2_table(self):
        columns = {
            "SecretDate": "dateTime", "SecretStamp": "dateTime", "SecretFlag": "boolean",
            "Name": "string", "OpenDate": "dateTime", "OpenFlag": "boolean",
            "KindFlag": "boolean", "Count": "int64", "Amount": "double",
        }
        table = "table Events\n"
        for index, (column, dtype) in enumerate(columns.items(), 1):
            table += (
                f"\n\tcolumn {column}\n\t\tlineageTag: 00000000-0000-0000-0000-{index:012d}\n"
                f"\t\tdataType: {dtype}\n\t\tsourceColumn: {column}\n"
            )
        return table

    def _m2_report_files(self):
        visual = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.10.0/schema.json",
            "name": "v1",
            "visual": {"visualType": "card", "objects": {"general": [{"properties": {
                "title": {"expr": {"Literal": {"Value": self._m2_titles[0]}}},
                "title2": {"expr": {"Literal": {"Value": self._m2_titles[1]}}},
            }}]}},
        }
        return {
            self._m2_page_path: json.dumps(self._m2_page(self._m2_sites), indent=2),
            self._m2_visual_path: json.dumps(visual, indent=2),
        }

    def _m2_write_fixture(self, root, files):
        for relative, content in files.items():
            path = Path(root) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))

    def _m2_tokenizer_fixture(self, root, *, report=False):
        files = {self._m2_definition / "tables/Events.tmdl": self._m2_table()}
        if report:
            files.update(self._m2_report_files())
        self._m2_write_fixture(root, files)
        return tmdl.load_model(str(Path(root) / self._m2_definition))

    def _m2_workspace(self, root, private, policy):
        files = {
            Path("Mini.pbip"): json.dumps({
                "version": "1.0", "artifacts": [
                    {"report": {"path": "Mini.Report"}}, {"dataset": {"path": "Mini.SemanticModel"}},
                ],
            }),
            Path("Mini.SemanticModel/model.tmdl"): "database\n\nref table Events\n",
            self._m2_definition / "tables/Events.tmdl": self._m2_table(),
            Path("Mini.SemanticModel/definition.pbism"): json.dumps({"version": "4.0", "settings": {}}),
            Path("Mini.Report/definition.pbir"): json.dumps({
                "version": "4.0", "datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}},
            }),
            **self._m2_report_files(),
            Path(".pbz/policy.json"): json.dumps({**self._m2_policy, **policy}),
        }
        self._m2_write_fixture(root, files)
        ws = common.Workspace(root)
        ws.private = private
        return ws, ws.project()

    def _m2_pull(self, ws, project):
        mirror.pull(ws, project)
        page = Path(ws.mirror) / self._m2_page_path
        return self._m2_values(json.loads(page.read_text(encoding="utf-8")))

    def _m2_assert_token(self, column, value):
        self.assertTrue(value.startswith("«"), (column, value))
        self.assertIn(f"Events[{column}]", value)

    def _m2_assert_edit_restored(self, root, ws, project, authored):
        real_page = Path(root) / self._m2_page_path
        published = Path(ws.mirror) / self._m2_page_path
        text = published.read_bytes()
        before, after = b'"Overview"', b'"Overview Edited"'
        self.assertEqual(text.count(before), 1)
        self.assertEqual(authored.count(before), 1)
        published.write_bytes(text.replace(before, after, 1))
        # The synthetic report lacks the metadata needed by the Desktop validators.
        with patch("pbz.mirror.desktop.processes", return_value=[]), patch(
            "pbz.mirror.validate.run_stage", return_value=[],
        ):
            result = mirror.push(ws, project)
        self.assertEqual(result["result"], "PUSHED", result)
        self.assertEqual(real_page.read_bytes(), authored.replace(before, after, 1))

    def _m2_sensitive_sites(self, policy):
        key = tuple(sorted(policy.items()))
        if key not in self._m2_pull_cache:
            with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m2_workspace(root, private, policy)
                self._m2_pull_cache[key] = tuple(self._m2_pull(ws, project))
        return self._m2_pull_cache[key]

    # PKG-T4-03 T05-12
    def test_pull_keeps_sensitive_canaries_out_of_every_mirror_file(self):
        canaries = (b"Canary Person", b"2024-03-05T00:00:00", b"2024-04-01T00:00:00",
                    b"2024-03-05T06:30:00")
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m2_workspace(root, private, policy)
                self._m2_pull(ws, project)
                published = Path(ws.mirror)
                self.assertTrue((published / self._m2_page_path).is_file())
                for path in published.rglob("*"):
                    if path.is_file():
                        with self.subTest(file=path.relative_to(published)):
                            body = path.read_bytes()
                            for canary in canaries:
                                self.assertNotIn(canary, body)

    def test_sensitive_datetime_hidden(self):
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy):
                sites = self._m2_sensitive_sites(policy)
                for index in (0, 1):
                    column, value = sites[index]
                    self.assertEqual(column, "SecretDate")
                    self._m2_assert_token(column, value)
                    self.assertNotIn(self._m2_sites[index][1], [value for _, value in sites])

    def test_sensitive_offset_hidden(self):
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy):
                sites = self._m2_sensitive_sites(policy)
                column, value = sites[3]
                self.assertEqual(column, "SecretStamp")
                self._m2_assert_token(column, value)
                self.assertNotIn(self._m2_sites[3][1], [value for _, value in sites])

    def test_sensitive_bool_hidden(self):
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy):
                sites = self._m2_sensitive_sites(policy)
                for column, value in sites[4:6]:
                    self.assertEqual(column, "SecretFlag")
                    self._m2_assert_token(column, value)
                    self.assertNotIn(value, ("true", "false"))
                self.assertNotEqual(sites[4][1], sites[5][1])

    def test_controls_unchanged(self):
        def snapshot(root, published):
            return {path.relative_to(root): path.read_bytes() for path in root.rglob("*")
                    if path.is_file() and not path.is_relative_to(published)}

        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m2_workspace(root, private, policy)
                before = snapshot(Path(root), Path(ws.mirror))
                sites = self._m2_pull(ws, project)
                self.assertEqual(sites[7:], list(self._m2_sites[7:]))
                column, value = sites[6]
                self.assertEqual(column, "Name")
                self._m2_assert_token(column, value)
                visual_path = Path(ws.mirror) / self._m2_visual_path
                visual = json.loads(visual_path.read_text(encoding="utf-8"))
                properties = visual["visual"]["objects"]["general"][0]["properties"]
                self.assertEqual(
                    tuple(properties[title]["expr"]["Literal"]["Value"] for title in ("title", "title2")),
                    self._m2_titles,
                )
                self.assertEqual(mirror.push(ws, project)["result"], "NOTHING_TO_PUSH")
                self.assertEqual(snapshot(Path(root), Path(ws.mirror)), before)

    def test_restoration_after_edit(self):
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m2_workspace(root, private, policy)
                authored = (Path(root) / self._m2_page_path).read_bytes()
                sites = self._m2_pull(ws, project)
                self.assertEqual(
                    [column for column, _ in sites[:6]],
                    [site[0] for site in self._m2_sites[:6]],
                )
                for column, value in sites[:6]:
                    self._m2_assert_token(column, value)
                self._m2_assert_edit_restored(root, ws, project, authored)

    def test_collision_pair_distinct_tokens(self):
        for policy in ({}, {"literals": "strict"}):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m2_workspace(root, private, policy)
                authored = (Path(root) / self._m2_page_path).read_bytes()
                sites = self._m2_pull(ws, project)
                for column, value in sites[2:4]:
                    self.assertEqual(column, "SecretStamp")
                    self._m2_assert_token(column, value)
                self.assertNotEqual(sites[2][1], sites[3][1])
                self._m2_assert_edit_restored(root, ws, project, authored)

    def test_generated_tokens_match_recognition_grammar(self):
        labels = ["T" * 400 + "[C]", "A»B[C]", "A«B[C]", "A\nB[C]", "A\rB[C]",
                  'A"B[C]', "A\\B[C]", "A\x01B[C]", "A\x7fB[C]", "Normal[Col]"]
        with tempfile.TemporaryDirectory() as tmp:
            tm = tokens.TokenMap(tmp)
            for i, label in enumerate(labels):
                with self.subTest(index=i):
                    tok = tm.lit(label, f"v{i}", "string", "pbir_full", '"raw"')
                    self.assertEqual(tm.get(tok)["label"], label)
                    self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(tok))
                    self.assertIsNotNone(tokens.FULL_JSON_TOKEN_RE.fullmatch(json.dumps(tok, ensure_ascii=False)))
                    self.assertIsNotNone(tokens.ESC_TOKEN_RE.fullmatch(json.dumps(tok)[1:-1]))
                    self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in tok))
                    self.assertEqual(tokens.detokenize_pbir(json.dumps(tok), tm), ('"raw"', []))
            tm._validate()
            self.assertEqual(tm.lit("Normal[Col]", "x", "string", "pbir_full", '"r"'), "«Normal[Col]#2»")

    def test_typed_literal_round_trip(self):
        for raw in ("datetimeoffset'2024-03-05T06:30:00+02:00'", "datetime'2025-01-15T00:00:00'",
                    "'x'", "5L", "1.5D", "true", "null"):
            with self.subTest(raw=raw):
                self.assertEqual(pbir.encode_literal(*pbir.decode_literal(raw)), raw)

    def test_sensitive_offset_token_preserves_type(self):
        raw = "datetimeoffset'2024-03-05T06:30:00+02:00'"
        text = json.dumps(self._m2_page([("SecretStamp", raw)]))
        with tempfile.TemporaryDirectory() as tmp:
            tm = tokens.TokenMap(tmp)
            clf = Classifier(None, None, self._m2_policy)
            out = tokens.tokenize_pbir(text, "definition/pages/p1/page.json", None, clf, tm)
            self.assertNotIn(raw, out)
            tok, = tokens.TOKEN_RE.findall(out)
            self.assertEqual(tm.get(tok)["vtype"], "datetimeoffset")
            self.assertEqual(tokens.detokenize_pbir(out, tm), (text, []))
            self.assertEqual(pbir.decode_literal(raw)[1], tm.get(tok)["vtype"])

    def test_unit_pins(self):
        stamp = "2024-03-05T06:30:00"
        offset = "datetimeoffset'2024-03-05T06:30:00'"
        with self.subTest(pin="encode datetimeoffset"):
            self.assertEqual(pbir.encode_literal(stamp, "datetimeoffset"), offset)

        with tempfile.TemporaryDirectory() as tmp:
            tm = tokens.TokenMap(tmp)
            for label, value, vtype, expected in (
                ("Events[SecretStamp]", stamp, "datetimeoffset", offset),
                ("Events[SecretFlag]", True, "bool", "true"),
                ("Events[SecretFlag]", False, "bool", "false"),
                ("Events[OpenDate]", "2025-01-15T00:00:00", "datetime", "datetime'2025-01-15T00:00:00'"),
            ):
                with self.subTest(pin="fallback", value=value, vtype=vtype):
                    tok = tm.lit(label, value, vtype, "other_ctx", "ignored")
                    self.assertEqual(tokens.detokenize_pbir(json.dumps(tok), tm), (json.dumps(expected), []))

            self.assertEqual(pbir.decode_literal(offset), (stamp, "datetimeoffset"))
            self.assertEqual(pbir.decode_literal("true"), (True, "bool"))
            for policy in ({}, {"literals": "strict"}):
                with self.subTest(pin="index category", policy=policy):
                    clf = Classifier(None, None, policy)
                    clf.mode = "index"
                    clf.index = {"columns": {"T[Kind]": {"class": "category", "type": "string"}}}
                    clf.categories = {"T[Kind]": ["2024-01-01T00:00:00"]}
                    self.assertEqual(clf.literal(True, "bool", ("T", "Kind")), "T[Kind]")
                    self.assertEqual(clf.literal("2025-05-05T00:00:00", "datetime", ("T", "Kind")), "T[Kind]")
                    self.assertIsNone(clf.literal("2024-01-01T00:00:00", "datetime", ("T", "Kind")))

            definition = Path(tmp) / "definition"
            (definition / "tables").mkdir(parents=True)
            (definition / "model.tmdl").write_text("model Model\n\nref table T\n", encoding="utf-8")
            (definition / "tables/T.tmdl").write_text(
                "table T\n\tcolumn A\n\t\tdataType: string\n", encoding="utf-8",
            )
            model = tmdl.load_model(str(definition))
            clf = Classifier(model, None, {"category_columns": ["T[Gone]"]})
            clf.index = {"columns": {}}
            self.assertEqual(clf.column_class("T", "Gone"), "sensitive")

            tm2 = tokens.TokenMap(str(Path(tmp) / "hmac"))
            tok = tm2.lit("T[B]", True, "bool", "pbir_full", '"true"')
            key = b"k" * 32
            digest = dpapi.hmac_hex(key, "true")
            self.assertEqual(tm2.find_by_hmac(key, "T[B]", digest), tok)
            self.assertIsNone(tm2.find_by_hmac(key, "T[Other]", digest))

    def test_dispatch_arguments(self):
        class RecordingClassifier(Classifier):
            def __init__(self, model, policy):
                super().__init__(model, None, policy)
                self.calls = []

            def literal(self, value, vtype, column):
                self.calls.append((value, vtype, column))
                return super().literal(value, vtype, column)

        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
            model = self._m2_tokenizer_fixture(root, report=True)
            clf = RecordingClassifier(model, self._m2_policy)
            tm = tokens.TokenMap(private)
            page = (Path(root) / self._m2_page_path).read_text(encoding="utf-8")
            relative = "definition/pages/p1/page.json"
            tokens.tokenize_pbir(page, relative, model, clf, tm)
            extra = self._m2_page((
                ("Count", "5L"), ("Amount", "1.5D"), ("OpenFlag", "datetime'2025-02-02T00:00:00'"),
            ))
            tokens.tokenize_pbir(json.dumps(extra), relative, model, clf, tm)
            visual = (Path(root) / self._m2_visual_path).read_text(encoding="utf-8")
            tokens.tokenize_pbir(
                visual, "definition/pages/p1/visuals/v1/visual.json", model, clf, tm,
            )

        for call in (
            (True, "bool", ("Events", "SecretFlag")),
            (False, "bool", ("Events", "SecretFlag")),
            ("2024-03-05T00:00:00", "datetime", ("Events", "SecretDate")),
            ("Canary Person", "string", ("Events", "Name")),
            (5, "number", ("Events", "Count")),
            (1.5, "number", ("Events", "Amount")),
            (True, "bool", None),
            ("2025-06-01T00:00:00", "datetime", None),
            ("2025-02-02T00:00:00", "datetime", ("Events", "OpenFlag")),
            (False, "bool", ("Events", "OpenDate")),
        ):
            with self.subTest(call=call):
                self.assertIn(call, clf.calls)
        with self.subTest(column="SecretStamp"):
            stamp = ("2024-03-05T06:30:00", "datetime", ("Events", "SecretStamp"))
            self.assertGreaterEqual(clf.calls.count(stamp), 2)
        for value, vtype, column in clf.calls:
            if isinstance(value, bool):
                self.assertEqual(vtype, "bool")
            if isinstance(value, str) and column in (("Events", "SecretDate"), ("Events", "SecretStamp")):
                self.assertEqual(vtype, "datetime")

    def test_raw_spellings_round_trip(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
            model = self._m2_tokenizer_fixture(root)
            clf = Classifier(model, None, self._m2_policy)
            tm = tokens.TokenMap(private)
            page = self._m2_page((("SecretFlag", "true"), ("SecretFlag", "true\n")))
            output = tokens.tokenize_pbir(
                json.dumps(page), "definition/pages/p1/page.json", model, clf, tm,
            )
            sites = self._m2_values(json.loads(output))
            for _, site in sites:
                self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(site), sites)
            self.assertNotEqual(sites[0][1], sites[1][1])
            restored, unknown = tokens.detokenize_pbir(output, tm)
            self.assertEqual(unknown, [])
            self.assertEqual(
                self._m2_values(json.loads(restored)), [("SecretFlag", "true"), ("SecretFlag", "true\n")],
            )


class EmbeddedRowConstructorTests(unittest.TestCase):
    _m3_events_cache = None

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls._m3_events_cache = cls._m3_model(tmp.name, {"Events": cls.EVENTS})
        cls._m3_events_doc_hash = cls._m3_doc_hash()
        cls._m3_public_pull_cache = {}
        cls.addClassCleanup(cls._m3_public_pull_cache.clear)

    @classmethod
    def _m3_doc_hash(cls):
        return {
            path: hashlib.sha256(doc.text.encode("utf-8")).digest()
            for path, doc in cls._m3_events_cache.docs.items()
        }

    @classmethod
    def tearDownClass(cls):
        unittest.TestCase().assertEqual(cls._m3_doc_hash(), cls._m3_events_doc_hash)
        cls._m3_events_cache = None

    EVENTS = [
        ("Name", "string"), ("Amount", "double"), ("When", "dateTime"),
        ("Kind", "string"), ("R", "string"), ("X", "double"), ("Net Amount", "double"),
    ]
    _m3_modes = ({}, {"literals": "strict"})
    _m3_edit = b"/// harmless m3 edit\n"
    _m3_rows = '{{"qz-4815 widget", 7}, {"qz-90210 gadget", 67890}}'
    _m3_type = "type table [Name = text, Amount = number]"
    _m3_names = '{"Name", "Amount"}'
    _m3_context = 'List.Contains(Table.Column(Table.FromRows({{12345}}, {"Amount"}), "Amount"), [Amount])'
    _m3_context_default = 'List.Contains(Table.FromList({1}, null, {"Amount"}, 12345), [Amount])'
    _m3_comment = ('Table.FromRows({{/* contact a@b.co */ "qz-4815 widget", 7}, '
                   '{Table.FromRecords({424242})}}, SomeHeader)')

    def _m3_tm(self):
        result = object.__new__(tokens.TokenMap)
        result.data = {"version": 1, "next": {}, "tokens": {}, "keys": {}}
        result.dirty = False
        return result

    @staticmethod
    def _m3_header(table, columns):
        header = f"table {table}\n"
        for name, dtype in columns:
            if " " in name:
                name = f"'{name}'"
            header += f"\tcolumn {name}\n\t\tdataType: {dtype}\n"
        return header

    @classmethod
    def _m3_model(cls, root, spec):
        tables = Path(root) / "tables"
        tables.mkdir()
        for table, columns in spec.items():
            (tables / f"{table}.tmdl").write_text(
                cls._m3_source(table, columns, "0"), encoding="utf-8",
            )
        return tmdl.load_model(root)

    def _m3_events(self):
        return self._m3_events_cache

    @classmethod
    def _m3_source(cls, table, columns, expr, kind="m"):
        return (
            cls._m3_header(table, columns)
            + f"\tpartition {table} = {kind}\n\t\tmode: import\n\t\tsource = {expr}\n"
        )

    def _m3_tok(self, source, model, policy=None, clf=None):
        tm = self._m3_tm()
        if clf is None:
            clf = Classifier(model, None, policy or {})
        return tokens.tokenize_tmdl(source, "tables/Events.tmdl", model, clf, tm), tm

    def _m3_roundtrip(self, source, model, policy=None, clf=None):
        output, tm = self._m3_tok(source, model, policy, clf)
        self.assertEqual(tokens.detokenize_tmdl(output, tm), (source, []))
        return output

    def _m3_sig(self, expr):
        return lexers.significant(lexers.lex_m(expr, 0))

    def _m3_tokens_in(self, text):
        import re

        return re.findall(r"«[^»]*»", text)

    def _m3_source_line(self, text):
        return next(line for line in text.splitlines() if "source =" in line)

    def _m3_line_tokens(self, line):
        return [token.split("#", 1)[0] for token in self._m3_tokens_in(line)]

    def _m3_patch_dpapi(self):
        if os.name != "nt":
            # These synthetic workspaces exercise pull and push on hosts without Windows DPAPI.
            self.enterContext(patch.object(dpapi, "protect", side_effect=lambda data: data))
            self.enterContext(patch.object(dpapi, "unprotect", side_effect=lambda data: data))

    def _m3_workspace(self, root, private, tables, policy):
        self._m3_patch_dpapi()
        m2 = TypedSensitivityTests()
        visual = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.10.0/schema.json",
            "name": "v1",
            "visual": {"visualType": "card", "objects": {"general": [{"properties": {
                "title": {"expr": {"Literal": {"Value": m2._m2_titles[0]}}},
                "title2": {"expr": {"Literal": {"Value": m2._m2_titles[1]}}},
            }}]}},
        }
        files = {
            Path("Mini.pbip"): json.dumps({
                "version": "1.0", "artifacts": [
                    {"report": {"path": "Mini.Report"}}, {"dataset": {"path": "Mini.SemanticModel"}},
                ],
            }),
            Path("Mini.SemanticModel/model.tmdl"): "database\n\n" + "".join(
                f"ref table {table}\n" for table in tables
            ),
            Path("Mini.SemanticModel/definition.pbism"): json.dumps({"version": "4.0", "settings": {}}),
            Path("Mini.Report/definition.pbir"): json.dumps({
                "version": "4.0", "datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}},
            }),
            m2._m2_page_path: json.dumps(m2._m2_page([]), indent=2),
            m2._m2_visual_path: json.dumps(visual, indent=2),
            Path(".pbz/policy.json"): json.dumps({
                "sensitive_columns": [
                    f"{table}[{column}]" for table, (columns, _, _) in tables.items()
                    for column, _ in columns if column in ("Name", "Amount")
                ],
                **policy,
            }),
        }
        for table_index, (table, (columns, kind, expr)) in enumerate(tables.items(), 1):
            source = self._m3_source(table, columns, expr, kind)
            for index, (column, _) in enumerate(columns, 1):
                source = source.replace(
                    f"\tcolumn {column}\n",
                    f"\tcolumn {column}\n"
                    f"\t\tlineageTag: 00000000-0000-0000-{table_index:04d}-{index:012d}\n",
                    1,
                )
            files[self._m3_table_path(table)] = source
        for relative, content in files.items():
            path = Path(root) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))
        ws = common.Workspace(root)
        ws.private = private
        return ws, ws.project()

    def _m3_table_path(self, table):
        return Path(f"Mini.SemanticModel/definition/tables/{table}.tmdl")

    def _m3_forms(self):
        rows, header, names = self._m3_rows, self._m3_type, self._m3_names
        columns = self.EVENTS[:2]
        amount = [self.EVENTS[1]]
        return {
            "FDataTable": (columns, "calculated", f'DATATABLE("Name", STRING, "Amount", DOUBLE, {rows})'),
            "FHashType": (columns, "m", f"#table({header}, {rows})"),
            "FHashNames": (columns, "m", f"#table({names}, {rows})"),
            "FFromRowsType": (columns, "m", f"Table.FromRows({rows}, {header})"),
            "FFromRowsNames": (columns, "m", f"Table.FromRows({rows}, {names})"),
            "FFromRecords": (columns, "m", 'Table.FromRecords({[Name = "qz-4815 widget", Amount = 7], '
                             '[Name = "qz-90210 gadget", Amount = 67890]})'),
            "FFromColumns": (columns, "m", 'Table.FromColumns({{"qz-4815 widget", "qz-90210 gadget"}, '
                             f"{{7, 67890}}}}, {names})"),
            "FFromList": (amount, "m", 'Table.FromList({7, 67890}, null, {"Amount"})'),
            "FHashAmount": (amount, "m", '#table({"Amount"}, {{7}, {67890}})'),
        }

    def _m3_assert_hidden(self, authored, published, columns):
        spellings = ("67890",)
        if len(columns) == 2:
            spellings = ("qz-4815 widget", "qz-90210 gadget", *spellings)
        for spelling in spellings:
            self.assertIn(spelling, authored)
            self.assertNotIn(spelling, published)

    def _m3_push_restored(self, root, ws, project, paths):
        originals = {}
        for path in paths:
            originals[path] = (Path(root) / path).read_bytes()
            published = Path(ws.mirror) / path
            published.write_bytes(self._m3_edit + published.read_bytes())
        with patch("pbz.mirror.desktop.processes", return_value=[]), patch(
            "pbz.mirror.validate.run_stage", return_value=[],
        ):
            result = mirror.push(ws, project)
        self.assertEqual(result["result"], "PUSHED", result)
        for path, original in originals.items():
            self.assertEqual((Path(root) / path).read_bytes(), self._m3_edit + original)

    def _m3_public_pull_workspace(self, policy, *, consume=False):
        key = tuple(sorted(policy.items()))
        if key not in self._m3_public_pull_cache:
            cls = type(self)
            root = cls.enterClassContext(tempfile.TemporaryDirectory())
            private = cls.enterClassContext(tempfile.TemporaryDirectory())
            tables = self._m3_forms()
            ws, project = self._m3_workspace(root, private, tables, policy)
            mirror.pull(ws, project)
            self._m3_public_pull_cache[key] = (root, private, ws, project, tables)
        elif consume:
            self._m3_patch_dpapi()
        if consume:
            # A push modifies this workspace. A later equivalence test needs a fresh pull.
            return self._m3_public_pull_cache.pop(key)
        return self._m3_public_pull_cache[key]

    def test_public_pull_equivalence(self):
        expected_labels = {
            "FDataTable": ("Name", "Amount", "Name", "Amount"),
            "FHashType": ("Name", "Amount", "Name", "Amount"),
            "FHashNames": ("Name", "Amount", "Name", "Amount"),
            "FFromRowsType": ("Name", "Amount", "Name", "Amount"),
            "FFromRowsNames": ("Name", "Amount", "Name", "Amount"),
            "FFromRecords": ("Name", "Amount", "Name", "Amount"),
            "FFromColumns": ("Name", "Name", "Amount", "Amount"),
            "FFromList": ("Amount", "Amount"),
            "FHashAmount": ("Amount", "Amount"),
        }
        fragments = ("{7}", "{7,", ", 7}", ", 7,", "Amount = 7]")
        for policy in self._m3_modes:
            with self.subTest(policy=policy):
                root, _private, ws, project, tables = self._m3_public_pull_workspace(policy)
                paired_lines = {}
                for table, (columns, _, _) in tables.items():
                    with self.subTest(table=table):
                        path = self._m3_table_path(table)
                        authored = (Path(root) / path).read_text(encoding="utf-8")
                        published = (Path(ws.mirror) / path).read_text(encoding="utf-8")
                        line = self._m3_source_line(published)
                        if table in ("FFromList", "FHashAmount"):
                            paired_lines[table] = line
                        self._m3_assert_hidden(authored, published, columns)
                        for column, _ in columns:
                            self.assertEqual(line.count(f"«{table}[{column}]#"), 2)
                        self.assertEqual(
                            self._m3_line_tokens(line),
                            [f"«{table}[{column}]" for column in expected_labels[table]],
                        )
                        authored_line = self._m3_source_line(authored)
                        self.assertTrue(any(fragment in authored_line for fragment in fragments))
                        for fragment in fragments:
                            self.assertNotIn(fragment, line)
                self.assertEqual(
                    [token.replace("FFromList", "T") for token in self._m3_line_tokens(paired_lines["FFromList"])],
                    [token.replace("FHashAmount", "T") for token in self._m3_line_tokens(paired_lines["FHashAmount"])],
                )

    def test_public_pull_push_restores_each_file(self):
        for policy in self._m3_modes:
            with self.subTest(policy=policy):
                root, _private, ws, project, tables = self._m3_public_pull_workspace(policy, consume=True)
                for table, (columns, _, _) in tables.items():
                    path = self._m3_table_path(table)
                    self._m3_assert_hidden(
                        (Path(root) / path).read_text(encoding="utf-8"),
                        (Path(ws.mirror) / path).read_text(encoding="utf-8"), columns,
                    )
                self._m3_push_restored(root, ws, project, [self._m3_table_path(table) for table in tables])

    def test_public_category_text_visible(self):
        tables = {
            "FCatHash": ([("Kind", "string")], "m", '#table({"Kind"}, {{"Internal"}})'),
            "FCatList": ([("Kind", "string")], "m", 'Table.FromList({"Internal"}, null, {"Kind"})'),
        }
        policy = {"category_columns": [f"{table}[Kind]" for table in tables]}
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
            ws, project = self._m3_workspace(root, private, tables, policy)
            mirror.pull(ws, project)
            for table in tables:
                path = Path(ws.mirror) / self._m3_table_path(table)
                self.assertIn("Internal", path.read_text(encoding="utf-8"))

    def test_public_uncertain_fromrows_withheld(self):
        columns = self.EVENTS[:2]
        tables = {"FUncertain": (columns, "m", f"Table.FromRows({self._m3_rows})")}
        path = self._m3_table_path("FUncertain")
        fragments = ("{7}", "{7,", ", 7}", ", 7,")
        for policy in self._m3_modes:
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as private:
                ws, project = self._m3_workspace(root, private, tables, policy)
                mirror.pull(ws, project)
                authored = (Path(root) / path).read_text(encoding="utf-8")
                published = (Path(ws.mirror) / path).read_text(encoding="utf-8")
                self._m3_assert_hidden(authored, published, columns)
                authored_line = self._m3_source_line(authored)
                published_line = self._m3_source_line(published)
                self.assertEqual(len(self._m3_tokens_in(published_line)), 1)
                self.assertTrue(any(fragment in authored_line for fragment in fragments))
                for fragment in fragments:
                    self.assertNotIn(fragment, published_line)
                self._m3_push_restored(root, ws, project, [path])

    def test_unit_equivalence_eight_forms(self):
        model = self._m3_events()
        forms = self._m3_forms()
        del forms["FHashAmount"]
        forms["FFromList"] = (
            [self.EVENTS[0]], "m",
            'Table.FromList({"qz-4815 widget", "qz-90210 gadget"}, null, {"Name"})',
        )
        for policy in self._m3_modes:
            for form, (_, kind, expr) in forms.items():
                with self.subTest(policy=policy, form=form):
                    source = self._m3_source("Events", self.EVENTS, expr, kind)
                    line = self._m3_source_line(self._m3_roundtrip(source, model, policy))
                    for spelling in ("qz-4815 widget", "qz-90210 gadget", "67890", "7"):
                        self.assertNotIn(spelling, line)

    def test_unit_category_pairing_states(self):
        model = self._m3_events()
        forms = ('#table({"Kind"}, {{"Internal"}})', 'Table.FromList({"Internal"}, null, {"Kind"})')
        for policy in self._m3_modes:
            for state in ("heuristic", "index"):
                with self.subTest(policy=policy, state=state):
                    pol = {"category_columns": ["Events[Kind]"], **policy}
                    clf = Classifier(model, None, pol)
                    if state == "index":
                        clf.index = {"columns": {"Events[Kind]": {}}}
                        clf.categories = {"Events[Kind]": ["Internal", "External"]}
                        clf.mode = "index"
                        clf.key = b"m3-test-key"
                    expected = "«Events[Kind]#" if policy and state == "heuristic" else "Internal"
                    for expr in forms:
                        source = self._m3_source("Events", self.EVENTS, expr)
                        self.assertIn(expected, self._m3_roundtrip(source, model, clf=clf))

    def test_explicit_policy_string_hidden(self):
        model = self._m3_events()
        forms = (
            '#table({"Name", "Amount"}, {{"qz-4815 widget", 7}})',
            'Table.FromRows({{"qz-4815 widget", 7}}, {"Name", "Amount"})',
            'Table.FromRecords({[Name = "qz-4815 widget", Amount = 7]})',
        )
        for policy in self._m3_modes:
            pol = {"sensitive_columns": ["Events[Name]", "Events[Amount]"], **policy}
            for expr in forms:
                with self.subTest(policy=policy, expr=expr):
                    source = self._m3_source("Events", self.EVENTS, expr)
                    self.assertNotIn("qz-4815 widget", self._m3_roundtrip(source, model, pol))

    def _shape_problems(self, line, output, spellings, payload_count, shape):
        problems = [f"spelling {spelling!r} appears in output" for spelling in spellings if spelling in output]
        count = line.count("«payload:")
        if count != payload_count:
            problems.append(f"expected {payload_count} payload tokens, found {count}")
        if shape in ("g", "h") and re.search(r"[0-9]", re.sub(r"«[^»]*»", "", line)):
            problems.append("readable digit outside payload token")
        if shape == "extraValues" and "731" in output:
            problems.append("spelling '731' appears in output")
        return problems

    def test_uncertain_shapes_withheld(self):
        import re

        model = self._m3_events()
        cases = (
            ("a", f"Table.FromRows({self._m3_rows})", ("qz-4815 widget", "qz-90210 gadget", "67890"), 1),
            ("b", 'Table.FromRows({{"qz-4815 widget", 7}}, SomeHeader("a@b.co"))',
             ("qz-4815 widget", "a@b.co"), 1),
            ("c", '#table({"Name", "Amount"}, {{"qz-4815 widget", 7, 99999}})', ("99999",), 1),
            ("d", 'Table.FromRecords({[Name = "qz-4815 widget", Amount = 7], 424242})', ("424242",), 1),
            ("e", '#table({"Name", "Amount"}, {{"qz-4815 widget", 12345}})', ("12345",), 1),
            ("f", 'Table.FromRows({List.Combine({{12345}, {67890}})}, {"Amount"})', ("12345", "67890"), 1),
            ("g", '#table({"Amount"}, {{1, 2} & {3}})', (), 1),
            ("h", '#table({"Amount"}, {{731}} & {{842}})', (), 1),
            ("i", 'DATATABLE("Amount", "Amount2", {{731}})', ("731",), 1),
            ("j", '#table(type table [Amount = number] extra, {{731}})', ("731",), 1),
            ("k", '#table({"Amount"}, {{731})', ("731",), 1),
            ("l", 'Table.FromList({731, 842}, MySplitter, {"Amount"})', ("731", "842"), 1),
            ("m", 'Table.FromList({731}, null, {"Amount", "Name"})', ("731",), 1),
            ("n", 'Table.FromList({731, 842}, null, {"Amount"}, 1 + 2)', ("731", "842"), 1),
            ("o", 'Table.FromList({731}, MySplitter, {"Amount"}, 1 + 2)', ("731",), 2),
            ("p", 'Table.FromList({}, null, {"Amount"}, Number.FromText("67890"))', ("67890",), 1),
            ("q", 'Table.FromList({}, null, {"Amount", "Name"}, 12345)', ("12345",), 1),
            ("r", '#table({"Amount"}, {{731}}', ("731",), 1),
            ("s", 'DATATABLE("Amount", DOUBLE, {{731}}', ("731",), 1),
            ("t", '#table({"Amount"}, {{[731}})', ("731",), 1),
            ("u", '#table({"Amount"}, {{731]}})', ("731",), 1),
            ("v", 'Table.FromRows({{731]}}, {"Amount"})', ("731",), 1),
            ("w", '#table({"Amount"}, {{({731)}}})', ("731",), 1),
            ("x", 'Table.FromRows({{731}}, , {"Amount"})', ("731",), 1),
            ("y", '#table(, {{731}})', ("731",), 1),
            ("extraValues", 'Table.FromList({731}, null, {"Amount"}, null, 5)', (), 0),
        )
        for shape, expr, spellings, payload_count in cases:
            with self.subTest(shape=shape):
                if shape == "e":
                    source = f"expression Shared = {expr}\n"
                    tm = self._m3_tm()
                    empty = tmdl.Model()
                    output = tokens.tokenize_tmdl(source, "model.tmdl", empty, Classifier(empty, None, {}), tm)
                    line = output
                else:
                    kind = "calculated" if shape in ("i", "s") else "m"
                    source = self._m3_source("Events", self.EVENTS, expr, kind)
                    output, tm = self._m3_tok(source, model)
                    line = self._m3_source_line(output)
                self.assertFalse(self._shape_problems(line, output, spellings, payload_count, shape))
                if shape == "b":
                    self.assertIn("«pii#", output)
                if shape in ("g", "h", "r", "s"):
                    self.assertNotIn("«Events[Amount]#", line)
                if shape == "n":
                    self.assertEqual(line.count("«Events[Amount]#"), 2)
                    self.assertIn('"Amount"', output)
                    self.assertTrue(re.search(
                        r'Table\.FromList\(\{«Events\[Amount\]#\d+», «Events\[Amount\]#\d+»\}, null, \{"Amount"\}, «payload:',
                        line,
                    ))
                if shape == "o":
                    self.assertTrue(re.search(
                        r'Table\.FromList\(«payload:[^»]*», MySplitter, \{"Amount"\}, «payload:', line,
                    ))
                if shape == "p":
                    self.assertIn("{}", output)
                    self.assertTrue(re.search(r'Table\.FromList\(\{\}, null, \{"Amount"\}, «payload:', line))
                if shape == "q":
                    self.assertTrue(re.search(r'Table\.FromList\(\{\}, null, \{"Amount", "Name"\}, «payload:', line))
                if shape == "r":
                    self.assertTrue(re.search(r'#table\(\{"Amount"\}, «payload:', line))
                    self.assertTrue(line.rstrip().endswith("»"))
                if shape == "s":
                    self.assertTrue(re.search(r'DATATABLE\("Amount", DOUBLE, «payload:', line))
                    self.assertTrue(line.rstrip().endswith("»"))
                if shape == "extraValues":
                    self.assertEqual(line.count("«Events[Amount]#"), 1)
                    self.assertIn(", null, 5)", line)
                self.assertEqual(tokens.detokenize_tmdl(output, tm), (source, []))

    def test_shape_problems_flags_readable_digits_outside_tokens(self):
        line = 'source = #table({"Amount"}, «payload:Events#1») & {{731}}'
        output = line
        self.assertTrue(self._shape_problems(line, output, (), 1, "g"), "readable digits outside payload token")

    def _m3_row_bindings(self, expr, model, expected):
        sig = self._m3_sig(expr)
        result = tokens.bind_literals(sig, "m", "Events", model)
        self.assertIsInstance(result, tuple)
        binding, _ = result
        actual = [
            (tok.value if tok.kind == "str" else tok.text, binding.get(index))
            for index, tok in enumerate(sig)
            if (tok.kind == "str" and tok.value in expected)
            or (tok.kind == "num" and tok.text in expected)
        ]
        self.assertEqual(actual, [(value, ("Events", column, "row")) for value, column in expected.items()])

    def test_attribution_correctness(self):
        import re

        model = self._m3_events()
        with self.subTest(item="a"):
            expr = '#table(type table [Name = text, Amount = number], {{Text.Repeat("x", 3), 67890}})'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertEqual(
                [token.split("#", 1)[0] for token in self._m3_tokens_in(output)],
                ["«Events[Name]", "«Events[Name]", "«Events[Amount]"],
            )
        with self.subTest(item="b"):
            expr = '#table({"Amount"}, {{Number.FromText("123.45", "en-US")}})'
            self._m3_row_bindings(expr, model, {"123.45": "Amount", "en-US": "Amount"})
            result = tokens.bind_literals(self._m3_sig(expr), "m", "Events", model)
            self.assertIsInstance(result, tuple)
            self.assertEqual(result[1], [])
        date_rows = '{{"qz-4815 widget", #date(2024, 1, 15), 67890}}'
        date_type = "type table [Name = text, When = date, Amount = number]"
        date_names = '{"Name", "When", "Amount"}'
        date_forms = (
            ("m", f"#table({date_type}, {date_rows})"),
            ("m", f"#table({date_names}, {date_rows})"),
            ("m", f"Table.FromRows({date_rows}, {date_type})"),
            ("m", f"Table.FromRows({date_rows}, {date_names})"),
            ("m", 'Table.FromRecords({[Name = "qz-4815 widget", When = #date(2024, 1, 15), Amount = 67890]})'),
            ("calculated", 'DATATABLE("Name", STRING, "When", DATETIME, "Amount", DOUBLE, '
             '{{"qz-4815 widget", DATE(2024, 1, 15), 67890}})'),
        )
        for kind, expr in date_forms:
            with self.subTest(item="c", expr=expr):
                output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr, kind), model)
                self.assertEqual(
                    self._m3_line_tokens(output),
                    ["«Events[Name]", "«Events[When]", "«Events[When]", "«Events[When]", "«Events[Amount]"],
                )
        with self.subTest(item="d"):
            expr = 'Table.FromColumns({{Number.FromText("123.45", "en-US")}, {67890}}, {"Amount", "X"})'
            self._m3_row_bindings(expr, model, {"123.45": "Amount", "en-US": "Amount", "67890": "X"})
        with self.subTest(item="e"):
            expr = '#table(type table [#"Net Amount" = number], {{12345}})'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertNotIn("12345", output)
            self.assertIn("«Events[Net Amount]#", output)
        with self.subTest(item="f"):
            expr = '#table(type table [R = [X = number], Amount = number], {{"a", 2}})'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertNotIn("«Events[X]#", output)
            self.assertIn("«Events[Amount]#", output)
        with self.subTest(item="g"):
            expr = '#table(type table [Amount = number], {{{12345}}})'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertIn("«Events[Amount]#", output)
        with self.subTest(item="h"):
            expr = 'Table.FromList({731}, null, {"Amount"}, 7)'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertEqual(output.count("«Events[Amount]#"), 2)
        with self.subTest(item="i"):
            expr = 'Table.FromList({}, null, {"Amount"}, 12345)'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertNotIn("12345", output)
            self.assertEqual(output.count("«Events[Amount]#"), 1)
        with self.subTest(item="j"):
            expr = 'Table.FromList({731, 842}, MySplitter, {"Amount"}, 7)'
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertEqual(output.count("«payload:"), 1)
            self.assertEqual(output.count("«Events[Amount]#"), 1)
            line = self._m3_source_line(output)
            self.assertTrue(re.search(
                r'Table\.FromList\(«payload:[^»]*», MySplitter, \{"Amount"\}, «Events\[Amount\]#\d+»\)', line))
        with self.subTest(item="k"):
            expr = (
                'Table.FromRecords({[Name = "qz-4815 widget", Amount = 7]}, '
                '{"Name", "Amount"}, {"x", "a@b.co"})'
            )
            output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
            self.assertIn("«Events[Name]#", output)
            self.assertNotIn("qz-4815 widget", output)
            self.assertNotIn("a@b.co", output)
            self.assertIn("«pii#", output)
            self.assertIn('"Name"', output)
            self.assertIn('"Amount"', output)

    def test_fromrecords_optional_args_binder(self):
        model = self._m3_events()
        expr = ('Table.FromRecords({[Name = "qz-4815 widget", Amount = 7]}, '
                '{"Name", "Amount"}, {"x", "a@b.co"})')
        sig = self._m3_sig(expr)
        result = tokens.bind_literals(sig, "m", "Events", model)
        self.assertIsInstance(result, tuple)
        binding, spans = result
        self.assertEqual(spans, [])
        for index, tok in enumerate(sig):
            if tok.kind == "str" and tok.value in ("Name", "Amount"):
                self.assertEqual(binding.get(index), "skip", (index, tok))
            if tok.kind == "str" and tok.value == "qz-4815 widget":
                self.assertEqual(binding.get(index), ("Events", "Name", "row"))
            if tok.kind == "num" and tok.text == "7":
                self.assertEqual(binding.get(index), ("Events", "Amount", "row"))
            if tok.kind == "str" and tok.value == "a@b.co":
                self.assertIsNone(binding.get(index))

    def test_contextual_ownership_tokenize(self):
        model = self._m3_events()
        for expr in (self._m3_context, self._m3_context_default):
            with self.subTest(expr=expr):
                source = self._m3_source("Events", self.EVENTS, expr)
                output = self._m3_roundtrip(source, model)
                self.assertNotIn("12345", output)

    def test_bare_function_reference_binds(self):
        model = self._m3_events()
        expr = '#table({"Amount", "Kind"}, {{731, Table.FromRows}})'
        output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
        line = self._m3_source_line(output)
        self.assertNotIn("731", line)
        self.assertNotIn("«payload:", line)
        self.assertIn("«Events[Amount]#1»", line)
        self.assertIn("Table.FromRows", line)

    def test_contextual_ownership_binder(self):
        model = self._m3_events()
        for expr in (self._m3_context, self._m3_context_default):
            with self.subTest(expr=expr):
                self._m3_row_bindings(expr, model, {"12345": "Amount"})

    def test_nested_constructor_isolation(self):
        model = self._m3_events()
        expr = 'Table.FromRows({{#table({"Amount"}, {{12345}})}}, {"Amount"})'
        output = self._m3_roundtrip(self._m3_source("Events", self.EVENTS, expr), model)
        self.assertNotIn("12345", output)
        self.assertEqual(self._m3_source_line(output).count("«payload:"), 1)

    def test_nested_containment_comment(self):
        model = self._m3_events()
        source = self._m3_source("Events", self.EVENTS, self._m3_comment)
        output, tm = self._m3_tok(source, model)
        self.assertEqual(output.count("«payload:"), 1)
        self.assertNotIn("a@b.co", output)
        self.assertNotIn("qz-4815 widget", output)
        self.assertNotIn("424242", output)
        records = [record for record in tm.data["tokens"].values() if "a@b.co" in str(record)]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["kind"], "raw")
        self.assertIn("424242", str(records[0]))
        self.assertEqual(tokens.detokenize_tmdl(output, tm), (source, []))

    def test_nested_containment_binder_spans(self):
        model = self._m3_events()
        result = tokens.bind_literals(self._m3_sig(self._m3_comment), "m", "Events", model)
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result[1]), 1)

    def test_spelling_variants_round_trip(self):
        model = self._m3_events()
        forms = (
            '#table({"Amount"}, {{1.5}, {1.50}})',
            'Table.FromRecords({[Amount = 1.5], [Amount = 1.50]})',
        )
        for expr in forms:
            with self.subTest(expr=expr):
                source = self._m3_source("Events", self.EVENTS, expr)
                output, tm = self._m3_tok(source, model)
                sites = self._m3_tokens_in(self._m3_source_line(output))
                self.assertEqual(len(sites), 2)
                self.assertNotEqual(sites[0], sites[1])
                restored, unknown = tokens.detokenize_tmdl(output, tm)
                self.assertEqual(restored, source)
                self.assertEqual(unknown, [])

    def test_controls_unchanged(self):
        model = self._m3_events()
        with self.subTest(control="ordinary constant"):
            source = self._m3_source("Events", self.EVENTS, "let Threshold = 12345 in Threshold")
            output, _ = self._m3_tok(source, model)
            self.assertIn("12345", output)
        with self.subTest(control="empty typed table"):
            columns = [*self.EVENTS, ("Note", "string")]
            root = self.enterContext(tempfile.TemporaryDirectory())
            note_model = self._m3_model(root, {"Events": columns})
            source = self._m3_source("Events", columns, '#table(type table [Note = text], {})')
            output, _ = self._m3_tok(source, note_model)
            self.assertEqual(output, source)
        with self.subTest(control="base64"):
            base64 = "QUJD" * 60
            expr = f'Table.FromRows(Json.Document(Binary.Decompress(Binary.FromText("{base64}"))))'
            source = self._m3_source("Events", self.EVENTS, expr)
            output = self._m3_roundtrip(source, model)
            self.assertEqual(output.count("«payload:"), 1)
            self.assertIn("«payload:Events#", output)
            self.assertNotIn(base64, output)
            self.assertNotIn("«Events[", output)
        with self.subTest(control="category"):
            source = self._m3_source("Events", self.EVENTS, '#table({"Kind"}, {{"Internal"}})')
            output, _ = self._m3_tok(source, model, {"category_columns": ["Events[Kind]"]})
            self.assertIn("Internal", output)
        with self.subTest(control="rename pairs"):
            expr = 'Table.RenameColumns(#table({"Amount"}, {{7}}), {{"Amount", "Total"}})'
            source = self._m3_source("Events", self.EVENTS, expr)
            output, _ = self._m3_tok(source, model)
            self.assertIn("Total", output)
        with self.subTest(control="empty rows"):
            source = self._m3_source("Events", self.EVENTS, 'Table.FromRows({}, {"Amount"})')
            output, _ = self._m3_tok(source, model)
            self.assertEqual(output, source)
        with self.subTest(control="literal-free nested"):
            source = self._m3_source(
                "Events", self.EVENTS, 'Table.FromRows({{#table(type table [Amount = number], {})}}, {"Amount"})',
            )
            output, _ = self._m3_tok(source, model)
            self.assertEqual(output, source)
        with self.subTest(control="over-width null"):
            source = self._m3_source("Events", self.EVENTS, '#table({"Amount"}, {{731, null}})')
            output = self._m3_roundtrip(source, model)
            self.assertNotIn("731", output)
            self.assertNotIn("«payload:", output)
        with self.subTest(control="unmatched new constructor"):
            source = self._m3_source("Events", self.EVENTS, 'Table.FromRows({{12345}}, {"Amount"}')
            output, _ = self._m3_tok(source, model)
            self.assertIn("12345", output)

    def _guard_problems(self, root, model):
        problems = []
        visited = {"dax": 0, "m": 0}
        if not model.tables:
            problems.append("model has no tables")
        for path in sorted(root.rglob("*.tmdl")):
            relpath = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            for region in tmdl.parse(relpath, text).regions:
                if region.kind in visited:
                    visited[region.kind] += 1
                    segment = text[region.start:region.end]
                    lex = lexers.lex_dax if region.kind == "dax" else lexers.lex_m
                    sig = lexers.significant(lex(segment, region.start))
                    result = tokens.bind_literals(sig, region.kind, tokens._table_of(region.node), model)
                    if not isinstance(result, tuple):
                        problems.append(f"{relpath}:{region.start}: expected a tuple from bind_literals")
                    elif result[1] != []:
                        problems.append(f"{relpath}:{region.start}: expected zero opaque spans, got {result[1]!r}")
        if not visited["dax"]:
            problems.append("no DAX regions visited")
        if not visited["m"]:
            problems.append("no M regions visited")
        return problems

    def test_fixture_guard_zero_opaque_spans(self):
        root = Path(__file__).resolve().parent / "fixture" / "Canary.SemanticModel"
        model = tmdl.load_model(str(root))
        self.assertFalse(self._guard_problems(root, model))

    def test_guard_problems_flags_model_without_dax_or_m_regions(self):
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Events.tmdl").write_text("table Events\n", encoding="utf-8")
            model = SimpleNamespace(tables={"Events": object()})
            self.assertTrue(self._guard_problems(root, model), "model has tables but no DAX or M regions")



class VisualContainer2130DisclosureTests(unittest.TestCase):
    def setUp(self):
        private = self.enterContext(tempfile.TemporaryDirectory())
        if os.name != "nt":
            self.enterContext(patch.object(dpapi, "protect", side_effect=lambda data: data))
            self.enterContext(patch.object(dpapi, "unprotect", side_effect=lambda data: data))
        self.tm = tokens.TokenMap(private)
        self.clf = Classifier(None, None, {
            "sensitive_columns": ["Ledger[Account]"], "category_columns": ["Ledger[Status]"],
        })

    def tokenize(self, text):
        output = tokens.tokenize_pbir(text, scoped_rel().as_posix(), None, self.clf, self.tm)
        self.assertEqual(tokens.detokenize_pbir(output, self.tm), (text, []))
        return output

    def scoped(self, body, *, text=None, visual_type="tableEx"):
        output = self.tokenize(visual_text(body) if text is None else text)
        document = json.loads(output)
        self.assertEqual(document.get("name"), body["name"])
        if visual_type is not None:
            self.assertEqual(document["visual"]["visualType"], visual_type)
        return output, document

    def standard(self, body, *, text=None, visual_type="tableEx"):
        """Tokenize a 2.13.0 body and require exactly the 2.10.0 twin's standard-walk output.

        The twin is tokenized first into the same map, so the 2.13.0 run must reuse its tokens
        byte for byte; only the declared version may differ. No scoped @2130 label survives.
        """
        original = visual_text(body) if text is None else text
        self.assertIn("/2.13.0/", original)
        twin = self.tokenize(original.replace("/2.13.0/", "/2.10.0/", 1))
        output = self.tokenize(original)
        self.assertEqual(output, twin.replace("/2.10.0/", "/2.13.0/", 1))
        self.assertNotIn("@2130", output)
        document = json.loads(output)
        self.assertEqual(document.get("$schema"), json.loads(original)["$schema"])
        self.assertEqual(document.get("name"), body["name"])
        if visual_type is not None:
            self.assertEqual(document["visual"]["visualType"], visual_type)
        return output, document

    def account_site(self, document, index=0):
        return (document["filterConfig"]["filters"][index]["filter"]["Where"][0]["Condition"]["In"]
                ["Values"][0][0]["Literal"]["Value"])

    def assert_opaque(self, value):
        self.assertIsInstance(value, str)
        token = tokens.TOKEN_RE.fullmatch(value)
        self.assertIsNotNone(token, value)
        record = self.tm.get(value)
        self.assertEqual(record["kind"], "raw")
        self.assertIn("pbir_full", record["raws"])

    def assert_reopens(self, output, original):
        self.tm.save()
        reopened = tokens.TokenMap(str(Path(self.tm.path).parent))
        self.assertEqual(tokens.detokenize_pbir(output, reopened), (original, []))

    def test_2130_standard_exposure_and_canaries(self):
        # Twin (2.10.0, base walk; cf. test_mirror scoped_legacy_and_spelling_isolation): only the
        # bound Account literal, the embedded image URI and the annotation email are tokens
        # ("«Ledger[Account]#1»", "«payload:image#…»", "«pii#…»"); member names, unmodeled
        # subtrees, numbers and unclassified strings stay readable.
        body = ledger_visual()
        body["visualGroup"] = {"displayName": "private-group-value"}
        body["position"]["privatePositionKey"] = 234567
        entry = body["visual"]["objects"]["values"][0]
        entry["privateEntryKey"] = "private-entry-value"
        text, doc = self.standard(body)
        self.assertEqual(doc["position"], body["position"])
        self.assertEqual(doc["visual"], body["visual"])
        self.assertEqual(doc["visualGroup"], body["visualGroup"])
        self.assertEqual(doc[MEMBER_CANARIES[0]], "private-root-value")
        self.assertEqual(doc["annotations"][1], body["annotations"][1])
        self.assertEqual(doc["annotations"][0]["name"], "privateAnnotationMember")
        email = doc["annotations"][0]["value"]
        self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(email), email)
        self.assertTrue(email.startswith("«pii#"), email)
        site = self.account_site(doc)
        self.assertEqual(site, "«Ledger[Account]#1»")
        self.assertEqual(self.tm.get(site)["kind"], "lit")
        status = self.account_site(doc, 1)
        self.assertTrue(status.startswith("'preview before «payload:image#") and status.endswith("» after'"), status)
        for canary in (*MEMBER_CANARIES, "privateEntryKey", "privatePositionKey", "234567", BLOB,
                       "private-group-value", "private-title-value", "private-expansion-value",
                       "private-sync-value", "private-entry-value", "private-root-value",
                       "private-visual-value", "private-object-value", "private-property-value"):
            self.assertIn(canary, text)
        for hidden in (LEDGER_CANARY, ANNOTATION_CANARY, LEDGER_URI):
            self.assertNotIn(hidden, text)

    def test_2130_member_names_stay_readable(self):
        # Twin (2.10.0, base walk): member names are never screened and an unclassified string
        # value stays readable, so the planted member and its value are carried as authored.
        sites = (
            ("visual", "query"),
            ("filterConfig",),
            ("visual", "objects", "values", 0, "selector"),
            ("visual", "objects", "values", 0, "properties", "fontColor"),
        )
        for index, path in enumerate(sites):
            with self.subTest(path=path):
                body = ledger_visual()
                parent = body
                for part in path[:-1]:
                    parent = parent[part]
                canary = f"privateNestedMember{index}"
                parent[path[-1]][canary] = "private-nested-value"
                text, doc = self.standard(body)
                site = doc
                for part in path:
                    site = site[part]
                self.assertIsInstance(site, dict)
                self.assertEqual(site[canary], "private-nested-value")
                self.assertIn(canary, text)
                self.assertNotIn(LEDGER_CANARY, text)
                # Every other site keeps its standard-walk exposure in every variant.
                self.assertEqual(doc["position"]["width"], 920.75)
                if path != ("filterConfig",):
                    filters = doc["filterConfig"]["filters"]
                    self.assertEqual(filters[0]["name"], "accountFilter")
                    self.assertEqual(filters[0]["field"]["Column"]["Property"], "Account")
                if path != ("visual", "query"):
                    projections = doc["visual"]["query"]["queryState"]["Rows"]["projections"]
                    self.assertEqual([p["queryRef"] for p in projections],
                                     ["Ledger.Account", "Ledger.Planned", "Ledger.Actual"])
                clean_entry = ledger_visual()["visual"]["objects"]["values"][0]
                entry = doc["visual"]["objects"]["values"][0]
                if path[-1] == "selector":
                    self.assertEqual(entry["properties"]["backColor"],
                                     clean_entry["properties"]["backColor"])
                    self.assertEqual(entry["properties"]["fontColor"],
                                     clean_entry["properties"]["fontColor"])
                elif path[-1] == "fontColor":
                    self.assertEqual(entry["selector"], clean_entry["selector"])
                    self.assertEqual(entry["properties"]["backColor"],
                                     clean_entry["properties"]["backColor"])
                else:
                    self.assertEqual(entry["selector"], clean_entry["selector"])
                    self.assertEqual(entry["properties"]["backColor"],
                                     clean_entry["properties"]["backColor"])
                    self.assertEqual(entry["properties"]["fontColor"],
                                     clean_entry["properties"]["fontColor"])
                # The pulled mirror carries the member readable as at 2.10.0.
                # Layout projects only ids, types, boxes and queryState fields
                # (layout._visuals), so neither the name nor its value reaches it.
                with ledger_workspace({"k_tbl": visual_text(body)}) as (_, ws, project):
                    mirror.pull(ws, project)
                    layout_result = layout.run(ws, project, page="p1")
                    rows = {row["id"]: row for row in layout_result["pages"][0]["visuals"]}
                    self.assertEqual(rows["k_tbl"]["type"], "tableEx")
                    self.assertNotIn("opaque", rows["k_tbl"])
                    layout_blob = json.dumps(layout_result)
                    self.assertNotIn(canary, layout_blob)
                    self.assertNotIn("private-nested-value", layout_blob)
                    mirror_text = published_visual(ws)
                    self.assertIn(canary, mirror_text)
                    self.assertIn("private-nested-value", mirror_text)
                    self.assertNotIn(LEDGER_CANARY, mirror_text)

    def test_2130_query_roles_stay_readable(self):
        # Twin (2.10.0, base walk): role names are member names and stay readable wherever
        # they sit; the filters keep their bound literal token.
        body = ledger_visual()
        body["visual"]["query"]["queryState"]["ReadableCustomRole"] = {"projections": []}
        body["filterConfig"]["queryState"] = {"privateRoleCanary": {"projections": []}}
        text, doc = self.standard(body)
        self.assertEqual(doc["visual"]["query"], body["visual"]["query"])
        self.assertEqual(doc["filterConfig"]["queryState"], {"privateRoleCanary": {"projections": []}})
        self.assertIn("privateRoleCanary", text)
        self.assertEqual(self.account_site(doc), "«Ledger[Account]#1»")
        self.assertNotIn(LEDGER_CANARY, text)

    def test_2130_scalar_slots_match_twin(self):
        # Twin (2.10.0, base walk): an object in a scalar slot is walked like any subtree.
        # Its member name and a plain string stay readable; an email value is a free-text
        # "«pii#…»" token, the same token the annotation email gets.
        for path in (("isHidden",), ("visual", "visualType")):
            for value, classified in (("private-scalar-value", False), (ANNOTATION_CANARY, True)):
                with self.subTest(path=path, classified=classified):
                    body = ledger_visual()
                    parent = body["visual"] if len(path) == 2 else body
                    parent[path[-1]] = {"privateScalarKey": value}
                    text, doc = self.standard(body, visual_type=None)
                    self.assertEqual(doc["position"]["width"], 920.75)
                    self.assertIn("privateScalarKey", text)
                    parent = doc["visual"] if len(path) == 2 else doc
                    slot = parent[path[-1]]["privateScalarKey"]
                    if classified:
                        self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(slot), slot)
                        self.assertTrue(slot.startswith("«pii#"), slot)
                        self.assertEqual(slot, doc["annotations"][0]["value"])
                        self.assertNotIn(ANNOTATION_CANARY, text)
                    else:
                        self.assertEqual(slot, "private-scalar-value")
                    # The other scalar slot is a plain readable scalar.
                    if len(path) == 2:
                        self.assertIs(doc["isHidden"], False)
                    else:
                        self.assertEqual(doc["visual"]["visualType"], "tableEx")

    def test_2130_root_literal_matches_twin(self):
        # Twin behavior (verified at 2.10.0): a root "Literal" member ends the literal walk
        # early, so no binding is collected and the filter value is screened as free text
        # only; the canary and the root literal stay readable at every version.
        body = ledger_visual()
        body["Literal"] = {"Value": "'private-root-literal'"}
        text, doc = self.standard(body)
        self.assertIsInstance(doc["filterConfig"], dict)
        self.assertEqual(doc["Literal"], {"Value": "'private-root-literal'"})
        self.assertIn(LEDGER_CANARY, text)
        self.assertIn("private-root-literal", text)

    def test_2130_literal_sites_match_twin(self):
        # Twin (2.10.0, base walk): pbir.walk_literals stops at the query's own Literal, so the
        # nested DefaultValue literal is screened as free text only; neither unbound value is
        # classified and the whole query is carried readable.
        for skipped_site in (False, True):
            with self.subTest(skipped_site=skipped_site):
                body = ledger_visual()
                query = body["visual"]["query"]
                query.update(ledger_literal("'#8B0000'"))
                query["DefaultValue"] = ledger_literal("'private-skipped-value'") if skipped_site else "benign"
                text, doc = self.standard(body)
                self.assertEqual(doc["visual"]["query"], body["visual"]["query"])
                self.assertEqual(doc["visual"]["query"]["Literal"]["Value"], "'#8B0000'")
                if skipped_site:
                    self.assertIn("private-skipped-value", text)
                else:
                    self.assertEqual(doc["visual"]["query"]["DefaultValue"], "benign")
                self.assertEqual(self.account_site(doc), "«Ledger[Account]#1»")

    def test_2130_raw_literal_encoding_matches_twin(self):
        # Twin (2.10.0, base walk): an unquoted Value decodes as vtype "raw", which is neither
        # classified nor URI-scanned, and the site is not screened again as a string node, so
        # the filter is published as authored in both spellings.
        for escaped in (False, True):
            with self.subTest(escaped=escaped):
                body = ledger_visual()
                body["filterConfig"] = {"filters": [ledger_filter("Status", f"prefix {LEDGER_URI} suffix")]}
                original = visual_text(body)
                if escaped:
                    original = original.replace("base64,", r"base\u00364,")
                text, doc = self.standard(body, text=original)
                self.assertEqual(doc["filterConfig"], body["filterConfig"])
                self.assertIn(BLOB, text)

    def test_2130_disagreeing_or_raising_decode_map_matches_twin(self):
        # URI screening retains twin behavior. For the second spelling, deliberately
        # diverge from the twin's ValueError and preserve the string as json.loads decodes it.
        body = ledger_visual()
        body["visual"]["query"]["description"] = "decode-map-placeholder"
        raw = r"\uD800\u0041 prefix " + LEDGER_URI
        original = visual_text(body).replace("decode-map-placeholder", raw)
        text, doc = self.standard(body, text=original)
        self.assertNotIn(raw, text)
        self.assertNotIn(LEDGER_URI, text)
        self.assertIn("«payload:image#", doc["visual"]["query"]["description"])
        raw = r"\uDBFF\uFFFF"
        original = visual_text(body).replace("decode-map-placeholder", raw)
        for candidate in (original, original.replace("/2.13.0/", "/2.10.0/", 1)):
            with self.subTest(candidate=candidate[:40]):
                text = tokens.tokenize_pbir(candidate, scoped_rel().as_posix(), None, self.clf, self.tm)
                self.assertEqual(json.loads(text)["visual"]["query"]["description"], json.loads(f'"{raw}"'))

    def test_decode_map_invalid_surrogate_pairs_match_json_and_offsets(self):
        for raw in (r"x\uD800\u0041z", r"x\uDBFF\uFFFFz"):
            with self.subTest(raw=raw):
                self.assertEqual(tokens._decode_map(raw), (json.loads(f'"{raw}"'), [0, 1, 7, 13, 14]))

    def test_decode_map_valid_astral_pair_matches_json_and_offsets(self):
        raw = r"x\uD83D\uDE00z"
        self.assertEqual(tokens._decode_map(raw), (json.loads(f'"{raw}"'), [0, 1, 13, 14]))

    def test_2130_free_text_screened_after_invalid_surrogate_pair(self):
        email = "synthetic@example.com"
        body = ledger_visual()
        body["visual"]["query"]["description"] = f"decode-map-placeholder reach {email} today"
        for pair in (r"\uD800\u0041", r"\uDBFF\uFFFF"):
            with self.subTest(pair=pair):
                original = visual_text(body).replace("decode-map-placeholder", pair)
                output = self.tokenize(original)
                description = json.loads(output)["visual"]["query"]["description"]
                self.assertNotIn(email, output)
                self.assertRegex(
                    description,
                    r"\A" + re.escape(json.loads(f'"{pair}"'))
                    + r" reach «pii#[1-9][0-9]*» today\Z")

    def test_2130_deneb_values_screened_after_invalid_surrogate_pair(self):
        inline = "synthetic-inline-value"
        body = ledger_visual()
        value = "'" + json.dumps({"description": "decode-map-placeholder",
                                  "data": {"values": [{"name": inline}]}}) + "'"
        body["filterConfig"] = {"filters": [ledger_filter("Account", value)]}
        original = visual_text(body).replace("decode-map-placeholder", r"\uD800\u0041")
        output = self.tokenize(original)
        site = self.account_site(json.loads(output))
        self.assertNotIn(inline, output)
        expected = value.replace("decode-map-placeholder", json.loads(r'"\uD800\u0041"'))
        prefix, suffix = expected.split(json.dumps([{"name": inline}]))
        self.assertRegex(site, r"\A" + re.escape(prefix) + r"«payload:deneb#[1-9][0-9]*»" + re.escape(suffix) + r"\Z")

    def test_2130_deneb_trailing_newline_matches_twin(self):
        # Twin (2.10.0, base walk): LIT_RE accepts the value as a string literal before the
        # trailing newline, but the Deneb scan needs a closing quote and free-text mapping
        # needs one quoted literal, so the unbound site is published as authored.
        canary = "private-inline-deneb"
        body = ledger_visual()
        value = "'" + json.dumps({"data": {"values": [{"name": canary}]}}) + "'\n"
        body["visual"]["query"].update(ledger_literal(value))
        text, doc = self.standard(body)
        self.assertEqual(doc["visual"]["query"]["Literal"]["Value"], value)
        self.assertIn(canary, text)
        self.assertNotIn("«payload:deneb#", text)

    def test_2130_over_limit_integer_literal_or_aggregation_matches_twin(self):
        # Pin a finite conversion limit so the failure is exercised whatever
        # limit the host runs with (a disabled limit reports 0 and would
        # otherwise let a 5000-digit value convert successfully).
        # Twin behavior (verified at 2.10.0): decoding the over-limit integer raises
        # ValueError out of the tokenizer at every version, for a literal and for an
        # aggregation function argument alike.
        prior_limit = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        self.addCleanup(sys.set_int_max_str_digits, prior_limit)
        digits = "9" * 641
        for aggregation in (False, True):
            with self.subTest(aggregation=aggregation):
                body = ledger_visual()
                entry = ledger_filter("Account", f"'{LEDGER_CANARY}'" if aggregation else digits + "L")
                condition = entry["filter"]["Where"][0]["Condition"]["In"]
                if aggregation:
                    condition["Expressions"] = [{"Aggregation": {
                        "Expression": ledger_field("Account", "l"), "Function": 7654321,
                    }}]
                body["filterConfig"] = {"filters": [entry]}
                original = visual_text(body)
                if aggregation:
                    original = original.replace('"Function": 7654321', '"Function": ' + digits)
                for candidate in (original, original.replace("/2.13.0/", "/2.10.0/", 1)):
                    with self.assertRaises(ValueError):
                        tokens.tokenize_pbir(candidate, scoped_rel().as_posix(), None, self.clf, self.tm)

    def test_2130_bound_lone_surrogate_matches_twin(self):
        # Twin behavior (verified at 2.10.0): the site tokenizes exactly as the twin's,
        # but the token record holds the decoded lone surrogate, so saving the token
        # map raises UnicodeEncodeError at every version.
        body = ledger_visual()
        original = visual_text(body).replace(LEDGER_CANARY, r"private-\uD800-canary")
        text, doc = self.standard(body, text=original)
        self.assertNotIn(r"\uD800", text)
        site = self.account_site(doc)
        self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(site), site)
        with self.assertRaises(UnicodeEncodeError):
            self.tm.save()

    def test_2130_two_literal_spellings_match_twin(self):
        body = ledger_visual()
        body["filterConfig"] = {"filters": [
            ledger_filter("Account", "'sentinel-a'"), ledger_filter("Account", "'sentinel-b'"),
        ]}
        original = visual_text(body).replace("sentinel-a", LEDGER_CANARY).replace(
            "sentinel-b", r"\u0070" + LEDGER_CANARY[1:])
        twin_text = original.replace("/2.13.0/", "/2.10.0/", 1)
        twin_output = tokens.tokenize_pbir(twin_text, scoped_rel().as_posix(), None, self.clf, self.tm)
        output = tokens.tokenize_pbir(original, scoped_rel().as_posix(), None, self.clf, self.tm)
        self.assertEqual(output, twin_output.replace("/2.10.0/", "/2.13.0/", 1))
        self.assertNotIn("@2130", output)
        doc = json.loads(output)
        filters = doc["filterConfig"]["filters"]
        first, second = [f["filter"]["Where"][0]["Condition"]["In"]["Values"][0][0]["Literal"]["Value"]
                         for f in filters]
        self.assertNotEqual(first, second)
        for token in (first, second):
            self.assertTrue(token.startswith("«Ledger[Account]#"), token)
            self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(token), token)
            self.assertEqual(self.tm.get(token)["kind"], "lit")
        self.assertNotIn(LEDGER_CANARY, output)
        restored, missing = tokens.detokenize_pbir(output, self.tm)
        twin_restored, _ = tokens.detokenize_pbir(twin_output, self.tm)
        self.assertEqual(missing, [])
        self.assertEqual(restored, twin_restored.replace("/2.10.0/", "/2.13.0/", 1))
        self.assertEqual(restored, original)

    def test_2130_ending_quote_matches_legacy_raw_screening(self):
        for spelling, masked in ((r'prefix\"textRuns', True), (r'prefix\u0022textRuns', False)):
            with self.subTest(spelling=spelling):
                body = ledger_visual()
                body["visual"]["query"].update(description="quote-placeholder", value="Budget 12,345 units")
                original = visual_text(body).replace("quote-placeholder", spelling)
                # standard() requires the 2.10.0 twin's exact output, so the
                # raw "textRuns" screening decision is the legacy one.
                text, doc = self.standard(body, text=original)
                self.assertEqual("12,345" not in text, masked)
                self.assertIn("Budget", doc["visual"]["query"]["value"])
                if not masked:
                    # The inert spelling stays EXPOSED at its site (5.1): the
                    # published description decodes to the authored value and
                    # keeps the \u0022 spelling; it is not replaced by a token.
                    self.assertEqual(doc["visual"]["query"]["description"], 'prefix"textRuns')
                    self.assertIn(r'"description": "prefix\u0022textRuns"', text)

    def test_2130_bound_deneb_matches_twin(self):
        # Twin (2.10.0, base walk): the Deneb scan runs before the classifier, so the bound
        # Account site keeps its JSON structure, only the inline values array becomes one
        # inner "«payload:deneb#…»" token, and the remaining spec text is free-text screened
        # (nothing in it is classified). No Ledger[Account] token is minted for the site.
        outside, inline = "private-ordinary-canary", "private-inline-canary"
        body = ledger_visual()
        value = "'" + json.dumps({"description": outside, "data": {"values": [{"name": inline}]}}) + "'"
        body["filterConfig"] = {"filters": [ledger_filter("Account", value)]}
        text, doc = self.standard(body)
        site = self.account_site(doc)
        self.assertIsNone(tokens.TOKEN_RE.fullmatch(site), site)
        self.assertTrue(site.startswith("'{") and site.endswith("}'"), site)
        self.assertIn("«payload:deneb#", site)
        self.assertNotIn("«Ledger[Account]#", text)
        self.assertNotIn(inline, text)
        self.assertIn(outside, text)

    def test_2130_embedded_and_structural_data_uris_match_twin(self):
        for escaped in (False, True):
            with self.subTest(escaped=escaped):
                body = ledger_visual()
                body["howCreated"] = "data:text/plain,structural-uri-canary"
                original = visual_text(body)
                if escaped:
                    original = original.replace("base64,", r"base\u00364,")
                # Twin (2.10.0, base walk): the whole-string data: URI is one
                # "«payload:data#…»" raw token (pbir_full). The embedded URI scan
                # looks for "base64," in the raw JSON text, so the escaped marker
                # leaves the Status literal (a category column, unclassified) as
                # authored; the annotation BLOB is readable in both.
                text, doc = self.standard(body, text=original)
                self.assert_opaque(doc["howCreated"])
                self.assertTrue(doc["howCreated"].startswith("«payload:data#"), doc["howCreated"])
                self.assertNotIn("structural-uri-canary", text)
                self.assertIn(BLOB, text)
                self.assertIn("preview before", text)
                status = self.account_site(doc, 1)
                self.assertTrue(status.startswith("'preview before ")
                                and status.endswith(" after'"), status)
                inner = status[len("'preview before "):-len(" after'")]
                if escaped:
                    self.assertEqual(inner, LEDGER_URI)
                else:
                    # Inner-span edit: only the URI itself is a token.
                    self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(inner), inner)
                    self.assertTrue(inner.startswith("«payload:image#"), inner)
                    self.assertNotIn(LEDGER_URI, text)

    def test_2130_position_and_values_shapes_stay_readable(self):
        # Twin (2.10.0, base walk): unexpected shapes are walked like any subtree; their
        # names and unclassified strings are carried as authored.
        for position in ("private-position-value", {"x": 40.5, "height": "private-height-value"}):
            with self.subTest(position=position):
                body = ledger_visual()
                body["position"] = position
                body["visual"]["objects"]["values"] = {"privateValuesKey": "private-values-value"}
                text, doc = self.standard(body)
                self.assertEqual(doc["position"], position)
                self.assertEqual(doc["visual"]["objects"]["values"], {"privateValuesKey": "private-values-value"})
                for canary in ("privateValuesKey", "private-values-value",
                               "private-position-value" if isinstance(position, str) else "private-height-value"):
                    self.assertIn(canary, text)
                self.assertNotIn(LEDGER_CANARY, text)

    def test_2130_overflow_position_matches_twin(self):
        # Twin behavior (verified at 2.10.0): the standard walk carries the non-finite
        # number as authored, pull publishes it, and layout raises OverflowError when it
        # converts the infinite coordinate, at every version alike.
        original = visual_text(ledger_visual()).replace('"x": 40.5', '"x": 1e500')
        for candidate in (original, original.replace("/2.13.0/", "/2.10.0/", 1)):
            with self.subTest(candidate=candidate[:30]):
                with ledger_workspace({"k_tbl": candidate}) as (_, ws, project):
                    result = mirror.pull(ws, project)
                    self.assertEqual(result["lossy_files"], [])
                    doc = json.loads(published_visual(ws))
                    self.assertEqual(doc.get("visual", {}).get("visualType"), "tableEx")
                    self.assertIn("x", doc["position"])
                    self.assertIn("1e500", published_visual(ws))
                    with self.assertRaises(OverflowError):
                        visual_rows(ws, project)

    def test_2130_style_decode_guards(self):
        cases = (
            ({"expr": {"ResourcePackageItem": {}, "Literal": "x",
                       "Expression": {"ResourcePackageItem": {"ItemName": "laterIcon"}}}}, "(complex)", True, {}),
            ({"expr": {"Literal": "x", "ResourcePackageItem": {"ItemName": "icon"}}}, "image:icon", False,
             {"Literal": "x", "ResourcePackageItem": {"ItemName": "icon"}}),
            ({"expr": {"ThemeDataColor": 5}}, "(complex)", True, {}),
            ({"expr": {"Literal": {"Value": "'#FFFFFF'"}, "ThemeDataColor": 5}}, "#FFFFFF", False,
             {"Literal": None, "ThemeDataColor": 5}),
            ({"expr": ledger_literal("9" * 400 + "L")}, "(complex)", False, {}),
        )
        for color, rendering, exact_expr, present in cases:
            with self.subTest(rendering=rendering, members=list(color["expr"])):
                body = ledger_visual()
                body["visual"]["objects"]["values"][0]["properties"]["fontColor"] = color
                with ledger_workspace({"k_tbl": visual_text(body)}) as (_, ws, project):
                    mirror.pull(ws, project)
                    # The (complex) rendering must come from the style decode
                    # guard, not from the tokenizer hiding the whole value:
                    # the published fontColor stays an object with its expr.
                    published = json.loads(published_visual(ws))
                    font_color = None
                    visual = published.get("visual")
                    objects = visual.get("objects") if isinstance(visual, dict) else None
                    entries = objects.get("values") if isinstance(objects, dict) else None
                    if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                        properties = entries[0].get("properties")
                        if isinstance(properties, dict):
                            font_color = properties.get("fontColor")
                    self.assertIsInstance(font_color, dict)
                    self.assertIsInstance(font_color.get("expr"), dict)
                    if exact_expr:
                        # The malformed branch itself must reach the decoder,
                        # not merely some expr object.
                        self.assertEqual(font_color["expr"], color["expr"])
                    for member, expected in present.items():
                        # Precedence controls: the malformed competing member
                        # and the winning member both survive publication.
                        self.assertIn(member, font_color["expr"])
                        if expected is not None:
                            self.assertEqual(font_color["expr"][member], expected)
                    literal = color["expr"].get("Literal")
                    if isinstance(literal, dict) and literal.get("Value", "").endswith("L"):
                        # The overflow case: the large literal reaches the
                        # expr branch instead of being masked earlier.
                        self.assertEqual(font_color["expr"]["Literal"], color["expr"]["Literal"])
                    shown = scoped_style(ws, project)
                    self.assertTrue(shown, "2.13.0 visual should resolve for style --show")
                    self.assertIn(f"values.fontColor [metadata=Ledger.Variance] = {rendering}",
                                  shown[0]["properties"])

    def test_2100_minting_order_control(self):
        class SameLabel(Classifier):
            def free_text(self, text, numbers=False):
                if text == "earlier free text":
                    return [(0, len(text), "Ledger[Account]")]
                return []

        self.clf = SameLabel(None, None, {"sensitive_columns": ["Ledger[Account]"]})
        body = ledger_visual()
        body["$schema"] = body["$schema"].replace("/2.13.0/", "/2.10.0/")
        body = {"$schema": body["$schema"], "description": "earlier free text",
                "filterConfig": {"filters": [ledger_filter("Account", f"'{LEDGER_CANARY}'")]}}
        original = visual_text(body)
        expected = original.replace("earlier free text", "«Ledger[Account]#2»").replace(
            f"'{LEDGER_CANARY}'", "«Ledger[Account]#1»")
        self.assertEqual(self.tokenize(original), expected)

    def test_unreviewed_2990_reads_generically_and_spoofed_schemas_stay_opaque(self):
        # An unreviewed but recognized visualContainer version (2.99.0) now takes the
        # standard walk exactly like its 2.10.0 twin; only an unrecognized declaration
        # (spoofed host) stays whole-object opaque.
        body = ledger_visual()
        body["$schema"] = body["$schema"].replace("/2.13.0/", "/2.99.0/")
        original = visual_text(body)
        twin_output = tokens.tokenize_pbir(
            original.replace("/2.99.0/", "/2.10.0/", 1), scoped_rel().as_posix(), None, self.clf, self.tm)
        output = self.tokenize(original)
        self.assertEqual(output, twin_output.replace("/2.10.0/", "/2.99.0/", 1))
        with ledger_workspace({"k_tbl": original}) as (_, ws, project):
            mirror.pull(ws, project)
            self.assertEqual(visual_rows(ws, project)["k_tbl"]["type"], "tableEx")
        body = ledger_visual()
        body["$schema"] = body["$schema"].replace("developer.microsoft.com", "spoof.invalid")
        text = self.tokenize(visual_text(body))
        self.assertIn("«payload:schema#", text)
        for plain in ("tableEx", '"position"', "920.75", LEDGER_CANARY, BLOB):
            self.assertNotIn(plain, text)
        self.assertNotIn("spoof.invalid", text)
        with ledger_workspace({"k_tbl": visual_text(body)}) as (_, ws, project):
            mirror.pull(ws, project)
            self.assertEqual(visual_rows(ws, project)["k_tbl"]["type"], "?")

    def test_2130_array_root_refused_at_pull(self):
        with ledger_workspace({"k_tbl": visual_text([ledger_visual()])}) as (_, ws, project):
            with self.assertRaises(PbzError) as caught:
                mirror.pull(ws, project)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertIn(scoped_rel().as_posix(), str(caught.exception))
            self.assertNotIn(LEDGER_CANARY, str(caught.exception))
            self.assertFalse((Path(ws.mirror) / scoped_rel()).exists())



class SchemaVersionInventoryTests(unittest.TestCase):
    """PKG-N-03: the recorded PBIR schema-version inventory must match the
    tokenizer behavior probed here from independent expected data.

    The published sets below were sourced on 2026-12-05 from the per-kind
    CHANGELOG.md files in microsoft/json-schemas (commit be65eaa) under
    fabric/item/report/definition, with the next-minor and next-major
    canonical schema URLs returning HTTP 404 on the same date. The behavior
    probes use only these sets and tokens.KNOWN_PBIR_SCHEMA, never the
    registry, so they pass on a base that predates the registry; the
    registry and documentation assertions are the ones that fail there.
    """

    PUBLISHED = {
        "report": {"1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0", "2.1.0",
                   "3.0.0", "3.1.0", "3.2.0", "3.3.0"},
        "page": {"1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "2.0.0", "2.1.0"},
        "visualContainer": {
            "1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0",
            "1.7.0", "1.8.0", "2.0.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0",
            "2.5.0", "2.6.0", "2.7.0", "2.8.0", "2.9.0", "2.10.0", "2.11.0",
            "2.12.0", "2.13.0",
        },
    }
    # Declared in product material but not published (canonical URL 404,
    # absent from the report changelog); future review follow-up
    # N-schema-report-recheck in the execution ledger.
    UNPUBLISHED = {("report", "3.4.0")}
    # The reviewed set, pinned literally: the four modeled rows carry the
    # IMPLIED BY MODELING basis and visualContainer 2.13.0 was reviewed
    # under PKG-N-01. Never derived from tokens at assertion time.
    EXPECTED_REVIEWED = {
        ("report", "3.3.0"), ("page", "2.1.0"),
        ("visualContainer", "2.4.0"), ("visualContainer", "2.10.0"),
        ("visualContainer", "2.13.0"),
    }
    RELPATH = {"report": "definition/report.json",
               "page": "definition/pages/p1/page.json",
               "visualContainer": "definition/pages/p/visuals/v/visual.json"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tm = tokens.TokenMap(Path(self.tmp.name))
        self.clf = _Heuristic()

    def tearDown(self):
        self.tmp.cleanup()

    def _url(self, kind, version):
        return tokens.PBIR_SCHEMA_PREFIX + f"{kind}/{version}/schema.json"

    def _body(self, kind, version):
        if kind == "visualContainer":
            return {"$schema": self._url(kind, version), "name": "ProbeVisual",
                    "visual": {"visualType": "card", "title": "Canary Title"}}
        return {"$schema": self._url(kind, version),
                "canaryKey": "canaryValue"}

    def _observed(self, kind, version):
        """The support class the tokenizer observably gives this version."""
        body = self._body(kind, version)
        text = json.dumps(body)
        out = tokens.tokenize_pbir(text, self.RELPATH[kind], None,
                                   self.clf, self.tm)
        restored, _unknown = tokens.detokenize_pbir(out, self.tm)
        if "«payload:schema#" in out:
            parsed = json.loads(out)
            self.assertEqual(parsed["$schema"], self._url(kind, version))
            others = [(k, v) for k, v in parsed.items() if k != "$schema"]
            self.assertEqual(len(others), 1)
            (okey, oval), = others
            self.assertTrue(okey.startswith("«payload:schema#"))
            self.assertTrue(oval.startswith("«payload:schema#"))
            self.assertEqual(json.loads(restored), body)
            return "opaque"
        if kind == "visualContainer":
            self.assertIn("ProbeVisual", out)
            self.assertEqual(restored, text)
            state, seen = tokens.visual_schema_state(self._url(kind, version))
            self.assertIn(state, ("known", "unsupported"))
            self.assertEqual(seen, version)
            return "modeled" if state == "known" else "generic"
        self.assertEqual(json.loads(out), body)
        self.assertEqual(json.loads(restored), body)
        return "modeled"

    # -- behavior probes (independent data; pass before the registry exists)

    def test_published_versions_probe_with_expected_classes(self):
        for kind, versions in self.PUBLISHED.items():
            for version in sorted(versions):
                with self.subTest(kind=kind, version=version):
                    expected = ("modeled" if version in
                                tokens.KNOWN_PBIR_SCHEMA[kind] else
                                "generic" if kind == "visualContainer"
                                else "opaque")
                    self.assertEqual(self._observed(kind, version), expected)

    def test_unpublished_version_probes_with_expected_class(self):
        for kind, version in sorted(self.UNPUBLISHED):
            with self.subTest(kind=kind, version=version):
                self.assertEqual(self._observed(kind, version), "opaque")

    # -- registry assertions (fail before pbz.schemaversions exists)

    def test_registry_covers_exactly_the_sourced_versions(self):
        from pbz import schemaversions
        for kind, versions in self.PUBLISHED.items():
            self.assertEqual(schemaversions.published_versions(kind), versions)
        unpublished = {(r.kind, r.version) for r in schemaversions.SCHEMA_VERSIONS
                       if not r.published}
        self.assertEqual(unpublished, self.UNPUBLISHED)
        total = sum(len(v) for v in self.PUBLISHED.values()) + len(self.UNPUBLISHED)
        self.assertEqual(len(schemaversions.SCHEMA_VERSIONS), total)

    def test_registry_rows_match_observed_behavior(self):
        from pbz import schemaversions
        for entry in schemaversions.SCHEMA_VERSIONS:
            with self.subTest(kind=entry.kind, version=entry.version):
                self.assertEqual(self._observed(entry.kind, entry.version),
                                 entry.support)

    def test_registry_modeled_sets_match_tokens_known_sets(self):
        from pbz import schemaversions
        for kind in self.PUBLISHED:
            self.assertEqual(schemaversions.modeled_versions(kind),
                             tokens.KNOWN_PBIR_SCHEMA[kind])

    def test_registry_review_axis_and_invariants(self):
        from pbz import schemaversions
        reviewed = {(r.kind, r.version) for r in schemaversions.SCHEMA_VERSIONS
                    if r.review == "reviewed"}
        self.assertEqual(reviewed, self.EXPECTED_REVIEWED)
        self.assertIsNone(schemaversions.row("report", "9.9.9"))
        seen = set()
        for entry in schemaversions.SCHEMA_VERSIONS:
            self.assertNotIn((entry.kind, entry.version), seen)
            seen.add((entry.kind, entry.version))
            self.assertIn(entry.review, ("reviewed", "unreviewed"))
            self.assertIn(entry.support, ("modeled", "generic", "opaque"))
            if (entry.kind, entry.version) not in self.EXPECTED_REVIEWED:
                self.assertEqual(entry.review, "unreviewed")
            if entry.support == "modeled":
                self.assertEqual(entry.review, "reviewed")
                self.assertTrue(entry.published)
                self.assertIn("IMPLIED BY MODELING", entry.note)
            else:
                self.assertNotIn("IMPLIED BY MODELING", entry.note)
            if (entry.kind, entry.version) == ("visualContainer", "2.13.0"):
                self.assertIn("PKG-N-01", entry.note)
            if not entry.published:
                self.assertEqual(entry.review, "unreviewed")
                self.assertNotEqual(entry.support, "modeled")
            if entry.kind == "visualContainer":
                self.assertNotEqual(entry.support, "opaque")
            else:
                self.assertNotEqual(entry.support, "generic")

    def test_report_340_availability_record(self):
        # PKG-N-04: still-unavailable outcome recorded; no status change.
        from pbz import schemaversions
        row = schemaversions.row("report", "3.4.0")
        self.assertIsNotNone(row)
        self.assertEqual(
            (row.kind, row.version, row.published, row.review, row.support),
            ("report", "3.4.0", False, "unreviewed", "opaque"))
        self.assertEqual(row.note, (
            "Declared by Power BI Desktop report files but not published: "
            "absent from the report changelog and the canonical schema URL "
            "returned HTTP 404 on 2026-11-27, 2026-12-05, and 2026-12-16 "
            "(3.3.0 control HTTP 200 on 2026-12-16). Recorded under trigger "
            "(b): Desktop's declaration is the declaration evidence. PKG-N-04 "
            "availability recheck outcome: still unavailable, so no schema "
            "review was possible and the row remains unreviewed and opaque. "
            "When a report declaring this version fails its schema validation "
            "attempt with a structured error, validation records "
            "REPORT_SCHEMA_UNAVAILABLE. Future review follow-up: "
            "N-schema-report-recheck in the execution ledger, reopened when "
            "the canonical URL first returns HTTP 200."))
        doc = (SKILL / "reference" / "pbir-compatibility.md").read_text(
            encoding="utf-8")
        start = doc.index("Report 3.4.0 is the one unpublished row")
        paragraph = " ".join(doc[start:].split("\n\n", 1)[0].split())
        self.assertEqual(paragraph, (
            "Report 3.4.0 is the one unpublished row. It is recorded under "
            "trigger (b): Power BI Desktop report files declare it (owner "
            "session record, 2026-11-27), it is absent from the report "
            "changelog, and its canonical URL returned HTTP 404 on "
            "2026-11-27, 2026-12-05, and 2026-12-16 (3.3.0 control HTTP 200 "
            "on 2026-12-16). PKG-N-04 availability recheck outcome: still "
            "unavailable, so no schema review was possible and the row "
            "remains unreviewed and opaque. When a report declaring this "
            "version fails its schema validation attempt with a structured "
            "error, validation records REPORT_SCHEMA_UNAVAILABLE. Future "
            "review follow-up: N-schema-report-recheck in the execution "
            "ledger, reopened when the canonical URL first returns HTTP 200; "
            "support still requires a spawned gated package per PKG-N-03."))
        stale = "owned by PKG-" + "N-04"
        self.assertNotIn(stale, row.note)
        self.assertNotIn(stale, paragraph)
        source = Path(__file__).read_text(encoding="utf-8")
        self.assertNotIn(stale, source)
        module_doc = " ".join((schemaversions.__doc__ or "").split())
        self.assertIn(
            "This module is the inventory data; validate.py reads it for "
            "schema-availability classification, and tests check the recorded "
            "statuses against the tokenizer (tests/test_disclosure_gate.py, "
            "SchemaVersionInventoryTests).", module_doc)
        self.assertNotIn("changes no behavior", module_doc)

    def test_registry_ordering_is_canonical(self):
        from pbz import schemaversions

        def semver(v):
            return tuple(int(p) for p in v.split("."))

        keys = [(r.kind, semver(r.version)) for r in schemaversions.SCHEMA_VERSIONS]
        kind_rank = {"report": 0, "page": 1, "visualContainer": 2}
        ordered = sorted(keys, key=lambda kv: (kind_rank[kv[0]], kv[1]))
        self.assertEqual(keys, ordered)

    def test_support_matrix_document_matches_registry(self):
        doc = SKILL / "reference" / "pbir-compatibility.md"
        self.assertTrue(doc.is_file(), "reference/pbir-compatibility.md missing")
        text = doc.read_text(encoding="utf-8")
        self.assertEqual(text.count("<!-- schema-matrix:start -->"), 1)
        self.assertEqual(text.count("<!-- schema-matrix:end -->"), 1)
        from pbz import schemaversions
        start = text.index("<!-- schema-matrix:start -->")
        end = text.index("<!-- schema-matrix:end -->")
        rows = []
        for line in text[start:end].splitlines():
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            if cells[0] == "kind" or set(cells[0]) <= {"-", ":"}:
                continue
            kind, version, published, review, support = cells[:5]
            self.assertIn(published, ("yes", "no"))
            rows.append((kind, version, published == "yes", review, support))
        projection = [(r.kind, r.version, r.published, r.review, r.support)
                      for r in schemaversions.SCHEMA_VERSIONS]
        self.assertEqual(list(schemaversions.matrix_rows()), projection)
        self.assertEqual(rows, projection)


class StrictNumericOverflowTests(unittest.TestCase):
    """A-tokens-7: non-finite and too-large numeric literals on a numeric column are hidden under the
    column label in strict mode (like nan), never an escaping OverflowError."""

    def setUp(self):
        model = tmdl.load_model("", texts={"tables/T.tmdl": "table T\n\tcolumn Amount\n\t\tdataType: double\n"})
        self.clf = Classifier(model, None, {"literals": "strict"})
        self.assertEqual(self.clf.column_class("T", "Amount"), "numeric")

    def test_overflowing_values_get_the_column_label(self):
        for value in (float("inf"), float("-inf"), 10 ** 400):
            with self.subTest(value=str(value)[:12]):
                self.assertEqual(self.clf.literal(value, "number", ("T", "Amount")), "T[Amount]")

    def test_pins(self):
        self.assertIsNone(self.clf.literal(5, "number", ("T", "Amount")))
        self.assertEqual(self.clf.literal(32, "number", ("T", "Amount")), "T[Amount]")
        self.assertEqual(self.clf.literal(float("nan"), "number", ("T", "Amount")), "T[Amount]")


class _UnsafeGateTestBase(unittest.TestCase):
    """Shared synthetic workspace and environment isolation for PKG-N-18 gate tests."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-unsafe-gate-")
        self.addCleanup(self.tmp.cleanup)
        env_updates = {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")}
        if os.name != "nt":
            env_updates["PBZ_FAKE_DPAPI"] = "1"
            env_updates["PBZ_TEST_HARNESS"] = "1"
        env_patch = patch.dict(os.environ, env_updates)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        had_unsafe = "PBZ_UNSAFE" in os.environ
        prev_unsafe = os.environ.pop("PBZ_UNSAFE", None)

        def _restore_unsafe():
            if had_unsafe:
                os.environ["PBZ_UNSAFE"] = prev_unsafe
            else:
                os.environ.pop("PBZ_UNSAFE", None)

        self.addCleanup(_restore_unsafe)

    def _sales_workspace(self, name="ws", *, meas_extra="", cust_a="CANARY_CUST_ALPHA",
                         cust_b="CANARY_CUST_BETA", title_secret="CANARY_TITLE_SECRET",
                         with_index=False):
        root = Path(self.tmp.name) / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "Gate.pbip").write_text(
            json.dumps({"version": "1.0", "artifacts": [{"report": {"path": "Gate.Report"}}]}),
            encoding="utf-8",
        )
        mdef = root / "Gate.SemanticModel" / "definition"
        (mdef / "tables").mkdir(parents=True, exist_ok=True)
        (mdef / "model.tmdl").write_text("model Model\n\tculture: en-US\n\nref table Sales\n", encoding="utf-8")
        (mdef / "tables" / "Sales.tmdl").write_text(
            "table Sales\n"
            "\tlineageTag: 11111111-1111-1111-1111-111111111111\n"
            f'\tmeasure Keep = CALCULATE(SUM(Sales[Amount]), Sales[Customer] = "{cust_a}"){meas_extra}\n'
            "\t\tlineageTag: 22222222-2222-2222-2222-222222222222\n"
            f'\tmeasure Keep2 = CALCULATE(SUM(Sales[Amount]), Sales[Customer] = "{cust_b}")\n'
            "\t\tlineageTag: 22222222-2222-2222-2222-222222222223\n"
            "\tcolumn Customer\n"
            "\t\tdataType: string\n"
            "\t\tlineageTag: 33333333-3333-3333-3333-333333333333\n"
            "\t\tsourceColumn: Customer\n"
            "\tcolumn Status\n"
            "\t\tdataType: string\n"
            "\t\tlineageTag: 44444444-4444-4444-4444-444444444444\n"
            "\t\tsourceColumn: Status\n"
            "\tcolumn Amount\n"
            "\t\tdataType: double\n"
            "\t\tlineageTag: 55555555-5555-5555-5555-555555555555\n"
            "\t\tsourceColumn: Amount\n"
            "\tpartition Sales = m\n"
            "\t\tmode: import\n"
            "\t\tsource = let x = 1 in x\n",
            encoding="utf-8",
        )
        rdef = root / "Gate.Report" / "definition"
        (rdef / "pages" / "p1" / "visuals" / "card1").mkdir(parents=True, exist_ok=True)
        (root / "Gate.Report" / "definition.pbir").write_text(
            json.dumps({"version": "4.0", "datasetReference": {"byPath": {"path": "../Gate.SemanticModel"}}}),
            encoding="utf-8",
        )
        (rdef / "report.json").write_text(json.dumps({
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/report/3.3.0/schema.json",
        }), encoding="utf-8")
        (rdef / "pages" / "p1" / "page.json").write_text(json.dumps({
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json",
            "name": "p1", "displayName": "Overview", "width": 1280, "height": 720,
        }), encoding="utf-8")
        (rdef / "pages" / "p1" / "visuals" / "card1" / "visual.json").write_text(json.dumps({
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.10.0/schema.json",
            "name": "card1",
            "position": {"x": 10, "y": 10, "z": 0, "width": 200, "height": 100},
            "visual": {
                "visualType": "card",
                "query": {"queryState": {"Values": {"projections": [{
                    "field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Keep"}},
                    "queryRef": "Sales.Keep",
                }]}}},
                "objects": {"general": [{"properties": {
                    "title": {"expr": {"Literal": {"Value": f"'{title_secret}'"}}},
                }}]},
            },
        }), encoding="utf-8")
        (root / ".pbz").mkdir(exist_ok=True)
        (root / ".pbz" / "policy.json").write_text(json.dumps({
            "disclosure": "shape",
            "sensitive_columns": ["Sales[Customer]"],
            "category_columns": ["Sales[Status]"],
        }), encoding="utf-8")
        ws = common.Workspace(str(root))
        project = ws.project("Gate")
        if with_index:
            def _fake_engine(verb, payload, timeout=30):
                cols = {
                    "Sales[Customer]": {"type": "string", "class": "pii"},
                    "Sales[Status]": {"type": "string", "class": "category"},
                    "Sales[Amount]": {"type": "double", "class": "numeric"},
                }
                Path(ws.private, "index.json").write_text(json.dumps({"columns": cols}), encoding="utf-8")
                dpapi.load_key(ws.private)
                dpapi.write_protected(
                    str(Path(ws.private, "categories.bin")),
                    json.dumps({"Sales[Status]": ["Active"]}).encode("utf-8"),
                )
                return {
                    "ok": True,
                    "tables": [{
                        "table": "Sales",
                        "rows_bucket": "1k-9k",
                        "columns": [
                            {"column": "Customer", "class": "pii", "card_bucket": "100-999", "blank_bucket": "<1%"},
                            {"column": "Status", "class": "category", "card_bucket": "1-9", "blank_bucket": "none"},
                            {"column": "Amount", "class": "numeric", "card_bucket": "10-99", "blank_bucket": "none"},
                        ],
                    }],
                }

            with patch("pbz.checks.desktop.require_port", return_value=1), \
                 patch("pbz.checks.engine_call", _fake_engine):
                checks.index(ws, project)
        mirror.pull(ws, project)
        return root, ws, project

    def _run_cli(self, argv, *, human=True):
        import contextlib
        import io
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with patch("pbz.consent._human_terminal", return_value=human), \
             contextlib.redirect_stdout(out_buf), \
             contextlib.redirect_stderr(err_buf):
            try:
                rc = cli.main(list(argv))
            except SystemExit as exc:
                self.fail(f"cli.main({argv!r}) exited via SystemExit({exc.code}): stderr={err_buf.getvalue()!r}")
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()


class UnsafeDescribeAndChangesTests(_UnsafeGateTestBase):
    """PKG-N-18 chunk 2: unsafe describe/values/changes rendering and summary redaction."""

    def test_unsafe_describe_and_values_detokenize_and_keep_buckets_safe_unchanged(self):
        import inspect
        if "unsafe" not in inspect.signature(describe.describe).parameters:
            self.fail("describe.describe() does not accept unsafe parameter yet")
        if "unsafe" not in inspect.signature(describe.values).parameters:
            self.fail("describe.values() does not accept unsafe parameter yet")

        _root, ws, project = self._sales_workspace("desc", with_index=True)
        tm = tokens.TokenMap(ws.private)
        opaque_tok = tm.opaque("Sales[Customer]", "cd" * 32)
        tm.save()
        sales_mirror = Path(project.mirror_model) / "definition" / "tables" / "Sales.tmdl"
        sales_mirror.write_text(
            sales_mirror.read_text(encoding="utf-8")
            + f'\n\tmeasure ExtraOpaque = "{opaque_tok}"\n'
              "\t\tlineageTag: 66666666-6666-6666-6666-666666666666\n",
            encoding="utf-8",
        )

        with self.subTest(case="describe-measure-safe-vs-unsafe"):
            safe_m = describe.describe(ws, project, "[Keep]", unsafe=False)
            self.assertIn("«Sales[Customer]#", safe_m["dax"])
            self.assertNotIn("CANARY_CUST_ALPHA", safe_m["dax"])
            unsafe_m = describe.describe(ws, project, "[Keep]", unsafe=True)
            self.assertIn("CANARY_CUST_ALPHA", unsafe_m["dax"])
            self.assertNotIn("«Sales[Customer]#", unsafe_m["dax"])
            safe_om = describe.describe(ws, project, "[ExtraOpaque]", unsafe=False)
            self.assertIn(opaque_tok, safe_om["dax"])
            unsafe_om = describe.describe(ws, project, "[ExtraOpaque]", unsafe=True)
            self.assertIn(opaque_tok, unsafe_om["dax"])

        with self.subTest(case="describe-table-and-column-keep-buckets"):
            unsafe_t = describe.describe(ws, project, "Sales", unsafe=True)
            self.assertEqual(unsafe_t.get("rows_bucket"), "1k-9k")
            cust_col = next(c for c in unsafe_t["columns"] if c["column"] == "Sales[Customer]")
            self.assertEqual(cust_col.get("card_bucket"), "100-999")
            self.assertEqual(cust_col.get("blank_bucket"), "<1%")
            unsafe_c = describe.describe(ws, project, "'Sales'[Customer]", unsafe=True)
            self.assertEqual(unsafe_c.get("card_bucket"), "100-999")
            self.assertEqual(unsafe_c.get("blank_bucket"), "<1%")

        with self.subTest(case="values-safe-vs-unsafe-buckets-and-opaque-key"):
            safe_v = describe.values(ws, project, "'Sales'[Customer]", unsafe=False)
            safe_blob = json.dumps(safe_v)
            self.assertEqual(safe_v.get("distinct_bucket"), "100-999")
            self.assertNotIn("CANARY_CUST_ALPHA", safe_blob)
            self.assertNotIn("CANARY_CUST_BETA", safe_blob)
            self.assertTrue(any(t.startswith("«Sales[Customer]#") for t in safe_v.get("tokens_in_mirror", [])))

            unsafe_v = describe.values(ws, project, "'Sales'[Customer]", unsafe=True)
            unsafe_blob = json.dumps(unsafe_v, ensure_ascii=False)
            self.assertEqual(unsafe_v.get("distinct_bucket"), "100-999")
            self.assertIn("CANARY_CUST_ALPHA", unsafe_blob)
            self.assertIn("CANARY_CUST_BETA", unsafe_blob)
            self.assertIsNone(re.search(r"«Sales\[Customer\]#\d+»", unsafe_blob))
            self.assertIn(opaque_tok, unsafe_blob)

    def test_unsafe_changes_render_adds_old_new_literals_and_summarize_never_copies(self):
        import inspect
        from pbz import changes, evidence
        root, ws, project = self._sales_workspace(
            "changes", meas_extra=" + 98765", cust_a="CANARY_OLD_LIT_111", cust_b="CANARY_NEW_LIT_222",
        )
        tm = tokens.TokenMap(ws.private)
        old_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "CANARY_OLD_LIT_111")
        new_tok = next(t for t, rec in tm.data["tokens"].items() if rec.get("value") == "CANARY_NEW_LIT_222")
        sales_mirror = Path(project.mirror_model) / "definition" / "tables" / "Sales.tmdl"
        text = sales_mirror.read_text(encoding="utf-8")
        edited = text.replace(f'Sales[Customer] = "{old_tok}") + 98765', f'Sales[Customer] = "{new_tok}") + 87654', 1)
        self.assertNotEqual(text, edited)
        sales_mirror.write_text(edited, encoding="utf-8")

        safe_res = changes.run(ws, project)
        safe_keep = next(r for r in safe_res["model"] if r["name"] == "Keep")
        safe_expr = safe_keep["expressions"][0]
        self.assertEqual(set(safe_expr), {"part", "class", "literals_changed"})
        self.assertEqual(safe_expr["class"], "literal_only")
        self.assertEqual(safe_expr["literals_changed"], 2)
        safe_blob = json.dumps(safe_res)
        for hidden in ("CANARY_OLD_LIT_111", "CANARY_NEW_LIT_222", "98765", "87654"):
            self.assertNotIn(hidden, safe_blob)

        rc_safe, safe_cli, err_safe = self._run_cli(
            ["--workspace", str(root), "--project", project.name, "changes"], human=True,
        )
        self.assertEqual(rc_safe, 0)
        self.assertEqual(err_safe, "")
        self.assertNotIn("unsafe", safe_cli)
        self.assertNotIn("CANARY_OLD_LIT_111", json.dumps(safe_cli))
        self.assertNotIn("CANARY_NEW_LIT_222", json.dumps(safe_cli))

        rc_un, unsafe_cli, err_un = self._run_cli(
            ["--unsafe", "--workspace", str(root), "--project", project.name, "changes"], human=True,
        )
        self.assertEqual(rc_un, 0)
        self.assertIn("UNSAFE", err_un)
        self.assertIs(unsafe_cli.get("unsafe"), True)
        un_keep = next(r for r in unsafe_cli["model"] if r["name"] == "Keep")
        un_expr = un_keep["expressions"][0]
        self.assertEqual(un_expr["class"], "literal_only")
        self.assertEqual(un_expr["literals_changed"], 2)
        self.assertGreater(set(un_expr), {"part", "class", "literals_changed"})
        un_blob = json.dumps(un_expr, ensure_ascii=False)
        for expected in ("CANARY_OLD_LIT_111", "CANARY_NEW_LIT_222", "98765", "87654"):
            self.assertIn(expected, un_blob)
        self.assertNotIn(old_tok, un_blob)
        self.assertNotIn(new_tok, un_blob)

        if "unsafe" in inspect.signature(changes.run).parameters:
            direct_un = changes.run(ws, project, unsafe=True)
            self.assertIn("CANARY_OLD_LIT_111", json.dumps(direct_un))
            self.assertIn("CANARY_NEW_LIT_222", json.dumps(direct_un))
            # Safe default remains untouched after unsafe render.
            self.assertNotIn("CANARY_OLD_LIT_111", json.dumps(changes.run(ws, project)))

        with self.subTest(case="evidence-summarize-never-copies-detokenized-fields"):
            self.assertIsNone(evidence.summarize("changes", None, unsafe_cli))
            val_stage, val_sum = evidence.summarize(
                "validate", None,
                {"ok": True, "findings": [], **unsafe_cli, "patch": "CANARY_OLD_LIT_111"},
            )
            self.assertEqual(val_stage, "PARSED")
            self.assertEqual(val_sum, {"errors": 0, "warnings": 0, "outcome": "PASS"})
            self.assertNotIn("CANARY_OLD_LIT_111", json.dumps(val_sum))
            b_stage, b_sum = evidence.summarize(
                "push", None,
                {"result": "PUSHED", "findings": [], "model": unsafe_cli["model"],
                 "old": "CANARY_OLD_LIT_111", "new": "CANARY_NEW_LIT_222"},
            )
            self.assertEqual(b_stage, "BOUND")
            self.assertNotIn("CANARY_OLD_LIT_111", json.dumps(b_sum))
            self.assertNotIn("CANARY_NEW_LIT_222", json.dumps(b_sum))

        with self.subTest(case="persisted-artifacts-stay-redacted-after-unsafe-changes-and-review"):
            rc_rev, rev_out, rev_err = self._run_cli(
                ["--unsafe", "--workspace", str(root), "--project", project.name, "review", "--accept"],
                human=True,
            )
            self.assertEqual(rc_rev, 0, rev_out)
            self.assertIn("UNSAFE", rev_err)
            self.assertIs(rev_out.get("unsafe"), True)
            self.assertEqual(rev_out.get("verb"), "review")
            self.assertEqual(rev_out.get("outcome", {}).get("status"), "SUCCEEDED")
            self.assertEqual(rev_out.get("file"), "pbz-workspace/REVIEW.md")
            packet_rel = rev_out.get("packet")
            self.assertTrue(isinstance(packet_rel, str) and packet_rel, rev_out)

            required_artifacts = (
                Path(ws.pbz_dir) / "evidence.jsonl",
                Path(ws.mirror) / "REVIEW.md",
                Path(ws.root) / packet_rel,
            )
            for artifact in required_artifacts:
                self.assertTrue(artifact.is_file(), f"required artifact missing: {artifact}")
                text_art = artifact.read_text(encoding="utf-8", errors="replace")
                for secret in ("CANARY_OLD_LIT_111", "CANARY_NEW_LIT_222", "CANARY_TITLE_SECRET"):
                    self.assertNotIn(secret, text_art)

            # Optional handoff state: handoff has not run in this fixture, and UNSAFE_ACCEPTED
            # must never create or advance handoff.json.
            handoff_state = Path(ws.pbz_dir) / "handoff.json"
            self.assertFalse(handoff_state.exists(), f"unexpected handoff.json created: {handoff_state}")


class UnsafeParserMatrixAndUnchangedSurfacesTests(_UnsafeGateTestBase):
    """PKG-N-18 chunk 2: closed render matrix over parser verbs and unchanged surface checks."""

    DETOKENIZING_VERBS = frozenset({"diff", "describe", "values", "changes", "consent"})
    UNCHANGED_DIAGNOSTIC_VERBS = frozenset({
        "validate", "bpa", "health", "check", "probe", "smoke", "layout",
        "unused", "suggest", "similar", "lineage", "find", "audit",
        "perf", "perf-import", "doctor", "capabilities", "check-schema",
        "review", "handoff", "docs",
    })
    UNCHANGED_OTHER_VERBS = frozenset({
        "a11y", "add", "admin", "bookmark", "calendar", "consolidate",
        "consumers", "copy", "culture", "desktop", "edit", "expand",
        "filter", "format", "format-expr", "freshness", "function",
        "get", "hierarchy", "image", "impact", "index", "init",
        "interaction", "interactions", "kpi", "link", "m-lineage",
        "mcp", "memscrub", "mobile", "move", "new", "perspective",
        "preflight", "preview", "pull", "push", "recipe", "recover",
        "refresh", "refresh-policy", "relationship", "rename", "repair",
        "replace", "requirements", "revert", "rewrite", "role", "scan",
        "script", "set", "snapshot", "status", "style", "synth",
        "synth-test", "translate", "visual", "watch", "zip",
    })
    UNCHANGED_VERBS = UNCHANGED_DIAGNOSTIC_VERBS | UNCHANGED_OTHER_VERBS

    def test_parser_tree_closed_detokenizing_matrix_and_no_file_output_options(self):
        import argparse
        ap = cli.argument_parser()
        top_opts = {opt for act in ap._actions for opt in act.option_strings}
        self.assertIn("--unsafe", top_opts)

        sub_actions = [act for act in ap._actions if isinstance(act, argparse._SubParsersAction)]
        self.assertEqual(len(sub_actions), 1)
        verbs = sub_actions[0].choices
        parser_verbs = set(verbs)

        self.assertEqual(
            self.DETOKENIZING_VERBS & self.UNCHANGED_VERBS,
            set(),
            "detokenizing and unchanged verb sets must be disjoint",
        )
        self.assertEqual(
            self.UNCHANGED_DIAGNOSTIC_VERBS & self.UNCHANGED_OTHER_VERBS,
            set(),
            "unchanged diagnostic and other verb sets must be disjoint",
        )
        self.assertEqual(
            self.DETOKENIZING_VERBS | self.UNCHANGED_VERBS,
            parser_verbs,
            "parser verb partition mismatch: "
            f"unclassified={sorted(parser_verbs - (self.DETOKENIZING_VERBS | self.UNCHANGED_VERBS))}, "
            f"missing={sorted((self.DETOKENIZING_VERBS | self.UNCHANGED_VERBS) - parser_verbs)}",
        )

        forbidden_file_opts = {
            "--out", "--output", "--file", "--export", "--write", "--save",
            "--sarif", "--junit", "--trx", "--ci", "--format", "-o", "-f",
        }
        for verb in sorted(self.DETOKENIZING_VERBS):
            with self.subTest(detokenizing_verb=verb):
                opts = {opt for act in verbs[verb]._actions for opt in act.option_strings}
                bad = opts & forbidden_file_opts
                self.assertEqual(bad, set(), f"{verb} exposes file-output options: {sorted(bad)}")
                prefixed = [o for o in opts if o.startswith(("--out", "--output", "--file", "--export", "--write", "--save"))]
                self.assertEqual(prefixed, [], f"{verb} exposes file-output options: {prefixed}")

        for verb, parser in sorted(verbs.items()):
            with self.subTest(classified_verb=verb):
                opts = {opt for act in parser._actions for opt in act.option_strings}
                self.assertNotIn("--unsafe", opts, f"{verb} should not define per-verb --unsafe")
                self.assertNotEqual(verb in self.DETOKENIZING_VERBS, verb in self.UNCHANGED_VERBS)
                if verb in self.UNCHANGED_VERBS:
                    self.assertNotIn("--detokenize", opts)
                    self.assertNotIn("--unsafe-render", opts)

    def test_unchanged_surfaces_stay_redacted_under_unsafe(self):
        root, ws, project = self._sales_workspace(
            "unchanged", cust_a="CANARY_UNCHANGED_VAL", title_secret="CANARY_UNCHANGED_TITLE",
        )
        for verb, expected_rc, extra_patches in (
            ("validate", 2, ()),
            ("layout", 0, ()),
            ("health", 1, (
                patch("pbz.checks.desktop.require_port", return_value=99),
                patch(
                    "pbz.checks.engine_call",
                    side_effect=lambda *_a, **_kw: {
                        "ok": True,
                        "errors": [{"object": "Sales", "message": 'bad "CANARY_UNCHANGED_VAL"'}],
                        "unprocessed_tables": [],
                    },
                ),
            )),
        ):
            with self.subTest(unchanged_verb=verb):
                from contextlib import ExitStack
                with ExitStack() as stack:
                    for p in extra_patches:
                        stack.enter_context(p)
                    safe_rc, safe_data, safe_err = self._run_cli(
                        ["--workspace", str(root), "--project", project.name, verb],
                        human=True,
                    )
                    rc, data, err = self._run_cli(
                        ["--unsafe", "--workspace", str(root), "--project", project.name, verb],
                        human=True,
                    )
                self.assertEqual(safe_rc, expected_rc, safe_data)
                self.assertEqual(rc, safe_rc, data)
                self.assertEqual(safe_err, "")
                self.assertIn("UNSAFE", err)
                self.assertIs(data.get("unsafe"), True)
                self.assertEqual(
                    {k: v for k, v in data.items() if k not in ("unsafe", "unsafe_source")},
                    safe_data,
                )
                for blob in (json.dumps(data), json.dumps(data, ensure_ascii=False)):
                    self.assertNotIn("CANARY_UNCHANGED_VAL", blob)
                    self.assertNotIn("CANARY_UNCHANGED_TITLE", blob)
                if verb == "health":
                    self.assertIn("«Sales[Customer]#", data["errors"][0]["message"])


class UnsafeEnvStripTests(_UnsafeGateTestBase):
    """PKG-N-18 chunk 2: PBZ_UNSAFE stripped in pbz.common.child_env, mcp, and all spawn families."""

    def test_common_child_env_strips_pbz_unsafe(self):
        child_env = getattr(common, "child_env", None)
        self.assertIsNotNone(child_env, "pbz.common.child_env helper is not implemented yet")
        for val in ("1", "0", "yes", ""):
            with self.subTest(PBZ_UNSAFE=val):
                with patch.dict(os.environ, {"PBZ_UNSAFE": val, "PBZ_KEEP_TEST": "yes"}):
                    out = child_env()
                    self.assertFalse("PBZ_UNSAFE" in out, "PBZ_UNSAFE must be stripped by child_env")
                    self.assertEqual(out.get("PBZ_KEEP_TEST"), "yes")
                    self.assertEqual(os.environ.get("PBZ_UNSAFE"), val)

    def test_mcp_subprocess_env_strips_pbz_unsafe(self):
        from pbz import mcp
        captured = {}

        def fake_bounded(cmd, cwd, env, timeout, mid):
            captured["env"] = dict(env)
            return 0, b'{"ok": true}', None

        with patch.dict(os.environ, {"PBZ_UNSAFE": "1", "PBZ_KEEP_MCP": "ok"}), \
             patch("pbz.mcp._bounded_output", side_effect=fake_bounded):
            res = mcp.call_tool("capabilities", {}, self.tmp.name, None)
        self.assertFalse(res.get("isError"), res)
        self.assertIn("env", captured)
        self.assertFalse("PBZ_UNSAFE" in captured["env"], "PBZ_UNSAFE must be stripped from mcp subprocess env")
        self.assertEqual(captured["env"].get("PYTHONUTF8"), "1")
        self.assertEqual(captured["env"].get("PBZ_KEEP_MCP"), "ok")

    def test_all_spawn_families_strip_pbz_unsafe(self):
        from pbz import desktop, doctor, engine, validate

        with patch.dict(os.environ, {"PBZ_UNSAFE": "1", "PBZ_KEEP_SPAWN": "1"}):
            with self.subTest(family="doctor-git-env"):
                genv = doctor._git_env()
                self.assertFalse("PBZ_UNSAFE" in genv, "PBZ_UNSAFE must be stripped from doctor._git_env()")
                self.assertEqual(genv.get("PBZ_KEEP_SPAWN"), "1")

            with self.subTest(family="doctor-api-get"):
                with patch("pbz.doctor.shutil.which", return_value="/usr/bin/gh"), \
                     patch("pbz.doctor.subprocess.run",
                           return_value=SimpleNamespace(returncode=0, stdout=b'{"ok": true}', stderr=b"")) as mrun:
                    doctor._api_get("owner/repo", "branches/main")
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "doctor._api_get did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from doctor._api_get")

            with self.subTest(family="doctor-api-get-bytes"):
                from unittest.mock import MagicMock
                proc = MagicMock()
                proc.__enter__.return_value = proc
                proc.__exit__.return_value = False
                proc.returncode = 0
                proc.communicate.return_value = (b"ZIP", b"")
                with patch("pbz.doctor.shutil.which", return_value="/usr/bin/gh"), \
                     patch("pbz.doctor.subprocess.Popen", return_value=proc) as mpopen:
                    doctor._api_get_bytes("owner/repo", "actions/artifacts/1/zip")
                env = mpopen.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "doctor._api_get_bytes did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from doctor._api_get_bytes")

            with self.subTest(family="desktop-ps"):
                with patch("pbz.desktop.subprocess.run",
                           return_value=SimpleNamespace(returncode=0, stdout=b"[]")) as mrun:
                    desktop._ps("Get-Date")
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "desktop._ps did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from desktop._ps")

            with self.subTest(family="desktop-recover-ps"):
                proc = SimpleNamespace(
                    returncode=0,
                    communicate=lambda timeout=None: (b"[]", b""),
                    kill=lambda: None,
                    poll=lambda: 0,
                )
                with patch("pbz.desktop._resolve_recovery_candidates", return_value=["pwsh.exe"]), \
                     patch("pbz.desktop.subprocess.Popen", return_value=proc) as mpopen:
                    desktop._recover_ps("Get-Date", 5, None)
                env = mpopen.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "desktop._recover_ps did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from desktop._recover_ps")

            with self.subTest(family="desktop-bridge-status"):
                with patch("pbz.desktop.os.path.exists", return_value=True), \
                     patch("pbz.desktop.subprocess.run",
                           return_value=SimpleNamespace(returncode=0, stdout=b'{"instances": []}')) as mrun:
                    desktop.bridge_status()
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "desktop.bridge_status did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from desktop.bridge_status")

            with self.subTest(family="desktop-reload"):
                with patch("pbz.desktop.find_instance", return_value={"pid": 1, "unsaved": False}), \
                     patch("pbz.desktop.os.path.exists", return_value=True), \
                     patch("pbz.desktop.subprocess.run",
                           return_value=SimpleNamespace(returncode=0, stdout=b'{"ok": true}')) as mrun:
                    desktop.reload(SimpleNamespace(name="Gate"))
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "desktop.reload did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from desktop.reload")

            with self.subTest(family="engine-call"):
                with patch("pbz.engine.Path.is_file", return_value=True), \
                     patch("pbz.engine.subprocess.run",
                           return_value=SimpleNamespace(
                               returncode=0,
                               stdout=b'{"ok": true, "verb": "health", "errors": [], "unprocessed_tables": []}',
                           )) as mrun:
                    engine.call("health", {})
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "engine.call did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from engine.call")

            with self.subTest(family="validate-report-author"):
                with patch("pbz.validate.os.path.isdir", return_value=True), \
                     patch("pbz.validate.os.path.exists", return_value=True), \
                     patch("pbz.validate.subprocess.run",
                           return_value=SimpleNamespace(
                               returncode=0,
                               stdout=b'{"data": {"result": "PASS"}, "diagnostics": []}',
                           )) as mrun:
                    validate.report_author("stage", SimpleNamespace(name="Gate"), lambda x: x)
                env = mrun.call_args.kwargs.get("env")
                self.assertIsNotNone(env, "validate.report_author did not pass explicit stripped env")
                self.assertFalse("PBZ_UNSAFE" in env, "PBZ_UNSAFE must be stripped from validate.report_author")


class UnsafeGateFixRegressionTests(unittest.TestCase):
    """PKG-N-18 green-gate fixes: escaping, argv=None, cross-workspace literals."""

    def test_escape_line_separators_and_bidi(self):
        from pbz import mirror as _mirror
        for ch in ("\u2028", "\u2029", "\u202e", "\u200f"):
            out = _mirror._escape_detokenized_text("a" + ch + "+forged")
            self.assertNotIn(ch, out)
            self.assertEqual(len(out.splitlines()), 1)

    def test_engine_top_level_child_env_parity(self):
        import importlib.util
        from pbz import common as _common
        spec = importlib.util.spec_from_file_location(
            "pbz_engine_top", os.path.join(os.path.dirname(__file__), "..", "pbz", "engine.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cases = [
            ({"PBZ_UNSAFE": "1", "A": "b"}, {}),
            ({}, {"PBZ_UNSAFE": "1", "B": "c"}),
            ({"A": "b", "C": "d"}, {"A": None}),
            ({"pbz_unsafe": "1", "A": "b"}, {}),
        ]
        for base, updates in cases:
            snapshot = dict(base)
            self.assertEqual(mod.child_env(base, **updates),
                             _common.child_env(base, **updates))
            self.assertEqual(base, snapshot)

    def test_cli_main_argv_none(self):
        import contextlib, io as _io
        from pbz import cli as _cli
        buf, err = _io.StringIO(), _io.StringIO()
        with patch.object(sys, "argv", ["pbz", "capabilities"]), \
                contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = _cli.main()
        self.assertEqual(rc, 0)
        self.assertIn("verb", json.loads(buf.getvalue()))

    def test_changes_identical_token_different_literals(self):
        from pbz import changes as _changes
        from pbz import tokens as _tokens
        with tempfile.TemporaryDirectory() as td:
            maps = []
            for label, value in (("a", "Alpha"), ("b", "Beta")):
                private = os.path.join(td, label)
                os.makedirs(private)
                tm = _tokens.TokenMap(private)
                tok = tm.lit("Sales[Customer]", value, "text", "tmdl", '"' + value + '"')
                tm.save()
                maps.append((tm, tok))
            (tm_a, tok_a), (tm_b, tok_b) = maps
            self.assertEqual(tok_a, tok_b)
            expr = 'Sales[Customer] = "' + tok_a + '"'
            rec_a = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                 exprs={"expression": ("dax", expr)}, props={})
            rec_b = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                 exprs={"expression": ("dax", expr)}, props={})
            from pbz import deps as _deps
            _empty = SimpleNamespace(tables={}, functions=[], expressions=[])
            _Res = lambda: _deps.Resolver(_empty)
            out = _changes._compare_model([rec_a], [rec_b], _Res(), _Res(),
                                          tm_a=tm_a, tm_b=tm_b, unsafe=True)
            blob = json.dumps(out, ensure_ascii=False)
            self.assertIn("Alpha", blob)
            self.assertIn("Beta", blob)
            rec_b2 = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                  exprs={"expression": ("dax", expr.replace(" = ", "  =  "))}, props={})
            out2 = _changes._compare_model([rec_a], [rec_b2], _Res(), _Res(),
                                           tm_a=tm_a, tm_b=tm_b, unsafe=True)
            blob2 = json.dumps(out2, ensure_ascii=False)
            self.assertIn("Alpha", blob2)
            self.assertIn("Beta", blob2)
            rec_b3 = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                  exprs={"expression": ("dax", '"prefix" & ' + expr)}, props={})
            out3 = _changes._compare_model([rec_a], [rec_b3], _Res(), _Res(),
                                           tm_a=tm_a, tm_b=tm_b, unsafe=True)
            blob3 = json.dumps(out3, ensure_ascii=False)
            self.assertIn("Alpha", blob3)
            self.assertIn("Beta", blob3)
            tok_u_a = tm_a.lit("Sales[Region]", "Gamma", "text", "tmdl", '"Gamma"')
            tok_u_b = tm_b.lit("Sales[Region]", "Delta", "text", "tmdl", '"Delta"')
            self.assertEqual(tok_u_a, tok_u_b)
            expr_tu = '"' + tok_a + '" & "' + tok_u_a + '"'
            expr_ut = '"' + tok_u_a + '" & "' + tok_a + '"'
            rec_tu = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                  exprs={"expression": ("dax", expr_tu)}, props={})
            rec_ut = _changes.Rec(kind="measure", table="Sales", name="M", file="f.tmdl", lt="", pkey=("measure","Sales","M"),
                                  exprs={"expression": ("dax", expr_ut)}, props={})
            out4 = _changes._compare_model([rec_tu], [rec_ut], _Res(), _Res(),
                                           tm_a=tm_a, tm_b=tm_b, unsafe=True)
            part4 = out4[0]["expressions"][0]
            self.assertEqual(part4["literals_changed"], 2, out4)
            self.assertEqual(sorted(part4["old_literals"]), ['""Alpha""', '""Gamma""'])
            self.assertEqual(sorted(part4["new_literals"]), ['""Beta""', '""Delta""'])


class DescribeDepsTests(unittest.TestCase):
    def _used_by_measures(self, target):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "model" / "definition").mkdir(parents=True)
            project = SimpleNamespace(
                mirror_model=root / "model", mirror_report=root / "report", name="p"
            )
            ws = SimpleNamespace(private=root)
            model = tmdl.Model(tables={
                "Sales": tmdl.Table(name="Sales", measures={
                    name: tmdl.Measure(table="Sales", name=name, expression=expr)
                    for name, expr in {
                        "Total": "[Total]",
                        "QQuoted": "'Sales'[Total]",
                        "QPlain": "Sales[Total]",
                        "Unqualified": "[Total]",
                        "Other": "Other[Total]",
                    }.items()
                }),
                "Sales Data": tmdl.Table(name="Sales Data", measures={
                    name: tmdl.Measure(table="Sales Data", name=name, expression=expr)
                    for name, expr in {"Grand": "1", "Dep": "'Sales Data'[Grand]"}.items()
                }),
            })
            with (
                patch("pbz.describe.tmdl.load_model", return_value=model),
                patch("pbz.describe.index_store.load", return_value={}),
                patch("pbz.describe.Classifier", return_value=object()),
                patch("pbz.describe._index_summary", return_value={}),
                patch("pbz.describe.policy_mod.load", return_value={}),
                patch("pbz.describe.field_usage", return_value={}),
            ):
                return describe.describe(ws, project, target)["used_by_measures"]

    def test_qualified_and_unqualified_dependents(self):
        self.assertEqual(
            self._used_by_measures("[Total]"), ["[QPlain]", "[QQuoted]", "[Unqualified]"]
        )

    def test_quoted_table_with_space_dependent(self):
        self.assertEqual(self._used_by_measures("[Grand]"), ["[Dep]"])


class DescribeFieldUsageTests(unittest.TestCase):
    def test_page_filter_field_kinds(self):
        source = {"SourceRef": {"Entity": "Sales"}}
        amount = {"Column": {"Expression": source, "Property": "Amount"}}
        hierarchy = {"Hierarchy": {"Expression": source, "Hierarchy": "H"}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mirror_report = root / "report"
            page = mirror_report / "definition" / "pages" / "p1" / "page.json"
            page.parent.mkdir(parents=True)
            page.write_text(json.dumps({
                "name": "p1",
                "displayName": "Page1",
                "filterConfig": {"filters": [
                    {"field": {"Aggregation": {"Expression": amount, "Function": 0}}},
                    {"field": {"HierarchyLevel": {"Expression": hierarchy, "Level": "L"}}},
                    {"field": {"Column": {"Expression": source, "Property": "City"}}},
                    {"field": {"Measure": {"Expression": source, "Property": "Total"}}},
                ]},
            }), encoding="utf-8")
            model = tmdl.Model(tables={
                "Sales": tmdl.Table(name="Sales", hierarchies={"H": {"L": "Region"}}),
            })
            project = SimpleNamespace(mirror_report=mirror_report)
            usage = describe.field_usage(project, model)

        self.assertEqual(usage, {
            ("column", "Sales", "Amount"): ["Page1 | (page filter)"],
            ("column", "Sales", "Region"): ["Page1 | (page filter)"],
            ("column", "Sales", "City"): ["Page1 | (page filter)"],
            ("measure", "Sales", "Total"): ["Page1 | (page filter)"],
        })


class E05_5MessageProjectionTests(unittest.TestCase):
    def test_e05_5_tmdl_validate_projects_all_error_messages(self):
        source = (SKILL / "engine" / "TmdlValidate.cs").read_text(encoding="utf-8")
        self.assertNotIn("scrub.Scrub(e.Error", source)
        self.assertNotIn("scrub.Scrub(", source)
        self.assertEqual(source.count("MessageProjection.Project("), 5)


class E06_8E13_3CleanupTests(unittest.TestCase):
    def test_E06_8_E13_3_finally_uses_independent_cleanup_stages(self):
        for filename in ("Perf.cs", "Refresh.cs"):
            source = (SKILL / "engine" / filename).read_text(encoding="utf-8")
            with self.subTest(file=filename):
                block = re.search(r"(?ms)^([ \t]*)finally\b.*?^\1}", source)
                self.assertIsNotNone(block, "Expected a finally block")
                cleanup = block.group()

                with self.subTest(check="trace disposal"):
                    self.assertNotRegex(cleanup, r"(?m)^\s*trace\?\.Dispose\(\);\s*$")

                with self.subTest(check="server cleanup"):
                    for run in re.finditer(r"\bBounded\.Run\(\s*\(\)\s*=>\s*", cleanup):
                        start = run.end()
                        if cleanup[start] == "{":
                            depth = 0
                            for end in range(start, len(cleanup)):
                                if cleanup[end] == "{":
                                    depth += 1
                                elif cleanup[end] == "}":
                                    depth -= 1
                                    if depth == 0:
                                        break
                            body = cleanup[start:end + 1]
                        else:
                            body = re.split(r"[,;]", cleanup[start:], maxsplit=1)[0]
                        self.assertFalse(
                            "Disconnect" in body and "Dispose" in body,
                            "Disconnect and Dispose share a Bounded.Run lambda",
                        )

                with self.subTest(check="stage count"):
                    self.assertGreaterEqual(len(re.findall(r"\(\)\s*=>", cleanup)), 3)


class T303R0107Tests(unittest.TestCase):
    def test_identity_hashes_incrementally(self):
        import importlib.util as _ilu
        from pathlib import Path as _P
        spec = _ilu.spec_from_file_location("run_offline_t303", os.path.join(os.path.dirname(__file__), "run_offline.py"))
        ro = _ilu.module_from_spec(spec); spec.loader.exec_module(ro)
        with tempfile.TemporaryDirectory() as td:
            skill = _P(td); (skill / "engine" / "bin").mkdir(parents=True)
            big = b"x" * 200000
            (skill / "engine" / "A.cs").write_bytes(big)
            (skill / "engine" / "bin" / "pbz-engine.exe").write_bytes(big)
            calls = []
            real = _P.read_bytes
            def counting(self):
                calls.append(str(self)); return real(self)
            with patch.object(ro, "SKILL", skill), patch.object(_P, "read_bytes", counting), \
                 patch.object(ro.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="v")):
                ident = ro.identity()
            h = hashlib.sha256(); h.update(str(_P("engine") / "A.cs").encode()); h.update(big)
            self.assertEqual(ident["source"], h.hexdigest())
            self.assertEqual([c for c in calls if c.endswith((".cs", ".exe"))], [],
                             "R01-7: identity must stream hashed files, not read_bytes them")

class T303T0407Tests(unittest.TestCase):
    def test_tree_manifest_hashes_incrementally(self):
        import importlib.util as _ilu
        from pathlib import Path as _P
        spec = _ilu.spec_from_file_location("test_engine_t303", os.path.join(os.path.dirname(__file__), "test_engine.py"))
        te = _ilu.module_from_spec(spec); spec.loader.exec_module(te)
        with tempfile.TemporaryDirectory() as td:
            root = _P(td); big = b"y" * 200000
            (root / "big.bin").write_bytes(big); (root / "a.txt").write_bytes(b"a")
            calls = []; real = _P.read_bytes
            def counting(self):
                calls.append(str(self)); return real(self)
            with patch.object(_P, "read_bytes", counting):
                manifest = te._tree_manifest(root)
            self.assertEqual(manifest, {"big.bin": hashlib.sha256(big).hexdigest(),
                                        "a.txt": hashlib.sha256(b"a").hexdigest()})
            self.assertEqual(calls, [], "T04-7: _tree_manifest must stream files, not read_bytes them")

class T303T5416Tests(unittest.TestCase):
    def test_scan_corpus_precompiles_and_kill_polls(self):
        import test_e2e as te
        records = [("output", f"verb{i}", f"clean text {i} with SYNTH-SECRET-7" if i == 3 else f"clean {i}")
                   for i in range(20)]
        calls = {"search": 0, "finditer": 0}
        real_search, real_finditer = re.search, re.finditer
        def counting_search(pat, *a, **k):
            calls["search"] += 1; return real_search(pat, *a, **k)
        def counting_finditer(pat, *a, **k):
            calls["finditer"] += 1; return real_finditer(pat, *a, **k)
        with patch.object(re, "search", counting_search), patch.object(re, "finditer", counting_finditer):
            leaks, errors = te.scan_corpus(records, ["SYNTH-SECRET-7"], ["654321"], ["SYNTH"],
                                           {}, set())
        self.assertEqual(errors, [])
        self.assertIn(("SYNTH-SECRET-7", "output:verb3"), leaks)
        self.assertLessEqual(calls["search"] + calls["finditer"], 4,
                             f"T54-16: patterns must be precompiled once, got {calls} for 20 records")
        import time as _time
        listing = json.dumps([{"ProcessId": 4242, "ParentProcessId": 1, "Name": "PBIDesktop.exe",
                               "CommandLine": 'PBIDesktop.exe "C:\\synth-ws\\report.pbix"'}])
        responses = iter([(0, listing, ""), (0, "", ""), (0, "[]", "")])
        with patch.object(te, "ps", lambda cmd, **k: next(responses)):
            start = _time.monotonic(); status = te.kill_instance(r"C:\synth-ws"); elapsed = _time.monotonic() - start
        self.assertEqual(status[0], 0)
        self.assertLess(elapsed, 1.0, "T54-16: kill_instance must poll, not sleep a fixed 3s")
        for malformed in ("[{}]", '[{"ProcessId": null}]', '[{"ProcessId": "4242"}]',
                          '[{"ProcessId": true}]', '[{"ProcessId": 0}]',
                          '[{"ProcessId": -1}]', '[{"ProcessId": 4294967296}]',
                          '[{"ProcessId": 4242, "ProcessId": 1234}]',
                          '{"ProcessId": 1234, "ParentProcessId": NaN}',
                          '{"ProcessId": 1234, "ParentProcessId": Infinity}',
                          "[" * 5000 + "]" * 5000):
            responses = iter([(0, listing, ""), (0, "", ""), (0, malformed, "")])
            clock = {"t": 0.0, "slept": 0.0}
            fake_time = SimpleNamespace(
                monotonic=lambda: clock["t"],
                sleep=lambda d: clock.update(t=clock["t"] + d, slept=clock["slept"] + d))
            with patch.object(te, "ps", lambda cmd, **k: next(responses)), \
                 patch.object(te, "time", fake_time):
                status = te.kill_instance(r"C:\synth-ws")
            self.assertEqual(status[0], 0, malformed)
            self.assertGreaterEqual(clock["slept"], 2.9,
                                    f"T54-16: malformed listing {malformed} must keep the wait")
        responses = iter([(0, listing, ""), (0, "", ""), (0, "", "synthetic listing error")])
        clock = {"t": 0.0, "slept": 0.0}
        fake_time = SimpleNamespace(
            monotonic=lambda: clock["t"],
            sleep=lambda d: clock.update(t=clock["t"] + d, slept=clock["slept"] + d))
        with patch.object(te, "ps", lambda cmd, **k: next(responses)), \
             patch.object(te, "time", fake_time):
            status = te.kill_instance(r"C:\synth-ws")
        self.assertEqual(status[0], 0)
        self.assertGreaterEqual(clock["slept"], 2.9,
                                "T54-16: listing stderr must keep the wait")

class T303ACli6Tests(unittest.TestCase):
    def test_admin_log_tail_bounded_and_validated(self):
        import base64 as _b64
        with tempfile.TemporaryDirectory() as td, \
             patch.object(dpapi, "protect", lambda b: b), patch.object(dpapi, "unprotect", lambda b: b):
            path = os.path.join(td, "engine.log")
            with open(path, "w", encoding="utf-8") as f:
                for i in range(10000):
                    blob = _b64.b64encode(dpapi.protect(f"line-{i}".encode())).decode()
                    f.write(f"id{i}\t{blob}\n")
            lines = cli._admin_log_lines(path, "3")
            self.assertEqual(lines, ["id9997\tline-9997", "id9998\tline-9998", "id9999\tline-9999"])
            self.assertEqual(len(cli._admin_log_lines(path, None)), 20)
            for bad in ("0", "-1", "garbage", ""):
                with self.assertRaises(PbzError) as cm:
                    cli._admin_log_lines(path, bad)
                self.assertEqual(cm.exception.code, "BAD_REQUEST", bad)

class T303AGuard10Tests(unittest.TestCase):
    def test_dir_walk_budget_counts_directories(self):
        from pbz import guard
        with tempfile.TemporaryDirectory() as td:
            for i in range(30):
                os.makedirs(os.path.join(td, f"d{i}", "sub"))
            with patch.object(guard, "MAX_WALK_ENTRIES", 10):
                self.assertTrue(guard.dir_has_denied(td),
                                "A-guard-10: empty directories must consume the walk budget")
                self.assertFalse(guard.dir_has_denied(td, cap_is_deny=False))
            with patch.object(guard, "MAX_WALK_ENTRIES", 10000):
                self.assertFalse(guard.dir_has_denied(td))

class T303AModeling3Tests(unittest.TestCase):
    def test_function_list_lexes_each_region_once(self):
        from pbz import modeling
        text = "(x) => F1(1) + f2(2) + F1(3)"
        region = SimpleNamespace(kind="dax", prop="expression", start=0, end=len(text))
        class Doc:
            def __init__(self): self.text = text; self.regions = [region]
            def regions_for(self, node): return [region]
        doc = Doc()
        model = SimpleNamespace(
            docs={"f.tmdl": doc},
            functions={"F1": SimpleNamespace(file="f.tmdl"), "F2": SimpleNamespace(file="f.tmdl")})
        calls = []
        real_lex = modeling.lexers.lex_dax
        def counting_lex(*a, **k):
            calls.append(1); return real_lex(*a, **k)
        with patch.object(modeling, "_model", lambda project: ("mdef", model)), \
             patch.object(modeling.lexers, "lex_dax", counting_lex):
            out = modeling.function_list(None, None)
        self.assertEqual({r["function"]: r["calls"] for r in out["functions"]}, {"F1": 2, "F2": 1})
        for name in ("F1", "F2"):
            self.assertEqual(modeling._call_counts(model)[name.lower()],
                             sum(len(v) for v in modeling._call_edits(model, name, name).values()))
        self.assertEqual(len(calls), 1,
                         "A-modeling-3: function_list must lex each DAX region once, not per function")

class T303ATokens5Tests(unittest.TestCase):
    def test_free_text_window_capped_by_index_max_words(self):
        c = Classifier.__new__(Classifier)
        c.key = b"synthetic-key"; c.mode = "index"
        c.model_words = set(); c.model_names = set(); c.word_hmac_to_col = {}
        c.col_kind = {"T[Title]": "title"}
        c.hmac_to_col = {dpapi.hmac_hex(c.key, "Alpha Beta Gamma"): "T[Title]"}
        c.max_index_words = 3
        calls = []
        real = c.hmac_column
        def counting(value):
            calls.append(value); return real(value)
        c.hmac_column = counting
        text = " ".join(f"word{i}" for i in range(100))
        self.assertEqual(c.free_text(text), [])
        self.assertLessEqual(len(calls), 300,
                             f"A-tokens-5: window must cap at index max_words, got {len(calls)} calls")
        spans = c.free_text("see Alpha Beta Gamma now")
        self.assertEqual([(s, e) for s, e, _ in spans], [(4, 20)])

class T303ATokens5ProductionTests(unittest.TestCase):
    def _harden(self, columns, cats):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "index.json"), "w", encoding="utf-8") as f:
                json.dump({"columns": columns}, f)
            with open(os.path.join(td, "categories.bin"), "wb") as f:
                f.write(json.dumps(cats).encode())
            ws = SimpleNamespace(private=td)
            with patch.object(checks.dpapi, "unprotect", lambda b: b), \
                 patch.object(checks.dpapi, "load_key", lambda d, create=True: b"synthetic-key"), \
                 patch.object(checks.dpapi, "write_protected",
                              lambda path, data: Path(path).write_bytes(data) or data):
                moved, _pinned = checks.harden_index(ws, {"sensitive_columns": ["t[title]"]})
            with open(os.path.join(td, "index.json"), encoding="utf-8") as f:
                return moved, json.load(f)["columns"]

    def test_harden_records_max_words_and_legacy_skip(self):
        moved, cols = self._harden({}, {"T[Title]": ["Café Alpha Beta", "Solo"]})
        self.assertEqual(moved, 1)
        # WORD_RE + INDEX_WORD counts over composed and NFD forms: a safe upper bound.
        self.assertEqual(cols["T[Title]"]["max_words"], 6)
        moved, cols = self._harden({"T[Title]": {"hmacs": ["abc"]}}, {"T[Title]": ["Alpha Beta"]})
        self.assertNotIn("max_words", cols["T[Title]"],
                         "legacy hashes without metadata keep the unbounded scan")
        moved, cols = self._harden(
            {"T[Title]": {"hmacs": ["abc", "def"], "max_words": 2, "max_words_hmac_count": 1}},
            {"T[Title]": ["Alpha Beta"]})
        self.assertNotIn("max_words", cols["T[Title]"],
                         "stale bound from older code must be dropped, not extended")

    def _classifier(self, columns):
        stored = {"index.json": json.dumps({"columns": columns}),
                  "categories.bin": json.dumps({}).encode()}
        with tempfile.TemporaryDirectory() as td, \
             patch.object(dpapi, "unprotect", lambda b: b), \
             patch.object(dpapi, "load_key", lambda d, create=False: b"synthetic-key"):
            return Classifier(None, td, {"sensitive_columns": ["t[title]", "t[name]"]},
                              stored=stored)

    def test_loader_all_or_nothing_and_validation(self):
        info = {"type": "string", "class": "high", "hmacs": ["abc"], "max_words": 4,
                "max_words_hmac_count": 1}
        c = self._classifier({"T[Title]": info})
        self.assertEqual(c.max_index_words, 4)
        stale = {**info, "hmacs": ["abc", "def"]}
        c = self._classifier({"T[Title]": stale})
        self.assertIsNone(c.max_index_words,
                          "hashes added without updating max_words must disable the cap")
        legacy = {"type": "string", "class": "high", "hmacs": ["def"]}
        c = self._classifier({"T[Title]": info, "T[Name]": legacy})
        self.assertIsNone(c.max_index_words)
        for bad in (-1, True, "4"):
            with self.assertRaises(PbzError):
                self._classifier({"T[Title]": {**info, "max_words": bad}})

    def test_harden_nfd_bound_and_loader_match(self):
        import unicodedata
        moved, cols = self._harden({}, {"T[Title]": ["Renée Alpha"]})
        # Composed form counts 4 (WORD_RE + INDEX_WORD); the NFD form counts 6
        # because the mid-word accent splits a token. Dropping the NFD form
        # from harden_index makes this assertion fail.
        self.assertEqual(cols["T[Title]"]["max_words"], 6)
        info = {"type": "string", "class": "high",
                "hmacs": [dpapi.hmac_hex(b"synthetic-key", "Renée Alpha")],
                "max_words": cols["T[Title]"]["max_words"], "max_words_hmac_count": 1}
        c = self._classifier({"T[Title]": info})
        self.assertEqual(c.max_index_words, 6)
        text = "see " + unicodedata.normalize("NFD", "Renée Alpha") + " now"
        spans = c.free_text(text)
        self.assertEqual(len(spans), 1)
        self.assertEqual(text[spans[0][0]:spans[0][1]],
                         unicodedata.normalize("NFD", "Renée Alpha"))

    def test_decomposed_variant_matched_under_cap(self):
        import unicodedata
        c = Classifier.__new__(Classifier)
        c.key = b"synthetic-key"; c.mode = "index"
        c.model_words = set(); c.model_names = set(); c.word_hmac_to_col = {}
        c.col_kind = {"T[Title]": "title"}
        c.hmac_to_col = {dpapi.hmac_hex(c.key, "Café Alpha Beta"): "T[Title]"}
        c.max_index_words = 6
        text = "see " + unicodedata.normalize("NFD", "Café Alpha Beta") + " now"
        spans = c.free_text(text)
        self.assertEqual(len(spans), 1)
        self.assertEqual(text[spans[0][0]:spans[0][1]],
                         unicodedata.normalize("NFD", "Café Alpha Beta"))

class T310T0511WitnessTests(unittest.TestCase):
    def test_disclosure_fixtures_are_shared(self):
        import ast

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        suites = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        cache_names = {
            target.id
            for suite in suites
            for statement in suite.body
            for target in (
                statement.targets if isinstance(statement, ast.Assign)
                else [statement.target] if isinstance(statement, ast.AnnAssign)
                else []
            )
            if isinstance(target, ast.Name)
        }
        self.assertEqual({"_m2_pull_cache", "_m3_events_cache"} - cache_names, set())

        methods = {
            method.name
            for suite in suites
            for method in suite.body if isinstance(method, ast.FunctionDef)
        }
        public_pull_tests = {
            name for name in methods if name.startswith("test_") and "public_pull" in name
        }
        self.assertTrue(
            "_m3_public_pull_workspace" in methods or len(public_pull_tests) == 1,
            "Expected merged public-pull coverage or a shared workspace helper",
        )


if __name__ == "__main__":
    unittest.main()


