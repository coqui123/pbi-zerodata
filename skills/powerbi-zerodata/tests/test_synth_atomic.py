"""Synthetic build publishes only a validated candidate and never deletes an unowned tree.

Run: python tests/test_synth_atomic.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, mirror, synth  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _snapshot(root: str):
    """(exists, entries): entries maps rel paths to bytes, directories
    as "rel/" -> b"", so absent, empty, and subdir roots all differ."""
    if not os.path.isdir(root):
        return (False, {})
    out = {}
    for cur, dirs, files in os.walk(root):
        for name in dirs:
            rel = os.path.relpath(os.path.join(cur, name), root).replace("\\", "/")
            out[rel + "/"] = b""
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root).replace("\\", "/")] = f.read()
    return (True, out)


_files = _snapshot


def _assert_no_expressions(snapshot) -> None:
    bad = [rel for rel in snapshot[1] if os.path.basename(rel.rstrip("/")) == "expressions.tmdl"]
    if bad:
        raise AssertionError(f"expressions.tmdl published: {bad}")


def _ok(verb, request, timeout=120):
    if verb == "tmdl-validate":
        return {"ok": True, "errors": []}
    return {"ok": False, "class": "ENGINE_UNAVAILABLE"}


class SynthAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ["PBZ_SYNTH_ROOT"] = os.path.join(self.tmp.name, "synth")
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.dest = synth.synth_project(self.ws, self.project).ws.root

    def _tmps(self):
        return list(Path(self.tmp.name).rglob("*.pbz-tmp"))

    def test_build_requests_trusted_manifest(self):
        calls = []
        def broker(verb, request, timeout=120):
            calls.append((verb, request))
            return _ok(verb, request, timeout)
        with patch("pbz.synth.engine_call", broker):
            synth.build(self.ws, self.project, rows=20, seed=1)
        validation = [r for v, r in calls if v == "tmdl-validate"]
        self.assertEqual(len(validation), 1)
        self.assertRegex(validation[0]["synthetic_marker"], r"^[a-f0-9]{64}$")
        self.assertEqual(validation[0]["private_dir"], self.ws.private)

    def test_rows_require_explicit_verification_and_complete_envelope(self):
        os.makedirs(os.path.join(self.dest, ".pbz"))
        common.write_text(os.path.join(self.dest, ".pbz", "policy.json"), '{"synthetic":true}')
        common.write_text(os.path.join(self.dest, ".pbz", "synth.json"), '{}')
        good = {"ok": True, "verified": True, "columns": ["x"], "rows": [[7]], "truncated": False}
        cases = [dict(good, verified=False), dict(good, verified=None),
                 {k: v for k, v in good.items() if k != "verified"},
                 {"ok": True, "verified": True}, dict(good, rows=None)]
        for response in cases + [good]:
            with self.subTest(response=response), patch("pbz.synth.desktop.find_instance", return_value={"pid": 1}), \
                    patch("pbz.synth.desktop.engine_port", return_value=1234), \
                    patch("pbz.synth.engine_call", return_value=response):
                if response == good:
                    self.assertEqual(synth.query(self.ws, self.project, 'EVALUATE ROW("x", 7)')["rows"], [[7]])
                else:
                    with self.assertRaises(PbzError) as caught:
                        synth.query(self.ws, self.project, 'EVALUATE ROW("x", 7)')
                    self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")

    def test_open_binds_only_the_owned_build_and_requires_verification(self):
        with patch("pbz.synth.engine_call", _ok):
            synth.build(self.ws, self.project, rows=20, seed=1)
        marker_text = common.read_text(os.path.join(synth.synth_project(self.ws, self.project).model_dir,
                                                  "definition", "model.tmdl"))[0]
        responses = [None, {"ok": False},
                     {"ok": False, "class": "BAD_REQUEST", "reason": "SYNTH_DEFINITION_CHANGED"},
                     {"ok": False, "class": "CANARY-CLASS", "reason": "raw secret"},
                     {"ok": True}, {"ok": True, "verified": False},
                     {"ok": True, "verified": True}]
        for response in responses:
            calls = []
            def broker(verb, request, timeout=120):
                calls.append((verb, request))
                return response if verb == "synth-bind" else {"ok": True}
            with self.subTest(response=response), patch("pbz.synth.engine_call", broker), \
                    patch("pbz.synth.desktop.open_", return_value={"open": True, "engine": "READY"}), \
                    patch("pbz.synth.desktop.find_instance", return_value={"pid": 1}), \
                    patch("pbz.synth.desktop.engine_port", return_value=1234):
                if response and response.get("verified") is True:
                    self.assertTrue(synth.open_(self.ws, self.project)["open"])
                else:
                    with self.assertRaises(PbzError) as caught:
                        synth.open_(self.ws, self.project)
                    if response and response.get("ok") is False:
                        self.assertEqual(caught.exception.code,
                                         "BAD_REQUEST" if response.get("class") == "BAD_REQUEST" else "OTHER")
                        if response.get("reason") == "SYNTH_DEFINITION_CHANGED":
                            self.assertIn("SYNTH_DEFINITION_CHANGED", str(caught.exception))
                        else:
                            self.assertNotIn("raw secret", str(caught.exception))
                        self.assertNotIn("CANARY-CLASS", str(caught.exception))
                    else:
                        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
            self.assertEqual([verb for verb, _ in calls], ["refresh", "synth-bind"])
            request = calls[-1][1]
            self.assertEqual(request["private_dir"], self.ws.private)
            self.assertEqual(request["port"], 1234)
            self.assertIn("annotation PBZ_SYNTHETIC = " + request["marker"], marker_text)

        for instance in (None, {"pid": 1}):
            with self.subTest(instance=instance), patch("pbz.synth.engine_call") as broker, \
                    patch("pbz.synth.desktop.open_", return_value={"open": True}), \
                    patch("pbz.synth.desktop.find_instance", return_value=instance), \
                    patch("pbz.synth.desktop.engine_port", return_value=None):
                with self.assertRaises(PbzError) as caught:
                    synth.open_(self.ws, self.project)
                self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
                broker.assert_not_called()

    def test_query_reports_only_closed_refusal_reasons(self):
        os.makedirs(os.path.join(self.dest, ".pbz"))
        common.write_text(os.path.join(self.dest, ".pbz", "policy.json"), '{"synthetic":true}')
        common.write_text(os.path.join(self.dest, ".pbz", "synth.json"), '{}')
        for reason in ("SYNTH_DEFINITION_CHANGED", "SYNTH_VERIFICATION_UNAVAILABLE", "raw secret"):
            with self.subTest(reason=reason), patch("pbz.synth.desktop.find_instance", return_value={"pid": 1}), \
                    patch("pbz.synth.desktop.engine_port", return_value=1234), \
                    patch("pbz.synth.engine_call", return_value={"ok": False, "class": "BAD_REQUEST", "reason": reason}):
                with self.assertRaises(PbzError) as caught:
                    synth.query(self.ws, self.project, 'EVALUATE ROW("x", 7)')
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                if reason.startswith("SYNTH_"):
                    self.assertIn(reason, str(caught.exception))
                else:
                    self.assertNotIn(reason, str(caught.exception))

    def test_mid_build_failure_restores_previous_tree(self):
        with patch("pbz.synth.engine_call", _ok):
            built = synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(built["valid"])
        before = _files(self.dest)
        real = common.write_text

        def boom(path, text, bom=b"", *, root=None, **_kw):
            raise OSError("mid")

        with patch("pbz.synth.engine_call", _ok), patch("pbz.synth.write_text", boom):
            with self.assertRaises(OSError):
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertIs(real, common.write_text)
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertEqual(self._tmps(), [])

    def test_mid_build_failure_after_first_write_restores_previous_tree(self):
        # T24-3: counted failure after at least one successful candidate write,
        # delegating to the real write_text so the first write really lands.
        with patch("pbz.synth.engine_call", _ok):
            built = synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(built["valid"])
        before = _files(self.dest)
        real = synth.write_text
        successes, faults = [], []

        def counted(path, text, bom=b"", *, root=None, **_kw):
            if successes and not faults:
                faults.append(path)
                raise OSError("mid-build second write")
            result = real(path, text, bom, root=root)
            with open(path, "rb") as f:
                successes.append((path, f.read()))
            return result

        with patch("pbz.synth.engine_call", _ok), patch("pbz.synth.write_text", counted):
            with self.assertRaises(OSError):
                synth.build(self.ws, self.project, rows=20, seed=2)
        self.assertEqual(len(faults), 1)
        self.assertGreaterEqual(len(successes), 1)
        self.assertTrue(successes[0][1])
        self.assertNotEqual(faults[0], successes[0][0])
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertEqual(self._tmps(), [])
        with patch("pbz.synth.engine_call", _ok):
            retried = synth.build(self.ws, self.project, rows=20, seed=2)
        self.assertTrue(retried["valid"])

    def test_publication_failure_after_partial_mutation_restores_owned_build(self):
        # T24-3: existing owned build, replacement with a different seed, and a
        # counted failure inside the real commit (pbz.common.write_bytes, which
        # commit_bytes calls per staged op) after a distinguishable destination
        # change has already landed. Staging writes go through
        # pbz.synth.write_bytes and are not counted here.
        with patch("pbz.synth.engine_call", _ok):
            built = synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(built["valid"])
        before = _files(self.dest)
        real = common.write_bytes
        dest_prefix = os.path.abspath(self.dest) + os.sep
        events, changed, faults = [], [], []

        def counted(path, data, *, root=None):
            if not os.path.abspath(path).startswith(dest_prefix):
                return real(path, data, root=root)
            if changed and not faults:
                events.append(("fault", path))
                faults.append(path)
                raise OSError("publication failure after partial mutation")
            try:
                with open(path, "rb") as f:
                    prior = f.read()
            except FileNotFoundError:
                prior = None
            result = real(path, data, root=root)
            with open(path, "rb") as f:
                landed = f.read()
            self.assertEqual(landed, bytes(data))
            events.append(("write", path))
            if prior != bytes(data):
                changed.append(path)
                events.append(("changed", path))
            return result

        with patch("pbz.synth.engine_call", _ok), patch("pbz.common.write_bytes", counted):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=2)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(faults), 1)
        self.assertGreaterEqual(len(changed), 1)
        kinds = [kind for kind, _path in events]
        self.assertLess(kinds.index("changed"), kinds.index("fault"))
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertEqual(self._tmps(), [])
        with patch("pbz.synth.engine_call", _ok):
            retried = synth.build(self.ws, self.project, rows=20, seed=2)
        self.assertTrue(retried["valid"])
        after = _files(self.dest)
        self.assertNotEqual(after, before)
        synth_json = next(data for rel, data in after[1].items() if rel.endswith(".pbz/synth.json"))
        self.assertIn(b'"seed": 2', synth_json)

    def test_unavailable_then_success_can_retry(self):
        def missing(verb, request, timeout=120):
            return {"ok": False, "class": "ENGINE_UNAVAILABLE"}

        with patch("pbz.synth.engine_call", missing):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertFalse(os.path.exists(self.dest))
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        with patch("pbz.synth.engine_call", _ok):
            built = synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(built["valid"])
        self.assertTrue(synth._is_synthetic_root(self.dest))
        _assert_no_expressions(_files(self.dest))

    def test_unrelated_destination_is_untouched(self):
        os.makedirs(self.dest)
        keep = os.path.join(self.dest, "keep.txt")
        with open(keep, "wb") as f:
            f.write(b"FOREIGN")
        with patch("pbz.synth.engine_call", _ok):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "UNSAFE")
        self.assertEqual(open(keep, "rb").read(), b"FOREIGN")
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        with self.assertRaises(PbzError) as status:
            synth.status(self.ws, self.project)
        self.assertEqual(status.exception.code, "REFUSED")
        with self.assertRaises(PbzError) as removed:
            synth.remove(self.ws, self.project)
        self.assertEqual(removed.exception.code, "UNSAFE")
        self.assertEqual(open(keep, "rb").read(), b"FOREIGN")

    def test_rejected_or_unavailable_validation_does_not_publish(self):
        with patch("pbz.synth.engine_call", _ok):
            synth.build(self.ws, self.project, rows=20, seed=1)
        before = _files(self.dest)

        def reject(verb, request, timeout=120):
            return {"ok": False, "errors": [{"file": "model.tmdl", "line": 1, "class": "X"}]}

        with patch("pbz.synth.engine_call", reject):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=2)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("SYNTH_VALIDATE_REJECTED", str(caught.exception))
        self.assertNotIn("model.tmdl", str(caught.exception))
        self.assertEqual(_files(self.dest), before)

        def down(verb, request, timeout=120):
            return {"ok": False, "class": "ENGINE_UNAVAILABLE"}

        with patch("pbz.synth.engine_call", down):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=3)
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertEqual(self._tmps(), [])

    def test_validation_diagnostic_drops_raw_engine_text(self):
        with patch("pbz.synth.engine_call", _ok):
            synth.build(self.ws, self.project, rows=20, seed=1)
        canary = "CANARY_TOM_MESSAGE"
        secret = "C:/synthetic-private/model.tmdl"

        def reject(verb, request, timeout=120):
            return {"ok": False, "errors": [
                {"file": secret, "line": 4, "class": "SYNTAX", "message": canary},
                {"file": secret, "line": 9, "class": "not-a-class", "message": canary},
            ], "missing_refs": [secret]}

        with patch("pbz.synth.engine_call", reject):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=2)
        text = str(caught.exception)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("SYNTH_VALIDATE_REJECTED", text)
        self.assertNotIn("count=", text)
        self.assertNotIn("classes=", text)
        self.assertNotIn(canary, text)
        self.assertNotIn(secret, text)
        self.assertNotIn("not-a-class", text)

    def test_failed_first_publish_can_be_retried(self):
        def fail_publish(ops, private=False, *, root=None, roots=None, **_kw):
            os.makedirs(self.dest, exist_ok=True)
            with open(os.path.join(self.dest, "partial.txt"), "wb") as f:
                f.write(b"partial")
            raise PbzError("FAILED", "publish")

        with patch("pbz.synth.engine_call", _ok), patch("pbz.synth.commit_bytes", fail_publish):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertFalse(os.path.exists(self.dest))
        with patch("pbz.synth.engine_call", _ok):
            built = synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(built["valid"])
        self.assertTrue(synth._is_synthetic_root(self.dest))

    def test_hardlinked_source_is_refused_before_read(self):
        target = next(Path(self.project.mirror_model).rglob("*.tmdl"))
        canary = target.with_name("CANARY-HARD.tmdl")
        with open(canary, "wb") as f:
            f.write(b"CANARY-HARD")
        linked = target.with_name("linked-" + canary.name)
        os.link(canary, linked)
        hardlinked = {os.path.normcase(os.path.abspath(str(p))) for p in (canary, linked)}
        opened, reads, guarded = [], [], []
        real_open = open
        real_source_id = synth._source_id

        # Sentinel on the only read entry point of _capture_source (builtins.open): any open of a
        # hardlinked source is recorded, and reading its handle raises like the swapped-handle test.
        def sentinel(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            if isinstance(path, (str, os.PathLike)) and \
                    os.path.normcase(os.path.abspath(os.fspath(path))) in hardlinked:
                opened.append(os.fspath(path))

                def refuse(*_a, **_k):
                    reads.append(os.fspath(path))
                    raise AssertionError("the hardlinked source was read before the refusal")

                handle.read = refuse
            return handle

        # The link guard (lstat + st_nlink) runs in _source_id during the inventory, before any open.
        def guard(path):
            try:
                return real_source_id(path)
            except PbzError as e:
                guarded.append((os.path.normcase(os.path.abspath(path)), e.code))
                raise

        before = _files(self.dest)
        with patch("builtins.open", sentinel), patch("pbz.synth._source_id", guard):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-HARD", str(caught.exception))
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertEqual(opened, [])
        self.assertEqual(reads, [])
        self.assertEqual(len(guarded), 1)
        self.assertIn(guarded[0][0], hardlinked)
        self.assertEqual(guarded[0][1], "UNSAFE_PATH")

    def test_replacement_between_check_and_read_is_refused(self):
        real_open = open
        swapped = {"done": False}

        def swapping(path, *args, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            if not swapped["done"] and "rb" in str(mode) and str(path).lower().endswith(".tmdl"):
                swapped["done"] = True
                with real_open(path, "wb") as out:
                    out.write(b"CANARY-SWAP")
            return real_open(path, *args, **kwargs)

        before = _files(self.dest)
        with patch("builtins.open", swapping):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-SWAP", str(caught.exception))
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))

    def test_excluded_cache_never_reaches_destination(self):
        cache = os.path.join(self.project.mirror_model, ".pbi")
        os.makedirs(cache, exist_ok=True)
        with open(os.path.join(cache, "cache.txt"), "wb") as f:
            f.write(b"CANARY-CACHE")
        with patch("pbz.synth.engine_call", _ok):
            synth.build(self.ws, self.project, rows=20, seed=1)
        published = _files(self.dest)
        self.assertFalse(any("CANARY-CACHE" in rel or b"CANARY-CACHE" in data for rel, data in published[1].items()))
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))

    def test_malformed_validation_envelope_is_closed(self):
        def bad(verb, request, timeout=120):
            return {"ok": "yes", "errors": "x"}

        before = _files(self.dest)
        with patch("pbz.synth.engine_call", bad):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        text = str(caught.exception)
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertNotIn("yes", text)
        self.assertNotIn("count=", text)
        self.assertNotIn("classes=", text)
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
        self.assertFalse(os.path.exists(self.dest))
        self.assertEqual(self._tmps(), [])

    def test_null_collections_do_not_publish(self):
        published = {"n": 0}
        real_publish = synth._publish_candidate

        def watch(stage, dest, owned):
            published["n"] += 1
            return real_publish(stage, dest, owned)

        for payload in (
            {"ok": True, "errors": None, "missing_refs": []},
            {"ok": True, "errors": [], "missing_refs": None},
            {"ok": True, "errors": "x", "missing_refs": []},
        ):
            published["n"] = 0

            def bad(verb, request, timeout=120, body=payload):
                return body

            before = _files(self.dest)
            with patch("pbz.synth.engine_call", bad), patch("pbz.synth._publish_candidate", watch):
                with self.assertRaises(PbzError) as caught:
                    synth.build(self.ws, self.project, rows=20, seed=1)
            self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
            self.assertEqual(published["n"], 0)
            self.assertEqual(_files(self.dest), before)
            self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))
            self.assertEqual(self._tmps(), [])

    def test_open_swaps_to_external_file_and_restores_path(self):
        external = os.path.join(self.tmp.name, "external.tmdl")
        canary = b"CANARY-OPEN-SWAP"
        with open(external, "wb") as f:
            f.write(canary)
        real_open = open
        swapped = {"done": False}
        captured = []

        def swapping(path, *args, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            text = str(path)
            if (not swapped["done"] and "rb" in str(mode) and text.lower().endswith(".tmdl")
                    and os.path.abspath(text) != os.path.abspath(external)):
                swapped["done"] = True
                held = text + ".held"
                os.replace(text, held)
                handle = real_open(external, "rb")
                os.replace(held, text)

                def refuse(*_a, **_k):
                    raise AssertionError("capture read the swapped handle")

                handle.read = refuse
                return handle
            return real_open(path, *args, **kwargs)

        real_capture = synth._capture_source

        def watch(root, boundary):
            data = real_capture(root, boundary)
            captured.append(data)
            return data

        before = _files(self.dest)
        with patch("builtins.open", swapping), patch("pbz.synth._capture_source", watch):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertTrue(swapped["done"])
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-OPEN-SWAP", str(caught.exception))
        self.assertFalse(any(canary in blob for data in captured for blob in data.values()))
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))

    def test_unknown_top_level_class_does_not_publish(self):
        published = {"n": 0}
        real_publish = synth._publish_candidate

        def watch(stage, dest, owned):
            published["n"] += 1
            return real_publish(stage, dest, owned)

        def bad(verb, request, timeout=120):
            return {"ok": True, "class": "CANARY-INVALID-CLASS", "errors": [], "missing_refs": []}

        before = _files(self.dest)
        with patch("pbz.synth.engine_call", bad), patch("pbz.synth._publish_candidate", watch):
            with self.assertRaises(PbzError) as caught:
                synth.build(self.ws, self.project, rows=20, seed=1)
        self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")
        self.assertNotIn("CANARY-INVALID-CLASS", str(caught.exception))
        self.assertEqual(published["n"], 0)
        self.assertEqual(_files(self.dest), before)
        self.assertFalse(os.path.exists(self.dest + ".pbz-stage"))

    def test_mirror_ancestor_junction_is_refused(self):
        outside = os.path.join(self.tmp.name, "external-mirror")
        os.makedirs(os.path.join(outside, "definition"))
        with open(os.path.join(outside, "definition", "model.tmdl"), "wb") as f:
            f.write(b"CANARY-ANCESTOR")
        link = os.path.join(self.ws.root, "_redirected")
        try:
            made = __import__("subprocess").run(
                ["cmd", "/c", "mklink", "/J", link, outside], capture_output=True)
        except OSError:
            self.skipTest("creating a junction is unavailable")
        if made.returncode != 0:
            self.skipTest("creating a junction is unavailable")
        before = _files(self.dest)
        with self.assertRaises(PbzError) as caught:
            synth._capture_source(link, self.ws.root)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn("CANARY-ANCESTOR", str(caught.exception))
        self.assertEqual(_files(self.dest), before)

    def test_workspace_via_junction_still_builds(self):
        real = self.ws.root
        via = os.path.join(self.tmp.name, "via-ws")
        try:
            made = __import__("subprocess").run(
                ["cmd", "/c", "mklink", "/J", via, real], capture_output=True)
        except OSError:
            self.skipTest("creating a junction is unavailable")
        if made.returncode != 0:
            self.skipTest("creating a junction is unavailable")
        linked = common.Workspace(via)
        linked.private = self.ws.private
        project = linked.project()
        with patch("pbz.synth.engine_call", _ok):
            out = synth.build(linked, project, rows=20, seed=1)
        self.assertTrue(out.get("valid"))
        self.assertTrue(synth._is_synthetic_root(self.dest) or os.path.isdir(out["root"]))
        published = _files(out["root"])
        self.assertFalse(any(b"CANARY" in blob for blob in published[1].values()))



class SynthSnapshotWitnessTests(unittest.TestCase):
    """T24-2: snapshot must distinguish absent/empty roots and nested files."""

    def _tree(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for rel, data in files.items():
            path = os.path.join(tmp.name, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
        return tmp.name

    def test_nested_expressions_rejected(self):
        root = self._tree({"model/expressions.tmdl": b"x", "model/a.tmdl": b"y"})
        with self.assertRaises(AssertionError):
            _assert_no_expressions(_snapshot(root))
        # Control: top-level expressions.tmdl is rejected under both semantics.
        top = self._tree({"expressions.tmdl": b"x"})
        with self.assertRaises(AssertionError):
            _assert_no_expressions(_snapshot(top))

    def test_absent_empty_and_subdir_distinct(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        absent = os.path.join(tmp.name, "absent")
        empty = os.path.join(tmp.name, "empty")
        os.makedirs(empty)
        with_sub = os.path.join(tmp.name, "with_sub")
        os.makedirs(os.path.join(with_sub, "sub"))
        snaps = [_snapshot(absent), _snapshot(empty), _snapshot(with_sub)]
        self.assertEqual(len({repr(s) for s in snaps}), 3,
                         f"snapshots must distinguish absent/empty/subdir: {snaps!r}")


class SynthEnvRestoreWitnessTests(unittest.TestCase):
    """T24-1: setUp must restore prior PBZ_SYNTH_ROOT after cleanups."""

    def _exercise(self):
        case = SynthAtomicTests("setUp")
        case.setUp()
        try:
            # Control: during the case the variable points at its tmp root.
            self.assertTrue(os.environ["PBZ_SYNTH_ROOT"].startswith(case.tmp.name))
        finally:
            case.doCleanups()

    def test_prior_value_restored(self):
        with patch.dict(os.environ, {"PBZ_SYNTH_ROOT": "t24-1-sentinel"}):
            self._exercise()
            self.assertEqual(os.environ.get("PBZ_SYNTH_ROOT"), "t24-1-sentinel")

    def test_prior_absence_restored(self):
        with patch.dict(os.environ):
            os.environ.pop("PBZ_SYNTH_ROOT", None)
            self._exercise()
            self.assertNotIn("PBZ_SYNTH_ROOT", os.environ)



class EngineProjectionTests(unittest.TestCase):
    def test_engine_wrapper_preserves_verification_and_reason(self):
        from pbz import engine
        result = engine._project("synth-query", {"ok": False, "verb": "synth-query", "class": "OTHER", "reason": "SYNTH_DEFINITION_CHANGED"})
        self.assertEqual(result["reason"], "SYNTH_DEFINITION_CHANGED")
        result = engine._project("synth-bind", {"ok": True, "verb": "synth-bind", "verified": True, "rows": [[1]]})
        self.assertIs(result["verified"], True)
        self.assertNotIn("rows", result)



class SynthAtomicT317WitnessTests(unittest.TestCase):
    def test_engine_wrapper_needs_no_project_fixture(self):
        method = "test_engine_wrapper_preserves_verification_and_reason"
        loader = unittest.TestLoader()
        owners = [
            case for case in vars(sys.modules[__name__]).values()
            if isinstance(case, type) and issubclass(case, unittest.TestCase)
            and method in loader.getTestCaseNames(case)
        ]
        self.assertEqual(len(owners), 1, owners)
        with (
            patch.dict(os.environ, PBZ_FAKE_DPAPI="1", PBZ_TEST_HARNESS="1"),
            patch.object(test_parity, "build", wraps=test_parity.build) as build,
            patch.object(mirror, "pull", wraps=mirror.pull) as pull,
            patch.object(synth, "synth_project", wraps=synth.synth_project) as project,
        ):
            result = owners[0](method).run()
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.errors + result.failures + result.skipped, [])
        self.assertEqual(
            {"build": build.call_count, "pull": pull.call_count, "synth_project": project.call_count},
            {"build": 0, "pull": 0, "synth_project": 0},
        )



if __name__ == "__main__":
    unittest.main()
