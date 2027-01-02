"""Offline checks for the closed `pbz capabilities` matrix.

Run: python tests/test_capabilities.py
"""
from __future__ import annotations

import io
import json
import ntpath
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import capabilities, cli, desktop, engine, validate  # noqa: E402

EXPECTED_STATUSES = {"supported", "static_only", "approximate", "unavailable", "unknown", "checklist_only", "available"}


@contextmanager
def _offline_guard(case, *, expected_blocked=(), expected_allowed=()):
    blocked, allowed = [], []
    real_popen, real_run = subprocess.Popen, subprocess.run
    inside_run = False
    # Pin both launch paths to existing fixture files so existence checks
    # cannot bypass the launch boundary.
    fixture = Path(__file__).resolve().parent / "fixture" / "Canary.SemanticModel" / "definition"
    engine_exe, bridge = fixture / "model.tmdl", fixture / "database.tmdl"
    case.assertTrue(engine_exe.is_file())
    case.assertTrue(bridge.is_file())

    def deny(symbol):
        def blocked_call(*args, **kwargs):
            blocked.append(symbol)
            raise AssertionError(f"offline scenario called {symbol}")
        return blocked_call

    def guard_process(symbol, real):
        def invoke(*args, **kwargs):
            nonlocal inside_run
            command = args[0] if args else kwargs["args"]
            argv = (command,) if isinstance(command, (str, bytes, os.PathLike)) else tuple(command)
            executable = kwargs.get("executable") or argv[0]
            exe = os.path.normcase(os.path.abspath(os.fsdecode(executable)))
            shell = ntpath.basename(os.fsdecode(executable)).lower()
            is_probe = (shell in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}
                        and any(os.fsdecode(arg).lower() == "-noprofile" for arg in argv[1:]))
            if exe in {os.path.normcase(str(engine_exe)), os.path.normcase(str(bridge))} or is_probe:
                deny(symbol)()
            nested = inside_run
            if not nested:
                allowed.append((symbol, argv))
            inside_run = nested or symbol == "subprocess.run"
            try:
                return real(*args, **kwargs)
            finally:
                inside_run = nested
        return invoke

    try:
        with patch.object(engine, "ENGINE_EXE", engine_exe), patch.object(desktop, "BRIDGE", str(bridge)), \
                patch.object(subprocess, "Popen", guard_process("subprocess.Popen", real_popen)), \
                patch.object(subprocess, "run", guard_process("subprocess.run", real_run)), \
                patch.object(urllib.request, "urlopen", deny("urllib.request.urlopen")), \
                patch.object(urllib.request, "build_opener", deny("urllib.request.build_opener")), \
                patch.object(socket, "create_connection", deny("socket.create_connection")):
            yield
    finally:
        case.assertEqual(blocked, list(expected_blocked))
        case.assertEqual(allowed, list(expected_allowed))


class OfflineGuardTests(unittest.TestCase):
    def test_guard_blocks_all_five_boundaries(self):
        controls = {
            "subprocess.Popen": lambda: subprocess.Popen([engine.ENGINE_EXE]),
            "subprocess.run": lambda: subprocess.run([desktop.BRIDGE]),
            "urllib.request.urlopen": lambda: urllib.request.urlopen("https://example.invalid"),
            "urllib.request.build_opener": lambda: urllib.request.build_opener(),
            "socket.create_connection": lambda: socket.create_connection(("example.invalid", 443)),
        }
        for symbol, invoke in controls.items():
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    invoke()

    def test_guard_blocks_powershell_probe(self):
        for symbol, launch in (("subprocess.Popen", "Popen"), ("subprocess.run", "run")):
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    getattr(subprocess, launch)(["powershell.exe", "-NoProfile", "-Command", "exit"])

    def test_guard_allows_unrelated_subprocess_once(self):
        argv = (sys.executable, "-c", "print('synthetic control')")
        with _offline_guard(self, expected_allowed=(("subprocess.run", argv),)):
            result = subprocess.run(argv, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, "synthetic control\n")


class CapabilitiesTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(_offline_guard(self))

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
