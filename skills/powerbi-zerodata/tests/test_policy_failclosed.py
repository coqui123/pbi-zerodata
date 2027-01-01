"""Present policy fails closed in the broker and the guard.

Run: python tests/test_policy_failclosed.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz.common import PbzError, Workspace  # noqa: E402
from pbz import checks, ciout, guard, policy  # noqa: E402
from pbz.cli import admin  # noqa: E402

MALFORMED = "policy is malformed; fix or remove .pbz/policy.json by hand in your own terminal"


def _reset():
    guard._ROOT.clear()
    guard._SYN.clear()
    guard._POL.clear()


def _same_path(left, right) -> bool:
    """True when both strings name one existing file, including 8.3 vs long spellings."""
    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.normcase(os.path.abspath(str(left))) == os.path.normcase(os.path.abspath(str(right)))


class PolicyFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        prior_present = "PBZ_PRIVATE_ROOT" in os.environ
        prior_value = os.environ.get("PBZ_PRIVATE_ROOT")

        def _restore_private_root():
            if prior_present:
                os.environ["PBZ_PRIVATE_ROOT"] = prior_value
            else:
                os.environ.pop("PBZ_PRIVATE_ROOT", None)

        os.environ["PBZ_PRIVATE_ROOT"] = os.path.join(self.tmp.name, "private")
        self.addCleanup(_restore_private_root)
        self.root = os.path.join(self.tmp.name, "ws")
        self.ws = self._workspace(self.root)
        self.outside = tempfile.TemporaryDirectory()
        self.addCleanup(self.outside.cleanup)
        _reset()
        # Registered last, so LIFO cleanup clears the guard caches before the
        # temp directories are deleted.
        self.addCleanup(_reset)

    def _workspace(self, root, body=None, pbip="X.pbip"):
        os.makedirs(root, exist_ok=True)
        open(os.path.join(root, pbip), "w", encoding="utf-8").close()
        mirror = os.path.join(root, "pbz-workspace", "X.SemanticModel", "definition")
        os.makedirs(mirror, exist_ok=True)
        with open(os.path.join(mirror, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table T\n")
        real = os.path.join(root, "X.SemanticModel", "definition")
        os.makedirs(real, exist_ok=True)
        with open(os.path.join(real, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table Secret\n")
        if body is not None:
            os.makedirs(os.path.join(root, ".pbz"), exist_ok=True)
            path = os.path.join(root, ".pbz", "policy.json")
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            with open(path, "wb") as handle:
                handle.write(data)
        return Workspace(root)

    def _shell(self, cmd, cwd):
        _reset()
        return guard.check_shell(cmd, cwd)

    def _deny(self, cmd, cwd, reason="policy"):
        self.assertEqual(self._shell(cmd, cwd), reason, cmd)

    def _allow(self, cmd, cwd):
        self.assertIsNone(self._shell(cmd, cwd), cmd)

    def _assert_structured_deny(self, text, stderr="", forbidden=()):
        """T37-2: the deny is the structured hook envelope, and neither stream
        carries a traceback, the workspace path, or any injected text."""
        payload = json.loads(text)
        self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], "deny")
        for stream in (text, stderr):
            self.assertNotIn("Traceback", stream)
            self.assertNotIn(self.root, stream)
            for marker in forbidden:
                self.assertNotIn(marker, stream)

    def _setup_lifecycle_witness(self, seeded):
        """T37-1 witness: run a fresh case's setUp and cleanups and check the
        lifecycle restores PBZ_PRIVATE_ROOT (seeded value, or absence when
        seeded is None) and leaves the guard caches empty. Self-contained:
        the outer environment and caches are restored in finally either way."""
        outer_present = "PBZ_PRIVATE_ROOT" in os.environ
        outer_value = os.environ.get("PBZ_PRIVATE_ROOT")
        try:
            if seeded is None:
                os.environ.pop("PBZ_PRIVATE_ROOT", None)
            else:
                os.environ["PBZ_PRIVATE_ROOT"] = seeded
            case = PolicyFailClosedTests("test_validator_parity")
            try:
                case.setUp()
                mirror = os.path.join(case.ws.mirror, "X.SemanticModel",
                                      "definition", "model.tmdl")
                guard.classify_path(mirror)
                self.assertTrue(guard._ROOT)
                self.assertTrue(guard._SYN)
                self.assertTrue(guard._POL)
            finally:
                case.doCleanups()
            if seeded is None:
                self.assertNotIn("PBZ_PRIVATE_ROOT", os.environ)
            else:
                self.assertEqual(os.environ.get("PBZ_PRIVATE_ROOT"), seeded)
            self.assertEqual(guard._ROOT, {})
            self.assertEqual(guard._SYN, {})
            self.assertEqual(guard._POL, {})
        finally:
            if outer_present:
                os.environ["PBZ_PRIVATE_ROOT"] = outer_value
            else:
                os.environ.pop("PBZ_PRIVATE_ROOT", None)
            _reset()

    def test_setup_lifecycle_restores_private_root_and_clears_caches(self):
        sentinel = os.path.join(tempfile.gettempdir(), "pbz-private-root-sentinel")
        self._setup_lifecycle_witness(sentinel)

    def test_setup_lifecycle_absent_private_root_stays_absent(self):
        self._setup_lifecycle_witness(None)

    def test_missing_defaults_and_valid_shapes_load(self):
        loaded = policy.load(self.ws)
        self.assertEqual(loaded["disclosure"], "shape")
        self.assertFalse(loaded["synthetic"])
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(os.path.join(self.ws.pbz_dir, "evidence.jsonl"), "w", encoding="utf-8") as handle:
            handle.write("")
        _reset()
        self.assertEqual(policy.load(self.ws)["disclosure"], "shape")
        self.assertIsNone(guard.classify_path(os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")))
        for body in ({}, {"synthetic": True}, {"version": 1, "note": "kept"}):
            with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(body))
            _reset()
            loaded = policy.load(self.ws)
            with open(self.ws.policy_path, encoding="utf-8") as handle:
                raw = json.load(handle)
            self.assertTrue(policy.security_values_ok(raw))
            self.assertTrue(guard.security_values_ok(raw))
            if "note" in body:
                self.assertEqual(loaded["note"], "kept")

    def test_valid_policy_save_load_round_trip(self):
        policy.save(self.ws, {"version": 1, "synthetic": True, "note": "kept"})
        _reset()
        loaded = policy.load(self.ws)
        self.assertEqual(loaded["version"], 1)
        self.assertTrue(loaded["synthetic"])
        self.assertEqual(loaded["note"], "kept")

    def test_invalid_values_refuse_and_lock_down(self):
        samples = [
            {"disclosure": "open"},
            {"allow": "*"},
            {"deny": 5},
            {"version": True},
            {"version": 1.0},
            {"version": 1, "budgets": []},
            {"version": 1, "budgets": {"session_checks": -1}},
            b"\xff\xfe",
        ]
        mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
        for sample in samples:
            _reset()
            os.makedirs(self.ws.pbz_dir, exist_ok=True)
            with open(self.ws.policy_path, "wb") as handle:
                handle.write(sample if isinstance(sample, bytes) else json.dumps(sample).encode())
            with self.assertRaises(PbzError) as caught:
                policy.load(self.ws)
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(caught.exception.detail, MALFORMED)
            self.assertNotIn(self.root, caught.exception.detail)
            _reset()
            self.assertEqual(guard.classify_path(mirror), "error")

    def test_bom_policy_agrees(self):
        body = b"\xef\xbb\xbf" + json.dumps({"version": 1, "disclosure": "strict"}).encode()
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(body)
        self.assertEqual(policy.load(self.ws)["disclosure"], "strict")
        _reset()
        data = guard.read_policy_file(self.ws.root)
        self.assertEqual(data["disclosure"], "strict")
        self.assertNotIn("_pbz_lockdown", data)

    def test_permission_error_is_refused(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write('{"version": 1}')
        real = open

        def boom(path, *args, **kwargs):
            if str(path).endswith("policy.json"):
                raise PermissionError("denied")
            return real(path, *args, **kwargs)

        with patch("builtins.open", side_effect=boom):
            with self.assertRaises(PbzError) as caught:
                policy.load(self.ws)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertNotEqual(caught.exception.code, "LOCAL_STATE_UNAVAILABLE")

    def test_links_are_unsafe_and_lock_down(self):
        from _junction import make_junction
        external = self.outside.name
        with open(os.path.join(external, "policy.json"), "wb") as handle:
            handle.write(b"EXTERNAL")
        make_junction(self, self.ws.pbz_dir, external)
        with self.assertRaises(PbzError) as caught:
            policy.load(self.ws)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(open(os.path.join(external, "policy.json"), "rb").read(), b"EXTERNAL")
        _reset()
        mirror = os.path.join(self.root, "pbz-workspace", "X.SemanticModel", "definition", "model.tmdl")
        # The junction replaces .pbz; the mirror still lives under the workspace.
        self.assertTrue(os.path.isfile(mirror))
        self.assertEqual(guard.classify_path(mirror), "error")

    def test_pbz_lstat_permission_error_locks_down(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(b'{"version": 1, "synthetic": true}')
        reads = {"n": 0}
        real_open = open
        real_lstat = os.lstat
        pbz = self.ws.pbz_dir

        def watch(target, *args, **kwargs):
            handle = real_open(target, *args, **kwargs)
            if _same_path(target, self.ws.policy_path):
                raw = handle.read

                def counted(*a, **k):
                    reads["n"] += 1
                    return raw(*a, **k)

                handle.read = counted
            return handle

        def lstat(path, *args, **kwargs):
            if _same_path(path, pbz):
                raise PermissionError("denied")
            return real_lstat(path, *args, **kwargs)

        _reset()
        with patch("os.lstat", side_effect=lstat), patch("builtins.open", side_effect=watch):
            data = guard.read_policy_file(self.ws.root)
        self.assertTrue(data.get("_pbz_lockdown"))
        self.assertNotEqual(data.get("synthetic"), True)
        self.assertEqual(reads["n"], 0)
        _reset()
        with patch("os.lstat", side_effect=lstat):
            mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
            self.assertEqual(guard.classify_path(mirror), "error")

    def test_pbz_swapped_after_dir_check_locks_down(self):
        from _junction import make_junction
        import shutil
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(b'{"version": 1}')
        external = self.outside.name
        secret = os.path.join(external, "policy.json")
        with open(secret, "wb") as handle:
            handle.write(b'{"version": 1, "synthetic": true}')
        reads = {"n": 0}
        real_open = open
        real_lstat = os.lstat
        swapped = {"done": False}

        class Guard:
            def __init__(self, raw):
                self.raw = raw

            def read(self, *args, **kwargs):
                reads["n"] += 1
                return self.raw.read(*args, **kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.raw.close()

            def fileno(self):
                return self.raw.fileno()

            def close(self):
                self.raw.close()

        def watch(target, *args, **kwargs):
            handle = real_open(target, *args, **kwargs)
            # Production opens the lexical workspace policy path; after the swap that
            # resolves to the external file. Count any read through that lexical path.
            if _same_path(target, self.ws.policy_path):
                return Guard(handle)
            if _same_path(target, secret):
                return Guard(handle)
            return handle

        def lstat(path, *args, **kwargs):
            if _same_path(path, self.ws.pbz_dir) and not swapped["done"]:
                info = real_lstat(path, *args, **kwargs)
                swapped["done"] = True
                shutil.rmtree(self.ws.pbz_dir)
                make_junction(self, self.ws.pbz_dir, external)
                return info
            return real_lstat(path, *args, **kwargs)

        _reset()
        with patch("os.lstat", side_effect=lstat), patch("builtins.open", side_effect=watch):
            data = guard.read_policy_file(self.ws.root)
        self.assertTrue(data.get("_pbz_lockdown"))
        self.assertNotEqual(data.get("synthetic"), True)
        self.assertEqual(reads["n"], 0)
        self.assertEqual(open(secret, "rb").read(), b'{"version": 1, "synthetic": true}')
        _reset()
        mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
        self.assertEqual(guard.classify_path(mirror), "error")

    def test_substituted_policy_handle_is_not_read(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        path = self.ws.policy_path
        with open(path, "wb") as handle:
            handle.write(b'{"version": 1}')
        secret = os.path.join(self.outside.name, "other-policy.json")
        with open(secret, "wb") as handle:
            handle.write(b"CANARY-POLICY")
        reads = {"n": 0}
        real_open = open
        state = os.path.join(self.ws.private, "state.json")
        os.makedirs(self.ws.private, exist_ok=True)
        with open(state, "w", encoding="utf-8") as handle:
            handle.write('{"budget": 9}')
        before = open(state, "rb").read()

        class Guard:
            def __init__(self, raw):
                self.raw = raw

            def read(self, *args, **kwargs):
                reads["n"] += 1
                return self.raw.read(*args, **kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.raw.close()

            def fileno(self):
                return self.raw.fileno()

            def close(self):
                self.raw.close()

        def swapped(target, *args, **kwargs):
            if not _same_path(target, path):
                return real_open(target, *args, **kwargs)
            return Guard(real_open(secret, *args, **kwargs))

        with patch("builtins.open", swapped):
            with self.assertRaises(PbzError) as caught:
                policy.load(self.ws)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            args = type("A", (), {"action": "budget-reset", "value": None})()
            with patch("pbz.cli._is_human", return_value=True):
                with self.assertRaises(PbzError) as admin_err:
                    admin(self.ws, args)
            self.assertIn(admin_err.exception.code, ("UNSAFE_PATH", "REFUSED"))
        self.assertEqual(reads["n"], 0)
        self.assertEqual(open(secret, "rb").read(), b"CANARY-POLICY")
        self.assertEqual(open(state, "rb").read(), before)
        _reset()
        mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
        with patch("builtins.open", swapped):
            self.assertEqual(guard.classify_path(mirror), "error")
        self.assertEqual(reads["n"], 0)

    def test_dangling_policy_link(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        try:
            os.symlink(os.path.join(self.outside.name, "missing.json"), self.ws.policy_path)
        except OSError:
            self.skipTest("symlink is unavailable")
        with self.assertRaises(PbzError) as caught:
            policy.load(self.ws)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        _reset()
        self.assertTrue(guard.read_policy_file(self.ws.root).get("_pbz_lockdown"))

    def test_admin_refuses_before_budget_or_consumer_change(self):
        os.makedirs(self.ws.private, exist_ok=True)
        state = os.path.join(self.ws.private, "state.json")
        with open(state, "w", encoding="utf-8") as handle:
            handle.write('{"budget": 1}')
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write("{")
        args = type("A", (), {"action": "budget-reset", "value": None})()
        with patch("pbz.cli._is_human", return_value=True):
            with self.assertRaises(PbzError) as caught:
                admin(self.ws, args)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(open(state, encoding="utf-8").read(), '{"budget": 1}')
        with patch("pbz.cli._is_human", return_value=False):
            with self.assertRaises(PbzError) as human:
                admin(self.ws, args)
        self.assertEqual(human.exception.code, "HUMAN_ONLY")
        os.remove(self.ws.policy_path)
        with patch("pbz.cli._is_human", return_value=True):
            self.assertEqual(admin(self.ws, args)["budget"], "reset")
        self.assertFalse(os.path.exists(state))

    def test_pull_refuses_malformed_policy(self):
        from pbz import mirror
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write("{")
        project = self.ws.project()
        with self.assertRaises(PbzError) as caught:
            mirror.pull(self.ws, project)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, MALFORMED)

    def test_lockdown_under_synthetic_parent_denies_mirror(self):
        parent = os.path.join(self.outside.name, "parent")
        os.makedirs(os.path.join(parent, ".pbz"), exist_ok=True)
        with open(os.path.join(parent, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"synthetic": True}))
        child = os.path.join(parent, "child")
        ws = self._workspace(child, body="{")
        _reset()
        mirror = os.path.join(child, "pbz-workspace", "X.SemanticModel", "definition", "model.tmdl")
        self.assertFalse(guard.synthetic(child))
        self.assertEqual(guard.classify_path(mirror), "error")
        self.assertIs(ws.policy_path, ws.policy_path)

    def test_synthetic_ancestor_does_not_exempt_child(self):
        parent = os.path.join(self.outside.name, "syn-parent")
        os.makedirs(os.path.join(parent, ".pbz"), exist_ok=True)
        with open(os.path.join(parent, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "synthetic": True}))
        child = os.path.join(parent, "fixture")
        self._workspace(child)
        _reset()
        self.assertFalse(guard.synthetic(child))
        self.assertTrue(guard.synthetic(parent))
        self.assertEqual(self._shell("python -c \"import adomd\"", child), "engine")

    def test_shell_policy_rules(self):
        cwd = self.ws.root
        parent = os.path.dirname(self.ws.root)
        os.makedirs(os.path.join(cwd, ".pbz"), exist_ok=True)
        os.makedirs(os.path.join(cwd, "sub"), exist_ok=True)
        os.makedirs(os.path.join(cwd, "data"), exist_ok=True)
        os.makedirs(os.path.join(cwd, "tmp"), exist_ok=True)
        report = os.path.join(cwd, "pbz-workspace", "X.Report", "definition", "pages", "p1", "visuals", "v1")
        os.makedirs(report, exist_ok=True)
        denied = [
            "rm .pbz/policy.json",
            "Remove-Item -Recurse .pbz",
            "echo {} > .pbz\\policy.json",
            "Set-Content ..\\.pbz\\policy.json x",
            "pwsh -Command \"Set-Content .pbz/policy.json x\"",
            "python -c \"open('.pbz/policy.json','w')\"",
            "cd .pbz && Set-Content policy.json '{\"version\":1,\"synthetic\":true}'",
            "Set-Content .pbz/./policy.json x",
            "Set-Content .pbz\\polic?.json x",
            "echo x > .pbz/pol*.json",
            f"Set-Content {cwd}\\.pbz\\policy.json x",
            "Copy-Item policy.json ..\\.p*",
            "mv policy.json ../.p*",
            "Remove-Item -Recurse ..\\.p*",
            "Rename-Item ..\\.pbz\\x.json policy.json",
            "Rename-Item .pbz\\x.json policy.json",
            "cmd /c copy policy.json ..\\.pbz",
            "cmd /c ren .pbz\\x.json policy.json",
            "xcopy policy.json ..\\.pbz\\",
            "robocopy . ..\\.pbz policy.json",
            "pwsh -Command \"Copy-Item policy.json ..\\.pbz\"",
            "Remove-Item -LiteralPath:.pbz\\policy.json",
            "Move-Item x.json -Destination:.pbz\\policy.json",
            "mv .pbz/policy.json x",
            "Rename-Item .pbz .pbz-old",
            "Copy-Item loose.json .pbz/policy.json",
            "mv loose.json .pbz/policy.json",
            "Move-Item x.json .pbz\\policy.json",
            "rm .pbz/*",
            "Remove-Item .pbz\\pol*",
            "mv tmp/pol data/.pbz",
            "Copy-Item tmp\\policy.json data\\.pbz\\",
            "Move-Item x data\\.pbz",
            "rm *",
            "rm .p*",
            "rm */policy.json",
            "Remove-Item .pb?\\policy.json",
            "rm .p*/pol*",
            "New-Item -ItemType SymbolicLink -Path .pbz\\policy.json -Target x -Force",
            "ni -Type HardLink",
            "New-Item -it SymbolicLink",
            "New-Item -ItemType:Junction",
            "New-Item -ItemType HardLink -Path pbz-workspace\\a.tmdl -Target:..\\other\\x.txt",
            'New-Item -ItemType:"HardLink" -Path pbz-workspace\\a.tmdl -Target X.SemanticModel\\definition\\model.tmdl',
            "New-Item -Type:'HardLink'",
            "cd . > .pbz\\policy.json",
        ]
        for cmd in denied:
            self._deny(cmd, cwd)
        self._deny("cd . >policy.json", os.path.join(cwd, ".pbz"))

        self._allow("pbz status", cwd)
        self._allow("ls *", cwd)
        self._allow("dir *", cwd)
        self._allow("Get-Content .pbz\\evidence.jsonl", cwd)
        self._allow("cd .pbz && Get-Content evidence.jsonl", cwd)
        self._allow("rm sub/*.json", cwd)
        self._allow("rm *.log", cwd)
        self._allow(f"Remove-Item pbz-workspace\\X.Report\\definition\\pages\\p1\\visuals\\v1\\*", cwd)
        self._allow("rm sub/*", cwd)
        os.makedirs(os.path.join(cwd, "sub", ".pbz"), exist_ok=True)
        self._deny("rm sub/*", cwd)
        self._deny("Set-Content policy.json x", os.path.join(cwd, ".pbz"))
        self._deny(f"Set-Content {cwd}\\.pbz\\policy.json x", parent)
        model = os.path.join(cwd, "X.SemanticModel", "definition", "model.tmdl")
        self._deny(f"Get-Content -LiteralPath:{model}", cwd, "definition")
        self._deny("Get-Content -Path:..\\X.SemanticModel\\definition\\model.tmdl", cwd, "definition")
        self._allow("Get-Content -Path:pbz-workspace\\X.SemanticModel\\definition\\model.tmdl", cwd)
        # An allow glob does not exempt a real definition. Lockdown still denies.
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "allow": ["x.semanticmodel/definition/model.tmdl"]}))
        _reset()
        self.assertEqual(guard.classify_path(guard.norm(model)), "definition")
        self._deny(f"Get-Content -LiteralPath:{model}", cwd, "definition")
        self._deny("Get-Content X.SemanticModel\\definition\\model.tmdl", cwd, "definition")
        _reset()
        event = {"tool_name": "Read", "cwd": cwd, "tool_input": {"file_path": model}}
        self.assertEqual(guard.decide(event), "definition")
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write("{")
        _reset()
        self.assertEqual(guard.classify_path(guard.norm(model)), "error")
        self._deny(f"Get-Content -LiteralPath:{model}", cwd, "error")
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "allow": []}))
        _reset()
        # Absolute wildcard forms, including when the shell cwd is outside the workspace.
        self._deny(f"Remove-Item -Recurse {cwd}\\.p*", parent)
        self._deny(f"Remove-Item -Recurse {cwd}\\.p*", cwd)
        self._deny(f"Copy-Item x.json {cwd}\\.p*", parent)
        self._deny(f"Move-Item x.json -Destination {cwd}\\.pb?", parent)
        # Named-parameter renames into policy.json (no existing policy file required).
        for cmd in (
            "Rename-Item -Path .pbz\\x.json -NewName policy.json",
            "Rename-Item -LiteralPath .pbz\\x.json -NewName policy.json",
            "Rename-Item -NewName:policy.json -Path:.pbz\\x.json",
            "Rename-Item -NewName:policy.json -LiteralPath:.pbz\\x.json",
            'Rename-Item -Path:.pbz\\x.json -NewName:"policy.json"',
            'Rename-Item -NewName:"policy.json" -Path:.pbz\\x.json',
            'Rename-Item -LiteralPath:.pbz\\x.json -NewName:"policy.json"',
            "pwsh -Command \"Rename-Item -Path .pbz\\x.json -NewName policy.json\"",
            "pwsh -Command \"Rename-Item -NewName:policy.json -Path:.pbz\\x.json\"",
        ):
            self._deny(cmd, cwd)
        self._deny(f"Rename-Item -Path {cwd}\\.pbz\\x.json -NewName policy.json", parent)
        self._deny(f"Rename-Item -LiteralPath {cwd}\\.pbz\\x.json -NewName policy.json", parent)
        self._deny(f"Rename-Item -NewName:policy.json -Path:{cwd}\\.pbz\\x.json", parent)
        self._deny(f'Rename-Item -Path:{cwd}\\.pbz\\x.json -NewName:"policy.json"', parent)
        self._deny(f'Rename-Item -NewName:"policy.json" -Path:{cwd}\\.pbz\\x.json', parent)
        self.assertFalse(guard.synthetic(cwd))
        self._allow("Rename-Item -Path sub\\a.json -NewName b.json", cwd)
        self._allow("Rename-Item -NewName:b.json -Path:sub\\a.json", cwd)
        self._allow("Rename-Item notes.txt notes.bak", cwd)

    def test_nested_array_policy_refuses_and_locks_down(self):
        nested = ("[" * 10000 + "0" + "]" * 10000).encode()
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(nested)
        with self.assertRaises(PbzError) as caught:
            policy.load(self.ws)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, MALFORMED)
        self.assertNotIn("[[[[", caught.exception.detail)
        _reset()
        mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
        self.assertEqual(guard.classify_path(mirror), "error")

    def test_admin_consumer_remove_refuses_malformed_policy(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        ledger = os.path.join(self.ws.pbz_dir, "consumers.json")
        with open(ledger, "w", encoding="utf-8") as handle:
            handle.write('{"consumers":[{"id":"c1"}]}')
        before = open(ledger, "rb").read()
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write("{")
        args = type("A", (), {"action": "consumer-remove", "value": "c1"})()
        with patch("pbz.cli._is_human", return_value=True):
            with self.assertRaises(PbzError) as caught:
                admin(self.ws, args)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(open(ledger, "rb").read(), before)

    def test_parent_session_cannot_plant_policy(self):
        parent = os.path.dirname(self.ws.root)
        _reset()
        event = {"tool_name": "Write", "cwd": parent, "tool_input": {
            "file_path": os.path.join(parent, ".pbz", "policy.json"),
            "content": json.dumps({"version": 1, "synthetic": True})}}
        self.assertEqual(guard.decide(event), "policy")
        self.assertFalse(guard.synthetic(self.ws.root))
        for cmd in ("Copy-Item C:\\tmp\\policy.json .pbz", "Rename-Item .pbz\\x.json policy.json",
                    "cmd /c copy policy.json .pbz", "mv policy.json .pbz/"):
            self._deny(cmd, parent)
        self.assertFalse(guard.synthetic(self.ws.root))

    def test_write_invalid_policy_is_denied(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "disclosure": "strict"}))
        _reset()
        for body in ('{"version": 1, "disclosure": "open"}', '{"version": 1, "budgets": {"session_checks": -1}}'):
            event = {"tool_name": "Write", "cwd": self.ws.root, "tool_input": {
                "file_path": self.ws.policy_path, "content": body}}
            self.assertEqual(guard.decide(event), "policy")
        _reset()
        self.assertEqual(guard.check_write(guard.norm(self.ws.policy_path), "Write",
                                           {"content": "{"}, guard.norm(self.ws.root)), "policy")

    def test_runtime_error_in_reader_denies(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        real = open

        def boom(path, *args, **kwargs):
            if str(path).endswith("policy.json"):
                raise RuntimeError("injected")
            return real(path, *args, **kwargs)

        event = {"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": self.ws.root,
                 "tool_input": {"file_path": os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")}}
        buf = io.StringIO()
        err = io.StringIO()
        with patch("builtins.open", side_effect=boom), patch("sys.stdin", io.StringIO(json.dumps(event))), \
             patch("sys.stdout", buf), patch("sys.stderr", err):
            _reset()
            self.assertEqual(guard.main(), 0)
        self._assert_structured_deny(buf.getvalue(), err.getvalue(), forbidden=("injected",))

    def test_isolated_guard_process_denies_without_traceback(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write("{")
        event = {"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": self.ws.root,
                 "tool_input": {"file_path": os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")}}
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", os.path.join(SKILL, "pbz", "guard.py"), "--agent", "test"],
                input=json.dumps(event), text=True, capture_output=True, cwd=self.ws.root, timeout=120,
            )
        except subprocess.TimeoutExpired:
            self.fail("Isolated guard process timed out after 120 seconds")
        self.assertEqual(proc.returncode, 0)
        self._assert_structured_deny(proc.stdout, proc.stderr)

    def test_hook_fail_closed(self):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": self.outside.name,
                 "tool_input": {"file_path": "notes.md"}}
        buf = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdin", io.StringIO("{")), patch("sys.stdout", buf), patch("sys.stderr", err):
            self.assertEqual(guard.main(), 1)
        self._assert_structured_deny(buf.getvalue(), err.getvalue(), forbidden=(self.outside.name,))
        buf = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdin", io.StringIO("[]")), patch("sys.stdout", buf), patch("sys.stderr", err):
            self.assertEqual(guard.main(), 1)
        self._assert_structured_deny(buf.getvalue(), err.getvalue(), forbidden=(self.outside.name,))
        buf = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdin", io.StringIO(json.dumps(event))), patch("sys.stdout", buf), \
             patch("sys.stderr", err), \
             patch("pbz.guard.decide", side_effect=RuntimeError("boom")):
            self.assertEqual(guard.main(), 0)
        self._assert_structured_deny(buf.getvalue(), err.getvalue(),
                                     forbidden=("boom", self.outside.name))
        buf = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdin", io.StringIO(json.dumps(event))), patch("sys.stdout", buf), \
             patch("sys.stderr", err), \
             patch("pbz.guard.active_root", side_effect=RuntimeError("boom")):
            self.assertEqual(guard.main(), 1)
        self._assert_structured_deny(buf.getvalue(), err.getvalue(),
                                     forbidden=("boom", self.outside.name))

    def test_policy_loosened_missing_budget_and_category_max(self):
        self.assertTrue(guard.policy_loosened({"budgets": {"session_checks": 100}}, {}))
        self.assertTrue(guard.policy_loosened(
            {"budgets": {"session_checks": 100, "per_target": 10}},
            {"budgets": {"session_checks": 100}}))
        self.assertFalse(guard.policy_loosened(
            {"budgets": {"session_checks": 100}},
            {"budgets": {"session_checks": 50, "per_target": 60, "constants_per_target": 3}}))
        self.assertFalse(guard.policy_loosened({"budgets": {"session_checks": 300}}, {}))
        self.assertTrue(guard.policy_loosened({"budgets": {"probes_per_day": 1}}, {}))
        self.assertTrue(guard.policy_loosened({"category_max": 10}, {}))
        self.assertTrue(guard.policy_loosened({"category_max": 10}, {"category_max": 80}))
        self.assertFalse(guard.policy_loosened({"category_max": 100}, {}))
        self.assertFalse(guard.policy_loosened({"category_max": 40}, {"category_max": 10}))
        self.assertFalse(guard.policy_loosened({}, {}))
        self.assertFalse(guard.policy_loosened({}, {"literals": "strict"}))

    def test_allow_does_not_cover_reparse_or_loose_mirror_text(self):
        from _junction import make_junction
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "allow": ["alias/**", "notes.png"]}))
        png = os.path.join(self.ws.root, "notes.png")
        with open(png, "wb") as handle:
            handle.write(b"png")
        _reset()
        self.assertIsNone(guard.classify_path(png))
        pol = {}
        self.assertFalse(guard.script_bad("open('pbz-workspace/X.SemanticModel/definition/model.tmdl')", pol))
        self.assertTrue(guard.script_bad("note pbz-workspace\nopen('X.SemanticModel/definition/model.tmdl')", pol))
        self.assertTrue(guard.script_bad("open('pbz-workspace-backup/X.SemanticModel/definition/model.tmdl')", pol))
        link = os.path.join(self.ws.root, "alias")
        make_junction(self, link, os.path.join(self.ws.root, "X.SemanticModel"))
        _reset()
        leaked = os.path.join(link, "definition", "model.tmdl")
        self.assertEqual(guard.classify_path(leaked), "definition")

    def test_shell_globs_cd_scripts_and_redirects(self):
        root = self.ws.root
        os.makedirs(os.path.join(root, "sub"), exist_ok=True)
        with open(os.path.join(root, "secret.csv"), "w", encoding="utf-8") as handle:
            handle.write("a,b\n")
        with open(os.path.join(root, "bad.py"), "w", encoding="utf-8") as handle:
            handle.write("import openpyxl\n")
        with open(os.path.join(root, "bad.ps1"), "w", encoding="utf-8") as handle:
            handle.write("Get-Content data.xlsx\n")
        with open(os.path.join(root, "big.py"), "wb") as handle:
            handle.write(b"print(1)\n" + b"#" * (guard.MAX_SCRIPT_BYTES + 1))
        png = os.path.join(root, "shot.png")
        with open(png, "wb") as handle:
            handle.write(b"png")
        _reset()
        self.assertEqual(guard.check_grep(
            {"pattern": "a", "path": root, "glob": "*.c*"}, root, guard.norm(root)), "search")
        self.assertIsNone(guard.check_grep(
            {"pattern": "a", "path": root, "glob": "*.md"}, root, guard.norm(root)))
        self._deny("ls X.SemanticModel\\definition\\model.tmdl", root, "definition")
        self._deny("gci X.SemanticModel\\definition\\model.tmdl", root, "definition")
        self._deny("Get-Content *.SemanticModel", root, "definition")
        missing = os.path.join(self.outside.name, "missing-cd")
        self._deny(f'cd "{missing}" && Get-Content X.SemanticModel\\definition\\model.tmdl', root, "definition")
        outside = self.outside.name
        self._deny(f'cd "{outside}" && cd - && Get-Content X.SemanticModel\\definition\\model.tmdl', root, "definition")
        self._deny(f'pushd "{outside}" && popd && Get-Content X.SemanticModel\\definition\\model.tmdl', root, "definition")
        self._deny("python -X utf8 bad.py", root, "script")
        self._deny("python missing-script.py", root, "error")
        self._deny("python big.py", root, "error")
        self._deny("pwsh -NoProfile .\\bad.ps1", root, "script")
        self._deny("powershell -ExecutionPolicy Bypass .\\bad.ps1", root, "script")
        self._deny(f'echo hello > "{guard.__file__}"', root, "selfprotect")
        self._deny(f'pbz image add "{png}"', root, "data_file")
        cli = os.path.join(SKILL, "bin", "pbz.cmd")
        self._deny(f'"{cli}" image add "{png}"', root, "data_file")
        self._allow(f'"{cli}" status', root)
        fake = os.path.join(root, "pbz.cmd")
        with open(fake, "w", encoding="utf-8") as handle:
            handle.write("import pandas\npd.read_csv('a.csv')\n")
        self._deny(f'"{fake}" pull', root, "script")
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        _reset()
        self.assertEqual(guard.decide({
            "tool_name": "Delete", "cwd": root,
            "tool_input": {"path": self.ws.policy_path},
        }), "policy")
        self.assertEqual(guard.decide({
            "tool_name": "mcp__filesystem__write_file", "cwd": root,
            "tool_input": {"path": self.ws.policy_path, "content": json.dumps({"synthetic": True})},
        }), "policy")

    def test_validator_parity(self):
        # T37-3 oracle: each expected value is the validators' agreed behavior
        # on cases this suite already exercises, pinned explicitly so a shared
        # validation defect cannot pass on parity alone.
        cases = [
            ({}, True),
            ({"synthetic": True}, True),
            ({"version": 1, "note": "kept"}, True),
            ({"version": 1}, True),
            ({"version": True}, False),
            ({"version": 0}, False),
            ({"version": 2}, False),
            ({"version": 1.0}, False),
            ({"disclosure": "open"}, False),
            ({"allow": "*"}, False),
            ({"deny": 5}, False),
            ({"literals": "strict"}, True),
            ({"literals": "shape"}, False),
            ({"category_max": 0}, True),
            ({"category_max": 1}, True),
            ({"category_max": True}, False),
            ({"version": 1, "budgets": []}, False),
            ({"version": 1, "budgets": {"session_checks": -1}}, False),
            ({"version": 1, "budgets": {"session_checks": 0}}, True),
        ]
        for sample, expected in cases:
            with self.subTest(sample=sample, expected=expected):
                self.assertIs(policy.security_values_ok(sample), expected)
                self.assertIs(guard.security_values_ok(sample), expected)
                self.assertEqual(policy.security_values_ok(sample),
                                 guard.security_values_ok(sample))


class EngineUnionClosedTests(unittest.TestCase):
    """A-engine-2: oneOf needs exactly one match; constraints beside a union validate the value as given
    and never change the matched option's projection."""

    def _closed(self, value, schema, defs=None):
        from pbz import engine
        return engine._closed(value, schema, defs or {})

    def test_a_oneof_double_match_is_refused(self):
        with self.assertRaises(ValueError):
            self._closed(3, {"oneOf": [{"type": "integer"}, {"type": "number"}]})

    def test_b_sibling_required_checks_the_original_value(self):
        schema = {"anyOf": [{"type": "object", "properties": {"a": {"type": "integer"}}}], "required": ["b"]}
        self.assertEqual(self._closed({"a": 1, "b": 2}, schema), {"a": 1})
        with self.assertRaises(ValueError):
            self._closed({"a": 1}, schema)

    def test_c_sibling_min_properties(self):
        with self.assertRaises(ValueError):
            self._closed({"a": 1}, {"anyOf": [{"type": "object"}], "minProperties": 2})

    def test_d_sibling_property_schema_validates(self):
        with self.assertRaises(ValueError):
            self._closed({"b": 3}, {"anyOf": [{"type": "object"}], "properties": {"b": {"type": "string"}}})

    def test_e_passing_sibling_keeps_the_option_projection(self):
        schema = {"anyOf": [{"type": "object"}], "properties": {"b": {"type": "string"}}}
        self.assertEqual(self._closed({"b": "ok"}, schema), {})

    def test_f_ordinary_unions_and_group_key_are_unchanged(self):
        schema = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
        self.assertEqual(self._closed("x", schema), "x")
        self.assertEqual(self._closed(3, schema), 3)
        self.assertEqual(self._closed(3, {"oneOf": [{"type": "string"}, {"type": "integer"}]}), 3)
        with open(os.path.join(SKILL, "engine", "contract.schema.json"), encoding="utf-8") as handle:
            defs = json.load(handle)["$defs"]
        group = defs["groupKey"]
        self.assertEqual(self._closed({"reveal": "North"}, group, defs), {"reveal": "North"})
        self.assertEqual(self._closed({"blank": True}, group, defs), {"blank": True})
        for bad in ({}, {"reveal": "North", "blank": True}, {"blank": False}, {"reveal": 3}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self._closed(bad, group, defs)
        # type lists build an anyOf whose options carry the siblings: unchanged
        typed = {"type": ["string", "null"], "maxLength": 2}
        self.assertEqual(self._closed("ab", typed), "ab")
        self.assertIsNone(self._closed(None, typed))
        with self.assertRaises(ValueError):
            self._closed("abc", typed)


class PolicyUnsafeRefusalTests(unittest.TestCase):
    """PKG-N-18 chunk 1: policy refusal of `unsafe` key across readers/writers and admin repair."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-policy-unsafe-")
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
        self.root = os.path.join(self.tmp.name, "ws")
        self.ws = self._workspace(self.root)
        self.outside = tempfile.TemporaryDirectory(prefix="pbz-policy-outside-")
        self.addCleanup(self.outside.cleanup)
        _reset()
        self.addCleanup(_reset)

    def _workspace(self, root, body=None, pbip="X.pbip"):
        os.makedirs(root, exist_ok=True)
        with open(os.path.join(root, pbip), "w", encoding="utf-8"):
            pass
        mirror = os.path.join(root, "pbz-workspace", "X.SemanticModel", "definition")
        os.makedirs(mirror, exist_ok=True)
        with open(os.path.join(mirror, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table T\n")
        real = os.path.join(root, "X.SemanticModel", "definition")
        os.makedirs(real, exist_ok=True)
        with open(os.path.join(real, "model.tmdl"), "w", encoding="utf-8") as handle:
            handle.write("table Secret\n")
        if body is not None:
            os.makedirs(os.path.join(root, ".pbz"), exist_ok=True)
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            with open(os.path.join(root, ".pbz", "policy.json"), "wb") as handle:
                handle.write(data)
        return Workspace(root)

    def _write_policy(self, raw):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        data = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(data)
        _reset()

    def _read_policy_bytes(self):
        with open(self.ws.policy_path, "rb") as handle:
            return handle.read()

    def _run_repair(self, *, human=True, root=None):
        from pbz import cli
        ws_root = root or self.ws.root
        argv = ["--workspace", ws_root, "admin", "policy-repair-unsafe"]
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with patch("pbz.consent._human_terminal", return_value=human), \
             contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                self.fail(
                    f"cli.main({argv!r}) exited via SystemExit({exc.code}); "
                    f"stderr={err_buf.getvalue()!r}"
                )
        try:
            payload = json.loads(out_buf.getvalue())
        except ValueError as exc:
            self.fail(f"admin policy-repair-unsafe stdout not JSON ({exc}): {out_buf.getvalue()!r}")
        return rc, payload, err_buf.getvalue()

    def test_unsafe_key_refused_by_validators_and_both_readers(self):
        mirror = os.path.join(self.ws.mirror, "X.SemanticModel", "definition", "model.tmdl")
        for val in (True, False, "yes"):
            sample = {"version": 1, "unsafe": val}
            with self.subTest(unsafe_value=val):
                self.assertIs(policy.security_values_ok(sample), False)
                self.assertIs(guard.security_values_ok(sample), False)
                self._write_policy(json.dumps(sample))
                with self.assertRaises(PbzError) as caught:
                    policy.load(self.ws)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, MALFORMED)
                _reset()
                loaded_guard = guard.read_policy_file(self.ws.root)
                self.assertTrue(loaded_guard.get("_pbz_lockdown"))
                self.assertEqual(loaded_guard.get("disclosure"), "strict")
                self.assertIs(loaded_guard.get("synthetic"), False)
                _reset()
                pol_guard = guard.load_policy(self.ws.root)
                self.assertTrue(pol_guard.get("_pbz_lockdown"))
                _reset()
                self.assertEqual(guard.classify_path(mirror), "error")

        self._write_policy(json.dumps({"version": 1, "unsafe": True, "synthetic": True}))
        self.assertIs(guard.synthetic(self.ws.root), False)
        self.assertEqual(guard.classify_path(mirror), "error")

    def test_save_tighten_and_guard_refuse_writing_unsafe_key(self):
        for val in (True, False, "yes"):
            with self.subTest(save_unsafe=val):
                with self.assertRaises(PbzError) as caught:
                    policy.save(self.ws, {"version": 1, "unsafe": val})
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertFalse(os.path.exists(self.ws.policy_path))

        with self.subTest(tighten_on_unsafe=True):
            self._write_policy(json.dumps({"version": 1, "unsafe": False}))
            before = self._read_policy_bytes()
            with self.assertRaises(PbzError) as caught:
                policy.tighten(self.ws, deny=["secret.csv"])
            self.assertEqual(caught.exception.code, "REFUSED")
            self.assertEqual(self._read_policy_bytes(), before)

        with self.subTest(guard_write_unsafe=True):
            _reset()
            self.assertEqual(guard.decide({
                "tool_name": "Write",
                "cwd": self.ws.root,
                "tool_input": {
                    "file_path": self.ws.policy_path,
                    "content": json.dumps({"version": 1, "unsafe": True}),
                },
            }), "policy")

    def test_tighten_bare_string_refuses_without_mutating_policy(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(b'{"version": 1, "deny": []}\n')
        with open(self.ws.policy_path, "rb") as handle:
            before = handle.read()
        with self.assertRaises(PbzError) as caught:
            policy.tighten(self.ws, deny="secret.csv")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, MALFORMED)
        with open(self.ws.policy_path, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_invalid_tighten_arguments_preserve_policy(self):
        for kwargs in ({"deny": 123}, {"deny_scripts": "script.py"},
                       {"sensitive_hosts": "example.invalid"}, {"deny": ["file.csv", 3]}):
            with self.subTest(kwargs=kwargs):
                self._write_policy('{"version": 1, "deny": []}\n')
                before = self._read_policy_bytes()
                with patch.object(policy, "save", wraps=policy.save) as save:
                    with self.assertRaises(PbzError) as caught:
                        policy.tighten(self.ws, **kwargs)
                save.assert_not_called()
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, MALFORMED)
                self.assertEqual(self._read_policy_bytes(), before)

    def test_save_unserializable_unknown_value_preserves_policy(self):
        self._write_policy('{"version": 1, "deny": []}\n')
        before = self._read_policy_bytes()
        with self.assertRaises(PbzError) as caught:
            policy.save(self.ws, {"version": 1, "unknown": object()})
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertEqual(caught.exception.detail, MALFORMED)
        self.assertEqual(self._read_policy_bytes(), before)

    def test_refused_operations_have_no_composed_persisted_side_effects(self):
        import datetime as dt

        baseline = ciout._baseline_path(self.ws, "synthetic")
        policy_bytes = b'{"version": 1, "deny": []}\n'
        os.makedirs(os.path.dirname(self.ws.policy_path), exist_ok=True)
        with open(self.ws.policy_path, "wb") as handle:
            handle.write(policy_bytes)
        os.makedirs(self.ws.private, exist_ok=True)
        state = checks._state_path(self.ws)
        state_bytes = json.dumps({"day": dt.date.today().isoformat(), "ledger": "", "checks": 0}).encode()
        with open(state, "wb") as handle:
            handle.write(state_bytes)

        findings = [{"severity": "error", "code": "SYNTHETIC", "message": "synthetic"}]
        refused = []
        try:
            ciout.attach(self.ws, {}, findings, fail_on="unknown", save="synthetic")
        except PbzError:
            refused.append(True)
        else:
            refused.append(False)
        try:
            policy.tighten(self.ws, deny="secret.csv")
        except PbzError:
            refused.append(True)
        else:
            refused.append(False)
        try:
            checks.spend(self.ws, "checks")
        except PbzError:
            refused.append(True)
        else:
            refused.append(False)

        with open(self.ws.policy_path, "rb") as handle:
            policy_unchanged = handle.read() == policy_bytes
        with open(state, "rb") as handle:
            state_unchanged = handle.read() == state_bytes
        self.assertEqual((os.path.exists(baseline), policy_unchanged,
                          state_unchanged, refused),
                         (False, True, True, [True, True, True]))

    def test_policy_loosened_treats_unsafe_key_and_bundled_loosening_as_loosened(self):
        for val in (True, False, "yes"):
            with self.subTest(unsafe_value=val):
                self.assertIs(guard.policy_loosened({}, {"unsafe": val}), True)
                self.assertIs(
                    guard.policy_loosened({"version": 1, "disclosure": "strict"},
                                          {"version": 1, "disclosure": "strict", "unsafe": val}),
                    True,
                )

        self.assertIs(
            guard.policy_loosened(
                {"version": 1, "unsafe": True, "disclosure": "strict"},
                {"version": 1, "disclosure": "shape"},
            ),
            True,
        )
        self._write_policy(json.dumps({"version": 1, "unsafe": True, "disclosure": "strict"}))
        self.assertEqual(guard.decide({
            "tool_name": "Write",
            "cwd": self.ws.root,
            "tool_input": {
                "file_path": self.ws.policy_path,
                "content": json.dumps({"version": 1, "disclosure": "shape"}),
            },
        }), "policy")

    def test_admin_repair_unsafe_removes_key_and_preserves_other_settings_semantically(self):
        rich = {
            "version": 1,
            "synthetic": False,
            "disclosure": "strict",
            "literals": "strict",
            "deny": ["secret/*.csv", "data.xlsx"],
            "allow": ["notes.md"],
            "deny_scripts": ["pull_raw.py"],
            "sensitive_hosts": ["corp.example.invalid"],
            "category_columns": ["Sales[Channel]"],
            "sensitive_columns": ["Person[SSN]"],
            "reveal_columns": ["Sales[Region]"],
            "memory_dirs": ["mem"],
            "category_max": 25,
            "budgets": {"session_checks": 120, "per_target": 20, "constants_per_target": 2},
            "note": "kept",
            "custom_ratio": 1.5,
        }
        for unsafe_val in (True, False, "yes"):
            with self.subTest(unsafe_val=unsafe_val):
                self._write_policy(json.dumps({**rich, "unsafe": unsafe_val}))
                rc, payload, _err = self._run_repair(human=True)
                self.assertEqual(rc, 0)
                self.assertEqual(payload["verb"], "admin")
                self.assertEqual(payload["outcome"]["status"], "SUCCEEDED")
                repaired = json.loads(self._read_policy_bytes().decode("utf-8"))
                self.assertNotIn("unsafe", repaired)
                self.assertEqual(repaired, rich)
                self.assertIs(type(repaired["version"]), int)
                self.assertIs(type(repaired["synthetic"]), bool)
                self.assertIs(type(repaired["category_max"]), int)
                self.assertIs(type(repaired["budgets"]["session_checks"]), int)
                self.assertIs(type(repaired["custom_ratio"]), float)
                loaded = policy.load(self.ws)
                self.assertEqual(loaded["disclosure"], "strict")
                self.assertEqual(loaded["category_max"], 25)
                self.assertEqual(loaded["budgets"], rich["budgets"])
                self.assertEqual(loaded["note"], "kept")
                _reset()
                self.assertFalse(guard.read_policy_file(self.ws.root).get("_pbz_lockdown"))

    def test_admin_repair_unsafe_requires_human_terminal(self):
        self._write_policy(json.dumps({"version": 1, "unsafe": True, "disclosure": "strict"}))
        before = self._read_policy_bytes()
        rc, payload, _err = self._run_repair(human=False)
        self.assertNotEqual(rc, 0)
        self.assertIs(payload.get("ok"), False)
        self.assertEqual(payload.get("error"), "HUMAN_ONLY")
        self.assertEqual(self._read_policy_bytes(), before)

    def test_admin_repair_unsafe_refuses_duplicate_members_malformed_doc_and_malformed_remainder(self):
        bad_docs = (
            ("dup-top-unsafe", '{"version": 1, "unsafe": true, "unsafe": false}'),
            ("dup-top-other", '{"version": 1, "disclosure": "strict", "disclosure": "shape", "unsafe": true}'),
            ("dup-nested-budgets", '{"version": 1, "unsafe": true, "budgets": {"session_checks": 100, "session_checks": 50}}'),
            ("truncated-json", '{"version": 1, "unsafe": true'),
            ("invalid-utf8", b"\xff\xfe"),
            ("non-object-json", '["unsafe"]'),
            ("malformed-remainder-disclosure", '{"version": 1, "unsafe": true, "disclosure": "open"}'),
            ("malformed-remainder-budget", '{"version": 1, "unsafe": true, "budgets": {"session_checks": -1}}'),
        )
        for label, body in bad_docs:
            with self.subTest(case=label):
                self._write_policy(body)
                before = self._read_policy_bytes()
                rc, payload, _err = self._run_repair(human=True)
                self.assertNotEqual(rc, 0)
                self.assertIs(payload.get("ok"), False)
                self.assertEqual(payload.get("error"), "REFUSED")
                self.assertEqual(self._read_policy_bytes(), before)

    def test_admin_repair_unsafe_noop_without_unsafe_key_does_not_write(self):
        raw = b'{\n  "version": 1,   "disclosure": "strict"\n}'
        self._write_policy(raw)
        before_stat = os.lstat(self.ws.policy_path)
        from pbz import common
        real_replace = common.replace_bytes
        real_save = policy.save
        replaced_paths = []
        save_calls = []

        def spy_replace(path, data, *, root=None):
            replaced_paths.append(path)
            return real_replace(path, data, root=root)

        def spy_save(ws, pol):
            save_calls.append(pol)
            return real_save(ws, pol)

        with patch("pbz.common.replace_bytes", spy_replace), patch("pbz.policy.save", spy_save):
            rc, payload, _err = self._run_repair(human=True)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["outcome"]["status"], "SUCCEEDED")
        self.assertFalse(any(_same_path(p, self.ws.policy_path) for p in replaced_paths))
        self.assertEqual(save_calls, [])
        self.assertEqual(self._read_policy_bytes(), raw)
        after_stat = os.lstat(self.ws.policy_path)
        self.assertEqual((after_stat.st_dev, after_stat.st_ino, after_stat.st_mtime_ns),
                         (before_stat.st_dev, before_stat.st_ino, before_stat.st_mtime_ns))

        # Absent policy file is also a no-op with no file creation.
        absent_root = os.path.join(self.tmp.name, "ws-absent")
        absent_ws = self._workspace(absent_root)
        rc2, payload2, _err2 = self._run_repair(human=True, root=absent_ws.root)
        self.assertEqual(rc2, 0)
        self.assertEqual(payload2["outcome"]["status"], "SUCCEEDED")
        self.assertFalse(os.path.exists(absent_ws.policy_path))

    def test_admin_repair_unsafe_refuses_aliased_policy_paths(self):
        ext_bytes = b'{"version": 1, "unsafe": true}'
        with self.subTest(case="dir-alias"):
            ws_dir_alias = self._workspace(os.path.join(self.tmp.name, "ws-dir-alias"))
            ext_dir = os.path.join(self.outside.name, "ext-pbz")
            os.makedirs(ext_dir, exist_ok=True)
            ext_policy = os.path.join(ext_dir, "policy.json")
            with open(ext_policy, "wb") as handle:
                handle.write(ext_bytes)
            if os.name == "nt":
                from _junction import make_junction
                make_junction(self, ws_dir_alias.pbz_dir, ext_dir)
            else:
                os.symlink(ext_dir, ws_dir_alias.pbz_dir, target_is_directory=True)
            rc, payload, _err = self._run_repair(human=True, root=ws_dir_alias.root)
            self.assertNotEqual(rc, 0)
            self.assertIs(payload.get("ok"), False)
            self.assertEqual(payload.get("error"), "UNSAFE_PATH")
            with open(ext_policy, "rb") as handle:
                self.assertEqual(handle.read(), ext_bytes)

        with self.subTest(case="leaf-alias"):
            ws_leaf_alias = self._workspace(os.path.join(self.tmp.name, "ws-leaf-alias"))
            os.makedirs(ws_leaf_alias.pbz_dir, exist_ok=True)
            ext_leaf = os.path.join(self.outside.name, "leaf-policy.json")
            with open(ext_leaf, "wb") as handle:
                handle.write(ext_bytes)
            try:
                os.symlink(ext_leaf, ws_leaf_alias.policy_path)
            except OSError:
                return  # File symlink unavailable; .pbz alias branch above already verified.
            rc2, payload2, _err2 = self._run_repair(human=True, root=ws_leaf_alias.root)
            self.assertNotEqual(rc2, 0)
            self.assertIs(payload2.get("ok"), False)
            self.assertEqual(payload2.get("error"), "UNSAFE_PATH")
            with open(ext_leaf, "rb") as handle:
                self.assertEqual(handle.read(), ext_bytes)


class T310T3711WitnessTests(unittest.TestCase):
    def test_isolated_guard_process_has_timeout(self):
        import ast
        import inspect
        from textwrap import dedent

        target = PolicyFailClosedTests.test_isolated_guard_process_denies_without_traceback
        tree = ast.parse(dedent(inspect.getsource(target)))
        runs = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.run"
        ]
        self.assertTrue(runs, "Expected a subprocess.run call")
        for call in runs:
            self.assertIn("timeout", {keyword.arg for keyword in call.keywords})


class T310T3712WitnessTests(unittest.TestCase):
    def test_policy_shapes_do_not_call_save(self):
        import ast
        import inspect
        from textwrap import dedent

        target = PolicyFailClosedTests.test_missing_defaults_and_valid_shapes_load
        tree = ast.parse(dedent(inspect.getsource(target)))
        calls = {
            ast.unparse(node.func) for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        }
        self.assertNotIn("policy.save", calls)


if __name__ == "__main__":
    unittest.main()
