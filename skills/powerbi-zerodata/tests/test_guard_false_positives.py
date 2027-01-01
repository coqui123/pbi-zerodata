"""Round 18 Item 5: legitimate commands stay allowed. Run: python tests/test_guard_false_positives.py
"""
from __future__ import annotations

import inspect
import io
import json
import os
import re
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
from pbz import guard  # noqa: E402


class ShellChecks:
    def _shell(self, cmd, cwd=None):
        if hasattr(guard, "_reset"):
            guard._reset()
        else:
            guard._ROOT.clear()
            guard._SYN.clear()
            guard._POL.clear()
        return guard.check_shell(cmd, self.root if cwd is None else cwd)


class GuardFalsePositives(ShellChecks, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(os.path.join(self.root, ".pbz"))
        os.makedirs(os.path.join(self.root, "pbz-workspace", "X.Report"), exist_ok=True)
        with open(os.path.join(self.root, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "allow": []}))
        with open(os.path.join(self.root, "Demo.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")

    def _policy_bytes(self):
        with open(os.path.join(self.root, ".pbz", "policy.json"), "rb") as handle:
            return handle.read()

    def test_allow_list(self):
        before = self._policy_bytes()
        allowed = [
            "git status", "git diff", "git log -1", "git show HEAD", "git branch",
            "pbz status", "pbz validate", "pbz describe", "pbz docs", "pbz review",
            "Get-Content pbz-workspace\\X.Report\\page.json",
            "Get-Content .pbzignore",
            "Get-Content notes.md",
            "Select-String -Path notes.md -Pattern hello",
            "dir pbz-workspace", "ls pbz-workspace", "dir .",
            "Set-Content notes.md hello", "Add-Content notes.md more",
            "Out-File notes.md", "Clear-Content notes.md",
            "Remove-Item pbz-workspace\\node_modules\\pkg",
            "Remove-Item -Recurse pbz-workspace\\node_modules\\pkg",
            "rm -rf ~/workspace-old/node_modules",
            "Copy-Item notes.md backup.md",
            "Copy-Item -Recurse pbz-workspace\\X.Report D:\\out",
            "Move-Item notes.md notes2.md",
            "python -c \"print(1)\"", "echo hello", "echo policy",
            "cd pbz-workspace", "pwd", "Get-ChildItem",
            "Select-String notes.md pattern",
            "pbz interactions capabilities",
            "pbz check", "pbz handoff", "pbz freshness",
            "New-Item notes.md -ItemType File",
            "Rename-Item notes.md notes.bak",
            "Format-Hex notes.md",
        ]
        self.assertGreaterEqual(len(allowed), 40)
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                self.assertIsNone(self._shell(cmd), cmd)
        self.assertEqual(self._policy_bytes(), before)

    def test_legitimate_tool_payload_variants_remain_allowed(self):
        variants = [
            {"tool_name": "Bash", "cwd": self.root,
             "tool_input": {"command": "echo synthetic"}},
            {"tool_name": "Read", "cwd": self.root,
             "tool_input": {"file_path": os.path.join(self.root, "notes.md")}},
            {"tool_name": "WebFetch", "cwd": self.root,
             "tool_input": {"url": "https://example.invalid/docs"}},
            # Regex-shaped MCP tools can be legitimate non-file operations and
            # do not acquire a required path field merely from their name.
            {"tool_name": "mcp__pbz__status", "cwd": self.root, "tool_input": {}},
            {"tool_name": "apply_patch", "cwd": self.root,
             "tool_input": {"command": ["*** Begin Patch", "*** End Patch"]}},
        ]
        for event in variants:
            with self.subTest(tool=event["tool_name"]):
                self.assertIsNone(guard.decide(event))


class GuardMirrorWalkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "ws")
        self.mirror = self._make_workspace(self.root, "pbz-workspace")
        self.report = os.path.join(self.mirror, "X.Report")

    def _write(self, directory, name, content="{}"):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def _make_workspace(self, root, mirror_name):
        self._write(root, ".pbz/policy.json", json.dumps({"version": 1, "allow": []}))
        self._write(root, "Demo.pbip")
        mirror = os.path.join(root, mirror_name)
        os.makedirs(os.path.join(mirror, "X.Report"))
        return mirror

    def _symlink_dir(self, target, link):
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Cannot create directory symlink: {exc}")

    def test_clean_mirror(self):
        self._write(self.report, "report.json")
        self.assertFalse(guard.dir_has_denied(self.root))

    def test_abf_in_mirror(self):
        self._write(self.mirror, "model.abf")
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_pbi_cache_in_mirror(self):
        self._write(self.mirror, ".pbi/cache")
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_hardlink_in_mirror(self):
        source = self._write(os.path.dirname(self.root), "source.json")
        try:
            os.link(source, os.path.join(self.report, "report.json"))
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Cannot create hardlink: {exc}")
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_symlinked_directory_in_mirror(self):
        self._write(self.report, "report.json")
        self._symlink_dir(self.report, os.path.join(self.mirror, "linked"))
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_symlinked_mirror_root(self):
        os.rmdir(self.report)
        os.rmdir(self.mirror)
        target = os.path.join(os.path.dirname(self.root), "external")
        self._write(target, "report.json")
        self._symlink_dir(target, self.mirror)
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_symlinked_directory_as_start(self):
        self._write(self.report, "report.json")
        link = os.path.join(self.mirror, "linked")
        self._symlink_dir(self.report, link)
        self.assertTrue(guard.dir_has_denied(link))

    def test_case_variant_mirror(self):
        root2 = os.path.join(os.path.dirname(self.root), "ws2")
        mirror = self._make_workspace(root2, "Pbz-Workspace")
        self._write(mirror, "model.abf")
        self.assertTrue(guard.dir_has_denied(root2))

    def test_name_filter_excludes_abf(self):
        self._write(self.mirror, "model.abf")
        self.assertFalse(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_name_filter_does_not_exclude_denied_mirror_directory(self):
        self._write(self.report, "report.json")
        self._symlink_dir(self.report, os.path.join(self.mirror, "linked"))
        self.assertTrue(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_name_filter_does_not_exclude_symlinked_mirror_root(self):
        os.rmdir(self.report)
        os.rmdir(self.mirror)
        target = os.path.join(os.path.dirname(self.root), "external")
        self._write(target, "report.json")
        self._symlink_dir(target, self.mirror)
        self.assertTrue(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_symlinked_directory_in_mirror(self):
        self._write(self.report, "report.json")
        self._symlink_dir(self.report, os.path.join(self.mirror, "LinkedDir"))
        self.assertTrue(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_symlinked_mirror_root(self):
        root2 = os.path.join(os.path.dirname(self.root), "ws2")
        self._write(root2, ".pbz/policy.json", json.dumps({"version": 1, "allow": []}))
        self._write(root2, "Demo.pbip")
        target = os.path.join(os.path.dirname(self.root), "external2")
        self._write(target, "report.json")
        self._symlink_dir(target, os.path.join(root2, "Pbz-Workspace"))
        self.assertTrue(guard.dir_has_denied(root2, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_denied_file_outside_mirror(self):
        self._write(self.root, "Data.CSV")
        self.assertTrue(guard.dir_has_denied(self.root))

    def test_mixed_case_hardlinked_file_in_mirror(self):
        outside = os.path.join(os.path.dirname(self.root), "source.txt")
        self._write(os.path.dirname(self.root), "source.txt")
        self.assertFalse(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))
        try:
            os.link(outside, os.path.join(self.mirror, "Leaf.TXT"))
        except OSError:
            self.skipTest("hardlink creation unavailable")
        self.assertTrue(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_symlinked_file_in_mirror(self):
        self._write(self.report, "report.json")
        self.assertFalse(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))
        try:
            os.symlink(os.path.join(self.report, "report.json"),
                       os.path.join(self.mirror, "Link.TXT"))
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertTrue(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_workspace_root_policy(self):
        root2 = os.path.join(os.path.dirname(self.root), "WsMixed")
        self._write(root2, ".pbz/policy.json", json.dumps({"version": 1, "allow": []}))
        self._write(root2, "Demo.pbip")
        self._write(root2, "Demo.Report/Definition.PBIR")
        self.assertFalse(guard.dir_has_denied(root2))
        self._write(root2, "Data.CSV")
        self.assertTrue(guard.dir_has_denied(root2))

    def test_mixed_case_mirror_hardlinked_file(self):
        root2 = os.path.join(os.path.dirname(self.root), "ws3")
        self._write(root2, ".pbz/policy.json", json.dumps({"version": 1, "allow": []}))
        self._write(root2, "Demo.pbip")
        os.makedirs(os.path.join(root2, "Pbz-Workspace"))
        outside = os.path.join(os.path.dirname(self.root), "source2.txt")
        self._write(os.path.dirname(self.root), "source2.txt")
        self.assertFalse(guard.dir_has_denied(root2, name_filter=re.compile(r"\.txt$")))
        try:
            os.link(outside, os.path.join(root2, "Pbz-Workspace", "Leaf.TXT"))
        except OSError:
            self.skipTest("hardlink creation unavailable")
        self.assertTrue(guard.dir_has_denied(root2, name_filter=re.compile(r"\.txt$")))

    def test_mixed_case_policy_globs(self):
        root2 = os.path.join(os.path.dirname(self.root), "ws4")
        self._write(root2, ".pbz/policy.json",
                    json.dumps({"version": 1, "allow": ["Allowed/*"], "deny": ["Secret/*"]}))
        self._write(root2, "Demo.pbip")
        self._write(root2, "AlLoWeD/Data.CSV")
        self.assertFalse(guard.dir_has_denied(root2))
        self._write(root2, "Other/Notes.TXT")
        self.assertFalse(guard.dir_has_denied(root2))
        self._write(root2, "SeCrEt/Notes.TXT")
        self.assertTrue(guard.dir_has_denied(root2))
        root3 = os.path.join(os.path.dirname(self.root), "ws5")
        self._write(root3, ".pbz/policy.json",
                    json.dumps({"version": 1, "allow": ["allowed/*"], "deny": ["secret/*"]}))
        self._write(root3, "Demo.pbip")
        self._write(root3, "AlLoWeD/Data.CSV")
        self.assertFalse(guard.dir_has_denied(root3))
        self._write(root3, "Other/Notes.TXT")
        self.assertFalse(guard.dir_has_denied(root3))
        self._write(root3, "SeCrEt/Notes.TXT")
        self.assertTrue(guard.dir_has_denied(root3))

    def test_nested_mirror_classification(self):
        # Nested mirror segments count toward the mirror budget and are
        # scanned, but mirror-specific link classification applies only to
        # the workspace-root mirror: a hardlinked leaf nested is not denied,
        # while denied content nested is still reported.
        self._write(self.root, "sub/pbz-workspace/notes.txt")
        self.assertFalse(guard.dir_has_denied(self.root))
        self._write(self.root, "sub/pbz-workspace/model.abf")
        self.assertTrue(guard.dir_has_denied(self.root))
        os.remove(os.path.join(self.root, "sub/pbz-workspace/model.abf"))
        outside = os.path.join(os.path.dirname(self.root), "source3.txt")
        self._write(os.path.dirname(self.root), "source3.txt")
        try:
            os.link(outside, os.path.join(self.root, "sub/pbz-workspace/leaf.txt"))
        except OSError:
            self.skipTest("hardlink creation unavailable")
        self.assertFalse(guard.dir_has_denied(self.root, name_filter=re.compile(r"\.txt$")))

    def _check_budget(self, cap, *, extra_main_file=False, mirror_files=0, exceeded=False):
        # The policy and project files and the .pbz directory count toward
        # the main budget (A-guard-10). The mirror itself counts toward the
        # mirror budget alongside its files.
        os.rmdir(self.report)
        if extra_main_file:
            self._write(self.root, "notes.txt")
        for index in range(mirror_files):
            self._write(self.mirror, f"safe{index}.json")
        self._assert_budget(self.root, cap, exceeded=exceeded)

    def _assert_budget(self, directory, cap, *, exceeded=False):
        with mock.patch.object(guard, "MAX_WALK_ENTRIES", cap):
            if exceeded:
                for cap_is_deny in (True, False):
                    with self.subTest(cap=cap, cap_is_deny=cap_is_deny):
                        self.assertIs(
                            guard.dir_has_denied(directory, cap_is_deny=cap_is_deny),
                            cap_is_deny,
                        )
            else:
                for cap_is_deny in (True, False):
                    with self.subTest(cap=cap, cap_is_deny=cap_is_deny):
                        self.assertIs(
                            guard.dir_has_denied(directory, cap_is_deny=cap_is_deny),
                            False,
                        )

    def test_main_budget_exceeded(self):
        self._check_budget(3, extra_main_file=True, exceeded=True)

    def test_mirror_budget_exceeded(self):
        self._check_budget(3, mirror_files=3, exceeded=True)

    def test_main_budget_exact_boundary(self):
        self._check_budget(4, extra_main_file=True)

    def test_mirror_budget_exact_boundary(self):
        self._check_budget(3, mirror_files=2)

    def test_mirror_entries_do_not_consume_main_budget(self):
        self._check_budget(3, mirror_files=1)

    def test_nested_mirror_directories_count_toward_mirror_budget(self):
        os.rmdir(self.report)
        os.makedirs(os.path.join(self.mirror, "a", "b"))
        self._assert_budget(self.root, 3)
        self._assert_budget(self.root, 2, exceeded=True)

    def test_starting_mirror_directory_does_not_count_toward_budget(self):
        os.rmdir(self.report)
        self._write(self.mirror, "first.json")
        self._write(self.mirror, "second.json")
        self._assert_budget(self.mirror, 2)
        self._assert_budget(self.mirror, 1, exceeded=True)

    def test_nested_case_variant_mirror_counts_toward_mirror_budget(self):
        self._write(self.root, "nested/Pbz-Workspace/safe.json")
        # The two mirror directories, X.Report, and safe.json share a budget.
        self._assert_budget(self.root, 4)
        self._assert_budget(self.root, 3, exceeded=True)


class GuardHostUserinfoTests(unittest.TestCase):
    def test_host_blocked(self):
        cases = (
            ("https://user@app.powerbi.com/", True),
            ("https://user:pass@app.powerbi.com/", True),
            ("https://user:pass@app.powerbi.com:443/x", True),
            ("https://evil.com@app.powerbi.com/", True),
            (r"https://app.powerbi.com\@evil.com/", True),
            ("https:app.powerbi.com/", True),
            ("https:/app.powerbi.com", True),
            ("custom.v1:app.powerbi.com/", True),
            ("custom.v1:/app.powerbi.com/", True),
            ("https://app.powerbi.com./", True),
            ("app.powerbi.com:443", True),
            ("app.powerbi.com:443/x", True),
            ("https://app.powerbi.com:/x", True),
            ("app.powerbi.com:", True),
            ("app.powerbi.com.:443", True),
            ("app.powerbi.com:/x", True),
            ("app.powerbi.com.:/x", True),
            (r"app.powerbi.com:\x", True),
            ("user:pass@app.powerbi.com?x=1", True),
            (r"https:\\app.powerbi.com\x", True),
            (r"https:/\app.powerbi.com", True),
            (r"https://\app.powerbi.com", True),
            ("//app.powerbi.com/x", True),
            (r"\\app.powerbi.com\share", True),
            (r"https://evil.com\@app.powerbi.com/", True),
            ("mailto:bob@app.powerbi.com", True),
            ("https://app.powerbi.com@evil.com/", False),
            ("https://user@example.com/", False),
            ("example.com:443", False),
            ("example.com:/x", False),
            ("custom.v1:example.com/", False),
        )
        for in_ws in (True, False):
            for url, blocked in cases:
                with self.subTest(url=url, in_ws=in_ws):
                    self.assertIs(guard.host_blocked(url, {}, in_ws), blocked)

    def test_host_blocked_custom_sensitive_host(self):
        for url in ("intranet:443", "intranet:/x"):
            with self.subTest(url=url):
                self.assertIs(
                    guard.host_blocked(url, {"sensitive_hosts": ["intranet"]}, True),
                    True,
                )
                self.assertIs(guard.host_blocked(url, {}, True), False)


class GuardInlineDepthTests(ShellChecks, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(os.path.join(self.root, ".pbz"))
        os.makedirs(os.path.join(self.root, "pbz-workspace"))
        with open(os.path.join(self.root, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "allow": []}))
        with open(os.path.join(self.root, "Demo.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        with open(os.path.join(self.root, "data.xlsx"), "w", encoding="utf-8") as handle:
            handle.write("x")

    def _nest(self, kind, n):
        return f"python -c nest{n}-{kind}"

    def _fake_targets(self, toks):
        for tok in toks:
            if tok.startswith("nest") and "-" in tok:
                depth, kind = tok[4:].split("-", 1)
                depth = int(depth)
                if depth > 1:
                    return [], [f"python -c nest{depth - 1}-{kind}"]
                inner = "rg -n foo" if kind == "search" else "echo hello"
                return [], [inner]
        return [], []

    def _check(self, kind, n):
        with mock.patch.object(guard, "interpreter_targets", side_effect=self._fake_targets):
            return self._shell(self._nest(kind, n))

    def test_double_and_triple_nested_search_denied(self):
        for n in (2, 3):
            with self.subTest(n=n):
                self.assertEqual(self._check("search", n), "search")

    def test_benign_double_and_triple_nested_allowed(self):
        for n in (2, 3):
            with self.subTest(n=n):
                self.assertIsNone(self._check("benign", n))

    def test_quadruple_nested_inline_denied(self):
        self.assertEqual(self._check("benign", 4), "script")

    def test_max_inline_depth_constant(self):
        self.assertEqual(getattr(guard, "MAX_INLINE_DEPTH", None), 3)


class GuardByteCapTests(ShellChecks, unittest.TestCase):
    cap = 64

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(os.path.join(self.root, ".pbz"))
        self.policy_path = os.path.join(self.root, ".pbz", "policy.json")
        self.policy = json.dumps({"version": 1, "allow": []}).encode("utf-8")
        self._write(self.policy_path, self.policy)
        self._write(os.path.join(self.root, "Demo.pbip"), b"{}")

    def _write(self, path, data):
        with open(path, "wb") as handle:
            handle.write(data)

    def _check_script(self, data):
        self._write(os.path.join(self.root, "script.py"), data)
        with mock.patch.object(guard, "MAX_SCRIPT_BYTES", self.cap, create=True):
            return self._shell("python script.py")

    def _read_policy(self, data):
        self._write(self.policy_path, data)
        with mock.patch.object(guard, "MAX_POLICY_BYTES", self.cap, create=True):
            return guard.read_policy_file(self.root)

    def _read_stdin(self, stdin):
        with mock.patch.object(guard, "MAX_STDIN_BYTES", self.cap, create=True):
            with mock.patch.object(sys, "stdin", stdin):
                return guard._stdin_text()

    def _binary_stdin(self, data):
        return mock.Mock(buffer=io.BytesIO(data))

    def _text_stdin(self, data):
        stdin = mock.Mock(spec=["read"])
        stdin.read.side_effect = lambda n=-1: data if n == -1 else data[:n]
        return stdin

    def test_script_exact_cap_accepted(self):
        self.assertIsNone(self._check_script(b"print(1)\n".ljust(self.cap)))

    def test_script_one_byte_over_after_getsize_refused(self):
        with mock.patch.object(guard.os.path, "getsize", return_value=1):
            self.assertEqual(self._check_script(b"print(1)\n".ljust(self.cap + 1)), "error")

    def test_script_multibyte_over_after_getsize_refused(self):
        script = "# " + "é" * (self.cap // 2) + "\n"
        with mock.patch.object(guard.os.path, "getsize", return_value=1):
            self.assertEqual(self._check_script(script.encode("utf-8")), "error")

    def test_policy_exact_cap_accepted(self):
        policy = self._read_policy(self.policy.ljust(self.cap))
        self.assertEqual(policy["version"], 1)
        self.assertNotIn("_pbz_lockdown", policy)

    def test_policy_one_byte_over_locks_down(self):
        policy = self._read_policy(self.policy.ljust(self.cap + 1))
        self.assertIs(policy.get("_pbz_lockdown"), True)

    def test_policy_multibyte_over_locks_down(self):
        policy = json.dumps({"version": 1, "allow": [], "é" * 20: ""}, ensure_ascii=False)
        self.assertIs(self._read_policy(policy.encode("utf-8")).get("_pbz_lockdown"), True)

    def test_binary_stdin_exact_cap_parses(self):
        raw = self._read_stdin(self._binary_stdin(b"{}".ljust(self.cap)))
        self.assertEqual(json.loads(raw), {})

    def test_binary_stdin_one_byte_over_raises(self):
        with self.assertRaises(ValueError):
            self._read_stdin(self._binary_stdin(b"{}".ljust(self.cap + 1)))

    def test_binary_stdin_under_cap_parses(self):
        self.assertEqual(json.loads(self._read_stdin(self._binary_stdin(b"{}"))), {})

    def test_text_stdin_exact_cap_accepted(self):
        data = "{}".ljust(self.cap)
        self.assertEqual(self._read_stdin(self._text_stdin(data)), data)

    def test_text_stdin_one_character_over_raises(self):
        with self.assertRaises(ValueError):
            self._read_stdin(self._text_stdin("{}".ljust(self.cap + 1)))

    def test_text_stdin_multibyte_over_raises(self):
        data = json.dumps("é" * (self.cap // 2), ensure_ascii=False)
        with self.assertRaises(ValueError):
            self._read_stdin(self._text_stdin(data))

    def test_main_denies_oversized_binary_stdin(self):
        event = json.dumps({
            "hook_event_name": "PreToolUse",
            "cwd": self.root,
            "tool_name": "Bash",
            "tool_input": {"command": "echo hi"},
        }).encode("utf-8")
        cap = len(event) + self.cap
        stdin = self._binary_stdin(event.ljust(cap + 1))
        with (
            mock.patch.object(guard, "MAX_STDIN_BYTES", cap, create=True),
            mock.patch.object(sys, "stdin", stdin),
            mock.patch.object(sys, "argv", ["guard.py"]),
            mock.patch.object(sys, "stdout", io.StringIO()) as stdout,
        ):
            self.assertEqual(guard.main(), 1)
            self.assertIn("deny", stdout.getvalue())

    def test_max_script_bytes_constant(self):
        self.assertEqual(getattr(guard, "MAX_SCRIPT_BYTES", None), 2_000_000)

    def test_max_policy_bytes_constant(self):
        self.assertEqual(getattr(guard, "MAX_POLICY_BYTES", None), 1_000_000)

    def test_max_stdin_bytes_constant(self):
        self.assertEqual(getattr(guard, "MAX_STDIN_BYTES", None), 32_000_000)


class GuardLogEscapeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.log_dir = os.path.join(self.root, ".pbz", "logs")
        self.log_path = os.path.join(self.log_dir, "guard.log")
        os.makedirs(self.log_dir)

    def _read(self, path):
        with open(path, encoding="utf-8", newline="") as handle:
            return handle.read()

    def test_log_escapes_fields(self):
        guard.log(
            self.root, "ag\rent", "tab\tnewline\nseparator\u2028literal\\t",
            "deny\x01\x7f\x85\u2029",
        )

        lines = self._read(self.log_path).splitlines()
        self.assertEqual(len(lines), 1)
        fields = lines[0].split("\t")
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[1], r"ag\rent")
        self.assertEqual(fields[2], r"tab\tnewline\nseparator\u2028literal\\t")
        self.assertRegex(
            fields[3],
            r"\Adeny\\(?:x01|u0001)\\(?:x7[fF]|u007[fF])\\(?:x85|u0085)\\u2029\Z",
        )

    def test_log_refuses_hardlink(self):
        with open(self.log_path, "w", encoding="utf-8", newline="") as handle:
            handle.write("original\n")
        linked_path = os.path.join(self.root, "linked.log")
        try:
            os.link(self.log_path, linked_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"hardlink unavailable: {exc}")

        guard.log(self.root, "agent", "tool", "deny")

        self.assertEqual(self._read(self.log_path), "original\n")
        self.assertEqual(self._read(linked_path), "original\n")

    def test_log_returns_without_opening_fifo(self):
        if os.name != "posix" or not hasattr(os, "mkfifo"):
            self.skipTest("FIFO creation unavailable")
        try:
            os.mkfifo(self.log_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"FIFO creation failed: {exc}")

        errors = []
        fd = os.open(self.log_path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)

        def run_log():
            try:
                guard.log(self.root, "agent", "tool", "deny")
            except BaseException as exc:  # propagated to the test below
                errors.append(exc)

        thread = threading.Thread(target=run_log, daemon=True)
        thread.start()
        thread.join(5)

        self.assertFalse(thread.is_alive(), "guard.log blocked on a FIFO")
        self.assertEqual(errors, [])
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.log_path).st_mode))
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            data = b""
        self.assertEqual(data, b"")

    def test_log_returns_on_fifo_without_reader(self):
        if os.name != "posix" or not hasattr(os, "mkfifo"):
            self.skipTest("FIFO creation unavailable")
        try:
            os.mkfifo(self.log_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"FIFO creation failed: {exc}")

        errors = []

        def run_log():
            try:
                guard.log(self.root, "agent", "tool", "deny")
            except BaseException as exc:  # propagated to the test below
                errors.append(exc)

        thread = threading.Thread(target=run_log, daemon=True)
        thread.start()
        thread.join(5)

        self.assertFalse(thread.is_alive(), "guard.log blocked on a FIFO")
        self.assertEqual(errors, [])
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.log_path).st_mode))

    def test_log_appends_normal_records(self):
        guard.log(self.root, "agent", "tool", "allow")

        lines = self._read(self.log_path).splitlines()
        self.assertEqual(len(lines), 1)
        timestamp, *fields = lines[0].split("\t")
        self.assertRegex(timestamp, r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\Z")
        self.assertEqual(fields, ["agent", "tool", "allow"])

        guard.log(self.root, "other agent", "other tool", "deny")

        appended = self._read(self.log_path).splitlines()
        self.assertEqual(len(appended), 2)
        self.assertEqual(appended[0], lines[0])
        timestamp, *fields = appended[1].split("\t")
        self.assertRegex(timestamp, r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\Z")
        self.assertEqual(fields, ["other agent", "other tool", "deny"])

    def test_log_refuses_symlink(self):
        target = os.path.join(self.root, "target.log")
        with open(target, "w", encoding="utf-8", newline="") as handle:
            handle.write("original\n")
        try:
            os.symlink(target, self.log_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink unavailable: {exc}")

        guard.log(self.root, "agent", "tool", "deny")

        self.assertEqual(self._read(target), "original\n")


class PolicyIntegrityWitnessTests(unittest.TestCase):
    def test_allow_list_asserts_exact_policy_bytes(self):
        source = inspect.getsource(GuardFalsePositives.test_allow_list)
        self.assertIn("_policy_bytes", source)
        self.assertIn("assertEqual", source)

        inner = GuardFalsePositives("test_allow_list")
        inner.setUp()
        self.addCleanup(inner.doCleanups)
        policy = os.path.join(inner.root, ".pbz", "policy.json")
        with open(policy, "rb") as handle:
            self.assertEqual(inner._policy_bytes(), handle.read())


if __name__ == "__main__":
    unittest.main()
