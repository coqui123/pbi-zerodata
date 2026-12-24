"""Round 18 Item 5: legitimate commands stay allowed. Run: python tests/test_guard_false_positives.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
from pbz import guard  # noqa: E402


class GuardFalsePositives(unittest.TestCase):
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

    def test_allow_list(self):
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
                if hasattr(guard, "_reset"):
                    guard._reset()
                self.assertIsNone(guard.check_shell(cmd, self.root), cmd)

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


if __name__ == "__main__":
    unittest.main()
