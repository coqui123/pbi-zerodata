"""Round 18 Item 4. Run: python tests/test_guard_tree_operations.py
"""
from __future__ import annotations

import inspect
import json
import ntpath
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
from pbz import guard  # noqa: E402


def _has_drive_letter(root):
    """True only for a drive-letter root; UNC and POSIX roots are False."""
    return re.fullmatch(r"[A-Za-z]:", ntpath.splitdrive(root)[0] or "") is not None


class GuardTreeOperations(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(os.path.join(self.root, ".pbz"))
        with open(os.path.join(self.root, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        with open(os.path.join(self.root, "Demo.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")

    def _shell(self, cmd, cwd=None):
        if hasattr(guard, "_reset"):
            guard._reset()
        else:
            guard._ROOT.clear()
            guard._SYN.clear()
            guard._POL.clear()
        return guard.check_shell(cmd, self.root if cwd is None else cwd)

    def _require_drive_letter(self):
        if not _has_drive_letter(self.root):
            self.skipTest("requires a Windows drive-letter workspace root")

    def test_recursive_pbz_copy_and_root_delete_denied(self):
        self.assertEqual(self._shell("Copy-Item -Recurse .pbz ..\\backup"), "policy")
        self.assertEqual(self._shell("Copy-Item . ..\\backup -Recurse"), "policy")
        self.assertEqual(self._shell("Move-Item -Recurse .pbz ..\\old"), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse ."), "policy")
        self.assertEqual(self._shell("Remove-Item * -Recurse"), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse .\\*"), "policy")
        self.assertEqual(self._shell("rm -rf ."), "policy")
        self.assertEqual(self._shell("rm -fr ."), "policy")

    def test_drive_root_delete_denied(self):
        self._require_drive_letter()
        drive = ntpath.splitdrive(self.root)[0][0].upper()
        self.assertEqual(self._shell(f"Remove-Item {drive}:\\ -Recurse"), "policy")
        self.assertEqual(self._shell(f"Remove-Item {drive}:\\* -Recurse"), "policy")
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        self.assertEqual(self._shell("Remove-Item -Recurse /", child), "policy")
        rooted = "/" + self.root.split(":", 1)[1].replace("\\", "/").lstrip("/")
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {rooted}", child), "policy")
        drive = os.path.splitdrive(self.root)[0][0].lower()
        self.assertEqual(self._shell(f"rm -rf /{drive}{rooted}", child), "policy")
        self.assertEqual(self._shell(f"Move-Item {self.root} {os.path.join(os.path.dirname(self.root), 'ws-old')}"), "policy")
        self.assertEqual(self._shell(f"robocopy {self.root} C:\\empty /MIR"), "policy")
        parent = os.path.dirname(self.root)
        self.assertEqual(self._shell(f"Remove-Item -Recurse {parent}"), "policy")
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        self.assertEqual(self._shell("Remove-Item -Recurse ..", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse .. ..\\backup", child), "policy")
        sibling = os.path.join(parent, "workspace-old")
        self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /MIR"))

    def test_subtree_remove_allowed(self):
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules"), exist_ok=True)
        self.assertIsNone(self._shell("Remove-Item pbz-workspace\\node_modules\\pkg"))

    def test_msys_drive_root_forms(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        drive = os.path.splitdrive(self.root)[0][0].lower()
        self.assertEqual(self._shell(f"rm -rf /{drive}/", child), "policy")
        self.assertEqual(self._shell(f"rm -rf /{drive}", child), "policy")
        self.assertEqual(self._shell(f"rm -rf /{drive}/ notes", self.root), "policy")
        top = self.root.split(":", 1)[1].lstrip("\\").split("\\")[0]
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force /{top}", child), "policy")
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules", "pkg"), exist_ok=True)
        self.assertEqual(self._shell(f"rd -Recurse -Force /{top}", child), "policy")
        self.assertEqual(self._shell(f"del -Recurse /{top}", child), "policy")
        self.assertEqual(self._shell(f"move /{top} D:\\x", child), "policy")
        self.assertEqual(self._shell(f"rd /s -x /{drive}", child), "policy")
        self.assertEqual(self._shell(f"rd /s -x /{drive}/", child), "policy")
        self.assertEqual(self._shell(f"del /s -x /{drive}", child), "policy")
        self.assertEqual(self._shell(f"rd /s -x /{drive}"), "policy")
        self.assertEqual(self._shell(f"rd /s -x /{drive}/"), "policy")
        self.assertEqual(self._shell(f"del /s -x /{drive}"), "policy")

    def test_recursive_long_option_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        self.assertEqual(self._shell("rm --recursive ."), "policy")
        self.assertEqual(self._shell("cp --recursive . C:\\empty"), "policy")
        self.assertIsNone(self._shell("rd /s /q sub"))
        self.assertIsNone(self._shell("del /s /q sub\\file.txt"))
        self.assertEqual(self._shell("cp -a . ..\\backup"), "policy")
        self.assertEqual(self._shell("cp --archive . ..\\backup"), "policy")
        self.assertEqual(self._shell("cp -a .. ..\\backup", child), "policy")
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules", "pkg"), exist_ok=True)
        self.assertIsNone(self._shell("cp -a pbz-workspace\\node_modules\\pkg C:\\empty"))
        self.assertEqual(self._shell("Remove-Item -Recurse -Force -LiteralPath:..", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse -Path:.. -Destination:D:\\out", child), "policy")
        self.assertEqual(self._shell("Move-Item -LiteralPath:.. -Destination:D:\\out", child), "policy")
        self.assertIsNone(self._shell("Remove-Item -Recurse pbz-workspace\\node_modules\\pkg"))
        self.assertIsNone(self._shell("Remove-Item -Recurse sub\\node_modules", child))

    def test_wildcard_and_ancestor_patterns(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        parent = os.path.dirname(self.root)
        prefix = os.path.basename(self.root)[:1]
        self.assertEqual(self._shell(f"Remove-Item -Recurse {os.path.join(parent, prefix + '*')}"), "policy")
        self.assertIsNone(self._shell(f"Remove-Item -Recurse {os.path.join(parent, 'workspace-old*')}"))
        drive_root, tail = os.path.splitdrive(self.root)
        parts = [part for part in tail.split("\\") if part]
        if len(parts) >= 2:
            ancestor = parts[-2]
            pattern = ancestor[:-1] + "?"
            self.assertEqual(
                self._shell("Remove-Item -Recurse -Force " + os.path.join(drive_root + "\\", *parts[:-2], pattern)),
                "policy")
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules", "pkg"), exist_ok=True)
        name = os.path.basename(self.root)
        bracket = name[:1] + "[" + name[1:] + "]"
        self.assertEqual(self._shell("Remove-Item -Recurse " + os.path.join(parent, bracket)), "policy")
        self.assertEqual(self._shell("Move-Item .pb? ..\\x"), "policy")
        self.assertEqual(self._shell("move .pb* D:\\x"), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse .pb[z] D:\\out"), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse -Force .pb*"), "policy")
        self.assertEqual(self._shell("rd /s /q .pb?"), "policy")
        self.assertIsNone(self._shell("Copy-Item .pbzignore D:\\out"))
        self.assertEqual(self._shell("Remove-Item -Recurse -Force ..,x", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse ..,x D:\\out", child), "policy")
        self.assertIsNone(self._shell("Remove-Item -Recurse a,b", child))
        self.assertEqual(self._shell("Remove-Item '.pb[z]\\policy.jso[n]'"), "policy")
        self.assertEqual(self._shell("del .pb?\\*.json"), "policy")
        self.assertIsNone(self._shell("rm sub/*.json"))
        self.assertEqual(self._shell("rd /s/q -x ..", child), "policy")

    def test_robocopy_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        parent = os.path.dirname(self.root)
        sibling = os.path.join(parent, "workspace-old")
        self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /MIR"))
        self.assertEqual(self._shell("robocopy C:\\empty . /PURGE"), "policy")
        self.assertEqual(self._shell("robocopy C:\\empty .. /PURGE", child), "policy")
        self.assertEqual(self._shell("robocopy C:\\empty . /E /PURGE"), "policy")
        self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /PURGE"))
        self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /E /PURGE"))

    def test_brace_expansion_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules", "pkg"), exist_ok=True)
        self.assertEqual(self._shell("rm -rf ..{,}", child), "policy")
        self.assertEqual(self._shell("rm -rf {..,x}", child), "policy")
        self.assertIsNone(self._shell("rm -rf {a,b}", child))
        self.assertEqual(self._shell("rm -rf ..{,}{,}", child), "policy")
        self.assertEqual(self._shell("rm -rf {..,x}{,}", child), "policy")
        self.assertEqual(self._shell("rm -rf {.,a}{.,b}", child), "policy")
        self.assertEqual(self._shell("rm -rf {{..,x},y}", child), "policy")
        self.assertIsNone(self._shell("rm -rf {a,b}{c,d}", child))
        self.assertEqual(self._shell("rm -rf {a,b", child), "policy")
        self.assertIsNone(self._shell("rm -rf {notes}", child))
        self.assertEqual(self._shell("rm -rf {../../ws,{x}}", child), "policy")
        self.assertEqual(self._shell("rm -rf {{x},..}", child), "policy")
        self.assertEqual(self._shell("cp -a {{x},..} D:\\out", child), "policy")
        self.assertEqual(self._shell("mv {{x},..} D:\\out", child), "policy")
        self.assertEqual(self._shell("rm -rf .p{bz,unused}"), "policy")
        self.assertEqual(self._shell("rm -rf .pb{z,}"), "policy")
        self.assertEqual(self._shell("mv {.pbz,x} D:\\x"), "policy")
        self.assertEqual(self._shell("cp -r {.pbz,x} D:\\out"), "policy")
        self.assertEqual(self._shell("cp -a .p{bz,unused} ..\\archive"), "policy")

    def test_escape_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        os.makedirs(os.path.join(self.root, "pbz-workspace", "node_modules", "pkg"), exist_ok=True)
        self.assertEqual(self._shell("Remove-Item -Recurse .`.", child), "policy")
        self.assertEqual(self._shell('Remove-Item -Recurse ".`."', child), "policy")
        self.assertEqual(self._shell("rd /s /q .^.", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse .`. D:\\out", child), "policy")

    def test_dotted_workspace_and_parent_forms(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        parent = os.path.dirname(self.root)
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {self.root}.", child), "policy")
        self.assertEqual(self._shell(f"Copy-Item -Recurse {self.root}. D:\\out", child), "policy")
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {parent}.", child), "policy")
        self.assertIsNone(self._shell("Remove-Item -Recurse " + os.path.join(parent, "workspace-old.")))

    def test_home_and_environment_expansion(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        parent = os.path.dirname(self.root)
        with mock.patch.dict(os.environ, {"HOME": parent, "USERPROFILE": parent}):
            self.assertEqual(self._shell("rm -rf ~", child), "policy")
            self.assertEqual(self._shell("Remove-Item -Recurse -Force ~", child), "policy")
            self.assertEqual(self._shell("rm -rf ~/*", child), "policy")
            self.assertEqual(self._shell("cp -r ~ D:\\x", child), "policy")
            self.assertIsNone(self._shell("rm -rf ~/workspace-old", child))
            self.assertEqual(self._shell("rm -rf $HOME", child), "policy")
            self.assertEqual(self._shell("Remove-Item -Recurse $env:USERPROFILE", child), "policy")
            self.assertEqual(self._shell("rm -rf %USERPROFILE%", child), "policy")
        with mock.patch.dict(os.environ):
            os.environ.pop("CD", None)
            self.assertEqual(self._shell("rd /s /q %CD%"), "policy")
            self.assertEqual(self._shell("rd /s /q %CD%\\..", child), "policy")
            self.assertEqual(self._shell("Remove-Item -Recurse !CD!", child), "policy")
        ancestor = os.path.dirname(self.root)
        if os.name == "nt":
            import ctypes
            buf = ctypes.create_unicode_buffer(32768)
            n = ctypes.windll.kernel32.GetShortPathNameW(ancestor, buf, len(buf))
            if n > 0:
                ancestor = buf.value
        self.assertEqual(self._shell(f'rm -rf "{ancestor}"', child), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse sub\\pkg~1", child), "policy")
        self.assertEqual(self._shell("TMP=..; rm -rf $TMP", child), "policy")
        self.assertEqual(self._shell('export APPDATA=..; rm -rf "$APPDATA"', child), "policy")
        self.assertEqual(self._shell("rm -rf $PWD/..", child), "policy")
        self.assertEqual(self._shell("HOME=..; rm -rf ~", child), "policy")
        self.assertIsNone(self._shell("rm -rf build", child))

    def test_powershell_subexpression_and_drive_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        drive = os.path.splitdrive(self.root)[0]
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {drive}..", child), "policy")
        self.assertEqual(self._shell(f"rd /s /q {drive}..", child), "policy")
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {drive}..\\..", child), "policy")
        self.assertEqual(self._shell(f"rd /s /q {drive}.", self.root), "policy")
        self.assertEqual(self._shell(f"Remove-Item -Recurse -Force {drive}.pbz"), "policy")
        self.assertIsNone(self._shell(f"Remove-Item -Recurse {drive}sub\\node_modules", child))
        self.assertEqual(self._shell("Remove-Item -Recurse -Force (Split-Path (Get-Location))", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse (Resolve-Path ..) D:\\x", child), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse (Get-Location).Path"), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse [IO.Path]::GetFullPath('..')", child), "policy")
        self.assertEqual(self._shell("New-PSDrive -Name ws -PSProvider FileSystem -Root ..; Remove-Item -Recurse ws:\\", child), "policy")
        self.assertEqual(self._shell("Remove-Item -Recurse ws:", child), "policy")
        self.assertEqual(self._shell("Copy-Item -Recurse ws:\\ D:\\out", child), "policy")
        self.assertEqual(self._shell("rd /s /q W:\\", child), "policy")
        self.assertIsNone(self._shell("Copy-Item -Recurse sub D:\\out", child))

    def test_recursive_flag_and_glob_delete_forms(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        self.assertEqual(self._shell("Copy-Item -Rec:$true .. D:\\out", child), "policy")
        self.assertIsNone(self._shell("Copy-Item -Rec:$true sub\\notes D:\\out", child))
        self.assertEqual(self._shell("del /f/s/q -x *"), "policy")
        self.assertEqual(self._shell("rd /s/q ..", child), "policy")
        self.assertEqual(self._shell(f"RD /S/Q {self.root}", child), "policy")
        self.assertEqual(self._shell("del /f/s/q *"), "policy")
        self.assertIsNone(self._shell("rd /s/q sub", child))
        self.assertEqual(self._shell("del /s /q p*"), "policy")
        self.assertEqual(self._shell("del /s /q pol*.json"), "policy")
        self.assertEqual(self._shell("del /s /q policy.*"), "policy")
        self.assertEqual(self._shell("erase /s /q p*"), "policy")
        self.assertEqual(self._shell("del /s /q ..\\p*", child), "policy")
        self.assertIsNone(self._shell("del /s /q *.txt", child))
        self.assertIsNone(self._shell("del /s /q sub\\*.txt", child))
        self.assertIsNone(self._shell("Remove-Item -Recurse sub\\node_modules", child))

    def test_wildcard_bracket_forms(self):
        self._require_drive_letter()
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        parent = os.path.dirname(self.root)
        base = os.path.basename(self.root)
        wild = os.path.join(parent, base[:-1] + "[" + base[-1] + "]")
        self.assertEqual(self._shell(f"Copy-Item -Recurse {wild}\\* D:\\out", child), "policy")
        self.assertEqual(self._shell(f"Remove-Item -Recurse {wild}\\*", child), "policy")
        self.assertIsNone(self._shell(f"Copy-Item -Recurse {os.path.join(parent, 'workspace-ol[d]')}\\* D:\\out", child))
        self.assertIsNone(self._shell(f"Copy-Item -Recurse {os.path.join(wild, 'node_modules')} D:\\out", child))

    def test_move_and_brace_range_forms(self):
        child = os.path.join(self.root, "sub")
        os.makedirs(child, exist_ok=True)
        self.assertEqual(self._shell("cp -a ..{,}{,} D:\\out", child), "policy")
        self.assertEqual(self._shell("mv {..,x}{,} D:\\out", child), "policy")
        self.assertEqual(self._shell("Move-Item * ..\\bak"), "policy")
        self.assertEqual(self._shell("Move-Item .\\* D:\\x"), "policy")
        self.assertEqual(self._shell("Move-Item ..\\* D:\\x", child), "policy")
        self.assertIsNone(self._shell("Move-Item notes.md notes2.md"))
        self.assertIsNone(self._shell("Move-Item sub\\* ..\\ws-old\\"))
        self.assertEqual(self._shell("rm -rf .pb{z..z}"), "policy")
        self.assertEqual(self._shell("cp -r .pb{z..z} backup"), "policy")
        self.assertEqual(self._shell("mv .pb{z..z} backup"), "policy")
        self.assertEqual(self._shell("printf x | tee .pb{z..z}/polic{y..y}.json"), "policy")
        self.assertEqual(self._shell("rm -rf ../../w{s..s}", child), "policy")
        self.assertIsNone(self._shell("rm -rf {notes}"))

    def test_existing_short_prefix_is_not_a_policy_name(self):
        """An 8.3 profile directory (`RUNNER~1`) is not `.pbz`. A missing `pkg~1` still is refused."""
        import ctypes
        if not hasattr(ctypes, "windll"):
            self.skipTest("requires Windows ctypes.windll for 8.3 short names")
        parent = tempfile.mkdtemp(prefix="longname_workspace_")
        self.addCleanup(lambda: __import__("shutil").rmtree(parent, ignore_errors=True))
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetShortPathNameW(parent, buf, len(buf))
        if n <= 0 or os.path.normcase(buf.value) == os.path.normcase(parent):
            self.skipTest("8.3 short names are unavailable")
        root = os.path.join(buf.value, "ws")
        os.makedirs(os.path.join(root, ".pbz"))
        with open(os.path.join(root, ".pbz", "policy.json"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1}))
        with open(os.path.join(root, "Demo.pbip"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        sibling = os.path.join(os.path.dirname(root), "workspace-old")
        self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /MIR", root))
        self.assertIsNone(self._shell(
            "Remove-Item -Recurse " + os.path.join(os.path.dirname(root), "workspace-old."), root))
        self.assertEqual(self._shell("Remove-Item -Recurse sub\\pkg~1", root), "policy")

    def test_existing_short_prefix_resets_before_each_shell_check(self):
        import ctypes

        def get_short_path(_path, buffer, _size):
            buffer.value = os.path.join(self.root, "LONGNA~1")
            return len(buffer.value)

        calls = mock.Mock()
        calls.check_shell.side_effect = [None, None, "policy"]
        windows_api = mock.Mock()
        windows_api.kernel32.GetShortPathNameW.side_effect = get_short_path
        with (
            mock.patch.object(ctypes, "windll", windows_api, create=True),
            mock.patch.object(guard, "_reset", calls.reset, create=True),
            mock.patch.object(guard, "check_shell", calls.check_shell),
        ):
            self.test_existing_short_prefix_is_not_a_policy_name()

        self.assertEqual(
            [call[0] for call in calls.mock_calls],
            ["reset", "check_shell"] * 3,
        )


class WindowsPrerequisiteProbeTests(unittest.TestCase):
    """T28-1: Windows-only guard cases skip explicitly without a drive."""

    GATED = (
        "test_drive_root_delete_denied",
        "test_msys_drive_root_forms",
        "test_dotted_workspace_and_parent_forms",
        "test_home_and_environment_expansion",
        "test_recursive_flag_and_glob_delete_forms",
        "test_wildcard_and_ancestor_patterns",
        "test_wildcard_bracket_forms",
    )

    def test_drive_letter_predicate_is_platform_independent(self):
        self.assertTrue(_has_drive_letter("C:\\ws"))
        self.assertFalse(_has_drive_letter("\\\\server\\share\\ws"))
        self.assertFalse(_has_drive_letter("/tmp/ws"))

    def test_gated_methods_skip_without_drive_letter(self):
        probe = GuardTreeOperations("test_subtree_remove_allowed")
        probe.setUp()
        self.addCleanup(probe.doCleanups)
        if _has_drive_letter(probe.root):
            for name in self.GATED:
                self.assertTrue(hasattr(GuardTreeOperations, name), name)
            return
        for name in self.GATED:
            case = GuardTreeOperations(name)
            case.setUp()
            try:
                with self.assertRaises(unittest.SkipTest, msg=name):
                    getattr(case, name)()
            finally:
                case.doCleanups()
        # The short-prefix case gates on ctypes.windll alone, not on a
        # drive letter: it skips only when windll is absent.
        import ctypes
        if not hasattr(ctypes, "windll"):
            case = GuardTreeOperations("test_existing_short_prefix_is_not_a_policy_name")
            case.setUp()
            try:
                with self.assertRaises(unittest.SkipTest):
                    case.test_existing_short_prefix_is_not_a_policy_name()
            finally:
                case.doCleanups()

    def test_host_independent_method_runs_without_drive(self):
        case = GuardTreeOperations("test_recursive_pbz_copy_and_root_delete_denied")
        result = unittest.TestResult()
        case.run(result)
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        self.assertEqual(result.skipped, [])


class DriveLiteralProbeTests(unittest.TestCase):
    """T28-2: drive literals derive from the workspace, not hardcoded."""

    def test_no_hardcoded_drive_root_literals(self):
        import ast
        with open(os.path.abspath(__file__), encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source)
        segments = [ast.get_source_segment(source, node)
                    for node in ast.walk(tree)
                    if isinstance(node, ast.ClassDef) and node.name in (
                        "DriveLiteralProbeTests", "WindowsPrerequisiteProbeTests")]
        for segment in segments:
            source = source.replace(segment, "", 1)
        banned = ("Remove-Item " + "C:", "rd /s -x " + "/c", "del /s -x " + "/c")
        for literal in banned:
            self.assertNotIn(literal, source)
        self.assertNotIn("expand" + "user", source)


class TreeDedupWitnessTests(unittest.TestCase):
    def _source_without_witnesses(self):
        with open(__file__, encoding="utf-8") as handle:
            return handle.read().split("\nclass TreeDedupWitnessTests(", 1)[0]

    def test_duplicate_tree_cases_and_child_creation_deduped(self):
        source = self._source_without_witnesses()
        robocopy = r'self.assertIsNone(self._shell(f"robocopy {sibling} C:\\empty /MIR"))'
        remove = r'self.assertIsNone(self._shell("Remove-Item -Recurse sub\\node_modules", child))'
        self.assertEqual(source.count(robocopy), 1)
        self.assertEqual(source.count(remove), 1)
        drive_source = inspect.getsource(GuardTreeOperations.test_drive_root_delete_denied)
        self.assertEqual(drive_source.count('child = os.path.join(self.root, "sub")'), 1)
        integrity_source = inspect.getsource(
            GuardTreeOperations.test_recursive_pbz_copy_and_root_delete_denied
        )
        self.assertIn("_policy_bytes", integrity_source)
        self.assertIn("assertEqual", integrity_source)

    def test_distinct_same_literal_cases_retained_green_guard(self):
        source = self._source_without_witnesses()
        self.assertEqual(source.count('"rm -rf {notes}"'), 2)
        self.assertEqual(source.count(r'"Remove-Item -Recurse sub\\pkg~1"'), 2)


if __name__ == "__main__":
    unittest.main()
