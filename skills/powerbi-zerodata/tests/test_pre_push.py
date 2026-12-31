"""Tests for CI-7 Option A: git pre-push hook advisory scope and working-tree status."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


_MOCK_RUNNER = (
    "import json, os\n"
    "from pathlib import Path\n"
    "print('MOCK_OFFLINE_RAN')\n"
    "path = os.environ.get('PBZ_TEST_HOOK_RECORD')\n"
    "if path:\n"
    "    with open(path, 'a', encoding='utf-8') as log:\n"
    "        print(json.dumps({'event': 'runner',\n"
    "                          'marker': Path('engine/bin/.pbz-test-build-marker').exists()}), file=log)\n"
)


def _clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Scrub ambient GIT_* variables and global git config so tests are strictly isolated."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if extra:
        env.update(extra)
    return env


# Run by each sh launcher stub before it acts: appends {"event": "launcher", "argv": [name, *args]}
# as one JSON line to $PBZ_TEST_LAUNCHER_LOG, and does nothing when that variable is unset.
_LAUNCHER_RECORDER = (
    'import json, os, sys\n'
    'path = os.environ.get("PBZ_TEST_LAUNCHER_LOG")\n'
    'if path:\n'
    '    with open(path, "a", encoding="utf-8") as log:\n'
    '        print(json.dumps({"event": "launcher", "argv": sys.argv[1:]}), file=log)\n'
)

# Run by the sh dotnet stub before it acts, preserving the original argument boundaries.
_DOTNET_RECORDER = (
    'import json, os, sys\n'
    'path = os.environ.get("PBZ_TEST_HOOK_RECORD")\n'
    'if path:\n'
    '    with open(path, "a", encoding="utf-8") as log:\n'
    '        print(json.dumps({"event": "dotnet", "argv": sys.argv[1:],\n'
    '                          "cwd": os.path.realpath(os.getcwd()),\n'
    '                          "PYTHONIOENCODING": os.environ.get("PYTHONIOENCODING")}), file=log)\n'
)


def _sh_quote(text: str) -> str:
    """Single-quote text for POSIX sh, escaping embedded single quotes."""
    return "'" + text.replace("'", "'\\''") + "'"


def _write_sh_stub(path: Path, body: str) -> None:
    """Write an executable sh stub with LF endings, since Windows text mode would add CRs."""
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="")
    os.chmod(path, 0o755)


def _write_cmd_stub(path: Path, body: str) -> None:
    """Write a Windows batch stub with the CRLF endings cmd labels need."""
    path.write_text(body, encoding="utf-8", newline="\r\n")


def _write_git_stubs(stub_dir: Path, git_exe: str) -> None:
    """Forward the hook's git calls to the git the test process resolved."""
    _write_sh_stub(stub_dir / "git", f'exec {_sh_quote(Path(git_exe).as_posix())} "$@"\n')
    _write_cmd_stub(stub_dir / "git.cmd", f'@"{git_exe}" %*\n')


def _write_dotnet_stubs(stub_dir: Path, exit_code: int) -> None:
    """Print DOTNET_PUBLISH_RAN, record the sh invocation, and create a build marker only on success."""
    python_sh = _sh_quote(Path(sys.executable).as_posix())
    sh_run = f'echo DOTNET_PUBLISH_RAN\n{python_sh} -c {_sh_quote(_DOTNET_RECORDER)} "$@"\n'
    cmd_run = "@echo off\necho DOTNET_PUBLISH_RAN\n"
    if exit_code == 0:
        # Use Python for directory creation because the controlled PATH has no mkdir.
        marker_code = (
            'from pathlib import Path; '
            'marker = Path("engine/bin/.pbz-test-build-marker"); '
            'marker.parent.mkdir(parents=True, exist_ok=True); marker.touch()'
        )
        sh_run += f'{python_sh} -c {_sh_quote(marker_code)}\n'
        cmd_run += (
            'if not exist "engine\\bin" mkdir "engine\\bin"\n'
            'type nul > "engine\\bin\\.pbz-test-build-marker"\n'
        )
    _write_sh_stub(stub_dir / "dotnet", sh_run + f"exit {exit_code}\n")
    _write_cmd_stub(stub_dir / "dotnet.cmd", cmd_run + f"exit /b {exit_code}\n")


def _write_launcher_stubs(stub_dir: Path, name: str, exit_code: int | None) -> None:
    """Write python or py stubs that run this test interpreter, or exit with exit_code when given.

    The sh stub records its original arguments first; py then drops a leading -3 before delegating.
    """
    python_sh = _sh_quote(Path(sys.executable).as_posix())
    if name == "python":
        sh_run = f'exec {python_sh} "$@"\n'
        cmd_run = f'@"{sys.executable}" %*\n@exit /b %ERRORLEVEL%\n'
    elif name == "py":
        sh_run = f'if [ "$1" = "-3" ]; then\n  shift\nfi\nexec {python_sh} "$@"\n'
        cmd_run = (
            "@echo off\n"
            'if "%~1"=="-3" goto drop\n'
            f'@"{sys.executable}" %1 %2 %3 %4 %5 %6 %7 %8 %9\n'
            "exit /b %ERRORLEVEL%\n"
            ":drop\n"
            f'@"{sys.executable}" %2 %3 %4 %5 %6 %7 %8 %9\n'
            "exit /b %ERRORLEVEL%\n"
        )
    else:
        raise ValueError(f"unsupported launcher stub: {name}")
    if exit_code is not None:
        sh_run, cmd_run = f"exit {exit_code}\n", f"@exit /b {exit_code}\n"
    record = f'{python_sh} -c {_sh_quote(_LAUNCHER_RECORDER)} {name} "$@"\n'
    _write_sh_stub(stub_dir / name, record + sh_run)
    _write_cmd_stub(stub_dir / f"{name}.cmd", cmd_run)


class PrePushHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo_root = Path(__file__).resolve().parents[3]
        cls.hook_path = cls.repo_root / "scripts" / "git-hooks" / "pre-push"
        cls.sh_exe = shutil.which("sh")
        if not cls.sh_exe:
            for candidate in (
                r"C:\Program Files\Git\bin\sh.exe",
                r"C:\Program Files\Git\usr\bin\sh.exe",
            ):
                if os.path.exists(candidate):
                    cls.sh_exe = candidate
                    break
        if not cls.sh_exe:
            raise unittest.SkipTest("POSIX sh shell not available")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.test_root = Path(self.tmp.name)
        self.env = _clean_git_env()

        # Initialize test git repository with clean environment
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "Tester"], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "tester@test.local"], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "config", "commit.gpgsign", "false"], check=True, env=self.env)

        # Create skills/powerbi-zerodata dummy tree and mock tests/run_offline.py
        mock_pbi = self.test_root / "skills" / "powerbi-zerodata"
        (mock_pbi / "tests").mkdir(parents=True, exist_ok=True)
        (mock_pbi / "engine").mkdir(parents=True, exist_ok=True)
        (mock_pbi / "engine" / "bin").mkdir(parents=True, exist_ok=True)

        # Mock dotnet and python run_offline so the hook runs fast without building
        (mock_pbi / "tests" / "run_offline.py").write_text(_MOCK_RUNNER, encoding="utf-8")

        # Copy pre-push hook to test repo
        self.test_hook = self.test_root / "scripts" / "git-hooks" / "pre-push"
        self.test_hook.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.hook_path, self.test_hook)

    def _run_hook(
        self,
        mock_dotnet_success: bool = True,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        hook_path: Path | None = None,
        launchers: tuple[str, ...] = ("python",),
        python_exit: int | None = None,
        py_exit: int | None = None,
        dotnet_exit_code: int | None = None,
    ) -> subprocess.CompletedProcess:
        self.last_launcher_log = []
        self.last_hook_record = []
        stub_dir = Path(tempfile.mkdtemp(prefix="pbz-stub-bin-"))
        exit_code = dotnet_exit_code if dotnet_exit_code is not None else (0 if mock_dotnet_success else 1)

        # Controlled PATH: the stubs, plus System32 on Windows; no inherited PATH entries.
        path_entries = [str(stub_dir)]
        if os.name == "nt":
            system32 = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32")
            if os.path.isdir(system32):
                path_entries.append(system32)
        controlled_path = os.pathsep.join(path_entries)
        # A fresh log per run, kept in .git so the hook's working-tree status never sees it.
        log_fd, log_name = tempfile.mkstemp(
            prefix="pbz-launcher-log-", suffix=".jsonl", dir=str(self.test_root / ".git")
        )
        os.close(log_fd)
        record_fd, record_name = tempfile.mkstemp(
            prefix="pbz-hook-record-", suffix=".jsonl", dir=str(self.test_root / ".git")
        )
        os.close(record_fd)

        env = _clean_git_env(extra_env)
        env["PATH"] = controlled_path
        env["PBZ_TEST_LAUNCHER_LOG"] = log_name
        env["PBZ_TEST_HOOK_RECORD"] = record_name
        env["PYTHONIOENCODING"] = "ascii"
        target_cwd = str(cwd or self.test_root)
        target_hook = str(hook_path or self.test_hook)
        try:
            for root in {self.test_root, Path(target_cwd)}:
                (root / "skills" / "powerbi-zerodata" / "engine" / "bin" / ".pbz-test-build-marker").unlink(
                    missing_ok=True
                )
            _write_dotnet_stubs(stub_dir, exit_code)
            git_exe = shutil.which("git")
            self.assertIsNotNone(git_exe, "git must be on PATH so the git stub can forward to it")
            _write_git_stubs(stub_dir, os.path.abspath(git_exe))
            exit_codes = {"python": python_exit, "py": py_exit}
            for name in launchers:
                _write_launcher_stubs(stub_dir, name, exit_codes.get(name))
            for name in ("python", "py"):
                if name not in launchers:
                    self.assertIsNone(
                        shutil.which(name, path=controlled_path),
                        f"controlled PATH must not provide {name}, which this run did not request",
                    )
            proc = subprocess.run(
                [self.sh_exe, target_hook],
                cwd=target_cwd,
                capture_output=True,
                text=True,
                env=env,
            )
            log_lines = Path(log_name).read_text(encoding="utf-8").splitlines()
            self.last_launcher_log = [json.loads(line)["argv"] for line in log_lines]
            record_lines = Path(record_name).read_text(encoding="utf-8").splitlines()
            self.last_hook_record = [json.loads(line) for line in record_lines]
            return proc
        finally:
            shutil.rmtree(stub_dir, ignore_errors=True)
            Path(log_name).unlink(missing_ok=True)
            Path(record_name).unlink(missing_ok=True)

    def _curated_hook_env(self, **launchers: tuple[int, str]) -> dict[str, str]:
        """Build a PATH whose launchers only record arguments and return fake results."""
        stub_dir = self.test_root / "curated-bin"
        stub_dir.mkdir()
        git_exe = shutil.which("git")
        self.assertIsNotNone(git_exe, "git must be on PATH so the git stub can forward to it")
        _write_git_stubs(stub_dir, os.path.abspath(git_exe))

        marker = self.test_root / "dotnet-invocations"
        _write_sh_stub(stub_dir / "dotnet", 'echo publish >> "$PBZ_TEST_DOTNET_MARKER"\n')
        _write_cmd_stub(stub_dir / "dotnet.cmd", '@echo publish>>"%PBZ_TEST_DOTNET_MARKER%"\n')
        for name, (exit_code, output) in launchers.items():
            stub = stub_dir / name
            argv_log = _sh_quote((self.test_root / f"{name}-argv").as_posix())
            body = f"""for arg in "$@"; do printf '%s\\n' "$arg"; done > {argv_log}\n"""
            if output:
                body += f"printf '%s\\n' {_sh_quote(output)}\n"
            _write_sh_stub(stub, body + f"exit {exit_code}\n")
            _write_cmd_stub(
                stub.with_suffix(".cmd"),
                f'@"{self.sh_exe}" "{stub}" %*\n@exit /b %ERRORLEVEL%\n',
            )
        return _clean_git_env({"PATH": str(stub_dir), "PBZ_TEST_DOTNET_MARKER": marker.as_posix()})

    def _run_curated_hook(self, env: dict[str, str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.sh_exe, str(self.test_hook)],
            cwd=self.test_root,
            capture_output=True,
            text=True,
            env=env,
        )

    def _dotnet_invocation_count(self) -> int:
        marker = self.test_root / "dotnet-invocations"
        return len(marker.read_text(encoding="utf-8").splitlines()) if marker.exists() else 0

    def test_missing_interpreter_skips_publish(self):
        env = self._curated_hook_env()
        for name in ("python", "py"):
            probe = subprocess.run(
                [self.sh_exe, "-c", f"command -v {name}"],
                cwd=self.test_root,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(probe.returncode, 0, f"{name} found on curated PATH: {probe.stdout}")

        proc = self._run_curated_hook(env)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        stderr_lines = proc.stderr.splitlines()
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)
        self.assertEqual(stderr_lines[-1], "python is required to run the offline CI suites")
        self.assertNotIn("MOCK_OFFLINE_RAN", proc.stdout)
        with self.subTest("publish invocation count"):
            self.assertEqual(self._dotnet_invocation_count(), 0)
        with self.subTest("building message"):
            self.assertNotIn("building the engine", proc.stdout)

    def test_py_only_launcher_args_and_exit(self):
        proc = self._run_curated_hook(self._curated_hook_env(py=(7, "")))
        self.assertEqual(proc.returncode, 7, proc.stderr)
        argv = (self.test_root / "py-argv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(argv, ["-3", "tests/run_offline.py"])
        self.assertEqual(self._dotnet_invocation_count(), 1)

    def test_curated_python_preferred_over_py(self):
        env = self._curated_hook_env(python=(0, "MOCK_OFFLINE_RAN"), py=(7, ""))
        proc = self._run_curated_hook(env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        argv = (self.test_root / "python-argv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(argv, ["tests/run_offline.py"])
        self.assertFalse((self.test_root / "py-argv").exists())
        self.assertEqual(self._dotnet_invocation_count(), 1)

    def test_curated_success_dotnet_count_one(self):
        proc = self._run_curated_hook(self._curated_hook_env(python=(0, "MOCK_OFFLINE_RAN")))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._dotnet_invocation_count(), 1)
        self.assertIn("building the engine", proc.stdout)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)

    def _head_tree(self, root: Path) -> str:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{tree}"],
            check=True, capture_output=True, text=True, env=self.env,
        )
        tree = proc.stdout.strip()
        self.assertTrue(tree)
        return tree

    def test_unborn_repo_reports_unknown(self):
        """Unborn HEAD reports unknown tree and unknown dirty status."""
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertIn("HEAD tree: unknown", proc.stderr)
        self.assertIn("working tree: unknown", proc.stderr)
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_clean_repo_reports_clean_and_head_tree(self):
        """Clean working tree reports the exact HEAD tree and clean working tree."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)

        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(re.findall(r"HEAD tree: ([^;\s]+);", proc.stderr), [self._head_tree(self.test_root)])
        self.assertIn("working tree: clean", proc.stderr)
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_suite_does_not_keep_hook_git_dir(self):
        """The offline suite must not inherit the hook git directory or index."""
        mock = self.test_root / "skills" / "powerbi-zerodata" / "tests" / "run_offline.py"
        mock.write_text(
            "import os\n"
            "print('DIR|' + os.environ.get('GIT_DIR', ''))\n"
            "print('IDX|' + os.environ.get('GIT_INDEX_FILE', ''))\n",
            encoding="utf-8",
        )
        readme = self.test_root / "README.md"
        readme.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)
        git_dir = subprocess.run(
            ["git", "-C", str(self.test_root), "rev-parse", "--absolute-git-dir"],
            check=True, capture_output=True, text=True, env=self.env,
        ).stdout.strip()
        proc = self._run_hook(extra_env={"GIT_DIR": git_dir, "GIT_INDEX_FILE": str(Path(git_dir) / "index")})
        text = proc.stdout.replace("\r\n", "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("DIR|\n", text)
        self.assertIn("IDX|\n", text)
        self.assertNotIn(git_dir, text)

    def test_unstaged_modification_reports_dirty(self):
        """Unstaged modification causes working tree to report dirty."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)

        # Modify file without staging
        f.write_text("hello world\n", encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(re.findall(r"HEAD tree: ([^;\s]+);", proc.stderr), [self._head_tree(self.test_root)])
        self.assertIn("working tree: dirty", proc.stderr)
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_untracked_file_reports_dirty(self):
        """Untracked file causes working tree to report dirty."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)

        # Create untracked file
        (self.test_root / "untracked.txt").write_text("new\n", encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertIn("working tree: dirty", proc.stderr)

    def test_untracked_files_hidden_config_still_reports_dirty(self):
        """status.showUntrackedFiles=no does not hide untracked files from dirty status."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "config", "status.showUntrackedFiles", "no"], check=True, env=self.env)

        # Create untracked file
        (self.test_root / "untracked.txt").write_text("new\n", encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertIn("working tree: dirty", proc.stderr)

    def test_status_failure_reports_unknown_and_continues(self):
        """When git status fails (e.g. index corrupted), working tree reports unknown and hook proceeds."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)

        # Corrupt the index file so git status fails
        (self.test_root / ".git" / "index").write_text("corrupted_junk", encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertIn("working tree: unknown", proc.stderr)

    def test_linked_worktree_reports_clean_when_clean(self):
        """Linked git worktrees report clean working tree and resolve root correctly."""
        f = self.test_root / "README.md"
        f.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"], check=True, env=self.env)

        # Create a linked worktree
        wt_dir = Path(tempfile.mkdtemp(prefix="pbz-test-wt-"))
        self.addCleanup(lambda: shutil.rmtree(wt_dir, ignore_errors=True))
        subprocess.run(["git", "-C", str(self.test_root), "worktree", "add", str(wt_dir), "-b", "branch-wt"], check=True, env=self.env)

        # Set up mock skills tree in the worktree
        wt_mock_pbi = wt_dir / "skills" / "powerbi-zerodata"
        (wt_mock_pbi / "tests").mkdir(parents=True, exist_ok=True)
        (wt_mock_pbi / "engine" / "bin").mkdir(parents=True, exist_ok=True)
        (wt_mock_pbi / "tests" / "run_offline.py").write_text(_MOCK_RUNNER, encoding="utf-8")

        # Copy hook to worktree
        wt_hook = wt_dir / "scripts" / "git-hooks" / "pre-push"
        wt_hook.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.hook_path, wt_hook)

        # Simulate git pre-push execution from linked worktree (git sets GIT_DIR)
        git_dir = (wt_dir / ".git").resolve()
        proc = self._run_hook(cwd=wt_dir, hook_path=wt_hook, extra_env={"GIT_DIR": str(git_dir)})
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(re.findall(r"HEAD tree: ([^;\s]+);", proc.stderr), [self._head_tree(wt_dir)])
        self.assertIn("working tree: clean", proc.stderr)

    def test_failing_suite_still_exits_nonzero(self):
        """Local hook gate fails with exact runner code if the offline runner fails."""
        mock_pbi = self.test_root / "skills" / "powerbi-zerodata"
        # Make mock run_offline exit 42
        (mock_pbi / "tests" / "run_offline.py").write_text("import sys; sys.exit(42)\n", encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 42)
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_build_invocation_and_order_pinned(self):
        """The hook publishes the engine with the expected arguments before running the suite."""
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(len(self.last_hook_record), 2)
        build, runner = self.last_hook_record
        self.assertEqual(set(build), {"event", "argv", "cwd", "PYTHONIOENCODING"})
        self.assertEqual(build["event"], "dotnet")
        self.assertEqual(
            build["argv"],
            ["publish", "engine/PbzEngine.csproj", "-c", "Release", "-r", "win-x64",
             "--self-contained", "false", "-o", "engine/bin"],
        )
        self.assertEqual(build["PYTHONIOENCODING"], "utf-8")
        self.assertEqual(
            os.path.normcase(build["cwd"]),
            os.path.normcase(os.path.realpath(self.test_root / "skills" / "powerbi-zerodata")),
        )
        self.assertEqual(runner, {"event": "runner", "marker": True})

    def test_build_failure_stops_before_runner(self):
        """If engine build fails, hook aborts before runner executes."""
        proc = self._run_hook(dotnet_exit_code=23)
        self.assertEqual(proc.returncode, 23)
        self.assertNotIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(len(self.last_hook_record), 1)
        self.assertEqual(self.last_hook_record[0]["event"], "dotnet")
        self.assertEqual(self.last_launcher_log, [])
        marker = self.test_root / "skills" / "powerbi-zerodata" / "engine" / "bin" / ".pbz-test-build-marker"
        self.assertFalse(marker.exists())

    def test_python_launcher_primary(self):
        """The hook runs the offline suite with python when available."""
        proc = self._run_hook(launchers=("python",))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(self.last_launcher_log, [["python", "tests/run_offline.py"]])

    def test_python_preferred_over_py(self):
        """When both launchers are available, the hook prefers python."""
        proc = self._run_hook(launchers=("python", "py"))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(self.last_launcher_log, [["python", "tests/run_offline.py"]])

    def test_py_fallback_when_python_absent(self):
        """When python is absent, the hook runs the offline suite with py -3."""
        proc = self._run_hook(launchers=("py",))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(self.last_launcher_log, [["py", "-3", "tests/run_offline.py"]])

    def test_no_launcher_reports_required_and_fails(self):
        """When neither launcher is available, the hook reports the requirement and fails."""
        proc = self._run_hook(launchers=())
        self.assertEqual(proc.returncode, 1)
        self.assertIn("python is required to run the offline CI suites", proc.stderr)
        self.assertNotIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(self.last_launcher_log, [])

    def test_selected_launcher_failure_does_not_fall_back(self):
        """If the selected launcher fails, the hook returns its exit code without falling back."""
        proc = self._run_hook(launchers=("python", "py"), python_exit=7)
        self.assertEqual(proc.returncode, 7)
        self.assertNotIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertEqual(self.last_launcher_log, [["python", "tests/run_offline.py"]])

    # ---- R09-4: phase failure reporting ----
    def _commit_readme(self):
        readme = self.test_root / "README.md"
        readme.write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."],
                       check=True, env=self.env)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "init"],
                       check=True, env=self.env)

    def test_r09_4_build_failure_names_publish_phase_and_preserves_exit_code(self):
        import re
        proc = self._run_hook(dotnet_exit_code=7)
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 7, combined)
        self.assertIn("building the engine", proc.stdout)
        self.assertIn("DOTNET_PUBLISH_RAN", proc.stdout)
        self.assertNotIn("running the offline CI suites", combined)
        self.assertNotIn("MOCK_OFFLINE_RAN", combined)
        self.assertRegex(
            combined,
            r"(?i)(publish|building the engine)[^\n]*(fail|failed|failure)"
            r"|(fail|failed|failure)[^\n]*(publish|building the engine)")

    def test_r09_4_runner_starts_only_after_publish(self):
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for marker in ("building the engine", "DOTNET_PUBLISH_RAN",
                       "running the offline CI suites", "MOCK_OFFLINE_RAN"):
            self.assertIn(marker, proc.stdout)
        self.assertLess(proc.stdout.index("building the engine"),
                        proc.stdout.index("DOTNET_PUBLISH_RAN"))
        self.assertLess(proc.stdout.index("DOTNET_PUBLISH_RAN"),
                        proc.stdout.index("running the offline CI suites"))
        self.assertLess(proc.stdout.index("running the offline CI suites"),
                        proc.stdout.index("MOCK_OFFLINE_RAN"))

    def test_r09_4_status_failure_distinguished_from_head_unavailable(self):
        self._commit_readme()
        (self.test_root / ".git" / "index").write_text("corrupted_junk",
                                                      encoding="utf-8")
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertRegex(proc.stderr, r"HEAD tree: [0-9a-f]{40}")
        self.assertIn("working tree: unknown", proc.stderr)
        self.assertRegex(
            proc.stderr,
            r"(?i)(git )?status[^\n]*(fail|failed|failure)"
            r"|(fail|failed|failure)[^\n]*(git )?status")
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_r09_4_unborn_head_unavailable_distinguished_from_status_failure(self):
        proc = self._run_hook()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("MOCK_OFFLINE_RAN", proc.stdout)
        self.assertIn("HEAD tree: unknown", proc.stderr)
        self.assertIn("working tree: unknown", proc.stderr)
        self.assertRegex(proc.stderr,
                         r"(?i)HEAD[^\n]*unavailable|unavailable[^\n]*HEAD")
        self.assertNotRegex(
            proc.stderr,
            r"(?i)(git )?status[^\n]*(fail|failed|failure)"
            r"|(fail|failed|failure)[^\n]*(git )?status")
        self.assertIn("protected hosted CI is the merge authority", proc.stderr)

    def test_r09_7_missing_interpreter_before_publish_no_running_claim(self):
        import shlex
        stub_dir = Path(tempfile.mkdtemp(prefix="pbz-stub-bin-"))
        self.addCleanup(lambda: shutil.rmtree(stub_dir, ignore_errors=True))
        real_git = shutil.which("git")
        self.assertTrue(real_git)
        git_shim = stub_dir / "git"
        git_shim.write_text(
            "#!/bin/sh\nexec " + shlex.quote(real_git.replace(chr(92), "/"))
            + ' "$@"\n', encoding="utf-8")
        git_shim.chmod(0o755)
        dotnet_shim = stub_dir / "dotnet"
        dotnet_shim.write_text("#!/bin/sh\necho DOTNET_PUBLISH_RAN\nexit 0\n",
                               encoding="utf-8")
        dotnet_shim.chmod(0o755)
        env = _clean_git_env()
        env["PATH"] = str(stub_dir)
        proc = subprocess.run([self.sh_exe, str(self.test_hook)],
                              cwd=str(self.test_root), capture_output=True,
                              text=True, env=env)
        combined = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, combined)
        self.assertNotIn("building the engine", proc.stdout)
        self.assertNotIn("DOTNET_PUBLISH_RAN", proc.stdout)
        self.assertNotIn("running the offline CI suites", combined)
        self.assertNotIn("MOCK_OFFLINE_RAN", combined)
        self.assertRegex(proc.stderr, r"(?i)python is required")

    def test_hook_header_contains_advisory_clarification(self):
        """Header documents CI-7 Option A advisory scope."""
        text = self.hook_path.read_text(encoding="utf-8")
        self.assertIn("CI-7 Option A", text)
        self.assertIn("advisory", text.lower())


if __name__ == "__main__":
    unittest.main()
