"""A failed temp replace removes its `.pbz-tmp` and leaves the target bytes alone.

Run: python tests/test_writers_tmp_cleanup.py
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz import images, mirror  # noqa: E402
from pbz.common import PbzError, commit_bytes, write_bytes, write_text  # noqa: E402


class WriterTmpCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "note.txt")
        with open(self.path, "wb") as f:
            f.write(b"KEEP")
        real = os.replace
        state = {"n": 0}

        def boom(src, dst):
            if str(src).endswith(".pbz-tmp"):
                state["n"] += 1
                if state["n"] == 1:
                    raise OSError("replace")
            return real(src, dst)

        self.boom = boom

    def _assert_clean(self):
        self.assertEqual(Path(self.path).read_bytes(), b"KEEP")
        self.assertEqual(list(Path(self.tmp.name).rglob("*.pbz-tmp")), [])

    def test_write_text_replace_failure_drops_tmp(self):
        with patch("os.replace", self.boom):
            with self.assertRaises(OSError):
                write_text(self.path, "NEW")
        self._assert_clean()

    def test_write_bytes_replace_failure_drops_tmp(self):
        with patch("os.replace", self.boom):
            with self.assertRaises(OSError):
                write_bytes(self.path, b"NEW")
        self._assert_clean()

    def test_commit_bytes_replace_failure_drops_tmp(self):
        with patch("os.replace", self.boom):
            with self.assertRaises(PbzError) as caught:
                commit_bytes([("write", self.path, "NEW", b"")])
        self.assertEqual(caught.exception.code, "FAILED")
        self._assert_clean()

    def _junction(self, link: str, target: str) -> None:
        from _junction import make_junction
        make_junction(self, link, target)

    def test_missing_mklink_skips_instead_of_erroring(self):
        import _junction
        with patch.object(_junction.subprocess, "run", side_effect=FileNotFoundError("cmd")):
            with self.assertRaises(unittest.SkipTest):
                _junction.make_junction(self, os.path.join(self.tmp.name, "missing-link"), self.tmp.name)

    def test_junction_destination_and_temp_are_not_followed(self):
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(real)
        kept = os.path.join(real, "kept.txt")
        with open(kept, "wb") as f:
            f.write(b"KEEP")
        dest = os.path.join(self.tmp.name, "dest-link")
        self._junction(dest, real)
        with self.assertRaises(PbzError) as caught:
            write_text(dest, "NEW")
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(Path(kept).read_bytes(), b"KEEP")
        sibling = self.path + ".pbz-tmp"
        self._junction(sibling, real)
        write_text(self.path, "NEW")
        self.assertEqual(Path(self.path).read_bytes(), b"NEW")
        self.assertTrue(os.path.isdir(sibling))
        self.assertEqual(Path(kept).read_bytes(), b"KEEP")

    def test_close_failure_still_drops_owned_temp(self):
        real_close = os.close
        seen = {"fd": -1, "failed": False, "closed": False}

        def boom(fd):
            seen["fd"] = fd
            if not seen["failed"]:
                seen["failed"] = True
                raise OSError("close")
            seen["closed"] = True
            return real_close(fd)

        with patch("os.close", boom):
            with self.assertRaises(OSError):
                write_text(self.path, "NEW", root=self.tmp.name)
        self.assertTrue(seen["failed"])
        self.assertTrue(seen["closed"])
        with self.assertRaises(OSError):
            os.fstat(seen["fd"])
        self.assertEqual(Path(self.path).read_bytes(), b"KEEP")
        self._assert_clean()

    def test_metadata_failure_does_not_delete_swapped_temp(self):
        foreign = os.path.join(self.tmp.name, "foreign.pbz-tmp")
        with open(foreign, "wb") as f:
            f.write(b"FOREIGN")
        real_fstat = os.fstat
        names = {}
        swapped = {"done": False}

        def swap(fd):
            info = real_fstat(fd)
            tmp = names.get("tmp")
            if not tmp or not os.path.basename(tmp).startswith(".pbz-"):
                return info
            try:
                os.close(fd)  # Windows cannot replace an open file
            except OSError:
                pass
            os.replace(tmp, tmp + ".away")
            os.replace(foreign, tmp)
            swapped["done"] = True
            raise OSError("fstat")

        real_mkstemp = __import__("tempfile").mkstemp

        def named(*args, **kwargs):
            fd, tmp = real_mkstemp(*args, **kwargs)
            names["tmp"] = tmp
            return fd, tmp

        removed = []
        real_remove = os.remove

        def watch(path):
            removed.append(os.path.abspath(path))
            return real_remove(path)

        with patch("tempfile.mkstemp", named), patch("os.fstat", swap), patch("os.remove", watch):
            with self.assertRaises(OSError):
                write_text(self.path, "NEW", root=self.tmp.name)
        self.assertTrue(swapped["done"], "swap did not execute")
        self.assertFalse(os.path.exists(foreign), "original foreign path still exists")
        self.assertEqual(Path(names["tmp"]).read_bytes(), b"FOREIGN")
        self.assertNotIn(os.path.abspath(names["tmp"]), removed)
        self.assertEqual(Path(self.path).read_bytes(), b"KEEP")
        held = [p for p in Path(self.tmp.name).rglob("*") if p.is_file() and p.read_bytes() == b"FOREIGN"]
        self.assertTrue(held)
        self.assertFalse(any(os.path.abspath(p) in removed for p in held))

    def test_metadata_failure_without_swap_drops_owned_temp(self):
        def fail(_fd):
            raise OSError("fstat")

        with patch("os.fstat", fail):
            with self.assertRaises(OSError):
                write_text(self.path, "NEW", root=self.tmp.name)
        self.assertEqual(Path(self.path).read_bytes(), b"KEEP")
        self.assertEqual(list(Path(self.tmp.name).rglob("*.pbz-tmp")), [])

    def test_malformed_ops_leave_the_file_map_unchanged(self):
        def file_map():
            return {str(p.relative_to(self.tmp.name)): p.read_bytes()
                    for p in Path(self.tmp.name).rglob("*") if p.is_file()}

        before_map = file_map()
        before = Path(self.path).read_bytes()
        opened = []
        real_open = open

        def watch(path, *args, **kwargs):
            opened.append(str(path))
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", watch):
            for label, op in (("write-missing-data", ("write", self.path)),
                              ("write-int-data", ("write", self.path, 1)),
                              ("write-bytes-str", ("write_bytes", self.path, "x")),
                              ("delete-extra", ("delete", self.path, "extra")),
                              ("unknown-op", ("nope", self.path))):
              with self.subTest(op=label):
                with self.assertRaises(PbzError) as caught:
                    commit_bytes([op], root=self.tmp.name)
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(file_map(), before_map)
                self.assertEqual(opened, [])
        self.assertEqual(Path(self.path).read_bytes(), before)
        self.assertEqual(opened, [])

    def test_parent_junction_below_root_refuses_before_read(self):
        root = os.path.join(self.tmp.name, "root")
        outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(root)
        os.makedirs(outside)
        secret = os.path.join(outside, "note.txt")
        with open(secret, "wb") as f:
            f.write(b"CANARY-SECRET")
        link = os.path.join(root, "link")
        self._junction(link, outside)
        target = os.path.join(link, "note.txt")
        opened = []
        real_open = open
        secret_id = (os.stat(secret).st_dev, os.stat(secret).st_ino)

        def watch(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            try:
                info = os.fstat(handle.fileno())
                opened.append((info.st_dev, info.st_ino))
            except OSError:
                opened.append(os.path.realpath(str(path)))
            return handle

        with patch("builtins.open", watch):
            with self.assertRaises(PbzError) as caught:
                commit_bytes([("write", target, "NEW", b"")], root=root)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertNotIn(secret_id, opened)
        self.assertEqual(Path(secret).read_bytes(), b"CANARY-SECRET")

    def test_callers_refuse_parent_junction_before_content(self):
        root = os.path.join(self.tmp.name, "caller-root")
        outside = os.path.join(self.tmp.name, "caller-out")
        os.makedirs(os.path.join(outside, "RegisteredResources"))
        report = os.path.join(root, "report")
        os.makedirs(report)
        secret = os.path.join(outside, "RegisteredResources", "a.png")
        with open(secret, "wb") as f:
            f.write(b"CANARY-IMAGE")
        copied = os.path.join(outside, "copied.bin")
        with open(copied, "wb") as f:
            f.write(b"CANARY-COPY")
        link = os.path.join(report, "StaticResources")
        self._junction(link, outside)
        src = os.path.join(root, "safe.png")
        with open(src, "wb") as f:
            f.write(b"SAFE")
        backup = os.path.join(root, "backup")
        os.makedirs(backup)

        def dump(path):
            out = {}
            if not os.path.isdir(path):
                return out
            for cur, _dirs, files in os.walk(path):
                for name in files:
                    full = os.path.join(cur, name)
                    with open(full, "rb") as f:
                        out[os.path.relpath(full, path)] = f.read()
            return out

        before_out, before_src = dump(outside), Path(src).read_bytes()
        opened = []
        real_open = open
        secret_ids = {(os.stat(secret).st_dev, os.stat(secret).st_ino),
                      (os.stat(copied).st_dev, os.stat(copied).st_ino)}

        def watch(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            try:
                info = os.fstat(handle.fileno())
                opened.append((info.st_dev, info.st_ino))
            except OSError:
                opened.append(os.path.realpath(str(path)))
            return handle

        with patch("builtins.open", watch):
            with self.assertRaises(PbzError) as caught:
                images.delete(["a.png"], report, backup_dir=None, root=root)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            with self.assertRaises(PbzError) as caught:
                images.install({"a.png": src}, report, backup_dir=backup, root=root)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            with self.assertRaises(PbzError) as caught:
                mirror._copy_atomic(src, os.path.join(link, "copied.bin"), root=root)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertFalse(secret_ids & set(opened))
        self.assertEqual(dump(outside), before_out)
        self.assertEqual(Path(src).read_bytes(), before_src)
        self.assertFalse(any(b"CANARY" in blob for blob in dump(backup).values()))

    def test_junction_above_workspace_root_still_writes(self):
        real = os.path.join(self.tmp.name, "real-parent")
        os.makedirs(real)
        via = os.path.join(self.tmp.name, "via")
        self._junction(via, real)
        root = os.path.join(via, "ws")
        os.makedirs(root)
        path = os.path.join(root, "note.txt")
        commit_bytes([("write", path, "OK", b"")], root=root)
        self.assertEqual(Path(path).read_text(encoding="utf-8"), "OK")

    def test_snapshot_rechecks_later_path_before_read(self):
        root = os.path.join(self.tmp.name, "snap-root")
        first_dir = os.path.join(root, "a")
        second_dir = os.path.join(root, "b")
        os.makedirs(first_dir)
        os.makedirs(second_dir)
        first = os.path.join(first_dir, "one.txt")
        second = os.path.join(second_dir, "two.txt")
        with open(first, "wb") as f:
            f.write(b"ONE")
        with open(second, "wb") as f:
            f.write(b"TWO")
        outside = os.path.join(self.tmp.name, "snap-out")
        os.makedirs(outside)
        # Canary at the basename the later snapshot path would resolve through the junction.
        secret = os.path.join(outside, "two.txt")
        with open(secret, "wb") as f:
            f.write(b"CANARY-SNAP")
        secret_id = (os.lstat(secret).st_dev, os.lstat(secret).st_ino)

        def dump(base):
            out = {}
            for dirpath, _dirs, names in os.walk(base):
                for name in names:
                    path = os.path.join(dirpath, name)
                    rel = os.path.relpath(path, base).replace("\\", "/")
                    with open(path, "rb") as f:
                        out[rel] = f.read()
            return out

        before_root = dump(root)
        before_out = dump(outside)
        real_open = open
        external_opens = []
        external_reads = []
        swapped = {"done": False}
        held = second_dir + ".held"

        def watch(path, *args, **kwargs):
            text = str(path)
            mode = args[0] if args else kwargs.get("mode", "r")
            if ("rb" in str(mode) and os.path.abspath(text) == os.path.abspath(first)
                    and not swapped["done"]):
                swapped["done"] = True
                os.rename(second_dir, held)
                self._junction(second_dir, outside)
            handle = real_open(path, *args, **kwargs)
            try:
                info = os.fstat(handle.fileno())
                if (info.st_dev, info.st_ino) == secret_id:
                    external_opens.append(text)
                    orig_read = handle.read

                    def tracked(*a, **k):
                        external_reads.append(b"read")
                        raise AssertionError("external snapshot bytes were read")

                    handle.read = tracked
            except OSError:
                pass
            return handle

        # Positive control: after the same retarget, opening `second` hits the canary.
        os.rename(second_dir, held)
        self._junction(second_dir, outside)
        try:
            with patch("builtins.open", watch):
                with open(second, "rb") as probe:
                    with self.assertRaises(AssertionError):
                        probe.read()
            self.assertEqual(len(external_opens), 1)
            self.assertEqual(external_reads, [b"read"])
        finally:
            os.rmdir(second_dir)
            os.rename(held, second_dir)
        external_opens.clear()
        external_reads.clear()
        swapped["done"] = False

        try:
            with patch("builtins.open", watch):
                with self.assertRaises(PbzError) as caught:
                    commit_bytes([("write", first, "NEW1", b""), ("write", second, "NEW2", b"")],
                                 root=root)
            self.assertTrue(swapped["done"])
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertEqual(external_opens, [])
            self.assertEqual(external_reads, [])
            self.assertEqual(dump(outside), before_out)
            self.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [])
            self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])
        finally:
            if os.path.isdir(held):
                if os.path.isdir(second_dir):
                    os.rmdir(second_dir)
                os.rename(held, second_dir)
        # After undoing only the test junction, destination map (incl. original two.txt) matches.
        self.assertEqual(dump(root), before_root)
        self.assertEqual(dump(outside), before_out)

    def test_snapshot_rejects_swapped_external_handle(self):
        root = os.path.join(self.tmp.name, "id-root")
        os.makedirs(root)
        path = os.path.join(root, "note.txt")
        with open(path, "wb") as f:
            f.write(b"KEEP")
        outside = os.path.join(self.tmp.name, "id-out")
        os.makedirs(outside)
        secret = os.path.join(outside, "note.txt")
        with open(secret, "wb") as f:
            f.write(b"CANARY-PRIVATE")
        before = Path(path).read_bytes()
        before_out = Path(secret).read_bytes()
        real_open = open
        external_reads = []

        def swap(p, *args, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            if "rb" in str(mode) and os.path.abspath(str(p)) == os.path.abspath(path):
                # Return an open handle to the external file while the pathname still
                # names the workspace leaf. Identity mismatch must refuse before read.
                handle = real_open(secret, "rb")

                def watch(*a, **k):
                    external_reads.append(b"read")
                    raise AssertionError("external snapshot bytes were read")

                handle.read = watch
                return handle
            return real_open(p, *args, **kwargs)

        with patch("builtins.open", swap):
            with self.assertRaises(PbzError) as caught:
                commit_bytes([("write", path, "NEW", b"")], root=root)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(external_reads, [])
        self.assertEqual(Path(path).read_bytes(), before)
        self.assertEqual(Path(secret).read_bytes(), before_out)
        self.assertEqual(list(Path(root).rglob("*.pbz-tmp")), [])
        self.assertEqual(list(Path(outside).rglob("*.pbz-tmp")), [])


class JunctionClassificationTests(unittest.TestCase):
    """R05-4: make_junction classifies failures instead of calling all of them
    unavailability. Command rows pin os.name around the single call (temp dirs are
    created in setUp, before any pin) and mock _junction.subprocess.run, so the
    cases run identically on every platform and on the base helper."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = os.path.join(self.tmp.name, "target")
        os.makedirs(self.target)
        self.link = os.path.join(self.tmp.name, "link")

    def _invoke(self, tc, link, target, name_pin, run):
        """Call make_junction under the pin and capture the outcome as
        (kind, payload, run) with kind in return/skip/assertion/runtime, so a
        SkipTest from the helper is data for the assertions below, never a skip
        recorded by this suite."""
        import _junction

        with patch.object(os, "name", name_pin):
            with patch.object(_junction.subprocess, "run", run):
                try:
                    return "return", _junction.make_junction(tc, link, target), run
                except unittest.SkipTest as exc:
                    return "skip", str(exc), run
                except AssertionError as exc:
                    return "assertion", str(exc), run
                except RuntimeError as exc:
                    return "runtime", str(exc), run

    @staticmethod
    def _completed(returncode=0, stdout=b"", stderr=b""):
        return unittest.mock.Mock(
            return_value=subprocess.CompletedProcess(["cmd"], returncode, stdout, stderr))

    def test_success_returns_true(self):
        run = self._completed(0)
        kind, payload, _ = self._invoke(self, self.link, self.target, "nt", run)
        self.assertEqual((kind, payload), ("return", True))
        kind, payload, _ = self._invoke(None, self.link, self.target, "nt", run)
        self.assertEqual((kind, payload), ("return", True))

    def test_missing_cmd_is_unavailable_for_both_callers(self):
        run = unittest.mock.Mock(side_effect=FileNotFoundError("cmd"))
        kind, payload, _ = self._invoke(self, self.link, self.target, "nt", run)
        self.assertEqual((kind, payload),
                         ("skip", "creating a junction is unavailable: cmd not found"))
        self.assertEqual(run.call_count, 1)
        run = unittest.mock.Mock(side_effect=FileNotFoundError("cmd"))
        kind, payload, _ = self._invoke(None, self.link, self.target, "nt", run)
        self.assertEqual((kind, payload), ("return", False))
        self.assertEqual(run.call_count, 1)

    def test_non_windows_is_unavailable_without_launching(self):
        run = self._completed(0)
        kind, payload, _ = self._invoke(self, self.link, self.target, "posix", run)
        self.assertEqual((kind, payload),
                         ("skip", "creating a junction is unavailable: non-Windows platform"))
        self.assertEqual(run.call_count, 0)
        kind, payload, _ = self._invoke(None, self.link, self.target, "posix", run)
        self.assertEqual((kind, payload), ("return", False))
        self.assertEqual(run.call_count, 0)

    def test_occupied_link_fails_before_platform_check(self):
        os.makedirs(self.link)
        run = self._completed(0)
        kind, payload, _ = self._invoke(self, self.link, self.target, "posix", run)
        self.assertEqual(kind, "assertion")
        self.assertIn(self.link, payload)
        self.assertEqual(run.call_count, 0)
        kind, payload, _ = self._invoke(None, self.link, self.target, "posix", run)
        self.assertEqual(kind, "runtime")
        self.assertIn(self.link, payload)
        self.assertEqual(run.call_count, 0)

    def test_missing_target_fails_without_launching(self):
        missing = os.path.join(self.tmp.name, "no-such-dir")
        run = self._completed(0)
        kind, payload, _ = self._invoke(self, self.link, missing, "nt", run)
        self.assertEqual(kind, "assertion")
        self.assertIn(missing, payload)
        self.assertEqual(run.call_count, 0)
        kind, payload, _ = self._invoke(None, self.link, missing, "nt", run)
        self.assertEqual(kind, "runtime")
        self.assertIn(missing, payload)
        self.assertEqual(run.call_count, 0)

    def test_file_target_fails_without_launching(self):
        file_target = os.path.join(self.tmp.name, "a-file")
        with open(file_target, "wb") as handle:
            handle.write(b"x")
        run = self._completed(0)
        kind, payload, _ = self._invoke(self, self.link, file_target, "nt", run)
        self.assertEqual(kind, "assertion")
        self.assertIn(file_target, payload)
        self.assertEqual(run.call_count, 0)
        kind, payload, _ = self._invoke(None, self.link, file_target, "nt", run)
        self.assertEqual(kind, "runtime")
        self.assertIn(file_target, payload)
        self.assertEqual(run.call_count, 0)

    def test_nonzero_exit_fails_with_diagnostics(self):
        run = self._completed(1, stdout=b"OUT-TEXT", stderr=b"ERR-TEXT")
        for tc, expected_kind in ((self, "assertion"), (None, "runtime")):
            kind, payload, _ = self._invoke(tc, self.link, self.target, "nt", run)
            self.assertEqual(kind, expected_kind)
            self.assertTrue(
                payload.startswith("junction creation failed unexpectedly"), payload)
            self.assertRegex(payload, r"\b1\b")
            self.assertIn("mklink exited 1", payload)
            self.assertIn("stdout 8 bytes", payload)
            self.assertIn("stderr 8 bytes", payload)
            self.assertNotIn("OUT-TEXT", payload)
            self.assertNotIn("ERR-TEXT", payload)

    def test_launch_permission_error_fails_with_type_name(self):
        run = unittest.mock.Mock(side_effect=PermissionError("denied"))
        kind, payload, _ = self._invoke(self, self.link, self.target, "nt", run)
        self.assertEqual(kind, "assertion")
        self.assertIn("PermissionError", payload)
        kind, payload, _ = self._invoke(None, self.link, self.target, "nt", run)
        self.assertEqual(kind, "runtime")
        self.assertIn("PermissionError", payload)

    def test_tc_without_skiptest_returns_false_when_unavailable(self):
        run = self._completed(0)
        kind, payload, _ = self._invoke(object(), self.link, self.target, "posix", run)
        self.assertEqual((kind, payload), ("return", False))

    def test_tc_without_fail_raises_runtime_error_on_failure(self):
        run = self._completed(1, stdout=b"", stderr=b"")
        kind, payload, _ = self._invoke(object(), self.link, self.target, "nt", run)
        self.assertEqual(kind, "runtime")


class SwappedTempProofProbeTests(unittest.TestCase):
    """T55-1 probe: swapped-temp test must fail when the swap never runs."""

    def test_swapped_temp_test_fails_without_swap(self):
        case = WriterTmpCleanupTests(
            "test_metadata_failure_does_not_delete_swapped_temp")
        case.setUp()
        self.addCleanup(case.doCleanups)

        def raise_fstat(_fd):
            raise OSError("fstat")

        with patch("os.fstat", raise_fstat):
            with self.assertRaises(AssertionError) as caught:
                case.test_metadata_failure_does_not_delete_swapped_temp()
        self.assertIn("swap", str(caught.exception).lower(),
                      "failure is not the swap assertion")


class AssertionHandleProbeTests(unittest.TestCase):
    def setUp(self):
        with open(__file__, encoding="utf-8") as source:
            self.tree = ast.parse(source.read(), filename=__file__)

    def test_no_bare_open_reads_or_writes(self):
        lines = []
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            receiver = node.func.value
            if (
                node.func.attr in {"read", "write"}
                and isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Name)
                and receiver.func.id == "open"
            ):
                lines.append(node.lineno)
        self.assertFalse(
            lines,
            f"Found {len(lines)} bare open(...).read() or .write() calls on lines "
            + ", ".join(map(str, sorted(lines))),
        )

    def test_green_only_guard_keeps_race_hook_opens_explicit(self):
        count = sum(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "real_open"
            for node in ast.walk(self.tree)
        )
        self.assertGreaterEqual(count, 3, "Keep the explicit real_open race hooks")


if __name__ == "__main__":
    unittest.main()
