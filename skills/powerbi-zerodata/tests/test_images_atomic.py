"""Image add/remove is one commit, including orphan pending files, and recovery stays closed.

Run: python tests/test_images_atomic.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import cli, common, images, mcp  # noqa: E402
from pbz.common import PbzError  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"\x08\x02\x00\x00\x00"
SECRET = "SECRET_EXC_TEXT_9f3a"


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    if not os.path.isdir(root):
        return out
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _write(path: str, data: str | bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, bytes):
        with open(path, "wb") as f:
            f.write(data)
        return
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(data)


def _decoded_strings(value, depth=0):
    """Include strings carried inside JSON text, such as MCP's CLI response."""
    if isinstance(value, str):
        yield value
        if depth >= 4:
            return
        try:
            nested = json.loads(value)
        except ValueError:
            return
        yield from _decoded_strings(nested, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _decoded_strings(item, depth)
    elif isinstance(value, list):
        for item in value:
            yield from _decoded_strings(item, depth)


class ImageAtomicTests(unittest.TestCase):
    def _project(self, *, report="{}", visual=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        ws.private = os.path.join(root, "private")
        os.makedirs(ws.private)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        os.makedirs(project.report_dir, exist_ok=True)
        _write(os.path.join(project.mirror_report, "definition", "report.json"), report)
        if visual is not None:
            _write(os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals", "v1", "visual.json"), visual)
        png = os.path.join(root, "dot.png")
        _write(png, PNG)
        return ws, project, png

    def _maps(self, ws, project):
        return _bytes(ws.mirror), _bytes(images._pending_dir(ws, project))

    def test_malformed_report_and_visual_refuse_before_staging(self):
        self._malformed_report_refuses()
        self._malformed_visual_refuses()

    def _assert_refusal_rejects_rollback(self, refusal, operation):
        original = getattr(images, operation)
        restored = []

        def mutate_then_refuse(ws, project, *args, **kwargs):
            target = Path(images._report_json(project.mirror_report))
            before = target.read_bytes()
            changed = b"T20-1 temporary mutation"
            images.commit_bytes([("write_bytes", str(target), changed)], root=ws.mirror)
            try:
                self.assertEqual(target.read_bytes(), changed)
            finally:
                images.commit_bytes([("write_bytes", str(target), before)], root=ws.mirror)
            self.assertEqual(target.read_bytes(), before)
            restored.append(True)
            return original(ws, project, *args, **kwargs)

        with patch.object(images, operation, side_effect=mutate_then_refuse):
            try:
                with self.assertRaisesRegex(AssertionError, "T20-1 mutation before refusal"):
                    refusal()
            finally:
                self.assertEqual(restored, [True])

    def test_mutation_spy_records_successful_commit(self):
        ws, project, png = self._project()
        with patch.object(images, "commit_bytes", wraps=images.commit_bytes) as commit:
            images.add(ws, project, png)
        self.assertGreater(commit.call_count, 0)

    def test_rollback_witness_malformed_report_refuses(self):
        self._assert_refusal_rejects_rollback(self._malformed_report_refuses, "add")

    def test_rollback_witness_malformed_visual_refuses(self):
        self._assert_refusal_rejects_rollback(self._malformed_visual_refuses, "remove")

    def _malformed_report_refuses(self):
        ws, project, png = self._project(report="{")
        orphan = os.path.join(images._pending_dir(ws, project), "orphan.png")
        _write(orphan, b"ORPHAN-BYTES")
        before = self._maps(ws, project)
        with patch.object(images, "commit_bytes", wraps=images.commit_bytes) as commit, \
                patch.object(images, "replace_bytes", wraps=images.replace_bytes) as replace, \
                patch.object(images, "remove_file", wraps=images.remove_file) as remove, \
                patch.object(images, "write_text", wraps=images.write_text) as write:
            with self.assertRaises(PbzError) as caught:
                images.add(ws, project, png)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("report.json", caught.exception.detail)
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertNotIn(PNG.decode("latin1"), caught.exception.detail)
        self.assertEqual(self._maps(ws, project), before)
        self.assertEqual((commit.call_count, replace.call_count, remove.call_count, write.call_count),
                         (0, 0, 0, 0), "T20-1 mutation before refusal")

    def _malformed_visual_refuses(self):
        ws, project, png = self._project(report='{"resourcePackages":[]}\n', visual="{")
        images.add(ws, project, png)
        item = images.registered(common.read_text(images._report_json(project.mirror_report))[0])
        self.assertEqual(len(item), 1)
        name = next(iter(item))
        # Taken after the successful add: the refused remove must leave the pending image's
        # bytes, the report registration and every other pending file exactly as they are.
        before = self._maps(ws, project)
        with patch.object(images, "commit_bytes", wraps=images.commit_bytes) as commit, \
                patch.object(images, "replace_bytes", wraps=images.replace_bytes) as replace, \
                patch.object(images, "remove_file", wraps=images.remove_file) as remove, \
                patch.object(images, "write_text", wraps=images.write_text) as write:
            with self.assertRaises(PbzError) as caught:
                images.remove(ws, project, name)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("visual.json", caught.exception.detail.replace("\\", "/"))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertTrue(os.path.isfile(os.path.join(images._pending_dir(ws, project), name)))
        self.assertEqual(self._maps(ws, project), before)
        self.assertEqual((commit.call_count, replace.call_count, remove.call_count, write.call_count),
                         (0, 0, 0, 0), "T20-1 mutation before refusal")

    def test_mid_commit_restores_mirror_and_pending_including_orphan(self):
        ws, project, png = self._project()
        pend = images._pending_dir(ws, project)
        orphan = os.path.join(pend, "left-behind.png")
        _write(orphan, b"ORPHAN-BYTES")
        before = self._maps(ws, project)
        real = common.write_text

        def boom(path, text, bom=b"", *, root=None, **_kw):
            raise OSError("disk")

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                images.add(ws, project, png)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(self._maps(ws, project), before)
        self.assertEqual(open(orphan, "rb").read(), b"ORPHAN-BYTES")
        self.assertEqual(list(Path(ws.root).rglob("*.pbz-tmp")), [])
        self.assertIs(real, common.write_text)

    def test_mid_commit_one_shot_failure_on_second_target_restores(self):
        # Path-aware one-shot companion to the persistent-failure test above:
        # the commit's intended targets are the staged pending image (written
        # via write_bytes) and report.json (via write_text). Unrelated writes
        # do not consume the fault, the first intended mutation lands, and the
        # fault fires exactly once on the second distinct intended target so
        # rollback must undo a real change; later and rollback calls proceed.
        ws, project, png = self._project()
        pend = images._pending_dir(ws, project)
        orphan = os.path.join(pend, "left-behind.png")
        _write(orphan, b"ORPHAN-BYTES")
        before = self._maps(ws, project)
        report = images._report_json(project.mirror_report)

        def intended(path):
            path = str(path)
            return path == report or (
                os.path.dirname(path) == pend and path != orphan)

        real_text = common.write_text
        real_bytes = common.write_bytes
        attempted, successful, at_fault = [], [], {}

        def gate(path):
            attempted.append(str(path))
            distinct = list(dict.fromkeys(p for p in attempted if intended(p)))
            if len(distinct) == 2 and "target" not in at_fault:
                at_fault["target"] = str(path)
                at_fault["attempted"] = list(attempted)
                at_fault["successful"] = list(successful)
                raise OSError("disk")

        def boom_text(path, text, bom=b"", *, root=None, **_kw):
            gate(path)
            result = real_text(path, text, bom, root=root)
            successful.append(str(path))
            return result

        def boom_bytes(path, data, *, root=None, **_kw):
            gate(path)
            result = real_bytes(path, data, root=root)
            successful.append(str(path))
            return result

        with patch("pbz.common.write_text", boom_text), \
                patch("pbz.common.write_bytes", boom_bytes):
            with self.assertRaises(PbzError) as caught:
                images.add(ws, project, png)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertIn("target", at_fault, "second intended target was never attempted")
        self.assertTrue(intended(at_fault["target"]), at_fault)
        self.assertIn(at_fault["target"], at_fault["attempted"])
        landed = [p for p in at_fault["successful"] if intended(p)]
        self.assertGreaterEqual(len(landed), 1, at_fault)
        self.assertNotIn(at_fault["target"], landed)
        self.assertEqual(self._maps(ws, project), before)
        self.assertEqual(Path(orphan).read_bytes(), b"ORPHAN-BYTES")
        self.assertEqual(list(Path(ws.root).rglob("*.pbz-tmp")), [])

    def test_decoded_strings_find_escaped_path_in_mcp_envelope(self):
        path = r"C:\synthetic\private\dot.png"
        envelope = {"content": [{"type": "text", "text": json.dumps({"detail": path})}],
                    "isError": True}
        self.assertNotIn(path, json.dumps(envelope))
        self.assertIn(path, _decoded_strings(envelope))

    def test_recovery_output_has_no_paths_bytes_or_exception_text(self):
        for via_mcp in (False, True):
            with self.subTest(via_mcp=via_mcp):
                ws, project, png = self._project()
                pending = images._pending_dir(ws, project)
                report = images._report_json(project.mirror_report)
                calls = []
                real_remove = os.remove

                def boom(path, text, bom=b"", *, root=None, **_kw):
                    calls.append(("write_text", path))
                    raise OSError(SECRET)

                def bad_remove(path, *args, **kwargs):
                    if os.path.commonpath([os.path.abspath(path), pending]) == pending:
                        calls.append(("pending_remove", os.fspath(path)))
                        raise OSError(SECRET)
                    return real_remove(path, *args, **kwargs)

                def fake_bounded(command, cwd=None, env=None, timeout=None, mid=0):
                    fake_bounded.calls.append(command)
                    out = io.StringIO()
                    with redirect_stdout(out):
                        code = cli.main(command[3:])
                    return code, out.getvalue().encode("utf-8"), None
                fake_bounded.calls = []

                argv = ["--workspace", ws.root, "--project", "Mini", "image", "add", png]
                with patch("pbz.cli.find_workspace", return_value=ws), \
                        patch("pbz.common.write_text", boom), patch("os.remove", bad_remove):
                    if via_mcp:
                        with patch("pbz.mcp._bounded_output", fake_bounded):
                            mcp_out = mcp.call_tool("image", {"action": "add", "target": png,
                                                    "workspace": ws.root, "project": "Mini"}, ws.root, None)
                        self.assertTrue(fake_bounded.calls)
                        self.assertTrue(mcp_out["isError"])
                        text = json.dumps(mcp_out)
                    else:
                        buf = io.StringIO()
                        with redirect_stdout(buf):
                            rc = cli.main(argv)
                        self.assertNotEqual(rc, 0)
                        text = buf.getvalue()
                self.assertIn(("write_text", report), calls)
                self.assertTrue(any(kind == "pending_remove" for kind, _path in calls))
                self.assertIn("RECOVERY_REQUIRED", text)
                decoded = list(_decoded_strings(mcp_out if via_mcp else text))
                for banned in (SECRET, ws.private, ws.root, png, "ORPHAN", PNG.decode("latin1"), "OSError", ".pbz-restore"):
                    self.assertNotIn(banned, text)
                    for value in decoded:
                        self.assertNotIn(banned, value)
                self.assertEqual(list(Path(ws.root).rglob("*.pbz-tmp")), [])

    # PKG-T4-01 GREEN T20-5
    def test_image_add_skips_occupied_pending_name(self):
        ws, project, png = self._project()
        pending = Path(images._pending_dir(ws, project))
        orphan = pending / "dot000000000000001.png"
        _write(orphan, b"ORPHAN-BYTES")

        with patch.object(images.secrets, "randbelow", side_effect=[1, 2]):
            result = images.add(ws, project, png)

        item = "dot000000000000002.png"
        self.assertEqual(result["result"], "STAGED")
        self.assertEqual(result["item"], item)
        self.assertEqual(_bytes(pending), {orphan.name: b"ORPHAN-BYTES", item: PNG})
        report = Path(images._report_json(project.mirror_report))
        self.assertEqual(set(images.registered(report.read_text(encoding="utf-8"))), {item})

    def test_remove_failure_restores_registration_and_pending_image(self):
        from pbz import mirror_txn

        ws, project, png = self._project(visual='{"name": "v1"}')
        pending = Path(images._pending_dir(ws, project))
        orphan = pending / "orphan.png"
        _write(orphan, b"ORPHAN-BYTES")
        item = images.add(ws, project, png)["item"]
        staged = pending / item
        report = Path(images._report_json(project.mirror_report))
        self.assertIn(item, images.registered(report.read_text(encoding="utf-8")))
        self.assertEqual(staged.read_bytes(), PNG)
        before = self._maps(ws, project)
        at_fault = []
        real = mirror_txn.mark_applied

        def interrupt(path, after):
            if Path(path) == staged and after is None and not at_fault:
                at_fault.append((staged.exists(), images.registered(report.read_text(encoding="utf-8")),
                                 orphan.read_bytes()))
                raise OSError("injected failure after pending deletion")
            return real(path, after)

        with patch.object(mirror_txn, "mark_applied", interrupt), self.assertRaises(PbzError) as caught:
            images.remove(ws, project, item)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(at_fault, [(False, {}, b"ORPHAN-BYTES")])
        self.assertEqual(self._maps(ws, project), before)
        self.assertEqual(list(Path(ws.root).rglob("*.pbz-tmp")), [])

    def test_image_add_remove_preserves_pending_orphan(self):
        ws, project, png = self._project(report='{"settings": {"useStylableVisualContainerHeader": true}}',
                                         visual='{"name": "v1"}')
        pending = Path(images._pending_dir(ws, project))
        orphan = pending / "left-behind.png"
        _write(orphan, b"ORPHAN-BYTES")
        report = Path(images._report_json(project.mirror_report))
        report_key = os.path.relpath(report, ws.mirror)
        before = _bytes(ws.mirror)
        settings = json.loads(before.pop(report_key))["settings"]

        result = images.add(ws, project, png)
        item = result["item"]
        self.assertIn(item, images.registered(report.read_text(encoding="utf-8")))
        self.assertEqual((pending / item).read_bytes(), PNG)
        after_add = _bytes(pending)
        images.remove(ws, project, item)
        self.assertEqual(images.registered(report.read_text(encoding="utf-8")), {})
        self.assertEqual(json.loads(report.read_bytes())["settings"], settings)
        self.assertEqual(after_add, {orphan.name: b"ORPHAN-BYTES", item: PNG})
        self.assertEqual(_bytes(pending), {orphan.name: b"ORPHAN-BYTES"})
        after = _bytes(ws.mirror)
        del after[report_key]
        self.assertEqual(after, before)



class T206WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        required = {
            "test_images_atomic.py": {
                "test_remove_failure_restores_registration_and_pending_image": (
                    'images.remove',
                    'images.registered',
                    '_maps',
                ),
            },
            "test_a11y_atomic.py": {
                "test_phone_layout_creation_and_update_roll_back": (
                    'a11y.mobile',
                    'mobile.json',
                    '_bytes',
                ),
            },
            "test_style_atomic.py": {
                "test_canvas_all_refuses_later_malformed_page": (
                    'style.run_canvas',
                    'all_=True',
                    'REFUSED',
                ),
                "test_canvas_all_later_write_rolls_back": (
                    'style.run_canvas',
                    'all_=True',
                    '_bytes',
                ),
            },
        }
        for filename, scenarios in required.items():
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            functions = {node.name: node for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.FunctionDef)}
            for name, markers in scenarios.items():
                with self.subTest(file=filename, scenario=name):
                    self.assertIn(name, functions.keys() & scenarios.keys())
                    body = ast.get_source_segment(source, functions[name])
                    for marker in markers:
                        self.assertIn(marker, body)

if __name__ == "__main__":
    unittest.main()
