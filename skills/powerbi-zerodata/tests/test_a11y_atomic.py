"""Offline checks that tab order and phone layout commit as one edit.

Run: python tests/test_a11y_atomic.py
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

from pbz import a11y, cli, common, mcp  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _visual(name, y, tab):
    return {
        "name": name,
        "position": {"x": 10, "y": y, "z": 0, "width": 100, "height": 40, "tabOrder": tab},
        "visual": {"visualType": "card"},
    }


def _bytes(root: str) -> dict[str, bytes]:
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def assert_recovery_failure(test, ws, targets, invoke, command, argv, args, transport):
    secret = "synthetic recovery exception"
    original = {str(path): path.read_bytes() for path in targets}
    applied, failed, restoration = [], [], []
    write_text, replace_bytes = common.write_text, common.replace_bytes

    def fail_apply(path, *args, **kwargs):
        if path in original and applied and path != applied[0]:
            failed.append(path)
            raise OSError(secret)
        result = write_text(path, *args, **kwargs)
        if path in original:
            test.assertNotEqual(Path(path).read_bytes(), original[path])
            applied.append(path)
        return result

    def fail_restore(path, data, **kwargs):
        if failed and path == applied[0]:
            test.assertEqual(data, original[path])
            restoration.append(path)
            raise OSError(secret)
        return replace_bytes(path, data, **kwargs)

    def raw_cli(argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(argv)
        return code, out.getvalue().encode("utf-8"), None

    with patch.object(cli, "find_workspace", return_value=ws), \
            patch.object(common, "write_text", fail_apply), \
            patch.object(common, "replace_bytes", fail_restore):
        if transport == "api":
            with test.assertRaises(PbzError) as caught:
                invoke()
            test.assertEqual(caught.exception.code, "RECOVERY_REQUIRED")
            text = None
        elif transport == "cli":
            code, raw, _error = raw_cli(["--workspace", ws.root, "--project", "Mini", command, *argv])
            test.assertNotEqual(code, 0)
            text = raw.decode("utf-8")
        else:
            with patch.object(mcp, "_bounded_output",
                              side_effect=lambda command, *_args: raw_cli(command[3:])) as bounded:
                out = mcp.call_tool(command, {**args, "workspace": ws.root, "project": "Mini"}, ws.root, None)
            bounded.assert_called_once()
            test.assertTrue(out["isError"])
            text = out["content"][0]["text"]

    test.assertEqual(len(applied), 1)
    test.assertEqual(failed, list(original.keys() - set(applied)))
    test.assertEqual(restoration, applied)
    test.assertEqual(list(Path(ws.root).rglob("*.pbz-tmp")), [])
    if text is not None:
        payload = json.loads(text)
        test.assertEqual(payload["error"], "RECOVERY_REQUIRED")
        detail = payload.get("detail", "")
        for banned in (secret, ws.root, ws.private, "OSError", *original):
            test.assertNotIn(banned, detail)
        for body in original.values():
            test.assertNotIn(body.decode("utf-8"), detail)
            test.assertNotIn(repr(body), detail)


class A11yAtomicTests(unittest.TestCase):
    def _project(self, *, broken=False, mobile=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        base = os.path.join(project.mirror_report, "definition", "pages", "p1")
        _write(os.path.join(base, "page.json"), '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n')
        _write(os.path.join(project.mirror_report, "definition", "pages", "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "visuals", "v_ok", "visual.json"), json.dumps(_visual("v_ok", 10, 9000)))
        _write(os.path.join(base, "visuals", "v_next", "visual.json"),
               "{" if broken else json.dumps(_visual("v_next", 80, 9000)))
        if mobile:
            for vid, text in mobile.items():
                _write(os.path.join(base, "visuals", vid, "mobile.json"), text)
        return ws, project

    # PKG-T4-03 T20-8
    def test_a11y_failed_restoration_requires_recovery(self):
        for operation in ("a11y", "mobile"):
            for transport in ("api", "cli", "mcp"):
                with self.subTest(operation=operation, transport=transport):
                    old = '{"recoveryCanary": "synthetic original phone bytes", "position": {"x": 5, "y": 7, "width": 40, "height": 45}}'
                    ws, project = self._project(mobile={"v_ok": old, "v_next": old} if operation == "mobile" else None)
                    visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
                    if operation == "mobile":
                        invoke = lambda: a11y.mobile(ws, project, "Page", "all")
                        filename, argv, args = "mobile.json", ["Page", "all"], {"page": "Page", "visual": "all"}
                    else:
                        invoke = lambda: a11y.fix_tab_order(ws, project, "Page")
                        filename = "visual.json"
                        argv = ["--page", "Page", "--fix-tab-order"]
                        args = {"page": "Page", "fix_tab_order": True}
                    targets = {visuals / vid / filename for vid in ("v_ok", "v_next")}
                    assert_recovery_failure(self, ws, targets, invoke, operation, argv, args, transport)

    def test_tab_order_write_failure_rolls_back(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        real = common.write_text
        calls = {"n": 0}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError("disk")
            return real(path, text, bom, root=root)

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                a11y.fix_tab_order(ws, project, "Page")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_tab_order_one_shot_failure_on_second_target_rolls_back(self):
        # Path-aware one-shot companion to the persistent-failure test above:
        # unrelated writes do not consume the fault, the first intended
        # visual.json mutation lands, and the fault fires exactly once on the
        # second distinct intended target so rollback must undo a real change.
        ws, project = self._project()
        before = _bytes(ws.mirror)
        base = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals")
        intended = {os.path.join(base, vid, "visual.json") for vid in ("v_ok", "v_next")}
        real = common.write_text
        attempted, successful, at_fault = [], [], {}

        def boom(path, text, bom=b"", *, root=None, **_kw):
            attempted.append(str(path))
            distinct = list(dict.fromkeys(p for p in attempted if p in intended))
            if len(distinct) == 2 and "target" not in at_fault:
                at_fault["target"] = str(path)
                at_fault["attempted"] = list(attempted)
                at_fault["successful"] = list(successful)
                raise OSError("disk")
            result = real(path, text, bom, root=root)
            successful.append(str(path))
            return result

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                a11y.fix_tab_order(ws, project, "Page")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertIn("target", at_fault, "second intended target was never attempted")
        self.assertIn(at_fault["target"], intended)
        self.assertIn(at_fault["target"], at_fault["attempted"])
        landed = [p for p in at_fault["successful"] if p in intended]
        self.assertGreaterEqual(len(landed), 1, at_fault)
        self.assertNotIn(at_fault["target"], landed)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def _assert_refusal_rejects_rollback(self, refusal, operation):
        original = getattr(a11y, operation)
        restored = []

        def mutate_then_refuse(ws, project, *args, **kwargs):
            target = Path(project.mirror_report, "definition", "pages", "p1",
                          "visuals", "v_ok", "visual.json")
            before = target.read_bytes()
            changed = b"T20-1 temporary mutation"
            a11y.commit_bytes([("write_bytes", str(target), changed)], root=ws.mirror)
            try:
                self.assertEqual(target.read_bytes(), changed)
            finally:
                a11y.commit_bytes([("write_bytes", str(target), before)], root=ws.mirror)
            self.assertEqual(target.read_bytes(), before)
            restored.append(True)
            return original(ws, project, *args, **kwargs)

        with patch.object(a11y, operation, side_effect=mutate_then_refuse):
            try:
                with self.assertRaisesRegex(AssertionError, "T20-1 mutation before refusal"):
                    refusal()
            finally:
                self.assertEqual(restored, [True])

    def test_mutation_spy_records_successful_commit(self):
        ws, project = self._project()
        with patch.object(a11y, "commit_bytes", wraps=a11y.commit_bytes) as commit:
            a11y.fix_tab_order(ws, project, "Page")
        self.assertGreater(commit.call_count, 0)

    def test_rollback_witness_malformed_candidate_refuses(self):
        self._assert_refusal_rejects_rollback(self.test_malformed_candidate_refuses, "fix_tab_order")

    def test_rollback_witness_malformed_mobile_refuses(self):
        self._assert_refusal_rejects_rollback(self.test_malformed_mobile_refuses, "mobile")

    def test_rollback_witness_nonfinite_pos_refuses_before_write(self):
        self._assert_refusal_rejects_rollback(self.test_nonfinite_pos_refuses_before_write, "mobile")

    def test_malformed_candidate_refuses(self):
        ws, project = self._project(broken=True)
        before = _bytes(ws.mirror)
        with patch.object(a11y, "commit_bytes", wraps=a11y.commit_bytes) as commit:
            with self.assertRaises(PbzError) as caught:
                a11y.fix_tab_order(ws, project, "Page")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("v_next/visual.json", caught.exception.detail.replace("\\", "/"))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(commit.call_count, 0, "T20-1 mutation before refusal")

    def test_malformed_mobile_refuses(self):
        ws, project = self._project(mobile={"v_ok": "{"})
        before = _bytes(ws.mirror)
        with patch.object(a11y, "commit_bytes", wraps=a11y.commit_bytes) as commit:
            with self.assertRaises(PbzError) as caught:
                a11y.mobile(ws, project, "Page", "v_ok", pos="0,0,100,40")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("mobile.json", caught.exception.detail.replace("\\", "/"))
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(commit.call_count, 0, "T20-1 mutation before refusal")

    def test_nonfinite_pos_refuses_before_write(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        with patch.object(a11y, "commit_bytes", wraps=a11y.commit_bytes) as commit:
            with self.assertRaises(PbzError) as caught:
                a11y.mobile(ws, project, "Page", "v_ok", pos="nan,0,100,40")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(commit.call_count, 0, "T20-1 mutation before refusal")

    def test_remove_failure_restores_deletes(self):
        doc = '{"position": {"x": 0, "y": 0, "width": 10, "height": 10}}\n'
        ws, project = self._project(mobile={"v_ok": doc, "v_next": doc})
        before = _bytes(ws.mirror)
        real = os.remove
        calls = {"n": 0}

        def boom(path):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError("disk")
            return real(path)

        with patch("pbz.common.os.remove", boom):
            with self.assertRaises(PbzError) as caught:
                a11y.mobile(ws, project, "Page", "all", remove=True)
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_remove_one_shot_failure_on_second_target_restores_deletes(self):
        # Path-aware one-shot companion to the persistent-failure test above:
        # unrelated removes do not consume the fault, the first intended
        # mobile.json delete lands, and the fault fires exactly once on the
        # second distinct intended target so rollback must resurrect a delete.
        doc = '{"position": {"x": 0, "y": 0, "width": 10, "height": 10}}\n'
        ws, project = self._project(mobile={"v_ok": doc, "v_next": doc})
        before = _bytes(ws.mirror)
        base = os.path.join(project.mirror_report, "definition", "pages", "p1", "visuals")
        intended = {os.path.join(base, vid, "mobile.json") for vid in ("v_ok", "v_next")}
        real = os.remove
        attempted, successful, at_fault = [], [], {}

        def boom(path, *args, **kwargs):
            attempted.append(str(path))
            distinct = list(dict.fromkeys(p for p in attempted if p in intended))
            if len(distinct) == 2 and "target" not in at_fault:
                at_fault["target"] = str(path)
                at_fault["attempted"] = list(attempted)
                at_fault["successful"] = list(successful)
                raise OSError("disk")
            result = real(path, *args, **kwargs)
            successful.append(str(path))
            return result

        with patch("pbz.common.os.remove", boom):
            with self.assertRaises(PbzError) as caught:
                a11y.mobile(ws, project, "Page", "all", remove=True)
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertIn("target", at_fault, "second intended target was never attempted")
        self.assertIn(at_fault["target"], intended)
        self.assertIn(at_fault["target"], at_fault["attempted"])
        landed = [p for p in at_fault["successful"] if p in intended]
        self.assertGreaterEqual(len(landed), 1, at_fault)
        self.assertNotIn(at_fault["target"], landed)
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])


    # PKG-T4-01 GREEN T20-5
    def test_tab_order_commits_distinct_positions(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
        a11y.fix_tab_order(ws, project, "Page")
        after = _bytes(ws.mirror)
        for name, tab in (("v_ok", 0), ("v_next", 1000)):
            key = os.path.relpath(visuals / name / "visual.json", ws.mirror)
            expected = json.loads(before.pop(key))
            expected["position"]["tabOrder"] = tab
            self.assertEqual(json.loads(after.pop(key)), expected)
        self.assertEqual(after, before)

    def test_phone_layout_creation_and_update_roll_back(self):
        old = '{"position": {"x": 5, "y": 7, "width": 40, "height": 45}}'
        for existing in (False, True):
            with self.subTest(existing=existing):
                ws, project = self._project(mobile={"v_ok": old, "v_next": old} if existing else None)
                visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
                targets = {visuals / vid / "mobile.json" for vid in ("v_ok", "v_next")}
                before = _bytes(ws.mirror)
                landed = set()
                at_fault = []
                real = common.write_text

                def interrupt(path, *args, **kwargs):
                    path = Path(path)
                    if path in targets and path not in landed and landed and not at_fault:
                        at_fault.append(path)
                        raise OSError("injected later phone layout write")
                    real(str(path), *args, **kwargs)
                    if path in targets:
                        prior = before.get(os.path.relpath(path, ws.mirror))
                        self.assertNotEqual(path.read_bytes(), prior)
                        landed.add(path)

                with patch.object(common, "write_text", interrupt), self.assertRaises(PbzError) as caught:
                    a11y.mobile(ws, project, "Page", "all")
                self.assertEqual(caught.exception.code, "FAILED")
                self.assertEqual(len(landed), 1)
                self.assertEqual(at_fault, list(targets - landed))
                self.assertEqual(_bytes(ws.mirror), before)
                self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_mobile_write_persists_phone_position(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        mobile = Path(project.mirror_report, "definition", "pages", "p1", "visuals", "v_ok", "mobile.json")
        a11y.mobile(ws, project, "Page", "v_ok", pos="10,20,120,60")
        doc = json.loads(mobile.read_bytes())
        self.assertEqual([doc["position"][key] for key in ("x", "y", "width", "height")],
                         [10, 20, 120, 60])
        self.assertIn("/visualContainerMobileState/", doc["$schema"])
        after = _bytes(ws.mirror)
        del after[os.path.relpath(mobile, ws.mirror)]
        self.assertEqual(after, before)

    def test_mobile_remove_commits_all_selected_targets(self):
        position = json.dumps({"position": {"x": 0, "y": 0, "z": 0, "width": 100, "height": 40}})
        ws, project = self._project(mobile={"v_ok": position, "v_next": position})
        before = _bytes(ws.mirror)
        visuals = Path(project.mirror_report, "definition", "pages", "p1", "visuals")
        result = a11y.mobile(ws, project, "Page", "all", remove=True)
        self.assertCountEqual(result["removed"], ["v_ok", "v_next"])
        for name in ("v_ok", "v_next"):
            mobile = visuals / name / "mobile.json"
            self.assertFalse(mobile.exists())
            del before[os.path.relpath(mobile, ws.mirror)]
        self.assertEqual(_bytes(ws.mirror), before)




# PKG-T4-01 RED WITNESS T20-5
class T205WitnessTests(unittest.TestCase):
    def test_required_behavioral_coverage(self):
        import ast

        scenarios = (
            ("test_a11y_atomic.py", "test_tab_order_commits_distinct_positions",
             ('a11y.fix_tab_order(', 'tabOrder', 'assertEqual(')),
            ("test_a11y_atomic.py", "test_mobile_write_persists_phone_position",
             ('a11y.mobile(', 'pos=', 'assertEqual(')),
            ("test_a11y_atomic.py", "test_mobile_remove_commits_all_selected_targets",
             ('a11y.mobile(', '"all"', 'remove=True', 'assertFalse(')),
            ("test_style_atomic.py", "test_style_sets_title_show_on_both_visuals",
             ('style.run(', 'all_=True', 'title.show=true', 'assertEqual(')),
            ("test_images_atomic.py", "test_image_add_remove_preserves_pending_orphan",
             ('images.add(', 'images.remove(', 'orphan', 'assertEqual(')),
        )
        missing = []
        for filename, method, markers in scenarios:
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
            body = next((ast.get_source_segment(source, node)
                         for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.FunctionDef) and node.name == method), None)
            if body is None:
                missing.append(f"{method} is missing")
            else:
                missing.extend(
                    f"{method} lacks {marker}" for marker in markers if marker not in body
                )
        self.assertFalse(missing, "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
