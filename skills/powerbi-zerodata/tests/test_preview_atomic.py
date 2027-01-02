"""Preview plans every page, then commits once. Specs are an object or a mirror path.

Run: python tests/test_preview_atomic.py
"""
from __future__ import annotations

import hashlib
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
sys.path.insert(0, os.path.join(SKILL, "tests"))

from pbz import cli, common, mcp, preview  # noqa: E402
from pbz.common import PbzError  # noqa: E402
from test_revert_atomic import _audit_transaction_artifacts  # noqa: E402

PAGE = {"name": "p", "displayName": "Page", "width": 1280, "height": 720}


def _path_key(path: str) -> tuple[str, str]:
    # Resolve only the parent directory (temp path spellings differ on
    # Windows); the final component is compared exactly, so a write
    # through a destination alias still fails eligibility.
    return (os.path.normcase(os.path.realpath(os.path.dirname(path))),
            os.path.basename(path))


def _files(root: str) -> dict[str, bytes]:
    out = {}
    if not os.path.isdir(root):
        return out
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root).replace("\\", "/")] = f.read()
    return out


class PreviewAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.tmp.name
        self.ws, self.project = self._workspace(root)

    def _workspace(self, root):
        ws = common.Workspace(root)
        with open(os.path.join(root, "Mini.pbip"), "w", encoding="utf-8") as f:
            f.write("{}")
        project = ws.project()
        for pid in ("p1", "p2"):
            folder = os.path.join(project.mirror_report, "definition", "pages", pid)
            os.makedirs(folder)
            with open(os.path.join(folder, "page.json"), "w", encoding="utf-8") as f:
                json.dump(dict(PAGE, name=pid, displayName=pid), f)

        return ws, project

    def test_preview_commit_boundary(self):
        before = _files(self.ws.mirror)
        with patch.object(preview, "commit_bytes", wraps=preview.commit_bytes) as commit:
            with self.assertRaises(common.PbzError) as caught:
                preview.run(self.ws, self.project, page="missing")
            self.assertEqual(caught.exception.code, "NOT_FOUND")
            commit.assert_not_called()
            self.assertEqual(_files(self.ws.mirror), before)
            preview.run(self.ws, self.project)
            self.assertEqual(commit.call_count, 1)
            self.assertEqual(len(commit.call_args.args[0]), 4)

    def test_second_page_failure_restores_first(self):
        first = hashlib.sha256(b"p1").hexdigest()[:20]
        second = hashlib.sha256(b"p2").hexdigest()[:20]
        out = os.path.join(self.ws.mirror, "previews")
        os.makedirs(out)
        seeded = os.path.join(out, first + ".svg")
        with open(seeded, "wb") as f:
            f.write(b"OLD")
        before = _files(self.ws.mirror)
        # Eligible final destinations, enumerated before the fault is armed:
        # each page's svg and json outputs under previews/.
        eligible = {os.path.join(out, stem + ext)
                    for stem in (first, second) for ext in (".svg", ".json")}
        real = common.write_text
        events = []

        def boom(path, text, bom=b"", *, root=None, **_kw):
            if second in path.replace("\\", "/"):
                events.append(("failed", path, None))
                raise OSError("second")
            result = real(path, text, bom, root=root)
            with open(path, "rb") as f:
                events.append(("completed", path, f.read()))
            return result

        with patch("pbz.common.write_text", boom):
            with self.assertRaises(PbzError) as caught:
                preview.run(self.ws, self.project)
        self.assertEqual(caught.exception.code, "FAILED")
        failed = [path for kind, path, _data in events if kind == "failed"]
        self.assertTrue(failed, "the intended second-page fault never fired")
        self.assertIn(second, failed[0].replace("\\", "/"))
        first_svg = os.path.join(out, first + ".svg")
        self.assertIn(first_svg, eligible)
        completed_first = [(index, data) for index, (kind, path, data) in enumerate(events)
                           if kind == "completed"
                           and _path_key(path) == _path_key(first_svg)]
        self.assertTrue(completed_first,
                        "the first-page SVG was not published before the fault")
        first_index, first_bytes = completed_first[0]
        self.assertNotEqual(first_bytes, b"OLD",
                            "first-page SVG content did not change")
        first_failure_index = next(index for index, (kind, _path, _data)
                                   in enumerate(events) if kind == "failed")
        self.assertLess(first_index, first_failure_index,
                        "first-page SVG completed after the second-page fault")
        eligible_keys = {_path_key(p) for p in eligible}
        for kind, path, _data in events:
            if kind == "completed":
                self.assertIn(_path_key(path), eligible_keys,
                              "completed write is not an eligible final destination")
        self.assertEqual(_files(self.ws.mirror), before)
        _audit_transaction_artifacts(self, self.ws.mirror)
        self.assertEqual(open(seeded, "rb").read(), b"OLD")
        self.assertEqual(list(Path(self.ws.mirror).rglob("*.pbz-tmp")), [])

    def test_inline_mcp_and_mirror_path_round_trip(self):
        spec = {"version": 1}
        payloads = {}
        artifacts = {}

        def normalize(record):
            for field in ("svg", "metadata"):
                record[field] = os.path.basename(record[field])

        for route in ("inline", "path", "mcp"):
            root = os.path.join(self.tmp.name, route)
            os.makedirs(root)
            ws, _project = self._workspace(root)
            if route == "mcp":
                out = mcp.call_tool("preview", {"spec": spec, "workspace": ws.root,
                                                "project": "Mini"}, ws.root, None)
                self.assertFalse(out["isError"])
                payload = json.loads(out["content"][0]["text"])
            else:
                arg = json.dumps(spec)
                if route == "path":
                    arg = "spec.json"
                    with open(os.path.join(ws.mirror, arg), "w", encoding="utf-8") as f:
                        json.dump(spec, f)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(["--workspace", ws.root, "--project", "Mini",
                                   "preview", "--spec", arg])
                self.assertEqual(rc, 0, route)
                payload = json.loads(buf.getvalue())

            self.assertEqual(payload["result"], "GENERATED", route)
            self.assertEqual([page["page"] for page in payload["pages"]], ["p1", "p2"], route)
            files = _files(os.path.join(ws.mirror, "previews"))
            self.assertEqual(len(files), 4, route)
            for page in payload["pages"]:
                normalize(page)
                self.assertIn(page["svg"], files, route)
                self.assertIn(page["metadata"], files, route)
            self.assertEqual(sorted(Path(name).suffix for name in files),
                             [".json", ".json", ".svg", ".svg"], route)
            payloads[route] = payload
            artifacts[route] = {}
            for name, data in files.items():
                if name.endswith(".json"):
                    data = json.loads(data)
                    normalize(data)
                artifacts[route][name] = data

        for route in ("path", "mcp"):
            self.assertEqual(payloads[route], payloads["inline"], route)
            self.assertEqual(artifacts[route], artifacts["inline"], route)

    def test_outside_mirror_path_is_refused(self):
        outside = os.path.join(self.tmp.name, "outside.json")
        nested = os.path.join(self.tmp.name, "nest")
        os.makedirs(nested)
        with open(os.path.join(nested, "Mini.pbip"), "w", encoding="utf-8") as f:
            f.write("{}")
        ws = common.Workspace(nested)
        folder = os.path.join(ws.project().mirror_report, "definition", "pages", "p1")
        os.makedirs(folder)
        with open(os.path.join(folder, "page.json"), "w", encoding="utf-8") as f:
            json.dump(dict(PAGE, name="p1"), f)
        secret = "SECRET_SPEC_BODY"
        with open(outside, "w", encoding="utf-8") as f:
            f.write(secret)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--workspace", nested, "--project", "Mini", "preview", "--spec", outside])
        text = buf.getvalue()
        self.assertNotEqual(rc, 0)
        self.assertIn("REFUSED", text)
        self.assertNotIn(secret, text)
        self.assertFalse(os.path.isdir(os.path.join(ws.mirror, "previews")))


if __name__ == "__main__":
    unittest.main()
