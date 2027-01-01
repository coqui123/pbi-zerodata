"""Offline checks that bookmark add and remove commit as one edit.

Run: python tests/test_bookmarks_atomic.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import bookmarks, cli, common  # noqa: E402
from pbz.common import PbzError  # noqa: E402

ROLLBACK_REGISTRY = []
PAGE = '{"name": "p1", "displayName": "Page", "width": 1280, "height": 720}\n'
VISUAL = {
    "name": "v1",
    "position": {"x": 10, "y": 10, "z": 0, "width": 100, "height": 80, "tabOrder": 0},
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


class _WriteFault:
    """Stands in for common.write_text and forwards *args/**kwargs to the real one.

    Fails once at call `at`; with persistent=True every later call fails too.
    Records every attempted path.
    """

    def __init__(self, *, at, persistent=False, record=None):
        self.real = common.write_text
        self.at, self.persistent, self.record = at, persistent, record
        self.paths, self.done, self.failed = [], [], []

    def __call__(self, *args, **kwargs):
        path = args[0] if args else kwargs["path"]
        self.paths.append(path)
        n = len(self.paths)
        if (n == self.at and not self.failed) or (self.persistent and self.failed):
            self.failed.append(path)
            if self.record:
                operation, prestate = self.record
                ROLLBACK_REGISTRY.append((operation, n, prestate, "persistent" if self.persistent else "fail-once"))
            raise OSError("disk")
        result = self.real(*args, **kwargs)
        self.done.append(path)
        return result


class BookmarkAtomicTests(unittest.TestCase):
    def _assert_fired(self, fault, name=None):
        """The fault fired at write `fault.at`, every earlier write completed first."""
        at = fault.at
        self.assertTrue(fault.failed, "the injected write fault never fired")
        if not fault.persistent:
            self.assertEqual(len(fault.failed), 1, fault.paths)
        self.assertGreaterEqual(len(fault.paths), at)
        self.assertEqual(fault.failed[0], fault.paths[at - 1], fault.paths)
        self.assertEqual(fault.done[:at - 1], fault.paths[:at - 1], "an earlier write did not complete")
        if name is not None:
            self.assertEqual(os.path.basename(fault.failed[0]), name, fault.paths)

    def _project(self, meta="{}"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        base = os.path.join(project.mirror_report, "definition")
        _write(os.path.join(base, "pages", "p1", "page.json"), PAGE)
        _write(os.path.join(base, "pages", "pages.json"), '{"pageOrder": ["p1"]}\n')
        _write(os.path.join(base, "pages", "p1", "visuals", "v1", "visual.json"), json.dumps(VISUAL))
        if meta is not None:
            _write(os.path.join(base, "bookmarks", "bookmarks.json"), meta)
        return ws, project

    def _add_second_write_failure(self, persistent):
        ws, project = self._project(meta=None)
        before = _bytes(ws.mirror)
        fault = _WriteFault(at=2, persistent=persistent, record=("add", "meta-absent"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(PbzError) as caught:
                bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertGreaterEqual(len(fault.paths), 2)
        # The second write is the bookmarks.json metadata, after the bookmark file.
        self._assert_fired(fault, name="bookmarks.json")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def test_add_second_write_rolls_back(self):
        self._add_second_write_failure(persistent=False)

    def test_add_second_write_persistent_failure_rolls_back(self):
        self._add_second_write_failure(persistent=True)

    def test_add_empty_only_refuses_before_writing(self):
        ws, project = self._project(meta=None)
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            bookmarks.add(ws, project, "Shown", "Page", only=[])
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(
            caught.exception.detail,
            "only must name at least one visual; omit only to apply the bookmark to all visuals",
        )
        self.assertEqual(_bytes(ws.mirror), before)

    def test_cli_omitted_only_is_none(self):
        args = cli.argument_parser().parse_args(["bookmark", "add", "Shown", "--page", "Page"])
        self.assertIsNone(args.only)

    def test_remove_meta_failure_restores_bookmark(self):
        ws, project = self._project(meta=None)
        made = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        before = _bytes(ws.mirror)
        # Every write fails; remove's only write is the bookmarks.json metadata.
        fault = _WriteFault(at=1, persistent=True, record=("remove", "single-bookmark"))

        with patch("pbz.common.write_text", fault):
            with self.assertRaises(PbzError) as caught:
                bookmarks.remove(ws, project, "Shown")
            self.assertEqual(caught.exception.code, "FAILED")
        self.assertEqual(len(fault.paths), 1, fault.paths)
        self._assert_fired(fault, name="bookmarks.json")
        self.assertEqual(_bytes(ws.mirror), before)
        self.assertTrue(any(made["name"] in k for k in before))
        self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])

    def _assert_rollback(self, ws, operation, position, prestate, action, name=None):
        # Fail-once first, then persistent; a full rollback lets both run on the same fixture.
        before = _bytes(ws.mirror)
        after = None
        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                fault = _WriteFault(at=position, persistent=persistent, record=(operation, prestate))

                with patch("pbz.common.write_text", fault):
                    with self.assertRaises(PbzError) as caught:
                        action()
                self.assertEqual(caught.exception.code, "FAILED")
                self.assertGreaterEqual(len(fault.paths), position)
                self._assert_fired(fault, name=name)
                after = _bytes(ws.mirror)
                self.assertEqual(after, before)
                self.assertEqual(list(Path(ws.mirror).rglob("*.pbz-tmp")), [])
        return after

    def test_add_rollback_with_existing_metadata(self):
        ws, project = self._project(meta="{}")
        self._assert_rollback(
            ws, "add", 2, "meta-existing",
            lambda: bookmarks.add(ws, project, "Shown", "Page", hide=["v1"]), name="bookmarks.json",
        )

    def test_add_rollback_with_sibling(self):
        ws, project = self._project()
        sibling = bookmarks.add(ws, project, "Sibling", "Page", hide=["v1"])
        after = self._assert_rollback(
            ws, "add", 2, "sibling",
            lambda: bookmarks.add(ws, project, "Shown", "Page", hide=["v1"]), name="bookmarks.json",
        )
        self.assertTrue(any(Path(path).name == sibling["name"] + ".bookmark.json" for path in after))

    def test_remove_rollback_with_sibling(self):
        ws, project = self._project()
        shown = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        sibling = bookmarks.add(ws, project, "Sibling", "Page", hide=["v1"])
        after = self._assert_rollback(
            ws, "remove", 1, "sibling", lambda: bookmarks.remove(ws, project, "Shown"), name="bookmarks.json",
        )
        self.assertIn(shown["name"] + ".bookmark.json", {Path(path).name for path in after})
        self.assertIn(sibling["name"] + ".bookmark.json", {Path(path).name for path in after})

    def test_invalid_items_refused_before_writing(self):
        for items in ({}, "bad", [{"name": "group"}, 1]):
            with self.subTest(items=items):
                ws, project = self._project(meta=json.dumps({"items": items}))
                before = _bytes(ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(_bytes(ws.mirror), before)

    def test_null_items_accepts_new_bookmark(self):
        ws, project = self._project(meta='{"items": null, "extra": 1}')
        added = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        self.assertEqual(bookmarks._meta(project)[1], {"items": [{"name": added["name"]}], "extra": 1})

    def test_listing_skips_non_object_bookmarks(self):
        ws, project = self._project()
        for name, value in (("bad", []), ("good", {"displayName": "Shown"})):
            _write(os.path.join(bookmarks._bdir(project), name + ".bookmark.json"), json.dumps(value))
        self.assertEqual([b["name"] for b in bookmarks.list_(ws, project)["bookmarks"]], ["good"])
        self.assertEqual(bookmarks.find(project, "Shown"), "good")

    def test_listing_ignores_malformed_nested_nodes(self):
        ws, project = self._project()
        hidden = {"singleVisual": {"display": {"mode": "hidden"}}}
        for extra in ({"options": 1}, {"explorationState": 1}, {"explorationState": {"sections": 1}},
                      {"section": 1}, {"section": {"visualContainers": 1}}, {"container": 1},
                      {"container": {"singleVisual": 1}}, {"container": {"singleVisual": {"display": 1}}}):
            with self.subTest(extra=extra):
                visuals = {"v1": hidden, "bad": extra.get("container", {})}
                sections = {"p1": {"visualContainers": visuals}, "bad": extra.get("section", {})}
                data = {"explorationState": extra.get("explorationState", {"sections": sections}),
                        "options": extra.get("options", {})}
                _write(os.path.join(bookmarks._bdir(project), "one.bookmark.json"), json.dumps(data))
                row, = bookmarks.list_(ws, project)["bookmarks"]
                self.assertEqual(row["hidden_visuals"], 0 if "explorationState" in extra else 1)
                self.assertTrue(row["captures_data"])

    def test_malformed_meta_refuses(self):
        ws, project = self._project(meta="{")
        before = _bytes(ws.mirror)
        with self.assertRaises(PbzError) as caught:
            bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("bookmarks.json", caught.exception.detail.replace("\\", "/"))
        self.assertNotIn("Expecting", caught.exception.detail)
        self.assertEqual(_bytes(ws.mirror), before)

    def test_files_match_touched_paths(self):
        ws, project = self._project()
        before = _bytes(ws.mirror)
        out = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        after = _bytes(ws.mirror)
        changed = {rel for rel in before.keys() | after.keys() if before.get(rel) != after.get(rel)}
        files = [os.path.normpath(rel) for rel in out["files"]]
        self.assertEqual(len(out["files"]), 2)
        for rel in files:
            self.assertTrue(os.path.isfile(os.path.join(ws.mirror, rel)))
        self.assertEqual(len(set(files)), len(files))
        self.assertEqual(set(files), changed)

    def test_bookmark_add_and_remove_commit_once(self):
        ws, project = self._project()
        sibling = bookmarks.add(ws, project, "Sibling", "Page")
        before = _bytes(ws.mirror)
        directory = Path(project.mirror_report, "definition", "bookmarks")
        meta = directory / "bookmarks.json"

        with patch.object(bookmarks, "commit_bytes", wraps=common.commit_bytes) as commit:
            added = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        commit.assert_called_once()
        path = directory / (added["name"] + ".bookmark.json")
        doc = json.loads(path.read_bytes())
        self.assertEqual((doc["displayName"], doc["name"]), ("Shown", added["name"]))
        state = doc["explorationState"]
        container = state["sections"][state["activeSection"]]["visualContainers"]["v1"]
        self.assertEqual(container["singleVisual"]["display"]["mode"], "hidden")
        self.assertEqual([item["name"] for item in json.loads(meta.read_bytes())["items"]],
                         [sibling["name"], doc["name"]])
        after_add = _bytes(ws.mirror)
        expected = {os.path.relpath(file, ws.mirror) for file in (meta, path)}
        changed = {rel for rel in before.keys() | after_add.keys() if before.get(rel) != after_add.get(rel)}
        self.assertEqual(changed, expected)
        self.assertEqual({os.path.normpath(rel) for rel in added["files"]}, expected)

        with patch.object(bookmarks, "commit_bytes", wraps=common.commit_bytes) as commit:
            removed = bookmarks.remove(ws, project, "Shown")
        commit.assert_called_once()
        self.assertEqual(removed["name"], doc["name"])
        self.assertEqual({os.path.normpath(rel) for rel in removed["files"]}, expected)
        self.assertFalse(path.exists())
        self.assertEqual([item["name"] for item in json.loads(meta.read_bytes())["items"]], [sibling["name"]])
        after_remove = _bytes(ws.mirror)
        meta_rel = os.path.relpath(meta, ws.mirror)
        self.assertEqual({k: v for k, v in after_remove.items() if k != meta_rel},
                         {k: v for k, v in before.items() if k != meta_rel})

    def test_bookmark_retries_after_rollback(self):
        ws, project = self._project(meta=None)
        add = lambda: bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        self._assert_rollback(ws, "add", 2, "meta-absent", add, name="bookmarks.json")
        added = add()
        remove = lambda: bookmarks.remove(ws, project, "Shown")
        self._assert_rollback(ws, "remove", 1, "single-bookmark", remove, name="bookmarks.json")
        removed = remove()
        self.assertEqual(removed["name"], added["name"])
        meta = Path(project.mirror_report, "definition", "bookmarks", "bookmarks.json")
        self.assertEqual(json.loads(meta.read_bytes())["items"], [])
        self.assertFalse(meta.with_name(added["name"] + ".bookmark.json").exists())

    def test_add_suppresses_data_capture(self):
        ws, project = self._project()
        out = bookmarks.add(ws, project, "Shown", "Page", hide=["v1"])
        text = Path(os.path.join(project.mirror_report, "definition", "bookmarks", out["name"] + ".bookmark.json")).read_text(encoding="utf-8")
        self.assertIn('"suppressData": true', text)


class BookmarkTouchedPathsWitness(unittest.TestCase):
    def test_t18_3_target_rejects_inexact_touched_paths(self):
        real_add = bookmarks.add

        for replacement in ("duplicate", "unrelated"):
            with self.subTest(replacement=replacement):
                injected = []

                def add_with_inexact_files(ws, project, *args, **kwargs):
                    out = real_add(ws, project, *args, **kwargs)
                    bookmark, metadata = out["files"]
                    pages = Path(project.mirror_report, "definition", "pages", "pages.json")
                    other = bookmark if replacement == "duplicate" else pages.relative_to(ws.mirror).as_posix()
                    injected.append((other, metadata, Path(ws.mirror, other).is_file()))
                    return dict(out, files=[bookmark, other])

                target = BookmarkAtomicTests("test_files_match_touched_paths")
                result = unittest.TestResult()
                with patch.object(bookmarks, "add", side_effect=add_with_inexact_files) as sabotaged:
                    target.run(result)

                self.assertEqual(result.errors, [])
                self.assertEqual(result.skipped, [])
                sabotaged.assert_called_once()
                self.assertEqual(len(injected), 1, "sabotage did not return a replacement")
                other, metadata, exists = injected[0]
                self.assertNotEqual(other, metadata)
                self.assertTrue(exists, "replacement path did not exist during the target test")
                self.assertEqual(len(result.failures), 1, "target accepted inexact touched paths")


class BookmarkResolutionTests(unittest.TestCase):
    """A-bookmarks-2: a reference that names an ID resolves to that ID's owner in
    find() and add() alike; case-insensitive ambiguity is an explicit error."""

    def _project(self, two_visuals=False, bookmark_files=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        ws = common.Workspace(root)
        _write(os.path.join(root, "Mini.pbip"), "{}")
        project = common.Project(ws, "Mini")
        base = os.path.join(project.mirror_report, "definition")
        _write(os.path.join(base, "pages", "p1", "page.json"), PAGE)
        _write(os.path.join(base, "pages", "pages.json"), '{"pageOrder": ["p1"]}\n')
        visuals = [VISUAL]
        if two_visuals:
            visuals = [
                dict(VISUAL, name="2", position={"x": 10, "y": 10, "z": 0, "width": 100, "height": 80, "tabOrder": 0}),
                dict(VISUAL, name="v1", position={"x": 200, "y": 10, "z": 0, "width": 100, "height": 80, "tabOrder": 1}),
            ]
        for v in visuals:
            _write(os.path.join(base, "pages", "p1", "visuals", v["name"], "visual.json"), json.dumps(v))
        for bid, display in (bookmark_files or {}).items():
            _write(os.path.join(base, "bookmarks", bid + ".bookmark.json"), json.dumps({"displayName": display}))
        return ws, project

    def test_hide_by_id_names_the_id_owner(self):
        ws, project = self._project(two_visuals=True)
        out = bookmarks.add(ws, project, "Bm", "Page", hide=["2"])
        self.assertEqual(out["hidden"], ["2"])

    def test_hide_controls(self):
        ws, project = self._project(two_visuals=True)
        self.assertEqual(bookmarks.add(ws, project, "BmA", "Page", hide=["1"])["hidden"], ["2"])
        self.assertEqual(bookmarks.add(ws, project, "BmB", "Page", hide=["v1"])["hidden"], ["v1"])

    def test_hide_or_show_outside_only_refuses_before_writing(self):
        for option in ("hide", "show"):
            with self.subTest(option=option):
                ws, project = self._project(two_visuals=True)
                before = _bytes(ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    bookmarks.add(ws, project, "Bm", "Page", only=["2"], **{option: ["v1"]})
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertIn("v1", caught.exception.detail)
                self.assertEqual(_bytes(ws.mirror), before)

    def test_hide_with_unrestricted_or_matching_scope(self):
        ws, project = self._project(two_visuals=True)
        for name, only, expected in (("All", None, {"2", "v1"}), ("Scoped", ["v1"], {"v1"})):
            with self.subTest(only=only):
                out = bookmarks.add(ws, project, name, "Page", hide=["v1"], only=only)
                self.assertEqual(out["hidden"], ["v1"])
                path = Path(ws.mirror, out["files"][0])
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(set(data["explorationState"]["sections"]["p1"]["visualContainers"]), expected)
                self.assertEqual(data["options"].get("targetVisualNames"), only)

    def test_find_id_beats_display_name(self):
        _ws, project = self._project(bookmark_files={"BookmarkAAA": "BookmarkBBB", "BookmarkBBB": "Other"})
        self.assertEqual(bookmarks.find(project, "BookmarkBBB"), "BookmarkBBB")
        self.assertEqual(bookmarks.find(project, "other"), "BookmarkBBB")

    def test_find_ambiguous_display_name(self):
        _ws, project = self._project(bookmark_files={"BookmarkC1": "Other", "BookmarkC2": "Other"})
        with self.assertRaises(PbzError) as caught:
            bookmarks.find(project, "Other")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")

    def test_find_unknown_and_plain(self):
        _ws, project = self._project(bookmark_files={"BookmarkX": "Plain"})
        with self.assertRaises(PbzError) as caught:
            bookmarks.find(project, "Nope")
        self.assertEqual(caught.exception.code, "NOT_FOUND")
        self.assertEqual(bookmarks.find(project, "plain"), "BookmarkX")
        self.assertEqual(bookmarks.find(project, "BookmarkX"), "BookmarkX")

    def _assert_case_variant_ids(self, project):
        self.assertEqual(bookmarks.find(project, "BookmarkAAA"), "BookmarkAAA")
        self.assertEqual(bookmarks.find(project, "bookmarkaaa"), "bookmarkaaa")
        with self.assertRaises(PbzError) as caught:
            bookmarks.find(project, "BOOKMARKAAA")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertIn("BOOKMARKAAA", str(caught.exception))
        self.assertIn("BookmarkAAA", str(caught.exception))
        self.assertIn("bookmarkaaa", str(caught.exception))
        self.assertEqual(bookmarks.find(project, "second"), "bookmarkaaa")

    def test_find_case_variant_ids(self):
        _ws, project = self._project(bookmark_files={"BookmarkAAA": "First", "bookmarkaaa": "Second"})
        bdir = os.path.join(project.mirror_report, "definition", "bookmarks")
        if not {"BookmarkAAA.bookmark.json", "bookmarkaaa.bookmark.json"} <= set(os.listdir(bdir)):
            self.skipTest("filesystem cannot represent case-variant bookmark files")
        self._assert_case_variant_ids(project)

    def test_find_case_variant_ids_mapping(self):
        _ws, project = self._project()
        mapping = {"BookmarkAAA": {"displayName": "First"}, "bookmarkaaa": {"displayName": "Second"}}
        with patch.object(bookmarks, "_all", return_value=mapping):
            self._assert_case_variant_ids(project)


class ZRollbackCensus(unittest.TestCase):
    def test_rollback_census(self):
        ROLLBACK_REGISTRY.clear()
        suite = unittest.TestLoader().loadTestsFromTestCase(BookmarkAtomicTests)
        unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        required = {("add", 2, "meta-absent"), ("add", 2, "meta-existing"), ("add", 2, "sibling")}
        covered = {(operation, position, prestate) for operation, position, prestate, _ in ROLLBACK_REGISTRY}
        with self.subTest(requirement="add"):
            self.assertEqual(sorted(required - covered), [], "missing bookmark add rollback cases")
        with self.subTest(requirement="remove"):
            self.assertTrue(any(operation == "remove" and prestate == "sibling"
                                for operation, _, prestate in covered),
                            "missing sibling bookmark removal rollback")


if __name__ == "__main__":
    unittest.main()
