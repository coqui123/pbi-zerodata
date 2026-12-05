"""A bad change-log line is skipped and never echoed. Run: python tests/test_docs_changelog.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from pbz import common, docs, mirror  # noqa: E402

SECRET = "SECRET_CHANGELOG_LINE_9f3a"


def _render_problems(doc, md=None, html=None):
    """Problems with the rendered changelog content, or [] when it is honest.

    Each representation is checked on its own (the document dump, the
    Markdown render, the HTML render): every kept stamp, and the INCOMPLETE
    status when present, must appear in each one, and the skipped line's
    content must appear in none of them.
    """
    if md is None:
        md = docs.render_md(doc)
    if html is None:
        html = docs.render_html(doc)
    wants = [row["stamp"] for row in doc["changelog"]]
    if doc.get("changelog_status") == "INCOMPLETE":
        wants.append("INCOMPLETE")
    problems = []
    for label, rendered in (("document dump", json.dumps(doc)),
                            ("Markdown render", md), ("HTML render", html)):
        problems += [f"{want!r} missing from the {label}" for want in wants if want not in rendered]
        problems += [f"{bad!r} leaked into the {label}" for bad in (SECRET, "not-json") if bad in rendered]
    return problems


def _collect(log_text):
    """A Parity workspace with its mirror pulled and the given push-log content
    (no file at all when log_text is None). Returns (doc, tmp); the caller owns
    tmp's cleanup."""
    tmp = tempfile.TemporaryDirectory()
    root = os.path.join(tmp.name, "ws")
    test_parity.build(root)
    ws = common.Workspace(root)
    ws.private = os.path.join(tmp.name, "private")
    os.makedirs(ws.private)
    project = ws.project()
    mirror.pull(ws, project)
    os.makedirs(ws.pbz_dir, exist_ok=True)
    if log_text is not None:
        with open(os.path.join(ws.pbz_dir, "push-log.jsonl"), "w", encoding="utf-8") as f:
            f.write(log_text)
    return docs.collect(ws, project), tmp


def _line(project, stamp, objects):
    return json.dumps({"project": project, "stamp": stamp, "objects": objects}) + "\n"


class DocsChangelogTests(unittest.TestCase):
    def test_valid_bad_valid_keeps_both_and_hides_the_bad_line(self):
        log = (_line("Parity", "s1", ["measure [A]"])
               + SECRET + " not-json\n"
               + _line("Other", "other", ["measure [Z]"])
               + _line("Parity", "s2", ["measure [B]"]))
        doc, tmp = _collect(log)
        self.addCleanup(tmp.cleanup)
        self.assertEqual([row["stamp"] for row in doc["changelog"]], ["s1", "s2"])
        self.assertEqual(doc["changelog_status"], "INCOMPLETE")
        self.assertEqual(doc["changelog_skipped"], 1)
        self.assertEqual(_render_problems(doc), [])

    def test_a_renderer_dropping_the_changelog_is_detected(self):
        # PKG-T1-12 (T54-4): doctor the Markdown render so it drops the kept
        # stamps and the INCOMPLETE note; the suite's rendered-content check
        # must catch the omission in that renderer itself.
        log = (_line("Parity", "s1", ["measure [A]"])
               + SECRET + " not-json\n"
               + _line("Parity", "s2", ["measure [B]"]))
        doc, tmp = _collect(log)
        self.addCleanup(tmp.cleanup)
        doctored = docs.render_md(doc)
        for gone in ("s1", "s2", "INCOMPLETE"):
            doctored = doctored.replace(gone, "")
        self.assertNotEqual(_render_problems(doc, md=doctored), [],
                            "a Markdown render without the changelog went undetected")

    def test_changelog_input_states(self):
        # PKG-T1-12 (T54-4): the documented _changelog input states, pinned.
        valid = _line("Parity", "s1", ["measure [A]"])
        cases = [
            # (label, log text or None, kept stamps, status, skipped)
            ("missing file", None, [], "COMPLETE", 0),
            ("empty file", "", [], "COMPLETE", 0),
            ("wholly invalid", "garbage\nmore garbage\n", [], "INCOMPLETE", 2),
            ("non-object JSON lines", '["x"]\n"str"\n42\n', [], "INCOMPLETE", 3),
            ("object without stamp", json.dumps({"project": "Parity", "objects": []}) + "\n",
             [], "INCOMPLETE", 1),
            ("object with mistyped stamp", json.dumps({"project": "Parity", "stamp": 42, "objects": []}) + "\n",
             [], "INCOMPLETE", 1),
            ("object without objects", json.dumps({"project": "Parity", "stamp": "sx"}) + "\n",
             [], "INCOMPLETE", 1),
            ("objects not strings", _line("Parity", "sx", [1]), [], "INCOMPLETE", 1),
            ("truncated final line", valid + '{"project": "Parity", "sta',
             ["s1"], "INCOMPLETE", 1),
            ("blank lines are ignored", "\n\n" + valid + "\n\n", ["s1"], "COMPLETE", 0),
            ("several malformed lines count up", "bad\n" + valid + "bad\nbad\n",
             ["s1"], "INCOMPLETE", 3),
            ("all valid baseline", valid + _line("Parity", "s2", ["measure [B]"]),
             ["s1", "s2"], "COMPLETE", 0),
        ]
        for label, log, stamps, status, skipped in cases:
            with self.subTest(label=label):
                doc, tmp = _collect(log)
                self.addCleanup(tmp.cleanup)
                self.assertEqual([row["stamp"] for row in doc["changelog"]], stamps)
                self.assertEqual(doc["changelog_status"], status)
                self.assertEqual(doc["changelog_skipped"], skipped)

    def test_kept_entries_cap_objects_and_keep_the_last_20(self):
        # PKG-T1-12 (T54-4): kept entries cap their objects at 30, and the
        # changelog keeps only the last 20 kept entries.
        doc, tmp = _collect(_line("Parity", "wide", [f"obj {i}" for i in range(35)]))
        self.addCleanup(tmp.cleanup)
        self.assertEqual(len(doc["changelog"]), 1)
        self.assertEqual(len(doc["changelog"][0]["objects"]), 30)
        log = "".join(_line("Parity", f"s{i}", ["measure [A]"]) for i in range(1, 26))
        doc, tmp = _collect(log)
        self.addCleanup(tmp.cleanup)
        self.assertEqual([row["stamp"] for row in doc["changelog"]],
                         [f"s{i}" for i in range(6, 26)])
        self.assertEqual(doc["changelog_status"], "COMPLETE")
        self.assertEqual(doc["changelog_skipped"], 0)

    def test_undecodable_log_file_counts_one_skip(self):
        # PKG-T1-12 (T54-4): a push-log that is not valid UTF-8 hits
        # _changelog's decode guard: no kept entries, one skipped input.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        test_parity.build(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp.name, "private")
        os.makedirs(ws.private)
        project = ws.project()
        mirror.pull(ws, project)
        os.makedirs(ws.pbz_dir, exist_ok=True)
        with open(os.path.join(ws.pbz_dir, "push-log.jsonl"), "wb") as f:
            f.write(b"\xff\xfe not utf-8\n")
        doc = docs.collect(ws, project)
        self.assertEqual(doc["changelog"], [])
        self.assertEqual(doc["changelog_status"], "INCOMPLETE")
        self.assertEqual(doc["changelog_skipped"], 1)

    def test_other_project_entries_stay_out_of_the_renders(self):
        log = (_line("Parity", "s1", ["measure [A]"])
               + _line("Other", "other", ["measure [Z]"]))
        doc, tmp = _collect(log)
        self.addCleanup(tmp.cleanup)
        self.assertEqual([row["stamp"] for row in doc["changelog"]], ["s1"])
        self.assertNotIn("measure [Z]", docs.render_md(doc))
        self.assertNotIn("measure [Z]", docs.render_html(doc))


if __name__ == "__main__":
    unittest.main()
