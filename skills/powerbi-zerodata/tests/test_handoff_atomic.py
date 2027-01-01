"""Handoff refuses a bad cursor or log before writing, and commits the packet once.

Run: python tests/test_handoff_atomic.py
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.join(SKILL, "tests"))

import test_parity  # noqa: E402
from test_repair_props_atomic import (  # noqa: E402
    _OpenSpy, _assert_snapshot, _assert_t22_6_write_forwarding, _snapshot,
)
from pbz import common, handoff, mirror  # noqa: E402
from pbz.common import PbzError  # noqa: E402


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


def handoff_problems(root):
    paths = list(Path(root).rglob("HANDOFF.md"))
    if not paths:
        return ["no HANDOFF.md found"]
    return [path for path in paths
            if "OUTSIDE" in path.read_text(encoding="utf-8")]


class HandoffAtomicT22_4Tests(unittest.TestCase):
    def _assert_t22_4_detection(self, target, mutation, operation, run_target, mutate, call):
        fired = []
        invocations = 0
        real = getattr(*operation)

        def sabotaged(ws, *args, **kwargs):
            nonlocal invocations
            invocations += 1
            selected = invocations == call
            try:
                return real(ws, *args, **kwargs)
            finally:
                if selected:
                    fired.append(mutate(ws, *args, **kwargs))

        failure = None
        with patch.object(*operation, sabotaged):
            try:
                run_target()
            except AssertionError as exc:
                failure = exc

        self.assertEqual(fired, [True], "T22-4 sabotage did not complete")
        self.assertIsNotNone(failure, f"{target} missed T22-4 {mutation}")
        # An unrelated assertion failure does not detect this mutation.
        self.assertRegex(str(failure), f"T22-4 {mutation}")

    @patch.dict(os.environ, {"PBZ_TEST_HARNESS": "1", "PBZ_FAKE_DPAPI": "1"})
    def test_t22_4_handoff_assertions_detect_mutations(self):
        for target, entry, call, io_fixture in (
            ("test_bad_state_and_log_refuse_before_write", "build", 1, "state"),
            ("test_bad_state_and_log_refuse_before_write", "build", 2, "log"),
            ("test_mid_commit_restores", "build", 1, "log"),
            ("test_accept_failure_keeps_cursor", "accept_generated", 1, "state"),
        ):
            for mutation in ("private snapshot", "I/O spy"):
                with self.subTest(target=target, call=call, mutation=mutation):
                    case = HandoffAtomicTests(target)
                    try:
                        case.setUp()
                        def mutate(ws, *args, **kwargs):
                            if mutation == "private snapshot":
                                path = Path(ws.private, "t22_4-extra")
                                with path.open("xb") as handle:
                                    handle.write(b"synthetic")
                                return path.read_bytes() == b"synthetic"
                            path = getattr(case, io_fixture)
                            with open(path, "r+b") as handle:
                                before = handle.read()
                                handle.seek(0)
                                written = handle.write(before)
                            return (bool(before) and written == len(before)
                                    and Path(path).read_bytes() == before)

                        self._assert_t22_4_detection(
                            target, mutation, (handoff, entry), getattr(case, target), mutate, call)
                    finally:
                        case.doCleanups()


class HandoffAtomicTests(unittest.TestCase):
    def test_t22_6_handoff_write_stub_forwards_kwargs(self):
        _assert_t22_6_write_forwarding(
            self, handoff, "build", self.test_mid_commit_restores)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "ws")
        test_parity.build(root)
        self.ws = common.Workspace(root)
        self.ws.private = os.path.join(self.tmp.name, "private")
        os.makedirs(self.ws.private)
        self.project = self.ws.project()
        mirror.pull(self.ws, self.project)
        self.state = os.path.join(self.ws.pbz_dir, "handoff.json")
        self.log = os.path.join(self.ws.pbz_dir, "push-log.jsonl")

    def _log(self, line="{}"):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.log, "w", encoding="utf-8") as f:
            f.write(line if line.endswith("\n") else line + "\n")

    def test_handoff_indexes_field_usage_once(self):
        class Usage(dict):
            visits = 0

            def items(self):
                for entry in super().items():
                    self.visits += 1
                    yield entry

        names = [f"Field{i}" for i in range(50)]
        objects = [f"+ measure {name}" for name in names]
        usage = Usage({("measure", "T", f"Field{i}"): [f"Main | Visual{i}"] for i in range(999)})
        usage["measure", "Other", "Field0"] = ["Other page | Peer"]
        self._log(json.dumps({"project": self.project.name, "stamp": "2026-01-01", "objects": objects}))
        with patch.object(handoff, "field_usage", return_value=usage):
            text = handoff.build(self.ws, self.project)["checklist"]
        uses = [line.split(": renders", 1)[0] for line in text.splitlines() if ": uses measure " in line]
        self.assertEqual(set(uses), {f"- [ ] Visual{i}: uses measure {name}" for i, name in enumerate(names)}
                         | {"- [ ] Peer: uses measure Field0"})
        self.assertIn("## Other page", text)
        self.assertEqual([line[6:] for line in text.splitlines() if line.startswith("- [ ] + measure ")],
                         sorted(objects))
        self.assertEqual(usage.visits, 1000)

    def test_bad_state_and_log_refuse_before_write(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        with open(self.state, "w", encoding="utf-8") as f:
            f.write("{")
        before = _files(self.ws.mirror)
        roots = (self.ws.root, self.ws.private)
        snapshot = _snapshot(*roots)
        with _OpenSpy() as spy, self.assertRaises(PbzError) as caught:
            handoff.build(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")
        _assert_snapshot(self, snapshot, *roots)
        spy.assert_writes(self)
        self.assertEqual(_files(self.ws.mirror), before)
        os.remove(self.state)
        self._log("not-json")
        snapshot = _snapshot(*roots)
        with _OpenSpy() as spy, self.assertRaises(PbzError) as caught:
            handoff.build(self.ws, self.project)
        self.assertEqual(caught.exception.code, "REFUSED")
        _assert_snapshot(self, snapshot, *roots)
        spy.assert_writes(self)
        self.assertFalse(os.path.exists(os.path.join(self.ws.mirror, "HANDOFF.md")))

    def test_mid_commit_restores(self):
        self._log(json.dumps({"project": "Parity", "stamp": "2026-01-01T00:00:00", "objects": ["+ measure Total"]}))
        before = _files(self.ws.root)
        # Eligible final destinations, enumerated before the fault is armed:
        # the packet alias, the cursor state, and immutable packet files
        # under handoffs/ (digest-named, so matched by prefix and suffix).
        eligible = {"pbz-workspace/HANDOFF.md", ".pbz/handoff.json"}
        packet_prefix = "pbz-workspace/handoffs/"
        real = common.write_text
        calls = {"attempted": [], "completed": [], "failed": []}

        def boom(path, *args, **kwargs):
            calls["attempted"].append(path)
            if len(calls["attempted"]) > 1:
                calls["failed"].append(path)
                raise OSError("mid")
            result = real(path, *args, **kwargs)
            with open(path, "rb") as f:
                calls["completed"].append((path, f.read()))
            return result

        roots = (self.ws.root, self.ws.private)
        snapshot = _snapshot(*roots)
        with patch("pbz.evidence.mirror_rev", return_value="m"), patch("pbz.evidence.real_rev", return_value="r"), \
                patch("pbz.common.write_text", boom), _OpenSpy() as spy:
            with self.assertRaises(PbzError) as caught:
                handoff.build(self.ws, self.project)
        self.assertEqual(caught.exception.code, "FAILED")
        self.assertTrue(calls["failed"], "the injected write fault never fired")
        self.assertEqual(calls["failed"][0], calls["attempted"][1])
        self.assertEqual([path for path, _data in calls["completed"]],
                         calls["attempted"][:1],
                         "the first write did not complete first")
        completed_path, completed_bytes = calls["completed"][0]
        # The first packet write creates its parent. Rollback removes the packet
        # but leaves the directory. Any files or subdirectories still fail the snapshot.
        _assert_snapshot(self, snapshot, *roots,
                         allowed_additions={Path(self.ws.mirror, "handoffs"): stat.S_IFDIR})
        atomic_dirs = [os.path.dirname(completed_path)]
        if Path(completed_path) in snapshot:
            atomic_dirs.append(os.path.dirname(completed_path))
        spy.assert_writes(self, *atomic_dirs)
        completed_rel = os.path.relpath(completed_path, self.ws.root).replace("\\", "/")
        self.assertTrue(
            completed_rel in eligible
            or (completed_rel.startswith(packet_prefix)
                and completed_rel.endswith(".md")),
            f"completed write {completed_rel} is not an eligible packet destination")
        self.assertNotEqual(completed_bytes, before.get(completed_rel),
                            "completed destination content did not change")
        self.assertEqual(_files(self.ws.root), before)
        self.assertEqual(list(Path(self.ws.root).rglob("*.pbz-tmp")), [])
        self.assertNotIn("share the specific numbers", open(
            os.path.join(SKILL, "pbz", "handoff.py"), encoding="utf-8").read())

    def test_accept_failure_keeps_cursor(self):
        text = "# checklist\n"
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:20]
        packet = os.path.join(self.ws.mirror, "handoffs", digest + ".md")
        os.makedirs(os.path.dirname(packet), exist_ok=True)
        with open(packet, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        cursor = {"version": 2, "projects": {"Parity": {
            "generated": "2026-01-01T00:00:00",
            "packet": f"pbz-workspace/handoffs/{digest}.md",
            "revision": {"mirror": "m", "real": "r"}}}}
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        raw = json.dumps(cursor)
        with open(self.state, "w", encoding="utf-8") as f:
            f.write(raw)
        roots = (self.ws.root, self.ws.private)
        snapshot = _snapshot(*roots)
        with patch("pbz.common.write_text", side_effect=OSError("accept")), _OpenSpy() as spy:
            with self.assertRaises(PbzError) as caught:
                handoff.accept_generated(self.ws, self.project, "m", "r")
        self.assertEqual(caught.exception.code, "FAILED")
        _assert_snapshot(self, snapshot, *roots)
        spy.assert_writes(self)
        self.assertEqual(open(self.state, encoding="utf-8").read(), raw)

    def test_non_string_accepted_cursor_refused_byte_identical(self):
        # A-handoff-1: a persisted accepted cursor that is not a string is
        # refused before anything is written, and every byte stays identical.
        self._log(json.dumps({"project": "Parity", "stamp": "2026-01-01T00:00:00",
                              "objects": ["+ measure Total"]}))
        cases = {
            "null": None,
            "integer": 20260101,
            "float": 1.5,
            "boolean": True,
            "list": ["2026-01-01T00:00:00"],
            "object": {"stamp": "2026-01-01T00:00:00"},
        }
        for label, accepted in cases.items():
            with self.subTest(case=label):
                raw = json.dumps({"version": 2, "projects": {"Parity": {
                    "generated": "2026-01-01T00:00:00",
                    "accepted": accepted}}})
                with open(self.state, "w", encoding="utf-8", newline="\n") as f:
                    f.write(raw)
                before = _files(self.tmp.name)
                with patch("pbz.evidence.mirror_rev", return_value="m"), \
                        patch("pbz.evidence.real_rev", return_value="r"):
                    with self.assertRaises(PbzError) as caught:
                        handoff.build(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(_files(self.tmp.name), before)
                self.assertEqual(caught.exception.detail, "handoff state is malformed")
                self.assertEqual(Path(self.state).read_bytes(), raw.encode("utf-8"))
                self.assertEqual(list(Path(self.tmp.name).rglob("HANDOFF.md")), [])

    def test_invalid_push_fields_refuse_before_write(self):
        for fields in ({"stamp": 3}, {"objects": "measure"}, {"objects": ["ok", 3]}):
            with self.subTest(fields=fields):
                self._log(json.dumps({"project": "Parity", "stamp": "2026-01-01", **fields}))
                before = _files(self.tmp.name)
                with self.assertRaises(PbzError) as caught:
                    handoff.build(self.ws, self.project)
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertEqual(caught.exception.detail, "push log is malformed")
                self.assertEqual(_files(self.tmp.name), before)

    def test_accept_invalid_generated_keeps_state(self):
        self._log(json.dumps({"project": "Parity", "stamp": "2026-01-01", "objects": []}))
        with patch("pbz.evidence.mirror_rev", return_value="m"), \
                patch("pbz.evidence.real_rev", return_value="r"):
            handoff.build(self.ws, self.project)
        state = Path(self.state)
        cursor = json.loads(state.read_bytes())
        for generated in (123, ""):
            with self.subTest(generated=generated):
                cursor["projects"]["Parity"]["generated"] = generated
                raw = json.dumps(cursor).encode()
                state.write_bytes(raw)
                self.assertFalse(handoff.accept_generated(self.ws, self.project, "m", "r"))
                self.assertEqual(state.read_bytes(), raw)

    def test_page_name_falls_back_to_pid(self):
        page = Path(self.project.mirror_report, "definition", "pages", "synthetic", "page.json")
        page.parent.mkdir(parents=True)
        self._log(json.dumps({"project": "Parity", "stamp": "2026-01-01",
                              "objects": ["/pages/synthetic/"]}))
        for doc in ([], {"displayName": 123}):
            with self.subTest(doc=doc):
                page.write_text(json.dumps(doc), encoding="utf-8")
                with patch("pbz.evidence.mirror_rev", return_value="m"), \
                        patch("pbz.evidence.real_rev", return_value="r"):
                    out = handoff.build(self.ws, self.project)
                self.assertIn("## synthetic\n- [ ] page settings changed", out["checklist"])

    def test_nothing_new_omits_non_string_packet(self):
        os.makedirs(self.ws.pbz_dir, exist_ok=True)
        Path(self.state).write_text(json.dumps({"version": 2, "projects": {
            "Parity": {"packet": 123}}}), encoding="utf-8")
        Path(self.ws.mirror, "HANDOFF.md").write_text("# checklist", encoding="utf-8")
        out = handoff.build(self.ws, self.project)
        self.assertEqual(out["result"], "NOTHING_NEW")
        self.assertEqual(out["file"], "pbz-workspace/HANDOFF.md")
        self.assertNotIn("packet", out)

    def test_page_segment_skips_escape(self):
        if os.name != "nt":
            self.skipTest("a backslash relative path designates an escape only on Windows")
        outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(outside)
        outside_page = os.path.join(outside, "page.json")
        payload = b'{"displayName":"OUTSIDE"}'
        with open(outside_page, "wb") as f:
            f.write(payload)
        pages = os.path.join(self.project.mirror_report, "definition", "pages")
        rel = os.path.relpath(outside, pages)
        self.assertNotIn("/", rel)
        self.assertIn("\\", rel)
        self.assertIn("..", rel)
        self.assertEqual(self.project.name, "Parity")
        self._log(json.dumps({
            "project": "Parity",
            "stamp": "2026-01-01T00:00:00",
            "objects": ["/pages/" + rel + "/"],
        }))
        with patch("pbz.evidence.mirror_rev", return_value="m"), patch("pbz.evidence.real_rev", return_value="r"):
            out = handoff.build(self.ws, self.project)
        self.assertIn("checklist", out)
        self.assertNotIn("OUTSIDE", out["checklist"])
        self.assertNotIn("OUTSIDE", json.dumps(out))
        self.assertFalse(handoff_problems(self.tmp.name))
        for path in Path(self.tmp.name).rglob("HANDOFF.md"):
            path.unlink()
        self.assertEqual(Path(outside_page).read_bytes(), payload)

    def test_checked_read_failure_propagates(self):
        outside = os.path.join(self.tmp.name, "outside-checked")
        os.makedirs(outside)
        outside_page = os.path.join(outside, "page.json")
        payload = b'{"displayName":"OUTSIDE"}'
        with open(outside_page, "wb") as f:
            f.write(payload)
        self._log(json.dumps({
            "project": "Parity",
            "stamp": "2026-01-02T00:00:00",
            "objects": ["/pages/p1/visuals/v1/"],
        }))
        original = handoff.read_checked

        def refuse(path, *, root=None, max_bytes=None):
            if os.path.basename(path) == "page.json":
                raise PbzError("UNSAFE_PATH", "refusing to write through a link")
            return original(path, root=root, max_bytes=max_bytes)

        with patch("pbz.handoff.read_checked", side_effect=refuse):
            with self.assertRaises(PbzError) as caught:
                handoff.build(self.ws, self.project)
        self.assertEqual(caught.exception.code, "UNSAFE_PATH")
        self.assertEqual(list(Path(self.tmp.name).rglob("HANDOFF.md")), [])
        self.assertEqual(Path(outside_page).read_bytes(), payload)

    def test_duplicate_generated_block_markers_refused(self):
        # A-handoff-3: any marker layout other than exactly one START and
        # one END in order refuses before anything is written.
        start, end = handoff.START, handoff.END
        cases = {
            "duplicate pair": f"{start}\nold one\n{end}\nnotes\n{start}\nold two\n{end}\n",
            "nested start": f"{start}\n{start}\nold\n{end}\n",
            "double end": f"{start}\nold\n{end}\n{end}\n",
            "end before start": f"{end}\nold\n{start}\n",
            "single start": f"notes\n{start}\nold\n",
            "single end": f"notes\nold\n{end}\n",
        }
        alias = os.path.join(self.ws.mirror, "HANDOFF.md")
        for label, content in cases.items():
            with self.subTest(case=label):
                with open(alias, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
                before = _files(self.ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    handoff.write_packet(self.ws, "HANDOFF.md", "generated\n", "handoffs")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIn("remove", caught.exception.detail)
                self.assertIn("duplicate", caught.exception.detail)
                self.assertEqual(Path(alias).read_bytes(), content.encode("utf-8"))
                self.assertEqual(_files(self.ws.mirror), before)

    def test_generated_content_marker_refused(self):
        # A-handoff-3: marker text inside the newly generated content is
        # refused with nothing written, for a valid and a marker-free alias.
        start, end = handoff.START, handoff.END
        cases = {
            "valid alias, start in generated": (
                f"{start}\nold\n{end}\n\nnotes\n", f"generated\n{start}\n"),
            "marker-free alias, end in generated": (
                "handwritten notes\n", f"generated\n{end}\n"),
        }
        alias = os.path.join(self.ws.mirror, "HANDOFF.md")
        for label, (content, text) in cases.items():
            with self.subTest(case=label):
                with open(alias, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
                before = _files(self.ws.mirror)
                with self.assertRaises(PbzError) as caught:
                    handoff.write_packet(self.ws, "HANDOFF.md", text, "handoffs")
                self.assertEqual(caught.exception.code, "REFUSED")
                self.assertIn("remove", caught.exception.detail)
                self.assertIn("duplicate", caught.exception.detail)
                self.assertEqual(Path(alias).read_bytes(), content.encode("utf-8"))
                self.assertEqual(_files(self.ws.mirror), before)

    def test_legacy_archive_conflict_refused(self):
        old = "handwritten notes\n"
        alias = Path(self.ws.mirror, "HANDOFF.md")
        alias.write_text(old, encoding="utf-8", newline="\n")
        digest = hashlib.sha256(old.encode("utf-8")).hexdigest()[:20]
        archive = os.path.join(self.ws.mirror, "handoffs", f"legacy-{digest}.md")
        os.makedirs(os.path.dirname(archive), exist_ok=True)
        archived = "someone elses archive\n"
        Path(archive).write_text(archived, encoding="utf-8", newline="\n")
        before = _files(self.ws.mirror)

        real_write_text = common.write_text
        real_commit_bytes = handoff.commit_bytes
        write_text_calls = 0
        commit_bytes_calls = 0

        def count_write_text(*args, **kwargs):
            nonlocal write_text_calls
            write_text_calls += 1
            return real_write_text(*args, **kwargs)

        def count_commit_bytes(*args, **kwargs):
            nonlocal commit_bytes_calls
            commit_bytes_calls += 1
            return real_commit_bytes(*args, **kwargs)

        raised = None
        with patch("pbz.common.write_text", side_effect=count_write_text), \
                patch("pbz.handoff.commit_bytes", side_effect=count_commit_bytes):
            try:
                handoff.write_packet(self.ws, "HANDOFF.md", "generated\n", "handoffs")
            except PbzError as exc:
                raised = exc
        self.assertEqual((write_text_calls, commit_bytes_calls), (0, 0))
        self.assertIsNotNone(raised)
        self.assertEqual(raised.code, "PACKET_CONFLICT")
        self.assertEqual(alias.read_bytes(), old.encode("utf-8"))
        self.assertEqual(Path(archive).read_bytes(), archived.encode("utf-8"))
        self.assertEqual(_files(self.ws.mirror), before)

    def test_legacy_archive_equal_no_write_op(self):
        old = "handwritten notes\n"
        alias = Path(self.ws.mirror, "HANDOFF.md")
        alias.write_text(old, encoding="utf-8", newline="\n")
        digest = hashlib.sha256(old.encode("utf-8")).hexdigest()[:20]
        archive = Path(self.ws.mirror, "handoffs", f"legacy-{digest}.md")
        os.makedirs(archive.parent, exist_ok=True)
        archive.write_text(old, encoding="utf-8", newline="\n")

        _, ops = handoff._packet_plan(self.ws, "HANDOFF.md", "generated\n", "handoffs")
        self.assertTrue(ops)
        self.assertTrue(all(op[1] != str(archive) for op in ops))

    def test_legacy_archive_missing_created(self):
        old = "handwritten notes\n"
        alias = Path(self.ws.mirror, "HANDOFF.md")
        alias.write_text(old, encoding="utf-8", newline="\n")
        digest = hashlib.sha256(old.encode("utf-8")).hexdigest()[:20]
        archive = Path(self.ws.mirror, "handoffs", f"legacy-{digest}.md")

        _, ops = handoff._packet_plan(self.ws, "HANDOFF.md", "generated\n", "handoffs")
        self.assertTrue(any(op[1] == str(archive) for op in ops))

        handoff.write_packet(self.ws, "HANDOFF.md", "generated\n", "handoffs")
        self.assertTrue(archive.is_file())
        self.assertEqual(archive.read_bytes(), old.encode("utf-8"))

    def test_handoff_problems_flags_missing_handoff(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertTrue(handoff_problems(root))


if __name__ == "__main__":
    unittest.main()
