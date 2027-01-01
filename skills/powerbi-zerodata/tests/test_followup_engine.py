"""Follow-up checks for trace columns, engine requests, reload, and calendars.

Run from skills/powerbi-zerodata: python tests/test_followup_engine.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from pbz import calendars, common, desktop, engine, tmdl  # noqa: E402
from pbz.common import PbzError  # noqa: E402

DATE = (
    "table Date\n"
    "\tcolumn Date\n"
    "\t\tdataType: dateTime\n"
    "\t\tsourceColumn: Date\n"
)
SALES = "table Sales\n\tmeasure 'Total Sales' = 1\n"


class TraceSourceTests(unittest.TestCase):
    def test_columns_are_read_apart_and_missing_duration_is_not_zero(self):
        source = (SKILL / "engine" / "Trace.cs").read_text(encoding="utf-8")
        read = source.split("static Hit? ReadHit", 1)[1].split("static string Clip", 1)[0]
        collect = source.split("public List<Hit> Collect", 1)[1].split("public void Dispose", 1)[0]
        self.assertIn("public const long MissingDuration = -1;", source)
        self.assertNotIn("Subclass = args.EventSubclass.ToString(),", source)
        self.assertNotIn("Text = Clip(args.TextData", source)
        for needle in ("args.EventSubclass", "args.Duration", "args.ObjectName", "args.SessionID", "args.TextData"):
            self.assertEqual(read.count(needle), 1, needle)
        self.assertGreaterEqual(read.count("catch"), 5)
        self.assertIn("Hit.MissingDuration", read)
        self.assertNotIn("duration = 0", read)
        self.assertIn('hit.Class == "ProgressReportEnd"', collect)
        self.assertIn("Hit.MissingDuration", collect)
        self.assertNotIn("Console.", source)
        self.assertNotIn("duration_ms", source)


class EngineRequestTests(unittest.TestCase):
    def test_nonfinite_request_is_bad_request_and_is_not_sent(self):
        exe = Path(self._touch())
        for payload in ({"dax": float("nan")}, {"dax": float("inf")}, {"dax": float("-inf")}, {"blob": {1}}):
            with self.subTest(payload=payload), patch.object(engine, "ENGINE_EXE", exe), \
                    patch.object(engine.subprocess, "run", side_effect=AssertionError("engine ran")):
                out = engine.call("perf", payload)
            self.assertEqual(out, {"ok": False, "verb": "perf", "class": "BAD_REQUEST"})

    def test_finite_request_is_still_sent(self):
        exe = Path(self._touch())
        seen = {}

        def fake_run(args, input=None, **_kwargs):
            seen["input"] = input
            return SimpleNamespace(returncode=0, stdout=b'{"ok": true, "verb": "ping", "version": "1"}')

        with patch.object(engine, "ENGINE_EXE", exe), patch.object(engine.subprocess, "run", side_effect=fake_run):
            out = engine.call("ping", {"name": "Ok", "n": 1.5})
        self.assertEqual(out, {"ok": True, "verb": "ping", "version": "1"})
        self.assertEqual(json.loads(seen["input"].decode("utf-8")), {"name": "Ok", "n": 1.5})
        self.assertNotIn(b"NaN", seen["input"])

    def test_deeply_nested_request_is_bad_request_and_is_not_sent(self):
        # S01-2: json.dumps raises RecursionError (not TypeError/ValueError) on
        # deep nesting; it must collapse to BAD_REQUEST, engine never runs.
        payload: dict = {}
        cursor = payload
        for _ in range(20000):
            cursor["x"] = {}
            cursor = cursor["x"]
        exe = Path(self._touch())
        with patch.object(engine, "ENGINE_EXE", exe), \
                patch.object(engine.subprocess, "run", side_effect=AssertionError("engine ran")):
            out = engine.call("perf", payload)
        self.assertEqual(out, {"ok": False, "verb": "perf", "class": "BAD_REQUEST"})

    def test_deeply_nested_request_missing_exe_is_engine_unavailable(self):
        # S01-2 precedence pin: serialization stays after the exe check, so a
        # missing exe wins over the deep-nesting serialization failure.
        payload: dict = {}
        cursor = payload
        for _ in range(20000):
            cursor["x"] = {}
            cursor = cursor["x"]
        missing = Path(tempfile.gettempdir()) / "pbz-engine-definitely-missing.exe"
        with patch.object(engine, "ENGINE_EXE", missing), \
                patch.object(engine.subprocess, "run", side_effect=AssertionError("engine ran")):
            out = engine.call("perf", payload)
        self.assertEqual(out, {"ok": False, "verb": "perf", "class": "ENGINE_UNAVAILABLE"})

    def _touch(self) -> str:
        handle = tempfile.NamedTemporaryFile(prefix="pbz-engine-", delete=False)
        handle.close()
        self.addCleanup(os.remove, handle.name)
        return handle.name


class ReloadTests(unittest.TestCase):
    def setUp(self):
        self.project = SimpleNamespace(name="Synthetic", pbip="Synthetic.pbip", ws=SimpleNamespace(private="p"))
        self.inst = {"pid": 123, "via": "bridge", "unsaved": False}

    def _reload(self, stdout: bytes, returncode: int = 0, unsaved: bool | None = False):
        inst = {**self.inst, "unsaved": unsaved}
        with patch.object(desktop, "find_instance", return_value=inst), \
                patch.object(desktop.os.path, "exists", return_value=True), \
                patch.object(desktop.subprocess, "run", return_value=SimpleNamespace(returncode=returncode, stdout=stdout)) as run:
            result = desktop.reload(self.project)
        return result, run

    def test_ok_true_still_reloads(self):
        result, run = self._reload(b'{"ok": true}')
        self.assertEqual(result, "RELOADED")
        run.assert_called_once()

    def test_empty_stdout_and_missing_ok_are_not_reloaded(self):
        for stdout in (b"", b"{}", b"null", b"[true]", b'{"ok": false}', b'{"ready": true}'):
            with self.subTest(stdout=stdout):
                result, _run = self._reload(stdout)
                self.assertEqual(result, "RELOAD_FAILED")

    def test_return_code_and_error_still_fail(self):
        self.assertEqual(self._reload(b'{"ok": true}', returncode=1)[0], "RELOAD_FAILED")
        self.assertEqual(self._reload(b'{"ok": true, "error": "BUSY"}')[0], "RELOAD_FAILED")

    def test_dirty_and_unknown_still_stop_before_the_bridge(self):
        for state, expected in ((True, "DESKTOP_DIRTY"), (None, "DESKTOP_STATE_UNKNOWN")):
            with self.subTest(state=state):
                result, run = self._reload(b'{"ok": true}', unsaved=state)
                self.assertEqual(result, expected)
                run.assert_not_called()


class CalendarTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pbz-cal-")
        self.addCleanup(self.tmp.cleanup)
        env_patch = patch.dict(
            os.environ, {"PBZ_PRIVATE_ROOT": os.path.join(self.tmp.name, "private")})
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def _project(self, tables: dict[str, str | bytes]):
        root = Path(self.tmp.name) / "ws"
        model = root / "pbz-workspace" / "Synthetic.SemanticModel" / "definition" / "tables"
        model.mkdir(parents=True)
        (root / "Synthetic.pbip").write_text("{}\n", encoding="utf-8")
        for name, body in tables.items():
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            (model / name).write_bytes(data)
        ws = common.Workspace(str(root))
        return ws, ws.project()

    def _bytes(self, project, filename: str) -> bytes:
        path = Path(project.mirror_model) / "definition" / "tables" / filename
        return path.read_bytes()

    def test_duplicate_name_on_the_table_is_refused_before_write(self):
        body = DATE + (
            "\tcalendar Order\n"
            "\t\tcalendarColumnGroup\n"
            "\t\t\tcolumn: Date\n"
            "\t\t\tunit: Day\n"
        )
        ws, project = self._project({"Date.tmdl": body})
        before = self._bytes(project, "Date.tmdl")
        with patch.object(calendars, "commit_bytes", side_effect=AssertionError("wrote")):
            with self.assertRaises(PbzError) as caught:
                calendars.add_calendar(ws, project, "Date", "order", "Date")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "calendar already exists")
        self.assertEqual(self._bytes(project, "Date.tmdl"), before)

    def test_same_name_on_another_table_is_allowed(self):
        date = DATE + (
            "\tcalendar Order\n"
            "\t\tcalendarColumnGroup\n"
            "\t\t\tcolumn: Date\n"
            "\t\t\tunit: Day\n"
        )
        ship = (
            "table Ship\n"
            "\tcolumn Date\n"
            "\t\tdataType: dateTime\n"
            "\t\tsourceColumn: Date\n"
        )
        ws, project = self._project({"Date.tmdl": date, "Ship.tmdl": ship})
        added = calendars.add_calendar(ws, project, "Ship", "Order", "Date", unit="Month")
        self.assertEqual(added["table"], "Ship")
        self.assertEqual(added["name"], "Order")
        self.assertEqual(added["unit"], "Month")
        model = tmdl.load_model(os.path.join(project.mirror_model, "definition"))
        ship_node = model.tables["Ship"].node
        self.assertEqual(
            [node.name for node in ship_node.children if node.kind == "calendar"],
            ["Order"],
        )
        self.assertEqual(
            [node.name for node in model.tables["Date"].node.children if node.kind == "calendar"],
            ["Order"],
        )

    def test_newline_name_is_refused_before_write(self):
        raw = b"\xef\xbb\xbf" + DATE.replace("\n", "\r\n").encode("utf-8")
        ws, project = self._project({"Date.tmdl": raw})
        before = self._bytes(project, "Date.tmdl")
        with patch.object(calendars, "commit_bytes", side_effect=AssertionError("wrote")):
            with self.assertRaises(PbzError) as caught:
                calendars.add_calendar(ws, project, "Date", "Order\nLost", "Date")
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "names and expressions are a single line")
        self.assertEqual(self._bytes(project, "Date.tmdl"), before)
        self.assertNotIn(b"calendarColumnGroup", self._bytes(project, "Date.tmdl"))

    def test_readback_failure_restores_previous_bytes(self):
        # T34-3: trigger on state, not call count. The wrapper delegates to the
        # real load_model until the on-disk Date.tmdl already contains the
        # inserted calendar block (the readback after the real commit), then
        # records that committed state and raises.
        ws, project = self._project({"Date.tmdl": DATE})
        before = self._bytes(project, "Date.tmdl")
        real = tmdl.load_model
        inserted = b"\tcalendar Order\n\t\tcalendarColumnGroup\n"
        self.assertNotIn(inserted, before)
        committed = []

        def blow(mdef, texts=None, root=None):
            on_disk = self._bytes(project, "Date.tmdl")
            if inserted in on_disk:
                committed.append(on_disk)
                raise RuntimeError("unreadable")
            return real(mdef, texts, root=root)

        with patch.object(calendars.tmdl, "load_model", side_effect=blow):
            with self.assertRaises(PbzError) as caught:
                calendars.add_calendar(ws, project, "Date", "Order", "Date")
        self.assertEqual(caught.exception.detail, "calendar block did not parse")
        self.assertEqual(len(committed), 1)
        self.assertIn(inserted, committed[0])
        self.assertNotEqual(committed[0], before)
        self.assertTrue(committed[0].startswith(before))
        self.assertEqual(self._bytes(project, "Date.tmdl"), before)

    def test_new_calendar_parses(self):
        ws, project = self._project({"Date.tmdl": DATE})
        added = calendars.add_calendar(ws, project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(added["name"], "Order")
        model = tmdl.load_model(os.path.join(project.mirror_model, "definition"))
        calendar = next(node for node in model.tables["Date"].node.children if node.kind == "calendar")
        group = next(node for node in calendar.children if node.kind == "calendarColumnGroup")
        self.assertEqual(group.props.get("column", "").strip(), "Date")
        self.assertEqual(group.props.get("unit", "").strip(), "Day")

    def _assert_crlf_block(self, project, filename, bom=b"", original=b""):
        data = self._bytes(project, filename)
        if bom:
            self.assertTrue(data.startswith(bom), data)
        self.assertIsNone(re.search(rb"(?<!\r)\n", data),
                          f"bare LF in {filename}: {data!r}")
        self.assertNotIn(b"\r\r\n", data)
        # Stray-blank-line check scoped to the inserted block including
        # the boundary with the original document, so fixture blank lines
        # cannot mask or fake the result and a boundary blank line counts.
        self.assertTrue(data.startswith(original),
                        f"original document not preserved as prefix in {filename}: {data!r}")
        boundary = max(0, len(original) - 2)
        self.assertNotIn(b"\r\n\r\n", data[boundary:],
                         f"stray blank line in inserted block of {filename}: {data!r}")
        return data

    def _crlf_calendar_and_kpi(self, bom=b""):
        # A-calendars-1: inserted blocks adopt the document line endings.
        date = bom + DATE.replace("\n", "\r\n").encode("utf-8")
        sales = bom + SALES.replace("\n", "\r\n").encode("utf-8")
        ws, project = self._project({"Date.tmdl": date, "Sales.tmdl": sales})
        added = calendars.add_calendar(ws, project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(added["name"], "Order")
        self._assert_crlf_block(project, "Date.tmdl", bom, date)
        first = calendars.set_kpi(ws, project, "[Total Sales]", "1", "2", None)
        self.assertEqual(first["set"], ["target", "status"])
        self._assert_crlf_block(project, "Sales.tmdl", bom, sales)
        model = tmdl.load_model(os.path.join(project.mirror_model, "definition"))
        self.assertEqual(
            [node.name for node in model.tables["Date"].node.children if node.kind == "calendar"],
            ["Order"],
        )
        measure = model.measure("Total Sales")
        self.assertEqual([node.kind for node in measure.node.children], ["kpi"])

    def test_calendar_and_kpi_blocks_adopt_crlf(self):
        self._crlf_calendar_and_kpi()

    def test_calendar_and_kpi_blocks_adopt_bom_crlf(self):
        self._crlf_calendar_and_kpi(bom=b"\xef\xbb\xbf")

    def test_calendar_and_kpi_blocks_lf_unchanged(self):
        # A-calendars-1 control: LF documents are byte-identical to base.
        ws, project = self._project({"Date.tmdl": DATE, "Sales.tmdl": SALES})
        calendars.add_calendar(ws, project, "Date", "Order", "Date", unit="Day")
        self.assertEqual(self._bytes(project, "Date.tmdl"), (
            DATE
            + "\tcalendar Order\n"
            + "\t\tcalendarColumnGroup\n"
            + "\t\t\tcolumn: Date\n"
            + "\t\t\tunit: Day\n"
        ).encode("utf-8"))
        calendars.set_kpi(ws, project, "[Total Sales]", "1", "2", None)
        self.assertEqual(self._bytes(project, "Sales.tmdl"), (
            SALES
            + "\t\tkpi\n"
            + "\t\t\ttargetExpression = 1\n"
            + "\t\t\tstatusExpression = 2\n"
        ).encode("utf-8"))

    def test_second_kpi_is_still_refused(self):
        ws, project = self._project({"Sales.tmdl": SALES})
        first = calendars.set_kpi(ws, project, "[Total Sales]", "1", None, None)
        self.assertEqual(first["set"], ["target"])
        before = self._bytes(project, "Sales.tmdl")
        with patch.object(calendars, "commit_bytes", side_effect=AssertionError("wrote")):
            with self.assertRaises(PbzError) as caught:
                calendars.set_kpi(ws, project, "[Total Sales]", "2", None, None)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(caught.exception.detail, "kpi already exists")
        self.assertEqual(self._bytes(project, "Sales.tmdl"), before)
        self.assertIn(b"kpi", before)

    def test_calendar_write_verification_checks_written_properties(self):
        # A-calendars-3: existence of the calendar node is not verification;
        # the written column/unit must match what was requested.
        for prop, wrong in (("unit", "Year"), ("column", "Other")):
            with self.subTest(prop=prop):
                shutil.rmtree(Path(self.tmp.name) / "ws", ignore_errors=True)
                ws, project = self._project({"Date.tmdl": DATE})
                before = self._bytes(project, "Date.tmdl")
                real_load = tmdl.load_model
                calls = []

                def tampered(*args, **kwargs):
                    model = real_load(*args, **kwargs)
                    calls.append(1)
                    if len(calls) > 1:
                        calendar = next(node for node in model.tables["Date"].node.children
                                        if node.kind == "calendar")
                        group = next(node for node in calendar.children
                                     if node.kind == "calendarColumnGroup")
                        group.props[prop] = wrong
                    return model

                with patch.object(calendars.tmdl, "load_model", side_effect=tampered):
                    with self.assertRaises(PbzError) as caught:
                        calendars.add_calendar(ws, project, "Date", "Order", "Date", unit="Day")
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(self._bytes(project, "Date.tmdl"), before)

    def test_kpi_write_verification_checks_written_expressions(self):
        # A-calendars-3: a kpi node under a same-named parent is not
        # verification; the written expressions must match the request.
        for prop, value in (("targetExpression", "1"), ("statusExpression", "2"),
                            ("trendExpression", "3")):
            with self.subTest(prop=prop):
                shutil.rmtree(Path(self.tmp.name) / "ws", ignore_errors=True)
                ws, project = self._project({"Sales.tmdl": SALES})
                before = self._bytes(project, "Sales.tmdl")
                real_load = tmdl.load_model
                calls = []

                def tampered(*args, **kwargs):
                    model = real_load(*args, **kwargs)
                    calls.append(1)
                    if len(calls) > 1:
                        for doc in model.docs.values():
                            doc.text = doc.text.replace(
                                f"{prop} = {value}", f"{prop} = 9")
                    return model

                with patch.object(calendars.tmdl, "load_model", side_effect=tampered):
                    with self.assertRaises(PbzError) as caught:
                        calendars.set_kpi(ws, project, "[Total Sales]", "1", "2", "3")
                self.assertEqual(caught.exception.code, "BAD_REQUEST")
                self.assertEqual(self._bytes(project, "Sales.tmdl"), before)


class CalendarPrivateRootProbeTests(unittest.TestCase):
    """T34-1 red probe: calendar fixture private root stays inside its temp dir."""

    def test_calendar_private_root_is_fixture_owned(self):
        external = tempfile.mkdtemp(prefix="pbz-external-root-")
        self.addCleanup(lambda: __import__("shutil").rmtree(external, ignore_errors=True))
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": external}):
            case = CalendarTests("test_duplicate_name_on_the_table_is_refused_before_write")
            case.setUp()
            try:
                ws, _project = case._project({"Date.tmdl": DATE})
                self.assertTrue(
                    os.path.abspath(ws.private).startswith(
                        os.path.abspath(case.tmp.name) + os.sep),
                    f"calendar private root escaped fixture: {ws.private}")
            finally:
                case.doCleanups()


class T3411WitnessTests(unittest.TestCase):
    def test_t3411_witness(self):
        trace = (SKILL / "engine" / "Trace.cs").read_text(encoding="utf-8")
        program = (SKILL / "engine" / "boundary-tests" / "Program.cs").read_text(encoding="utf-8")
        self.assertIn("ReadHitFields", trace)
        self.assertIn("FilterCollected", trace)
        self.assertIn("T34-11", program)
        project = (SKILL / "engine" / "boundary-tests" / "PbzDepsBoundaryTests.csproj").read_text(encoding="utf-8")
        self.assertIn('Include="../Trace.cs"', project)
        self.assertIn("EngineTrace.ReadHitFields(", program)
        self.assertIn("EngineTrace.FilterCollected(", program)

if __name__ == "__main__":
    unittest.main()
