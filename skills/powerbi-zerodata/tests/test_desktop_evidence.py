"""Synthetic unit tests for Desktop lifecycle, scoped evidence and review packets."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
import shutil
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SKILL=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SKILL))
from pbz import common, desktop, evidence, handoff
from pbz.common import PbzError


class DesktopTests(unittest.TestCase):
    class _AdvancingClock:
        """Fake monotonic clock: sleep records and advances; call-capped."""

        def __init__(self):
            self.now = 0.0
            self.sleeps = []
            self._calls = 0

        def _tick(self):
            self._calls += 1
            if self._calls > 1000:
                raise AssertionError('fake clock call cap exceeded')

        def monotonic(self):
            self._tick()
            return self.now

        def sleep(self, seconds):
            self._tick()
            if len(self.sleeps) >= 100:
                raise AssertionError('fake clock sleep cap exceeded')
            self.sleeps.append(seconds)
            self.now += seconds

        def advance(self, seconds):
            self.now += seconds

    @contextmanager
    def _fake_clock(self):
        clock = self._AdvancingClock()
        with patch.object(desktop.time, 'monotonic', clock.monotonic), \
                patch.object(desktop.time, 'sleep', clock.sleep):
            yield clock

    def _desktop_probe_fakes(self, clock, records, engine_results, advance, port_dir):
        """Real bridge/process/engine-port probes over recording fakes.

        Each blocking call records (kind, target, timeout, start time) and
        advances the fake clock by ``advance`` seconds.
        """
        def fake_run(cmd, capture_output=True, timeout=None):
            records.append(('subprocess', cmd, timeout, clock.now))
            if len(records) > 50:
                raise AssertionError('probe call cap exceeded')
            clock.advance(advance)
            if cmd[0] == desktop.BRIDGE:
                payload = {'instances': [{'pid': 123, 'pbixPath': 'Synthetic.pbip',
                                          'unsaved': False}]}
                return SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode())
            script = cmd[-1]
            if 'PBIDesktop.exe' in script:
                return SimpleNamespace(returncode=0, stdout=b'[]')
            if 'msmdsrv.exe' in script:
                payload = [{'ProcessId': 456, 'ParentProcessId': 123,
                            'CommandLine': f'-s "{port_dir}"'}]
                return SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode())
            raise AssertionError(f'unexpected subprocess {cmd!r}')

        results = iter(engine_results)

        def fake_engine(verb, request, timeout=None):
            records.append(('engine', verb, timeout, clock.now))
            clock.advance(advance)
            return next(results)

        return fake_run, fake_engine

    def setUp(self):
        self.project=SimpleNamespace(name='Synthetic',pbip='Synthetic.pbip',ws=SimpleNamespace(private='synthetic-private'))
        self.inst={'pid':123,'via':'bridge','unsaved':False}

    def test_failed_bridge_status_is_not_clean(self):
        proc = SimpleNamespace(returncode=1, stdout=b'{"instances":[{"pid":5,"pbixPath":"Synthetic.pbip","unsaved":false}]}')
        with patch.object(desktop.os.path, "exists", return_value=True), patch.object(desktop.subprocess, "run", return_value=proc):
            self.assertEqual(desktop.bridge_status(), [])

    def test_dirty_is_tristate(self):
        self.assertIsNone(desktop._dirty_state({}))
        self.assertIsNone(desktop._dirty_state({'hasUnsavedChanges':None}))
        self.assertIs(desktop._dirty_state({'hasUnsavedChanges':False}),False)
        self.assertIs(desktop._dirty_state({'hasUnsavedChanges':False,'isDirty':True}),True)

    def test_process_fallback_requires_exact_path_token(self):
        self.project.pbip='C:\\Synthetic.pbip'
        with patch.object(desktop,'bridge_status',return_value=[]),patch.object(desktop,'processes',return_value=[{'pid':1,'cmd':'"Desktop.exe" "C:\\Synthetic.pbip.other"'}]):
            self.assertIsNone(desktop.find_instance(self.project))
        with patch.object(desktop,'bridge_status',return_value=[]),patch.object(desktop,'processes',return_value=[{'pid':1,'cmd':'"Desktop.exe" "C:\\Synthetic.pbip"'}]):
            self.assertEqual(desktop.find_instance(self.project)['pid'],1)

    def test_multiple_project_instances_are_refused(self):
        bridge=[{'pid':1,'paths':['Synthetic.pbip'],'unsaved':False}, {'pid':2,'paths':['Synthetic.pbip'],'unsaved':True}]
        with patch.object(desktop,'bridge_status',return_value=bridge),patch.object(desktop,'processes',return_value=[]):
            with self.assertRaises(PbzError) as ctx:desktop.find_instance(self.project)
            self.assertEqual(ctx.exception.code,'AMBIGUOUS_DESKTOP')

    def test_bridge_and_process_same_pid_are_one_instance(self):
        bridge=[{'pid':1,'paths':['Synthetic.pbip'],'unsaved':False}]
        with patch.object(desktop,'bridge_status',return_value=bridge),patch.object(desktop,'processes',return_value=[{'pid':1,'cmd':'Desktop.exe Synthetic.pbip'}]):
            self.assertIs(desktop.find_instance(self.project)['unsaved'],False)

    def test_status_requires_handshake(self):
        with patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop,'engine_port',return_value=99),patch.object(desktop,'engine_call',return_value={'ok':False}):
            self.assertEqual(desktop.status(self.project)['engine'],'NOT_READY')

    def test_existing_open_waits_for_handshake(self):
        # T31-6: advancing clock pins the exact sleep between probes.
        with self._fake_clock() as clock, \
                patch.object(desktop,'find_instance',return_value=self.inst), \
                patch.object(desktop,'engine_port',return_value=99), \
                patch.object(desktop,'engine_call',side_effect=[{'ok':False,'class':'ENGINE_UNAVAILABLE'},{'ok':True}]) as connect, \
                patch.object(desktop.os,'startfile',create=True) as launch:
            result=desktop.open_(self.project,wait=10)
        self.assertEqual(clock.sleeps,[2])
        self.assertEqual(connect.call_count,2)
        self.assertEqual(result['result'],'READY')
        self.assertEqual(result['action'],'already_open')
        launch.assert_not_called()

    def test_open_positive_wait_timeout_stops_at_deadline(self):
        # T31-6 behavioral red: probes at t=0, 2, 4 only; no probe at t=5.
        probe_times=[]
        timeouts=[]
        results=iter([{'ok':False,'class':'ENGINE_UNAVAILABLE'}]*4)
        with self._fake_clock() as clock:
            def fake_engine(verb,request,timeout=None):
                probe_times.append(clock.now)
                timeouts.append(timeout)
                return next(results)
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',side_effect=fake_engine), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(probe_times,[0,2,4])
        self.assertEqual(timeouts,[5,3,1])
        self.assertEqual(clock.sleeps,[2,2,1])
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        launch.assert_not_called()

    def test_existing_not_ready_times_out(self):
        with patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop,'engine_port',return_value=None):
            result=desktop.open_(self.project,wait=0)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['engine'],'NOT_READY')

    def test_new_open_never_accepts_engine_unavailable(self):
        with patch.object(desktop,'find_instance',side_effect=[None,self.inst]),patch.object(desktop.os,'startfile',create=True) as launch,patch.object(desktop,'engine_port',return_value=99),patch.object(desktop,'engine_call',return_value={'ok':False,'class':'ENGINE_UNAVAILABLE'}):
            result=desktop.open_(self.project,wait=0)
        launch.assert_called_once_with('Synthetic.pbip')
        self.assertEqual(result['result'],'TIMEOUT')

    def test_close_has_canonical_blocked_result(self):
        with patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop,'_ps',side_effect=['','alive']):
            result=desktop.close(self.project,wait=0)
        self.assertEqual(result['action'],'WAITING_ON_DIALOG')
        self.assertEqual(result['result'],'WAITING_ON_DIALOG')
        self.assertEqual(result['reason'],'UNKNOWN')

    def test_close_not_open_is_idempotent(self):
        with patch.object(desktop,'find_instance',return_value=None):
            self.assertEqual(desktop.close(self.project)['result'],'NOT_OPEN')

    # A-desktop-1: for wait > 0 every blocking probe is capped by the
    # remaining budget, checked before and after each probe.

    def test_open_wait_bounds_every_probe_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'msmdsrv.port.txt').write_text('99',encoding='utf-8')
            records=[]
            with self._fake_clock() as clock:
                fake_run,fake_engine=self._desktop_probe_fakes(
                    clock,records,[{'ok':False,'class':'ENGINE_UNAVAILABLE'}]*4,0.5,tmp)
                with patch.object(desktop.os.path,'exists',return_value=True), \
                        patch.object(desktop.subprocess,'run',side_effect=fake_run), \
                        patch.object(desktop,'engine_call',side_effect=fake_engine), \
                        patch.object(desktop.os,'startfile',create=True) as launch:
                    result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        launch.assert_not_called()
        self.assertEqual(clock.sleeps,[2])
        # In this five-second fixture every default exceeds the budget, so
        # the recorded timeouts are also non-increasing.
        self.assertEqual([r[2] for r in records],[5,4.5,4,3.5,3,2.5])
        for kind,_target,timeout,started in records:
            self.assertLessEqual(timeout,5-started)
            self.assertLessEqual(timeout,30 if kind=='engine' else 60)

    def test_open_mixed_default_timeouts_use_remaining_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'msmdsrv.port.txt').write_text('99',encoding='utf-8')
            records=[]
            with self._fake_clock() as clock:
                fake_run,fake_engine=self._desktop_probe_fakes(
                    clock,records,
                    [{'ok':False,'class':'ENGINE_UNAVAILABLE'},{'ok':True}],1,tmp)
                with patch.object(desktop.os.path,'exists',return_value=True), \
                        patch.object(desktop.subprocess,'run',side_effect=fake_run), \
                        patch.object(desktop,'engine_call',side_effect=fake_engine), \
                        patch.object(desktop.os,'startfile',create=True) as launch:
                    result=desktop.open_(self.project,wait=50)
        self.assertEqual(result['result'],'READY')
        self.assertEqual(result['action'],'already_open')
        launch.assert_not_called()
        self.assertEqual(clock.sleeps,[2])
        self.assertEqual([r[2] for r in records],
                         [50,49,48,47,46,30,42,41,40,30])
        for kind,_target,timeout,started in records:
            default=30 if kind=='engine' else 60
            self.assertEqual(timeout,min(default,50-started))
        # The PowerShell timeout after the 30 second engine timeout is 42,
        # not the smallest previous timeout carried forward.
        self.assertGreater(records[6][2],30)

    def test_open_discovery_expiration_omits_open_and_never_launches(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if len(records)>10:
                    raise AssertionError('probe call cap exceeded')
                clock.advance(5)
                if cmd[0]==desktop.BRIDGE:
                    raise desktop.subprocess.TimeoutExpired(cmd,timeout)
                return SimpleNamespace(returncode=0,stdout=b'[]')
            with patch.object(desktop.os.path,'exists',return_value=True), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertNotIn('open',result)
        self.assertNotIn('pid',result)
        launch.assert_not_called()
        self.assertEqual(records,[5])
        self.assertEqual(clock.sleeps,[])

    def test_open_expiration_immediately_after_launch_omits_open(self):
        with self._fake_clock() as clock:
            def fake_launch(path):
                clock.advance(5)
            with patch.object(desktop,'find_instance',return_value=None) as find, \
                    patch.object(desktop.os,'startfile',create=True,side_effect=fake_launch) as launch, \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',return_value={'ok':True}) as connect:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertNotIn('open',result)
        self.assertNotIn('pid',result)
        launch.assert_called_once_with('Synthetic.pbip')
        self.assertEqual(find.call_count,1)
        connect.assert_not_called()
        self.assertEqual(clock.sleeps,[])

    def test_open_expiration_during_first_post_launch_discovery_omits_open(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if len(records)==1:
                    clock.advance(1)
                    return SimpleNamespace(returncode=0,stdout=b'[]')
                clock.advance(4)
                raise desktop.subprocess.TimeoutExpired(cmd,timeout)
            with patch.object(desktop.os.path,'exists',return_value=False), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertNotIn('open',result)
        self.assertNotIn('pid',result)
        launch.assert_called_once_with('Synthetic.pbip')
        self.assertEqual(records,[5,4])
        self.assertEqual(clock.sleeps,[])

    def test_open_established_then_absent_expiration_uses_last_conclusive_status(self):
        calls=[0]
        with self._fake_clock() as clock:
            def fake_find(project,*args,**kwargs):
                calls[0]+=1
                if calls[0]<=2:
                    return self.inst
                if calls[0]==3:
                    return None
                # A successful discovery returning after the deadline is
                # expiration, not a usable observation.
                clock.advance(2)
                return self.inst
            with patch.object(desktop,'find_instance',side_effect=fake_find), \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',
                                 return_value={'ok':False,'class':'ENGINE_UNAVAILABLE'}) as connect, \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertIs(result['open'],False)
        self.assertNotIn('pid',result)
        self.assertEqual(clock.sleeps,[2,2])
        self.assertEqual(connect.call_count,1)
        launch.assert_not_called()

    def test_open_inconclusive_final_discovery_uses_established_status(self):
        calls=[0]
        with self._fake_clock() as clock:
            def fake_find(project,*args,**kwargs):
                calls[0]+=1
                if calls[0]==1:
                    return self.inst
                clock.advance(6)
                return None
            with patch.object(desktop,'find_instance',side_effect=fake_find), \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',return_value={'ok':True}) as connect, \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        connect.assert_not_called()
        launch.assert_not_called()

    def test_open_launch_pending_absence_expiration_omits_open(self):
        with self._fake_clock() as clock:
            with patch.object(desktop,'find_instance',return_value=None), \
                    patch.object(desktop.os,'startfile',create=True) as launch, \
                    patch.object(desktop,'engine_call',return_value={'ok':True}) as connect:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['action'],'timeout')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertNotIn('open',result)
        self.assertNotIn('pid',result)
        launch.assert_called_once_with('Synthetic.pbip')
        connect.assert_not_called()
        self.assertEqual(clock.sleeps,[2,2,1])

    def test_ps_fallback_recomputes_remaining_budget(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                script=cmd[-1]
                if cmd[0]=='pwsh' and 'CloseMainWindow' in script:
                    clock.advance(2)
                    raise FileNotFoundError(cmd[0])
                return SimpleNamespace(returncode=0,stdout=b'')
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'CLOSED')
        # pwsh attempt, powershell fallback with recomputed remaining,
        # then the alive probe.
        self.assertEqual(records,[5,3,3])
        self.assertEqual(clock.sleeps,[])

    def test_malformed_port_file_falls_back_to_tcp(self):
        with tempfile.TemporaryDirectory() as folder:
            process = json.dumps([{'ProcessId': 456, 'ParentProcessId': 123,
                                   'CommandLine': f'msmdsrv.exe -s "{folder}"'}])
            for raw in (b'12x34', b'0', b'65536', b'000099'):
                with self.subTest(raw=raw), patch.object(desktop, '_ps', side_effect=[process, '77']) as ps:
                    Path(folder, 'msmdsrv.port.txt').write_bytes(raw)
                    self.assertEqual(desktop.engine_port(123), 77)
                    self.assertIn('Get-NetTCPConnection', ps.call_args.args[0])

    def test_tcp_requires_one_distinct_valid_port(self):
        process = json.dumps([{'ProcessId': 456, 'ParentProcessId': 123}])
        for ports, expected in (('99\n100', None), ('99\n99', 99), ('0\n99\n65536', 99)):
            with self.subTest(ports=ports), patch.object(desktop, '_ps', side_effect=[process, ports]):
                self.assertEqual(desktop.engine_port(123), expected)

    def test_require_port_non_string_class_is_closed(self):
        with patch.object(desktop, 'find_instance', return_value=self.inst), \
                patch.object(desktop, 'engine_port', return_value=99), \
                patch.object(desktop, 'engine_call', return_value={'ok': False, 'class': []}), \
                self.assertRaises(PbzError) as caught:
            desktop.require_port(self.project)
        self.assertEqual(caught.exception.code, 'ENGINE_UNAVAILABLE')

    def test_engine_port_fallback_query_is_deadline_capped(self):
        records=[]
        engine_timeouts=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                script=cmd[-1]
                if 'msmdsrv.exe' in script:
                    clock.advance(2)
                    payload=[{'ProcessId':456,'ParentProcessId':123,
                              'CommandLine':'msmdsrv.exe'}]
                    return SimpleNamespace(returncode=0,
                                           stdout=json.dumps(payload).encode())
                if 'Get-NetTCPConnection' in script:
                    return SimpleNamespace(returncode=0,stdout=b'99\n')
                raise AssertionError(f'unexpected subprocess {cmd!r}')
            def fake_engine(verb,request,timeout=None):
                engine_timeouts.append(timeout)
                return {'ok':True}
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run), \
                    patch.object(desktop,'engine_call',side_effect=fake_engine), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'READY')
        self.assertEqual(result['action'],'already_open')
        launch.assert_not_called()
        self.assertEqual(records,[5,3])
        self.assertEqual(engine_timeouts,[3])

    def test_open_successful_probe_returning_after_deadline_is_expiration(self):
        timeouts=[]
        with self._fake_clock() as clock:
            def fake_engine(verb,request,timeout=None):
                timeouts.append(timeout)
                clock.advance(6)
                return {'ok':True}
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',side_effect=fake_engine), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=5)
        self.assertEqual(result['result'],'TIMEOUT')
        self.assertEqual(result['engine'],'NOT_READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(timeouts,[5])
        launch.assert_not_called()

    def test_close_discovery_expiration_omits_open_and_pid(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if len(records)>10:
                    raise AssertionError('probe call cap exceeded')
                clock.advance(5)
                if cmd[0]==desktop.BRIDGE:
                    raise desktop.subprocess.TimeoutExpired(cmd,timeout)
                return SimpleNamespace(returncode=0,stdout=b'[]')
            with patch.object(desktop.os.path,'exists',return_value=True), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertNotIn('open',result)
        self.assertNotIn('pid',result)
        self.assertEqual(records,[5])
        self.assertEqual(clock.sleeps,[])

    def test_close_request_expiration_is_unknown_with_established_instance(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    clock.advance(5)
                    raise desktop.subprocess.TimeoutExpired(cmd,timeout)
                return SimpleNamespace(returncode=0,stdout=b'')
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(records,[5])
        self.assertEqual(clock.sleeps,[])

    def test_close_expiration_immediately_after_request_is_unknown(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    clock.advance(5)
                return SimpleNamespace(returncode=0,stdout=b'')
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(records,[5])
        self.assertEqual(clock.sleeps,[])

    def test_close_alive_probe_expiration_is_unknown(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                clock.advance(5)
                raise desktop.subprocess.TimeoutExpired(cmd,timeout)
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(records,[5,5])
        self.assertEqual(clock.sleeps,[])

    def test_close_first_alive_affirmative_at_deadline_is_unknown(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                clock.advance(5)
                return SimpleNamespace(returncode=0,stdout=b'alive')
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(records,[5,5])
        self.assertEqual(clock.sleeps,[])

    def test_close_confirmed_alive_then_budget_exhaustion_waits_on_dialog(self):
        records=[]
        alive_calls=[0]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                alive_calls[0]+=1
                if alive_calls[0]>10:
                    raise AssertionError('alive probe call cap exceeded')
                return SimpleNamespace(returncode=0,stdout=b'alive')
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'WAITING_ON_DIALOG')
        self.assertEqual(result['action'],'WAITING_ON_DIALOG')
        self.assertEqual(result['reason'],'UNKNOWN')
        self.assertIs(result['open'],True)
        self.assertEqual(alive_calls[0],3)
        self.assertEqual(records,[5,5,3,1])
        self.assertEqual(clock.sleeps,[2,2,1])

    def test_close_confirmed_alive_then_probe_expiration_is_unknown(self):
        records=[]
        alive_calls=[0]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                alive_calls[0]+=1
                if alive_calls[0]==1:
                    return SimpleNamespace(returncode=0,stdout=b'alive')
                clock.advance(3)
                raise desktop.subprocess.TimeoutExpired(cmd,timeout)
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(records,[5,5,3])
        self.assertEqual(clock.sleeps,[2])

    def test_close_alive_exit_within_budget_is_closed(self):
        records=[]
        alive_results=iter([b'alive',b''])
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                return SimpleNamespace(returncode=0,stdout=next(alive_results))
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=5)
        self.assertEqual(result['result'],'CLOSED')
        self.assertEqual(result['action'],'closed')
        self.assertIs(result['open'],False)
        self.assertEqual(records,[5,5,3])
        self.assertEqual(clock.sleeps,[2])

    def test_close_ordinary_alive_failure_before_deadline_is_unknown(self):
        records=[]
        with self._fake_clock() as clock:
            def fake_run(cmd,capture_output=True,timeout=None):
                records.append(timeout)
                if 'CloseMainWindow' in cmd[-1]:
                    return SimpleNamespace(returncode=0,stdout=b'')
                clock.advance(1)
                raise desktop.subprocess.TimeoutExpired(cmd,timeout)
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop.subprocess,'run',side_effect=fake_run):
                result=desktop.close(self.project,wait=100)
        self.assertEqual(result['result'],'UNKNOWN')
        self.assertEqual(result['action'],'unknown')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        # Remaining budget exceeds the default, so defaults are preserved.
        self.assertEqual(records,[60,60])
        self.assertEqual(clock.sleeps,[])

    # Zero-wait preservation controls: wait=0 keeps its current observable
    # contract exactly, exempt from positive-wait expiration precedence.

    def test_open_zero_wait_already_open_ready_is_preserved(self):
        timeouts=[]
        with self._fake_clock() as clock:
            def fake_engine(verb,request,timeout=None):
                timeouts.append(timeout)
                clock.advance(10)
                return {'ok':True}
            with patch.object(desktop,'find_instance',return_value=self.inst), \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',side_effect=fake_engine), \
                    patch.object(desktop.os,'startfile',create=True) as launch:
                result=desktop.open_(self.project,wait=0)
        self.assertEqual(result['result'],'READY')
        self.assertEqual(result['action'],'already_open')
        self.assertEqual(result['engine'],'READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(timeouts,[30])
        self.assertEqual(clock.sleeps,[])
        launch.assert_not_called()

    def test_open_zero_wait_launched_ready_first_pass_is_preserved(self):
        timeouts=[]
        with self._fake_clock() as clock:
            def fake_launch(path):
                clock.advance(10)
            def fake_engine(verb,request,timeout=None):
                timeouts.append(timeout)
                clock.advance(10)
                return {'ok':True}
            with patch.object(desktop,'find_instance',side_effect=[None,self.inst]), \
                    patch.object(desktop.os,'startfile',create=True,side_effect=fake_launch) as launch, \
                    patch.object(desktop,'engine_port',return_value=99), \
                    patch.object(desktop,'engine_call',side_effect=fake_engine):
                result=desktop.open_(self.project,wait=0)
        self.assertEqual(result['result'],'READY')
        self.assertEqual(result['action'],'opened')
        self.assertEqual(result['engine'],'READY')
        self.assertIs(result['open'],True)
        self.assertEqual(result['pid'],123)
        self.assertEqual(timeouts,[30])
        self.assertEqual(clock.sleeps,[])
        launch.assert_called_once_with('Synthetic.pbip')

    def test_close_zero_wait_preserves_all_four_outcomes(self):
        cases=[
            ('not_open',None,None,
             {'verb':'desktop','project':'Synthetic','open':False,
              'action':'not_open','result':'NOT_OPEN'}),
            ('unknown',self.inst,['',None],
             {'verb':'desktop','project':'Synthetic','open':True,'pid':123,
              'action':'unknown','result':'UNKNOWN',
              'hint':'Desktop close could not be confirmed. It may still be open.'}),
            ('closed',self.inst,['',''],
             {'verb':'desktop','project':'Synthetic','open':False,
              'action':'closed','result':'CLOSED'}),
            ('waiting',self.inst,['','alive'],
             {'verb':'desktop','project':'Synthetic','open':True,
              'action':'WAITING_ON_DIALOG','result':'WAITING_ON_DIALOG',
              'reason':'UNKNOWN',
              'hint':'Desktop did not close. Ask the user to inspect pending dialogs; no dialog contents were read.'}),
        ]
        for name,inst,ps_results,expected in cases:
            with self.subTest(outcome=name),self._fake_clock() as clock:
                if ps_results is None:
                    with patch.object(desktop,'find_instance',return_value=inst):
                        result=desktop.close(self.project,wait=0)
                else:
                    results=iter(ps_results)
                    def fake_ps(script,*args,**kwargs):
                        value=next(results)
                        if value=='alive':
                            # Affirmative alive at zero wait stays
                            # WAITING_ON_DIALOG however long the probe took.
                            clock.advance(100)
                        return value
                    with patch.object(desktop,'find_instance',return_value=inst), \
                            patch.object(desktop,'_ps',side_effect=fake_ps):
                        result=desktop.close(self.project,wait=0)
                self.assertEqual(result,expected)
                self.assertEqual(clock.sleeps,[])

    def test_reload_blocks_unknown_and_dirty(self):
        for state,expected in [(None,'DESKTOP_STATE_UNKNOWN'),(True,'DESKTOP_DIRTY')]:
            with self.subTest(state=state),patch.object(desktop,'find_instance',return_value={**self.inst,'unsaved':state}),patch.object(desktop.os.path,'exists',return_value=True),patch.object(desktop.subprocess,'run') as run:
                self.assertEqual(desktop.reload(self.project),expected)
                run.assert_not_called()

    def test_reload_preserves_string_contract(self):
        with patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop.os.path,'exists',return_value=True),patch.object(desktop.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'{"ok":true}')):
            self.assertEqual(desktop.reload(self.project),'RELOADED')

    def test_require_port_rejects_subset_and_extra_tables(self):
        for live in [['One'],['One','Two','Other'],[]]:
            with self.subTest(live=live),patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop,'engine_port',return_value=99),patch.object(desktop,'engine_call',return_value={'ok':True,'tables':live}),patch('pbz.tmdl.load_model',return_value=SimpleNamespace(tables={'One':None,'Two':None})):
                self.project.model_dir='synthetic-model'
                with self.assertRaises(PbzError) as ctx:desktop.require_port(self.project)
                self.assertEqual(ctx.exception.code,'ENGINE_MISMATCH')

    def test_require_port_allows_documented_auto_date_tables(self):
        with patch.object(desktop,'find_instance',return_value=self.inst),patch.object(desktop,'engine_port',return_value=99),patch.object(desktop,'engine_call',return_value={'ok':True,'tables':['One','LocalDateTable_fixture','DateTableTemplate_fixture']}),patch('pbz.tmdl.load_model',return_value=SimpleNamespace(tables={'One':None})):
            self.project.model_dir='synthetic-model'
            self.assertEqual(desktop.require_port(self.project),99)


class EvidenceTests(unittest.TestCase):
    def test_unknown_interaction_status_is_counted(self):
        digest = "s" + "ab" * 6
        got = evidence.summarize("interactions", None, {
            "stage": "STATIC_CONTRACT", "spec_digest": digest,
            "results": [{"id": "a", "status": "MATCH"}, {"id": "b", "status": "EXPLODED"}],
        })
        self.assertIsNotNone(got)
        self.assertEqual(got[1]["counts"].get("UNKNOWN"), 1)
        rev = "m" + "cd" * 6
        self.assertFalse(evidence.static_proof_ok(
            [{"stage": "STATIC_CONTRACT", "scope": "interactions", "mirror_rev": rev,
              "summary": got[1]}],
            mirror_rev=rev, spec_digest=digest))

    def test_unknown_interaction_status_round_trip(self):
        with tempfile.TemporaryDirectory() as root:
            ws = SimpleNamespace(root=root, pbz_dir=os.path.join(root, '.pbz'),
                                 private=os.path.join(root, 'private'))
            project = SimpleNamespace(name='Synthetic')
            with patch.object(evidence, 'mirror_rev', return_value='m' + 'ab' * 6), \
                    patch.object(evidence, 'real_rev', return_value='r' + 'cd' * 6), \
                    patch.object(evidence.dpapi, 'load_key', return_value=b'x' * 32):
                evidence.record(ws, project, 'interactions', None, {
                    'stage': 'STATIC_CONTRACT', 'spec_digest': 's' + 'ab' * 6,
                    'results': [{'id': 'a', 'status': 'EXPLODED'}],
                })
                entries, skipped = evidence._load_entries(ws, project)
            self.assertEqual(skipped, 0)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]['summary']['counts'], {'UNKNOWN': 1})

    def test_unknown_edits_are_not_current(self):
        row = {"mirror_rev": "m", "real_rev": "r"}
        self.assertEqual(evidence._status(row, "m", "r", False, "LOADED", edits_unknown=True), "STALE")
        self.assertEqual(evidence._status(row, "m", "r", False, "LOADED"), "CURRENT")

    def test_reload_legacy_and_typed_payloads(self):
        for value in ['RELOADED',{'ok':True}]:
            stage,summary=evidence.summarize('desktop','reload',{'reload':value})
            self.assertEqual(stage,'LOADED');self.assertTrue(summary['ready'])
        self.assertFalse(evidence.summarize('desktop','reload',{'reload':'RELOAD_FAILED'})[1]['ready'])

    def test_budget_never_implies_execution(self):
        for verb,action in [('smoke',None),('snapshot','compare'),('check',None)]:
            summary=evidence.summarize(verb,action,{'status':'BUDGET'})[1]
            self.assertEqual(summary['outcome'],'BLOCKED');self.assertFalse(summary['executed'])

    def test_unknown_verdict_text_is_not_persisted(self):
        secret='Invented confidential diagnostic'
        events=evidence._scoped_summaries('check',None,{'results':[{'id':'safe-id','status':secret}]})
        self.assertNotIn(secret,json.dumps(events))
        self.assertEqual(events[0][2]['status'],'UNKNOWN')
        self.assertEqual(events[0][2]['outcome'],'INCOMPLETE')

    def test_existing_handoff_link_is_not_new_evidence(self):
        self.assertIsNone(evidence.summarize('handoff',None,{'result':'NOTHING_NEW','file':'pbz-workspace/HANDOFF.md'}))

    def test_health_includes_processing_state(self):
        summary=evidence.summarize('health',None,{'ok':True,'errors':[],'unprocessed_tables':['Synthetic']})[1]
        self.assertEqual(summary['unprocessed_tables'],1);self.assertEqual(summary['outcome'],'INCOMPLETE')

    def test_push_reload_records_both_stages(self):
        events=evidence._scoped_summaries('push',None,{'result':'PUSHED','findings':[],'reload':'RELOADED'})
        self.assertEqual([e[0] for e in events],['BOUND','LOADED'])
        self.assertEqual(events[1][2]['outcome'],'PASS')

    def test_binding_coverage_requires_explicit_receipts(self):
        summary=evidence.summarize('push',None,{'result':'PUSHED','findings':[]})[1]
        self.assertEqual(summary['outcome'],'INCOMPLETE')
        self.assertIsNone(summary['tom'])
        passed=[{'code':'TOM_PASSED','severity':'info'},{'code':'REPORT_SCHEMA_PASSED','severity':'info'}]
        summary=evidence.summarize('push',None,{'result':'PUSHED','findings':passed})[1]
        self.assertEqual(summary['outcome'],'PASS')
        failed=passed+[{'code':'TMDL_SYNTAX','severity':'error'}]
        self.assertEqual(evidence.summarize('push',None,{'result':'INVALID','findings':failed})[1]['validation']['tom'],'FAIL')

    def test_binding_and_synthetic_evidence_stale_after_mirror_edit(self):
        item={'mirror_rev':'old','real_rev':'r1'}
        for stage in ['BOUND','SYNTHETIC','EXECUTED']:
            self.assertEqual(evidence._status(item,'new','r1',False,stage),'STALE')

    def test_partial_smoke_does_not_claim_complete_filtering(self):
        events=evidence._scoped_summaries('smoke',None,{'visuals':[{'page':'A','status':'OK','note':'filters partial'}]})
        self.assertEqual(events[0][2]['coverage'],'QUERY_ONLY')
        self.assertEqual(events[0][2]['outcome'],'INCOMPLETE')

    def test_review_retains_independent_scopes(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(evidence.dpapi, 'load_key', return_value=b'x' * 32):
            private=os.path.join(tmp,'private')
            os.makedirs(private,exist_ok=True)
            ws=SimpleNamespace(root=tmp,private=private,pbz_dir=os.path.join(tmp,'.pbz'),mirror=os.path.join(tmp,'pbz-workspace'))
            project=SimpleNamespace(name='Synthetic')
            mrev,rrev='m0123456789ab','r0123456789ab'
            with patch.object(evidence,'mirror_rev',return_value=mrev),patch.object(evidence,'real_rev',return_value=rrev),patch('pbz.changes.run',return_value={'result':'SAME'}),patch('pbz.consumers.load_registry',return_value={'consumers':[]}),patch.object(evidence,'_suggested_tests',return_value=[]):
                evidence.record(ws,project,'health',None,{'ok':True,'errors':[]})
                evidence.record(ws,project,'check',None,{'results':[{'id':'one','status':'FAIL'},{'id':'two','status':'PASS'}]})
                evidence.record(ws,project,'check',None,{'results':[{'id':'one','status':'PASS'}]})
                evidence.record(ws,project,'smoke',None,{'visuals':[{'page':'A','status':'OK'},{'page':'B','status':'OK'}]})
                out=evidence.review(ws,project)
                row=next(e for e in out['evidence'] if e['stage']=='EXECUTED')
                self.assertEqual(len(row['items']),5)
                self.assertEqual(row['status'],'CURRENT')
                self.assertEqual(next(i for i in row['items'] if i['scope']=='check:one')['summary']['status'],'PASS')
                self.assertTrue(Path(ws.mirror,'REVIEW.md').exists())
                # PKG-T4-04 T31-7
                items = [(i['scope'], i['verb'], i['status'], i['summary']) for i in row['items']]
                passed = {'outcome': 'PASS', 'executed': True}
                smoke = {'smoke': {'OK': 1}, 'partial_filters': False, 'coverage': 'QUERY_ONLY', **passed}
                self.assertEqual(items, [
                    ('health', 'health', 'CURRENT', {'health_errors': 0, 'unprocessed_tables': 0, **passed}),
                    ('check:two', 'check', 'CURRENT', {'id': 'two', 'status': 'PASS', **passed}),
                    ('check:one', 'check', 'CURRENT', {'id': 'one', 'status': 'PASS', **passed}),
                    ('smoke:A', 'smoke', 'CURRENT', {'page': 'A', **smoke}),
                    ('smoke:B', 'smoke', 'CURRENT', {'page': 'B', **smoke}),
                ])
                self.assertEqual(row['summary'], {'scopes': 5, 'current_scopes': 5, 'outcomes': {'PASS': 5}})


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        mirror=os.path.join(self.tmp.name,'pbz-workspace')
        self.ws=SimpleNamespace(pbz_dir=os.path.join(self.tmp.name,'.pbz'),mirror=mirror)
        report=os.path.join(mirror,'Synthetic.Report')
        self.project=SimpleNamespace(name='Synthetic',mirror_model=os.path.join(mirror,'Synthetic.SemanticModel'),mirror_report=report)
        Path(self.ws.pbz_dir).mkdir()
        page=Path(report,'definition','pages','page','page.json')
        page.parent.mkdir(parents=True)
        page.write_text('{"displayName": "Page"}',encoding='utf-8')

    def push(self,stamp,project='Synthetic'):
        with open(Path(self.ws.pbz_dir,'push-log.jsonl'),'a',encoding='utf-8') as f:f.write(json.dumps({'project':project,'stamp':stamp,'objects':['Synthetic.Report/definition/pages/page/page.json']})+'\n')

    def build(self):
        with patch.object(handoff.tmdl,'load_model',return_value=None),patch.object(handoff,'field_usage',return_value={}),patch.object(evidence,'mirror_rev',return_value='m1'),patch.object(evidence,'real_rev',return_value='r1'):
            return handoff.build(self.ws,self.project)

    def test_regeneration_preserves_notes_and_pending_cursor(self):
        self.push('001');first=self.build();alias=Path(self.ws.mirror,'HANDOFF.md')
        packet=Path(self.ws.mirror,first['packet'].split('/',1)[1]);original=packet.read_bytes()
        with alias.open('a',encoding='utf-8') as f:f.write('\nReviewer synthetic note\n')
        second=self.build()
        self.assertEqual(first['packet'],second['packet'])
        self.assertIn('Reviewer synthetic note',alias.read_text(encoding='utf-8'))
        self.assertEqual(packet.read_bytes(),original)
        state=json.loads(Path(self.ws.pbz_dir,'handoff.json').read_text())['projects']['Synthetic']
        self.assertEqual(state['generated'],'001');self.assertNotIn('accepted',state)
        self.push('002');third=self.build();self.assertNotEqual(third['packet'],first['packet'])
        self.assertEqual(packet.read_bytes(),original)
        self.assertEqual(alias.read_text(encoding='utf-8').count('Reviewer synthetic note'),1)

    def page_json(self):
        return Path(self.project.mirror_report, 'definition', 'pages', 'page', 'page.json')

    def test_missing_page_json_uses_page_id(self):
        self.page_json().unlink()
        self.push('001')
        out = self.build()
        self.assertIn('## page\n', out['checklist'])
        self.assertIn('- [ ] page settings changed:', out['checklist'])

    def test_missing_page_directory_uses_page_id(self):
        shutil.rmtree(self.page_json().parent)
        self.push('001')
        out = self.build()
        self.assertIn('## page\n', out['checklist'])
        self.assertIn('- [ ] page settings changed:', out['checklist'])

    def test_present_page_json_uses_display_name(self):
        self.push('001')
        out = self.build()
        self.assertIn('## Page\n', out['checklist'])
        self.assertNotIn('## page\n', out['checklist'])

    def test_unsafe_page_json_path_still_raises(self):
        page = self.page_json()
        page.unlink()
        page.mkdir()
        self.push('001')
        with self.assertRaises(PbzError) as ctx:
            self.build()
        self.assertEqual(ctx.exception.code, 'UNSAFE_PATH')

    def test_regular_file_page_ancestor_still_raises(self):
        page_dir = self.page_json().parent
        shutil.rmtree(page_dir)
        page_dir.write_text('synthetic', encoding='utf-8')
        self.push('001')
        with self.assertRaises(PbzError) as ctx:
            self.build()
        self.assertEqual(ctx.exception.code, 'UNSAFE_PATH')

    def test_page_json_lstat_permission_error_still_raises(self):
        self.push('001')
        target = os.fspath(self.page_json())
        real_lstat = os.lstat

        def denied(path, *args, **kwargs):
            if os.fspath(path) == target:
                raise PermissionError('synthetic denial')
            return real_lstat(path, *args, **kwargs)

        with patch.object(os, 'lstat', side_effect=denied):
            with self.assertRaises(PbzError) as ctx:
                self.build()
        self.assertEqual(ctx.exception.code, 'UNSAFE_PATH')

    def test_page_json_deleted_during_checked_read_still_raises(self):
        self.push('001')
        target = os.fspath(self.page_json())
        calls = []

        def delete_target(path):
            if os.fspath(path) == target:
                calls.append(path)
                if len(calls) == 1:
                    os.unlink(path)

        previous = common._read_checked_hook
        common._read_checked_hook = delete_target
        raised = None
        try:
            self.build()
        except PbzError as exc:
            raised = exc
        finally:
            common._read_checked_hook = previous
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(raised)
        self.assertEqual(raised.code, 'UNSAFE_PATH')

    def test_acceptance_requires_matching_revision(self):
        self.push('001');self.build()
        self.assertFalse(handoff.accept_generated(self.ws,self.project,'different','r1'))
        self.assertTrue(handoff.accept_generated(self.ws,self.project,'m1','r1'))
        existing=self.build()
        self.assertEqual(existing['result'],'NOTHING_NEW')
        self.assertEqual(existing['file'],'pbz-workspace/HANDOFF.md')

    def test_tampered_packet_cannot_be_accepted_or_overwritten(self):
        self.push('001');out=self.build()
        packet=Path(self.ws.mirror,out['packet'].split('/',1)[1]);packet.write_text('Changed synthetic packet',encoding='utf-8')
        self.assertFalse(handoff.accept_generated(self.ws,self.project,'m1','r1'))
        with self.assertRaises(PbzError) as ctx:self.build()
        self.assertEqual(ctx.exception.code,'PACKET_CONFLICT')

    def test_legacy_generation_cursor_does_not_consume_review(self):
        Path(self.ws.pbz_dir,'handoff.json').write_text(json.dumps({'last':'999'}),encoding='utf-8')
        Path(self.ws.mirror).mkdir(exist_ok=True)
        Path(self.ws.mirror,'HANDOFF.md').write_text('Legacy checklist\nManual synthetic note\n',encoding='utf-8')
        self.push('001');self.build()
        self.assertIn('Manual synthetic note',Path(self.ws.mirror,'HANDOFF.md').read_text(encoding='utf-8'))

    def test_packet_writer_preserves_external_review_notes(self):
        first=handoff.write_packet(self.ws,'REVIEW.md','Generated one\n','reviews')
        alias=Path(self.ws.mirror,'REVIEW.md')
        with alias.open('a',encoding='utf-8') as f:f.write('Manual review note\n')
        second=handoff.write_packet(self.ws,'REVIEW.md','Generated two\n','reviews')
        self.assertNotEqual(first,second)
        self.assertIn('Manual review note',alias.read_text(encoding='utf-8'))
        self.assertNotIn('Generated one',alias.read_text(encoding='utf-8'))

    def test_later_mismatch_supersedes_earlier_match(self):
        digest = "s" + "ab" * 6
        rev = "m" + "cd" * 6
        def row(counts):
            return {"stage": "STATIC_CONTRACT", "scope": "interactions", "mirror_rev": rev,
                    "summary": {"spec_digest": digest, "outcome": "INCOMPLETE", "executed": False,
                                "native_executed": False, "counts": counts}}
        self.assertFalse(evidence.static_proof_ok(
            [row({"MATCH": 1}), row({"MISMATCH": 1})], mirror_rev=rev, spec_digest=digest))
        self.assertTrue(evidence.static_proof_ok(
            [row({"MISMATCH": 1}), row({"MATCH": 1})], mirror_rev=rev, spec_digest=digest))


class LauncherRecoveryTests(unittest.TestCase):
    """PKG-N-13: PowerShell launcher recovery after classified launch failure."""

    REAL_PWSH = r"C:\Program Files\PowerShell\7\pwsh.exe"
    SYSTEM32 = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

    def _exc(self, cls, winerror=None, errno=None):
        exc = cls("synthetic launch failure")
        if winerror is not None:
            exc.winerror = winerror
        if errno is not None:
            exc.errno = errno
        return exc

    def _proc(self, stdout=b"[]", returncode=0):
        return SimpleNamespace(stdout=stdout, stderr=b"", returncode=returncode)

    def _popen_ok(self, calls, output=b"[]", returncode=0):
        def fake_popen(cmd, stdout=None, stderr=None):
            calls.append(list(cmd))
            proc = SimpleNamespace(returncode=returncode)
            proc.communicate = lambda timeout=None: (output, b"")
            proc.kill = lambda: None
            return proc
        return fake_popen

    def _patch_recovery(self, candidates):
        return patch.object(desktop, "_is_windows", return_value=True, create=True), \
            patch.object(desktop, "_resolve_recovery_candidates",
                         return_value=list(candidates), create=True)

    def test_concurrent_alias_failure_recovers(self):
        import threading
        popen_calls = []
        barrier = threading.Barrier(4, timeout=10)
        def fake_run(cmd, capture_output=True, timeout=None):
            if cmd[0] == "pwsh":
                raise self._exc(PermissionError, winerror=5)
            raise AssertionError(f"unexpected bare launch {cmd!r}")
        def fake_popen(cmd, stdout=None, stderr=None):
            barrier.wait()
            popen_calls.append(list(cmd))
            proc = SimpleNamespace(returncode=0)
            proc.communicate = lambda timeout=None: (b'[{"ProcessId": 7, "CommandLine": "synthetic"}]', b"")
            proc.kill = lambda: None
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        results, errors = [], []
        def worker():
            try:
                results.append(desktop.processes())
            except Exception as exc:  # collected and asserted below
                errors.append(exc)
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads: t.start()
            for t in threads: t.join(15)
            for t in threads: self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, [[{"pid": 7, "cmd": "synthetic"}]] * 4)
        self.assertEqual([c[0] for c in popen_calls], [self.REAL_PWSH] * 4)

    def test_baseline_success_never_recovers(self):
        calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            calls.append(list(cmd))
            return self._proc(b"ok")
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver as resolve, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
            self.assertEqual(desktop._ps("synthetic"), "ok")
            self.assertEqual(desktop._ps("synthetic"), "ok")
        self.assertEqual([c[0] for c in calls], ["pwsh", "pwsh"])
        resolve.assert_not_called()

    def test_working_path_powershell_never_recovers(self):
        calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            calls.append(cmd[0])
            if cmd[0] == "pwsh":
                raise self._exc(FileNotFoundError, winerror=2)
            return self._proc(b"ps51")
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver as resolve, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
            self.assertEqual(desktop._ps("synthetic"), "ps51")
        self.assertEqual(calls, ["pwsh", "powershell"])
        resolve.assert_not_called()

    def test_both_bare_names_missing_recovers_to_fixed_install(self):
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(FileNotFoundError, winerror=2)
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=self._popen_ok(popen_calls, output=b"recovered")):
            self.assertEqual(desktop._ps("synthetic"), "recovered")
        self.assertEqual([c[0] for c in popen_calls], [self.REAL_PWSH])

    def test_errno_only_and_conflicting_winerror_never_recover(self):
        for exc in (self._exc(PermissionError, errno=13),
                    self._exc(PermissionError, winerror=999),
                    self._exc(OSError, errno=2)):
            win, resolver = self._patch_recovery([self.REAL_PWSH])
            with win, resolver as resolve, \
                    patch.object(desktop.subprocess, "run", side_effect=exc), \
                    patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
                self.assertIsNone(desktop._ps("synthetic"))
            resolve.assert_not_called()

    def test_non_windows_never_recovers(self):
        with patch.object(desktop, "_is_windows", return_value=False, create=True), \
                patch.object(desktop.subprocess, "run",
                             side_effect=self._exc(PermissionError, winerror=5)), \
                patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
            self.assertIsNone(desktop._ps("synthetic"))

    def test_nonzero_and_timeout_never_recover(self):
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver as resolve, \
                patch.object(desktop.subprocess, "run", return_value=self._proc(b"", 1)), \
                patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
            self.assertIsNone(desktop._ps("synthetic"))
        resolve.assert_not_called()
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver as resolve, \
                patch.object(desktop.subprocess, "run",
                             side_effect=desktop.subprocess.TimeoutExpired("pwsh", 60)), \
                patch.object(desktop.subprocess, "Popen", side_effect=AssertionError("no recovery")):
            self.assertIsNone(desktop._ps("synthetic"))
        resolve.assert_not_called()

    def test_classifier_shapes(self):
        for winerror in (2, 3, 5, 193, 1920, 267):
            self.assertTrue(desktop._is_launch_failure(self._exc(OSError, winerror=winerror)))
        self.assertFalse(desktop._is_launch_failure(self._exc(OSError, errno=13)))
        self.assertFalse(desktop._is_launch_failure(self._exc(OSError, winerror=999)))
        self.assertFalse(desktop._is_launch_failure(ValueError("x")))
        exc = self._exc(PermissionError, winerror=5)
        exc.__context__ = desktop.subprocess.TimeoutExpired("pwsh", 60)
        self.assertFalse(desktop._is_launch_failure(exc))

    def test_resolver_order_eligibility_and_dedupe(self):
        env = {
            "PATH": r"C:\Users\synthetic\AppData\Local\Microsoft\WindowsApps;"
                    r'"C:\Tools";relative;C:relative;\rooted;\\server\share\bin;C:\Tools',
            "ProgramFiles": r"C:\Program Files",
            "SystemRoot": r"C:\Windows",
        }
        existing = {
            r"c:\users\synthetic\appdata\local\microsoft\windowsapps\pwsh.exe",
            r"c:\users\synthetic\appdata\local\microsoft\windowsapps\powershell.exe",
            r"relative\pwsh.exe", r"c:relative\pwsh.exe", r"\rooted\pwsh.exe",
            r"c:\tools\pwsh.exe", r"\\server\share\bin\pwsh.exe",
            r"c:\program files\powershell\7\pwsh.exe",
            r"c:\tools\powershell.exe",
            r"c:\windows\system32\windowspowershell\v1.0\powershell.exe",
        }
        got = desktop._resolve_recovery_candidates(
            env, lambda p: p.lower() in existing)
        self.assertEqual(got, [r"C:\Tools\pwsh.exe", r"\\server\share\bin\pwsh.exe",
                               r"C:\Program Files\PowerShell\7\pwsh.exe",
                               r"C:\Tools\powershell.exe", self.SYSTEM32])

    def test_resolver_never_raises_on_bad_env(self):
        self.assertEqual(desktop._resolve_recovery_candidates({}, lambda p: True), [])
        def boom(p):
            raise OSError("synthetic")
        self.assertEqual(desktop._resolve_recovery_candidates(
            {"PATH": r"C:\Tools"}, boom), [])

    def test_candidate_creation_failure_advances_only_when_classified(self):
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(PermissionError, winerror=5)
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            if cmd[0] == self.REAL_PWSH:
                raise self._exc(PermissionError, winerror=5)
            proc = SimpleNamespace(returncode=0)
            proc.communicate = lambda timeout=None: (b"second", b"")
            proc.kill = lambda: None
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            self.assertEqual(desktop._ps("synthetic"), "second")
        self.assertEqual(popen_calls, [self.REAL_PWSH, self.SYSTEM32])
        popen_calls.clear()
        def fake_popen_unclassified(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            raise self._exc(PermissionError, winerror=999)
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen_unclassified):
            self.assertIsNone(desktop._ps("synthetic"))
        self.assertEqual(popen_calls, [self.REAL_PWSH])

    def test_candidate_creation_failure_after_timeout_never_advances(self):
        popen_calls = []
        now = [1000.0]
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(PermissionError, winerror=5)
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            now[0] += 61
            raise self._exc(PermissionError, winerror=5)
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop.time, "monotonic", lambda: now[0]), \
                patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            self.assertIsNone(desktop._ps("synthetic"))
        self.assertEqual(popen_calls, [self.REAL_PWSH])

    def test_communicate_failure_is_terminal(self):
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(PermissionError, winerror=5)
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            proc = SimpleNamespace(returncode=None)
            def communicate(timeout=None):
                raise self._exc(PermissionError, winerror=5)
            proc.communicate = communicate
            proc.kill = lambda: None
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            self.assertIsNone(desktop._ps("synthetic"))
        self.assertEqual(popen_calls, [self.REAL_PWSH])

    def _close_project(self):
        return SimpleNamespace(name="Synthetic")

    def test_failed_kill_cleanup_is_bounded(self):
        popen_calls = []
        cleanup_timeouts = []
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(PermissionError, winerror=5)
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            proc = SimpleNamespace(returncode=None)
            state = {"calls": 0}
            def communicate(timeout=None):
                state["calls"] += 1
                if state["calls"] == 1:
                    raise desktop.subprocess.TimeoutExpired(cmd, timeout)
                cleanup_timeouts.append(timeout)
                raise desktop.subprocess.TimeoutExpired(cmd, timeout)
            proc.communicate = communicate
            def kill():
                raise self._exc(PermissionError, winerror=5)
            proc.kill = kill
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            self.assertIsNone(desktop._ps("synthetic"))
        self.assertEqual(popen_calls, [self.REAL_PWSH])
        self.assertEqual(len(cleanup_timeouts), 1)
        self.assertIsNotNone(cleanup_timeouts[0])

    def test_close_alias_failure_delivers_exactly_once(self):
        deliveries = []
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            if "CloseMainWindow" in cmd[-1]:
                raise self._exc(PermissionError, winerror=5)
            return self._proc(b"")
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(list(cmd))
            deliveries.append(cmd[-1])
            proc = SimpleNamespace(returncode=0)
            proc.communicate = lambda timeout=None: (b"", b"")
            proc.kill = lambda: None
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH])
        with win, resolver, patch.object(desktop, "find_instance", return_value={"pid": 7}), \
                patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            result = desktop.close(self._close_project(), wait=0)
        self.assertEqual(result["result"], "CLOSED")
        self.assertEqual(len(deliveries), 1)
        self.assertEqual([c[0] for c in popen_calls], [self.REAL_PWSH])

    def test_close_kill_path_error_never_redelivers(self):
        # Baseline fake records one delivery, consumes the effective
        # timeout, then raises the kill-path PermissionError shape.
        for wait in (0, 5):
            deliveries = []
            now = [1000.0]
            def fake_run(cmd, capture_output=True, timeout=None):
                if "CloseMainWindow" in cmd[-1]:
                    deliveries.append(cmd[-1])
                    now[0] += timeout
                    raise self._exc(PermissionError, winerror=5)
                return self._proc(b"alive")
            win, resolver = self._patch_recovery([self.REAL_PWSH])
            with win, resolver as resolve, \
                    patch.object(desktop.time, "monotonic", lambda: now[0]), \
                    patch.object(desktop.time, "sleep", lambda s: now.__setitem__(0, now[0] + s)), \
                    patch.object(desktop, "find_instance", return_value={"pid": 7}), \
                    patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                    patch.object(desktop.subprocess, "Popen",
                                 side_effect=AssertionError("no recovery")):
                result = desktop.close(self._close_project(), wait=wait)
            self.assertEqual(len(deliveries), 1)
            resolve.assert_not_called()
            self.assertIn(result["result"], ("WAITING_ON_DIALOG", "UNKNOWN"))

    def test_concurrent_real_resolver(self):
        import threading
        env = {"PATH": r"C:\Tools", "SystemRoot": r"C:\Windows"}
        existing = {r"c:\tools\pwsh.exe"}
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            raise self._exc(PermissionError, winerror=5)
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            proc = SimpleNamespace(returncode=0)
            proc.communicate = lambda timeout=None: (b"[]", b"")
            proc.kill = lambda: None
            return proc
        real_resolver = desktop._resolve_recovery_candidates
        barrier = threading.Barrier(4, timeout=10)
        seen = set()
        seen_lock = threading.Lock()
        def synced_isfile(path):
            ident = threading.get_ident()
            with seen_lock:
                first = ident not in seen
                seen.add(ident)
            if first:
                barrier.wait()
            return path.lower() in existing
        results, errors = [], []
        def worker():
            try:
                results.append(desktop.processes())
            except Exception as exc:
                errors.append(exc)
        with patch.object(desktop, "_is_windows", return_value=True, create=True), \
                patch.object(desktop, "_resolve_recovery_candidates",
                             side_effect=lambda environ, isfile: real_resolver(
                                 env, synced_isfile), create=True), \
                patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads: t.start()
            for t in threads: t.join(15)
            for t in threads: self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, [[]] * 4)
        self.assertEqual(popen_calls, [r"C:\Tools\pwsh.exe"] * 4)

    def test_close_recovery_communicate_timeout_never_redelivers(self):
        deliveries = []
        popen_calls = []
        def fake_run(cmd, capture_output=True, timeout=None):
            if "CloseMainWindow" in cmd[-1]:
                raise self._exc(PermissionError, winerror=5)
            return self._proc(b"alive")
        def fake_popen(cmd, stdout=None, stderr=None):
            popen_calls.append(cmd[0])
            deliveries.append(cmd[-1])
            proc = SimpleNamespace(returncode=None)
            state = {"calls": 0, "kills": 0}
            popen_calls.append(state)
            def communicate(timeout=None):
                state["calls"] += 1
                if state["calls"] == 1:
                    raise desktop.subprocess.TimeoutExpired(cmd, timeout)
                return (b"", b"")
            proc.communicate = communicate
            def kill():
                state["kills"] += 1
                raise self._exc(PermissionError, winerror=5)
            proc.kill = kill
            return proc
        win, resolver = self._patch_recovery([self.REAL_PWSH, self.SYSTEM32])
        with win, resolver, patch.object(desktop, "find_instance", return_value={"pid": 7}), \
                patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
            result = desktop.close(self._close_project(), wait=0)
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(popen_calls[0], self.REAL_PWSH)
        self.assertEqual(len(popen_calls), 2)
        self.assertGreaterEqual(popen_calls[1]["calls"], 1)
        self.assertEqual(popen_calls[1]["kills"], 1)
        self.assertEqual(result["result"], "WAITING_ON_DIALOG")

    def test_close_both_bare_names_fnf_winerror_gate(self):
        for winerror, expect_recovery in ((2, True), (None, False)):
            deliveries = []
            def fake_run(cmd, capture_output=True, timeout=None):
                if "CloseMainWindow" in cmd[-1]:
                    raise self._exc(FileNotFoundError, winerror=winerror)
                return self._proc(b"")
            def fake_popen(cmd, stdout=None, stderr=None):
                deliveries.append(cmd[-1])
                proc = SimpleNamespace(returncode=0)
                proc.communicate = lambda timeout=None: (b"", b"")
                proc.kill = lambda: None
                return proc
            win, resolver = self._patch_recovery([self.REAL_PWSH])
            with win, resolver, patch.object(desktop, "find_instance", return_value={"pid": 7}), \
                    patch.object(desktop.subprocess, "run", side_effect=fake_run), \
                    patch.object(desktop.subprocess, "Popen", side_effect=fake_popen):
                result = desktop.close(self._close_project(), wait=0)
            self.assertEqual(len(deliveries), 1 if expect_recovery else 0)
            self.assertEqual(result["result"], "CLOSED")


if __name__=='__main__':unittest.main()
