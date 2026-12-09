import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from bastion.windows_endpoint_observer import (
    ServiceState,Status,Observation,decode,observe,read_status,_query)
from bastion.windows_endpoint_gui import presentation,Dashboard


def payload(**updates):
    data=dict(schema=1,visibility='limited',priority='review',triage='review',
              evidence='retained',evidence_sequence=1,observed_unix=100)
    data.update(updates)
    return json.dumps(data).encode('ascii')


class ObserverContracts(unittest.TestCase):
    def test_valid_projection(self):
        self.assertEqual(decode(payload()),Status('limited','review','review','retained',1,100))
        self.assertEqual(decode(b'{"schema":1,"visibility":"not_started"}'),Status('not_started'))

    def test_invalid_status_fields(self):
        for raw in (payload(schema=True),payload(evidence_sequence=True),
                    payload(visibility='protected'),payload(observed_unix=-1),
                    payload(extra='raw data'),b'{"schema":1,"schema":1}',b'x'*4097):
            with self.subTest(raw=raw[:50]),self.assertRaises(ValueError):
                decode(raw)

    def test_unavailable_report_never_implies_protection(self):
        def denied(root):
            raise PermissionError()
        result=observe(None,query=lambda:ServiceState('running',100),reader=denied)
        self.assertEqual(result.freshness,'unavailable')
        self.assertEqual(presentation(result)['visibility'],'Unavailable')

    def test_running_is_not_evidence_authentication(self):
        result=observe(None,query=lambda:ServiceState('running',100),
                       reader=lambda _:decode(payload()),clock=lambda:110)
        self.assertEqual(result.freshness,'recent_unverified')
        self.assertIn('not authenticated',presentation(result)['freshness'])

    def test_stopped_and_stale_snapshots(self):
        for state,now,expected in (('stopped',105,'historical'),('running',150,'stale_or_clock_uncertain'),
                                    ('running',90,'stale_or_clock_uncertain')):
            result=observe(None,query=lambda:ServiceState(state,100 if state=='running' else 0),
                           reader=lambda _:decode(payload()),clock=lambda:now)
            self.assertEqual(result.freshness,expected)

    def test_slow_status_read_never_reports_recent_snapshot(self):
        for elapsed in (5,6,100):
            with self.subTest(elapsed=elapsed):
                ticks=iter((10,10+elapsed))
                result=observe(None,query=lambda:ServiceState('running',100),
                    reader=lambda _:decode(payload()),clock=lambda:101,
                    elapsed_clock=lambda:next(ticks))
                self.assertEqual(result,Observation(ServiceState('unavailable'),None,'uncertain'))

    def test_elapsed_clock_invalid_or_reversed_refuses_observation(self):
        for start,end in ((float('nan'),1),(True,2),(10,9),(1,float('inf'))):
            with self.subTest(start=start,end=end):
                ticks=iter((start,end))
                result=observe(None,query=lambda:ServiceState('running',100),
                    reader=lambda _:decode(payload()),clock=lambda:101,
                    elapsed_clock=lambda:next(ticks))
                self.assertEqual(result,Observation(ServiceState('unavailable'),None,'uncertain'))

    def test_elapsed_budget_boundary_accepts_recent_unverified(self):
        ticks=iter((10,14.99))
        result=observe(None,query=lambda:ServiceState('running',100),
            reader=lambda _:decode(payload()),clock=lambda:101,
            elapsed_clock=lambda:next(ticks))
        self.assertEqual(result.freshness,'recent_unverified')

    def test_running_without_valid_process_identity_is_uncertain(self):
        for pid in (0,-1,True,2**32):
            with self.subTest(pid=pid):
                result=observe(None,query=lambda:ServiceState('running',pid),
                    reader=lambda _:decode(payload()),clock=lambda:101)
                self.assertEqual(result.service.state,'unavailable')
                self.assertEqual(result.freshness,'uncertain')
                self.assertEqual(result.status,decode(payload()))

    def test_service_change_during_observation(self):
        states=iter([ServiceState('running',100),ServiceState('running',101)])
        result=observe(None,query=lambda:next(states),reader=lambda _:decode(payload()))
        self.assertEqual(result.service.state,'changing')
        self.assertEqual(result.freshness,'uncertain')


    def test_scm_unavailable_is_uncertain_not_historical(self):
        for state in (ServiceState('unavailable'),ServiceState('unknown',1),
                      ServiceState('running',1,5),ServiceState('running',1,0,1),
                      ServiceState('stopped',False),ServiceState('stopped',0,-1)):
            with self.subTest(state=state):
                result=observe(None,query=lambda:state,
                    reader=lambda _:decode(payload()),clock=lambda:101)
                self.assertEqual(result,Observation(ServiceState('unavailable'),decode(payload()),'uncertain'))

    def test_query_exception_retains_only_unverified_history(self):
        def unavailable():
            raise OSError('SCM unavailable')
        result=observe(None,query=unavailable,reader=lambda _:decode(payload()),clock=lambda:101)
        self.assertEqual(result,Observation(ServiceState('unavailable'),decode(payload()),'uncertain'))

    def test_invalid_report_not_exposed_during_service_change(self):
        states=iter((ServiceState('running',100),ServiceState('stopped')))
        result=observe(None,query=lambda:next(states),reader=lambda _:object())
        self.assertEqual(result,Observation(ServiceState('changing'),None,'uncertain'))

    def test_wall_clock_sampling_is_in_observation_budget(self):
        tick=[10]
        def slow_wall_clock():
            tick[0]=15
            return 101
        result=observe(None,query=lambda:ServiceState('running',100),
            reader=lambda _:decode(payload()),clock=slow_wall_clock,elapsed_clock=lambda:tick[0])
        self.assertEqual(result,Observation(ServiceState('unavailable'),None,'uncertain'))

    def test_invalid_injected_report_timestamp_is_uncertain(self):
        for observed in (True,-1,2**53,100.0):
            with self.subTest(observed=observed):
                result=observe(None,query=lambda:ServiceState('running',100),
                    reader=lambda _:Status('limited',observed=observed),clock=lambda:101)
                self.assertEqual(result.freshness,'uncertain')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeObserverTests(unittest.TestCase):
    def test_native_scm_query_is_read_only(self):
        self.assertEqual(_query('EventLog').state,'running')
        self.assertEqual(_query('BastionAbsentObserverFixture88921').state,'not_installed')
        print('ENDPOINT_OBSERVER_SCM_QUERY=OK',flush=True)

    def test_real_status_handle_and_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            path=root/'status.json'
            path.write_bytes(payload())
            self.assertEqual(read_status(root),decode(payload()))
            pending=root/'status.pending'
            pending.write_bytes(payload(evidence_sequence=2))
            pending.replace(path)
            self.assertEqual(read_status(root).sequence,2)
            path.write_bytes(b'x'*4097)
            with self.assertRaises(ValueError):
                read_status(root)
        print('ENDPOINT_OBSERVER_NATIVE_READ=OK',flush=True)

    def test_tk_dashboard_refresh_and_close(self):
        import tkinter as tk
        window=tk.Tk()
        try:
            fixture=Observation(ServiceState('running',123),decode(payload()),'recent_unverified')
            panel=Dashboard(window,None,source=lambda _:fixture,auto_refresh=False)
            panel.refresh()
            deadline=time.monotonic()+5
            while panel.busy and time.monotonic()<deadline:
                window.update()
                time.sleep(.02)
            self.assertFalse(panel.busy)
            self.assertEqual(panel.values['service'].get(),'Running')
            self.assertEqual(panel.values['sequence'].get(),'1')
            self.assertIn('not authenticated',panel.values['freshness'].get())
            self.assertIn('Session continuity: recent unverified',panel.continuity_text.get())
            self.assertIn('Not continuous coverage',panel.continuity_text.get())
            panel.close()
            window=None
        finally:
            if window is not None:
                window.destroy()
        print('ENDPOINT_DASHBOARD_TK=OK',flush=True)
