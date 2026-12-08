"""Local GUI resilience tests using inert observations and isolated Tk windows."""
import gc
from threading import Event
from time import monotonic,sleep
from unittest.mock import patch
import unittest
from bastion.windows_endpoint_observer import observe,ServiceState,Status,Observation
from bastion.windows_endpoint_gui import Dashboard

class ClockContracts(unittest.TestCase):
    def test_invalid_wall_clock_never_recent(self):
        for now in (True,None,float('nan'),float('inf'),-1,'100'):
            with self.subTest(now=now):
                result=observe(None,query=lambda:ServiceState('running',1),
                    reader=lambda _:Status('limited',observed=100),clock=lambda:now)
                self.assertEqual(result.freshness,'uncertain')

class DashboardResilience(unittest.TestCase):
    def setUp(self):
        import tkinter as tk
        self.window=tk.Tk()
        self.panel=None
        self.release=Event()
        self.finished=Event()
        self.addCleanup(self.cleanup)
    def cleanup(self):
        self.release.set()
        if self.panel is not None:
            if not self.panel.closed:
                self.panel.close()
            self.panel=None
        elif self.window is not None:
            self.window.destroy()
        self.window=None
        gc.collect()
    def panel_for(self,source,clock):
        self.panel=Dashboard(self.window,None,source=source,auto_refresh=False,clock=clock)
        return self.panel
    def fixture(self,_):
        return Observation(ServiceState('running',1),Status('limited',observed=100),'recent_unverified')
    def wait_for(self,predicate):
        deadline=monotonic()+5
        while monotonic()<deadline:
            self.window.update()
            if predicate():
                return
            sleep(.01)
        self.fail('GUI observation deadline')
    def test_invalid_start_clock_clears_previous_status(self):
        p=self.panel_for(self.fixture,lambda:float('nan'))
        p.values['visibility'].set('Healthy')
        p.refresh()
        self.assertFalse(p.busy)
        self.assertEqual(p.values['visibility'].get(),'Unavailable')
    def test_thread_start_failure_clears_and_allows_retry(self):
        p=self.panel_for(self.fixture,monotonic)
        with patch('bastion.windows_endpoint_gui.Thread.start',side_effect=RuntimeError()):
            p.refresh()
        self.assertFalse(p.busy)
        self.assertEqual(p.values['visibility'].get(),'Unavailable')
        self.assertEqual(str(p.button.cget('state')),'normal')
        p.refresh()
        self.wait_for(lambda:not p.busy)
        self.assertEqual(p.values['visibility'].get(),'Limited')
    def test_timeout_rejects_late_result_without_second_worker(self):
        tick=[10.]
        calls=[]
        def source(root):
            calls.append(1)
            self.release.wait(5)
            self.finished.set()
            return self.fixture(root)
        p=self.panel_for(source,lambda:tick[0])
        p.refresh()
        self.wait_for(lambda:bool(calls))
        tick[0]=16.
        self.wait_for(lambda:p.expired)
        self.assertEqual(p.values['visibility'].get(),'Unavailable')
        p.refresh()
        self.assertEqual(len(calls),1)
        self.release.set()
        self.wait_for(lambda:not p.busy)
        self.assertEqual(p.values['visibility'].get(),'Unavailable')
    def test_backward_clock_discards_result(self):
        tick=[10.]
        def source(root):
            self.release.wait(5)
            return self.fixture(root)
        p=self.panel_for(source,lambda:tick[0])
        p.refresh()
        tick[0]=9.
        self.release.set()
        self.wait_for(lambda:not p.busy)
        self.assertEqual(p.values['visibility'].get(),'Unavailable')
