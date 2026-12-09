import hashlib
import sys
import tempfile
import time
import unittest
from pathlib import Path
from queue import Queue
from bastion.distribution_manifest import inventory
from bastion.distribution_watch import load_distribution_watch
from bastion.policy_watch import PolicyWatch
from bastion.windows_endpoint_gui import Dashboard
from bastion.windows_endpoint_observer import Observation,ServiceState,Status


class DashboardIntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.code=self.base/'code'
        self.code.mkdir()
        self.module=self.code/'module.py'
        self.module.write_bytes(b'original')
        raw=inventory(self.code)
        self.manifest=self.base/'manifest.json'
        self.manifest.write_bytes(raw)
        self.pin=hashlib.sha256(raw).hexdigest()
        self.policy=self.base/'policy.json'
        self.policy.write_bytes(b'approved')
        self.watch=PolicyWatch(self.policy,hashlib.sha256(b'approved').hexdigest())
        self.dist=load_distribution_watch(self.code,self.manifest,self.pin)

    def source(self,_):
        return Observation(ServiceState('running',123),Status('limited',observed=100),'recent_unverified')

    def test_manifest_pin_mismatch_refused(self):
        self.manifest.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            load_distribution_watch(self.code,self.manifest,self.pin)

    def test_worker_independent_integrity_and_retained_fault(self):
        queue=Queue()
        self.policy.write_bytes(b'changed')
        self.module.write_bytes(b'changed')
        Dashboard._worker(self.source,None,queue,self.watch,self.dist)
        _,_,result=queue.get_nowait()
        self.assertEqual(result,{'policy':'Changed; last fault: changed',
                                 'distribution':'Changed; last fault: changed'})
        self.policy.write_bytes(b'approved')
        self.module.write_bytes(b'original')
        Dashboard._worker(self.source,None,queue,self.watch,self.dist)
        _,_,result=queue.get_nowait()
        self.assertEqual(result,{'policy':'Matched; last fault: changed',
                                 'distribution':'Matched; last fault: changed'})
        self.assertNotIn(str(self.base),str(result))

    def test_unconfigured_worker_does_not_invent_integrity(self):
        queue=Queue()
        Dashboard._worker(self.source,None,queue)
        self.assertEqual(queue.get_nowait()[2],{})

    def test_policy_missing_reported_separately(self):
        self.policy.unlink()
        queue=Queue()
        Dashboard._worker(self.source,None,queue,self.watch,self.dist)
        self.assertEqual(queue.get_nowait()[2],{'policy':'Missing; last fault: missing',
                                               'distribution':'Matched; last fault: none'})

    @unittest.skipUnless(sys.platform=='win32','native Windows Tk required')
    def test_native_widgets_refresh_and_no_automatic_reference_update(self):
        import tkinter as tk
        window=tk.Tk()
        try:
            panel=Dashboard(window,None,source=self.source,auto_refresh=False,
                            policy_watch=self.watch,distribution_watch=self.dist)
            def refresh():
                panel.refresh()
                deadline=time.monotonic()+10
                while panel.busy and time.monotonic()<deadline:
                    window.update()
                    time.sleep(.02)
                self.assertFalse(panel.busy)
            refresh()
            self.assertEqual(panel.integrity_values['policy'].get(),'Matched; last fault: none')
            self.module.write_bytes(b'changed')
            refresh()
            self.assertEqual(panel.integrity_values['distribution'].get(),'Changed; last fault: changed')
            self.assertEqual(self.module.read_bytes(),b'changed')
            panel.close()
            window=None
        finally:
            if window is not None:
                window.destroy()
