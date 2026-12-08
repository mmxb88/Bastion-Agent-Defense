import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion.distribution_manifest import inventory
from bastion.file_integrity_review import FileIntegrityMonitor


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.target=self.root/'fixture.txt'
        self.target.write_bytes(b'approved fixture')
        self.manifest=inventory(self.root)
        self.pin=hashlib.sha256(self.manifest).hexdigest()

    def monitor(self,**kw):
        return FileIntegrityMonitor(self.root,self.manifest,self.pin,**kw)

    def test_stable_read_only(self):
        before=self.target.read_bytes()
        self.assertEqual(self.monitor().poll().status,'matched')
        self.assertEqual(self.target.read_bytes(),before)
        self.assertEqual(list(self.root.iterdir()),[self.target])

    def test_change_and_restoration_latches(self):
        monitor=self.monitor()
        self.assertEqual(monitor.poll().status,'matched')
        self.target.write_bytes(b'changed fixture!')
        self.assertEqual(monitor.poll().status,'changed')
        self.target.write_bytes(b'approved fixture')
        self.assertEqual(monitor.poll().status,'changed')

    def test_addition_refused(self):
        (self.root/'extra.txt').write_bytes(b'fixture')
        self.assertEqual(self.monitor().poll().status,'changed')

    def test_removal_refused(self):
        self.target.unlink()
        self.assertNotEqual(self.monitor().poll().status,'matched')

    def test_hardlink_refused(self):
        os.link(self.target,self.root/'alias.txt')
        self.assertEqual(self.monitor().poll().status,'unavailable')

    def test_wrong_pin_refused(self):
        with self.assertRaises(ValueError):
            FileIntegrityMonitor(self.root,self.manifest,'0'*64)

    def test_inaccessible_subtree_refused(self):
        def broken(root,*,followlinks,onerror):
            onerror(PermissionError('fixture'))
        with patch('bastion.distribution_manifest.os.walk',side_effect=broken):
            self.assertEqual(self.monitor().poll().status,'unavailable')

    def test_deadline_refused(self):
        clock=iter((1.,3.))
        self.assertEqual(self.monitor(clock=lambda:next(clock),max_duration=1).poll().status,'timing_uncertain')

    def test_confirmed_change_survives_expired_or_unavailable_final_clock(self):
        self.target.write_bytes(b'changed fixture!')
        for end in (3.,0.,float('nan'),None):
            with self.subTest(end=end):
                ticks=iter((1.,end))
                def clock():
                    value=next(ticks)
                    if value is None:
                        raise RuntimeError('fixture clock failure')
                    return value
                monitor=self.monitor(clock=clock,max_duration=1)
                self.assertEqual(monitor.poll().status,'changed')
                self.assertEqual(monitor.poll().status,'changed')

    def test_clock_regression_refused(self):
        clock=iter((1.,1.1,1.05))
        monitor=self.monitor(clock=lambda:next(clock))
        self.assertEqual(monitor.poll().status,'matched')
        self.assertEqual(monitor.poll().status,'unavailable')

    @unittest.skipUnless(sys.platform=='win32','native Windows handle sharing')
    def test_native_read_handle_refuses_write_and_delete(self):
        from bastion.distribution_manifest import _open_read
        with _open_read(self.target) as (handle,identity):
            self.assertIsNotNone(identity)
            self.assertEqual(handle.read(),b'approved fixture')
            with self.assertRaises(OSError):
                with self.target.open('r+b'):
                    self.fail('write handle admitted')
            with self.assertRaises(OSError):
                self.target.unlink()
        self.assertEqual(self.target.read_bytes(),b'approved fixture')
        self.assertEqual(self.monitor().poll().status,'matched')
        print('ENDPOINT_INTEGRITY_NATIVE_READ_SHARING=OK',flush=True)
