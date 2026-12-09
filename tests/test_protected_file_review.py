import os
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from bastion.protected_file_review import ProtectedFileMonitor,ProtectedFileReview


class ProtectedFileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.file=self.root/'fixture.txt'
        self.file.write_bytes(b'fixture')
        self.pin=sha256(b'fixture').hexdigest()

    def monitor(self,**kw):
        return ProtectedFileMonitor(self.root,{'fixture.txt':self.pin},**kw)

    def test_match_change_and_missing(self):
        monitor=self.monitor()
        self.assertEqual(monitor.poll(),ProtectedFileReview('matched',matched=1))
        self.file.write_bytes(b'changed')
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',changed=1))
        self.file.unlink()
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',missing=1))

    def test_unselected_files_not_scanned(self):
        monitor=self.monitor()
        (self.root/'unselected').write_bytes(b'other')
        self.assertEqual(monitor.poll().status,'matched')

    def test_policy_is_copied_and_not_rebased(self):
        pins={'fixture.txt':self.pin}
        monitor=ProtectedFileMonitor(self.root,pins)
        self.file.write_bytes(b'new')
        pins['fixture.txt']=sha256(b'new').hexdigest()
        self.assertEqual(monitor.poll().changed,1)
        self.assertEqual(monitor.poll().changed,1)

    def test_invalid_paths_and_duplicate_pins(self):
        for path in ('../outside','/absolute','C:other','a\\b','a//b','NUL.txt','CON','a.','a '):
            with self.subTest(path=path),self.assertRaises(ValueError):
                ProtectedFileMonitor(self.root,{path:self.pin})
        with self.assertRaises(ValueError):
            ProtectedFileMonitor(self.root,{'fixture.txt':self.pin,'FIXTURE.TXT':self.pin})

    def test_hardlink_refused(self):
        os.link(self.file,self.root/'alias')
        self.assertEqual(self.monitor().poll(),ProtectedFileReview('unavailable',unavailable=1))

    def test_visibility_fault_does_not_erase_other_changes(self):
        other=self.root/'other'
        other.write_bytes(b'other')
        monitor=ProtectedFileMonitor(self.root,{'fixture.txt':self.pin,'other':sha256(b'other').hexdigest()})
        self.file.write_bytes(b'drift')
        with patch('bastion.protected_file_review._digest',side_effect=[(sha256(b'drift').hexdigest(),5),PermissionError()]):
            self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',changed=1,unavailable=1))

    def test_size_budget(self):
        with patch('bastion.protected_file_review._MAX_TOTAL',1):
            self.assertEqual(self.monitor().poll().unavailable,1)

    def test_clock_uncertainty(self):
        ticks=iter((1.,12.))
        self.assertEqual(self.monitor(clock=lambda:next(ticks)).poll(),ProtectedFileReview('unavailable',unavailable=1))

    def test_deadline_stops_admitting_more_files_and_keeps_critical_drift(self):
        (self.root/'other').write_bytes(b'fixture')
        ticks=iter((1.,2.,12.))
        monitor=ProtectedFileMonitor(self.root,{'fixture.txt':self.pin,'other':self.pin},
                                    critical_files=['fixture.txt'],clock=lambda:next(ticks))
        self.file.write_bytes(b'drift')
        with patch('bastion.protected_file_review._digest',return_value=(sha256(b'drift').hexdigest(),5)) as read:
            self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',changed=1,unavailable=1,critical_drift=1))
            self.assertEqual(read.call_count,1)

    def test_intermediate_clock_rollback_discards_matches_and_stops(self):
        for name in ('other','third'):
            (self.root/name).write_bytes(b'fixture')
        ticks=iter((1.,2.,3.,2.))
        monitor=ProtectedFileMonitor(self.root,dict.fromkeys(('fixture.txt','other','third'),self.pin),
                                    clock=lambda:next(ticks))
        with patch('bastion.protected_file_review._digest',return_value=(self.pin,7)) as read:
            self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=3))
            self.assertEqual(read.call_count,2)

    def test_failed_read_consumes_reserved_budget(self):
        other=self.root/'other'
        other.write_bytes(b'1234567')
        monitor=ProtectedFileMonitor(self.root,{'fixture.txt':self.pin,'other':self.pin})
        with patch('bastion.protected_file_review._MAX_TOTAL',7),patch(
                'bastion.protected_file_review._digest',side_effect=PermissionError()) as read:
            self.assertEqual(monitor.poll().unavailable,2)
            self.assertEqual(read.call_count,1)

    def test_policy_fault_after_read_preserves_change_and_latches(self):
        checks=iter((True,False))
        monitor=self.monitor(policy_check=lambda:next(checks))
        self.file.write_bytes(b'changed')
        result=monitor.poll()
        self.assertEqual(result,ProtectedFileReview('unavailable',changed=1,policy_fault=True))
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1,policy_fault=True))

    def test_initial_policy_check_consumes_observation_budget(self):
        ticks=iter((1.,12.))
        monitor=self.monitor(policy_check=lambda:True,clock=lambda:next(ticks))
        with patch('bastion.protected_file_review._digest') as read:
            self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1))
            read.assert_not_called()

    def test_final_policy_check_cannot_publish_late_match(self):
        ticks=iter((1.,2.,2.5,3.,12.))
        monitor=self.monitor(policy_check=lambda:True,clock=lambda:next(ticks))
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1))

    def test_final_policy_check_deadline_preserves_critical_drift(self):
        ticks=iter((1.,2.,2.5,3.,12.))
        monitor=self.monitor(policy_check=lambda:True,clock=lambda:next(ticks),
                             critical_files=['fixture.txt'])
        self.file.write_bytes(b'drift')
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',changed=1,critical_drift=1))

    def test_policy_fault_after_deadline_remains_latched(self):
        ticks=iter((1.,2.,2.5,3.))
        checks=iter((True,False))
        monitor=self.monitor(policy_check=lambda:next(checks),clock=lambda:next(ticks))
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1,policy_fault=True))
        self.assertTrue(monitor.poll().policy_fault)

    def test_root_validation_budget_prevents_first_file_read(self):
        for policy,times in ((None,(1.,12.)),(lambda:True,(1.,2.,12.))):
            with self.subTest(policy=policy):
                ticks=iter(times)
                monitor=self.monitor(policy_check=policy,clock=lambda:next(ticks))
                with patch('bastion.protected_file_review._digest') as read:
                    self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1))
                    read.assert_not_called()
