"""Synthetic local file fixtures only; no host or application mutation."""
import json
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from bastion.protected_file_policy import decode_policy,load_policy
from bastion.protected_file_review import ProtectedFileMonitor,ProtectedFileReview
import test_persistence_integration as fixture

class CriticalConfigurationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.a=self.root/'config.json'
        self.b=self.root/'ordinary.txt'
        self.a.write_bytes(b'approved')
        self.b.write_bytes(b'approved')
        self.pins={name:sha256(b'approved').hexdigest() for name in ('config.json','ordinary.txt')}
    def policy(self,**kwargs):
        data=dict(schema=2,root=str(self.root),files=self.pins,critical_files=['config.json'])
        data.update(kwargs)
        raw=json.dumps(data).encode()
        return raw,sha256(raw).hexdigest()
    def test_schema_two_and_ordinary_drift(self):
        monitor=decode_policy(*self.policy())
        self.b.write_bytes(b'changed')
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',matched=1,changed=1))
    def test_critical_change_and_deletion(self):
        monitor=decode_policy(*self.policy())
        self.a.write_bytes(b'changed')
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',matched=1,changed=1,critical_drift=1))
        self.a.unlink()
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',matched=1,missing=1,critical_drift=1))
    def test_missing_parent_is_critical_drift(self):
        folder=self.root/'nested'
        folder.mkdir()
        path=folder/'config.json'
        path.write_bytes(b'approved')
        monitor=ProtectedFileMonitor(self.root,{'nested/config.json':self.pins['config.json']},
                                     critical_files=['nested/config.json'])
        self.assertEqual(monitor.poll().matched,1)
        path.unlink()
        folder.rmdir()
        self.assertEqual(monitor.poll(),ProtectedFileReview('review',missing=1,critical_drift=1))

    def test_non_directory_parent_is_not_confirmed_missing(self):
        (self.root/'nested').write_bytes(b'fixture')
        monitor=ProtectedFileMonitor(self.root,{'nested/config.json':self.pins['config.json']},
                                     critical_files=['nested/config.json'])
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',unavailable=1))

    def test_invalid_critical_selection(self):
        for value in ([],['other'],['CONFIG.JSON'],['config.json','config.json'],None,'config.json',[{}]):
            with self.subTest(value=value),self.assertRaises(ValueError):
                decode_policy(*self.policy(critical_files=value))
    def test_policy_fault_preserves_critical_drift(self):
        checks=iter((True,False))
        monitor=ProtectedFileMonitor(self.root,self.pins,critical_files=['config.json'],policy_check=lambda:next(checks))
        self.a.write_bytes(b'drift')
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',changed=1,unavailable=1,policy_fault=True,critical_drift=1))
        self.assertTrue(monitor.poll().policy_fault)
    def test_duration_fault_preserves_confirmed_drift(self):
        # Admit the first observation, then expire before the second file.
        ticks=iter((1.,2.,12.))
        monitor=ProtectedFileMonitor(self.root,self.pins,critical_files=['config.json'],clock=lambda:next(ticks))
        self.a.unlink()
        self.assertEqual(monitor.poll(),ProtectedFileReview('unavailable',missing=1,unavailable=1,critical_drift=1))
    def test_schema_one_remains_noncritical(self):
        data=dict(schema=1,root=str(self.root),files=self.pins)
        raw=json.dumps(data).encode()
        self.a.unlink()
        self.assertEqual(decode_policy(raw,sha256(raw).hexdigest()).poll(),ProtectedFileReview('review',matched=1,missing=1))
    def test_pin_binds_critical_selection(self):
        raw,pin=self.policy()
        path=self.root/'policy.json'
        path.write_bytes(raw)
        monitor=load_policy(path,pin)
        path.write_bytes(self.policy(critical_files=['ordinary.txt'])[0])
        self.assertTrue(monitor.poll().policy_fault)

class CriticalEndpointTests(unittest.TestCase):
    setUp=fixture.PersistenceIntegrationTests.setUp
    def test_critical_drift_retained_urgent_without_path(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        path=root/'config.json'
        path.write_bytes(b'approved')
        self.session._protected_files=ProtectedFileMonitor(root,{'config.json':sha256(b'approved').hexdigest()},critical_files=['config.json'])
        self.assertEqual(self.session.poll().protected_files.status,'matched')
        path.write_bytes(b'drift')
        report=self.session.poll()
        self.assertEqual((report.priority,report.triage,report.evidence),('urgent_review','urgent_review','retained'))
        self.assertEqual(self.journal.latest().categories,512)
        self.assertIn('critical_configuration_reference_changed',report.signals)
        self.assertNotIn(str(path),repr(report))
        self.assertEqual(self.session.poll().evidence,'unchanged')
