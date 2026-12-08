"""Profile contracts; no account changes or Windows elevation."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from time import perf_counter
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_service import EndpointService
from bastion.telemetry import Collector
from bastion.windows_process_identity import ProcessIdentity
from bastion.windows_security_log import SecuritySnapshot
from bastion import windows_endpoint_profile as profile

SID='S-1-5-80-1-2-3-4-5'
KEY=b'a'*32


class WindowsEndpointProfileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        audit=Audit(root/'audit.db',KEY,stream='endpoint')
        anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',
                               stream='endpoint',initialize=True)
        self.journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
        self.collectors={'sensor':Collector(KEY,frozenset({'lab'}),frozenset({'decoy_access'}))}
        self.options=dict(audience='lab',expected_sid=SID,pid=42,journal=self.journal)

    def test_invalid_sid_rejected(self):
        for sid in ('S-1-5-18','S-1-5-32-544',None,'S-1-5-80-1'):
            with self.assertRaises(ValueError):
                profile._require_service_identity(sid)

    def test_journal_required_before_native_calls(self):
        with patch.object(profile,'_require_service_identity') as admit:
            with self.assertRaises(ValueError):
                profile.build_review('lab',self.collectors,**dict(self.options,journal=None))
            admit.assert_not_called()

    def test_native_identity_refusal_prevents_sensor_creation(self):
        with patch.object(profile,'_require_service_identity',side_effect=RuntimeError('refused')):
            with patch.object(profile,'inspect_identity') as inspect:
                with self.assertRaises(RuntimeError):
                    profile.build_review('lab',self.collectors,**self.options)
                inspect.assert_not_called()

    def test_profile_binds_real_review_and_mandatory_authentication(self):
        from bastion.windows_process_sensor import ProcessSample
        identity=ProcessIdentity(42,100)
        with patch.object(profile,'_require_service_identity') as admit:
            with patch.object(profile,'inspect_identity',return_value=identity):
                review=profile.build_review('lab',self.collectors,**self.options)
        admit.assert_called_once_with(SID)
        self.assertIs(review._clock,perf_counter)
        self.assertIsNotNone(review._authentication)
        self.assertIs(review._host_tcp_source,profile.sample_host_tcp)
        from bastion.windows_host_tcp_review import HostTcpReview
        review._host_tcp_source=lambda:HostTcpReview('observed')
        from bastion.persistence_review import PersistenceSensors
        from bastion.windows_persistence_review import PersistenceMonitor
        from bastion.windows_service_review import ServiceMonitor
        from bastion.windows_task_review import TaskMonitor
        self.assertIs(type(review._persistence),PersistenceSensors)
        review._persistence=PersistenceSensors(startup=PersistenceMonitor(source=lambda:{}),
            services=ServiceMonitor(source=lambda:{}),tasks=TaskMonitor(source=lambda:{}))
        self.assertIs(review._journal,self.journal)
        review._process._monitor._source=lambda:(ProcessSample(42,1,'fixture.exe'),)
        review._identity_source=lambda pid:identity
        review._tcp_source=lambda **kw:()
        review._authentication._source=lambda **kw:SecuritySnapshot('unavailable')
        reports=[]
        service=EndpointService(review,lambda result: reports.append(result) is None)
        with self.assertRaises(RuntimeError):
            service.admit()
        self.assertEqual(service.state,'fault')
        self.assertEqual(reports[-1].visibility,'degraded')
        self.assertEqual(reports[-1].authentication.visibility,'degraded')
        self.assertEqual(self.journal.latest().visibility,'degraded')
