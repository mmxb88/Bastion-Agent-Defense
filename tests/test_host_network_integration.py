import tempfile
import unittest
from pathlib import Path
from time import perf_counter,sleep
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReview
from bastion.process_monitor import ProcessMonitor
from bastion.windows_process_identity import ProcessIdentity
from bastion.windows_process_sensor import ProcessSample
from bastion.windows_host_tcp_review import HostTcpReview
from bastion.telemetry import Collector,Envelope,sign
from bastion.correlation import Event


class HostNetworkIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        audit=Audit(root/'audit.db',b'a'*32,stream='endpoint')
        anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',stream='endpoint',initialize=True)
        self.journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
        self.host=HostTcpReview('observed')
        self.calls=0
        def network():
            self.calls+=1
            return self.host
        identity=ProcessIdentity(42,100)
        monitor=ProcessMonitor(interval=.02,observation_clock=perf_counter,
                               source=lambda:(ProcessSample(42,1,'lab.exe'),))
        self.key=b'k'*32
        self.session=EndpointReview('lab',{'sensor':Collector(self.key,frozenset({'lab'}),frozenset({'decoy_access'}))},
            audience='lab',monitor=monitor,identity=identity,identity_source=lambda pid:identity,
            tcp_source=lambda **kw:(),wall_clock=lambda:100,journal=self.journal,host_tcp_source=network)
        self.addCleanup(self.session.close)
        self.session.start()
        deadline=perf_counter()+5
        while perf_counter()<deadline:
            if self.session.poll().visibility=='limited':
                break
            sleep(.03)
        else:
            self.fail('host baseline unavailable')

    def test_host_review_retained_without_attribution(self):
        self.host=HostTcpReview('review',40,0,1,1)
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.triage,report.evidence),('limited','review','review','retained'))
        self.assertIn('host_tcp_peer_diversity_review',report.signals)
        self.assertEqual(report.host_tcp,self.host)
        self.assertEqual(self.journal.recent()[-1].priority,'review')

    def test_host_fault_latched_and_retained(self):
        self.host=HostTcpReview('inventory_unavailable')
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.evidence),('degraded','undetermined','retained'))
        self.assertIn('host_tcp_visibility_degraded',report.signals)
        calls=self.calls
        self.host=HostTcpReview('observed')
        self.assertEqual(self.session.poll().visibility,'degraded')
        self.assertEqual(self.calls,calls)

    def test_urgent_authenticated_event_preserved_on_host_loss(self):
        event=Envelope('sensor','lab','one',100,Event('lab','fixture','decoy_access'))
        self.assertEqual(self.session.ingest(event,sign(event,self.key)).tier,'urgent_review')
        self.host=HostTcpReview('inventory_unavailable')
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.triage),('degraded','urgent_review','urgent_review'))

    def test_malformed_aggregate_never_routine(self):
        self.host=HostTcpReview('observed',0,0,0,True)
        self.assertEqual(self.session.poll().visibility,'degraded')
