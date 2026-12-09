"""Portable service lifecycle fixtures; not native SCM qualification."""
import tempfile
from time import perf_counter
from threading import Event as ThreadEvent
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport,EndpointReview
from bastion.endpoint_service import EndpointService
from bastion.process_monitor import ProcessMonitor
from bastion.telemetry import Collector,Envelope,sign
from bastion.correlation import Event
from bastion.windows_process_identity import ProcessIdentity
from bastion.windows_process_sensor import ProcessSample

KEY=b'a'*32


def review_fixture(**kw):
    identity=ProcessIdentity(42,100)
    monitor=ProcessMonitor(interval=.01,observation_clock=perf_counter,
        source=lambda:(ProcessSample(42,1,'fixture.exe'),))
    return EndpointReview('lab',{'sensor':Collector(KEY,frozenset({'lab'}),
        frozenset({'decoy_access'}))},audience='lab',monitor=monitor,
        identity=identity,identity_source=lambda pid:identity,
        tcp_source=lambda **kw:(),wall_clock=lambda:100,**kw)


class EndpointServiceContractTests(unittest.TestCase):
    def setUp(self):
        self.review=review_fixture()
        self.now=100.
        self.reports=[]
        self.start=self.patch('start')
        self.close=self.patch('close',return_value=True)
        self.poll=self.patch('poll',return_value=EndpointReport('healthy','routine',
                                                               evidence='verified'))
        self.service=EndpointService(self.review,self.deliver,startup_timeout=.1,
                                     clock=lambda:self.now,wait=self.advance)

    def patch(self,name,**kw):
        p=patch.object(self.review,name,**kw)
        self.addCleanup(p.stop)
        return p.start()

    def advance(self,delta):
        self.now+=delta

    def deliver(self,report):
        self.reports.append(report)
        return True

    def test_periodic_alert_does_not_stop_service(self):
        self.assertTrue(self.service.admit())
        self.poll.return_value=EndpointReport('limited','urgent_review',
            triage='urgent_review',evidence='retained',evidence_sequence=1)
        self.assertTrue(self.service.inspect())
        self.assertEqual(self.reports[-1].priority,'urgent_review')
        self.assertTrue(self.service.shutdown())
        self.close.assert_called_once_with(2)
        self.assertEqual(self.service.state,'stopped')
        with self.assertRaises(RuntimeError):
            self.service.admit()

    def test_degraded_report_delivered_before_failed_shutdown(self):
        self.service.admit()
        self.poll.return_value=EndpointReport('degraded','urgent_review',
                                             evidence='unavailable')
        with self.assertRaises(RuntimeError):
            self.service.inspect()
        self.assertEqual(self.reports[-1].priority,'urgent_review')
        self.assertEqual(self.service.state,'fault')
        with self.assertRaises(RuntimeError):
            self.service.shutdown()
        self.close.assert_called_once_with(2)

    def test_disabled_evidence_refuses_start(self):
        self.poll.return_value=EndpointReport('healthy','routine')
        with self.assertRaises(RuntimeError):
            self.service.admit()
        self.close.assert_called_once_with(2)
        self.assertEqual(self.service.state,'fault')

    def test_startup_deadline(self):
        self.poll.return_value=EndpointReport('starting',evidence='verified')
        with self.assertRaises(RuntimeError):
            self.service.admit()
        self.close.assert_called_once_with(2)

    def test_startup_does_not_poll_after_start_exhausts_budget(self):
        self.start.side_effect=lambda:self.advance(.2)
        with self.assertRaisesRegex(RuntimeError,'observation deadline exceeded'):
            self.service.admit()
        self.poll.assert_not_called()
        self.assertFalse(self.reports)
        self.close.assert_called_once_with(2)

    def test_late_startup_nominal_report_not_delivered(self):
        def late():
            self.advance(.2)
            return EndpointReport('healthy','routine',evidence='verified')
        self.poll.side_effect=late
        with self.assertRaisesRegex(RuntimeError,'observation deadline exceeded'):
            self.service.admit()
        self.assertFalse(self.reports)
        self.assertEqual(self.service.state,'fault')

    def test_late_runtime_nominal_report_not_delivered(self):
        self.service.admit()
        def late():
            self.advance(61)
            return EndpointReport('limited','routine',evidence='verified')
        self.poll.side_effect=late
        with self.assertRaisesRegex(RuntimeError,'observation deadline exceeded'):
            self.service.inspect()
        self.assertEqual(len(self.reports),1)
        self.assertEqual(self.service.state,'fault')

    def test_late_runtime_degraded_urgent_report_delivered(self):
        self.service.admit()
        def late():
            self.advance(61)
            return EndpointReport('degraded','urgent_review',triage='urgent_review',
                                  evidence='retained',evidence_sequence=1)
        self.poll.side_effect=late
        with self.assertRaisesRegex(RuntimeError,'visibility or evidence unavailable'):
            self.service.inspect()
        self.assertEqual(self.reports[-1].priority,'urgent_review')
        self.assertEqual(self.service.state,'fault')

    def test_slow_sink_cannot_admit_running_state(self):
        def late_sink(report):
            self.advance(.2)
            return self.deliver(report)
        self.service._report=late_sink
        with self.assertRaisesRegex(RuntimeError,'observation deadline exceeded'):
            self.service.admit()
        self.assertEqual(len(self.reports),1)
        self.assertEqual(self.service.state,'fault')

    def test_invalid_inspection_budgets_rejected(self):
        for value in (True,0,.01,301,float('nan'),float('inf')):
            with self.subTest(value=value),self.assertRaises(ValueError):
                EndpointService(self.review,self.deliver,inspection_timeout=value)

    def test_sink_refusal_latches(self):
        self.service.admit()
        self.service._report=lambda report:False
        with self.assertRaises(RuntimeError):
            self.service.inspect()
        with self.assertRaises(RuntimeError):
            self.service.shutdown()
        self.close.assert_called_once_with(2)

    def test_clock_rollback_latches(self):
        self.service.admit()
        self.now-=1
        with self.assertRaises(RuntimeError):
            self.service.inspect()
        with self.assertRaises(RuntimeError):
            self.service.shutdown()

    def test_cleanup_failure_not_clean_stop(self):
        self.service.admit()
        self.close.return_value=False
        with self.assertRaises(RuntimeError):
            self.service.shutdown()
        self.assertEqual(self.service.state,'fault')


class EndpointServiceIntegrationTests(unittest.TestCase):
    def test_watchdog_loss_preserves_signed_urgent_journal_and_faults_service(self):
        entered,block,release=ThreadEvent(),ThreadEvent(),ThreadEvent()
        identity=ProcessIdentity(42,100)
        def source():
            if block.is_set():
                entered.set()
                release.wait(8)
            return (ProcessSample(42,1,'fixture.exe'),)
        monitor=ProcessMonitor(interval=.01,max_gap=.5,observation_clock=perf_counter,source=source)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            audit=Audit(root/'audit.db',KEY,stream='endpoint')
            anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',
                                   stream='endpoint',initialize=True)
            journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
            review=EndpointReview('lab',{'sensor':Collector(KEY,frozenset({'lab'}),
                frozenset({'decoy_access'}))},audience='lab',monitor=monitor,
                identity=identity,identity_source=lambda pid:identity,
                tcp_source=lambda **kw:(),wall_clock=lambda:100,journal=journal)
            reports=[]
            def deliver(report):
                reports.append(report)
                return True
            service=EndpointService(review,deliver)
            try:
                self.assertTrue(service.admit())
                event=Envelope('sensor','lab','watchdog-one',100,Event('lab','fixture','decoy_access'))
                self.assertEqual(review.ingest(event,sign(event,KEY)).tier,'urgent_review')
                block.set()
                self.assertTrue(entered.wait(2))
                monitor._watchdog.join(3)
                self.assertFalse(monitor._watchdog.is_alive())
                # No poll or drain was needed to trigger the independent watchdog.
                with self.assertRaisesRegex(RuntimeError,'visibility or evidence unavailable'):
                    service.inspect()
                result=reports[-1]
                self.assertEqual((result.visibility,result.priority,result.evidence),
                                 ('degraded','urgent_review','retained'))
                self.assertEqual(result.process.status,'process_visibility_uncertain')
                self.assertEqual(journal.latest().categories,384)
                self.assertEqual(journal.latest().priority,'urgent_review')
                self.assertEqual(service.state,'fault')
                release.set()
                with self.assertRaisesRegex(RuntimeError,'no clean shutdown'):
                    service.shutdown()
                self.assertEqual(service.state,'fault')
                self.assertFalse(monitor._thread.is_alive())
            finally:
                release.set()
                review.close(2)

    def test_real_monitor_and_persistent_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            audit=Audit(root/'audit.db',KEY,stream='endpoint')
            anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',
                                   stream='endpoint',initialize=True)
            journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
            review=review_fixture(journal=journal)
            reports=[]
            def deliver(report):
                reports.append(report)
                return True
            service=EndpointService(review,deliver)
            try:
                self.assertTrue(service.admit())
                event=Envelope('sensor','lab','one',100,Event('lab','fixture','decoy_access'))
                self.assertEqual(review.ingest(event,sign(event,KEY)).tier,'urgent_review')
                try:
                    self.assertTrue(service.inspect())
                except RuntimeError:
                    last=reports[-1]
                    self.fail(f'visibility={last.visibility}, evidence={last.evidence}, process={last.process.status}, tcp={last.tcp.status}')
                self.assertEqual(reports[-1].evidence,'retained')
                self.assertEqual(journal.latest().priority,'urgent_review')
                self.assertTrue(service.shutdown())
            finally:
                review.close(2)


import sys

@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeEndpointServiceTests(unittest.TestCase):
    def test_native_sensors_and_archive_in_service_lifecycle(self):
        import os
        from bastion.authentication_review import AuthenticationMonitor
        from bastion.windows_process_identity import inspect_identity
        from bastion.windows_process_sensor import inventory
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            audit=Audit(root/'audit.db',KEY,stream='endpoint')
            anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',
                                   stream='endpoint',initialize=True)
            journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
            identity=inspect_identity(os.getpid())
            monitor=ProcessMonitor(interval=.1,observation_clock=perf_counter,source=lambda:tuple(
                row for row in inventory() if row.pid==identity.pid))
            review=EndpointReview('lab',{'sensor':Collector(KEY,frozenset({'lab'}),
                frozenset({'decoy_access'}))},audience='lab',monitor=monitor,
                identity=identity,wall_clock=lambda:100,journal=journal,
                authentication_monitor=AuthenticationMonitor(limit=64))
            reports=[]
            def deliver(report):
                reports.append(report)
                return True
            service=EndpointService(review,deliver,startup_timeout=30)
            try:
                self.assertTrue(service.admit())
                self.assertEqual(reports[-1].visibility,'limited')
                event=Envelope('sensor','lab','one',100,Event('lab','fixture','decoy_access'))
                self.assertEqual(review.ingest(event,sign(event,KEY)).tier,'urgent_review')
                self.assertTrue(service.inspect())
                self.assertEqual(reports[-1].priority,'urgent_review')
                self.assertEqual(journal.latest().priority,'urgent_review')
                self.assertTrue(service.shutdown())
                print('NATIVE_ENDPOINT_SERVICE_LIFECYCLE=OK',flush=True)
            finally:
                review.close(2)
