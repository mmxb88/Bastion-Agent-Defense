"""Controlled observations only; no execution of untrusted processes."""
import unittest
from bastion.process_behavior import ProcessBehavior
from bastion.process_monitor import MonitorReport
from bastion.process_changes import Changes
from bastion.windows_process_sensor import ProcessSample
from bastion.alert_categories import categories
from bastion.endpoint_review import EndpointReport
from bastion.process_review import Review

class PartialObservationTests(unittest.TestCase):
    def setUp(self):
        self.now=10
        self.engine=ProcessBehavior(window=5,burst=1,parent_burst=1,clock=lambda:self.now)
        self.engine.consume(MonitorReport('healthy',(),1))

    def batch(self,stamp=10):
        return Changes('observed',appeared=(ProcessSample(42,1,'fixture.exe'),),observed_at=stamp)

    def test_accepted_batch_summarized_once_on_gap(self):
        report=MonitorReport('sample_gap',(self.batch(),),2)
        result=self.engine.consume(report)
        self.assertEqual(result.status,'visibility_uncertain')
        self.assertEqual(result.appearances,1)
        self.assertIn('appearance_burst',result.signals)
        self.assertFalse(self.engine.consume(report).signals)

    def test_expired_batch_not_revived(self):
        self.now=16
        result=self.engine.consume(MonitorReport('sample_gap',(self.batch(),),2))
        self.assertEqual(result.status,'visibility_uncertain')
        self.assertEqual(result.appearances,0)
        self.assertFalse(result.signals)

    def test_prior_review_not_repeated_when_fault_has_no_fresh_batch(self):
        first=self.engine.consume(MonitorReport('healthy',(self.batch(),),2))
        self.assertEqual(first.status,'review')
        result=self.engine.consume(MonitorReport('sample_gap',(),2))
        self.assertEqual(result.status,'visibility_uncertain')
        self.assertFalse(result.signals)
        self.assertEqual(result.appearances,0)

    def test_future_timestamp_refused(self):
        result=self.engine.consume(MonitorReport('source_unavailable',(self.batch(11),),2))
        self.assertEqual(result.status,'invalid_observation_time')
        self.assertFalse(result.signals)

    def test_invalid_sample_count_refused(self):
        result=self.engine.consume(MonitorReport('delivery_capacity',(self.batch(),),1))
        self.assertEqual(result.status,'invalid_report')
        self.assertFalse(result.signals)

    def test_invalid_clock_does_not_retain_review(self):
        self.now=9
        result=self.engine.consume(MonitorReport('sample_gap',(self.batch(),),2))
        self.assertEqual(result.status,'clock_invalid')
        self.assertFalse(result.signals)

    def test_unknown_failure_not_trusted(self):
        result=self.engine.consume(MonitorReport('unknown',(self.batch(),),2))
        self.assertEqual(result.status,'visibility_uncertain')
        self.assertFalse(result.signals)

    def test_partial_review_category_is_not_complete_visibility(self):
        result=self.engine.consume(MonitorReport('sample_gap',(self.batch(),),2))
        report=EndpointReport('degraded','review',process=Review('process_visibility_uncertain',result))
        self.assertEqual(categories(report),257)


class PartialServiceIntegrationTests(unittest.TestCase):
    def test_confirmed_process_activity_archived_once_after_watchdog_gap(self):
        import tempfile
        from pathlib import Path
        from threading import Event
        from time import perf_counter
        from bastion.audit import Audit
        from bastion.checkpoint_store import CheckpointStore
        from bastion.endpoint_journal import EndpointJournal
        from bastion.endpoint_review import EndpointReview
        from bastion.endpoint_service import EndpointService
        from bastion.process_monitor import ProcessMonitor
        from bastion.telemetry import Collector
        from bastion.windows_process_identity import ProcessIdentity

        trigger,entered,release=Event(),Event(),Event()
        first,second=ProcessSample(42,1,'fixture.exe'),ProcessSample(43,42,'child.exe')
        emitted=False
        def source():
            nonlocal emitted
            if not trigger.is_set():
                return (first,)
            if not emitted:
                emitted=True
                return (first,second)
            entered.set()
            release.wait(8)
            return (first,)
        monitor=ProcessMonitor(interval=.01,max_gap=.5,observation_clock=perf_counter,source=source)
        identity=ProcessIdentity(42,100)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            audit=Audit(root/'audit.db',b'a'*32,stream='endpoint')
            anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',
                                   stream='endpoint',initialize=True)
            journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
            review=EndpointReview('lab',{'sensor':Collector(b'a'*32,frozenset({'lab'}),
                frozenset({'decoy_access'}))},audience='lab',monitor=monitor,
                identity=identity,identity_source=lambda pid:identity,
                tcp_source=lambda **kw:(),wall_clock=lambda:100,journal=journal,
                burst=1,parent_burst=1)
            reports=[]
            def deliver(report):
                reports.append(report)
                return True
            service=EndpointService(review,deliver)
            try:
                self.assertTrue(service.admit())
                trigger.set()
                self.assertTrue(entered.wait(2))
                monitor._watchdog.join(3)
                self.assertFalse(monitor._watchdog.is_alive())
                with self.assertRaisesRegex(RuntimeError,'visibility or evidence unavailable'):
                    service.inspect()
                first_report=reports[-1]
                self.assertEqual((first_report.visibility,first_report.priority,
                    first_report.triage,first_report.evidence),('degraded','review','review','retained'))
                self.assertEqual(first_report.signals,('process_partial_observations_review',))
                self.assertEqual(first_report.process.process.appearances,1)
                self.assertEqual(first_report.process.security_events,0)
                saved=journal.latest()
                self.assertEqual((saved.categories,saved.priority),(257,'review'))
                # The next read cannot refresh the partial finding or claim coverage.
                next_report=review.poll()
                self.assertEqual((next_report.visibility,next_report.priority),('degraded','undetermined'))
                self.assertNotIn('process_partial_observations_review',next_report.signals)
                self.assertEqual(journal.latest().categories,256)
                self.assertIn(saved,journal.recent())
                release.set()
                with self.assertRaisesRegex(RuntimeError,'no clean shutdown'):
                    service.shutdown()
                self.assertFalse(monitor._thread.is_alive())
                print('V91_PARTIAL_SERVICE_JOURNAL=OK',flush=True)
            finally:
                release.set()
                review.close(2)
