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
