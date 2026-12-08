import unittest
from bastion.process_behavior import ProcessBehavior
from bastion.process_changes import Changes
from bastion.process_monitor import MonitorReport
from bastion.windows_process_sensor import ProcessSample


class BehaviorTests(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.a = ProcessSample(10,1,'a.exe')
        self.b = ProcessSample(11,1,'b.exe')
        self.c = ProcessSample(12,2,'c.exe')
        self.engine = ProcessBehavior(window=5,capacity=8,burst=2,
                         parent_burst=2,churn=2,clock=lambda:self.now)
        self.assertEqual(self.engine.consume(MonitorReport('healthy',(),1)).status,'routine')

    def feed(self, count, **kw):
        return self.engine.consume(MonitorReport('healthy',(Changes('observed',observed_at=self.now,**kw),),count))

    def test_burst_and_parent_signal(self):
        a = self.feed(2,appeared=(self.a,self.b))
        self.assertEqual(a.status,'review')
        self.assertEqual(a.signals,('appearance_burst','parent_pid_activity'))
        self.assertEqual((a.appearances,a.max_parent_appearances),(2,2))

    def test_churn_and_expiry(self):
        self.feed(2,appeared=(self.a,self.b))
        a = self.feed(3,disappeared=(self.a,self.b))
        self.assertIn('process_churn',a.signals)
        self.now += 5
        a = self.engine.consume(MonitorReport('healthy',(),4))
        self.assertEqual((a.status,a.appearances,a.departures),('routine',0,0))

    def test_metadata_not_malware(self):
        a = self.feed(2,changed=((self.a,ProcessSample(10,2,'other.exe')),))
        self.assertEqual(a.signals,('metadata_change_observed',))
        self.assertEqual(a.metadata_changes,1)

    def test_visibility_latches(self):
        a = self.engine.consume(MonitorReport('sample_gap',(),1))
        self.assertEqual(a.status,'visibility_uncertain')
        self.assertEqual(self.feed(2,appeared=(self.a,)).status,'visibility_uncertain')

    def test_duplicate_report_refused(self):
        report = MonitorReport('healthy',(Changes('observed',appeared=(self.a,),observed_at=self.now),),2)
        self.assertEqual(self.engine.consume(report).status,'routine')
        self.assertEqual(self.engine.consume(report).status,'invalid_report')

    def test_capacity_latches(self):
        a = self.feed(2,appeared=tuple(ProcessSample(p,1,'x.exe') for p in range(1,10)))
        self.assertEqual(a.status,'analysis_capacity')
        self.assertEqual(self.engine.consume(MonitorReport('healthy',(),3)).status,'analysis_capacity')

    def test_invalid_batch_refused(self):
        a = self.feed(2,appeared=(self.a,),disappeared=(self.a,))
        self.assertEqual(a.status,'invalid_report')

    def test_clock_rollback(self):
        self.now -= 1
        self.assertEqual(self.feed(2,appeared=(self.a,)).status,'clock_invalid')

    def test_stopped_report_not_active(self):
        a = self.engine.consume(MonitorReport('stopped',(),1))
        self.assertEqual(a.status,'stopped')

    def test_delayed_collection_is_not_refreshed(self):
        self.now = 20
        batch = Changes('observed', appeared=(self.a,self.b), observed_at=14)
        a = self.engine.consume(MonitorReport('healthy',(batch,),2))
        self.assertEqual((a.status,a.appearances),('routine',0))

    def test_recent_collection_keeps_original_expiry(self):
        self.now = 14
        batch = Changes('observed', appeared=(self.a,self.b), observed_at=10)
        self.assertEqual(self.engine.consume(MonitorReport('healthy',(batch,),2)).status,'review')
        self.now = 15
        self.assertEqual(self.engine.consume(MonitorReport('healthy',(),3)).status,'routine')

    def test_missing_future_and_reordered_timestamp(self):
        for stamp in (None, True, float('nan'), 11):
            with self.subTest(stamp=stamp):
                engine = ProcessBehavior(clock=lambda:10)
                batch = Changes('observed',appeared=(self.a,),observed_at=stamp)
                self.assertEqual(engine.consume(MonitorReport('healthy',(batch,),2)).status,
                                 'invalid_observation_time')
        self.feed(2,appeared=(self.a,))
        batch = Changes('observed',appeared=(self.b,),observed_at=9)
        self.assertEqual(self.engine.consume(MonitorReport('healthy',(batch,),3)).status,
                         'invalid_observation_time')
