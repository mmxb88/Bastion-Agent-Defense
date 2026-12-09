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


class RepeatedAppearanceTests(unittest.TestCase):
    def run_groups(self,groups,*,now=110,status='healthy'):
        engine=ProcessBehavior(clock=lambda:now)
        self.assertEqual(engine.consume(MonitorReport('healthy',(),1)).status,'routine')
        batches=[]
        pid=1000
        for stamp,count in groups:
            samples=tuple(ProcessSample(p,1,'lab.exe') for p in range(pid,pid+count))
            pid+=count
            batches.append(Changes('observed',appeared=samples,observed_at=stamp))
        return engine.consume(MonitorReport(status,tuple(batches),1+len(batches)))

    def test_three_substantial_observations(self):
        a=self.run_groups(((100,7),(105,7),(110,6)))
        self.assertIn('repeated_appearance_activity',a.signals)
        self.assertEqual(a.appearances,20)
        self.assertEqual(a.status,'review')

    def test_single_snapshot_and_equal_timestamps_not_repeated(self):
        for groups in (((100,20),),((100,7),(100,7),(100,6))):
            a=self.run_groups(groups)
            self.assertIn('appearance_burst',a.signals)
            self.assertNotIn('repeated_appearance_activity',a.signals)

    def test_small_groups_and_expired_observation(self):
        for groups in (((100,4),(105,4),(110,12)),((80,10),(105,10),(110,10))):
            a=self.run_groups(groups)
            self.assertIn('appearance_burst',a.signals)
            self.assertNotIn('repeated_appearance_activity',a.signals)

    def test_partial_visibility_does_not_assert_repeated_activity(self):
        a=self.run_groups(((100,7),(105,7),(110,6)),status='sample_gap')
        self.assertEqual(a.status,'visibility_uncertain')
        self.assertIn('appearance_burst',a.signals)
        self.assertNotIn('repeated_appearance_activity',a.signals)


class MultiParentActivityTests(unittest.TestCase):
    def evaluate(self,groups,*,status='healthy',now=110):
        engine=ProcessBehavior(clock=lambda:now)
        engine.consume(MonitorReport('healthy',(),1))
        batches=[]
        pid=1000
        for stamp,counts in groups:
            rows=[]
            for parent,count in counts:
                rows.extend(ProcessSample(p,parent,'lab.exe') for p in range(pid,pid+count))
                pid+=count
            batches.append(Changes('observed',appeared=tuple(rows),observed_at=stamp))
        return engine.consume(MonitorReport(status,tuple(batches),len(batches)+1))

    def test_two_substantial_parents_repeat_together(self):
        a=self.evaluate(((100,((10,5),(20,5))),(105,((10,5),(20,5)))))
        self.assertEqual(a.status,'review')
        self.assertIn('multi_parent_repeated_activity',a.signals)

    def test_one_shared_snapshot_not_repeated(self):
        for groups in (((100,((10,10),(20,10))),),
                       ((100,((10,5),(20,5))),(105,((10,5),)),(110,((20,5),)))):
            self.assertNotIn('multi_parent_repeated_activity',self.evaluate(groups).signals)

    def test_unknown_parent_and_equal_timestamps_excluded(self):
        for parents,stamps in (((0,20),(100,105)),((4,20),(100,105)),((10,20),(100,100))):
            groups=tuple((stamp,tuple((p,5) for p in parents)) for stamp in stamps)
            self.assertNotIn('multi_parent_repeated_activity',self.evaluate(groups).signals)

    def test_expired_or_partial_observations_do_not_correlate(self):
        groups=((100,((10,5),(20,5))),(105,((10,5),(20,5))))
        self.assertNotIn('multi_parent_repeated_activity',self.evaluate(groups,now=130).signals)
        self.assertNotIn('multi_parent_repeated_activity',self.evaluate(groups,status='sample_gap').signals)

    def test_subthreshold_parent_activity_not_correlated(self):
        groups=((100,((10,2),(20,8))),(105,((10,8),(20,2))))
        self.assertNotIn('multi_parent_repeated_activity',self.evaluate(groups).signals)
