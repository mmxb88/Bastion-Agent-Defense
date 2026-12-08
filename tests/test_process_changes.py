import unittest
from bastion.process_changes import ProcessChanges
from bastion.windows_process_sensor import ProcessSample


class ChangeTests(unittest.TestCase):
    def setUp(self):
        self.now = 1
        self.a = ProcessSample(10, 1, 'a.exe')
        self.b = ProcessSample(11, 10, 'b.exe')
        self.c = ProcessSample(12, 10, 'c.exe')
        self.tracker = ProcessChanges(capacity=3, max_gap=2, clock=lambda: self.now)

    def test_baseline_and_deterministic_differences(self):
        self.assertEqual(self.tracker.observe((self.b,self.a)).status,'baseline')
        self.now = 2
        change = self.tracker.observe((self.c,self.a))
        self.assertEqual((change.status, change.appeared, change.disappeared, change.changed, change.elapsed),
                         ('observed',(self.c,),(self.b,),(),1))
        self.assertEqual(self.tracker.observe((self.a,self.c)).appeared,())

    def test_changed_metadata_not_identity(self):
        self.tracker.observe((self.a,))
        new = ProcessSample(10, 2, 'other.exe')
        change = self.tracker.observe((new,))
        self.assertEqual(change.changed,((self.a,new),))
        self.assertEqual((change.appeared,change.disappeared),((),()))

    def test_invalid_snapshot_latches(self):
        for bad in ([], (), (self.a,self.a), (self.a,None),
                    tuple(ProcessSample(p,0,'x') for p in range(4))):
            tracker = ProcessChanges(capacity=3,clock=lambda:1)
            tracker.observe((self.a,))
            self.assertEqual(tracker.observe(bad).status,'invalid_snapshot')
            self.assertEqual(tracker.observe((self.a,)).status,'invalid_snapshot')

    def test_gap_latches(self):
        self.tracker.observe((self.a,))
        self.now = 4
        self.assertEqual(self.tracker.observe((self.b,)).status,'sample_gap')
        self.assertEqual(self.tracker.observe((self.a,)).status,'sample_gap')

    def test_clock_rollback_latches(self):
        self.tracker.observe((self.a,))
        self.now = 0
        self.assertEqual(self.tracker.observe((self.a,)).status,'clock_invalid')
        self.now = 2
        self.assertEqual(self.tracker.observe((self.a,)).status,'clock_invalid')

    def test_source_failure_latches(self):
        self.tracker.observe((self.a,))
        self.assertEqual(self.tracker.unavailable().status,'source_unavailable')
        self.assertEqual(self.tracker.observe((self.b,)).status,'source_unavailable')

    def test_invalid_policy(self):
        for kw in ({'capacity':True},{'capacity':8193},{'max_gap':0},
                   {'max_gap':float('nan')},{'clock':None}):
            with self.assertRaises(ValueError): ProcessChanges(**kw)
