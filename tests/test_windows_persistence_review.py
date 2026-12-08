import sys
import unittest
from bastion.windows_persistence_review import PersistenceMonitor,PersistenceReview,_collect


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.rows={}
        self.monitor=PersistenceMonitor(source=lambda:self.rows)
        self.key=(256,'Run','fixture')

    def test_baseline_is_not_clean_attestation(self):
        self.rows[self.key]=b'a'*32
        self.assertEqual(self.monitor.poll(),PersistenceReview('baseline',1))
        self.assertEqual(self.monitor.poll(),PersistenceReview('observed',1))

    def test_added_modified_removed(self):
        self.assertEqual(self.monitor.poll().status,'baseline')
        self.rows[self.key]=b'a'*32
        self.assertEqual(self.monitor.poll(),PersistenceReview('review',1,1,0,0))
        self.rows[self.key]=b'b'*32
        self.assertEqual(self.monitor.poll(),PersistenceReview('review',1,0,0,1))
        self.rows.clear()
        self.assertEqual(self.monitor.poll(),PersistenceReview('review',0,0,1,0))

    def test_view_separation_and_no_raw_output(self):
        self.monitor.poll()
        self.rows[self.key]=b'a'*32
        self.rows[(512,'Run','fixture')]=b'b'*32
        result=self.monitor.poll()
        self.assertEqual(result.added,2)
        self.assertNotIn('fixture',repr(result))

    def test_failed_snapshot_latches(self):
        self.monitor.poll()
        self.rows[self.key]=b'bad'
        self.assertEqual(self.monitor.poll().status,'unavailable')
        self.rows.clear()
        self.assertEqual(self.monitor.poll().status,'unavailable')

    def test_bound(self):
        self.rows.update({(256,'Run',str(i)):b'a'*32 for i in range(513)})
        self.assertEqual(self.monitor.poll().status,'unavailable')

    def test_clock_regression(self):
        clock=iter((1.,1.1,1.05))
        monitor=PersistenceMonitor(source=lambda:{},clock=lambda:next(clock))
        self.assertEqual(monitor.poll().status,'baseline')
        self.assertEqual(monitor.poll().status,'unavailable')

    def test_deadline(self):
        clock=iter((1.,4.))
        monitor=PersistenceMonitor(source=lambda:{},clock=lambda:next(clock))
        self.assertEqual(monitor.poll().status,'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativePersistenceTests(unittest.TestCase):
    def test_real_machine_startup_read_only(self):
        rows=_collect()
        self.assertIs(type(rows),dict)
        self.assertTrue(all(type(v) is bytes and len(v)==32 for v in rows.values()))
        monitor=PersistenceMonitor()
        result=monitor.poll()
        self.assertEqual(result.status,'baseline')
        self.assertIn(monitor.poll().status,('observed','review'))
        print('ENDPOINT_STARTUP_REGISTRY_READ_ONLY=OK',flush=True)
