import sys
import unittest
from bastion.windows_service_review import ServiceMonitor,ServiceReview,_collect


class ServiceReviewTests(unittest.TestCase):
    def setUp(self):
        self.rows={'fixture':b'a'*32}
        self.monitor=ServiceMonitor(source=lambda:self.rows)

    def test_baseline_not_clean_attestation(self):
        self.assertEqual(self.monitor.poll(),ServiceReview('baseline',1))
        self.assertEqual(self.monitor.poll(),ServiceReview('observed',1))

    def test_added_modified_removed(self):
        self.monitor.poll()
        self.rows['second']=b'b'*32
        self.assertEqual(self.monitor.poll(),ServiceReview('review',2,1,0,0))
        self.rows['fixture']=b'c'*32
        self.assertEqual(self.monitor.poll(),ServiceReview('review',2,0,0,1))
        del self.rows['second']
        self.assertEqual(self.monitor.poll(),ServiceReview('review',1,0,1,0))

    def test_no_raw_configuration_in_output(self):
        self.assertNotIn('fixture',repr(self.monitor.poll()))
        self.assertNotIn('fixture',repr(self.monitor.poll()))

    def test_malformed_snapshot_latches(self):
        self.monitor.poll()
        self.rows['fixture']=b'bad'
        self.assertEqual(self.monitor.poll(),ServiceReview('unavailable'))
        self.rows['fixture']=b'a'*32
        self.assertEqual(self.monitor.poll(),ServiceReview('unavailable'))

    def test_capacity_refusal(self):
        self.rows.update({str(i):b'a'*32 for i in range(4097)})
        self.assertEqual(self.monitor.poll().status,'unavailable')

    def test_clock_regression(self):
        ticks=iter((1.,1.1,1.05))
        monitor=ServiceMonitor(source=lambda:{},clock=lambda:next(ticks))
        self.assertEqual(monitor.poll().status,'baseline')
        self.assertEqual(monitor.poll().status,'unavailable')

    def test_deadline(self):
        ticks=iter((1.,7.))
        monitor=ServiceMonitor(source=lambda:{},clock=lambda:next(ticks))
        self.assertEqual(monitor.poll().status,'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeServiceReviewTests(unittest.TestCase):
    def test_machine_service_configuration_read_only(self):
        rows=_collect()
        self.assertGreater(len(rows),0)
        self.assertTrue(all(type(v) is bytes and len(v)==32 for v in rows.values()))
        monitor=ServiceMonitor()
        self.assertEqual(monitor.poll().status,'baseline')
        self.assertIn(monitor.poll().status,('observed','review'))
        print('ENDPOINT_SERVICE_CONFIGURATION_READ_ONLY=OK',flush=True)
