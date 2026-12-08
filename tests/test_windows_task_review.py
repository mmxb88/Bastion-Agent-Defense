import json
import sys
import unittest
from bastion.windows_task_review import TaskMonitor,TaskReview,_collect,_decode


class TaskReviewTests(unittest.TestCase):
    def setUp(self):
        self.rows={'a'*64:b'a'*32}
        self.monitor=TaskMonitor(source=lambda:self.rows)

    def test_baseline_not_clean_attestation(self):
        self.assertEqual(self.monitor.poll(),TaskReview('baseline',1))
        self.assertEqual(self.monitor.poll(),TaskReview('observed',1))

    def test_added_modified_removed(self):
        self.monitor.poll()
        self.rows['b'*64]=b'b'*32
        self.assertEqual(self.monitor.poll(),TaskReview('review',2,1,0,0))
        self.rows['a'*64]=b'c'*32
        self.assertEqual(self.monitor.poll(),TaskReview('review',2,0,0,1))
        del self.rows['b'*64]
        self.assertEqual(self.monitor.poll(),TaskReview('review',1,0,1,0))

    def test_failed_snapshot_latches(self):
        self.monitor.poll()
        self.rows['a'*64]=b'bad'
        self.assertEqual(self.monitor.poll(),TaskReview('unavailable'))
        self.rows['a'*64]=b'a'*32
        self.assertEqual(self.monitor.poll(),TaskReview('unavailable'))

    def test_decode_only_hashes(self):
        row={'id':'a'*64,'digest':'b'*64}
        self.assertEqual(_decode(json.dumps([row]).encode()),{'a'*64:bytes.fromhex('b'*64)})
        self.assertEqual(_decode(b'[]'),{})
        for invalid in ([row,row],[dict(row,xml='fixture')],[dict(row,id='short')],row):
            with self.assertRaises(ValueError):
                _decode(json.dumps(invalid).encode())

    def test_duplicate_json_fields_refused(self):
        with self.assertRaises(ValueError):
            _decode(b'[{"id":"x","id":"y","digest":"z"}]')

    def test_capacity_refusal(self):
        self.rows={format(i,'064x'):b'a'*32 for i in range(4097)}
        self.assertEqual(self.monitor.poll().status,'unavailable')

    def test_clock_regression_and_deadline(self):
        ticks=iter((1.,1.1,1.05))
        monitor=TaskMonitor(source=lambda:{},clock=lambda:next(ticks))
        self.assertEqual(monitor.poll().status,'baseline')
        self.assertEqual(monitor.poll().status,'unavailable')
        ticks=iter((1.,4.))
        monitor=TaskMonitor(source=lambda:{},clock=lambda:next(ticks),max_duration=2)
        self.assertEqual(monitor.poll().status,'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeTaskReviewTests(unittest.TestCase):
    def test_visible_scheduled_definitions_read_only(self):
        rows=_collect()
        self.assertIs(type(rows),dict)
        self.assertTrue(all(len(k)==64 and type(v) is bytes and len(v)==32 for k,v in rows.items()))
        monitor=TaskMonitor()
        self.assertEqual(monitor.poll().status,'baseline')
        self.assertIn(monitor.poll().status,('observed','review'))
        print('ENDPOINT_SCHEDULED_TASK_DEFINITIONS_READ_ONLY=OK',flush=True)
