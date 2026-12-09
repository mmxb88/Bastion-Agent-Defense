import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion.continuity_monitor import monitor
from bastion.windows_endpoint_observer import Observation, ServiceState, Status


def sample(pid=100,state='running'):
    return Observation(ServiceState(state,pid),Status('limited',observed=100),
                       'recent_unverified' if state=='running' else 'historical')


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve()
        self.root=self.base/'endpoint'/'data'/'status'
        self.root.mkdir(parents=True)
        self.output=self.base/'session.jsonl'

    def records(self):
        return [json.loads(line) for line in self.output.read_text().splitlines()]

    def test_restart_and_recovery_are_retained_on_disk(self):
        values=iter([sample(),sample(101),sample(101)])
        ticks=iter([0,5,10])
        with patch('bastion.continuity_monitor.os.fsync') as sync:
            self.assertEqual(monitor(self.root,self.output,samples=3,source=lambda _:next(values),
                elapsed=lambda:next(ticks),wall=lambda:100,pause=lambda _:None),3)
        rows=self.records()
        self.assertEqual(sync.call_count,5)
        self.assertFalse(rows[0]['continuous_coverage'])
        self.assertEqual(rows[2]['last_interruption'],'service_identity_changed')
        self.assertEqual(rows[3]['last_interruption'],'service_identity_changed')
        self.assertEqual(rows[3]['current'],'recent_unverified')
        self.assertEqual(rows[-1],{'kind':'session_end','reason':'sample_limit','samples':3})
        self.assertNotIn('pid',rows[2])

    def test_existing_journal_not_overwritten(self):
        self.output.write_bytes(b'previous')
        with self.assertRaises(FileExistsError):
            monitor(self.root,self.output,samples=1)
        self.assertEqual(self.output.read_bytes(),b'previous')

    def test_refuse_endpoint_data_and_unbounded_sessions(self):
        for options in ({'samples':0},{'samples':86401},{'samples':True},{'interval':0},{'interval':float('nan')}):
            with self.subTest(options=options),self.assertRaises(ValueError):
                monitor(self.root,self.output,**options)
        with self.assertRaises(ValueError):
            monitor(self.root,self.root.parent/'journal.jsonl',samples=1)
        self.assertFalse(self.output.exists())

    def test_query_failure_and_bad_wall_clock(self):
        def fail(_):
            raise OSError('unavailable')
        monitor(self.root,self.output,samples=1,source=fail,elapsed=lambda:0,wall=lambda:float('nan'))
        row=self.records()[1]
        self.assertEqual(row['current'],'service_uncertain')
        self.assertIsNone(row['observed_unix'])

    def test_operator_stop_flushes_end_marker(self):
        def stop(_):
            raise KeyboardInterrupt
        self.assertEqual(monitor(self.root,self.output,samples=3,source=lambda _:sample(),
            elapsed=lambda:0,wall=lambda:100,pause=stop),1)
        self.assertEqual(self.records()[-1],{'kind':'session_end','reason':'operator_stop','samples':1})

    def test_abrupt_failure_leaves_incomplete_session_visible(self):
        def fail(_):
            raise RuntimeError('interrupted')
        with self.assertRaises(RuntimeError):
            monitor(self.root,self.output,samples=3,source=lambda _:sample(),
                elapsed=lambda:0,wall=lambda:100,pause=fail)
        self.assertEqual([row['kind'] for row in self.records()],['session_start','sample'])
