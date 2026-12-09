import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from bastion.policy_watch import PolicyWatch
from bastion.continuity_monitor import monitor
from bastion.windows_endpoint_observer import Observation,ServiceState,Status


class PolicyWatchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.path=self.base/'policy.json'
        self.raw=b'{"schema":1}'
        self.path.write_bytes(self.raw)
        self.pin=hashlib.sha256(self.raw).hexdigest()

    def test_changed_missing_and_restoration(self):
        watch=PolicyWatch(self.path,self.pin)
        self.assertEqual(watch.poll().current,'matched')
        self.path.write_bytes(b'{"schema":2}')
        self.assertEqual(watch.poll().current,'changed')
        self.path.unlink()
        self.assertEqual(watch.poll().current,'missing')
        self.path.write_bytes(self.raw)
        state=watch.poll()
        self.assertEqual((state.current,state.last_fault),('matched','missing'))

    def test_explicit_pin_required(self):
        for pin in (None,'', 'f'*63):
            with self.assertRaises(ValueError):
                PolicyWatch(self.path,pin)
        self.assertEqual(PolicyWatch(self.path,'0'*64).poll().current,'changed')

    def test_late_match_unavailable_and_drift_preserved(self):
        ticks=iter((0,5,6,12))
        watch=PolicyWatch(self.path,self.pin,clock=lambda:next(ticks))
        self.assertEqual(watch.poll().current,'unavailable')
        self.path.write_bytes(b'changed')
        self.assertEqual(watch.poll().current,'changed')

    def test_clock_failure_not_missing(self):
        def bad():
            raise FileNotFoundError('clock failure')
        self.assertEqual(PolicyWatch(self.path,self.pin,clock=bad).poll().current,'unavailable')

    def test_monitor_records_policy_fault_without_raw_policy(self):
        root=self.base/'endpoint'/'data'/'status'
        root.mkdir(parents=True)
        output=self.base/'watch.jsonl'
        self.path.write_bytes(b'changed')
        watch=PolicyWatch(self.path,self.pin)
        def restore(_):
            self.path.write_bytes(self.raw)
        monitor(root,output,samples=2,source=lambda _:Observation(
            ServiceState('running',100),Status('limited',observed=100),'recent_unverified'),
            elapsed=lambda:0,wall=lambda:100,pause=restore,policy_watch=watch)
        rows=[json.loads(line) for line in output.read_text().splitlines()]
        self.assertEqual(rows[1]['policy_integrity'],'changed')
        self.assertEqual(rows[2]['policy_integrity'],'matched')
        self.assertEqual(rows[2]['last_policy_fault'],'changed')
        self.assertNotIn(self.pin,output.read_text())
        self.assertNotIn(str(self.path),output.read_text())
