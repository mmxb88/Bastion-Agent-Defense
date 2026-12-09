import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from bastion.distribution_manifest import inventory
from bastion.distribution_watch import DistributionWatch
from bastion.continuity_monitor import monitor
from bastion.windows_endpoint_observer import Observation,ServiceState,Status


class DistributionWatchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.code=self.base/'code'
        self.code.mkdir()
        self.file=self.code/'module.py'
        self.file.write_bytes(b'original')
        self.other=self.code/'data.txt'
        self.other.write_bytes(b'data')
        self.manifest=inventory(self.code)
        self.pin=hashlib.sha256(self.manifest).hexdigest()

    def watch(self,**kwargs):
        return DistributionWatch(self.code,self.manifest,self.pin,**kwargs)

    def test_content_addition_removal_and_restoration(self):
        watch=self.watch()
        self.assertEqual(watch.poll().current,'matched')
        self.file.write_bytes(b'changed')
        self.assertEqual(watch.poll().current,'changed')
        self.file.write_bytes(b'original')
        extra=self.code/'extra.py'
        extra.write_bytes(b'extra')
        self.assertEqual(watch.poll().current,'changed')
        extra.unlink()
        self.other.unlink()
        self.assertEqual(watch.poll().current,'changed')
        self.other.write_bytes(b'data')
        state=watch.poll()
        self.assertEqual((state.current,state.last_fault),('matched','changed'))

    def test_refuses_untrusted_manifest(self):
        with self.assertRaises(ValueError):
            DistributionWatch(self.code,self.manifest,'0'*64)
        with self.assertRaises(ValueError):
            DistributionWatch(self.code,self.manifest+b'\n',self.pin)

    def test_late_match_unavailable_confirmed_change_retained(self):
        ticks=iter((0,10,11,22))
        watch=self.watch(clock=lambda:next(ticks))
        self.assertEqual(watch.poll().current,'unavailable')
        self.file.write_bytes(b'changed')
        self.assertEqual(watch.poll().current,'changed')

    def test_read_failure_not_match(self):
        from unittest.mock import patch
        watch=self.watch()
        with patch('bastion.distribution_watch.inventory',side_effect=OSError('refused')):
            self.assertEqual(watch.poll().current,'unavailable')
        state=watch.poll()
        self.assertEqual((state.current,state.last_fault),('matched','unavailable'))

    def test_observer_retains_distribution_fault_without_paths(self):
        root=self.base/'endpoint'/'data'/'status'
        root.mkdir(parents=True)
        output=self.base/'watch.jsonl'
        self.file.write_bytes(b'changed')
        def restore(_):
            self.file.write_bytes(b'original')
        monitor(root,output,samples=2,source=lambda _:Observation(
            ServiceState('running',100),Status('limited',observed=100),'recent_unverified'),
            elapsed=lambda:0,wall=lambda:100,pause=restore,distribution_watch=self.watch())
        rows=[json.loads(line) for line in output.read_text().splitlines()]
        self.assertEqual(rows[1]['distribution_integrity'],'changed')
        self.assertEqual(rows[2]['distribution_integrity'],'matched')
        self.assertEqual(rows[2]['last_distribution_fault'],'changed')
        self.assertNotIn(str(self.code),output.read_text())
        self.assertNotIn(self.pin,output.read_text())
