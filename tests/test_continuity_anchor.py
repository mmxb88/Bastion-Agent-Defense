import tempfile
import unittest
from pathlib import Path
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.continuity_anchor import ContinuityAnchor,verify_journal
from bastion.continuity_monitor import monitor
from bastion.windows_endpoint_observer import Observation,ServiceState,Status


class ContinuityAnchorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name).resolve()
        self.root=base/'endpoint'/'data'/'status'
        self.root.mkdir(parents=True)
        self.output=base/'session.jsonl'
        self.audit=Audit(base/'audit.db',b'a'*32,stream='observer')
        self.store=CheckpointStore(base/'anchor.db',b'b'*32,
            instance='lab',stream='observer',initialize=True)
        self.anchor=ContinuityAnchor(self.audit,self.store.read,self.store.advance)

    def run_monitor(self,**kwargs):
        return monitor(self.root,self.output,samples=2,source=lambda _:Observation(
            ServiceState('running',100),Status('limited',observed=100),'recent_unverified'),
            elapsed=lambda:0,wall=lambda:100,pause=kwargs.pop('pause',lambda _:None),
            anchor=kwargs.pop('anchor',self.anchor),**kwargs)

    def verify(self):
        return verify_journal(self.output,self.audit,self.store.read)

    def test_complete_and_tampering(self):
        self.assertEqual(self.run_monitor(),2)
        self.assertEqual(self.store.read()[0],4)
        self.assertEqual(self.verify(),'complete')
        original=self.output.read_bytes()
        for modified in (original.replace(b'limited',b'changed') if b'limited' in original
                else original.replace(b'recent_unverified',b'service_uncertain'),
                b'\n'.join(original.splitlines()[:-1])+b'\n',original+b'{}\n'):
            self.output.write_bytes(modified)
            with self.assertRaises(ValueError):
                self.verify()
        self.output.write_bytes(original)
        self.assertEqual(self.verify(),'complete')

    def test_abrupt_exit_is_incomplete_not_complete(self):
        def fail(_):
            raise RuntimeError('fixture interruption')
        with self.assertRaises(RuntimeError):
            self.run_monitor(pause=fail)
        self.assertEqual(self.verify(),'incomplete')

    def test_checkpoint_failure_refuses_verification(self):
        broken=ContinuityAnchor(self.audit,self.store.read,lambda old,new:False)
        with self.assertRaises(RuntimeError):
            self.run_monitor(anchor=broken)
        with self.assertRaises(ValueError):
            self.verify()
        with self.assertRaises(RuntimeError):
            broken.record(b'{}\n')

    def test_no_reuse_of_nonempty_anchor(self):
        self.run_monitor()
        with self.assertRaises(ValueError):
            ContinuityAnchor(self.audit,self.store.read,self.store.advance)
