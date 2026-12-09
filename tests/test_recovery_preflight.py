import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.continuity_anchor import ContinuityAnchor
from bastion.continuity_monitor import monitor
from bastion.distribution_manifest import inventory
from bastion.distribution_watch import DistributionWatch
from bastion.policy_watch import PolicyWatch
from bastion.recovery_preflight import assess_recovery
from bastion.windows_endpoint_observer import Observation,ServiceState,Status


class RecoveryPreflightTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name).resolve()
        self.code=base/'code'
        self.code.mkdir()
        self.module=self.code/'module.py'
        self.module.write_bytes(b'original')
        manifest=inventory(self.code)
        self.dist=DistributionWatch(self.code,manifest,hashlib.sha256(manifest).hexdigest())
        self.path=base/'policy.json'
        self.path.write_bytes(b'approved')
        self.policy=PolicyWatch(self.path,hashlib.sha256(b'approved').hexdigest())
        self.root=base/'endpoint'/'data'/'status'
        self.root.mkdir(parents=True)
        self.journal=base/'journal.jsonl'
        self.audit=Audit(base/'audit.db',b'a'*32,stream='observer')
        self.store=CheckpointStore(base/'anchor.db',b'b'*32,instance='lab',stream='observer',initialize=True)
        anchor=ContinuityAnchor(self.audit,self.store.read,self.store.advance)
        monitor(self.root,self.journal,samples=1,source=lambda _:Observation(
            ServiceState('running',100),Status('limited',observed=100),'recent_unverified'),
            elapsed=lambda:0,wall=lambda:100,anchor=anchor)

    def assess(self,**kwargs):
        return assess_recovery(self.policy,self.dist,self.journal,self.audit,self.store.read,**kwargs)

    def test_requires_explicit_acknowledgement_and_does_not_mutate(self):
        before=self.journal.read_bytes(),self.store.read(),self.path.read_bytes(),self.module.read_bytes()
        self.assertEqual(self.assess().status,'review_required')
        self.assertEqual(self.assess(acknowledge_interruption=True).status,'review_ready')
        self.assertEqual(before,(self.journal.read_bytes(),self.store.read(),self.path.read_bytes(),self.module.read_bytes()))

    def test_policy_and_code_drift_block(self):
        self.path.write_bytes(b'changed')
        self.assertEqual(self.assess(acknowledge_interruption=True).reason,'policy_not_verified')
        self.path.write_bytes(b'approved')
        self.module.write_bytes(b'changed')
        self.assertEqual(self.assess(acknowledge_interruption=True).reason,'distribution_not_verified')

    def test_evidence_tamper_blocks(self):
        self.journal.write_bytes(self.journal.read_bytes()+b'{}\n')
        self.assertEqual(self.assess(acknowledge_interruption=True).status,'blocked')

    def test_late_and_reversed_assessment_block(self):
        for ticks in ((0,30),(10,9),(0,1,30)):
            it=iter(ticks)
            self.assertEqual(self.assess(clock=lambda:next(it),acknowledge_interruption=True).reason,'timing_uncertain')

    def test_evidence_change_during_last_inventory_blocks(self):
        original=self.dist.poll
        calls=[]
        def changing():
            result=original()
            calls.append(1)
            if len(calls)==2:
                self.journal.write_bytes(self.journal.read_bytes()+b'{}\n')
            return result
        with patch.object(self.dist,'poll',side_effect=changing):
            self.assertEqual(self.assess(acknowledge_interruption=True).status,'blocked')
