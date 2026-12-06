import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from bastion.correlation import Event
from bastion.horizon import Horizon
from bastion.horizon_snapshot import snapshot, restore
from bastion.integrity import seal


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.wall=10000
        self.key=b'k'*32
        self.h=self.new()

    def new(self,**kw):
        return Horizon(**dict(dict(window=1000,min_span=300,capacity=8,per_actor=4,
                                   per_asset=5,distributed_actors=3,clock=lambda:self.now),**kw))

    def event(self,at,actor='alice',kind='auth_failure',asset='api'):
        self.now=at
        return self.h.observe(Event(asset,actor,kind))

    def save(self):
        return snapshot(self.h,self.key,instance='lab',generation=3,wall_clock=lambda:self.wall)

    def load(self,h,pair,**kw):
        return restore(h,*pair,self.key,**dict(dict(instance='lab',expected_generation=3,
                                                  wall_clock=lambda:self.wall),**kw))

    def test_restart_preserves_signal(self):
        self.event(0); self.event(150)
        pair=self.save()
        self.now=10
        self.wall+=150
        self.h=self.new()
        self.assertEqual(self.load(self.h,pair),2)
        self.assertIn('persistent_activity',self.event(10,kind='access_denied').signals)

    def test_distributed_signal_after_restart(self):
        self.event(0,'a'); self.event(150,'b')
        pair=self.save()
        self.now=10
        self.wall+=150
        self.h=self.new()
        self.load(self.h,pair)
        self.assertIn('persistent_distributed_activity',self.event(10,'c','access_denied').signals)

    def test_expiry_during_downtime(self):
        self.event(0)
        pair=self.save()
        self.wall+=1000
        self.assertEqual(self.load(self.new(),pair),0)

    def test_expired_at_snapshot(self):
        self.event(0)
        self.now=1000
        self.assertEqual(json.loads(self.save()[0])[3],[])

    def test_tamper_and_generation(self):
        self.event(0)
        data,cp=self.save()
        target=self.new()
        with self.assertRaises(ValueError): self.load(target,(data+b' ',cp))
        with self.assertRaises(ValueError): self.load(target,(data,cp),expected_generation=4)
        with self.assertRaises(ValueError): self.load(target,(data,cp),instance='other')
        self.assertEqual(len(target._events),0)
        self.assertEqual(self.load(target,(data,cp)),1)

    def test_wall_rollback(self):
        pair=self.save()
        self.wall-=1
        with self.assertRaises(ValueError): self.load(self.new(),pair)

    def test_config_mismatch(self):
        pair=self.save()
        with self.assertRaises(ValueError): self.load(self.new(per_asset=6),pair)

    def test_restore_only_fresh(self):
        pair=self.save()
        self.event(0)
        with self.assertRaises(ValueError): self.load(self.h,pair)

    def test_restore_empty_cannot_repeat(self):
        pair=self.save()
        target=self.new()
        self.load(target,pair)
        with self.assertRaises(ValueError): self.load(target,pair)

    def test_quota_preserved(self):
        for i in range(4): self.event(i)
        pair=self.save()
        self.h=self.new()
        self.load(self.h,pair)
        self.assertEqual(self.event(4).reason,'actor_capacity')

    def test_invalid_signed_rows_atomic(self):
        self.event(0)
        obj=json.loads(self.save()[0])
        for rows in ([[0,'api','a','unknown']],[[0,'api','a','auth_failure'],[1,'api','b','auth_failure']],
                     [[0,'api','a','auth_failure']]*5):
            obj[3]=rows
            data=json.dumps(obj).encode()
            cp=seal(data,self.key,instance='lab',purpose='offline_snapshot',generation=3)
            target=self.new()
            with self.assertRaises(ValueError): self.load(target,(data,cp))
            self.assertEqual(len(target._events),0)
            self.assertEqual(target._last,float('-inf'))

    def test_saved_bytes_disk_roundtrip(self):
        self.event(0)
        data,cp=self.save()
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/'horizon.json'
            p.write_bytes(data)
            self.assertEqual(self.load(self.new(),(p.read_bytes(),cp)),1)

    def test_invalid_snapshot_clock(self):
        self.event(5)
        self.now=4
        with self.assertRaises(ValueError): self.save()
