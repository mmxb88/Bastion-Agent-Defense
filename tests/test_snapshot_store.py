import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.correlation import Event
from bastion.horizon import Horizon
from bastion.snapshot_store import SnapshotStore


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/'history'
        self.now=0
        self.wall=10000
        self.anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',stream='horizon',initialize=True)
        self.store=self.open(initialize=True)
        self.h=self.new()

    def open(self,**kw):
        return SnapshotStore(self.path,b'k'*32,instance='lab',read_anchor=self.anchor.read,
                             advance_anchor=self.anchor.advance,**kw)

    def new(self):
        return Horizon(clock=lambda:self.now)

    def publish(self):
        return self.store.publish(self.h,wall_clock=lambda:self.wall)

    def recover(self,store=None):
        target=self.new()
        count=(store or self.open()).recover(target,wall_clock=lambda:self.wall)
        return count,target

    def event(self,at,kind='auth_failure'):
        self.now=at
        return self.h.observe(Event('api','alice',kind))

    def test_reopen_and_signal(self):
        self.event(0);self.event(150)
        self.assertEqual(self.publish()[0],1)
        self.now=0;self.wall+=150
        count,h=self.recover()
        self.assertEqual(count,2)
        self.assertIn('persistent_activity',h.observe(Event('api','alice','access_denied')).signals)

    def test_two_slots(self):
        for i in range(4):
            self.event(i);self.publish()
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT generation FROM snapshots ORDER BY generation').fetchall(),[(3,),(4,)])
        self.assertEqual(self.recover()[0],4)

    def test_failed_anchor_keeps_prior_generation(self):
        self.event(0);self.publish()
        self.event(1)
        self.store._advance=lambda old,new:False
        with self.assertRaises(AuditError): self.publish()
        self.assertEqual(self.recover()[0],1)
        self.store=self.open()
        with self.assertRaises(AuditError): self.publish()
        self.assertEqual(self.anchor.read()[0],1)

    def test_first_failure_not_committed(self):
        self.event(0)
        self.store._advance=lambda old,new:False
        with self.assertRaises(AuditError): self.publish()
        with self.assertRaises(AuditError): self.recover()

    def test_tampering(self):
        self.event(0);self.publish()
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('UPDATE snapshots SET data=?',(b'bad',))
        with self.assertRaises(AuditError): self.recover()
        with self.assertRaises(AuditError): self.publish()

    def test_missing_not_recreated(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.open()
        self.assertFalse(self.path.exists())

    def test_no_reinitialize(self):
        with self.assertRaises(FileExistsError): self.open(initialize=True)

    def test_rollback_disk_detected(self):
        self.event(0);self.publish()
        old=self.path.read_bytes()
        self.event(1);self.publish()
        self.path.write_bytes(old)
        with self.assertRaises(AuditError): self.recover()

    def test_expired_while_offline(self):
        self.event(0);self.publish()
        self.wall+=3600
        self.assertEqual(self.recover()[0],0)

    def test_wrong_key(self):
        self.event(0);self.publish()
        wrong=SnapshotStore(self.path,b'x'*32,instance='lab',read_anchor=self.anchor.read,advance_anchor=self.anchor.advance)
        with self.assertRaises(AuditError): self.recover(wrong)

    def test_latched_after_failure(self):
        self.store._advance=lambda old,new:False
        with self.assertRaises(AuditError): self.publish()
        self.store._advance=self.anchor.advance
        with self.assertRaises(AuditError): self.publish()
