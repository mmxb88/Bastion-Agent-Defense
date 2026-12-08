import tempfile
import unittest
from pathlib import Path
from shutil import copyfile
from bastion.audit import AuditError
from bastion.persistence_baseline import PersistenceBaseline
from bastion.anchored_persistence import open_anchors,pin_once,AnchoredPersistenceBaseline


class AnchoredReferenceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.ref=PersistenceBaseline(b'a'*32,'lab')
        self.rows={'startup':{},'services':{},'tasks':{}}
        self.anchors=self.open(True)
        self.raw=pin_once(self.ref,self.anchors,self.rows)

    def open(self,initialize=False):
        return open_anchors(self.root/'primary.db',self.root/'witness.db',b'b'*32,b'c'*32,
                            installation='lab',initialize=initialize)

    def test_restart_and_change(self):
        monitor=AnchoredPersistenceBaseline(self.ref,self.open(),self.raw)
        self.assertEqual(monitor.compare(self.rows).changed,())
        self.rows['services']['fixture']=b'd'*32
        self.assertEqual(monitor.compare(self.rows).changed,('services',))

    def test_valid_but_replaced_reference_refused(self):
        self.rows['services']['fixture']=b'd'*32
        different=self.ref.create(self.rows)
        with self.assertRaises(AuditError):
            AnchoredPersistenceBaseline(self.ref,self.open(),different)

    def test_no_second_provision(self):
        with self.assertRaises(AuditError):
            pin_once(self.ref,self.open(),self.rows)

    def test_missing_anchor_not_recreated(self):
        path=self.root/'witness.db'
        path.unlink()
        with self.assertRaises(Exception):
            self.open()
        self.assertFalse(path.exists())

    def test_single_anchor_rollback_refused(self):
        from bastion.checkpoint_store import CheckpointStore
        import hmac
        old=self.root/'old.db'
        CheckpointStore(old,hmac.digest(b'b'*32,b'bastion-persistence-primary-v1','sha256'),
                        instance='lab',stream='endpoint-persistence-reference-v1',initialize=True)
        copyfile(old,self.root/'primary.db')
        with self.assertRaises(AuditError):
            self.open()

    def test_comparison_read_only(self):
        monitor=AnchoredPersistenceBaseline(self.ref,self.open(),self.raw)
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        monitor.compare(self.rows)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})

    def test_missing_snapshot_latches(self):
        monitor=AnchoredPersistenceBaseline(self.ref,self.open(),self.raw)
        with self.assertRaises(AuditError):
            monitor.compare({})
        with self.assertRaises(AuditError):
            monitor.compare(self.rows)

    def test_partial_comparison_does_not_mutate_anchors(self):
        monitor=AnchoredPersistenceBaseline(self.ref,self.open(),self.raw)
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(monitor.compare_partial({'services':{'fixture':b'd'*32}}).changed,('services',))
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})

    def test_partial_comparison_refuses_lost_anchor_and_latches(self):
        monitor=AnchoredPersistenceBaseline(self.ref,self.open(),self.raw)
        path=self.root/'witness.db'
        raw=path.read_bytes()
        path.unlink()
        with self.assertRaises(AuditError):
            monitor.compare_partial({'services':{'fixture':b'd'*32}})
        path.write_bytes(raw)
        with self.assertRaises(AuditError):
            monitor.compare_partial({'services':{}})
