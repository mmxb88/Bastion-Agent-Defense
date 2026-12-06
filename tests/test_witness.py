import os
import tempfile
import unittest
from pathlib import Path
from bastion.audit import Audit, AuditError, ZERO
from bastion.checkpoint_store import CheckpointStore
from bastion.containment import Scope
from bastion.incident_journal import IncidentJournal
from bastion.witness import WitnessedCheckpoint


class WitnessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.primary = self.store('primary', initialize=True)
        self.witness = self.store('witness', initialize=True)
        self.pair = WitnessedCheckpoint(self.primary,self.witness)
        self.zero = (0,ZERO)
        self.one = (1,b'x'*32)

    def store(self, name, **kw):
        return CheckpointStore(self.root/name, b'p'*32 if name=='primary' else b'w'*32,
                               instance='lab', stream='incidents', **kw)

    def reopen(self):
        return WitnessedCheckpoint(self.store('primary'),self.store('witness'))

    def test_persistence(self):
        self.assertTrue(self.pair.advance(self.zero,self.one))
        self.assertEqual(self.reopen().read(),self.one)

    def test_stale_cas(self):
        self.assertTrue(self.pair.advance(self.zero,self.one))
        self.assertFalse(self.pair.advance(self.zero,(1,b'y'*32)))
        self.assertEqual(self.pair.read(),self.one)

    def test_distinct_stores(self):
        with self.assertRaises(ValueError):
            WitnessedCheckpoint(self.primary,self.primary)
        os.link(self.root/'primary',self.root/'alias')
        alias=CheckpointStore(self.root/'alias',b'p'*32,instance='lab',stream='incidents')
        with self.assertRaises(ValueError):
            WitnessedCheckpoint(self.primary,alias)

    def test_distinct_keys(self):
        other=CheckpointStore(self.root/'other',b'p'*32,instance='lab',stream='incidents',initialize=True)
        with self.assertRaises(ValueError): WitnessedCheckpoint(self.primary,other)

    def test_wrong_stream(self):
        other=CheckpointStore(self.root/'other',b'z'*32,instance='lab',stream='other',initialize=True)
        with self.assertRaises(ValueError): WitnessedCheckpoint(self.primary,other)

    def test_partial_commit_latched(self):
        self.primary.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.pair.advance(self.zero,self.one)
        self.assertEqual(self.witness.read(),self.one)
        self.assertEqual(self.primary.read(),self.zero)
        with self.assertRaises(AuditError): self.pair.read()
        with self.assertRaises(AuditError): self.reopen()

    def test_missing_witness(self):
        (self.root/'witness').unlink()
        with self.assertRaises(AuditError): self.pair.advance(self.zero,self.one)
        self.assertEqual(self.primary.read(),self.zero)
        self.assertFalse((self.root/'witness').exists())

    def test_coordinated_primary_and_journal_rollback(self):
        path=self.root/'incidents'
        audit=Audit(path,b'a'*32,stream='incidents')
        journal=IncidentJournal(audit,self.pair.read,self.pair.advance)
        saved={p:p.read_bytes() for p in (path,self.root/'primary')}
        journal.record(Scope('api','alice'),issued=100)
        self.assertEqual(self.reopen().read()[0],1)
        for p,data in saved.items(): p.write_bytes(data)
        with self.assertRaises(AuditError): self.reopen()
        self.assertEqual(self.store('witness').read()[0],1)

    def test_journal_integration(self):
        path=self.root/'incidents'
        journal=IncidentJournal(Audit(path,b'a'*32,stream='incidents'),self.pair.read,self.pair.advance)
        journal.record(Scope('api','alice'),issued=100)
        cp=journal.record(Scope('api','bob'),issued=101)
        pair=self.reopen()
        self.assertEqual(IncidentJournal(Audit(path,b'a'*32,stream='incidents'),pair.read,pair.advance).verify(),cp)

    def test_all_three_rollback_limitation(self):
        path=self.root/'incidents'
        audit=Audit(path,b'a'*32,stream='incidents')
        journal=IncidentJournal(audit,self.pair.read,self.pair.advance)
        saved={p:p.read_bytes() for p in (path,self.root/'primary',self.root/'witness')}
        journal.record(Scope('api','alice'),issued=100)
        for p,data in saved.items(): p.write_bytes(data)
        pair=self.reopen()
        self.assertEqual(IncidentJournal(Audit(path,b'a'*32,stream='incidents'),pair.read,pair.advance).verify(),self.zero)
