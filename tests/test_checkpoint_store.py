import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from bastion.audit import Audit, AuditError, ZERO
from bastion.checkpoint_store import CheckpointStore
from bastion.containment import Scope
from bastion.incident_journal import IncidentJournal


class AnchorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'anchor.db'
        self.store = self.open(initialize=True)
        self.zero = (0,ZERO)
        self.one = (1,b'a'*32)

    def open(self, **kw):
        return CheckpointStore(self.path,b'k'*32,**dict(dict(instance='lab',stream='denials'),**kw))

    def test_persistence(self):
        self.assertTrue(self.store.advance(self.zero,self.one))
        self.assertEqual(self.open().read(),self.one)

    def test_no_reinitialization(self):
        with self.assertRaises(FileExistsError): self.open(initialize=True)
        self.assertEqual(self.store.read(),self.zero)

    def test_missing_not_recreated(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.open()
        self.assertFalse(self.path.exists())

    def test_wrong_stream_and_instance(self):
        for kw in (dict(stream='admin'),dict(instance='other')):
            with self.assertRaises(AuditError): self.open(**kw)
        with self.assertRaises(AuditError): CheckpointStore(self.path,b'x'*32,instance='lab',stream='denials')

    def test_tamper(self):
        self.store.advance(self.zero,self.one)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE anchor SET digest=?',(b'x'*32,))
        with self.assertRaises(AuditError): self.open()

    def test_invalid_transitions(self):
        for new in (self.zero,(2,b'a'*32),(True,b'a'*32),(1,b'x')):
            with self.assertRaises(ValueError): self.store.advance(self.zero,new)
        self.assertEqual(self.store.read(),self.zero)

    def test_concurrent_cas(self):
        other = self.open()
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(s.advance,self.zero,cp) for s,cp in ((self.store,self.one),(other,(1,b'b'*32)))]
            self.assertEqual(sorted(j.result() for j in jobs),[False,True])
        self.assertIn(self.open().read(),(self.one,(1,b'b'*32,)))

    def test_live_rollback(self):
        before = self.path.read_bytes()
        self.store.advance(self.zero,self.one)
        self.path.write_bytes(before)
        with self.assertRaises(AuditError): self.store.read()
        # A fresh process cannot detect a valid rollback without external state.
        self.assertEqual(self.open().read(),self.zero)

    def test_journal_reopen_and_truncation(self):
        path = self.root/'journal.db'
        audit = Audit(path,b'a'*32,stream='denials')
        journal = IncidentJournal(audit,self.store.read,self.store.advance)
        cp = journal.record(Scope('api','alice'),issued=100)
        anchor = self.open()
        self.assertEqual(IncidentJournal(Audit(path,b'a'*32,stream='denials'),anchor.read,anchor.advance).verify(),cp)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('DELETE FROM audit')
        with self.assertRaises(AuditError): IncidentJournal(audit,anchor.read,anchor.advance)

    def test_anchor_only_rollback_detected_by_journal(self):
        before = self.path.read_bytes()
        audit = Audit(self.root/'journal.db',b'a'*32,stream='denials')
        journal = IncidentJournal(audit,self.store.read,self.store.advance)
        journal.record(Scope('api','alice'),issued=100)
        self.path.write_bytes(before)
        anchor = self.open()
        with self.assertRaises(AuditError): IncidentJournal(audit,anchor.read,anchor.advance)
