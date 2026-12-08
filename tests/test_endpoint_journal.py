import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from bastion.audit import Audit,AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport

KEY=b'a'*32
ANCHOR=b'b'*32
ALERT=EndpointReport('limited','urgent_review',triage='urgent_review')
FAULT=EndpointReport('degraded')


class EndpointJournalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/'audit.db'
        self.anchor=Path(tmp.name)/'anchor.db'
        self.store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint',initialize=True)
        self.audit=Audit(self.db,KEY,stream='endpoint',capacity=3)
        self.journal=EndpointJournal(self.audit,self.store.read,self.store.advance,asset='lab')

    def reopen(self):
        store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint')
        return EndpointJournal(Audit(self.db,KEY,stream='endpoint',capacity=3),
                               store.read,store.advance,asset='lab')

    def test_reopen_retains_summary(self):
        self.assertIsNone(self.journal.latest())
        first=self.journal.record(ALERT)
        self.assertEqual(first.sequence,1)
        self.assertEqual(self.reopen().latest(),first)
        self.assertEqual(self.journal.record(FAULT).sequence,2)
        self.assertEqual(self.reopen().latest().visibility,'degraded')

    def test_tamper_latches(self):
        self.journal.record(ALERT)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE audit SET payload='[]'")
        with self.assertRaises(AuditError):
            self.journal.latest()
        with self.assertRaises(AuditError):
            self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            self.reopen()

    def test_truncation_detected(self):
        self.journal.record(ALERT)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute('DELETE FROM audit')
        with self.assertRaises(AuditError):
            self.reopen()

    def test_unanchored_tail_requires_recovery(self):
        journal=EndpointJournal(self.audit,self.store.read,lambda old,new:False,asset='lab')
        with self.assertRaises(AuditError):
            journal.record(ALERT)
        with self.assertRaises(AuditError):
            journal.latest()
        with self.assertRaises(AuditError):
            self.reopen()

    def test_capacity_does_not_overwrite(self):
        for _ in range(3):
            last=self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            self.journal.record(ALERT)
        self.assertEqual(self.reopen().latest(),last)

    def test_routine_not_archived(self):
        with self.assertRaises(ValueError):
            self.journal.record(EndpointReport('healthy','routine',triage='routine'))
        self.assertIsNone(self.journal.latest())

    def test_wrong_asset_refused_on_reopen(self):
        self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            EndpointJournal(self.audit,self.store.read,self.store.advance,asset='other')
