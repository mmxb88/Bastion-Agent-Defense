import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from dataclasses import asdict
from bastion.audit import Audit,AuditError,ZERO
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport


class EndpointHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=self.root/'audit.db'
        self.store=CheckpointStore(self.root/'anchor.db',b'b'*32,instance='lab',
                                   stream='endpoint',initialize=True)
        self.audit=Audit(self.db,b'a'*32,stream='endpoint',capacity=32)
        self.journal=EndpointJournal(self.audit,self.store.read,self.store.advance,asset='lab')

    def fill(self,count):
        return tuple(self.journal.record(EndpointReport('limited','review',triage='review'))
                     for _ in range(count))

    def test_empty_and_bounded_reopened_history(self):
        self.assertEqual(self.journal.recent(),())
        entries=self.fill(23)
        reopened=EndpointJournal(Audit(self.db,b'a'*32,stream='endpoint',capacity=32,
                                        existing_only=True),
                                 self.store.read,self.store.advance,asset='lab')
        self.assertEqual(reopened.recent(),entries[-20:])
        self.assertEqual(reopened.recent(limit=2),entries[-2:])
        self.assertEqual(set(asdict(entries[0])),{'sequence','visibility','priority','triage','categories'})

    def test_read_only_history(self):
        self.fill(3)
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(len(self.journal.recent()),3)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_invalid_limit_does_not_latch(self):
        for limit in (0,21,True,1.5):
            with self.assertRaises(ValueError):
                self.journal.recent(limit=limit)
        self.assertEqual(self.journal.recent(),())

    def test_tamper_outside_requested_suffix_is_refused(self):
        self.fill(3)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE audit SET payload='[]' WHERE seq=1")
        with self.assertRaises(AuditError):
            self.journal.recent(limit=1)
        with self.assertRaises(AuditError):
            self.journal.latest()

    def test_unanchored_tail_refused(self):
        self.fill(1)
        self.audit.append(operation='endpoint_review',asset='lab',actor='asset-summary',
                          outcome='limited:review:review',checkpoint=self.store.read())
        with self.assertRaises(AuditError):
            self.journal.recent()

    def test_checkpoint_drift_refused(self):
        self.fill(1)
        cp=self.store.read()
        values=iter((cp,(0,ZERO)))
        self.journal._read=lambda:next(values)
        with self.assertRaises(AuditError):
            self.journal.recent()

    def test_foreign_summary_refused(self):
        new=self.audit.append(operation='endpoint_review',asset='other',actor='asset-summary',
                              outcome='limited:review:review',checkpoint=self.store.read())
        self.assertTrue(self.store.advance((0,ZERO),new))
        new2=self.audit.append(operation='endpoint_review',asset='lab',actor='asset-summary',
                               outcome='limited:review:review',checkpoint=new)
        self.assertTrue(self.store.advance(new,new2))
        with self.assertRaises(AuditError):
            self.journal.recent()
