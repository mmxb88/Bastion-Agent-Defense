import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from bastion.audit import Audit, ZERO
from bastion.checkpoint_store import CheckpointStore
from bastion.recovery import diagnose


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.paths=[self.root/name for name in ('journal','primary','witness')]
        self.audit=Audit(self.paths[0],b'a'*32,stream='incidents')
        self.primary=CheckpointStore(self.paths[1],b'p'*32,instance='lab',stream='incidents',initialize=True)
        self.witness=CheckpointStore(self.paths[2],b'w'*32,instance='lab',stream='incidents',initialize=True)
        self.zero=(0,ZERO)
        self.kw=dict(journal_key=b'a'*32,primary_key=b'p'*32,witness_key=b'w'*32,instance='lab',stream='incidents')

    def report(self):
        return diagnose(*self.paths,**self.kw)

    def append(self,cp):
        return self.audit.append(operation='containment_denial',asset='api',actor='alice',outcome='issued:100',checkpoint=cp)

    def advance_all(self):
        cp=self.append(self.zero)
        self.primary.advance(self.zero,cp)
        self.witness.advance(self.zero,cp)
        return cp

    def test_consistent_empty(self):
        self.assertEqual(self.report().status,'consistent')

    def test_consistent_nonempty_read_only(self):
        self.advance_all()
        before=[p.read_bytes() for p in self.paths]
        r=self.report()
        self.assertEqual((r.status,r.journal,r.primary,r.witness),('consistent',1,1,1))
        self.assertEqual(before,[p.read_bytes() for p in self.paths])

    def test_unanchored_append(self):
        self.append(self.zero)
        self.assertEqual(self.report().status,'possible_unanchored_append')

    def test_witness_first_partial(self):
        cp=self.append(self.zero)
        self.witness.advance(self.zero,cp)
        self.assertEqual(self.report().status,'possible_partial_checkpoint')

    def test_unexpected_primary_first(self):
        cp=self.append(self.zero)
        self.primary.advance(self.zero,cp)
        self.assertEqual(self.report().status,'unexpected_divergence')

    def test_multiple_unanchored_events(self):
        self.append(self.append(self.zero))
        self.assertEqual(self.report().status,'unexpected_divergence')

    def test_truncated_journal(self):
        self.advance_all()
        with closing(sqlite3.connect(self.paths[0])) as db,db:
            db.execute('DELETE FROM audit')
        self.assertEqual(self.report().status,'anchor_not_in_chain')

    def test_authenticated_but_wrong_anchor(self):
        self.append(self.zero)
        self.primary.advance(self.zero,(1,b'x'*32))
        self.assertEqual(self.report().status,'anchor_not_in_chain')

    def test_tampered_journal(self):
        self.advance_all()
        with closing(sqlite3.connect(self.paths[0])) as db,db:
            db.execute("UPDATE audit SET payload='[]'")
        self.assertEqual(self.report().status,'unavailable_or_invalid')

    def test_missing_file_never_created(self):
        self.paths[0].unlink()
        self.assertEqual(self.report().status,'unavailable_or_invalid')
        self.assertFalse(self.paths[0].exists())

    def test_wrong_key(self):
        self.kw['witness_key']=b'z'*32
        self.assertEqual(self.report().status,'unavailable_or_invalid')

    def test_invalid_layout(self):
        self.paths[2]=self.paths[1]
        self.assertEqual(self.report().status,'invalid_storage_layout')

    def test_duplicate_keys(self):
        self.kw['witness_key']=self.kw['primary_key']
        with self.assertRaises(ValueError): self.report()
