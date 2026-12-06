import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_cipher import ContextCipher
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, ContextIssuer, ContextVerifier, sign_context
from bastion.context_telemetry import ContextTelemetry
from bastion.correlation import Correlator, Event
from bastion.telemetry import Collector, Telemetry
from cryptography.exceptions import InvalidTag


class RotationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',
                                    stream='context-journal-rotating',initialize=True)
        self.keys=(b'e'*32,b'f'*32,b'g'*32)
        self.j=self.open(initialize=True)
        self.claim=ContextClaim('ops','lab','ref',Event('api','alice','integrity_alert'),
                                'claim-1',100,110,'maintenance')

    def open(self,keys=None,**kw):
        anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',
                               stream='context-journal-rotating')
        return ContextJournal(self.root/'journal',b'j'*32,anchor,
                              rotation_keys=self.keys if keys is None else keys,**kw)

    def record(self,identity):
        c=replace(self.claim,claim_id=identity)
        return self.j.record(c,sign_context(c,b'm'*32),'urgent_review')

    def rows(self):
        with closing(sqlite3.connect(self.root/'journal')) as db:
            return db.execute('SELECT seq,payload,tag FROM rotating_claims ORDER BY seq').fetchall()

    def test_rotation_changes_key_without_rewriting(self):
        self.record('one')
        original=self.rows()[0]
        self.assertTrue(self.j.rotate())
        self.record('two')
        rows=self.rows()
        self.assertEqual(rows[0],original)
        self.assertEqual(len(rows),3)
        self.assertEqual(len(self.j.records()),2)
        self.assertEqual(self.j.verify()[0],3)
        new=ContextCipher(self.keys[1],instance='lab')
        old=ContextCipher(self.keys[0],instance='lab')
        self.assertIn(b'two',new.decrypt(rows[2][1],seq=3,previous=rows[1][2]))
        with self.assertRaises(InvalidTag):
            old.decrypt(rows[2][1],seq=3,previous=rows[1][2])

    def test_reopen_and_replay(self):
        self.record('one')
        self.j.rotate()
        self.j=self.open()
        with self.assertRaises(DuplicateContextClaim): self.record('one')
        self.record('two')
        self.assertEqual(len(self.j.records()),2)

    def test_missing_wrong_or_reordered_key(self):
        self.j.rotate()
        for keys in (self.keys[:1],(self.keys[0],b'x'*32),self.keys[::-1]):
            with self.assertRaises(AuditError): self.open(keys)

    def test_stale_open_writer_refuses(self):
        old=self.open(self.keys[:1])
        self.j.rotate()
        with self.assertRaises(AuditError): old.verify()

    def test_two_rotations_and_exhaustion(self):
        self.assertTrue(self.j.rotate())
        self.assertTrue(self.j.rotate())
        cp=self.j.verify()
        self.assertFalse(self.j.rotate())
        self.assertEqual(self.j.verify(),cp)
        self.record('after')
        self.assertEqual(len(self.open().records()),1)

    def test_invalid_keyring(self):
        for keys in ((),(b'e'*32,b'e'*32),(b'j'*32,),(b'a'*32,),(b'x',),list(self.keys)):
            with self.assertRaises(ValueError): self.open(keys)

    def test_rotation_anchor_failure(self):
        self.j._anchor.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.j.rotate()
        with self.assertRaises(AuditError): self.open()

    def test_rollback_marker_detected(self):
        old=(self.root/'journal').read_bytes()
        self.j.rotate()
        (self.root/'journal').write_bytes(old)
        with self.assertRaises(AuditError): self.open()

    def test_rotation_capacity(self):
        self.j=self.open(capacity=1)
        self.assertTrue(self.j.rotate())
        with self.assertRaises(AuditError): self.j.rotate()
        self.assertEqual(self.open(capacity=1).verify()[0],1)

    def test_adapter_checks_future_key_separation(self):
        t=Telemetry(Correlator(),{'sensor':Collector(self.keys[2],frozenset({'api'}),frozenset({'access_denied'}))},audience='lab')
        v=ContextVerifier({'ops':ContextIssuer(b'm'*32,frozenset({'api'}),frozenset({'maintenance'}))},audience='lab',telemetry_keys=(self.keys[2],))
        with self.assertRaises(ValueError): ContextTelemetry(t,v,journal=self.j)

    def test_legacy_format_refused(self):
        a=CheckpointStore(self.root/'legacy',b'l'*32,instance='lab',stream='context-journal-encrypted',initialize=True)
        with self.assertRaises(AuditError):
            ContextJournal(self.root/'journal',b'j'*32,a,encryption_key=self.keys[0])
