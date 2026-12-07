import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, sign_context
from bastion.correlation import Event


class NonceCacheTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.stream='context-journal-witnessed-rotating'
        self.a=CheckpointStore(self.root/'primary',b'a'*32,instance='lab',stream=self.stream,initialize=True)
        self.w=CheckpointStore(self.root/'witness',b'w'*32,instance='lab',stream=self.stream,initialize=True)
        self.j=self.open(initialize=True)
        self.c=ContextClaim('ops','lab','ref',Event('api','alice','access_denied'),'one',100,110,'maintenance')

    def open(self,**kw):
        return ContextJournal(self.root/'journal',b'j'*32,self.a,witness=self.w,
                              rotation_keys=(b'e'*32,b'f'*32),capacity=16,**kw)

    def record(self,identity):
        c=replace(self.c,claim_id=identity)
        return self.j.record(c,sign_context(c,b'm'*32),'review')

    def test_warm_scan_keeps_authentication(self):
        self.record('one')
        self.record('two')
        cp=self.j.verify()
        with patch.object(self.j,'_nonce',wraps=self.j._nonce) as parse, patch.object(self.j,'_tag',wraps=self.j._tag) as tag, patch.object(self.j._ciphers[0],'decrypt',wraps=self.j._ciphers[0].decrypt) as decrypt:
            self.assertEqual(self.j.verify(),cp)
            self.assertEqual(parse.call_count,0)
            self.assertEqual(tag.call_count,2)
            self.assertEqual(decrypt.call_count,2)

    def test_new_record_parsed_once(self):
        self.record('one')
        self.j.verify()
        self.record('two')
        with patch.object(self.j,'_nonce',wraps=self.j._nonce) as parse:
            self.j.verify()
            self.assertEqual(parse.call_count,1)
            self.j.verify()
            self.assertEqual(parse.call_count,1)
        self.assertEqual(len(self.j._nonce_cache),2)

    def test_cached_payload_tampering_detected(self):
        self.record('one')
        self.j.verify()
        with closing(sqlite3.connect(self.root/'journal')) as db,db:
            db.execute('UPDATE witnessed_claims SET payload=? WHERE seq=1',(b'altered',))
        with self.assertRaises(AuditError): self.j.verify()

    def test_cached_duplicate_cannot_mask_corruption(self):
        self.record('one')
        self.record('two')
        self.j.verify()
        with closing(sqlite3.connect(self.root/'journal')) as db,db:
            db.execute('UPDATE witnessed_claims SET tag=? WHERE seq=2',(b'x'*32,))
        with self.assertRaises(AuditError) as cm: self.record('one')
        self.assertNotIsInstance(cm.exception,DuplicateContextClaim)

    def test_decryption_failure_not_hidden(self):
        self.record('one')
        self.j.verify()
        with patch.object(self.j._ciphers[0],'decrypt',side_effect=ValueError('injected')):
            with self.assertRaises(AuditError): self.j.verify()

    def test_rotation_marker_always_checked(self):
        self.record('one')
        self.j.rotate()
        self.record('two')
        self.j.verify()
        with patch.object(self.j,'_rotation_marker',wraps=self.j._rotation_marker) as marker:
            self.j.verify()
            self.assertEqual(marker.call_count,1)
        self.assertEqual(len(self.j._nonce_cache),2)
        with self.assertRaises(DuplicateContextClaim): self.record('one')

    def test_records_and_reopen(self):
        self.record('one')
        self.j.rotate()
        self.record('two')
        data=self.j.records()
        fresh=self.open()
        self.assertEqual(fresh.records(),data)
        self.assertEqual(fresh.verify(),self.j.verify())
        self.assertEqual(len(fresh._nonce_cache),2)

    def test_rollback_with_warm_cache(self):
        old=(self.root/'journal').read_bytes()
        self.record('one')
        self.j.verify()
        (self.root/'journal').write_bytes(old)
        with self.assertRaises(AuditError): self.j.verify()

    def test_cache_bounded_by_records(self):
        for n in range(16): self.record(str(n))
        self.j.verify()
        self.assertEqual(len(self.j._nonce_cache),16)
        with self.assertRaises(AuditError): self.record('extra')
