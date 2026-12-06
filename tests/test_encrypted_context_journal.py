import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal
from bastion.context_review import ContextClaim, ContextIssuer, ContextVerifier, sign_context
from bastion.context_telemetry import ContextTelemetry
from bastion.correlation import Correlator, Event
from bastion.telemetry import Collector, Envelope, Telemetry, sign


class EncryptedTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',
                                    stream='context-journal-encrypted',initialize=True)
        self.path=self.root/'claims'
        self.key=b'e'*32
        self.j=self.open(initialize=True)
        self.event=Event('api','private-actor-9b13','decoy_access')
        self.claim=ContextClaim('ops','lab','ref',self.event,'claim',100,110,'maintenance')
        self.tag=sign_context(self.claim,b'm'*32)

    def open(self,**kw):
        opts=dict(encryption_key=self.key)
        opts.update(kw)
        return ContextJournal(self.path,b'j'*32,self.anchor,**opts)

    def record(self):
        return self.j.record(self.claim,self.tag,'urgent_review')

    def test_ciphertext_and_reopen(self):
        cp=self.record()
        self.assertNotIn(b'private-actor-9b13',self.path.read_bytes())
        a=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',stream='context-journal-encrypted')
        j=ContextJournal(self.path,b'j'*32,a,encryption_key=self.key)
        self.assertEqual(j.verify(),cp)
        self.assertEqual(json.loads(j.records()[0]),['bastion-context-record-v1',self.claim.payload().decode('ascii'),self.tag.hex(),'urgent_review'])
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(len(db.execute('SELECT payload FROM encrypted_claims').fetchone()[0]),len(j.records()[0])+28)

    def test_wrong_key_even_empty(self):
        with self.assertRaises(AuditError): self.open(encryption_key=b'x'*32)
        self.record()
        with self.assertRaises(AuditError): self.open(encryption_key=b'x'*32)

    def test_missing_or_reused_key(self):
        for key in (None,b'j'*32,b'a'*32,b'x'*16):
            with self.assertRaises(ValueError): self.open(encryption_key=key)

    def test_no_plaintext_downgrade(self):
        a=CheckpointStore(self.root/'plain-anchor',b'p'*32,instance='lab',stream='context-journal',initialize=True)
        with self.assertRaises(AuditError): ContextJournal(self.path,b'j'*32,a)
        plain=self.root/'plain'
        j=ContextJournal(plain,b'j'*32,a,initialize=True)
        j.record(self.claim,self.tag,'urgent_review')
        with self.assertRaises(AuditError): ContextJournal(plain,b'j'*32,self.anchor,encryption_key=self.key)
        with self.assertRaises(ValueError): ContextJournal(plain,b'j'*32,a,encryption_key=self.key)
        self.assertEqual(j.records()[0],json.dumps(['bastion-context-record-v1',self.claim.payload().decode('ascii'),self.tag.hex(),'urgent_review'],ensure_ascii=True,separators=(',',':')).encode('ascii'))

    def test_tampered_ciphertext(self):
        self.record()
        with closing(sqlite3.connect(self.path)) as db,db:
            data=db.execute('SELECT payload FROM encrypted_claims').fetchone()[0]
            db.execute('UPDATE encrypted_claims SET payload=?',(data[:-1]+bytes([data[-1]^1]),))
        with self.assertRaises(AuditError): self.open()

    def test_metadata_tamper(self):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('UPDATE crypto_meta SET tag=?',(b'x'*32,))
        with self.assertRaises(AuditError): self.open()

    def test_unanchored_tail(self):
        self.anchor.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.record()
        with self.assertRaises(AuditError): self.open()
        self.assertNotIn(b'private-actor-9b13',self.path.read_bytes())

    def test_rollback(self):
        old=self.path.read_bytes()
        self.record()
        self.path.write_bytes(old)
        with self.assertRaises(AuditError): self.open()

    def test_missing_store(self):
        self.path.unlink()
        with self.assertRaises(OSError): self.open()
        self.assertFalse(self.path.exists())

    def test_capacity(self):
        self.j=self.open(capacity=1)
        cp=self.record()
        with self.assertRaises(AuditError): self.record()
        self.assertEqual(self.open(capacity=1).verify(),cp)

    def wrapper(self,telemetry_key=b't'*32,issuer_key=b'm'*32):
        t=Telemetry(Correlator(clock=lambda:100),{'sensor':Collector(telemetry_key,frozenset({'api'}),frozenset({'decoy_access'}))},audience='lab',clock=lambda:100)
        v=ContextVerifier({'ops':ContextIssuer(issuer_key,frozenset({'api'}),frozenset({'maintenance'}))},audience='lab',telemetry_keys=(telemetry_key,),clock=lambda:100)
        return ContextTelemetry(t,v,journal=self.j,clock=lambda:100)

    def test_adapter_encrypted_retention(self):
        w=self.wrapper()
        e=Envelope('sensor','lab','event',100,self.event)
        r=w.ingest(e,sign(e,b't'*32))
        c=ContextClaim('ops','lab',r.reference,self.event,'claim',100,110,'maintenance')
        a=w.annotate(c,sign_context(c,b'm'*32))
        self.assertEqual((a.status,a.tier),('annotated','urgent_review'))
        self.assertEqual(self.j.verify()[0],1)
        self.assertNotIn(b'private-actor-9b13',self.path.read_bytes())

    def test_adapter_key_separation(self):
        with self.assertRaises(ValueError): self.wrapper(telemetry_key=self.key)
        with self.assertRaises(ValueError): self.wrapper(issuer_key=self.key)

    def test_encryption_failure_preserves_alert(self):
        w=self.wrapper()
        e=Envelope('sensor','lab','event',100,self.event)
        r=w.ingest(e,sign(e,b't'*32))
        c=ContextClaim('ops','lab',r.reference,self.event,'claim',100,110,'maintenance')
        def fail(*args,**kw): raise RuntimeError('encryption failed')
        self.j._cipher.encrypt=fail
        a=w.annotate(c,sign_context(c,b'm'*32))
        self.assertEqual((a.status,a.tier,a.claims),('context_retention_uncertain','urgent_review',()))
        self.assertEqual(self.open().verify()[0],0)
