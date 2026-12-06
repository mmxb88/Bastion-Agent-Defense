"""Persistent claim identity admission, no real external targets."""
import unittest
import tempfile
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, ContextIssuer, ContextVerifier, sign_context
from bastion.context_telemetry import ContextTelemetry
from bastion.correlation import Correlator, Event
from bastion.telemetry import Collector, Envelope, Telemetry, sign


class PersistentClaimTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.now=100
        self.event=Event('api','alice','decoy_access')
        self.claim=ContextClaim('ops','lab','reference',self.event,'claim-1',100,110,'maintenance')

    def provision(self,encrypted):
        self.stream='context-journal-encrypted' if encrypted else 'context-journal'
        self.enc=b'e'*32 if encrypted else None
        self.anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',
                                    stream=self.stream,initialize=True)
        self.j=self.reopen(initialize=True)

    def reopen(self,initialize=False):
        a=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',stream=self.stream)
        return ContextJournal(self.root/'journal',b'j'*32,a,initialize=initialize,encryption_key=self.enc)

    def record(self,c=None):
        c=self.claim if c is None else c
        return self.j.record(c,sign_context(c,b'm'*32),'urgent_review')

    def check_reopen(self,encrypted):
        self.provision(encrypted)
        cp=self.record()
        self.j=self.reopen()
        with self.assertRaises(DuplicateContextClaim): self.record()
        self.assertEqual(self.j.verify(),cp)
        changed=replace(self.claim,event_id='new-reference',issued=200,expires=210)
        with self.assertRaises(DuplicateContextClaim): self.record(changed)
        self.assertEqual(self.j.verify(),cp)
        self.assertEqual(self.record(replace(changed,claim_id='claim-2'))[0],2)

    def test_plain_restart_and_reuse(self):
        self.check_reopen(False)

    def test_encrypted_restart_and_reuse(self):
        self.check_reopen(True)

    def test_distinct_issuers(self):
        self.provision(True)
        self.record()
        self.assertEqual(self.record(replace(self.claim,issuer='other'))[0],2)

    def test_duplicate_does_not_latch(self):
        self.provision(False)
        cp=self.record()
        with self.assertRaises(DuplicateContextClaim): self.record()
        self.assertEqual(self.j.verify(),cp)
        self.assertEqual(self.record(replace(self.claim,claim_id='new'))[0],2)

    def test_corruption_not_hidden_by_duplicate(self):
        self.provision(False)
        self.record()
        self.record(replace(self.claim,claim_id='new'))
        with closing(sqlite3.connect(self.root/'journal')) as db,db:
            db.execute('UPDATE claims SET tag=? WHERE seq=2',(b'x'*32,))
        with self.assertRaises(AuditError) as cm: self.record()
        self.assertNotIsInstance(cm.exception,DuplicateContextClaim)
        with self.assertRaises(AuditError): self.j.verify()

    def wrapper(self):
        key=b't'*32
        t=Telemetry(Correlator(clock=lambda:self.now),
                    {'sensor':Collector(key,frozenset({'api'}),frozenset({'decoy_access'}))},
                    audience='lab',clock=lambda:self.now)
        v=ContextVerifier({'ops':ContextIssuer(b'm'*32,frozenset({'api'}),frozenset({'maintenance'}))},
                          audience='lab',telemetry_keys=(key,),clock=lambda:self.now)
        return ContextTelemetry(t,v,journal=self.j,clock=lambda:self.now)

    def admit(self,w,claim_id):
        e=Envelope('sensor','lab','event',self.now,self.event)
        r=w.ingest(e,sign(e,b't'*32))
        self.assertEqual(r.base.tier,'urgent_review')
        c=replace(self.claim,event_id=r.reference,claim_id=claim_id,issued=self.now,expires=self.now+10)
        return w.annotate(c,sign_context(c,b'm'*32))

    def test_adapter_reuse_after_restart(self):
        self.provision(True)
        a=self.admit(self.wrapper(),'same')
        self.assertEqual(a.status,'annotated')
        self.j=self.reopen()
        self.now=200
        w=self.wrapper()
        a=self.admit(w,'same')
        self.assertEqual((a.status,a.tier,a.claims),('duplicate','urgent_review',()))
        self.assertEqual(self.j.verify()[0],1)
        self.now=240
        a=self.admit(w,'different')
        self.assertEqual(a.status,'annotated')
        self.assertEqual(self.j.verify()[0],2)

    def test_old_duplicate_rows_remain_readable(self):
        self.provision(False)
        cp=self.record()
        payload=self.j.records()[0]
        new=(2,self.j._tag(2,cp[1],payload))
        with closing(sqlite3.connect(self.root/'journal')) as db,db:
            db.execute('INSERT INTO claims VALUES (?,?,?)',(2,payload,new[1]))
        self.assertTrue(self.j._anchor.advance(cp,new))
        self.j=self.reopen()
        self.assertEqual(len(self.j.records()),2)
        with self.assertRaises(DuplicateContextClaim): self.record()
        self.assertEqual(self.record(replace(self.claim,claim_id='fresh'))[0],3)
