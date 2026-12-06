import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from bastion.audit import AuditError, ZERO
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, ContextIssuer, ContextVerifier, sign_context
from bastion.context_telemetry import ContextTelemetry
from bastion.correlation import Correlator, Event
from bastion.telemetry import Collector, Telemetry, Envelope, sign


class WitnessedContextTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.stream='context-journal-witnessed-rotating'
        self.keys=(b'e'*32,b'f'*32)
        self.primary=self.anchor('primary',b'a'*32,True)
        self.witness=self.anchor('witness',b'w'*32,True)
        self.j=self.open(initialize=True)
        self.event=Event('api','alice','decoy_access')
        self.claim=ContextClaim('ops','lab','ref',self.event,'one',100,110,'maintenance')

    def anchor(self,name,key,initialize=False):
        return CheckpointStore(self.root/name,key,instance='lab',stream=self.stream,initialize=initialize)

    def open(self,initialize=False,**kw):
        options=dict(rotation_keys=self.keys,witness=self.witness)
        options.update(kw)
        return ContextJournal(self.root/'journal',b'j'*32,self.primary,initialize=initialize,**options)

    def reopen(self):
        self.primary=self.anchor('primary',b'a'*32)
        self.witness=self.anchor('witness',b'w'*32)
        return self.open()

    def record(self,identity='one'):
        c=replace(self.claim,claim_id=identity)
        return self.j.record(c,sign_context(c,b'm'*32),'urgent_review')

    def test_reopen_and_rotate(self):
        self.record()
        self.assertTrue(self.j.rotate())
        cp=self.record('two')
        self.j=self.reopen()
        self.assertEqual(self.primary.read(),cp)
        self.assertEqual(self.witness.read(),cp)
        self.assertEqual(self.j.verify(),cp)
        self.assertEqual(len(self.j.records()),2)
        with self.assertRaises(DuplicateContextClaim): self.record()

    def test_rollback_journal_and_primary(self):
        previous={name:(self.root/name).read_bytes() for name in ('journal','primary')}
        self.record()
        for name,data in previous.items(): (self.root/name).write_bytes(data)
        with self.assertRaises(AuditError): self.reopen()

    def test_rollback_witness_only(self):
        previous=(self.root/'witness').read_bytes()
        self.record()
        (self.root/'witness').write_bytes(previous)
        with self.assertRaises(AuditError): self.reopen()

    def test_missing_witness_no_recreate(self):
        self.record()
        (self.root/'witness').unlink()
        with self.assertRaises(sqlite3.OperationalError): self.reopen()
        self.assertFalse((self.root/'witness').exists())

    def test_failure_before_witness_advance(self):
        self.witness.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.record()
        self.assertEqual(self.primary.read(),(0,ZERO))
        self.assertEqual(self.witness.read(),(0,ZERO))
        with self.assertRaises(AuditError): self.reopen()

    def test_failure_after_witness_advance(self):
        self.primary.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.j.rotate()
        self.assertEqual(self.primary.read(),(0,ZERO))
        self.assertEqual(self.witness.read()[0],1)
        with self.assertRaises(AuditError): self.reopen()

    def test_witness_required_and_legacy_refused(self):
        with self.assertRaises(ValueError): self.open(witness=None)
        legacy=CheckpointStore(self.root/'legacy',b'l'*32,instance='lab',stream='context-journal-rotating',initialize=True)
        with self.assertRaises(AuditError):
            ContextJournal(self.root/'journal',b'j'*32,legacy,rotation_keys=self.keys)
        with self.assertRaises(ValueError):
            ContextJournal(self.root/'journal',b'j'*32,legacy,rotation_keys=self.keys,witness=self.witness)

    def test_key_and_file_separation(self):
        with self.assertRaises(ValueError): self.open(witness=self.primary)
        with self.assertRaises(ValueError): self.open(rotation_keys=(b'e'*32,b'w'*32))
        other=self.anchor('other',b'j'*32,True)
        with self.assertRaises(ValueError): self.open(witness=other)

    def wrapper(self,collector_key=b't'*32):
        t=Telemetry(Correlator(clock=lambda:100),{'sensor':Collector(collector_key,frozenset({'api'}),frozenset({'decoy_access'}))},audience='lab',clock=lambda:100)
        v=ContextVerifier({'ops':ContextIssuer(b'm'*32,frozenset({'api'}),frozenset({'maintenance'}))},audience='lab',telemetry_keys=(collector_key,),clock=lambda:100)
        return ContextTelemetry(t,v,journal=self.j,clock=lambda:100)

    def test_adapter_rejects_witness_key_overlap(self):
        with self.assertRaises(ValueError): self.wrapper(b'w'*32)

    def test_adapter_preserves_alert_on_partial_write(self):
        w=self.wrapper()
        e=Envelope('sensor','lab','event',100,self.event)
        r=w.ingest(e,sign(e,b't'*32))
        c=replace(self.claim,event_id=r.reference)
        self.primary.advance=lambda old,new:False
        a=w.annotate(c,sign_context(c,b'm'*32))
        self.assertEqual((a.status,a.tier,a.claims),('context_retention_uncertain','urgent_review',()))
        e=replace(e,event_id='event-2')
        self.assertEqual(w.ingest(e,sign(e,b't'*32)).base.tier,'urgent_review')

    def test_all_stores_rollback_limitation(self):
        names=('journal','primary','witness')
        previous={name:(self.root/name).read_bytes() for name in names}
        self.record()
        for name,data in previous.items(): (self.root/name).write_bytes(data)
        self.assertEqual(self.reopen().verify(),(0,ZERO))
