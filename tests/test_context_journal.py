import json
from dataclasses import replace
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal
from bastion.context_review import ContextClaim, sign_context
from bastion.context_telemetry import ContextTelemetry
from bastion.correlation import Event
import test_context_telemetry as fixture


class JournalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.anchor=CheckpointStore(self.root/'anchor',b'a'*32,instance='lab',
                                    stream='context-journal',initialize=True)
        self.path=self.root/'claims'
        self.j=self.open(initialize=True)
        self.claim=ContextClaim('ops','lab','ref',Event('api','alice','integrity_alert'),
                                'claim',100,110,'maintenance')
        self.tag=sign_context(self.claim,b'm'*32)

    def open(self,**opts):
        return ContextJournal(self.path,b'j'*32,self.anchor,**opts)

    def record(self):
        return self.j.record(self.claim,self.tag,'urgent_review')

    def test_reopen_full_evidence(self):
        cp=self.record()
        j=self.open()
        self.assertEqual(j.verify(),cp)
        row=json.loads(j.records()[0])
        self.assertEqual(row,['bastion-context-record-v1',self.claim.payload().decode('ascii'),
                              self.tag.hex(),'urgent_review'])

    def test_missing_store_not_recreated(self):
        self.record()
        self.path.unlink()
        with self.assertRaises(OSError): self.open()
        self.assertFalse(self.path.exists())

    def test_tamper_refused(self):
        self.record()
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('UPDATE claims SET payload=?',(b'altered',))
        with self.assertRaises(AuditError): self.open()

    def test_unanchored_tail_refused(self):
        self.anchor.advance=lambda old,new:False
        with self.assertRaises(AuditError): self.record()
        with self.assertRaises(AuditError): self.open()
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM claims').fetchone()[0],1)

    def test_rollback_refused(self):
        before=self.path.read_bytes()
        self.record()
        self.path.write_bytes(before)
        with self.assertRaises(AuditError): self.open()

    def test_capacity_preserves_prior_record(self):
        self.j=self.open(capacity=1)
        cp=self.record()
        with self.assertRaises(AuditError): self.record()
        self.assertEqual(self.open(capacity=1).verify(),cp)

    def test_key_and_stream_separation(self):
        with self.assertRaises(ValueError): ContextJournal(self.path,b'a'*32,self.anchor)
        other=CheckpointStore(self.root/'other',b'z'*32,instance='lab',
                              stream='horizon',initialize=True)
        with self.assertRaises(ValueError): ContextJournal(self.path,b'j'*32,other)


class IntegratedTests(unittest.TestCase):
    setUp=fixture.IntegrationTests.setUp
    telemetry=fixture.IntegrationTests.telemetry
    verifier=fixture.IntegrationTests.verifier
    wrap=fixture.IntegrationTests.wrap
    ingest=fixture.IntegrationTests.ingest
    claim=fixture.IntegrationTests.claim
    annotate=fixture.IntegrationTests.annotate

    def journal(self,key=b'j'*32):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        a=CheckpointStore(root/'anchor',b'a'*32,instance='lab',
                          stream='context-journal',initialize=True)
        return ContextJournal(root/'claims',key,a,initialize=True)

    def test_only_verified_claims_retained(self):
        j=self.journal()
        self.w=self.wrap(journal=j)
        c=self.claim(self.ingest().reference)
        self.assertEqual(self.w.annotate(c,b'x'*32).status,'unauthorized')
        self.assertEqual(j.verify()[0],0)
        self.assertEqual(self.annotate(c).status,'annotated')
        self.assertEqual(self.annotate(c).status,'duplicate')
        self.assertEqual(j.verify()[0],1)

    def test_retention_failure_does_not_change_alert(self):
        j=self.journal()
        self.w=self.wrap(journal=j)
        c=self.claim(self.ingest().reference)
        j._anchor.advance=lambda old,new:False
        result=self.annotate(c)
        self.assertEqual((result.status,result.tier,result.claims),
                         ('context_retention_uncertain','urgent_review',()))
        self.assertEqual(self.ingest(replace(self.e,event_id='new')).base.tier,'urgent_review')

    def test_context_journal_key_overlap(self):
        with self.assertRaises(ValueError): self.wrap(journal=self.journal(self.key))
