import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from bastion.audit import Audit, AuditError, ZERO
from bastion.containment import Scope
from bastion.incident_journal import IncidentJournal
from bastion.visibility import VisibilityMonitor
import test_queued_denials as fixture


class JournalFixture:
    def init_journal(self, capacity=4):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path_audit = Path(tmp.name)/'incidents.db'
        self.audit = Audit(self.path_audit, b'a'*32, stream='denials', capacity=capacity)
        self.cp = (0, ZERO)
        self.fail = False
        self.journal = IncidentJournal(self.audit, lambda:self.cp, self.advance)

    def advance(self, old, new):
        if self.fail or old != self.cp:
            return False
        self.cp = new
        return True

    def record(self):
        return self.journal.record(Scope('api','alice'),issued=100)

    def reopen(self):
        return IncidentJournal(Audit(self.path_audit,b'a'*32,stream='denials',capacity=4),
                               lambda:self.cp,self.advance)


class JournalTests(JournalFixture, unittest.TestCase):
    def setUp(self):
        self.init_journal()

    def test_persistence(self):
        self.assertEqual(self.record()[0],1)
        self.assertEqual(self.reopen().verify(),self.cp)
        self.assertEqual(json.loads(self.audit.last_payload(self.cp)),
                         ['containment_denial','api','alice','issued:100'])

    def test_tamper(self):
        self.record()
        with closing(sqlite3.connect(self.path_audit)) as db, db:
            db.execute("UPDATE audit SET payload='[]'")
        with self.assertRaises(AuditError): self.journal.verify()
        with self.assertRaises(AuditError): self.record()

    def test_truncation(self):
        self.record(); self.record()
        with closing(sqlite3.connect(self.path_audit)) as db, db:
            db.execute('DELETE FROM audit WHERE seq=2')
        with self.assertRaises(AuditError): self.reopen()

    def test_checkpoint_failure(self):
        self.fail=True
        with self.assertRaises(AuditError): self.record()
        self.fail=False
        with self.assertRaises(AuditError): self.record()
        with self.assertRaises(AuditError): self.reopen()

    def test_capacity(self):
        for _ in range(4): self.record()
        with self.assertRaises(AuditError): self.record()
        self.assertEqual(self.audit.verify(self.cp)[0],4)

    def test_invalid_input(self):
        for value in (-1,True,2**53):
            with self.assertRaises(ValueError): self.journal.record(Scope('api','alice'),issued=value)
        self.assertEqual(self.journal.verify(),(0,ZERO))


class JournalHTTPTests(JournalFixture, unittest.TestCase):
    per_peer=64
    global_limit=64
    request=fixture.QueueHTTPTests.request
    command=fixture.QueueHTTPTests.command

    def setUp(self):
        self.init_journal()
        fixture.QueueHTTPTests.setUp(self)

    def test_actual_denial_retained(self):
        self.assertEqual(self.command().status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertTrue(self.denial_collector.close(2))
        self.assertEqual(self.reopen().verify()[0],1)
        self.assertEqual(self.sink.snapshot()['observed'],1)

    def test_archive_failure_visible_but_denial_preserved(self):
        self.fail=True
        self.assertEqual(self.command().status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertTrue(self.denial_collector.close(2))
        q=self.denial_collector.snapshot()
        self.assertEqual(q['worker_errors'],1)
        self.assertEqual(self.sink.snapshot()['observed'],1)
        self.assertIn('event_loss',VisibilityMonitor().sample(q,self.sink.snapshot()).reasons)
