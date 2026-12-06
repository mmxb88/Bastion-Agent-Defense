import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.admin_journal import AdminJournal
from bastion.audit import Audit, ZERO
from bastion.containment import Containment, Scope


class AdminJournalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'audit.db'
        self.audit = Audit(self.path, b'a'*32, stream='lab', capacity=8)
        self.cp = (0, ZERO)
        self.fail_at = None
        self.journal = AdminJournal(self.audit, lambda: self.cp, self.advance)
        self.backend = Containment(clock=lambda:100)
        self.key = b'k'*32
        self.cred = Credential(self.key, frozenset({'api'}), frozenset({'approve','revoke'}))
        self.cmd = Command('ops','lab','one','approve',Scope('api','alice'),100,110,5)
        self.admin = self.make_admin()

    def advance(self, old, new):
        if old != self.cp or new[0] == self.fail_at:
            return False
        self.cp = new
        return True

    def make_admin(self, backend=None):
        return Admin(backend or self.backend, {'ops': self.cred}, audience='lab', clock=lambda:100, journal=self.journal)

    def execute(self, cmd=None, tag=None):
        cmd = cmd or self.cmd
        return self.admin.execute(cmd, authenticate(cmd,self.key) if tag is None else tag)

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [json.loads(row[0]) for row in db.execute('SELECT payload FROM audit ORDER BY seq')]

    def test_success(self):
        self.assertEqual(self.execute().status,'contained')
        self.assertEqual(self.audit.verify(self.cp),self.cp)
        digest = hashlib.sha256(self.cmd.payload()).hexdigest()
        self.assertEqual(self.rows(), [['approve','api','alice','intent:'+digest],['approve','api','alice','result:'+digest+':contained']])
    def test_bad_signature(self):
        self.assertEqual(self.execute(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(self.rows(),[])
    def test_replay(self):
        self.execute(); self.assertEqual(self.execute().status,'replay')
        self.assertEqual(len(self.rows()),2)
    def test_intent_failure_prevents_effect(self):
        self.fail_at = 1
        self.assertEqual(self.execute().status,'audit_unavailable')
        self.assertEqual(self.backend.check(self.cmd.scope).status,'clear')
        self.assertEqual(self.execute(replace(self.cmd,nonce='two')).status,'audit_unavailable')
    def test_result_failure_reports_uncertainty(self):
        self.fail_at = 2
        self.assertEqual(self.execute().status,'audit_uncertain')
        self.assertEqual(self.backend.check(self.cmd.scope).status,'contained')
        self.assertEqual(self.execute(replace(self.cmd,nonce='two')).status,'audit_unavailable')
    def test_unanchored_restart(self):
        self.fail_at = 2; self.execute()
        with self.assertRaises(ValueError): AdminJournal(self.audit,lambda:self.cp,self.advance)
    def test_anchored_unfinished_intent_rejects_restart(self):
        self.cp = self.audit.append(operation='approve',asset='api',actor='alice',outcome='intent:'+('a'*64),checkpoint=self.cp)
        with self.assertRaises(ValueError): AdminJournal(self.audit,lambda:self.cp,self.advance)
    def test_anchored_restart(self):
        self.execute()
        j=AdminJournal(self.audit,lambda:self.cp,self.advance)
        self.assertIsInstance(j,AdminJournal)
    def test_truncated_log(self):
        self.execute()
        with closing(sqlite3.connect(self.path)) as db, db: db.execute('DELETE FROM audit')
        self.assertEqual(self.execute(replace(self.cmd,nonce='two')).status,'audit_unavailable')
    def test_backend_failure_logged(self):
        class Broken:
            def approve(self,*args,**kw): raise RuntimeError('private')
        self.admin=self.make_admin(Broken())
        self.assertEqual(self.execute().status,'unavailable')
        self.assertTrue(self.rows()[-1][-1].endswith(':unavailable'))
        self.assertNotIn('private',str(self.rows()))
    def test_revocation_logged(self):
        r=self.execute(); cmd=replace(self.cmd,nonce='two',operation='revoke',value=r.revision)
        self.assertEqual(self.execute(cmd).status,'revoked')
        self.assertEqual(self.cp[0],4)
    def test_invalid_journal(self):
        with self.assertRaises(ValueError): Admin(self.backend,{'ops':self.cred},audience='lab',journal=object())
    def test_full_journal(self):
        for n in range(4): self.execute(replace(self.cmd,nonce=str(n)))
        self.assertEqual(self.cp[0],8)
        self.assertEqual(self.execute(replace(self.cmd,nonce='extra',scope=Scope('api','bob'))).status,'audit_unavailable')
        self.assertEqual(self.backend.check(Scope('api','bob')).status,'clear')
