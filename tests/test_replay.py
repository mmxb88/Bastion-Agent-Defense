import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.containment import Containment, Scope
from bastion.replay import ReplayStore


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'replay.db'
        self.store = ReplayStore(self.path, audience='lab', capacity=2, initialize=True)
        self.now = 100
        self.secret = b'k'*32
        self.key = Credential(self.secret, frozenset({'api'}), frozenset({'approve'}))
        self.cmd = Command('ops','lab','one','approve',Scope('api','a'),100,110,5)

    def reopen(self): return ReplayStore(self.path, audience='lab', capacity=2)
    def reserve(self, nonce='one', key='ops', issued=100, expires=110, store=None):
        return (store or self.store).reserve(key, nonce, issued, expires, self.now)
    def admin(self, store=None, backend=None):
        return Admin(backend or Containment(clock=lambda:self.now), {'ops':self.key}, audience='lab', clock=lambda:self.now, capacity=2, replay_store=store or self.store)
    def execute(self, admin, cmd=None):
        cmd = cmd or self.cmd
        return admin.execute(cmd, authenticate(cmd,self.secret)).status
    def test_restart(self):
        self.assertEqual(self.reserve(),'reserved')
        self.assertEqual(self.reserve(store=self.reopen()),'replay')
    def test_admin_restart(self):
        self.assertEqual(self.execute(self.admin()),'contained')
        self.assertEqual(self.execute(self.admin(self.reopen())),'replay')
    def test_no_reinitialize(self):
        with self.assertRaises(FileExistsError): ReplayStore(self.path,audience='lab',initialize=True)
    def test_missing_database(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.reopen()
        self.assertFalse(self.path.exists())
    def test_database_loss_denies(self):
        a=self.admin(); self.path.unlink()
        self.assertEqual(self.execute(a),'unavailable')
        self.assertFalse(self.path.exists())
    def test_clock_rollback_restart(self):
        self.reserve(); self.now=99
        self.assertEqual(self.reserve('two',store=self.reopen(),issued=90),'unavailable')
    def test_capacity(self):
        self.reserve(); self.reserve('two')
        self.assertEqual(self.reserve('three'),'capacity')
        self.assertEqual(self.reserve(),'replay')
    def test_expiry(self):
        self.reserve(); self.reserve('two'); self.now=110
        self.assertEqual(self.reserve('three',issued=110,expires=120),'reserved')
        self.assertEqual(self.reserve(),'expired_or_future')
    def test_future(self): self.assertEqual(self.reserve(issued=101),'expired_or_future')
    def test_distinct_keys(self):
        self.reserve(); self.assertEqual(self.reserve(key='other'),'reserved')
    def test_concurrent_instances(self):
        with ThreadPoolExecutor(max_workers=8) as p:
            rs=list(p.map(lambda _: self.reserve(store=self.reopen()),range(30)))
        self.assertEqual(rs.count('reserved'),1)
        self.assertEqual(rs.count('replay'),29)
    def test_wrong_audience(self):
        with self.assertRaises(ValueError): ReplayStore(self.path,audience='other',capacity=2)
    def test_wrong_capacity(self):
        with self.assertRaises(ValueError): ReplayStore(self.path,audience='lab',capacity=3)
    def test_admin_configuration(self):
        with self.assertRaises(ValueError): Admin(Containment(),{'ops':self.key},audience='other',capacity=2,replay_store=self.store)
    def test_metadata_loss(self):
        with closing(sqlite3.connect(self.path)) as db, db: db.execute('DELETE FROM meta')
        self.assertEqual(self.execute(self.admin()),'unavailable')
    def test_backend_failure_reserves(self):
        class Broken:
            def approve(self,*args,**kw): raise RuntimeError('failure')
        self.assertEqual(self.execute(self.admin(backend=Broken())),'unavailable')
        self.assertEqual(self.execute(self.admin(self.reopen())),'replay')
    def test_bad_signature_not_reserved(self):
        a=self.admin(); self.assertEqual(a.execute(self.cmd,b'x'*32).status,'unauthorized')
        self.assertEqual(self.execute(a),'contained')
    def test_invalid_nonce(self): self.assertEqual(self.reserve(''),'invalid')
