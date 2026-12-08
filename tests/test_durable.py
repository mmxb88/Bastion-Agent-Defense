import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from dataclasses import replace
from threading import Lock
from unittest.mock import patch
from bastion.containment import Scope
from bastion.durable import DurableContainment
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.replay import ReplayStore


class DurableTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'containment.db'
        self.now = 100
        self.s = Scope('api','alice')
        self.d = self.open(True)

    def open(self, initialize=False, **kw):
        config = dict(instance='lab', capacity=2, max_ttl=10, protected_actors=('root',), protected_assets=('recovery',), clock=lambda:self.now)
        config.update(kw)
        return DurableContainment(self.path, initialize=initialize, **config)

    def approve(self, scope=None, ttl=5, backend=None):
        return (backend or self.d).approve(scope or self.s, ttl, approval_id='ticket')

    def test_persistence(self):
        r=self.approve(); self.assertEqual(self.open().check(self.s),r)
    def test_expiry_restart(self):
        self.approve(); self.now=105; self.assertEqual(self.open().check(self.s).status,'clear')
    def test_revision_restart(self):
        old=self.approve(); self.now=105; d=self.open(); new=self.approve(backend=d)
        self.assertGreater(new.revision,old.revision)
        self.assertEqual(d.revoke(self.s,revision=old.revision).status,'not_current')
        self.assertEqual(d.check(self.s),new)
    def test_revoke_restart(self):
        r=self.approve(); self.assertEqual(self.open().revoke(self.s,revision=r.revision).status,'revoked')
        self.assertEqual(self.open().check(self.s).status,'clear')
    def test_protected(self):
        for s in (Scope('api','root'),Scope('recovery','alice')):
            self.assertEqual(self.approve(s).status,'protected')
    def test_isolation(self):
        self.approve(); self.assertEqual(self.open().check(Scope('other','alice')).status,'clear')
    def test_capacity(self):
        self.approve(); self.approve(Scope('api','b'))
        self.assertEqual(self.approve(Scope('api','c')).status,'capacity')
        self.now=105; self.assertEqual(self.approve(Scope('api','c')).status,'contained')
    def test_duplicate(self):
        r=self.approve(); self.now=101; self.assertEqual(self.approve().status,'already_active'); self.assertEqual(self.d.check(self.s),r)
    def test_database_loss(self):
        self.path.unlink(); self.assertEqual(self.d.check(self.s).status,'unavailable'); self.assertFalse(self.path.exists())
    def test_no_reinitialize(self):
        with self.assertRaises(FileExistsError): self.open(True)
    def test_missing_database(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.open()
    def test_config_mismatch(self):
        for kw in ({'instance':'other'},{'capacity':3},{'protected_actors':()}):
            with self.assertRaises(ValueError): self.open(**kw)
    def test_clock_rollback(self):
        self.approve(); self.now=99; self.assertEqual(self.open().check(self.s).status,'unavailable')
    def test_nonfinite_clock(self):
        self.now=float('nan'); self.assertEqual(self.d.check(self.s).status,'unavailable')
    def test_metadata_loss(self):
        with closing(sqlite3.connect(self.path)) as db, db: db.execute('DELETE FROM meta')
        self.assertEqual(self.d.check(self.s).status,'unavailable')
    def test_concurrent(self):
        with ThreadPoolExecutor(max_workers=8) as p:
            results=list(p.map(lambda _:self.approve(backend=self.open()).status,range(30)))
        self.assertEqual(results.count('contained'),1); self.assertEqual(results.count('already_active'),29)
    def test_invalid_arguments(self):
        self.assertEqual(self.approve(ttl=True).status,'invalid'); self.assertEqual(self.d.check(None).status,'invalid')
        self.assertEqual(self.d.revoke(self.s,revision=True).status,'invalid')
    def test_admin_integration(self):
        key=b'k'*32; cred=Credential(key,frozenset({'api'}),frozenset({'approve','revoke'}))
        path=self.path.parent/'replay.db'
        def admin(init=False):
            return Admin(self.open(),{'ops':cred},audience='v08-lab',clock=lambda:self.now,replay_store=ReplayStore(path,audience='v08-lab',initialize=init))
        cmd=Command('ops','v08-lab','one','approve',self.s,100,120,5)
        r=admin(True).execute(cmd,authenticate(cmd,key)); self.assertEqual(r.status,'contained')
        old=replace(cmd,nonce='old',operation='revoke',value=r.revision)
        self.now=105; new=replace(cmd,nonce='two')
        self.assertEqual(admin().execute(new,authenticate(new,key)).status,'contained')
        self.assertEqual(admin().execute(old,authenticate(old,key)).status,'not_current')
        self.assertEqual(self.open().check(self.s).status,'contained')

    def test_observation_preserves_bytes_and_expiry(self):
        entry=self.approve()
        before=self.path.read_bytes()
        self.now=101
        stamp, results=self.d.observe((self.s, Scope('api','root')))
        self.assertEqual(stamp,101)
        self.assertEqual(results[0],entry)
        self.assertEqual(results[1].status,'clear')
        self.assertEqual(self.path.read_bytes(),before)
        self.now=105
        stamp, results=self.d.observe((self.s,),previous=stamp)
        self.assertEqual(results[0].status,'clear')
        self.assertEqual(self.path.read_bytes(),before)
        self.now=104
        with self.assertRaises(ValueError): self.d.observe((self.s,),previous=stamp)
        self.assertEqual(self.path.read_bytes(),before)
        self.now=105
        self.assertEqual(self.d.check(self.s).status,'clear')
        self.assertNotEqual(self.path.read_bytes(),before)

    def test_observation_missing_or_invalid_clock(self):
        self.approve()
        before=self.path.read_bytes()
        for self.now in (99, float('nan'), True):
            with self.assertRaises(ValueError): self.d.observe((self.s,))
            self.assertEqual(self.path.read_bytes(),before)
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.d.observe((self.s,))
        self.assertFalse(self.path.exists())

    def test_shared_instance_serializes_transactions(self):
        self.approve()
        original=self.d._execute_transaction
        guard=Lock()
        def transaction(*args,**kwargs):
            self.assertTrue(guard.acquire(blocking=False),'overlapping transaction')
            try:
                return original(*args,**kwargs)
            finally:
                guard.release()
        with patch.object(self.d,'_execute_transaction',side_effect=transaction):
            with ThreadPoolExecutor(max_workers=4) as pool:
                results=list(pool.map(lambda _:self.d.check(self.s).status,range(128)))
        self.assertEqual(results,['contained']*128)

    def test_busy_admission_fails_closed_and_preserves_state(self):
        entry=self.approve()
        before=self.path.read_bytes()
        self.assertTrue(self.d._transaction_lock.acquire(blocking=False))
        try:
            self.assertEqual(self.d.check(self.s).status,'unavailable')
        finally:
            self.d._transaction_lock.release()
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.d.check(self.s),entry)
