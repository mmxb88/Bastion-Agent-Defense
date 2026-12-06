import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.containment import Containment, Scope


class Clock:
    t = 100
    def __call__(self): return self.t


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.secret = b'a' * 32
        self.key = Credential(self.secret, frozenset({'api'}), frozenset({'approve','revoke'}))
        self.c = Containment(clock=self.clock, protected_actors=('root',))
        self.a = Admin(self.c, {'ops':self.key}, audience='lab', clock=self.clock, capacity=2)
        self.cmd = Command('ops','lab','one','approve',Scope('api','alice'),100,110,5)

    def execute(self, cmd=None, tag=None):
        cmd = cmd or self.cmd
        return self.a.execute(cmd, authenticate(cmd,self.secret) if tag is None else tag)

    def test_approve(self): self.assertEqual(self.execute().status,'contained')
    def test_bad_tag(self): self.assertEqual(self.execute(tag=b'x'*32).status,'unauthorized')
    def test_short_tag(self): self.assertEqual(self.execute(tag=b'x').status,'invalid')
    def test_unknown_key(self): self.assertEqual(self.execute(replace(self.cmd,key_id='unknown')).status,'unauthorized')
    def test_tamper(self):
        tag=authenticate(self.cmd,self.secret)
        for cmd in (replace(self.cmd,value=8),replace(self.cmd,scope=Scope('api','bob')),replace(self.cmd,nonce='two'),replace(self.cmd,expires=111),replace(self.cmd,operation='revoke')):
            self.assertEqual(self.execute(cmd,tag).status,'unauthorized')
        self.assertEqual(self.c.check(self.cmd.scope).status,'clear')
    def test_wrong_audience(self): self.assertEqual(self.execute(replace(self.cmd,audience='other')).status,'unauthorized')
    def test_asset_acl(self): self.assertEqual(self.execute(replace(self.cmd,scope=Scope('other','alice'))).status,'unauthorized')
    def test_operation_acl(self):
        self.a=Admin(self.c,{'ops':replace(self.key,operations=frozenset({'approve'}))},audience='lab',clock=self.clock)
        self.assertEqual(self.execute(replace(self.cmd,operation='revoke')).status,'unauthorized')
    def test_expired(self):
        self.clock.t=110; self.assertEqual(self.execute().status,'expired_or_future')
    def test_future(self): self.assertEqual(self.execute(replace(self.cmd,issued=101)).status,'expired_or_future')
    def test_long_validity(self): self.assertEqual(self.execute(replace(self.cmd,expires=161)).status,'expired_or_future')
    def test_replay(self):
        self.execute(); self.clock.t=106
        self.assertEqual(self.execute().status,'replay')
        self.assertEqual(self.c.check(self.cmd.scope).status,'clear')
    def test_revoke(self):
        r=self.execute(); cmd=replace(self.cmd,nonce='two',operation='revoke',value=r.revision)
        self.assertEqual(self.execute(cmd).status,'revoked')
        self.assertEqual(self.c.check(self.cmd.scope).status,'clear')
    def test_capacity(self):
        self.execute(); self.execute(replace(self.cmd,nonce='two'))
        self.assertEqual(self.execute(replace(self.cmd,nonce='three')).status,'capacity')
        self.assertEqual(self.execute().status,'replay')
    def test_capacity_recovery(self):
        self.execute(); self.execute(replace(self.cmd,nonce='two')); self.clock.t=110
        self.assertEqual(self.execute(replace(self.cmd,nonce='three',issued=110,expires=120)).status,'contained')
    def test_concurrent(self):
        with ThreadPoolExecutor(max_workers=8) as p:
            rs=list(p.map(lambda _:self.execute().status,range(40)))
        self.assertEqual(rs.count('contained'),1); self.assertEqual(rs.count('replay'),39)
    def test_protected(self): self.assertEqual(self.execute(replace(self.cmd,scope=Scope('api','root'))).status,'protected')
    def test_clock_rollback(self):
        self.execute(); self.clock.t=99
        self.assertEqual(self.execute(replace(self.cmd,nonce='two')).status,'unavailable')
    def test_bad_clock(self):
        self.clock.t=float('nan'); self.assertEqual(self.execute().status,'unavailable')
    def test_bad_config(self):
        with self.assertRaises(ValueError): Credential(b'a',self.key.assets,self.key.operations)
        with self.assertRaises(ValueError): Admin(self.c,{},audience='lab')
    def test_invalid_command(self):
        cmd=replace(self.cmd,value=True)
        self.assertEqual(self.a.execute(cmd,b'x'*32).status,'invalid')
    def test_backend_failure_consumes_nonce(self):
        class Broken:
            def approve(self,*args,**kw): raise RuntimeError('failure')
        self.a=Admin(Broken(),{'ops':self.key},audience='lab',clock=self.clock)
        self.assertEqual(self.execute().status,'unavailable'); self.assertEqual(self.execute().status,'replay')
