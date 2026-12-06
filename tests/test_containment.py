import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.containment import Containment, Scope


class Clock:
    t = 0
    def __call__(self): return self.t


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.c = Containment(clock=self.clock, capacity=2, max_ttl=10,
                             protected_actors=('admin',), protected_assets=('recovery',))
        self.s = Scope('api', 'actor')

    def approve(self, scope=None, ttl=5):
        return self.c.approve(scope or self.s, ttl, approval_id='ticket-1')

    def test_default_clear(self): self.assertEqual(self.c.check(self.s).status, 'clear')
    def test_approval(self):
        r = self.approve(); self.assertEqual(self.c.check(self.s), r)
    def test_exact_scope(self):
        self.approve()
        for s in (Scope('other','actor'), Scope('api','other')):
            self.assertEqual(self.c.check(s).status, 'clear')
    def test_expiry(self):
        self.approve(); self.clock.t = 4
        self.assertEqual(self.c.check(self.s).status, 'contained')
        self.clock.t = 5
        self.assertEqual(self.c.check(self.s).status, 'clear')
    def test_protected_actor(self): self.assertEqual(self.approve(Scope('api','admin')).status, 'protected')
    def test_protected_asset(self): self.assertEqual(self.approve(Scope('recovery','actor')).status, 'protected')
    def test_duplicate_no_extension(self):
        r = self.approve(); self.clock.t = 4
        self.assertEqual(self.approve().status, 'already_active')
        self.assertEqual(self.c.check(self.s), r)
    def test_capacity_no_eviction(self):
        self.approve(); self.approve(Scope('api','b'))
        self.assertEqual(self.approve(Scope('api','c')).status, 'capacity')
        self.assertEqual(self.c.check(self.s).status, 'contained')
    def test_capacity_recovers(self):
        self.approve(); self.approve(Scope('api','b')); self.clock.t = 5
        self.assertEqual(self.approve(Scope('api','c')).status, 'contained')
    def test_invalid_ttl(self):
        for ttl in (0, -1, 11, True, 1.5):
            self.assertEqual(self.approve(ttl=ttl).status, 'invalid')
    def test_invalid_approval(self):
        self.assertEqual(self.c.approve(self.s, 5, approval_id='').status, 'invalid')
    def test_revoke(self):
        r = self.approve()
        self.assertEqual(self.c.revoke(self.s, revision=r.revision).status, 'revoked')
        self.assertEqual(self.c.check(self.s).status, 'clear')
    def test_stale_revoke(self):
        old = self.approve(); self.clock.t = 5; new = self.approve()
        self.assertNotEqual(old.revision, new.revision)
        self.assertEqual(self.c.revoke(self.s, revision=old.revision).status, 'not_current')
        self.assertEqual(self.c.check(self.s), new)
    def test_clock_error(self):
        r = self.approve(); self.clock.t = -1
        self.assertEqual(self.c.check(self.s).status, 'unavailable')
        self.assertEqual(self.approve().status, 'unavailable')
        self.assertEqual(self.c.revoke(self.s, revision=r.revision).status, 'revoked')
    def test_nonfinite_clock(self):
        self.clock.t = float('nan')
        self.assertEqual(self.approve().status, 'unavailable')
    def test_concurrent_approval(self):
        with ThreadPoolExecutor(max_workers=8) as p:
            rs = list(p.map(lambda _: self.approve(), range(40)))
        self.assertEqual(sum(r.status == 'contained' for r in rs), 1)
    def test_invalid_scope(self):
        for bad in ('', 'x'*129, '\n', None):
            with self.assertRaises(ValueError): Scope('api', bad)
        self.assertEqual(self.c.check(None).status, 'invalid')
    def test_invalid_configuration(self):
        for kw in ({'capacity':0}, {'capacity':4097}, {'max_ttl':3601}, {'protected_actors':('',)}):
            with self.assertRaises(ValueError): Containment(**kw)
