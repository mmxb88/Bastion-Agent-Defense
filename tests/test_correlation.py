import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Config, Correlator, Event

class Clock:
    t = 0
    def __call__(self): return self.t

class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.c = Correlator(Config(window=10, max_events=12, distributed_actors=3, distributed_events=6), self.clock)
    def event(self, actor='a', kind='auth_failure', asset='api'):
        return self.c.observe(Event(asset, actor, kind))
    def test_normal(self): self.assertEqual(self.event().signals, ())
    def test_distributed(self):
        for i in range(5): self.assertEqual(self.event(str(i%3)).signals, ())
        self.assertIn('distributed_activity', self.event('2').signals)
    def test_single_actor_not_distributed(self):
        for _ in range(10): self.assertNotIn('distributed_activity', self.event().signals)
    def test_multistage(self):
        self.event(kind='auth_failure'); self.event(kind='access_denied')
        self.assertIn('multi_stage_activity', self.event(kind='integrity_alert').signals)
    def test_decoy(self): self.assertIn('decoy_contact', self.event(kind='decoy_access').signals)
    def test_asset_isolation(self):
        for i in range(10): self.assertEqual(self.event(str(i),asset=str(i)).signals, ())
    def test_expire_boundary(self):
        for _ in range(5): self.event()
        self.clock.t=10
        self.assertEqual(self.event().events,1)
    def test_partial_expire(self):
        self.event('a'); self.clock.t=5; self.event('b')
        self.clock.t=10
        r=self.event('b'); self.assertEqual((r.events,r.actors),(2,1))
    def test_kind_expire(self):
        self.event(kind='auth_failure'); self.clock.t=5; self.event(kind='access_denied')
        self.clock.t=10; self.assertEqual(self.event(kind='integrity_alert').kinds,2)
    def test_capacity(self):
        for i in range(12): self.event(asset=str(i))
        r=self.event(); self.assertFalse(r.accepted); self.assertIn('visibility_degraded',r.signals)
        self.assertEqual(len(self.c._assets),12)
    def test_capacity_recovery(self):
        for _ in range(12): self.event()
        self.clock.t=10; self.assertTrue(self.event().accepted)
    def test_invalid(self):
        for e in (None, Event('', 'a','auth_failure'), Event('a','b','other'), Event('a','x'*129,'auth_failure'), Event('a','b',[]), Event('a','\n','auth_failure')):
            self.assertFalse(self.c.observe(e).accepted)
        self.assertEqual(len(self.c._events),0)
    def test_clock_rollback(self):
        self.event(); self.clock.t=-1; self.assertEqual(self.event().reason,'clock_invalid')
    def test_nonfinite_clock(self):
        self.clock.t=float('nan'); self.assertEqual(self.event().reason,'clock_invalid')
    def test_invalid_config(self):
        for kw in ({'window':False},{'max_events':True},{'distinct_kinds':6},{'distributed_actors':1},{'max_events':1}):
            with self.assertRaises(ValueError): Config(**kw)
    def test_concurrent_bounded(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            rs=list(pool.map(lambda i:self.event(str(i)),range(100)))
        self.assertEqual(sum(r.accepted for r in rs),12)
        self.assertEqual(len(self.c._events),12)
    def test_no_stale_assets(self):
        self.event(asset='old'); self.clock.t=10; self.event(asset='new')
        self.assertEqual(set(self.c._assets),{'new'})
    def test_repeated_actor_count(self):
        self.event(); self.event(); self.assertEqual(self.event().actors,1)
