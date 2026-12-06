import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.engine import Engine, Policy
from bastion.middleware import BastionMiddleware

class Clock:
    t = 0.0
    def __call__(self): return self.t

class Tests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.e = Engine(Policy(window=10, per_peer=2, global_limit=4, max_peers=2), self.clock)
    def test_allow(self): self.assertTrue(self.e.decide('a', 'GET').allow)
    def test_peer_limit(self):
        for _ in range(2): self.assertTrue(self.e.decide('a','GET').allow)
        self.assertEqual(self.e.decide('a','GET').reason, 'peer_rate_limit')
    def test_global_limit(self):
        for p in ('a','a','b','b'): self.assertTrue(self.e.decide(p,'GET').allow)
        self.assertEqual(self.e.decide('c','GET').reason,'global_rate_limit')
    def test_capacity(self):
        for p in ('a','b'): self.e.decide(p,'GET')
        self.assertEqual(self.e.decide('c','GET').reason,'peer_capacity')
    def test_expiry(self):
        for p in ('a','a','b','b'): self.e.decide(p,'GET')
        self.clock.t=10
        self.assertTrue(self.e.decide('c','GET').allow)
    def test_method(self): self.assertEqual(self.e.decide('a','trace').status,405)
    def test_missing_peer(self): self.assertEqual(self.e.decide(None,'GET').status,400)
    def test_missing_method(self): self.assertEqual(self.e.decide('a',None).status,400)
    def test_rollback_clock(self):
        self.e.decide('a','GET'); self.clock.t=-1
        self.assertEqual(self.e.decide('a','GET').status,503)
    def test_invalid_policy(self):
        for kw in ({'window':0},{'window':float('nan')},{'max_peers':0},{'per_peer':True}):
            with self.assertRaises(ValueError): Policy(**kw)
    def test_concurrent(self):
        e=Engine(Policy(per_peer=7,global_limit=100),self.clock)
        with ThreadPoolExecutor(max_workers=8) as pool:
            decisions=list(pool.map(lambda _: e.decide('a','GET'),range(50)))
        self.assertEqual(sum(d.allow for d in decisions),7)
    def test_middleware(self):
        called=[]
        def app(env,start):
            called.append(1); start('200 OK',[]); return [b'ok']
        m=BastionMiddleware(app,self.e); statuses=[]
        start=lambda status,headers: statuses.append(status)
        for i in range(3):
            m({'REMOTE_ADDR':'a','REQUEST_METHOD':'GET','HTTP_X_FORWARDED_FOR':str(i)},start)
        self.assertEqual(len(called),2)
        self.assertEqual(statuses[-1],'429 Too Many Requests')
    def test_bounded_state(self):
        for i in range(100): self.e.decide(str(i),'GET')
        self.assertLessEqual(len(self.e._peers),2)
        self.assertLessEqual(len(self.e._global),4)
    def test_recent_peer_not_evicted(self):
        self.e.decide('a','GET'); self.clock.t=5; self.e.decide('b','GET')
        self.clock.t=10; self.assertTrue(self.e.decide('c','GET').allow)
        self.assertIn('b',self.e._peers)
