import unittest
from threading import Event, Thread
from bastion.health import HealthEndpoint, _tag
from bastion.health_guard import HealthAdmission, freshness_headers


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.key = b'k'*32
        self.calls = 0
        def ready():
            self.calls += 1
            return True
        self.endpoint = HealthEndpoint(ready, self.key, instance='lab')
        self.guard = HealthAdmission(self.endpoint, self.key, instance='lab', capacity=2, clock=lambda:self.now)

    def env(self, nonce='a'*64, stamp=100):
        e = {'REMOTE_ADDR':'127.0.0.1','REQUEST_METHOD':'GET','PATH_INFO':'/healthz','HTTP_X_BASTION_NONCE':nonce,'HTTP_X_BASTION_AUTH':_tag(self.key,'lab',nonce,'request')}
        e.update({'HTTP_'+k.upper().replace('-','_'):v for k,v in freshness_headers(self.key,'lab',nonce,stamp).items()})
        return e

    def request(self, env=None):
        result = []
        self.guard(self.env() if env is None else env, lambda s,h:result.append(s))
        return result[0]

    def test_valid(self): self.assertEqual(self.request(),'204 No Content')
    def test_replay(self):
        self.request(); self.assertEqual(self.request(),'403 Forbidden'); self.assertEqual(self.calls,1)
    def test_expired(self):
        self.now=110; self.assertEqual(self.request(),'403 Forbidden'); self.assertEqual(self.calls,0)
    def test_future(self): self.assertEqual(self.request(self.env(stamp=101)),'403 Forbidden')
    def test_tamper(self):
        e=self.env(); e['HTTP_X_BASTION_ISSUED']='99'; self.assertEqual(self.request(e),'403 Forbidden')
    def test_missing(self):
        e=self.env(); del e['HTTP_X_BASTION_FRESH']; self.assertEqual(self.request(e),'403 Forbidden')
    def test_capacity(self):
        self.request(); self.request(self.env('b'*64)); self.assertEqual(self.request(self.env('c'*64)),'503 Service Unavailable')
        self.assertEqual(self.calls,2); self.assertEqual(len(self.guard.seen),2)
        self.now=110; self.assertEqual(self.request(self.env('c'*64,110)),'204 No Content')
    def test_clock_rollback(self):
        self.request(); self.now=99; self.assertEqual(self.request(self.env('b'*64,99)),'503 Service Unavailable')
    def test_parallel_bound(self):
        entered, release = Event(), Event()
        def ready():
            entered.set(); return release.wait(3)
        self.guard.endpoint=HealthEndpoint(ready,self.key,instance='lab')
        results=[]
        t=Thread(target=lambda:results.append(self.request())); t.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.request(self.env('b'*64)),'503 Service Unavailable')
        finally:
            release.set(); t.join(3)
        self.assertEqual(results,['204 No Content'])
        self.assertEqual(self.request(self.env('b'*64)),'204 No Content')
    def test_bad_config(self):
        for kw in ({'parallel':0},{'window':61},{'capacity':True}):
            with self.assertRaises(ValueError): HealthAdmission(self.endpoint,self.key,instance='lab',**kw)
