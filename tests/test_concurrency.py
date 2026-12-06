import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.concurrency import ConcurrencyGate
from bastion.containment import Containment, Scope
from bastion.enforcement import ContainmentGate


class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.gate = ConcurrencyGate(self.app, total=3, reserve=1, trusted=('ops',))

    @staticmethod
    def app(env, begin):
        begin('200 OK', [('Content-Type', 'text/plain')])
        return iter([b'ok'])

    def request(self, actor='alice', gate=None, **extra):
        statuses = []
        env = dict(REMOTE_USER=actor, **extra)
        response = (gate or self.gate)(env, lambda s,h:statuses.append(s))
        self.addCleanup(getattr(response, 'close', lambda:None))
        return statuses[0], response

    def test_reserve(self):
        self.request(); self.request('bob')
        self.assertEqual(self.request('carol')[0], '503 Service Unavailable')
        self.assertEqual(self.request('ops')[0], '200 OK')
        self.assertEqual(self.request('ops')[0], '503 Service Unavailable')

    def test_close_releases(self):
        _, r = self.request(); self.request(); r.close(); r.close()
        self.assertEqual(self.request()[0], '200 OK')
        self.assertEqual(self.request()[0], '503 Service Unavailable')

    def test_exhaustion_releases(self):
        _, r = self.request(); self.request(); self.assertEqual(list(r), [b'ok'])
        self.assertEqual(self.request()[0], '200 OK')

    def test_spoofed_header(self):
        self.request(); self.request()
        self.assertEqual(self.request(HTTP_REMOTE_USER='ops')[0], '503 Service Unavailable')
        self.assertEqual(self.request(None, HTTP_REMOTE_USER='ops')[0], '403 Forbidden')

    def test_application_exception(self):
        def broken(e,b): raise RuntimeError('app')
        g = ConcurrencyGate(broken,total=1,reserve=0)
        for _ in range(2):
            with self.assertRaises(RuntimeError): self.request(gate=g)
        self.assertEqual(g._active,0)

    def test_iteration_exception(self):
        def app(e,b):
            b('200 OK',[])
            def stream(): raise RuntimeError('stream'); yield b''
            return stream()
        g=ConcurrencyGate(app,total=1,reserve=0)
        _, r=self.request(gate=g)
        with self.assertRaises(RuntimeError): next(r)
        self.assertEqual(g._active,0)

    def test_close_exception(self):
        class Body:
            def __iter__(self): return iter([b'ok'])
            def close(self): raise RuntimeError('close')
        def app(e,b): b('200 OK',[]); return Body()
        g=ConcurrencyGate(app,total=1,reserve=0)
        _,r=self.request(gate=g)
        with self.assertRaises(RuntimeError): r.close()
        self.assertEqual(g._active,0)

    def test_concurrent_capacity(self):
        def one(i):
            statuses=[]
            r=self.gate({'REMOTE_USER':'actor'+str(i)},lambda s,h:statuses.append(s))
            return statuses[0],r
        with ThreadPoolExecutor(max_workers=8) as pool:
            rs=list(pool.map(one,range(40)))
        try:
            self.assertEqual(sum(s=='200 OK' for s,r in rs),2)
            self.assertEqual(self.request('ops')[0],'200 OK')
        finally:
            for _,r in rs:
                if hasattr(r,'close'): r.close()

    def test_containment_precedes_reserve(self):
        c=Containment(); c.approve(Scope('api','ops'),10,approval_id='lab')
        g=ContainmentGate(self.gate,c,asset='api')
        self.assertEqual(self.request('ops',gate=g)[0],'403 Forbidden')
        self.assertEqual(self.gate._active,0)

    def test_invalid_config(self):
        for kw in (dict(total=0,reserve=0),dict(total=2,reserve=2),dict(total=True,reserve=0),dict(total=2,reserve=1,trusted='ops')):
            with self.assertRaises(ValueError): ConcurrencyGate(self.app,**kw)
