import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from bastion.watchdog import Watchdog, monitored_start
from bastion.startup import MAX_CONFIG
from bastion.integrity import seal
from bastion.durable import DurableContainment
from bastion.containment import Scope


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.data = b'config'
        self.calls = 0
        self.reads = 0
        def read(limit):
            self.reads += 1
            self.assertEqual(limit, MAX_CONFIG + 1)
            return self.data
        self.read = read
        def app(env, begin):
            self.calls += 1
            begin('200 OK', [])
            return [b'ok']
        self.app = app
        self.guard = Watchdog(app, read, authenticated_data=self.data)

    def request(self, guard=None, actor='alice'):
        status = []
        body = b''.join((guard or self.guard)({'REMOTE_ADDR':'local','REMOTE_USER':actor,'REQUEST_METHOD':'GET'}, lambda s,h: status.append((s,dict(h)))))
        return status[0][0], status[0][1], body

    def test_healthy(self):
        self.assertEqual(self.request()[0], '200 OK')
        self.assertEqual(self.calls, 1)
    def test_changed(self):
        self.data = b'changed'
        self.assertEqual(self.request()[0], '503 Service Unavailable')
        self.assertEqual(self.calls, 0)
        self.assertEqual(self.guard.inspect(), 'configuration_changed')
    def test_latched(self):
        self.data = b'changed'; self.guard.inspect(); self.data = b'config'
        self.assertEqual(self.request()[0], '503 Service Unavailable')
        self.assertEqual(self.reads, 1)
    def test_missing(self):
        def missing(limit): raise FileNotFoundError('private path')
        guard = Watchdog(self.app, missing, authenticated_data=self.data)
        status, headers, body = self.request(guard)
        self.assertEqual(status, '503 Service Unavailable')
        self.assertNotIn(b'private path', body)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(int(headers['Content-Length']), len(body))
    def test_invalid_type(self):
        self.data = 'config'
        self.assertEqual(self.guard.inspect(), 'configuration_invalid')
    def test_oversized(self):
        self.data = b'x'*(MAX_CONFIG+1)
        self.assertEqual(self.guard.inspect(), 'configuration_invalid')
    def test_every_request(self):
        self.request(); self.request()
        self.assertEqual(self.reads, 2)
    def test_concurrent_fault(self):
        self.data = b'changed'
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.request()[0], range(30)))
        self.assertEqual(set(results), {'503 Service Unavailable'})
        self.assertEqual(self.reads, 1)
        self.assertEqual(self.calls, 0)
    def test_bad_constructor(self):
        for data in (None, b'x'*(MAX_CONFIG+1)):
            with self.assertRaises(ValueError): Watchdog(self.app,self.read,authenticated_data=data)
        with self.assertRaises(ValueError): Watchdog(self.app,None,authenticated_data=b'config')

    def provision(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)/'state.db'
        cfg = dict(schema=1,asset='api',window=30,per_peer=5,global_limit=10,max_peers=8,capacity=2,max_ttl=30,protected_actors=[],protected_assets=[])
        self.data = json.dumps(cfg).encode()
        key = b'k'*32
        cp = seal(self.data,key,instance='lab',purpose='config',generation=2)
        backend = DurableContainment(path,instance='lab',capacity=2,max_ttl=30,initialize=True)
        return path,key,cp,backend

    def test_startup_integration(self):
        path,key,cp,backend = self.provision()
        backend.approve(Scope('api','alice'),30,approval_id='test')
        guard = monitored_start(self.app,self.read,cp,key,instance='lab',generation=2,database=path)
        self.assertEqual(self.request(guard)[0], '403 Forbidden')
        self.assertEqual(self.request(guard,'bob')[0], '200 OK')
        self.data += b' '
        self.assertEqual(self.request(guard,'bob')[0], '503 Service Unavailable')
    def test_startup_tampered(self):
        path,key,cp,_ = self.provision(); self.data += b' '
        with self.assertRaises(ValueError): monitored_start(self.app,self.read,cp,key,instance='lab',generation=2,database=path)
    def test_startup_reread_changed(self):
        path,key,cp,_ = self.provision()
        values = iter((self.data,self.data+b' '))
        with self.assertRaises(ValueError): monitored_start(self.app,lambda limit:next(values),cp,key,instance='lab',generation=2,database=path)
