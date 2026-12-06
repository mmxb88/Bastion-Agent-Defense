"""Real HTTP integration on ephemeral IPv4 loopback; synthetic identities only."""
import http.client
import json
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from socketserver import ThreadingMixIn
from threading import Thread, Lock
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.containment import Scope
from bastion.durable import DurableContainment
from bastion.integrity import seal
from bastion.watchdog import monitored_start
from bastion.replay import ReplayStore


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = False


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass


class HTTPTests(unittest.TestCase):
    per_peer = 8
    global_limit = 32
    config_extra = {}
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'state.db'
        self.backend = DurableContainment(self.path, instance='lab', capacity=8, max_ttl=30, protected_actors=('root',), initialize=True)
        self.tokens = {name: secrets.token_hex(32) for name in ('alice', 'bob', 'root')}
        self.data = json.dumps(dict(dict(schema=1, asset='api', window=60, per_peer=self.per_peer, global_limit=self.global_limit, max_peers=8, capacity=8, max_ttl=30, protected_actors=['root'], protected_assets=[]), **getattr(self, 'config_extra', {}))).encode()
        key = secrets.token_bytes(32)
        cp = seal(self.data, key, instance='lab', purpose='config', generation=1)
        self.calls = 0
        lock = Lock()
        def app(env, begin):
            with lock:
                self.calls += 1
            hook = getattr(self, 'application_hook', None)
            if hook is not None:
                hook(env)
            body = b'ok'
            begin('200 OK', [('Content-Type','text/plain'), ('Content-Length',str(len(body)))])
            return [body]
        protected = monitored_start(app, lambda limit: self.data[:limit], cp, key, instance='lab', generation=1, database=self.path, denial_collector=getattr(self, 'denial_collector', None))
        def identity(env, begin):
            env.pop('REMOTE_USER', None)
            supplied = env.get('HTTP_AUTHORIZATION', '')
            for name, token in self.tokens.items():
                if secrets.compare_digest(supplied.encode('utf-8'), ('Bearer '+token).encode('ascii')):
                    env['REMOTE_USER'] = name
            return protected(env, begin)
        server = make_server('127.0.0.1', 0, identity, server_class=Server, handler_class=QuietHandler)
        self.port = server.server_port
        self.addCleanup(server.server_close)
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval':0.01})
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        self.key = secrets.token_bytes(32)
        store = ReplayStore(self.path.parent/'replay.db', audience='lab', initialize=True)
        self.admin = Admin(self.backend, {'ops': Credential(self.key, frozenset({'api'}), frozenset({'approve','revoke'}))}, audience='lab', clock=lambda:100, replay_store=store)

    def request(self, actor='alice', method='GET', **extra):
        headers = dict(extra)
        if actor is not None:
            headers['Authorization'] = 'Bearer '+self.tokens[actor]
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)
        try:
            conn.request(method, '/', headers=headers)
            with conn.getresponse() as response:
                return response.status, response.read()
        finally:
            conn.close()

    def command(self, actor='alice', operation='approve', value=30):
        cmd = Command('ops','lab',secrets.token_hex(16),operation,Scope('api',actor),100,120,value)
        return self.admin.execute(cmd,authenticate(cmd,self.key))

    def test_real_http(self):
        self.assertEqual(self.request(), (200,b'ok'))
        self.assertEqual(self.calls,1)

    def test_missing_identity(self):
        self.assertEqual(self.request(None)[0],403)
        self.assertEqual(self.calls,0)

    def test_spoofed_header(self):
        self.assertEqual(self.request(None, **{'Remote-User':'root','X-Forwarded-User':'root'})[0],403)
        self.assertEqual(self.calls,0)

    def test_containment_and_revocation(self):
        r=self.command(); self.assertEqual(r.status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertEqual(self.command(operation='revoke',value=r.revision).status,'revoked')
        self.assertEqual(self.request()[0],200)
        self.assertEqual(self.calls,2)

    def test_protected_identity(self):
        self.assertEqual(self.command('root').status,'protected')
        self.assertEqual(self.request('root')[0],200)

    def test_rate_concurrent(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses=list(pool.map(lambda _:self.request()[0],range(16)))
        self.assertEqual(statuses.count(200),8)
        self.assertEqual(statuses.count(429),8)
        self.assertEqual(self.calls,8)

    def test_config_tamper(self):
        self.assertEqual(self.request()[0],200)
        original=self.data; self.data+=b' '
        self.assertEqual(self.request()[0],503)
        self.data=original
        self.assertEqual(self.request()[0],503)
        self.assertEqual(self.calls,1)

    def test_missing_database(self):
        self.path.unlink()
        self.assertEqual(self.request()[0],503)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.calls,0)
