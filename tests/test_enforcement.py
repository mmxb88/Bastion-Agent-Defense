import unittest
from io import BytesIO
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator
from bastion.containment import Containment, Scope, Result
from bastion.enforcement import ContainmentGate
from bastion.engine import Engine, Policy
from bastion.middleware import BastionMiddleware


class Clock:
    t = 0
    def __call__(self): return self.t


class EnforcementTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.c = Containment(clock=self.clock, protected_actors=('admin',))
        self.calls = []
        def app(env, start):
            self.calls.append(env['REMOTE_USER'])
            start('200 OK', [('Content-Type', 'text/plain')])
            return [b'ok']
        self.app = app
        self.gate = ContainmentGate(app, self.c, asset='api')

    def request(self, actor='alice', app=None, **extra):
        env = {'wsgi.input': BytesIO(), 'REMOTE_ADDR': '127.0.0.1'}
        setup_testing_defaults(env)
        env["QUERY_STRING"] = ""
        if actor is not None:
            env['REMOTE_USER'] = actor
        env.update(extra)
        response = []
        def start(status, headers, exc_info=None):
            response.append((status, dict(headers)))
        output = validator(app or self.gate)(env, start)
        try:
            body = b''.join(output)
        finally:
            output.close()
        return response[0][0], response[0][1], body

    def approve(self, actor='alice', asset='api'):
        return self.c.approve(Scope(asset, actor), 5, approval_id='operator-ticket')

    def test_clear_passes(self):
        self.assertEqual(self.request()[0], '200 OK')
        self.assertEqual(self.calls, ['alice'])
    def test_contained_never_reaches_app(self):
        self.approve()
        self.assertEqual(self.request()[0], '403 Forbidden')
        self.assertEqual(self.calls, [])
    def test_other_actor_passes(self):
        self.approve()
        self.assertEqual(self.request('bob')[0], '200 OK')
    def test_other_asset_passes(self):
        self.approve(asset='other')
        self.assertEqual(self.request()[0], '200 OK')
    def test_expiry_restores_access(self):
        self.approve(); self.clock.t = 5
        self.assertEqual(self.request()[0], '200 OK')
    def test_revocation_restores_access(self):
        r = self.approve()
        self.c.revoke(Scope('api', 'alice'), revision=r.revision)
        self.assertEqual(self.request()[0], '200 OK')
    def test_missing_identity_denied(self):
        self.assertEqual(self.request(None)[0], '403 Forbidden')
        self.assertEqual(self.calls, [])
    def test_header_cannot_supply_identity(self):
        self.assertEqual(self.request(None, HTTP_REMOTE_USER='admin')[0], '403 Forbidden')
    def test_header_cannot_replace_identity(self):
        self.approve()
        self.assertEqual(self.request(HTTP_REMOTE_USER='admin', HTTP_X_FORWARDED_USER='admin')[0], '403 Forbidden')
    def test_header_cannot_replace_asset(self):
        self.approve()
        self.assertEqual(self.request(HTTP_X_ASSET='other')[0], '403 Forbidden')
    def test_invalid_identity_denied(self):
        for bad in ('', ' '*4, 'x'*129, '\n'):
            self.assertEqual(self.request(bad)[0], '403 Forbidden')
    def test_clock_failure_denies(self):
        self.approve(); self.clock.t = -1
        self.assertEqual(self.request()[0], '503 Service Unavailable')
        self.assertEqual(self.calls, [])
    def test_backend_exception_denies(self):
        class Broken:
            def check(self, scope): raise RuntimeError('private detail')
        status, _, body = self.request(app=ContainmentGate(self.app, Broken(), asset='api'))
        self.assertEqual(status, '503 Service Unavailable')
        self.assertNotIn(b'private detail', body)
    def test_unexpected_result_denies(self):
        class Broken:
            def check(self, scope): return Result('unknown')
        self.assertEqual(self.request(app=ContainmentGate(self.app, Broken(), asset='api'))[0], '503 Service Unavailable')
    def test_protected_actor_not_contained(self):
        self.assertEqual(self.approve('admin').status, 'protected')
        self.assertEqual(self.request('admin')[0], '200 OK')
    def test_rejection_not_cached(self):
        self.approve(); _, headers, body = self.request()
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(int(headers['Content-Length']), len(body))
    def test_invalid_asset_fails_configuration(self):
        with self.assertRaises(ValueError): ContainmentGate(self.app, self.c, asset='')
    def test_rate_limit_composition(self):
        gate = BastionMiddleware(self.gate, Engine(Policy(per_peer=1), self.clock))
        self.assertEqual(self.request(app=gate)[0], '200 OK')
        self.assertEqual(self.request(app=gate)[0], '429 Too Many Requests')
        self.assertEqual(self.calls, ['alice'])
