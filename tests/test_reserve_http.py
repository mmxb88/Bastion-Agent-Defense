"""Authenticated schema 3, real loopback HTTP with held application work."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock
import test_http_lab as fixture
import test_startup as config_fixture


class ReserveHTTPTests(unittest.TestCase):
    per_peer = 64
    global_limit = 128
    config_extra = dict(schema=3, per_actor=32, max_actors=8,
                        max_inflight=3, reserved_inflight=1, reserve_actors=['root'])
    setUp = fixture.HTTPTests.setUp
    request = fixture.HTTPTests.request
    command = fixture.HTTPTests.command

    def held(self, check):
        entered, release = Event(), Event()
        lock = Lock()
        count = 0
        def hook(env):
            nonlocal count
            if env['REMOTE_USER'] != 'alice':
                return
            with lock:
                count += 1
                if count == 2:
                    entered.set()
            if not release.wait(2):
                raise RuntimeError('test release timeout')
        self.application_hook = hook
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.request, 'alice') for _ in range(2)]
            try:
                self.assertTrue(entered.wait(2))
                check()
            finally:
                release.set()
            self.assertEqual([j.result()[0] for j in jobs], [200, 200])
        self.assertEqual(self.request('bob')[0], 200)

    def test_reserved_access(self):
        def check():
            self.assertEqual(self.request('bob')[0], 503)
            self.assertEqual(self.request('root')[0], 200)
        self.held(check)

    def test_spoof_cannot_use_reserve(self):
        def check():
            self.assertEqual(self.request('bob', **{'Remote-User':'root'})[0], 503)
            self.assertEqual(self.request(None, **{'Remote-User':'root'})[0], 403)
        self.held(check)

    def test_containment_still_applies(self):
        self.assertEqual(self.command('bob').status, 'contained')
        self.assertEqual(self.request('bob')[0], 403)
        self.assertEqual(self.calls, 0)

    def test_watchdog_still_applies(self):
        self.data += b' '
        self.assertEqual(self.request('root')[0], 503)
        self.assertEqual(self.calls, 0)


class ReserveConfigTests(unittest.TestCase):
    setUp = config_fixture.StartupTests.setUp
    inputs = config_fixture.StartupTests.inputs
    check = config_fixture.StartupTests.check

    def test_schema_three(self):
        settings = self.check(schema=3, per_actor=1, max_actors=8,
                              max_inflight=3, reserved_inflight=1, reserve_actors=['root'])
        self.assertEqual(settings.concurrency, (3, 1, ('root',)))

    def test_invalid_reserve(self):
        base = dict(schema=3, per_actor=1, max_actors=8,
                    max_inflight=3, reserved_inflight=1, reserve_actors=['root'])
        for change in (dict(reserved_inflight=3), dict(max_inflight=True),
                       dict(reserve_actors=[]), dict(reserve_actors=['root','root']),
                       dict(reserved_inflight=0), dict(max_inflight=1025)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(**dict(base, **change))

    def test_legacy_rejects_reserve(self):
        with self.assertRaises(ValueError):
            self.check(max_inflight=3, reserved_inflight=1, reserve_actors=['root'])
