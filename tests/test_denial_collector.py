import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Correlator
from bastion.denial_collector import DenialCollector
from bastion.telemetry import Collector, Telemetry
import test_http_lab as fixture


class DenialHTTPTests(unittest.TestCase):
    per_peer = 64
    global_limit = 64
    request = fixture.HTTPTests.request
    command = fixture.HTTPTests.command

    def setUp(self):
        self.correlator = Correlator()
        key = b'k' * 32
        self.telemetry = Telemetry(self.correlator, {'gate': Collector(key, frozenset({'api'}), frozenset({'access_denied'}))}, audience='lab', per_collector=4)
        self.denial_collector = DenialCollector(self.telemetry, key, collector='gate', audience='lab')
        fixture.HTTPTests.setUp(self)

    def test_real_denial(self):
        self.assertEqual(self.command().status, 'contained')
        self.assertEqual(self.request()[0], 403)
        self.assertEqual(self.denial_collector.snapshot()['observed'], 1)
        event = self.correlator._events[0][1]
        self.assertEqual((event.asset, event.actor, event.kind), ('api', 'alice', 'access_denied'))

    def test_no_fabricated_identity(self):
        self.assertEqual(self.request(None, **{'Remote-User':'alice'})[0], 403)
        self.assertEqual(self.request('bob')[0], 200)
        self.assertEqual(self.denial_collector.snapshot()['observed'], 0)

    def test_capacity_loss_visible(self):
        self.assertEqual(self.command().status, 'contained')
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.request()[0], range(8)))
        self.assertEqual(results, [403] * 8)
        self.assertEqual(self.denial_collector.snapshot(), dict(observed=4, lost=4, review=0, urgent_review=0))
        self.assertEqual(self.calls, 0)

    def test_failure_keeps_denial(self):
        self.assertEqual(self.command().status, 'contained')
        def broken(*args): raise RuntimeError('collector offline')
        self.telemetry.ingest = broken
        self.assertEqual(self.request()[0], 403)
        self.assertEqual(self.denial_collector.snapshot()['lost'], 1)
        self.assertEqual(self.request('bob')[0], 200)

    def test_backend_unavailable_not_mislabeled(self):
        self.path.unlink()
        self.assertEqual(self.request()[0], 503)
        self.assertEqual(self.denial_collector.snapshot()['observed'], 0)

    def test_revocation(self):
        r = self.command()
        self.assertEqual(self.request()[0], 403)
        self.assertEqual(self.command(operation='revoke', value=r.revision).status, 'revoked')
        self.assertEqual(self.request()[0], 200)
        self.assertEqual(self.denial_collector.snapshot()['observed'], 1)
