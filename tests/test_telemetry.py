import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from bastion.correlation import Config, Correlator, Event
from bastion.telemetry import Collector, Envelope, Telemetry, sign


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.key = b'k' * 32
        self.credential = Collector(self.key, frozenset({'api'}), frozenset({'auth_failure', 'decoy_access'}))
        self.c = Correlator(Config(max_events=10, distributed_events=10), clock=lambda:self.now)
        self.t = Telemetry(self.c, {'a':self.credential, 'b':self.credential}, audience='lab', per_collector=2, clock=lambda:self.now)
        self.e = Envelope('a', 'lab', 'id1', 100, Event('api','alice','auth_failure'))

    def ingest(self, e=None, tag=None):
        e = self.e if e is None else e
        return self.t.ingest(e, sign(e,self.key) if tag is None else tag)

    def test_valid(self):
        r = self.ingest(); self.assertEqual((r.status,r.tier,r.observation.events),('observed','routine',1))
    def test_forgery(self):
        self.assertEqual(self.ingest(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(len(self.c._events),0)
    def test_tamper(self):
        for e in (replace(self.e,issued=99),replace(self.e,event_id='other'),replace(self.e,event=Event('api','bob','auth_failure'))):
            self.assertEqual(self.ingest(e,sign(self.e,self.key)).status,'unauthorized')
    def test_permissions(self):
        for e in (replace(self.e,audience='other'),replace(self.e,collector='unknown'),replace(self.e,event=Event('other','alice','auth_failure')),replace(self.e,event=Event('api','alice','egress_denied'))):
            self.assertEqual(self.ingest(e).status,'unauthorized')
    def test_duplicate(self):
        self.ingest(); self.assertEqual(self.ingest().status,'duplicate'); self.assertEqual(len(self.c._events),1)
    def test_freshness(self):
        self.assertEqual(self.ingest(replace(self.e,issued=101)).status,'stale_or_future')
        self.now=130; self.assertEqual(self.ingest().status,'stale_or_future')
    def test_collector_isolation(self):
        self.ingest(); self.ingest(replace(self.e,event_id='id2'))
        r=self.ingest(replace(self.e,event_id='id3')); self.assertEqual((r.status,r.tier),('collector_capacity','visibility_degraded'))
        self.assertEqual(self.ingest(replace(self.e,collector='b')).status,'observed')
    def test_expiration_recovers(self):
        self.ingest(); self.ingest(replace(self.e,event_id='id2')); self.now=130
        self.assertEqual(self.ingest(replace(self.e,event_id='id3',issued=130)).status,'observed')
    def test_rollback(self):
        self.ingest(); self.now=99
        self.assertEqual(self.ingest(replace(self.e,event_id='id2',issued=99)).tier,'visibility_degraded')
    def test_concurrent(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses=list(pool.map(lambda _:self.ingest().status,range(40)))
        self.assertEqual(statuses.count('observed'),1); self.assertEqual(statuses.count('duplicate'),39)
    def test_decoy(self):
        self.assertEqual(self.ingest(replace(self.e,event=Event('api','alice','decoy_access'))).tier,'urgent_review')
    def test_invalid(self):
        self.assertEqual(self.t.ingest(replace(self.e,issued=True),b'x'*32).status,'invalid')
        self.assertEqual(self.t.ingest(None,b'x'*32).status,'invalid')
        with self.assertRaises(ValueError): Collector(b'x',self.credential.assets,self.credential.kinds)
        self.assertNotIn(repr(self.key),repr(self.credential))
    def test_correlation_capacity(self):
        for _ in range(10): self.c.observe(self.e.event)
        r=self.ingest(); self.assertEqual((r.status,r.tier),('correlation_rejected','visibility_degraded'))
        self.assertEqual(self.ingest().status,'duplicate')
