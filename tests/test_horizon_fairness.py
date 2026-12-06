import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Correlator, Event
from bastion.denial_collector import DenialCollector
from bastion.horizon import Horizon
from bastion.telemetry import Collector, Telemetry
from bastion.visibility import VisibilityMonitor
import test_denial_collector as fixture


class FairnessTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.h=Horizon(window=1000,min_span=300,capacity=8,per_actor=3,clock=lambda:self.now)

    def event(self, actor='alice', kind='auth_failure'):
        return self.h.observe(Event('api',actor,kind))

    def test_actor_budget(self):
        for _ in range(3): self.assertTrue(self.event().accepted)
        for _ in range(20): self.assertEqual(self.event().reason,'actor_capacity')
        self.assertTrue(self.event('bob').accepted)
        self.assertEqual(len(self.h._events),4)

    def test_expiry_releases_actor_budget(self):
        for _ in range(3): self.event()
        self.now=1000
        self.assertTrue(self.event().accepted)
        self.assertEqual(len(self.h._events),1)

    def test_concurrent_budget(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.event(),range(40)))
        self.assertEqual(sum(r.accepted for r in results),3)

    def test_multiple_actors_can_still_fill_global_budget(self):
        for i in range(8): self.assertTrue(self.event(str(i)).accepted)
        self.assertEqual(self.event('other').reason,'capacity')

    def test_invalid_actor_limit(self):
        for n in (0,2,9,True):
            with self.assertRaises(ValueError): Horizon(capacity=8,per_actor=n)

    def test_persistent_signal_retained(self):
        self.event()
        self.now=150
        self.event()
        self.now=300
        self.assertEqual(self.event(kind='access_denied').signals,('persistent_activity',))

    def test_preserve_urgent_review_and_report_loss(self):
        key=b'k'*32
        t=Telemetry(Correlator(clock=lambda:self.now),
                    {'gate':Collector(key,frozenset({'api'}),frozenset({'access_denied','decoy_access'}))},
                    audience='lab',clock=lambda:self.now,horizon=self.h)
        from bastion.telemetry import Envelope, sign
        for i in range(3):
            e=Envelope('gate','lab',str(i),0,Event('api','alice','access_denied'))
            self.assertEqual(t.ingest(e,sign(e,key)).status,'observed')
        e=Envelope('gate','lab','decoy',0,Event('api','alice','decoy_access'))
        r=t.ingest(e,sign(e,key))
        self.assertEqual(r.tier,'urgent_review')
        self.assertEqual(r.horizon.reason,'actor_capacity')

    def test_visibility_latches_horizon_loss(self):
        monitor=VisibilityMonitor()
        q=dict(enqueued=0,dropped=0,completed=0,worker_errors=0,pending=0,active=0,closed=False,worker_alive=True)
        s=dict(observed=4,lost=0,review=0,urgent_review=0,horizon_lost=1)
        self.assertIn('horizon_loss',monitor.sample(q,s).reasons)
        s.pop('horizon_lost')
        self.assertIn('counter_reset',monitor.sample(q,s).reasons)

    def test_invalid_loss_counter(self):
        q=dict(enqueued=0,dropped=0,completed=0,worker_errors=0,pending=0,active=0,closed=False,worker_alive=True)
        s=dict(observed=0,lost=0,review=0,urgent_review=0,horizon_lost=True)
        self.assertEqual(VisibilityMonitor().sample(q,s).status,'degraded')


class FairnessHTTPTests(unittest.TestCase):
    per_peer=64
    global_limit=64
    request=fixture.DenialHTTPTests.request
    command=fixture.DenialHTTPTests.command

    def setUp(self):
        key=b'k'*32
        self.h=Horizon(capacity=8,per_actor=3)
        self.correlator=Correlator()
        self.telemetry=Telemetry(self.correlator,{'gate':Collector(key,frozenset({'api'}),frozenset({'access_denied'}))},audience='lab',horizon=self.h)
        self.denial_collector=DenialCollector(self.telemetry,key,collector='gate',audience='lab')
        fixture.fixture.HTTPTests.setUp(self)

    def test_horizon_loss_visible_on_http(self):
        self.assertEqual(self.command().status,'contained')
        for _ in range(5): self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertEqual(self.denial_collector.snapshot(),dict(observed=5,lost=0,review=0,urgent_review=0,horizon_lost=2))
        self.assertEqual(len(self.h._events),3)
