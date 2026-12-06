import unittest
from bastion.correlation import Correlator, Event
from bastion.horizon import Horizon
from bastion.telemetry import Collector, Envelope, Telemetry, sign


class HorizonTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.h=Horizon(window=1000,min_span=300,capacity=8,clock=lambda:self.now)

    def event(self,t,asset='api',actor='alice',kind='auth_failure'):
        self.now=t
        return self.h.observe(Event(asset,actor,kind))

    def test_persistent(self):
        self.event(0); self.event(150)
        self.assertEqual(self.event(300,kind='access_denied').signals,('persistent_activity',))

    def test_cross_asset(self):
        self.event(0); self.event(150,asset='db')
        self.assertEqual(self.event(300,asset='db',kind='access_denied').signals,
                         ('persistent_activity','cross_asset_activity'))

    def test_single_kind(self):
        self.event(0); self.event(150,asset='db')
        self.assertEqual(self.event(300,asset='db').signals,())

    def test_short_burst(self):
        self.event(0); self.event(1,asset='db')
        self.assertEqual(self.event(2,kind='access_denied').signals,())

    def test_actor_separation(self):
        self.event(0); self.event(150,actor='bob')
        self.assertEqual(self.event(300,kind='access_denied').signals,())

    def test_expiry_boundary(self):
        self.event(0); self.event(800)
        self.assertEqual(self.event(1000,kind='access_denied').signals,())
        self.assertEqual(len(self.h._events),2)

    def test_capacity_and_recovery(self):
        for i in range(8): self.event(i)
        self.assertEqual(self.event(8).reason,'capacity')
        self.assertTrue(self.event(1000,actor='bob').accepted)

    def test_clock_rollback(self):
        self.event(5)
        self.assertEqual(self.event(4).reason,'clock_invalid')

    def test_invalid(self):
        self.assertFalse(self.h.observe(Event('api','alice','unknown')).accepted)
        with self.assertRaises(ValueError): Horizon(window=300,min_span=300)

    def telemetry(self, horizon=None):
        key=b'k'*32
        return Telemetry(Correlator(clock=lambda:self.now),
                         {'gate':Collector(key,frozenset({'api','db'}),frozenset({'auth_failure','access_denied'}))},
                         audience='lab',clock=lambda:self.now,horizon=horizon),key

    def test_authenticated_long_window(self):
        t,key=self.telemetry(self.h)
        for i,at,asset,kind in ((1,0,'api','auth_failure'),(2,150,'db','auth_failure'),(3,300,'db','access_denied')):
            self.now=at
            e=Envelope('gate','lab',str(i),at,Event(asset,'alice',kind))
            r=t.ingest(e,sign(e,key))
        self.assertEqual(r.observation.signals,())
        self.assertEqual(r.tier,'review')
        self.assertEqual(r.horizon.signals,('persistent_activity','cross_asset_activity'))

    def test_unauthorized_and_duplicate_not_counted(self):
        t,key=self.telemetry(self.h)
        e=Envelope('gate','lab','one',0,Event('api','alice','auth_failure'))
        self.assertEqual(t.ingest(e,b'x'*32).status,'unauthorized')
        self.assertEqual(len(self.h._events),0)
        self.assertEqual(t.ingest(e,sign(e,key)).status,'observed')
        self.assertEqual(t.ingest(e,sign(e,key)).status,'duplicate')
        self.assertEqual(len(self.h._events),1)

    def test_horizon_loss_visible(self):
        t,key=self.telemetry(self.h)
        for i in range(9):
            self.now=i
            e=Envelope('gate','lab',str(i),i,Event('api','alice','auth_failure'))
            r=t.ingest(e,sign(e,key))
        self.assertEqual(r.status,'observed')
        self.assertEqual(r.tier,'visibility_degraded')
        self.assertEqual(r.horizon.reason,'capacity')
