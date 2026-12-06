"""Designed scenario characterization, not an independent efficacy estimate."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Correlator, Event
from bastion.horizon import Horizon
from bastion.telemetry import Collector, Envelope, Telemetry, sign

# Three or more spaced observations, two kinds, three distinct actors.
# Labels describe hypothetical context not available to the detector.
def events(rows):
    return [(t,Event(asset,actor,kind)) for t,asset,actor,kind in rows]

PATTERN=events([(0,'api','a','auth_failure'),(150,'api','b','auth_failure'),(300,'api','c','access_denied')])
CASES=(
    ('hostile_distributed',True,PATTERN),
    ('hostile_distributed_integrity',True,events([(0,'db','a','access_denied'),(200,'db','b','access_denied'),(400,'db','c','integrity_alert')])),
    ('hostile_single_actor',True,events([(0,'api','a','auth_failure'),(150,'api','a','auth_failure'),(300,'api','a','access_denied')])),
    ('hostile_single_kind',True,events([(0,'api','a','access_denied'),(150,'api','b','access_denied'),(300,'api','c','access_denied')])),
    ('benign_maintenance',False,PATTERN),
    ('benign_shared_outage',False,events([(0,'api','a','auth_failure'),(150,'api','b','auth_failure'),(300,'api','c','auth_failure')])),
    ('benign_separate_assets',False,events([(0,'api','a','auth_failure'),(150,'db','b','auth_failure'),(300,'mail','c','access_denied')])),
    ('benign_short_burst',False,events([(0,'api','a','auth_failure'),(1,'api','b','auth_failure'),(2,'api','c','access_denied')])),
)


def characterize(enabled):
    rows=[]
    for name,hostile,stream in CASES:
        now=0
        h=Horizon(clock=lambda:now,distributed_actors=3 if enabled else None)
        flagged=False
        for now,event in stream:
            flagged |= bool(h.observe(event).signals)
        rows.append((name,hostile,flagged))
    return rows


def confusion(rows):
    return tuple(sum(label==a and flag==b for _,label,flag in rows)
                 for a,b in ((True,True),(False,True),(False,False),(True,False)))


class DistributedTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.h=Horizon(window=1000,min_span=300,capacity=8,per_asset=4,distributed_actors=3,clock=lambda:self.now)

    def event(self,t,actor,asset='api',kind='auth_failure'):
        self.now=t
        return self.h.observe(Event(asset,actor,kind))

    def test_distributed(self):
        self.event(0,'a'); self.event(150,'b')
        self.assertEqual(self.event(300,'c',kind='access_denied').signals,('persistent_distributed_activity',))

    def test_separate_assets(self):
        self.event(0,'a'); self.event(150,'b','db')
        self.assertEqual(self.event(300,'c','db','access_denied').signals,())

    def test_asset_budget(self):
        for i in range(4): self.assertTrue(self.event(0,str(i)).accepted)
        self.assertEqual(self.event(0,'other').reason,'asset_capacity')
        self.assertTrue(self.event(0,'other','db').accepted)
        self.assertEqual(len(self.h._events),5)

    def test_expiry(self):
        for i in range(4): self.event(0,str(i))
        self.assertTrue(self.event(1000,'new').accepted)
        self.assertEqual(len(self.h._assets['api']),1)

    def test_concurrent_asset_budget(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda i:self.h.observe(Event('api',str(i),'access_denied')),range(40)))
        self.assertEqual(sum(r.accepted for r in results),4)

    def test_invalid_config(self):
        for opts in (dict(per_asset=2),dict(per_asset=True),dict(distributed_actors=1),dict(per_asset=3,distributed_actors=4)):
            with self.assertRaises(ValueError): Horizon(capacity=8,**opts)

    def test_authenticated_integration(self):
        keys={'one':b'a'*32,'two':b'b'*32}
        t=Telemetry(Correlator(clock=lambda:self.now),
                    {name:Collector(key,frozenset({'api'}),frozenset({'auth_failure','access_denied'})) for name,key in keys.items()},
                    audience='lab',clock=lambda:self.now,horizon=self.h)
        for i,(at,event) in enumerate(PATTERN):
            self.now=at
            name='one' if i%2==0 else 'two'
            e=Envelope(name,'lab',str(i),at,event)
            r=t.ingest(e,sign(e,keys[name]))
            self.assertEqual(r.status,'observed')
        self.assertEqual(r.observation.signals,())
        self.assertEqual(r.tier,'review')
        self.assertIn('persistent_distributed_activity',r.horizon.signals)

    def test_characterization(self):
        self.assertEqual(confusion(characterize(False)),(1,0,4,3))
        self.assertEqual(confusion(characterize(True)),(3,1,3,1))


if __name__=='__main__':
    print('baseline TP FP TN FN:',confusion(characterize(False)))
    print('extended TP FP TN FN:',confusion(characterize(True)))
