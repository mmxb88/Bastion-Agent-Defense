import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Event
from bastion.context_review import ContextIssuer, ContextClaim, ContextVerifier, sign_context


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.key=b'm'*32
        self.event=Event('api','operator','integrity_alert')
        self.claim=ContextClaim('ops','lab','event-1',self.event,'claim-1',100,110,'maintenance')
        self.issuers={'ops':ContextIssuer(self.key,frozenset({'api'}),frozenset({'maintenance'})),
                      'monitor':ContextIssuer(b'c'*32,frozenset({'api'}),frozenset({'concern'}))}
        self.v=self.make()

    def make(self,**kw):
        opts=dict(audience='lab',telemetry_keys=(b't'*32,),clock=lambda:self.now)
        opts.update(kw)
        return ContextVerifier(self.issuers,**opts)

    def call(self,claim=None,tag=None,event=None,event_id='event-1',tier='urgent_review'):
        claim=self.claim if claim is None else claim
        return self.v.annotate(event_id,self.event if event is None else event,tier,claim,
                               sign_context(claim,self.key) if tag is None else tag)

    def test_maintenance_cannot_downgrade(self):
        for tier in ('routine','review','urgent_review','visibility_degraded'):
            self.v=self.make()
            r=self.call(tier=tier)
            self.assertEqual((r.status,r.tier,r.annotation),('annotated',tier,'maintenance_claim'))

    def test_independent_concern(self):
        c=replace(self.claim,issuer='monitor',role='concern')
        r=self.call(c,sign_context(c,b'c'*32),tier='review')
        self.assertEqual((r.status,r.tier,r.annotation),('annotated','review','corroboration_claim'))

    def test_signature_tamper(self):
        self.assertEqual(self.call(tag=b'x'*32).status,'unauthorized')

    def test_event_binding(self):
        for event in (Event('other','operator','integrity_alert'),Event('api','other','integrity_alert'),Event('api','operator','access_denied')):
            self.assertEqual(self.call(event=event).status,'unauthorized')
        self.assertEqual(self.call(event_id='event-2').status,'unauthorized')

    def test_audience_binding(self):
        self.assertEqual(self.call(replace(self.claim,audience='other')).status,'unauthorized')

    def test_role_scope(self):
        self.assertEqual(self.call(replace(self.claim,role='concern')).status,'unauthorized')
        e=Event('other','operator','integrity_alert')
        self.assertEqual(self.call(replace(self.claim,event=e),event=e).status,'unauthorized')

    def test_stale_future_and_window(self):
        self.assertEqual(self.call(replace(self.claim,issued=101)).status,'stale_or_future')
        self.assertEqual(self.call(replace(self.claim,expires=161)).status,'invalid')
        self.now=110
        self.assertEqual(self.call().status,'stale_or_future')

    def test_replay(self):
        self.assertEqual(self.call().status,'annotated')
        self.assertEqual(self.call().status,'duplicate')

    def test_concurrent_replay(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses=list(pool.map(lambda _:self.call().status,range(16)))
        self.assertEqual(statuses.count('annotated'),1)
        self.assertEqual(statuses.count('duplicate'),15)

    def test_bounded_capacity(self):
        self.v=self.make(capacity=1)
        self.assertEqual(self.call().status,'annotated')
        self.assertEqual(self.call(replace(self.claim,claim_id='claim-2')).status,'context_capacity')
        self.now=110
        self.assertEqual(self.call(replace(self.claim,claim_id='claim-2',issued=110,expires=120)).status,'annotated')

    def test_clock_rollback(self):
        self.call()
        self.now=99
        self.assertEqual(self.call().status,'clock_invalid')

    def test_key_separation(self):
        with self.assertRaises(ValueError): self.make(telemetry_keys=(self.key,))
        self.issuers['duplicate']=self.issuers['ops']
        with self.assertRaises(ValueError): self.make()

    def test_invalid_input_preserves_alert(self):
        r=self.v.annotate('event-1',self.event,'urgent_review',None,b'')
        self.assertEqual((r.status,r.tier,r.annotation),('invalid','urgent_review',None))

    def test_strict_types(self):
        with self.assertRaises(ValueError): self.make(capacity=True)
        with self.assertRaises(ValueError): sign_context(replace(self.claim,issued=True),self.key)
        with self.assertRaises(ValueError): self.call(tier='safe')
