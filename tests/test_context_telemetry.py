import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from bastion.correlation import Correlator, Event
from bastion.telemetry import Collector, Envelope, Telemetry, sign
from bastion.context_review import ContextClaim, ContextIssuer, ContextVerifier, sign_context
from bastion.context_telemetry import ContextTelemetry


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.key=b't'*32
        self.event=Event('api','alice','decoy_access')
        self.e=Envelope('a','lab','id',100,self.event)
        self.issuer=ContextIssuer(b'm'*32,frozenset({'api'}),frozenset({'maintenance'}))
        self.issuers={'ops':self.issuer,'monitor':ContextIssuer(b'c'*32,frozenset({'api'}),frozenset({'concern'}))}
        self.t=self.telemetry()
        self.v=self.verifier()
        self.w=self.wrap()

    def telemetry(self):
        c=Collector(self.key,frozenset({'api'}),frozenset({'decoy_access'}))
        return Telemetry(Correlator(clock=lambda:self.now),{'a':c,'b':c},audience='lab',clock=lambda:self.now)

    def verifier(self,**kw):
        opts=dict(audience='lab',telemetry_keys=(self.key,),clock=lambda:self.now)
        opts.update(kw)
        return ContextVerifier(self.issuers,**opts)

    def wrap(self,**kw):
        opts=dict(clock=lambda:self.now,retention=10)
        opts.update(kw)
        return ContextTelemetry(self.t,self.v,**opts)

    def ingest(self,e=None,tag=None):
        e=self.e if e is None else e
        return self.w.ingest(e,sign(e,self.key) if tag is None else tag)

    def claim(self,ref,**kw):
        c=ContextClaim('ops','lab',ref,self.event,'claim',self.now,self.now+10,'maintenance')
        return replace(c,**kw)

    def annotate(self,c):
        return self.w.annotate(c,sign_context(c,self.issuers[c.issuer].key))

    def test_preserves_urgent_and_marks_conflict(self):
        r=self.ingest()
        self.assertEqual((r.base.tier,r.context_status),('urgent_review','registered'))
        c=self.claim(r.reference)
        a=self.annotate(c)
        self.assertEqual((a.tier,a.conflict),('urgent_review',False))
        b=self.annotate(replace(c,issuer='monitor',role='concern'))
        self.assertEqual((b.tier,b.conflict),('urgent_review',True))
        self.assertEqual(b.claims,(('monitor','concern'),('ops','maintenance')))

    def test_forged_event_no_reference(self):
        r=self.ingest(tag=b'x'*32)
        self.assertEqual((r.base.status,r.reference),('unauthorized',None))

    def test_duplicate_no_reference(self):
        self.ingest()
        r=self.ingest()
        self.assertEqual((r.base.status,r.reference),('duplicate',None))

    def test_collector_ids_do_not_collide(self):
        a=self.ingest();b=self.ingest(replace(self.e,collector='b'))
        self.assertNotEqual(a.reference,b.reference)
        self.assertEqual(self.annotate(self.claim(a.reference)).status,'annotated')

    def test_unknown_reference(self):
        self.assertEqual(self.annotate(self.claim('a'*64)).status,'unknown_reference')

    def test_wrong_event_rejected(self):
        r=self.ingest()
        c=self.claim(r.reference,event=Event('api','bob','decoy_access'))
        self.assertEqual(self.annotate(c).status,'unauthorized')

    def test_capacity_does_not_suppress_alert(self):
        self.w=self.wrap(capacity=1)
        self.ingest()
        r=self.ingest(replace(self.e,event_id='new'))
        self.assertEqual((r.base.status,r.base.tier,r.context_status,r.reference),('observed','urgent_review','context_capacity',None))

    def test_expiration_and_id_reuse(self):
        a=self.ingest();c=self.claim(a.reference)
        self.now=130
        b=self.ingest(replace(self.e,issued=130))
        self.assertNotEqual(a.reference,b.reference)
        self.assertEqual(self.annotate(c).status,'unknown_reference')

    def test_new_wrapper_does_not_reuse_reference(self):
        a=self.ingest();c=self.claim(a.reference)
        self.t=self.telemetry();self.v=self.verifier();self.w=self.wrap()
        b=self.ingest()
        self.assertNotEqual(a.reference,b.reference)
        self.assertEqual(self.annotate(c).status,'unknown_reference')

    def test_replay_concurrent(self):
        c=self.claim(self.ingest().reference)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.annotate(c).status,range(16)))
        self.assertEqual(results.count('annotated'),1)
        self.assertEqual(results.count('duplicate'),15)

    def test_bad_retention_clock_preserves_base(self):
        self.w=self.wrap(clock=lambda:float('nan'))
        r=self.ingest()
        self.assertEqual((r.base.tier,r.context_status),('urgent_review','context_unavailable'))

    def test_real_key_overlap_rejected(self):
        self.issuers={'ops':ContextIssuer(self.key,frozenset({'api'}),frozenset({'maintenance'}))}
        self.v=self.verifier(telemetry_keys=(b'z'*32,))
        with self.assertRaises(ValueError): self.wrap()

    def test_audience_mismatch_rejected(self):
        self.v=self.verifier(audience='other')
        with self.assertRaises(ValueError): self.wrap()

    def test_issuer_repr_hides_key(self):
        self.assertNotIn(repr(self.issuer.key),repr(self.issuer))
