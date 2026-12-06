import unittest
from dataclasses import replace
from time import time
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal
from bastion.context_review import ContextVerifier, ContextIssuer, ContextClaim, sign_context
from bastion.containment import Scope
import test_runtime as fixture


class RuntimeContextTests(unittest.TestCase):
    setUp=fixture.RuntimeTests.setUp
    open=fixture.RuntimeTests.open
    new=fixture.RuntimeTests.new
    event=fixture.RuntimeTests.event
    publish=fixture.RuntimeTests.publish
    configure=fixture.RuntimeTests.configure
    app=fixture.RuntimeTests.app
    start=fixture.RuntimeTests.start
    until=fixture.RuntimeTests.until
    listen=fixture.RuntimeTests.listen
    request=fixture.RuntimeTests.request

    def provision(self,issuer_key=b'm'*32):
        self.configure()
        stream='context-journal-witnessed-rotating'
        self.primary=CheckpointStore(self.root/'context-primary',b'p'*32,instance='lab',stream=stream,initialize=True)
        self.witness=CheckpointStore(self.root/'context-witness',b'w'*32,instance='lab',stream=stream,initialize=True)
        self.j=ContextJournal(self.root/'context-evidence',b'j'*32,self.primary,
                              witness=self.witness,rotation_keys=(b'e'*32,b'f'*32),initialize=True)
        self.v=ContextVerifier({'ops':ContextIssuer(issuer_key,frozenset({'api'}),frozenset({'maintenance'}))},
                               audience='lab',telemetry_keys=(b't'*32,))

    def launch_context(self,**kw):
        opts=dict(allow_empty=True,context_verifier=self.v,context_journal=self.j)
        opts.update(kw)
        return self.start(**opts)

    def deny(self,r):
        self.listen(r)
        self.assertEqual(self.backend.approve(Scope('api','alice'),30,approval_id='lab').status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.until(lambda:r._sink.snapshot()['observed']>=1)

    def claim(self,r):
        ref,event,tier=r.context.references()[0]
        now=int(time())
        c=ContextClaim('ops','lab',ref,event,'unique-claim',now,now+30,'maintenance')
        return c,tier

    def test_real_http_denial_to_encrypted_evidence(self):
        self.provision()
        r=self.launch_context()
        self.deny(r)
        c,tier=self.claim(r)
        self.assertEqual(c.event.kind,'access_denied')
        self.assertEqual(c.event.actor,'alice')
        self.assertEqual(r.context.annotate(c,sign_context(c,b'm'*32)).tier,tier)
        self.assertEqual(self.j.verify()[0],1)
        self.assertEqual(self.primary.read(),self.witness.read())
        self.assertEqual(r.health().context,'healthy')
        self.assertEqual(self.request()[0],403)

    def test_retention_failure_visible_without_changing_http(self):
        self.provision()
        r=self.launch_context()
        self.deny(r)
        c,tier=self.claim(r)
        self.primary.advance=lambda old,new:False
        a=r.context.annotate(c,sign_context(c,b'm'*32))
        self.assertEqual((a.status,a.tier),('context_retention_uncertain',tier))
        self.assertEqual(r.health().context,'degraded')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)

    def test_context_capacity_loss_visible(self):
        self.provision()
        r=self.launch_context(context_capacity=1)
        self.deny(r)
        self.assertEqual(self.request()[0],403)
        self.until(lambda:r._sink.snapshot()['observed']==2)
        self.assertEqual(len(r.context.references()),1)
        self.assertEqual(r.health().context,'degraded')

    def test_incomplete_context_rejected(self):
        self.provision()
        with self.assertRaises(ValueError): self.launch_context(context_journal=None)
        self.assertEqual(self.anchor.read()[0],0)

    def test_config_key_overlap_rejected(self):
        self.provision(issuer_key=b'c'*32)
        with self.assertRaises(ValueError): self.launch_context()

    def test_missing_witness_detected(self):
        self.provision()
        r=self.launch_context()
        (self.root/'context-witness').unlink()
        self.assertEqual(r.health().context,'degraded')

    def test_legacy_mode_unchanged(self):
        self.configure()
        r=self.start(allow_empty=True)
        self.assertIsNone(r.context)
        self.assertEqual(r.health().context,'disabled')
