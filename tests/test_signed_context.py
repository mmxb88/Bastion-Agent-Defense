import json
import unittest
from bastion.horizon import Horizon
from bastion.integrity import seal
from bastion.startup import load, start
from bastion.context_review import ContextIssuer
import test_runtime_context as fixture


class SignedContextTests(unittest.TestCase):
    setUp=fixture.RuntimeContextTests.setUp
    open=fixture.RuntimeContextTests.open
    new=fixture.RuntimeContextTests.new
    event=fixture.RuntimeContextTests.event
    publish=fixture.RuntimeContextTests.publish
    configure=fixture.RuntimeContextTests.configure
    app=fixture.RuntimeContextTests.app
    start=fixture.RuntimeContextTests.start
    until=fixture.RuntimeContextTests.until
    listen=fixture.RuntimeContextTests.listen
    request=fixture.RuntimeContextTests.request
    provision=fixture.RuntimeContextTests.provision
    deny=fixture.RuntimeContextTests.deny
    claim=fixture.RuntimeContextTests.claim

    def signed(self,**changes):
        self.provision()
        data=json.loads(self.data)
        data.update(schema=6,per_actor=32,max_actors=8,max_inflight=4,
                    reserved_inflight=0,reserve_actors=[])
        data['runtime']=dict(window=3600,min_span=300,min_events=3,capacity=32,
                             per_actor=8,per_asset=16,distributed_actors=3,
                             queue_capacity=8,backup_interval=1,allow_empty=True)
        data['supervisor']=dict(max_restarts=1,cooldown=0,probe_timeout_ms=500)
        data['context']=dict(capacity=16,retention=120,verifier_capacity=256,
                             verifier_window=60,journal_capacity=1024,key_count=2,
                             issuers={'ops':dict(assets=['api'],roles=['maintenance'])})
        data['context'].update(changes)
        self.data=json.dumps(data).encode()
        self.cp=seal(self.data,self.key,instance='lab',purpose='config',generation=1)

    def options(self,**kw):
        opts=dict(horizon=Horizon(capacity=32,per_actor=8,per_asset=16,distributed_actors=3,
                                  clock=lambda:self.now),queue_capacity=8,backup_interval=1,allow_empty=True,
                  context_verifier=self.v,context_journal=self.j,context_capacity=16)
        opts.update(kw)
        return opts

    def test_signed_context_http(self):
        self.signed()
        r=self.start(**self.options())
        self.deny(r)
        self.assertEqual(r.health().context,'healthy')
        self.assertEqual(len(r.context.references()),1)

    def test_no_context_downgrade(self):
        self.signed()
        with self.assertRaises(ValueError):
            self.start(**self.options(context_verifier=None,context_journal=None))
        self.assertEqual(self.anchor.read()[0],0)

    def test_plain_start_rejects_schema6(self):
        self.signed()
        with self.assertRaises(ValueError):
            start(self.app,self.data,self.cp,self.key,instance='lab',generation=1,database=self.db)

    def test_reference_capacity_mismatch(self):
        self.signed()
        with self.assertRaises(ValueError): self.start(**self.options(context_capacity=15))

    def test_retention_mismatch(self):
        self.signed()
        with self.assertRaises(ValueError): self.start(**self.options(context_retention=121))

    def test_verifier_limits_mismatch(self):
        self.signed(verifier_window=59)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_journal_capacity_mismatch(self):
        self.signed(journal_capacity=100)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_key_count_mismatch(self):
        self.signed(key_count=1)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_issuer_acl_mismatch(self):
        self.signed()
        self.v._issuers['ops']=ContextIssuer(b'm'*32,frozenset({'api'}),frozenset({'maintenance','concern'}))
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_invalid_signed_types(self):
        self.signed(capacity=True)
        with self.assertRaises(ValueError):
            load(self.data,self.cp,self.key,instance='lab',generation=1)

    def test_signed_policy_tampering(self):
        self.signed()
        self.data+=b' '
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_live_configuration_change(self):
        self.signed()
        r=self.start(**self.options())
        self.listen(r)
        self.assertEqual(self.request('bob')[0],200)
        self.data+=b' '
        self.assertEqual(self.request('bob')[0],503)
