import json
import unittest
from bastion.horizon import Horizon
from bastion.integrity import seal
from bastion.startup import load
from bastion.snapshot_store import SnapshotStore
import test_runtime as fixture


class SignedPolicyTests(unittest.TestCase):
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

    def signed(self,**changes):
        self.configure()
        data=json.loads(self.data)
        data.update(schema=4,per_actor=32,max_actors=8,max_inflight=4,
                    reserved_inflight=0,reserve_actors=[])
        data['runtime']=dict(window=3600,min_span=300,min_events=3,capacity=8,
                             per_actor=4,per_asset=6,distributed_actors=3,
                             queue_capacity=8,backup_interval=1,allow_empty=True)
        data['runtime'].update(changes)
        self.data=json.dumps(data).encode()
        self.cp=seal(self.data,self.key,instance='lab',purpose='config',generation=1)

    def options(self,**changes):
        cfg=dict(horizon=Horizon(capacity=8,per_actor=4,per_asset=6,distributed_actors=3,
                                 clock=lambda:self.now),queue_capacity=8,
                 backup_interval=1,allow_empty=True)
        cfg.update(changes)
        return cfg

    def test_signed_http_startup(self):
        self.signed()
        r=self.start(**self.options())
        self.listen(r)
        self.assertEqual(self.request('bob')[0],200)
        self.until(lambda:r.health().backup.successes>=1)

    def test_mismatched_queue(self):
        self.signed()
        with self.assertRaises(ValueError): self.start(**self.options(queue_capacity=9))
        self.assertEqual(self.anchor.read()[0],0)

    def test_mismatched_backup(self):
        self.signed()
        with self.assertRaises(ValueError): self.start(**self.options(backup_interval=2))

    def test_mismatched_horizon(self):
        self.signed()
        with self.assertRaises(ValueError): self.start(**self.options(horizon=Horizon()))

    def test_mismatched_bootstrap(self):
        self.signed(allow_empty=False)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_boolean_not_integer(self):
        self.signed(queue_capacity=True)
        with self.assertRaises(ValueError): load(self.data,self.cp,self.key,instance='lab',generation=1)

    def test_invalid_distributed_threshold(self):
        self.signed(distributed_actors=7)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_unknown_policy_field(self):
        self.signed(extra=True)
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_tampered_policy(self):
        self.signed()
        self.data=self.data.replace(b'"backup_interval": 1',b'"backup_interval": 2')
        with self.assertRaises(ValueError): self.start(**self.options())

    def test_wrong_store_instance(self):
        self.signed()
        wrong=SnapshotStore(self.path,b'k'*32,instance='other',
                            read_anchor=self.anchor.read,advance_anchor=self.anchor.advance)
        with self.assertRaises(ValueError): self.start(**self.options(store=wrong))
