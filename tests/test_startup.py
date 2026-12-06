import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from dataclasses import FrozenInstanceError
from bastion.startup import load, start, MAX_CONFIG
from bastion.integrity import seal
from bastion.durable import DurableContainment
from bastion.containment import Scope


class StartupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'state.db'
        self.key = b'k'*32
        self.cfg = dict(schema=1,asset='api',window=30,per_peer=2,global_limit=10,max_peers=8,capacity=2,max_ttl=30,protected_actors=['root'],protected_assets=[])
        self.backend = DurableContainment(self.path,instance='lab',capacity=2,max_ttl=30,protected_actors=('root',),initialize=True)

    def inputs(self, data=None, **changes):
        cfg = dict(self.cfg, **changes)
        data = json.dumps(cfg).encode() if data is None else data
        return data, seal(data,self.key,instance='lab',purpose='config',generation=2), self.key

    def check(self, data=None, **changes):
        return load(*self.inputs(data,**changes),instance='lab',generation=2)

    def startup(self, **changes):
        return start(lambda env,begin: (begin('200 OK',[]),[b'ok'])[1],*self.inputs(**changes),instance='lab',generation=2,database=self.path)

    def request(self, app, actor='alice'):
        status=[]
        app({'REMOTE_ADDR':'local','REMOTE_USER':actor,'REQUEST_METHOD':'GET'},lambda s,h: status.append(s))
        return status[0]

    def test_valid(self): self.assertEqual(self.check().policy.per_peer,2)
    def test_immutable(self):
        with self.assertRaises(FrozenInstanceError): self.check().asset='other'
    def test_tampered(self):
        data,cp,key=self.inputs()
        with self.assertRaises(ValueError): load(data+b' ',cp,key,instance='lab',generation=2)
    def test_old_generation(self):
        with self.assertRaises(ValueError): load(*self.inputs(),instance='lab',generation=3)
    def test_duplicate(self):
        with self.assertRaises(ValueError): self.check(b'{"schema":1,"schema":1}')
    def test_unknown_field(self):
        with self.assertRaises(ValueError): self.check(extra=1)
    def test_missing_field(self):
        del self.cfg['asset']
        with self.assertRaises(ValueError): self.check()
    def test_invalid_limits(self):
        for changes in ({'schema':True},{'window':True},{'per_peer':11},{'capacity':0},{'max_ttl':3601},{'global_limit':100001}):
            with self.subTest(changes=changes), self.assertRaises(ValueError): self.check(**changes)
    def test_bad_identities(self):
        for v in (['root','root'],[''],[1],'root'):
            with self.assertRaises(ValueError): self.check(protected_actors=v)
    def test_bad_encoding(self):
        with self.assertRaises(ValueError): self.check(b'\xff')
    def test_oversize(self):
        with self.assertRaises(ValueError): self.check(b' '* (MAX_CONFIG+1))
    def test_start_enforces(self):
        self.backend.approve(Scope('api','alice'),30,approval_id='test')
        app=self.startup()
        self.assertEqual(self.request(app),'403 Forbidden')
        self.assertEqual(self.request(app,'bob'),'200 OK')
        self.assertEqual(self.request(app,'bob'),'429 Too Many Requests')
    def test_missing_database(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error): self.startup()
        self.assertFalse(self.path.exists())
    def test_configuration_mismatch(self):
        with self.assertRaises(ValueError): self.startup(capacity=3)
    def test_untrusted_identity(self): self.assertEqual(self.request(self.startup(),None),'403 Forbidden')

    def test_schema_two_limits(self):
        cfg = self.check(schema=2, per_actor=1, max_actors=8)
        self.assertEqual(cfg.actor_policy.per_peer,1)
        for changes in ({'per_actor':3,'max_actors':8},{'per_actor':1,'max_actors':0},{'per_actor':True,'max_actors':8},{'per_actor':1}):
            with self.assertRaises(ValueError): self.check(schema=2, **changes)

    def test_schema_one_rejects_actor_fields(self):
        with self.assertRaises(ValueError): self.check(per_actor=1,max_actors=8)
