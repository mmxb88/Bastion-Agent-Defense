import json
import tempfile
import unittest
from pathlib import Path
from bastion.checkpoint_store import CheckpointStore
from bastion.restart_budget import RestartBudget
from bastion.restart_latch import RestartLatch
from bastion.integrity import seal
from bastion.startup import load
from bastion.supervisor_policy import launch_supervisor
import test_health as health
import test_runtime_policy as runtime


class SupervisorPolicyTests(unittest.TestCase):
    child=health.HealthTests.child

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.key=b'c'*32
        self.budget=RestartBudget(CheckpointStore(self.root/'budget',b'b'*32,instance='lab',
                                  stream='restart-budget',initialize=True),limit=1)
        self.latch=RestartLatch(CheckpointStore(self.root/'latch',b'l'*32,instance='lab',
                                 stream='restart-latch',initialize=True))
        self.p,self.port,_=self.child('fresh')
        self.calls=0
        self.sign()

    def sign(self,**kw):
        cfg=dict(schema=5,asset='api',window=60,per_peer=64,global_limit=64,
                 max_peers=8,capacity=8,max_ttl=30,protected_actors=[],protected_assets=[],
                 per_actor=32,max_actors=8,max_inflight=4,reserved_inflight=0,reserve_actors=[],
                 runtime=dict(window=3600,min_span=300,min_events=3,capacity=8,per_actor=4,
                              per_asset=6,distributed_actors=3,queue_capacity=8,backup_interval=1,
                              allow_empty=False),
                 supervisor=dict(max_restarts=1,cooldown=0,probe_timeout_ms=500))
        cfg.update(kw)
        self.data=json.dumps(cfg).encode()
        self.cp=seal(self.data,self.key,instance='lab',purpose='config',generation=1)

    def spawn(self):
        self.calls+=1
        p,port,_=self.child('fresh')
        return p,port

    def launch(self,**kw):
        opts=dict(instance='lab',generation=1,budget=self.budget,latch=self.latch,
                  health_key=health.KEY,spawn=self.spawn,preflight=lambda:True)
        opts.update(kw)
        return launch_supervisor(self.p,self.port,lambda limit:self.data[:limit],self.cp,self.key,**opts)

    def kill(self):
        self.p.kill()
        self.p.wait(timeout=5)

    def test_authenticated_restart(self):
        s=self.launch()
        self.assertEqual(s.sample().status,'healthy')
        self.kill()
        self.assertEqual(s.sample().status,'restarted')
        self.assertEqual(self.budget.read(),1)
        q=s.close()
        q.kill();q.wait(timeout=5)
        # A new owner of an exited child still sees the exhausted budget.
        self.p=q;self.port=s._port
        self.assertEqual(self.launch().sample().reason,'restart_budget_exhausted')
        self.assertEqual(self.calls,1)

    def test_live_config_change_latched(self):
        s=self.launch()
        self.data+=b' '
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(self.latch.read(),'live_child_unhealthy')
        self.assertIsNone(self.p.poll())

    def test_dead_config_change_no_spawn(self):
        s=self.launch()
        self.kill()
        self.data+=b' '
        self.assertEqual(s.sample().reason,'preflight_rejected')
        self.assertEqual(self.calls,0)
        self.assertEqual(self.budget.read(),0)

    def test_missing_components(self):
        for opts in (dict(budget=None),dict(latch=None)):
            with self.assertRaises(ValueError): self.launch(**opts)

    def test_wrong_limit(self):
        self.sign(supervisor=dict(max_restarts=2,cooldown=0,probe_timeout_ms=500))
        with self.assertRaises(ValueError): self.launch()

    def test_duplicate_key(self):
        with self.assertRaises(ValueError): self.launch(health_key=self.key)

    def test_wrong_instance(self):
        other=RestartLatch(CheckpointStore(self.root/'other',b'x'*32,instance='other',
                                           stream='restart-latch',initialize=True))
        with self.assertRaises(ValueError): self.launch(latch=other)

    def test_invalid_policy(self):
        for options in (dict(max_restarts=True,cooldown=0,probe_timeout_ms=500),
                        dict(max_restarts=1,cooldown=-1,probe_timeout_ms=500),
                        dict(max_restarts=1,cooldown=0,probe_timeout_ms=0)):
            self.sign(supervisor=options)
            with self.assertRaises(ValueError): self.launch()

    def test_wrong_health_key_blocks(self):
        s=self.launch(health_key=b'z'*32)
        self.assertEqual(s.sample().reason,'live_child_unhealthy')
        self.assertEqual(self.calls,0)

    def test_tamper_before_start(self):
        self.data+=b' '
        with self.assertRaises(ValueError): self.launch()

    def test_schema_five_applies_concurrency(self):
        cfg=load(self.data,self.cp,self.key,instance='lab',generation=1)
        self.assertEqual(cfg.concurrency,(4,0,()))
        self.assertEqual(cfg.runtime[-3:],(8,1,False))


class ConcurrencyRegressionTests(unittest.TestCase):
    setUp=runtime.SignedPolicyTests.setUp
    open=runtime.SignedPolicyTests.open
    new=runtime.SignedPolicyTests.new
    configure=runtime.SignedPolicyTests.configure
    signed=runtime.SignedPolicyTests.signed
    start=runtime.SignedPolicyTests.start
    options=runtime.SignedPolicyTests.options

    def app(self,env,begin):
        self.entered.set()
        if not self.release.wait(5):
            raise RuntimeError('test timeout')
        begin('200 OK',[('Content-Length','0')])
        return [b'']

    def test_schema_four_concurrency_enforced(self):
        from threading import Event
        from concurrent.futures import ThreadPoolExecutor
        from wsgiref.util import setup_testing_defaults
        self.signed()
        self.entered,self.release=Event(),Event()
        cfg=json.loads(self.data)
        cfg['max_inflight']=1
        self.data=json.dumps(cfg).encode()
        self.cp=seal(self.data,self.key,instance='lab',purpose='config',generation=1)
        r=self.start(**self.options())
        def call(actor):
            env={}
            setup_testing_defaults(env)
            env.update(REMOTE_USER=actor,REMOTE_ADDR='127.0.0.1')
            status=[]
            body=r.app(env,lambda s,h:status.append(s))
            try: list(body)
            finally:
                if hasattr(body,'close'): body.close()
            return status[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            f=pool.submit(call,'alice')
            try:
                self.assertTrue(self.entered.wait(2))
                self.assertTrue(pool.submit(call,'bob').result(timeout=2).startswith('503'))
            finally:
                self.release.set()
            self.assertTrue(f.result(timeout=2).startswith('200'))
