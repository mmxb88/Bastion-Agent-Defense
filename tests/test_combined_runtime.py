"""Combined strict policy, real subprocess, authenticated health and durable recovery."""
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path
from bastion.audit import AuditError
from bastion.containment import Scope
from bastion.checkpoint_store import CheckpointStore
from bastion.health import authenticated_probe
from bastion.horizon import Horizon
from bastion.integrity import seal
from bastion.restart_budget import RestartBudget
from bastion.restart_latch import RestartLatch
from bastion.snapshot_store import SnapshotStore
from bastion.supervisor_policy import launch_supervisor
import test_runtime_process as fixture


class CombinedTests(unittest.TestCase):
    stop=staticmethod(fixture.ProcessTests.stop)
    request=fixture.ProcessTests.request
    health=fixture.ProcessTests.health
    until=fixture.ProcessTests.until

    def setUp(self):
        fixture.ProcessTests.setUp(self)
        self.keys.update({n:secrets.token_bytes(32) for n in ('health','budget','latch')})
        self.cfg=json.loads((self.root/'config.json').read_bytes())
        self.cfg.update(schema=5,per_actor=32,max_actors=8,max_inflight=4,
                        reserved_inflight=1,reserve_actors=['bob'],
                        runtime=dict(window=3600,min_span=300,min_events=3,capacity=32,
                                     per_actor=8,per_asset=16,distributed_actors=3,
                                     queue_capacity=16,backup_interval=2,allow_empty=False),
                        supervisor=dict(max_restarts=1,cooldown=0,probe_timeout_ms=500))
        self.data=json.dumps(self.cfg).encode()
        (self.root/'config.json').write_bytes(self.data)
        self.cp=seal(self.data,self.keys['config'],instance='lab',purpose='config',generation=1)
        (self.root/'credentials.json').write_text(json.dumps(dict(
            {n:k.hex() for n,k in self.keys.items()},digest=self.cp.digest.hex(),
            tag=self.cp.tag.hex(),tokens=self.tokens)),encoding='utf-8')
        self.budget=RestartBudget(CheckpointStore(self.root/'budget',self.keys['budget'],
                                  instance='lab',stream='restart-budget',initialize=True),limit=1)
        self.latch=RestartLatch(CheckpointStore(self.root/'latch',self.keys['latch'],
                                 instance='lab',stream='restart-latch',initialize=True))
        self.store().publish(self.horizon())
        self.spawns=0

    def horizon(self):
        return Horizon(capacity=32,per_actor=8,per_asset=16,distributed_actors=3)

    def store(self,advance=None):
        return SnapshotStore(self.root/'history',self.keys['snapshot'],instance='lab',
                             read_anchor=self.anchor.read,
                             advance_anchor=self.anchor.advance if advance is None else advance)

    def read_config(self,limit):
        with (self.root/'config.json').open('rb') as f:
            return f.read(limit)

    def child(self):
        self.spawns+=1
        log=self.root/('child-'+str(self.spawns)+'.log')
        with log.open('wb') as out:
            p=subprocess.Popen([sys.executable,'-W','error',str(Path(__file__).with_name('combined_runtime_lab.py')),
                                str(self.root),'restore'],stdout=out,stderr=out,
                               env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.addCleanup(self.stop,p)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            lines=log.read_bytes().splitlines()
            if lines:
                try:
                    self.port=json.loads(lines[0])['port']
                    break
                except (ValueError,KeyError):
                    pass
            if p.poll() is not None:
                self.fail('child exited: '+log.read_text(errors='replace')[-2000:])
            time.sleep(0.01)
        else:
            self.fail('child startup timeout')
        self.until(lambda h:h['backup']=='healthy')
        return p,self.port

    def supervisor(self,p,port):
        def preflight():
            self.store().prepare(self.horizon())
            return self.backend.check(Scope('api','health-probe')).status=='clear'
        return launch_supervisor(p,port,self.read_config,self.cp,self.keys['config'],
                                 instance='lab',generation=1,budget=self.budget,latch=self.latch,
                                 health_key=self.keys['health'],spawn=self.child,preflight=preflight)

    def test_combined_restart_and_budget(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        self.assertEqual(s.sample().status,'healthy')
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.request('bob')[0],200)
        first=self.until(lambda h:h['observed']==1)['successes']
        self.until(lambda h:h['successes']>first)
        self.stop(p)
        self.assertEqual(s.sample().status,'restarted')
        self.assertEqual(self.health()['restored'],1)
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertEqual(self.budget.read(),1)
        q=s.close()
        self.stop(q)
        again=self.supervisor(q,self.port)
        self.assertEqual(again.sample().reason,'restart_budget_exhausted')
        self.assertEqual(self.latch.read(),'restart_budget_exhausted')
        self.assertEqual(self.spawns,2)

    def test_missing_containment_detected(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        (self.root/'containment').unlink()
        self.assertEqual(s.sample().reason,'live_child_unhealthy')
        self.assertEqual(self.request('bob')[0],503)
        self.assertIsNone(p.poll())
        self.assertEqual(self.spawns,1)

    def test_live_config_change(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        (self.root/'config.json').write_bytes(self.data+b' ')
        self.assertEqual(self.request('bob')[0],503)
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(self.latch.read(),'live_child_unhealthy')

    def test_pending_snapshot_blocks_replacement(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        self.stop(p)
        h=self.horizon()
        self.store().prepare(h)
        with self.assertRaises(AuditError):
            self.store(lambda a,b:False).publish(h)
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(self.spawns,1)
        self.assertEqual(self.budget.read(),0)

    def test_health_authentication(self):
        p,port=self.child()
        self.assertEqual(self.request('bob','/healthz')[0],403)
        self.assertEqual(authenticated_probe(p,port,b'x'*32,instance='lab',fresh=True).status,'authentication_failed')
        self.assertEqual(self.supervisor(p,port).sample().status,'healthy')
