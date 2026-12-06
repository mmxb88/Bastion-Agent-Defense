import unittest
from bastion.restart_supervisor import RestartSupervisor
from bastion.supervisor import Health, probe
import test_supervisor as simple
import test_runtime_process as runtime
from bastion.horizon import Horizon
from bastion.snapshot_store import SnapshotStore


class PolicyTests(unittest.TestCase):
    child=simple.SupervisorTests.child

    def setUp(self):
        self.now=0
        self.calls=0
        self.p,self.port=self.child()
        def spawn():
            self.calls+=1
            return self.child()
        self.spawn=spawn

    def create(self,**kw):
        opts=dict(spawn=self.spawn,preflight=lambda:True,probe=probe,
                  cooldown=5,max_restarts=1,clock=lambda:self.now)
        opts.update(kw)
        return RestartSupervisor(self.p,self.port,**opts)

    def kill(self,p):
        p.kill()
        p.wait(timeout=5)

    def test_budget_and_cooldown(self):
        s=self.create()
        self.assertEqual(s.sample().status,'healthy')
        self.kill(self.p)
        self.assertEqual(s.sample().status,'waiting')
        self.now=4
        self.assertEqual(s.sample().status,'waiting')
        self.assertEqual(self.calls,0)
        self.now=5
        self.assertEqual(s.sample().status,'restarted')
        self.assertEqual(s.sample().status,'healthy')
        self.kill(s.close())
        self.assertEqual(s.sample().status,'stopped')

    def test_exhaustion(self):
        s=self.create(cooldown=0)
        self.kill(self.p)
        self.assertEqual(s.sample().status,'restarted')
        self.kill(s._process)
        self.assertEqual(s.sample().reason,'restart_budget_exhausted')
        self.assertEqual(self.calls,1)

    def test_preflight_denied(self):
        s=self.create(cooldown=0,preflight=lambda:False)
        self.kill(self.p)
        self.assertEqual(s.sample().reason,'preflight_rejected')
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(self.calls,0)

    def test_live_unhealthy_never_restarted(self):
        s=self.create(probe=lambda p,port:Health('authentication_failed'))
        self.assertEqual(s.sample().reason,'live_child_unhealthy')
        self.assertIsNone(self.p.poll())
        self.assertEqual(self.calls,0)

    def test_clock_rollback(self):
        s=self.create()
        self.assertEqual(s.sample().status,'healthy')
        self.now=-1
        self.assertEqual(s.sample().reason,'clock_invalid')

    def test_bad_replacement(self):
        s=self.create(cooldown=0,spawn=lambda:self.child(503))
        self.kill(self.p)
        self.assertEqual(s.sample().reason,'replacement_unhealthy')
        self.assertIsNone(s._process.poll())
        self.assertEqual(s.sample().attempts,1)

    def test_invalid_configuration(self):
        for opts in (dict(max_restarts=11),dict(cooldown=True),dict(max_restarts=-1)):
            with self.assertRaises(ValueError): self.create(**opts)


class IntegratedTests(unittest.TestCase):
    setUp=runtime.ProcessTests.setUp
    spawn=runtime.ProcessTests.spawn
    stop=staticmethod(runtime.ProcessTests.stop)
    ready=runtime.ProcessTests.ready
    request=runtime.ProcessTests.request
    health=runtime.ProcessTests.health
    until=runtime.ProcessTests.until
    committed_one=runtime.ProcessTests.committed_one

    def supervisor(self,p):
        def preflight():
            store=SnapshotStore(self.root/'history',self.keys['snapshot'],instance='lab',
                                read_anchor=self.anchor.read,advance_anchor=self.anchor.advance)
            store.prepare(Horizon())
            return True
        def spawn():
            q,out=self.spawn()
            self.ready(q,out)
            return q,self.port
        def check(q,port):
            self.port=port
            h=self.health()
            return Health('healthy' if h['configuration']=='healthy' and h['backup'] in ('healthy','starting') else 'unexpected_status')
        return RestartSupervisor(p,self.port,spawn=spawn,preflight=preflight,probe=check,cooldown=0)

    def test_actual_runtime_restart(self):
        p=self.committed_one()
        s=self.supervisor(p)
        result=s.sample()
        self.assertEqual(result.status,'restarted')
        self.assertEqual(result.attempts,1)
        self.assertEqual(self.health()['restored'],1)
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.request('bob')[0],200)

    def test_missing_history_blocks_restart(self):
        p=self.committed_one()
        (self.root/'history').unlink()
        s=self.supervisor(p)
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(s.sample().attempts,0)
        self.assertFalse((self.root/'history').exists())
