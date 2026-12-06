import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.restart_budget import RestartBudget
from bastion.restart_supervisor import RestartSupervisor
from bastion.supervisor import probe
import test_supervisor as fixture


class BudgetTests(unittest.TestCase):
    child=fixture.SupervisorTests.child

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'budget'
        self.store=self.open(initialize=True)
        self.budget=RestartBudget(self.store,limit=2)

    def open(self,**kw):
        return CheckpointStore(self.path,b'b'*32,instance='lab',stream='restart-budget',**kw)

    def supervisor(self,p,port,budget,spawn=None):
        return RestartSupervisor(p,port,spawn=self.child if spawn is None else spawn,
                                 preflight=lambda:True,probe=probe,cooldown=0,max_restarts=2,budget=budget)

    def stop(self,p):
        p.kill()
        p.wait(timeout=5)

    def test_persistent_exhaustion(self):
        self.assertTrue(self.budget.reserve(0))
        b=RestartBudget(self.open(),limit=2)
        self.assertEqual(b.read(),1)
        self.assertTrue(b.reserve(1))
        self.assertFalse(RestartBudget(self.open(),limit=2).reserve(2))

    def test_policy_change_rejected(self):
        self.budget.reserve(0)
        with self.assertRaises(AuditError): RestartBudget(self.open(),limit=3)

    def test_wrong_stream(self):
        store=CheckpointStore(self.path.with_name('other'),b'b'*32,instance='lab',stream='horizon',initialize=True)
        with self.assertRaises(ValueError): RestartBudget(store,limit=2)

    def test_concurrent_reservation(self):
        budgets=[RestartBudget(self.open(),limit=2) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda b:b.reserve(0),budgets))
        self.assertEqual(result.count(True),1)
        self.assertEqual(self.budget.read(),1)

    def test_recreated_supervisor_preserves_limit(self):
        p,port=self.child()
        self.stop(p)
        s=self.supervisor(p,port,self.budget)
        self.assertEqual(s.sample().status,'restarted')
        q=s.close()
        port=s._port
        self.stop(q)
        s=self.supervisor(q,port,RestartBudget(self.open(),limit=2))
        self.assertEqual(s.sample().attempts,2)
        q=s.close()
        self.stop(q)
        s=self.supervisor(q,s._port,RestartBudget(self.open(),limit=2))
        self.assertEqual(s.sample().reason,'restart_budget_exhausted')

    def test_failed_spawn_consumes_reservation(self):
        p,port=self.child()
        self.stop(p)
        def failed():
            self.assertEqual(self.budget.read(),1)
            raise RuntimeError('spawn failed')
        s=self.supervisor(p,port,self.budget,failed)
        self.assertEqual(s.sample().status,'blocked')
        self.assertEqual(RestartBudget(self.open(),limit=2).read(),1)

    def test_missing_store_blocks_spawn(self):
        p,port=self.child()
        s=self.supervisor(p,port,self.budget,lambda:self.fail('unexpected spawn'))
        self.stop(p)
        self.path.unlink()
        self.assertEqual(s.sample().status,'blocked')
        self.assertFalse(self.path.exists())

    def test_other_owner_change_blocks(self):
        p,port=self.child()
        s=self.supervisor(p,port,self.budget)
        RestartBudget(self.open(),limit=2).reserve(0)
        self.assertEqual(s.sample().reason,'restart_budget_changed')

    def test_live_rollback_blocks(self):
        old=self.path.read_bytes()
        self.budget.reserve(0)
        p,port=self.child()
        s=self.supervisor(p,port,self.budget)
        self.path.write_bytes(old)
        self.assertEqual(s.sample().status,'blocked')
        self.assertIsNone(p.poll())

    def test_limit_mismatch(self):
        p,port=self.child()
        with self.assertRaises(ValueError):
            RestartSupervisor(p,port,spawn=self.child,preflight=lambda:True,probe=probe,budget=self.budget)
